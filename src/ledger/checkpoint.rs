//! Managed checkpoint seals, restrictions and exact Director reviews.

use area51::{
    capsule::TaskCapsule,
    source_bundle::{self, NamedSourceRevision},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::Result;

use super::{Ledger, Scope, source_bundle::ReviewedNamedSource};

pub(super) const SCHEMA: &str = "
CREATE TABLE director_checkpoint_restrictions (
    source_execution INTEGER NOT NULL REFERENCES task_checkpoints(source_execution),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    PRIMARY KEY(source_execution, program, cell),
    FOREIGN KEY(program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER director_checkpoint_restrictions_no_update BEFORE UPDATE ON director_checkpoint_restrictions
    BEGIN SELECT RAISE(ABORT, 'managed checkpoint restrictions are immutable'); END;
CREATE TRIGGER director_checkpoint_restrictions_no_delete BEFORE DELETE ON director_checkpoint_restrictions
    BEGIN SELECT RAISE(ABORT, 'managed checkpoint restrictions are immutable'); END;
CREATE TABLE director_checkpoint_reviews (
    source_execution INTEGER PRIMARY KEY REFERENCES checkpoint_approvals(source_execution),
    review_digest BLOB NOT NULL CHECK(length(review_digest) = 32)
) STRICT;
CREATE TRIGGER director_checkpoint_reviews_no_update BEFORE UPDATE ON director_checkpoint_reviews
    BEGIN SELECT RAISE(ABORT, 'managed checkpoint review is immutable'); END;
CREATE TRIGGER director_checkpoint_reviews_no_delete BEFORE DELETE ON director_checkpoint_reviews
    BEGIN SELECT RAISE(ABORT, 'managed checkpoint review is immutable'); END;
";

pub(super) fn require_handoff_source(
    connection: &Connection,
    origin: i64,
    scope: Scope<&str>,
    source: &ReviewedNamedSource,
) -> Result<()> {
    // Check both immutable carried restrictions and everything recorded across
    // the source lineage, including attempted deliveries and replacement workers.
    let eligible: bool = connection.query_row(
        "WITH required(program, cell) AS (
             SELECT program, cell FROM director_checkpoint_restrictions WHERE source_execution = ?1
             UNION
             SELECT exposure.program, exposure.cell FROM lineage_cell_exposure AS exposure
             JOIN execution_lineages AS lineage USING(lineage) WHERE lineage.execution = ?1
             UNION
             SELECT original.program, original.cell FROM execution_lineages AS owner
             JOIN execution_lineages AS member USING(lineage)
             JOIN checkpoint_resumes AS resume ON resume.recipient_execution = member.execution
             JOIN director_checkpoint_restrictions AS original USING(source_execution)
             WHERE owner.execution = ?1
         )
         SELECT EXISTS (
             SELECT 1 FROM task_checkpoints AS checkpoint
             JOIN director_execution_runs AS run ON run.execution = checkpoint.source_execution
             JOIN executions AS execution ON execution.id = run.execution
             JOIN execution_cells AS placement ON placement.execution = run.execution
             WHERE checkpoint.source_execution = ?1
               AND checkpoint.stopped_at IS NOT NULL AND run.outcome = 'stopped'
               AND placement.program = ?2 AND placement.cell = ?3
               AND checkpoint.contents = ?4 AND checkpoint.digest = ?5
               AND EXISTS(SELECT 1 FROM director_checkpoint_restrictions
                          WHERE source_execution = ?1 AND program = ?2 AND cell = ?3)
               AND NOT EXISTS(SELECT 1 FROM required WHERE program != ?2 OR cell != ?3)
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)
               AND NOT EXISTS(SELECT 1 FROM commissions WHERE child_execution = ?1)
               AND NOT EXISTS(SELECT 1 FROM commission_grants WHERE child_assignment = execution.assignment)
         )",
        params![origin, scope.program, scope.cell, source.body.as_bytes(), source.digest.as_slice()],
        |row| row.get(0),
    )?;
    if !eligible {
        return Err("sealed checkpoint is unavailable for a same-Cell handoff".into());
    }
    Ok(())
}

impl Ledger {
    pub(crate) fn stage_checkpoint_handoff(
        &mut self,
        origin: i64,
    ) -> Result<(Scope<String>, ReviewedNamedSource)> {
        let checkpoint = self.director_checkpoint(origin)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let scope = tx.query_row(
            "SELECT program, cell FROM execution_cells WHERE execution = ?1",
            [origin],
            |row| {
                Ok(Scope {
                    program: row.get::<_, String>(0)?,
                    cell: row.get::<_, String>(1)?,
                })
            },
        )?;
        let placement = Scope {
            program: scope.program.as_str(),
            cell: scope.cell.as_str(),
        };
        let existing: Option<(String, u32)> = tx
            .query_row(
                "SELECT name, revision FROM named_source_checkpoint_origins
             WHERE source_execution = ?1 AND program = ?2 AND cell = ?3",
                params![origin, scope.program, scope.cell],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let target = if let Some((name, revision)) = &existing {
            NamedSourceRevision::new(name, *revision)?
        } else {
            let mut random = [0_u8; 16];
            getrandom::fill(&mut random)
                .map_err(|_| "OS randomness unavailable for checkpoint handoff")?;
            let name = format!(
                "checkpoint-{}.rs",
                crate::package_release::digest_hex(&random)
            );
            NamedSourceRevision::new(&name, 1)?
        };
        source_bundle::validate(&[(&target, &checkpoint.contents)])?;
        let source = ReviewedNamedSource {
            target,
            body: String::from_utf8(checkpoint.contents)?,
            digest: checkpoint.digest,
            checkpoint_origin: Some(origin),
        };
        require_handoff_source(&tx, origin, placement, &source)?;
        match existing {
            Some(_) => {
                if super::source_bundle::load_revision(&tx, placement, &source.target)? != source {
                    return Err("stored checkpoint handoff differs from the sealed revision".into());
                }
            }
            None => {
                tx.execute(
                    "INSERT INTO named_source_revisions VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        scope.program,
                        scope.cell,
                        source.target.name(),
                        source.target.revision(),
                        source.body,
                        source.digest.as_slice()
                    ],
                )?;
                tx.execute(
                    "INSERT INTO named_source_checkpoint_origins VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        scope.program,
                        scope.cell,
                        source.target.name(),
                        source.target.revision(),
                        origin
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok((scope, source))
    }

    // The supervisor calls this only after reaping the producing VM.
    pub(crate) fn seal_director_checkpoint(
        &mut self,
        id: i64,
        capsule: &TaskCapsule,
        contents: &[u8],
        publication_allowed: impl Fn() -> bool,
    ) -> Result<(bool, super::assignment::Outcome)> {
        use super::assignment::{Outcome, deadline_passed, record_expiration, record_publication};

        let mut tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let run = super::assignment::load_execution(&tx, id)?;
        if run.outcome.is_some() || run.assignment != capsule.assignment() || !run.acknowledged {
            return Err("managed execution cannot seal this checkpoint".into());
        }
        let mut encoded = Vec::new();
        capsule.write(&mut encoded)?;
        super::verify_approval(&tx, run.assignment, &encoded)?;
        if !run.stop_requested && deadline_passed(&tx, run.effective_expires_at)? {
            record_expiration(&tx, id)?;
            tx.commit()?;
            return Ok((false, Outcome::Expired));
        }
        let outcome = if run.stop_requested {
            Outcome::Stopped
        } else if !publication_allowed() {
            Outcome::Failed
        } else {
            let staged = tx.savepoint()?;
            let digest = Sha256::digest(contents);
            staged.execute(
                "INSERT INTO task_checkpoints (source_execution, digest, contents, stopped_at)
                 VALUES (?1, ?2, ?3, unixepoch())",
                params![id, digest.as_slice(), contents],
            )?;
            let count = staged.execute(
                "INSERT INTO director_checkpoint_restrictions
                 SELECT execution, program, cell FROM execution_cell_restrictions WHERE execution = ?1",
                [id],
            )?;
            if count == 0 {
                return Err("managed checkpoint has no restrictions".into());
            }
            if publication_allowed() && record_publication(&staged, id, Outcome::Stopped)? {
                staged.commit()?;
                tx.commit()?;
                return Ok((true, Outcome::Stopped));
            }
            staged.finish()?;
            if deadline_passed(&tx, run.effective_expires_at)? {
                record_expiration(&tx, id)?;
                tx.commit()?;
                return Ok((false, Outcome::Expired));
            }
            Outcome::Failed
        };
        tx.execute(
            "UPDATE director_execution_runs SET outcome = ?2, finished_at = unixepoch()
             WHERE execution = ?1",
            params![id, outcome.name()],
        )?;
        tx.commit()?;
        Ok((false, outcome))
    }

    pub(crate) fn director_checkpoint_restrictions(
        &self,
        source: i64,
    ) -> Result<Vec<Scope<String>>> {
        let mut statement = self.0.prepare(
            "SELECT program, cell FROM director_checkpoint_restrictions
             WHERE source_execution = ?1 ORDER BY program, cell",
        )?;
        let scopes = statement
            .query_map([source], |row| {
                Ok(Scope {
                    program: row.get(0)?,
                    cell: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if scopes.is_empty() {
            return Err("managed checkpoint is unavailable".into());
        }
        Ok(scopes)
    }

    pub(crate) fn require_checkpoint_program(&self, source: i64, program: &str) -> Result<()> {
        let permitted = self.0.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM task_checkpoints AS checkpoint
                JOIN director_execution_runs AS run ON run.execution = checkpoint.source_execution
                JOIN execution_cells AS scope ON scope.execution = run.execution
                WHERE checkpoint.source_execution = ?1 AND scope.program = ?2
                  AND checkpoint.stopped_at IS NOT NULL AND run.outcome = 'stopped'
                  AND EXISTS(SELECT 1 FROM director_checkpoint_restrictions WHERE source_execution = ?1)
                  AND NOT EXISTS(SELECT 1 FROM director_checkpoint_restrictions
                                 WHERE source_execution = ?1 AND program <> ?2)
                  AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)
                  AND NOT EXISTS(SELECT 1 FROM checkpoint_approvals WHERE source_execution = ?1)
            )",
            params![source, program],
            |row| row.get::<_, bool>(0),
        )?;
        if !permitted {
            return Err("checkpoint is unavailable for the selected Program".into());
        }
        Ok(())
    }

    pub(crate) fn approve_director_checkpoint(
        &mut self,
        source: i64,
        digest: &[u8; 32],
        review: &[u8; 32],
        check_session: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT INTO checkpoint_approvals (source_execution, digest)
             SELECT source_execution, digest FROM task_checkpoints
             WHERE source_execution = ?1 AND digest = ?2 AND stopped_at IS NOT NULL
               AND EXISTS(SELECT 1 FROM director_checkpoint_restrictions WHERE source_execution = ?1)
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)",
            params![source, digest.as_slice()],
        )?;
        if inserted != 1 {
            return Err("exact managed checkpoint approval denied".into());
        }
        tx.execute(
            "INSERT INTO director_checkpoint_reviews VALUES (?1, ?2)",
            params![source, review.as_slice()],
        )?;
        check_session()?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn require_director_checkpoint_review(
        &self,
        source: i64,
        digest: &[u8; 32],
        review: &[u8; 32],
    ) -> Result<()> {
        self.require_checkpoint_approval(source, digest)?;
        let exact: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_checkpoint_reviews WHERE source_execution = ?1 AND review_digest = ?2)",
            params![source, review.as_slice()], |row| row.get(0),
        )?;
        if !exact {
            return Err(
                "managed checkpoint review differs from the current recovery destination".into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use area51::capsule::{SourceFile, SourceRevision};

    use super::*;
    use crate::{
        ledger::{AssignmentGrants, source_bundle::approved_bundle},
        responses::{ManagedInferenceReview, SubscriptionApproval},
    };

    const CONTENTS: &str = "pub fn partial_work() -> u8 { 17 }\n";
    const CLAMP: Scope<&str> = Scope {
        program: "Synthetic",
        cell: "Clamp",
    };
    const INVERT: Scope<&str> = Scope {
        program: "Synthetic",
        cell: "Invert",
    };

    fn capsule(assignment: u32) -> Result<TaskCapsule> {
        Ok(TaskCapsule::new(
            assignment,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "Synthetic checkpoint work",
        )?)
    }

    fn fixture(path: &std::path::Path) -> Result<Ledger> {
        let mut ledger = Ledger::create_or_open(path)?;
        ledger.create_program(CLAMP.program)?;
        ledger.create_cell(CLAMP.program, CLAMP.cell)?;
        ledger.create_cell(INVERT.program, INVERT.cell)?;
        Ok(ledger)
    }

    fn start(ledger: &mut Ledger, capsule: &TaskCapsule, scratch: &str) -> Result<i64> {
        let run = ledger.begin_director_execution(capsule, CLAMP, 100, scratch, None)?;
        ledger.acknowledge(run)?;
        Ok(run)
    }

    #[test]
    fn checkpoint_browser_scope_and_expired_approval_keep_the_ledger_closed() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().canonicalize()?.join("state");
        let mut ledger = fixture(&path)?;
        ledger.create_program("Unrelated")?;
        let task = capsule(44)?;
        ledger.approve_director_assignment(&task, CLAMP, &[1; 32], Default::default())?;
        let source = start(&mut ledger, &task, "a51-revw0044")?;
        assert!(
            ledger
                .require_checkpoint_program(source, CLAMP.program)
                .is_err()
        );
        assert!(
            ledger
                .seal_director_checkpoint(source, &task, CONTENTS.as_bytes(), || true)?
                .0
        );
        ledger.require_checkpoint_program(source, CLAMP.program)?;
        assert!(
            ledger
                .require_checkpoint_program(source, "Unrelated")
                .is_err()
        );
        assert!(
            ledger
                .require_checkpoint_program(source + 1, CLAMP.program)
                .is_err()
        );
        let digest = ledger.director_checkpoint(source)?.digest;
        let review = [7; 32];
        let rejected = ledger
            .approve_director_checkpoint(source, &digest, &review, || {
                Err("checkpoint browser session expired".into())
            })
            .unwrap_err();
        assert_eq!(rejected.to_string(), "checkpoint browser session expired");
        ledger.require_checkpoint_program(source, CLAMP.program)?;
        assert!(
            ledger
                .require_director_checkpoint_review(source, &digest, &review)
                .is_err()
        );
        ledger.approve_director_checkpoint(source, &digest, &review, || Ok(()))?;
        ledger.require_director_checkpoint_review(source, &digest, &review)?;
        assert!(
            ledger
                .require_checkpoint_program(source, CLAMP.program)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn seal_checkpoint_requires_the_exact_capsule_and_current_execution() -> Result<()> {
        use crate::ledger::assignment::Outcome;

        let temporary = tempfile::tempdir()?;
        let mut ledger = fixture(&temporary.path().canonicalize()?.join("state"))?;
        let task = capsule(45)?;
        let changed =
            TaskCapsule::new(task.assignment(), task.grant(), "Different checkpoint work")?;
        ledger.approve_director_assignment(&task, CLAMP, &[1; 32], Default::default())?;
        let source = start(&mut ledger, &task, "a51-seal0045")?;

        assert!(
            ledger
                .seal_director_checkpoint(source, &changed, CONTENTS.as_bytes(), || {
                    panic!("a different capsule must not reach publication");
                })
                .is_err()
        );
        ledger.revoke_execution_tree(source)?;
        let (sealed, outcome) =
            ledger.seal_director_checkpoint(source, &task, CONTENTS.as_bytes(), || {
                panic!("a revoked execution must not reach publication");
            })?;
        assert!(!sealed);
        assert_eq!(outcome.name(), Outcome::Stopped.name());
        let persisted: bool = ledger.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM task_checkpoints WHERE source_execution = ?1)",
            [source],
            |row| row.get(0),
        )?;
        assert!(!persisted);
        Ok(())
    }

    #[test]
    fn interrupted_managed_checkpoint_stays_spent_after_reopen_and_recovery() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().canonicalize()?.join("state");
        let mut ledger = fixture(&path)?;
        let task = capsule(51)?;
        ledger.approve_director_assignment(&task, CLAMP, &[1; 32], Default::default())?;
        let origin = start(&mut ledger, &task, "a51-ckorigin")?;
        assert!(
            ledger
                .seal_director_checkpoint(origin, &task, CONTENTS.as_bytes(), || true)?
                .0
        );
        let digest = ledger.director_checkpoint(origin)?.digest;
        let review = [9; 32];
        ledger.approve_director_checkpoint(origin, &digest, &review, || Ok(()))?;
        let scratch = "a51-ckaband1";
        let interrupted = ledger.begin_director_execution(&task, CLAMP, 100, scratch, None)?;
        assert!(
            ledger
                .begin_bound_checkpoint_resume(origin, interrupted, &digest, Some(&[8; 32]))
                .is_err()
        );
        ledger.begin_bound_checkpoint_resume(origin, interrupted, &digest, Some(&review))?;
        drop(ledger);

        // The Director lost the guest receipt. Reopening and reconciling the
        // abandoned run cannot prove that the checkpoint bytes were not sent.
        let mut ledger = Ledger::open_for_launch(&path)?;
        assert_eq!(
            ledger.reconcile_abandoned_execution(scratch, Some(CLAMP.program))?,
            Some(interrupted)
        );
        assert_eq!(
            ledger.reconcile_abandoned_execution(scratch, Some(CLAMP.program))?,
            None
        );
        assert!(ledger.acknowledge_checkpoint_resume(interrupted).is_err());
        assert!(
            ledger
                .require_director_checkpoint_review(origin, &digest, &review)
                .is_err()
        );
        let retry = ledger.begin_director_execution(&task, CLAMP, 100, "a51-ckretry1", None)?;
        assert!(
            ledger
                .begin_bound_checkpoint_resume(origin, retry, &digest, Some(&review))
                .is_err()
        );
        assert!(ledger.artifact(interrupted).is_err());
        assert!(ledger.artifact(retry).is_err());
        let attempts = ledger.0.query_row(
            "SELECT recipient_execution, acknowledged_at FROM checkpoint_resumes
                 WHERE source_execution = ?1",
            [origin],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
        )?;
        assert_eq!(attempts, (interrupted, None));
        assert_eq!(
            ledger.director_checkpoint(origin)?.contents,
            CONTENTS.as_bytes()
        );
        Ok(())
    }

    #[test]
    fn staged_checkpoint_needs_fresh_worker_and_provider_review_and_keeps_its_receipt() -> Result<()>
    {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let mut ledger = fixture(&path)?;
        let [producer, recipient, unreviewed] = [capsule(1)?, capsule(2)?, capsule(3)?];
        ledger.approve_director_assignment(
            &producer,
            CLAMP,
            &[1; 32],
            AssignmentGrants::default(),
        )?;
        ledger.approve_director_assignment(
            &unreviewed,
            CLAMP,
            &[3; 32],
            AssignmentGrants::default(),
        )?;
        for (scratch, allow_first, expected_checks) in
            [("a51-clock001", false, 1), ("a51-clock002", true, 2)]
        {
            let denied = start(&mut ledger, &producer, scratch)?;
            let checks = std::cell::Cell::new(0);
            let result =
                ledger.seal_director_checkpoint(denied, &producer, CONTENTS.as_bytes(), || {
                    let count = checks.get();
                    checks.set(count + 1);
                    count == 0 && allow_first
                })?;
            assert!(result == (false, super::super::assignment::Outcome::Failed));
            assert_eq!(checks.get(), expected_checks);
            assert!(ledger.stage_checkpoint_handoff(denied).is_err());
            assert!(
                ledger
                    .director_checkpoint_restrictions(denied)
                    .is_err_and(|error| error.to_string() == "managed checkpoint is unavailable")
            );
        }
        let origin = start(&mut ledger, &producer, "a51-handoff1")?;
        assert!(ledger.stage_checkpoint_handoff(origin).is_err());
        assert!(
            ledger
                .seal_director_checkpoint(origin, &producer, CONTENTS.as_bytes(), || true)?
                .0
        );
        let (_, source) = ledger.stage_checkpoint_handoff(origin)?;
        let (_, again) = ledger.stage_checkpoint_handoff(origin)?;
        assert!(source == again);
        assert_eq!(source.checkpoint_origin, Some(origin));
        let suffix = source
            .target
            .name()
            .strip_prefix("checkpoint-")
            .and_then(|name| name.strip_suffix(".rs"))
            .ok_or("handoff has no opaque named source identifier")?;
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let mut worker_payload = Vec::new();
        source_bundle::write(
            &mut worker_payload,
            &super::super::source_bundle::entries(std::slice::from_ref(&source)),
        )?;
        let mut expected_worker_payload = Vec::new();
        source_bundle::write(
            &mut expected_worker_payload,
            &[(&source.target, CONTENTS.as_bytes())],
        )?;
        assert_eq!(worker_payload, expected_worker_payload);
        assert_eq!(source.body, CONTENTS);
        assert_eq!(source.digest, <[u8; 32]>::from(Sha256::digest(CONTENTS)));
        let targets = std::slice::from_ref(&source.target);
        assert!(ledger.reviewable_source_bundle(INVERT, targets).is_err());
        assert!(
            ledger
                .reviewable_source_bundle(
                    CLAMP,
                    &[NamedSourceRevision::new(source.target.name(), 2)?]
                )
                .is_err()
        );
        let bundle = ledger.reviewable_source_bundle(CLAMP, targets)?;
        assert!(approved_bundle(&ledger.0, producer.assignment())?.is_empty());
        let unreviewed_run = start(&mut ledger, &unreviewed, "a51-handoff2")?;
        assert!(
            ledger
                .reserve_source_bundle(unreviewed_run, &bundle)
                .is_err()
        );
        assert!(ledger.source_bundle_disclosures(unreviewed_run)?.is_empty());
        let digest = [2; 32];
        ledger.approve_director_assignment(
            &recipient,
            CLAMP,
            &digest,
            AssignmentGrants {
                source_bundle: &bundle,
                ..AssignmentGrants::default()
            },
        )?;
        let run = start(&mut ledger, &recipient, "a51-handoff3")?;
        ledger.reserve_source_bundle(run, &bundle)?;
        ledger.acknowledge_source_bundle(run, 1)?;
        let approval = SubscriptionApproval::new(
            &recipient,
            "synthetic account",
            "fixture",
            "https://127.0.0.1:1234/v1/responses",
            2,
            42,
        )?
        .with_managed_review(ManagedInferenceReview {
            director: [0; 16],
            assignment_review: digest,
            package_manifest: [2; 32],
            policy: 1,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: bundle.clone(),
            search_named_source: false,
        });
        assert!(
            Ledger::open_for_launch(&path)?
                .bind_inference(run, approval.clone())
                .is_err()
        );
        let exact_recipient_review = approval.review()?;
        assert!(
            exact_recipient_review.contains(&format!("  Origin checkpoint execution {origin}\n"))
        );
        ledger.approve_inference(&recipient, &approval, exact_recipient_review.as_bytes())?;
        let mut journal = Ledger::open_for_launch(&path)?.bind_inference(run, approval)?;
        let request = journal.begin_named_source_request(
            b"serialized request",
            &source.target,
            CONTENTS.as_bytes(),
        )?;
        journal.confirm(request, 1, 1)?;
        let pending = journal.begin_named_source_request(
            b"pending request with the same approved checkpoint content",
            &source.target,
            CONTENTS.as_bytes(),
        )?;
        journal.require_current()?;
        let before = ledger.inference_usage(run)?;
        assert_eq!(before.completed_requests, 1);
        assert_eq!(before.unconfirmed_requests, 1);
        ledger.revoke_execution_tree(origin)?;
        // The destination remains active. The previously reserved request
        // must still be denied at dispatch because its source is no longer valid.
        ledger.require_active_execution(run)?;
        assert!(journal.require_current().is_err_and(|error| {
            error
                .to_string()
                .contains("sealed checkpoint is unavailable for a same-Cell handoff")
        }));
        assert!(ledger.stage_checkpoint_handoff(origin).is_err());
        assert!(ledger.reviewable_source_bundle(CLAMP, targets).is_err());
        let fresh = start(&mut ledger, &recipient, "a51-handoff4")?;
        assert!(ledger.reserve_source_bundle(fresh, &bundle).is_err());
        assert!(ledger.source_bundle_disclosures(fresh)?.is_empty());
        assert!(
            journal
                .begin_request(b"continued HTTPS request with prior tool content")
                .is_err()
        );
        assert_eq!(ledger.inference_usage(run)?, before);
        assert!(
            ledger
                .0
                .execute("DELETE FROM named_source_checkpoint_origins", [])
                .is_err()
        );
        drop(journal);
        drop(ledger);
        let reopened = Ledger::open_read_only(&path)?;
        let history = reopened.source_bundle_disclosures(run)?;
        assert!(history == vec![(source, true)]);
        assert_eq!(reopened.inference_usage(run)?, before);
        let held_and_linked: (i64, bool) = reopened.0.query_row(
            "SELECT hold.allowance, EXISTS(
                 SELECT 1 FROM inference_named_source_disclosures WHERE request = hold.request
             ) FROM inference_token_holds AS hold WHERE hold.request = ?1",
            [pending],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(held_and_linked, (40, true));
        Ok(())
    }

    #[test]
    fn checkpoint_handoff_blocks_cross_cell_exposure_from_another_attempt() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let mut ledger = fixture(&temporary.path().join("state"))?;
        let [producer, donor] = [capsule(1)?, capsule(2)?];
        ledger.approve_director_assignment(
            &producer,
            CLAMP,
            &[1; 32],
            AssignmentGrants::default(),
        )?;
        ledger.approve_director_assignment(
            &donor,
            INVERT,
            &[2; 32],
            AssignmentGrants::default(),
        )?;
        ledger.approve_lineage_limit(producer.assignment(), 2)?;
        let origin = start(&mut ledger, &producer, "a51-handoff1")?;
        assert!(
            ledger
                .seal_director_checkpoint(origin, &producer, CONTENTS.as_bytes(), || true)?
                .0
        );
        assert_eq!(ledger.director_checkpoint_restrictions(origin)?.len(), 1);
        let (_, source) = ledger.stage_checkpoint_handoff(origin)?;

        let donor_run =
            ledger.begin_director_execution(&donor, INVERT, 101, "a51-handoff2", None)?;
        ledger.acknowledge(donor_run)?;
        let payload = b"Synthetic reviewed feedback";
        ledger.finish_director_execution(donor_run, &donor, Some(payload), None)?;
        ledger.approve_release(donor.assignment(), payload, producer.assignment(), payload)?;
        // Seed the reviewed approval so the normal managed broker can record the delivery.
        ledger.0.execute(
            "INSERT INTO director_release_reviews VALUES (?1, ?2, 'synthetic handoff test', ?3, ?4)",
            params![
                ledger.0.last_insert_rowid(),
                donor_run,
                crate::conformance::POLICY,
                [5_u8; 32].as_slice(),
            ],
        )?;
        let retry = start(&mut ledger, &producer, "a51-handoff3")?;
        let release = ledger.request_release(donor_run, retry)?;
        assert!(ledger.take_release(release, retry)?.is_some());
        assert!(ledger.stage_checkpoint_handoff(origin).is_err());
        assert!(
            ledger
                .reviewable_source_bundle(CLAMP, &[source.target])
                .is_err()
        );
        assert_eq!(ledger.director_checkpoint_restrictions(origin)?.len(), 1);
        Ok(())
    }
}
