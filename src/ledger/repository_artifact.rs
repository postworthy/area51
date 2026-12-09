//! Terminal settlement and exact artifact reads for repository Assignments.

use area51::repository_capsule::RepositoryCapsule;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::{
    DIRECTOR_APPLICATION_ID, Ledger, Scope,
    assignment::{Outcome, deadline_passed, load_execution, record_expiration, record_publication},
    pragma, store_artifact_bytes,
};
use crate::Result;

pub(crate) struct RepositoryArtifact {
    pub(crate) execution: i64,
    pub(crate) capsule: RepositoryCapsule,
    pub(crate) digest: [u8; 32],
    pub(crate) contents: Vec<u8>,
    pub(crate) restrictions: Vec<Scope<String>>,
}

impl Ledger {
    // The supervisor provides only the exact completed guest output after
    // reaping. An abnormal reap must pass no output or deny publication.
    pub(crate) fn settle_repository_execution(
        &mut self,
        execution: i64,
        approved: &RepositoryCapsule,
        contents: Option<&[u8]>,
        publication_allowed: impl Fn() -> bool,
    ) -> Result<Outcome> {
        approved.require_single_output()?;
        let mut tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_live_catalog(&tx)?;
        let run = load_execution(&tx, execution)?;
        let (capsule, scope) = repository_run_binding(&tx, execution, run.assignment)?;
        if run.outcome.is_some() || &capsule != approved {
            return Err("repository execution differs from the exact pending approval".into());
        }

        let outcome = if run.stop_requested {
            Outcome::Stopped
        } else if deadline_passed(&tx, run.effective_expires_at)? {
            Outcome::Expired
        } else if let Some(bytes) = contents
            && valid_replacement(&capsule, bytes)
            && run.acknowledged
            && super::repository::repository_publication_allowed(&tx, run.assignment)?
            && super::repository_implementation::publication_allowed(
                &tx,
                run.assignment,
                execution,
                bytes,
            )
            .unwrap_or(false)
            && super::repository_evidence::publication_allowed(&tx, execution, &scope, bytes)
                .unwrap_or(false)
            && exact_source_receipts(&tx, execution, &capsule, &scope)?
            && publication_allowed()
        {
            let staged = tx.savepoint()?;
            let publication = store_artifact_bytes(&staged, execution, bytes);
            let still_allowed = publication_allowed()
                && super::repository_evidence::publication_allowed(
                    &staged, execution, &scope, bytes,
                )
                .unwrap_or(false);
            if deadline_passed(&staged, run.effective_expires_at)? {
                staged.finish()?;
                Outcome::Expired
            } else if !still_allowed {
                staged.finish()?;
                Outcome::Failed
            } else {
                publication?;
                if record_publication(&staged, execution, Outcome::Completed)? {
                    staged.commit()?;
                    Outcome::Completed
                } else if deadline_passed(&staged, run.effective_expires_at)? {
                    staged.finish()?;
                    Outcome::Expired
                } else {
                    return Err("repository execution could not record completion".into());
                }
            }
        } else {
            Outcome::Failed
        };

        if outcome == Outcome::Expired {
            record_expiration(&tx, execution)?;
        } else if outcome != Outcome::Completed && !finish_run(&tx, execution, outcome)? {
            return Err("repository execution could not record its terminal outcome".into());
        }
        tx.commit()?;
        Ok(outcome)
    }

    pub(crate) fn repository_artifact(&self, execution: i64) -> Result<RepositoryArtifact> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let artifact = read_repository_artifact(&tx, execution)?;
        tx.commit()?;
        Ok(artifact)
    }
}

pub(super) fn read_repository_artifact(
    connection: &Connection,
    execution: i64,
) -> Result<RepositoryArtifact> {
    require_live_catalog(connection)?;
    read_recorded_repository_artifact(connection, execution)
}

// A caller must check the catalog purpose and identity before reading.
pub(super) fn read_recorded_repository_artifact(
    connection: &Connection,
    execution: i64,
) -> Result<RepositoryArtifact> {
    let run = load_execution(connection, execution)?;
    let (capsule, scope) = repository_run_binding(connection, execution, run.assignment)?;
    capsule.require_single_output()?;
    if run.outcome.as_deref() != Some("completed")
        || run.stop_requested
        || !run.acknowledged
        || !exact_source_receipts(connection, execution, &capsule, &scope)?
    {
        return Err("exact completed repository artifact is unavailable".into());
    }

    let (digest, contents) = connection
        .query_row(
            "SELECT artifact.digest, object.contents FROM completed_artifacts AS artifact
             JOIN artifact_objects AS object USING (digest)
             WHERE artifact.execution = ?1 AND length(object.contents) BETWEEN 1 AND ?2",
            params![execution, capsule.output().max_bytes() as i64],
            |row| Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?
        .ok_or("exact completed repository artifact is unavailable")?;
    if <[u8; 32]>::from(Sha256::digest(&contents)) != digest
        || !valid_replacement(&capsule, &contents)
    {
        return Err("stored repository artifact failed integrity verification".into());
    }
    let restrictions = connection
        .prepare(
            "SELECT program, cell FROM artifact_cell_restrictions
             WHERE execution = ?1 ORDER BY program, cell",
        )?
        .query_map([execution], |row| {
            Ok(Scope {
                program: row.get(0)?,
                cell: row.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !restrictions.contains(&scope) {
        return Err("stored repository artifact is missing its exact Cell restriction".into());
    }
    Ok(RepositoryArtifact {
        execution,
        capsule,
        digest,
        contents,
        restrictions,
    })
}

fn require_live_catalog(connection: &Connection) -> Result<()> {
    if pragma(connection, "application_id")? != DIRECTOR_APPLICATION_ID {
        return Err("repository artifact requires a Director-owned ledger".into());
    }
    Ok(())
}

pub(super) fn finish_run(
    connection: &Connection,
    execution: i64,
    outcome: Outcome,
) -> Result<bool> {
    Ok(connection.execute(
        "UPDATE director_execution_runs SET outcome = ?2, finished_at = unixepoch()
         WHERE execution = ?1 AND outcome IS NULL",
        params![execution, outcome.name()],
    )? == 1)
}

pub(super) fn repository_run_binding(
    connection: &Connection,
    execution: i64,
    assignment: u32,
) -> Result<(RepositoryCapsule, Scope<String>)> {
    let (encoded, scope) = connection
        .query_row(
            "SELECT approval.capsule, placement.program, placement.cell
             FROM director_execution_runs AS run
             JOIN executions AS e ON e.id = run.execution
             JOIN approvals AS approval ON approval.assignment = e.assignment
             JOIN repository_assignment_approvals AS review ON review.assignment = e.assignment
             JOIN director_ledger_origin AS origin ON origin.singleton = 1
                 AND origin.director = review.director
             JOIN assignment_cells AS approved_cell ON approved_cell.assignment = e.assignment
             JOIN execution_cells AS placement ON placement.execution = e.id
                 AND placement.program = approved_cell.program
                 AND placement.cell = approved_cell.cell
             WHERE run.execution = ?1 AND e.assignment = ?2
               AND review.expires_at IS run.effective_expires_at
               AND length(approval.capsule) BETWEEN 1 AND ?3",
            params![
                execution,
                assignment,
                RepositoryCapsule::MAX_ENCODED_BYTES as i64
            ],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    Scope {
                        program: row.get(1)?,
                        cell: row.get(2)?,
                    },
                ))
            },
        )
        .optional()?
        .ok_or("repository run has no exact approved capsule and placement")?;
    let capsule = RepositoryCapsule::from_bytes(&encoded)?;
    if capsule.assignment() != assignment || capsule.encode()? != encoded {
        return Err("repository run capsule differs from its exact immutable approval".into());
    }
    Ok((capsule, scope))
}

pub(super) fn exact_source_receipts(
    connection: &Connection,
    execution: i64,
    capsule: &RepositoryCapsule,
    scope: &Scope<String>,
) -> Result<bool> {
    let mut query = connection.prepare(
        "SELECT program, cell, path, name, revision, digest,
                acknowledged_at IS NOT NULL AND acknowledged_at >= attempted_at
         FROM repository_source_disclosures WHERE execution = ?1 ORDER BY path",
    )?;
    let mut rows = query.query([execution])?;
    for input in capsule.inputs() {
        let Some(row) = rows.next()? else {
            return Ok(false);
        };
        if row.get_ref(0)?.as_str()? != scope.program.as_str()
            || row.get_ref(1)?.as_str()? != scope.cell.as_str()
            || row.get_ref(2)?.as_str()? != input.path().as_str()
            || row.get_ref(3)?.as_str()? != input.source().name()
            || row.get::<_, u32>(4)? != input.source().revision()
            || row.get_ref(5)?.as_blob()? != input.sha256()
            || !row.get::<_, bool>(6)?
        {
            return Ok(false);
        }
    }
    Ok(rows.next()?.is_none())
}

fn valid_replacement(capsule: &RepositoryCapsule, contents: &[u8]) -> bool {
    (1..=capsule.output().max_bytes()).contains(&contents.len())
        && !contents.contains(&0)
        && std::str::from_utf8(contents).is_ok()
        && &<[u8; 32]>::from(Sha256::digest(contents)) != capsule.output().base_sha256()
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use area51::{
        repository_capsule::{RepositoryInput, RepositoryOutput, RepositoryPath},
        source_bundle::NamedSourceRevision,
    };

    use super::*;
    use crate::scratch::ScratchRoot;

    const RULES: Scope = Scope {
        program: "Artifact review",
        cell: "Rules",
    };
    const BASE: &str = "fn rules() {}\n";
    const REPLACEMENT: &[u8] = b"pub fn rules() {}\n";

    fn fixture() -> Result<(tempfile::TempDir, Ledger, [u8; 16])> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        crate::director::report(Some(&state), true)?;
        let director = crate::director::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program(RULES.program)?;
        ledger.create_cell(RULES.program, RULES.cell)?;
        ledger.publish_named_source(RULES, &NamedSourceRevision::new("rules.rs", 1)?, BASE)?;
        Ok((root, ledger, director))
    }

    fn capsule(brief: &str) -> Result<RepositoryCapsule> {
        let path = RepositoryPath::new("src/rules.rs")?;
        let digest: [u8; 32] = Sha256::digest(BASE).into();
        Ok(RepositoryCapsule::new(
            17,
            RepositoryOutput::new(path.clone(), 2, digest)?,
            vec![RepositoryInput::new(
                path,
                NamedSourceRevision::new("rules.rs", 1)?,
                digest,
            )],
            brief,
        )?)
    }

    #[test]
    fn repository_artifact_settlement_binds_exact_completed_output() -> Result<()> {
        let (root, mut ledger, director) = fixture()?;
        let exact = capsule("Review the output Rules revision.")?;
        let crossed = capsule("Different review with the same path and Assignment.")?;
        ledger.approve_repository_assignment(director, RULES, &exact, &[6; 32], None)?;
        let approved = ledger.approved_repository_assignment(director, exact.assignment())?;
        let scratch = ScratchRoot::open(&root.path().join("state"))?;
        let directory = scratch.create_for_program(RULES.program, false)?;
        let execution = ledger.begin_repository_execution(director, &approved, 123, &directory)?;
        ledger.acknowledge_repository_staging(director, execution, &approved)?;

        assert!(
            ledger
                .settle_repository_execution(execution, &crossed, Some(REPLACEMENT), || true)
                .is_err()
        );
        assert!(ledger.repository_artifact(execution).is_err());
        assert!(
            ledger.settle_repository_execution(execution, &exact, Some(REPLACEMENT), || true)?
                == Outcome::Completed
        );
        let artifact = ledger.repository_artifact(execution)?;
        assert_eq!(artifact.execution, execution);
        assert_eq!(artifact.capsule, exact);
        assert_eq!(
            artifact.digest,
            <[u8; 32]>::from(Sha256::digest(REPLACEMENT))
        );
        assert_eq!(artifact.contents, REPLACEMENT);
        assert_eq!(
            artifact.restrictions,
            [Scope {
                program: RULES.program.into(),
                cell: RULES.cell.into()
            }]
        );
        assert!(ledger.artifact(execution).is_err());
        assert!(
            ledger
                .settle_repository_execution(execution, &exact, Some(REPLACEMENT), || true)
                .is_err()
        );
        ledger.0.execute(
            "UPDATE artifact_objects SET contents = x'6e6f' WHERE digest = ?1",
            [artifact.digest],
        )?;
        assert!(ledger.repository_artifact(execution).is_err());
        Ok(())
    }

    #[test]
    fn enlarged_repository_artifact_settles_only_within_its_own_review() -> Result<()> {
        let (root, mut ledger, director) = fixture()?;
        let original = capsule("Exact output capacity")?;
        let output = original.output();
        let cap = area51::repository_capsule::DEFAULT_OUTPUT_BYTES;
        let exact = RepositoryCapsule::new(
            original.assignment(),
            RepositoryOutput::with_max_bytes(
                output.path().clone(),
                output.revision(),
                *output.base_sha256(),
                cap,
            )?,
            original.inputs().to_vec(),
            original.brief(),
        )?;
        ledger.approve_repository_assignment(director, RULES, &exact, &[6; 32], None)?;
        let approved = ledger.approved_repository_assignment(director, exact.assignment())?;
        let scratch = ScratchRoot::open(&root.path().join("state"))?;
        for size in [cap + 1, cap] {
            let directory = scratch.create_for_program(RULES.program, false)?;
            let execution =
                ledger.begin_repository_execution(director, &approved, 123, &directory)?;
            ledger.acknowledge_repository_staging(director, execution, &approved)?;
            let bytes = vec![b'x'; size];
            let outcome =
                ledger.settle_repository_execution(execution, &exact, Some(&bytes), || true)?;
            if size == cap {
                assert!(outcome == Outcome::Completed);
                assert_eq!(ledger.repository_artifact(execution)?.contents, bytes);
                assert!(ledger.artifact(execution).is_err());
            } else {
                assert!(outcome == Outcome::Failed);
                assert!(ledger.repository_artifact(execution).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn repository_artifact_settlement_denies_missing_receipts_failed_reap_and_revocation()
    -> Result<()> {
        let (root, mut ledger, director) = fixture()?;
        let exact = capsule("Review the output Rules revision.")?;
        ledger.approve_repository_assignment(director, RULES, &exact, &[6; 32], None)?;
        let approved = ledger.approved_repository_assignment(director, exact.assignment())?;
        let scratch = ScratchRoot::open(&root.path().join("state"))?;
        for attempt in 0..4 {
            let directory = scratch.create_for_program(RULES.program, false)?;
            let execution =
                ledger.begin_repository_execution(director, &approved, 123, &directory)?;
            if attempt != 0 {
                ledger.acknowledge_repository_staging(director, execution, &approved)?;
            }
            if attempt == 2 {
                ledger.request_director_stop(execution)?;
            }
            let decisions = Cell::new(0);
            let outcome = ledger.settle_repository_execution(
                execution,
                &exact,
                (attempt != 1).then_some(REPLACEMENT),
                || {
                    decisions.set(decisions.get() + 1);
                    attempt != 3 || decisions.get() == 1
                },
            )?;
            assert!(
                outcome
                    == if attempt == 2 {
                        Outcome::Stopped
                    } else {
                        Outcome::Failed
                    }
            );
            assert_eq!(decisions.get(), if attempt == 3 { 2 } else { 0 });
            assert!(ledger.repository_artifact(execution).is_err());
        }
        let objects: i64 =
            ledger
                .0
                .query_row("SELECT count(*) FROM artifact_objects", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(objects, 0);
        Ok(())
    }

    #[test]
    fn repository_artifact_settlement_expires_during_publication_authority_check() -> Result<()> {
        let (root, mut ledger, director) = fixture()?;
        let exact = capsule("Review the output Rules revision.")?;
        let cutoff: i64 = ledger
            .0
            .query_row("SELECT unixepoch() + 2", [], |row| row.get(0))?;
        ledger.approve_repository_assignment(director, RULES, &exact, &[6; 32], Some(cutoff))?;
        let approved = ledger.approved_repository_assignment(director, exact.assignment())?;
        let scratch = ScratchRoot::open(&root.path().join("state"))?;
        let directory = scratch.create_for_program(RULES.program, false)?;
        let execution = ledger.begin_repository_execution(director, &approved, 123, &directory)?;
        ledger.acknowledge_repository_staging(director, execution, &approved)?;
        let decisions = Cell::new(0);
        let outcome =
            ledger.settle_repository_execution(execution, &exact, Some(REPLACEMENT), || {
                decisions.set(decisions.get() + 1);
                if decisions.get() == 2 {
                    let remaining = (UNIX_EPOCH + Duration::from_secs(cutoff as u64))
                        .duration_since(SystemTime::now())
                        .unwrap_or_default();
                    std::thread::sleep(remaining + Duration::from_millis(10));
                }
                true
            })?;
        assert_eq!(decisions.get(), 2);
        assert!(outcome == Outcome::Expired);
        assert_eq!(
            ledger.director_execution(execution)?.outcome.as_deref(),
            Some("expired")
        );
        assert!(ledger.repository_artifact(execution).is_err());
        let objects: i64 =
            ledger
                .0
                .query_row("SELECT count(*) FROM artifact_objects", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(objects, 0);
        Ok(())
    }
}
