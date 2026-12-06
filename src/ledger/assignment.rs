//! Durable Director approvals for the installed synthetic native destination.

use area51::{
    agent::{ArchiveProposal, ComponentCheck},
    capsule::TaskCapsule,
    protocol::ArchiveRef,
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use sha2::Digest;

use crate::Result;

use super::{
    Ledger, ReviewedNamedSource, ReviewedSource, Scope, record_archive_proposal, revoke_tree,
    source_bundle::{approved_bundle, stage_bundle},
    source_input::{approved_source, stage_grant},
    stage_archive_grant, store_completed_artifact, verify_approval, verify_scope,
};

pub(super) const SCHEMA: &str = "
CREATE TABLE director_assignment_reviews (
    assignment INTEGER PRIMARY KEY REFERENCES assignment_cells(assignment),
    review_digest BLOB NOT NULL CHECK(length(review_digest) = 32)
) STRICT;
CREATE TRIGGER director_assignment_review_no_update BEFORE UPDATE ON director_assignment_reviews
    BEGIN SELECT RAISE(ABORT, 'Director assignment review is immutable'); END;
CREATE TRIGGER director_assignment_review_no_delete BEFORE DELETE ON director_assignment_reviews
    BEGIN SELECT RAISE(ABORT, 'Director assignment review is immutable'); END;
";

pub(super) const EXECUTION_SCHEMA: &str = "
CREATE TABLE director_execution_runs (
    execution INTEGER PRIMARY KEY REFERENCES executions(id),
    scratch TEXT NOT NULL UNIQUE CHECK(length(scratch) = 12),
    outcome TEXT CHECK(outcome IN ('completed', 'stopped', 'failed')),
    finished_at INTEGER,
    CHECK ((outcome IS NULL) = (finished_at IS NULL))
) STRICT;
";

pub(super) const ARCHIVE_PROPOSAL_GRANT_SCHEMA: &str = "
CREATE TABLE director_archive_proposal_grants (
    assignment INTEGER PRIMARY KEY REFERENCES director_assignment_reviews(assignment)
) STRICT;
CREATE TRIGGER director_archive_proposal_grant_no_update BEFORE UPDATE ON director_archive_proposal_grants
    BEGIN SELECT RAISE(ABORT, 'Director Archive proposal grant is immutable'); END;
CREATE TRIGGER director_archive_proposal_grant_no_delete BEFORE DELETE ON director_archive_proposal_grants
    BEGIN SELECT RAISE(ABORT, 'Director Archive proposal grant is immutable'); END;
";

pub(super) const RECOVERY_SCHEMA: &str = "
CREATE TABLE director_execution_recoveries (
    execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    recovered_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER director_recovery_no_update BEFORE UPDATE ON director_execution_recoveries
    BEGIN SELECT RAISE(ABORT, 'managed recovery record is immutable'); END;
CREATE TRIGGER director_recovery_no_delete BEFORE DELETE ON director_execution_recoveries
    BEGIN SELECT RAISE(ABORT, 'managed recovery record is immutable'); END;
";

pub(super) const EXPIRY_SCHEMA: &str = "
ALTER TABLE director_assignment_reviews ADD COLUMN expires_at INTEGER CHECK(expires_at > 0);
ALTER TABLE director_execution_runs ADD COLUMN effective_expires_at INTEGER CHECK(effective_expires_at > 0);
ALTER TABLE director_execution_runs ADD COLUMN expired_at INTEGER
    CHECK(expired_at IS NULL OR (outcome = 'failed' AND expired_at = finished_at
        AND effective_expires_at > 0 AND expired_at >= effective_expires_at));
CREATE TRIGGER director_execution_expiry_no_update
    BEFORE UPDATE OF effective_expires_at ON director_execution_runs
    BEGIN SELECT RAISE(ABORT, 'managed execution deadline is immutable'); END;
CREATE TRIGGER director_execution_expired_no_update
    BEFORE UPDATE OF expired_at ON director_execution_runs WHEN OLD.expired_at IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'managed expiration outcome is immutable'); END;
";

pub(crate) const ASSIGNMENT_EXPIRED: &str = "managed Assignment authority expired";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Completed,
    Stopped,
    Failed,
    Expired,
}

impl Outcome {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Stopped => "stopped",
            Self::Failed | Self::Expired => "failed",
        }
    }
}

pub(crate) struct DirectorExecution {
    pub(crate) assignment: u32,
    pub(crate) scratch: String,
    pub(crate) acknowledged: bool,
    pub(crate) stop_requested: bool,
    pub(crate) outcome: Option<String>,
    pub(crate) effective_expires_at: Option<i64>,
}

pub(crate) struct ReviewedAssignment {
    pub(crate) capsule: TaskCapsule,
    pub(crate) scope: Scope<String>,
    pub(crate) review_digest: [u8; 32],
    pub(crate) archive: Option<ArchiveRef>,
    pub(crate) archive_proposal: bool,
    pub(crate) source_input: Option<ReviewedSource>,
    pub(crate) source_bundle: Vec<ReviewedNamedSource>,
    pub(crate) expires_at: Option<i64>,
    pub(crate) replace_output: bool,
    pub(crate) component_check: Option<ComponentCheck>,
}

impl ReviewedAssignment {
    pub(crate) fn has_source_inputs(&self) -> bool {
        self.source_input.is_some() || !self.source_bundle.is_empty()
    }
}

#[derive(Default)]
pub(crate) struct AssignmentGrants<'a> {
    pub(crate) archive: Option<&'a ReviewedArchive>,
    pub(crate) archive_proposal: bool,
    pub(crate) source_input: Option<&'a ReviewedSource>,
    pub(crate) source_bundle: &'a [ReviewedNamedSource],
    pub(crate) expires_at: Option<i64>,
    pub(crate) replace_output: bool,
    pub(crate) component_check: Option<ComponentCheck>,
}

pub(super) const COMPONENT_SCHEMA: &str = "
ALTER TABLE director_assignment_reviews ADD COLUMN component_check INTEGER NOT NULL
    DEFAULT 0 CHECK(component_check IN (0, 1));
CREATE TABLE director_component_passes (
    execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    source_digest BLOB NOT NULL CHECK(length(source_digest) = 32)
) STRICT;
CREATE TRIGGER director_component_pass_no_update BEFORE UPDATE ON director_component_passes
    BEGIN SELECT RAISE(ABORT, 'component pass is immutable'); END;
CREATE TRIGGER director_component_pass_no_delete BEFORE DELETE ON director_component_passes
    BEGIN SELECT RAISE(ABORT, 'component pass is immutable'); END;";

pub(super) const COMPONENT_PRESET_SCHEMA: &str = "
ALTER TABLE director_assignment_reviews ADD COLUMN component_preset TEXT
    CHECK(component_preset IS NULL OR
          (component_check = 1 AND component_preset = 'rustc-typecheck-v1'));";

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReviewedArchive {
    pub(crate) reference: ArchiveRef,
    pub(crate) title: String,
    pub(crate) markdown: String,
}

impl Ledger {
    pub(crate) fn require_assignment_current(&self, assignment: u32) -> Result<()> {
        require_deadline(&self.0, assignment_deadline(&self.0, assignment)?)
    }

    pub(crate) fn reviewed_launch_cutoff(
        &self,
        assignment: u32,
        parent: Option<i64>,
    ) -> Result<Option<i64>> {
        let own = self.0.query_row(
            "SELECT expires_at FROM director_assignment_reviews WHERE assignment = ?1
             UNION ALL
             SELECT expires_at FROM repository_assignment_approvals WHERE assignment = ?1",
            [assignment],
            |row| row.get(0),
        )?;
        let inherited = if let Some(parent) = parent {
            self.require_active_execution(parent)?;
            self.director_execution(parent)?.effective_expires_at
        } else {
            None
        };
        let cutoff = earliest_deadline(own, inherited);
        require_deadline(&self.0, cutoff)?;
        Ok(cutoff)
    }

    pub(crate) fn begin_director_execution(
        &mut self,
        capsule: &TaskCapsule,
        scope: Scope<&str>,
        peer_pid: u32,
        scratch: &str,
        parent: Option<i64>,
    ) -> Result<i64> {
        self.begin_execution(capsule, scope, peer_pid, parent, Some(scratch))
    }

    pub(crate) fn director_execution(&self, id: i64) -> Result<DirectorExecution> {
        load_execution(&self.0, id)
    }

    pub(crate) fn managed_scratch_program(&self, scratch: &str) -> Result<Option<String>> {
        Ok(self
            .0
            .query_row(
                "SELECT placement.program FROM director_execution_runs AS run
             JOIN execution_cells AS placement USING(execution) WHERE run.scratch = ?1",
                [scratch],
                |row| row.get(0),
            )
            .optional()?)
    }

    // Called while recovery holds the exact abandoned lease and the scratch-root lock.
    pub(crate) fn reconcile_abandoned_execution(
        &self,
        scratch: &str,
        marker_program: Option<&str>,
    ) -> Result<Option<i64>> {
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let binding: Option<(i64, Option<String>, String)> = tx.query_row(
            "SELECT run.execution, run.outcome, placement.program FROM director_execution_runs AS run
             JOIN execution_cells AS placement USING(execution) WHERE run.scratch = ?1",
            [scratch],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        let Some((execution, outcome, program)) = binding else {
            return Ok(None);
        };
        if marker_program.is_some_and(|marker| marker != program) {
            return Err("abandoned scratch Program differs from the recorded execution".into());
        }
        if outcome.is_some() {
            return Ok(None);
        }
        revoke_tree(&tx, execution)?;
        tx.execute(
            "UPDATE director_execution_runs SET outcome = 'failed', finished_at = unixepoch()
             WHERE execution = ?1 AND outcome IS NULL",
            [execution],
        )?;
        tx.execute(
            "INSERT INTO director_execution_recoveries(execution) VALUES (?1)",
            [execution],
        )?;
        tx.commit()?;
        Ok(Some(execution))
    }

    pub(crate) fn request_director_stop(&mut self, id: i64) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if load_execution(&tx, id)?.outcome.is_some() {
            return Err("managed execution already has a terminal outcome".into());
        }
        revoke_tree(&tx, id)?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn finish_director_execution(
        &mut self,
        id: i64,
        capsule: &TaskCapsule,
        contents: Option<&[u8]>,
        proposal: Option<&ArchiveProposal>,
    ) -> Result<(Outcome, Option<i64>)> {
        self.settle_director_execution(id, capsule, contents, proposal, None, || true)
    }

    #[cfg(test)]
    pub(crate) fn finish_checked_director_execution(
        &mut self,
        id: i64,
        capsule: &TaskCapsule,
        contents: &[u8],
        check: ComponentCheck,
        checked_digest: [u8; 32],
    ) -> Result<(Outcome, Option<i64>)> {
        self.settle_director_execution(
            id,
            capsule,
            Some(contents),
            None,
            Some((check, checked_digest)),
            || true,
        )
    }

    // The supervisor calls this after reaping the guest while holding its scratch
    // lease. Only a committed terminal outcome permits normal scratch removal.
    // Artifact publication and stop arbitration use the same writer transaction.
    pub(crate) fn settle_director_execution(
        &mut self,
        id: i64,
        capsule: &TaskCapsule,
        contents: Option<&[u8]>,
        proposal: Option<&ArchiveProposal>,
        checked: Option<(ComponentCheck, [u8; 32])>,
        publication_allowed: impl Fn() -> bool,
    ) -> Result<(Outcome, Option<i64>)> {
        let mut tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let run = load_execution(&tx, id)?;
        if run.outcome.is_some() || run.assignment != capsule.assignment() {
            return Err("managed execution cannot record this terminal outcome".into());
        }
        let required = component_check(&tx, run.assignment)?;
        let contents = contents.filter(|bytes| match (required, checked) {
            (Some(required), Some((check, digest))) => {
                required == check && <[u8; 32]>::from(sha2::Sha256::digest(bytes)) == digest
            }
            (None, None) => true,
            _ => false,
        });
        // Acquiring the writer lock can block after the supervisor reaps the
        // guest. Check publication authority inside the transaction as well.
        let outcome = if run.stop_requested {
            Outcome::Stopped
        } else if deadline_passed(&tx, run.effective_expires_at)? {
            record_expiration(&tx, id)?;
            tx.commit()?;
            return Ok((Outcome::Expired, None));
        } else if let Some(contents) = contents.filter(|_| publication_allowed()) {
            let staged = tx.savepoint()?;
            let publication = (|| -> Result<Option<i64>> {
                store_completed_artifact(&staged, id, capsule, contents)?;
                if let Some((_, digest)) = checked {
                    staged.execute(
                        "INSERT INTO director_component_passes VALUES (?1, ?2)",
                        params![id, digest],
                    )?;
                }
                let Some(proposal) = proposal else {
                    return Ok(None);
                };
                if !archive_proposal_allowed(&staged, id, proposal.base)? {
                    return Err(
                        "staged Archive proposal no longer has exact write authorization".into(),
                    );
                }
                let evidence = record_archive_proposal(
                    &staged,
                    id,
                    proposal.base.page,
                    proposal.base.revision,
                    &proposal.markdown,
                )?
                .ok_or("staged Archive proposal could not be recorded")?;
                Ok(Some(evidence))
            })();
            if publication_allowed() && record_publication(&staged, id, Outcome::Completed)? {
                let published_proposal = publication?;
                staged.commit()?;
                tx.commit()?;
                return Ok((Outcome::Completed, published_proposal));
            }
            staged.finish()?;
            if deadline_passed(&tx, run.effective_expires_at)? {
                record_expiration(&tx, id)?;
                tx.commit()?;
                return Ok((Outcome::Expired, None));
            }
            Outcome::Failed
        } else {
            Outcome::Failed
        };
        tx.execute(
            "UPDATE director_execution_runs SET outcome = ?2, finished_at = unixepoch()
             WHERE execution = ?1 AND outcome IS NULL",
            params![id, outcome.name()],
        )?;
        tx.commit()?;
        Ok((outcome, None))
    }

    pub(crate) fn component_pass(&self, id: i64) -> Result<Option<[u8; 32]>> {
        Ok(self
            .0
            .query_row(
                "SELECT source_digest FROM director_component_passes WHERE execution = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub(crate) fn archive_proposal_allowed(
        &self,
        execution: i64,
        base: ArchiveRef,
    ) -> Result<bool> {
        archive_proposal_allowed(&self.0, execution, base)
    }

    pub(crate) fn require_cell(&self, scope: Scope<&str>) -> Result<()> {
        require_cell(&self.0, scope)
    }

    pub(crate) fn reviewable_archive(
        &self,
        scope: Scope<&str>,
        reference: ArchiveRef,
    ) -> Result<ReviewedArchive> {
        reviewable_archive(&self.0, scope, reference)
    }

    pub(crate) fn approve_director_assignment(
        &mut self,
        capsule: &TaskCapsule,
        scope: Scope<&str>,
        digest: &[u8; 32],
        grants: AssignmentGrants<'_>,
    ) -> Result<()> {
        let AssignmentGrants {
            archive,
            archive_proposal,
            source_input,
            source_bundle,
            expires_at,
            replace_output,
            component_check,
        } = grants;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_cell(&tx, scope)?;
        require_deadline(&tx, expires_at)?;
        if component_check
            .is_some_and(|check| check.file() != capsule.grant().file || archive_proposal)
        {
            return Err("unavailable component check for the reviewed output".into());
        }
        let component_preset = component_check
            .filter(|check| *check != ComponentCheck::ClampConst)
            .map(ComponentCheck::name);
        let requires_component = component_check.is_some();
        if !source_bundle.is_empty() && (source_input.is_some() || archive.is_some()) {
            return Err("source bundles require an independent managed native Assignment".into());
        }
        if archive_proposal && archive.is_none() {
            return Err(
                "Archive proposal authority requires an exact reviewed Archive revision".into(),
            );
        }
        if let Some(archive) = archive
            && reviewable_archive(&tx, scope, archive.reference)? != *archive
        {
            return Err("Archive content changed before Assignment approval".into());
        }
        let assignment = capsule.assignment();
        let mut bytes = Vec::new();
        capsule.write(&mut bytes)?;
        let inserted = tx.execute(
            "INSERT INTO approvals (assignment, capsule) VALUES (?1, ?2)
             ON CONFLICT (assignment) DO NOTHING",
            params![assignment, bytes],
        )?;
        if inserted == 1 {
            tx.execute(
                "INSERT INTO assignment_cells (assignment, program, cell) VALUES (?1, ?2, ?3)",
                params![assignment, scope.program, scope.cell],
            )?;
            tx.execute(
                "INSERT INTO director_assignment_reviews (assignment, review_digest, expires_at, replace_output, component_check, component_preset)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![assignment, digest, expires_at, replace_output, requires_component, component_preset],
            )?;
            if let Some(archive) = archive {
                stage_archive_grant(
                    &tx,
                    assignment,
                    archive.reference.page,
                    archive.reference.revision,
                )?;
            }
            if archive_proposal {
                tx.execute(
                    "INSERT INTO director_archive_proposal_grants VALUES (?1)",
                    [assignment],
                )?;
            }
            if let Some(input) = source_input {
                stage_grant(&tx, assignment, scope, input)?;
            }
            if !source_bundle.is_empty() {
                stage_bundle(&tx, assignment, scope, source_bundle)?;
            }
        } else {
            verify_approval(&tx, assignment, &bytes)?;
            verify_scope(&tx, assignment, scope)?;
            let exact: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM director_assignment_reviews
                 WHERE assignment = ?1 AND review_digest = ?2 AND expires_at IS ?3 AND replace_output = ?4 AND component_check = ?5 AND component_preset IS ?6)",
                params![assignment, digest, expires_at, replace_output, requires_component, component_preset],
                |row| row.get(0),
            )?;
            if !exact {
                return Err("assignment already has a different approval".into());
            }
            if approved_archive(&tx, assignment)? != archive.map(|entry| entry.reference) {
                return Err(
                    "stored Archive revision differs from the exact Director Assignment review"
                        .into(),
                );
            }
            if has_proposal_grant(&tx, assignment)? != archive_proposal {
                return Err(
                    "stored Archive proposal authority differs from the exact Director review"
                        .into(),
                );
            }
            if approved_source(&tx, assignment)?.as_ref() != source_input {
                return Err(
                    "stored source input differs from the exact Director Assignment review".into(),
                );
            }
            if approved_bundle(&tx, assignment)? != source_bundle {
                return Err(
                    "stored source bundle differs from the exact Director Assignment review".into(),
                );
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn director_assignment(&self, assignment: u32) -> Result<ReviewedAssignment> {
        let (capsule, scope, review_digest, expires_at, replace_output): (Vec<u8>, _, [u8; 32], _, bool) = self.0.query_row(
            "SELECT a.capsule, c.program, c.cell, r.review_digest, r.expires_at, r.replace_output FROM director_assignment_reviews AS r
             JOIN approvals AS a USING(assignment) JOIN assignment_cells AS c USING(assignment)
             WHERE assignment = ?1 AND substr(a.capsule, 1, 4) <> X'00000000'",
            [assignment],
            |row| Ok((row.get(0)?, Scope { program: row.get(1)?, cell: row.get(2)? }, row.get(3)?, row.get(4)?, row.get(5)?)),
        ).optional()?.ok_or("missing Director-reviewed synthetic assignment")?;
        let mut bytes = capsule.as_slice();
        let capsule = TaskCapsule::read(&mut bytes)?;
        if !bytes.is_empty() || capsule.assignment() != assignment {
            return Err("stored Director assignment is invalid".into());
        }
        Ok(ReviewedAssignment {
            capsule,
            scope,
            review_digest,
            archive: approved_archive(&self.0, assignment)?,
            archive_proposal: has_proposal_grant(&self.0, assignment)?,
            source_input: approved_source(&self.0, assignment)?,
            source_bundle: approved_bundle(&self.0, assignment)?,
            expires_at,
            replace_output,
            component_check: component_check(&self.0, assignment)?,
        })
    }
}

pub(super) fn component_check(
    connection: &rusqlite::Connection,
    assignment: u32,
) -> Result<Option<ComponentCheck>> {
    let (required, preset): (bool, Option<String>) = connection.query_row(
        "SELECT component_check, component_preset FROM director_assignment_reviews WHERE assignment = ?1",
        [assignment],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    match (required, preset.as_deref()) {
        (false, None) => Ok(None),
        (true, None) => Ok(Some(ComponentCheck::ClampConst)),
        (true, Some(preset)) if preset == ComponentCheck::RustcTypecheck.name() => {
            Ok(Some(ComponentCheck::RustcTypecheck))
        }
        _ => Err("invalid stored component check".into()),
    }
}

pub(crate) fn earliest_deadline(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    a.into_iter().chain(b).min()
}

pub(super) fn assignment_deadline(
    connection: &rusqlite::Connection,
    assignment: u32,
) -> rusqlite::Result<Option<i64>> {
    connection
        .query_row(
            "SELECT expires_at FROM director_assignment_reviews WHERE assignment = ?1
             UNION ALL
             SELECT expires_at FROM repository_assignment_approvals WHERE assignment = ?1",
            [assignment],
            |row| row.get(0),
        )
        .optional()
        .map(Option::flatten)
}

pub(super) fn execution_deadline(
    connection: &rusqlite::Connection,
    execution: i64,
) -> rusqlite::Result<Option<i64>> {
    connection
        .query_row(
            "SELECT effective_expires_at FROM director_execution_runs WHERE execution = ?1",
            [execution],
            |row| row.get(0),
        )
        .optional()
        .map(Option::flatten)
}

pub(super) fn deadline_passed(
    connection: &rusqlite::Connection,
    deadline: Option<i64>,
) -> rusqlite::Result<bool> {
    match deadline {
        None => Ok(false),
        Some(deadline) => {
            connection.query_row("SELECT unixepoch() >= ?1", [deadline], |row| row.get(0))
        }
    }
}

pub(super) fn require_deadline(
    connection: &rusqlite::Connection,
    deadline: Option<i64>,
) -> Result<()> {
    if deadline_passed(connection, deadline)? {
        return Err(
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, ASSIGNMENT_EXPIRED).into(),
        );
    }
    Ok(())
}

pub(super) fn require_execution_deadline(
    connection: &rusqlite::Connection,
    execution: i64,
) -> Result<()> {
    require_deadline(connection, execution_deadline(connection, execution)?)
}

pub(super) fn record_expiration(connection: &rusqlite::Connection, execution: i64) -> Result<()> {
    revoke_tree(connection, execution)?;
    let changed = connection.execute(
        "UPDATE director_execution_runs SET outcome = 'failed', finished_at = unixepoch(), expired_at = unixepoch()
         WHERE execution = ?1 AND outcome IS NULL AND effective_expires_at <= unixepoch()",
        [execution],
    )?;
    if changed != 1 {
        return Err("managed expiration could not be recorded".into());
    }
    Ok(())
}

/// Call inside the same savepoint as the output. Its terminal write and
/// deadline comparison use one SQLite time observation.
pub(super) fn record_publication(
    connection: &rusqlite::Connection,
    execution: i64,
    outcome: Outcome,
) -> Result<bool> {
    Ok(connection.execute(
        "UPDATE director_execution_runs SET outcome = ?2, finished_at = unixepoch()
         WHERE execution = ?1 AND outcome IS NULL
           AND (effective_expires_at IS NULL OR effective_expires_at > unixepoch())",
        params![execution, outcome.name()],
    )? == 1)
}

fn has_proposal_grant(connection: &rusqlite::Connection, assignment: u32) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM director_archive_proposal_grants WHERE assignment = ?1)",
        [assignment],
        |row| row.get(0),
    )?)
}

fn archive_proposal_allowed(
    connection: &rusqlite::Connection,
    execution: i64,
    base: ArchiveRef,
) -> Result<bool> {
    require_execution_deadline(connection, execution)?;
    Ok(connection.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM director_execution_runs AS run
            JOIN executions AS e ON e.id = run.execution
            JOIN director_archive_proposal_grants AS p ON p.assignment = e.assignment
            JOIN archive_execution_grants AS g ON g.execution = run.execution
            JOIN archive_worker_revisions USING(page, revision)
            WHERE run.execution = ?1 AND run.outcome IS NULL AND g.page = ?2 AND g.revision = ?3
              AND EXISTS (SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')
              AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
        )",
        params![execution, base.page, base.revision],
        |row| row.get(0),
    )?)
}

fn approved_archive(
    connection: &rusqlite::Connection,
    assignment: u32,
) -> Result<Option<ArchiveRef>> {
    let mut statement = connection
        .prepare("SELECT page, revision FROM archive_assignment_grants WHERE assignment = ?1")?;
    let mut rows = statement.query([assignment])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let reference = ArchiveRef {
        page: row.get(0)?,
        revision: row.get(1)?,
    };
    if rows.next()?.is_some() {
        return Err("Director Assignment has more than one Archive grant".into());
    }
    Ok(Some(reference))
}

fn reviewable_archive(
    connection: &rusqlite::Connection,
    scope: Scope<&str>,
    reference: ArchiveRef,
) -> Result<ReviewedArchive> {
    Ok(connection
        .query_row(
            "SELECT title, body FROM archive_worker_revisions
         WHERE page = ?1 AND revision = ?2 AND program = ?3 AND cell = ?4",
            params![
                reference.page,
                reference.revision,
                scope.program,
                scope.cell
            ],
            |row| {
                Ok(ReviewedArchive {
                    reference,
                    title: row.get(0)?,
                    markdown: row.get(1)?,
                })
            },
        )
        .optional()?
        .ok_or("exact Archive revision is unavailable for this Assignment Cell")?)
}
pub(super) fn load_execution(
    connection: &rusqlite::Connection,
    id: i64,
) -> Result<DirectorExecution> {
    Ok(connection.query_row(
        "SELECT e.assignment, r.scratch,
                EXISTS(SELECT 1 FROM disclosures WHERE execution = r.execution AND event = 'acknowledged'),
                EXISTS(SELECT 1 FROM execution_revocations WHERE execution = r.execution),
                CASE WHEN r.expired_at IS NOT NULL THEN 'expired'
                  WHEN EXISTS(SELECT 1 FROM director_execution_recoveries WHERE execution = r.execution)
                  THEN 'abandoned'
                  WHEN r.outcome = 'stopped' AND EXISTS(
                    SELECT 1 FROM director_checkpoint_restrictions WHERE source_execution = r.execution
                ) THEN 'checkpointed' ELSE r.outcome END, r.effective_expires_at
         FROM director_execution_runs AS r JOIN executions AS e ON e.id = r.execution
         WHERE r.execution = ?1",
        [id],
        |row| Ok(DirectorExecution {
            assignment: row.get(0)?,
            scratch: row.get(1)?,
            acknowledged: row.get(2)?,
            stop_requested: row.get(3)?,
            outcome: row.get(4)?,
            effective_expires_at: row.get(5)?,
        }),
    ).optional()?.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "unknown managed execution"))?)
}

fn require_cell(connection: &rusqlite::Connection, scope: Scope<&str>) -> Result<()> {
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM cells WHERE program = ?1 AND name = ?2)",
        params![scope.program, scope.cell],
        |row| row.get(0),
    )?;
    if !exists {
        return Err("synthetic Program or Cell does not exist".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::capsule::{SourceFile, SourceRevision};
    use std::time::{Duration, Instant};

    #[test]
    fn publication_rolls_back_when_the_deadline_passes_during_final_authorization() -> Result<()> {
        use std::cell::Cell;

        let root = tempfile::tempdir()?;
        let mut ledger = Ledger::create_or_open(&root.path().join("state"))?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Clamp",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        for (assignment, capture) in [(1, true), (2, false)] {
            let capsule = TaskCapsule::new(
                assignment,
                SourceRevision {
                    file: SourceFile::Clamp,
                    revision: 4,
                },
                "Check the publication cutoff",
            )?;
            let deadline = i64::try_from(jsonwebtoken::get_current_timestamp())? + 3;
            ledger.approve_director_assignment(
                &capsule,
                scope,
                &[1; 32],
                AssignmentGrants {
                    expires_at: Some(deadline),
                    ..Default::default()
                },
            )?;
            let execution = ledger.begin_director_execution(
                &capsule,
                scope,
                assignment,
                &format!("a51-{assignment:08}"),
                None,
            )?;
            ledger.acknowledge(execution)?;
            let calls = Cell::new(0);
            let clock = rusqlite::Connection::open_in_memory()?;
            let authorize = || {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    let started = Instant::now();
                    while !deadline_passed(&clock, Some(deadline)).expect("read fixture time") {
                        assert!(started.elapsed() < Duration::from_secs(5));
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                true
            };
            let contents = b"synthetic bytes that expired before publication";
            if capture {
                assert!(
                    ledger.seal_director_checkpoint(execution, &capsule, contents, authorize)?
                        == (false, Outcome::Expired)
                );
                assert!(ledger.director_checkpoint(execution).is_err());
                assert!(ledger.director_checkpoint_restrictions(execution).is_err());
            } else {
                assert!(
                    ledger.settle_director_execution(
                        execution,
                        &capsule,
                        Some(contents),
                        None,
                        None,
                        authorize
                    )? == (Outcome::Expired, None)
                );
                assert!(ledger.artifact(execution).is_err());
            }
            assert_eq!(calls.get(), 2);
            assert_eq!(
                ledger.director_execution(execution)?.outcome.as_deref(),
                Some("expired")
            );
        }
        assert!(ledger.artifacts()?.is_empty());
        Ok(())
    }

    #[test]
    fn component_publication_requires_matching_pass_in_the_same_terminal_transaction() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let mut ledger = Ledger::create_or_open(&root.path().join("state"))?;
        ledger.create_program("Synthetic")?;
        ledger.create_cell("Synthetic", "Clamp")?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Clamp",
        };
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "Component check",
        )?;
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &[1; 32],
            AssignmentGrants {
                component_check: Some(ComponentCheck::ClampConst),
                ..Default::default()
            },
        )?;
        let final_bytes = b"corrected source";
        let digest = <[u8; 32]>::from(sha2::Sha256::digest(final_bytes));
        for (index, evidence) in [None, Some([0; 32]), Some(digest)].into_iter().enumerate() {
            let execution = ledger.begin_director_execution(
                &capsule,
                scope,
                index as u32 + 100,
                &format!("a51-check00{index}"),
                None,
            )?;
            ledger.acknowledge(execution)?;
            let (outcome, _) = if let Some(evidence) = evidence {
                ledger.finish_checked_director_execution(
                    execution,
                    &capsule,
                    final_bytes,
                    ComponentCheck::ClampConst,
                    evidence,
                )?
            } else {
                ledger.finish_director_execution(execution, &capsule, Some(final_bytes), None)?
            };
            if evidence == Some(digest) {
                assert!(outcome == Outcome::Completed);
                assert_eq!(ledger.component_pass(execution)?, Some(digest));
                assert_eq!(ledger.artifact(execution)?.contents, final_bytes);
            } else {
                assert!(outcome == Outcome::Failed);
                assert!(ledger.component_pass(execution)?.is_none());
                assert!(ledger.artifact(execution).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn component_preset_migration_preserves_legacy_approval_and_binds_new_case() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program("Synthetic")?;
        ledger.create_cell("Synthetic", "Components")?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Components",
        };
        let clamp = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "Clamp",
        )?;
        let invert = TaskCapsule::new(
            2,
            SourceRevision {
                file: SourceFile::Invert,
                revision: 5,
            },
            "Invert",
        )?;
        let clamp_grants = || AssignmentGrants {
            component_check: Some(ComponentCheck::ClampConst),
            ..Default::default()
        };
        ledger.approve_director_assignment(&clamp, scope, &[1; 32], clamp_grants())?;
        ledger.approve_director_assignment(
            &invert,
            scope,
            &[2; 32],
            AssignmentGrants::default(),
        )?;
        ledger.0.execute_batch(
            "DROP TABLE director_claude_login_claims; DROP TABLE director_assembly_leases; ALTER TABLE director_assignment_reviews DROP COLUMN component_preset; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics; PRAGMA user_version = 40;",
        )?;
        drop(ledger);

        let mut ledger = Ledger::create_or_open(&state)?;
        assert_eq!(
            ledger.director_assignment(1)?.component_check,
            Some(ComponentCheck::ClampConst)
        );
        assert_eq!(ledger.director_assignment(2)?.component_check, None);
        ledger.approve_director_assignment(&clamp, scope, &[1; 32], clamp_grants())?;
        ledger.approve_director_assignment(
            &invert,
            scope,
            &[2; 32],
            AssignmentGrants::default(),
        )?;

        let check = ComponentCheck::RustcTypecheck;
        let checked = TaskCapsule::new(3, invert.grant(), "Type-check")?;
        let typecheck_grants = || AssignmentGrants {
            component_check: Some(check),
            ..Default::default()
        };
        assert!(
            ledger
                .approve_director_assignment(&clamp, scope, &[1; 32], typecheck_grants())
                .is_err()
        );
        assert!(
            ledger
                .approve_director_assignment(&invert, scope, &[2; 32], typecheck_grants())
                .is_err()
        );
        ledger.approve_director_assignment(&checked, scope, &[3; 32], typecheck_grants())?;
        assert_eq!(ledger.director_assignment(3)?.component_check, Some(check));

        let contents = b"exact output";
        let digest = sha2::Sha256::digest(contents).into();
        for (index, supplied) in [ComponentCheck::ClampConst, check].into_iter().enumerate() {
            let execution = ledger.begin_director_execution(
                &checked,
                scope,
                index as u32 + 10,
                &format!("a51-type000{index}"),
                None,
            )?;
            ledger.acknowledge(execution)?;
            let (outcome, _) = ledger.finish_checked_director_execution(
                execution, &checked, contents, supplied, digest,
            )?;
            if supplied == check {
                assert!(outcome == Outcome::Completed);
                assert_eq!(ledger.component_pass(execution)?, Some(digest));
                assert_eq!(ledger.artifact(execution)?.contents, contents);
                let mut log = Vec::new();
                ledger.write_operations_log(Some(execution), &mut log)?;
                assert!(String::from_utf8(log)?.contains("\"case\":\"rustc-typecheck-v1\""));
            } else {
                assert!(outcome == Outcome::Failed);
                assert!(ledger.component_pass(execution)?.is_none());
                assert!(ledger.artifact(execution).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn reviewed_launch_cutoff_uses_the_earlier_active_parent_or_child_deadline() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut ledger = Ledger::create_or_open(&directory.path().join("state"))?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Cutoff",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let now: i64 = ledger
            .0
            .query_row("SELECT unixepoch()", [], |row| row.get(0))?;
        let capsules = [1, 2, 3, 4].map(|assignment| {
            TaskCapsule::new(
                assignment,
                SourceRevision {
                    file: SourceFile::Invert,
                    revision: 1,
                },
                "Reviewed helper cutoff",
            )
            .unwrap()
        });
        for (capsule, cutoff) in
            capsules
                .iter()
                .zip([Some(now + 60), Some(now + 80), Some(now + 40), None])
        {
            ledger.approve_director_assignment(
                capsule,
                scope,
                &[u8::try_from(capsule.assignment())?; 32],
                AssignmentGrants {
                    expires_at: cutoff,
                    ..Default::default()
                },
            )?;
        }
        let parent =
            ledger.begin_director_execution(&capsules[0], scope, 100, "a51-parent00", None)?;
        ledger.acknowledge(parent)?;
        assert_eq!(ledger.reviewed_launch_cutoff(2, None)?, Some(now + 80));
        assert_eq!(ledger.reviewed_launch_cutoff(4, None)?, None);
        assert_eq!(
            ledger.reviewed_launch_cutoff(2, Some(parent))?,
            Some(now + 60)
        );
        assert_eq!(
            ledger.reviewed_launch_cutoff(3, Some(parent))?,
            Some(now + 40)
        );
        assert_eq!(
            ledger.reviewed_launch_cutoff(4, Some(parent))?,
            Some(now + 60)
        );
        assert!(ledger.reviewed_launch_cutoff(5, None).is_err());
        ledger.request_director_stop(parent)?;
        assert!(ledger.reviewed_launch_cutoff(2, Some(parent)).is_err());
        Ok(())
    }

    #[test]
    fn expired_execution_cannot_acknowledge_disclosures_or_publish_staged_artifact() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut ledger = Ledger::create_or_open(&root.path().join("state"))?;
        ledger.create_program("Timing")?;
        ledger.create_cell("Timing", "Scope")?;
        let scope = Scope {
            program: "Timing",
            cell: "Scope",
        };
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "Authorized synthetic work",
        )?;
        let expires_at: i64 = ledger
            .0
            .query_row("SELECT unixepoch() + 3", [], |row| row.get(0))?;
        let target = capsule.grant();
        ledger.publish_source(scope, target, "// synthetic source")?;
        let source = ledger.reviewable_source(scope, target)?;
        ledger.publish_archive(&crate::ledger::ArchiveRevision {
            page: 1,
            revision: 1,
            scope,
            director_only: false,
            title: "Synthetic contract",
            body: "Exact synthetic Archive revision",
        })?;
        let archive = ledger.reviewable_archive(
            scope,
            ArchiveRef {
                page: 1,
                revision: 1,
            },
        )?;
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &[1; 32],
            AssignmentGrants {
                archive: Some(&archive),
                source_input: Some(&source),
                expires_at: Some(expires_at),
                ..Default::default()
            },
        )?;
        let execution =
            ledger.begin_director_execution(&capsule, scope, 123, "a51-expiry01", None)?;
        ledger.reserve_director_source(execution, &source)?;
        assert!(ledger.acknowledge_director_source(execution).is_err());
        ledger.acknowledge(execution)?;
        ledger.require_active_execution(execution)?;
        let disclosure = ledger.issue_archive_read(execution, 1, 1)?.unwrap();
        let timely = ledger.begin_director_execution(&capsule, scope, 124, "a51-timely01", None)?;
        ledger.reserve_director_source(timely, &source)?;
        ledger.acknowledge(timely)?;
        ledger.acknowledge_director_source(timely)?;
        assert!(
            ledger
                .source_disclosure(timely)?
                .is_some_and(|(_, acknowledged)| acknowledged)
        );

        let start = Instant::now();
        while !deadline_passed(&ledger.0, Some(expires_at))? {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(
            ledger
                .require_active_execution(execution)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(ledger.acknowledge_director_source(execution).is_err());
        assert!(ledger.source_disclosure(execution)? == Some((source, false)));
        assert!(
            ledger
                .acknowledge_archive(disclosure.id, execution, &disclosure.payload)
                .is_err()
        );
        assert!(ledger.0.query_row(
            "SELECT acknowledged_at IS NULL FROM archive_disclosures WHERE id = ?1",
            [disclosure.id],
            |row| row.get::<_, bool>(0)
        )?);
        let outcome =
            ledger.finish_director_execution(execution, &capsule, Some(b"staged earlier"), None)?;
        assert!(outcome == (Outcome::Expired, None));
        assert_eq!(
            ledger.director_execution(execution)?.outcome.as_deref(),
            Some("expired")
        );
        assert!(ledger.artifacts()?.is_empty());
        assert!(
            ledger
                .begin_director_execution(&capsule, scope, 125, "a51-expiry02", None)
                .is_err()
        );
        Ok(())
    }
}
