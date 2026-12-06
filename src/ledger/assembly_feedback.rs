//! Single-use, Director-reviewed disclosure of a fixed Assembly result.

use std::{
    io::{self, Write},
    path::Path,
};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{Artifact, Ledger, RELEASE_TTL_SECONDS, insert_assembly_run};
use crate::{Result, conformance::POLICY, director::with_verified_state, director_assignment};

pub(crate) const MESSAGE: &str =
    "The fixed synthetic Assembly tests passed with your contributed component.\n";

pub(super) const SCHEMA: &str = "
CREATE TABLE director_assembly_inputs (
    run INTEGER NOT NULL REFERENCES assembly_runs(id),
    execution INTEGER NOT NULL REFERENCES completed_artifacts(execution),
    PRIMARY KEY (run, execution)
) STRICT;
CREATE TRIGGER director_assembly_input_no_update BEFORE UPDATE ON director_assembly_inputs
    BEGIN SELECT RAISE(ABORT, 'Assembly input is immutable'); END;
CREATE TRIGGER director_assembly_input_no_delete BEFORE DELETE ON director_assembly_inputs
    BEGIN SELECT RAISE(ABORT, 'Assembly input is immutable'); END;
CREATE TRIGGER director_assembly_input_before_finish BEFORE INSERT ON director_assembly_inputs
    WHEN EXISTS(SELECT 1 FROM assembly_runs WHERE id = NEW.run AND finished_at IS NOT NULL)
    BEGIN SELECT RAISE(ABORT, 'completed Assembly inputs are immutable'); END;
CREATE TABLE director_assembly_feedback (
    id INTEGER PRIMARY KEY,
    run INTEGER NOT NULL,
    source_execution INTEGER NOT NULL,
    recipient_assignment INTEGER NOT NULL REFERENCES director_assignment_reviews(assignment),
    manifest_digest BLOB NOT NULL CHECK(length(manifest_digest) = 32),
    recipient_review BLOB NOT NULL CHECK(length(recipient_review) = 32),
    review_digest BLOB NOT NULL CHECK(length(review_digest) = 32),
    payload_digest BLOB NOT NULL CHECK(length(payload_digest) = 32),
    expires_at INTEGER NOT NULL,
    policy INTEGER NOT NULL,
    UNIQUE (run, recipient_assignment),
    FOREIGN KEY(run, source_execution) REFERENCES director_assembly_inputs
) STRICT;
CREATE TRIGGER director_assembly_feedback_no_update BEFORE UPDATE ON director_assembly_feedback
    BEGIN SELECT RAISE(ABORT, 'Assembly feedback approval is immutable'); END;
CREATE TRIGGER director_assembly_feedback_no_delete BEFORE DELETE ON director_assembly_feedback
    BEGIN SELECT RAISE(ABORT, 'Assembly feedback approval is immutable'); END;
CREATE TABLE director_assembly_feedback_sends (
    approval INTEGER PRIMARY KEY REFERENCES director_assembly_feedback(id),
    execution INTEGER NOT NULL REFERENCES director_execution_runs(execution),
    attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    acknowledged_at INTEGER
) STRICT;
CREATE TRIGGER director_assembly_feedback_send_no_delete BEFORE DELETE ON director_assembly_feedback_sends
    BEGIN SELECT RAISE(ABORT, 'Assembly feedback send is immutable'); END;
CREATE TRIGGER director_assembly_feedback_send_only_acknowledge BEFORE UPDATE ON director_assembly_feedback_sends
    WHEN NEW.approval != OLD.approval OR NEW.execution != OLD.execution OR NEW.attempted_at != OLD.attempted_at
        OR OLD.acknowledged_at IS NOT NULL OR NEW.acknowledged_at IS NULL
    BEGIN SELECT RAISE(ABORT, 'Assembly feedback send only allows its first receipt'); END;
DROP VIEW execution_cell_restrictions;
CREATE VIEW execution_cell_restrictions AS
    SELECT execution, program, cell FROM execution_cells
    UNION
    SELECT d.execution, r.program, r.cell
    FROM archive_disclosures AS d JOIN archive_disclosed_revisions AS source ON source.disclosure = d.id
    JOIN archive_revision_restrictions AS r USING(page, revision)
    UNION
    SELECT request.recipient_execution, source.program, source.cell
    FROM release_requests AS request JOIN artifact_cell_restrictions AS source ON source.execution = request.source_execution
    WHERE request.attempted_at IS NOT NULL
    UNION
    SELECT request.recipient_execution, source.program, source.cell
    FROM release_requests AS request JOIN execution_cells AS source ON source.execution = request.source_execution
    WHERE request.attempted_at IS NOT NULL
    UNION
    SELECT send.execution, scope.program, scope.cell
    FROM director_assembly_feedback_sends AS send JOIN director_assembly_feedback AS approval ON approval.id = send.approval
    JOIN director_assembly_inputs AS input ON input.run = approval.run
    JOIN artifact_cell_restrictions AS scope ON scope.execution = input.execution;
";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    run: i64,
    source_execution: i64,
    recipient_assignment: u32,
    expires_at: i64,
}

impl Draft {
    fn parse(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|_| "invalid Assembly feedback draft".into())
    }
}

pub(crate) struct FeedbackPreview {
    pub(crate) rendered: String,
    draft_digest: [u8; 32],
}

pub(crate) fn preview_for_director(
    state: &Path,
    draft: &Path,
    identity: [u8; 16],
) -> Result<FeedbackPreview> {
    with_verified_state(state, false, |path, director| {
        if director != identity {
            return Err("Director identity changed. Reopen the console.".into());
        }
        let input = director_assignment::read_file(draft, director_assignment::MAX_INPUT_BYTES)?;
        let ledger = Ledger::open_read_only(path)?;
        let draft = Draft::parse(&input)?;
        let rendered = eligibility(&ledger.0, &draft)?.preview(&draft, &director);
        Ok(FeedbackPreview {
            rendered,
            draft_digest: Sha256::digest(&input).into(),
        })
    })
}

pub(crate) fn approve_for_director(
    state: &Path,
    draft: &Path,
    identity: [u8; 16],
    reviewed: &FeedbackPreview,
) -> Result<(i64, u32)> {
    with_verified_state(state, true, |path, director| {
        if director != identity {
            return Err("Director identity changed. Reopen the console.".into());
        }
        let input = director_assignment::read_file(draft, director_assignment::MAX_INPUT_BYTES)?;
        let digest: [u8; 32] = Sha256::digest(&input).into();
        if reviewed.draft_digest != digest {
            return Err("Assembly feedback draft changed. Review it again.".into());
        }
        let draft = Draft::parse(&input)?;
        let ledger = Ledger::open_for_launch(path)?;
        approve(&ledger, &draft, &director, reviewed.rendered.as_bytes())?;
        Ok((draft.run, draft.recipient_assignment))
    })
}

pub(crate) fn review(state: &Path, draft: &Path, reviewed: Option<&Path>) -> Result<()> {
    let draft = Draft::parse(&director_assignment::read_file(
        draft,
        director_assignment::MAX_INPUT_BYTES,
    )?)?;
    with_verified_state(state, reviewed.is_some(), |path, director| {
        if let Some(file) = reviewed {
            let reviewed =
                director_assignment::read_file(file, director_assignment::MAX_INPUT_BYTES)?;
            let ledger = Ledger::open_for_launch(path)?;
            approve(&ledger, &draft, &director, &reviewed)?;
            println!(
                "Approved one feedback disclosure from Assembly {} to Assignment {}.",
                draft.run, draft.recipient_assignment
            );
        } else {
            let ledger = Ledger::open_read_only(path)?;
            let preview = eligibility(&ledger.0, &draft)?.preview(&draft, &director);
            io::stdout().lock().write_all(preview.as_bytes())?;
        }
        Ok(())
    })
}

fn approve(ledger: &Ledger, draft: &Draft, director: &[u8; 16], reviewed: &[u8]) -> Result<()> {
    let tx = Transaction::new_unchecked(&ledger.0, TransactionBehavior::Immediate)?;
    let binding = eligibility(&tx, draft)?;
    let preview = binding.preview(draft, director);
    if reviewed != preview.as_bytes() {
        return Err("reviewed Assembly feedback differs from the exact result".into());
    }
    let inserted = tx.execute(
        "INSERT INTO director_assembly_feedback
            (run, source_execution, recipient_assignment, manifest_digest, recipient_review, review_digest, payload_digest, expires_at, policy)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(run, recipient_assignment) DO NOTHING",
        params![draft.run, draft.source_execution, draft.recipient_assignment, binding.manifest,
            binding.recipient_review, Sha256::digest(preview).as_slice(), Sha256::digest(MESSAGE).as_slice(), draft.expires_at, POLICY],
    )?;
    if inserted != 1 {
        return Err("Assembly run already has a feedback approval for this recipient".into());
    }
    tx.commit()?;
    Ok(())
}

struct Binding {
    manifest: [u8; 32],
    recipient_review: [u8; 32],
    program: String,
    cell: String,
}

impl Binding {
    fn preview(&self, draft: &Draft, director: &[u8; 16]) -> String {
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        format!(
            "AREA51 synthetic Assembly feedback review v1\nDirector {}\nAssembly {} | manifest SHA-256 {}\nContributing execution {}\nRecipient Assignment {} | Program {:?} | Cell {:?}\nRecipient review SHA-256 {}\nExpires at Unix time {}\nPolicy {} | one delivery attempt | preserve all input Cell restrictions\nExact payload {:?}\n",
            hex(director),
            draft.run,
            hex(&self.manifest),
            draft.source_execution,
            draft.recipient_assignment,
            self.program,
            self.cell,
            hex(&self.recipient_review),
            draft.expires_at,
            POLICY,
            MESSAGE,
        )
    }
}

fn eligibility(connection: &Connection, draft: &Draft) -> Result<Binding> {
    let now: i64 = connection.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
    if draft.expires_at <= now || draft.expires_at > now + i64::from(RELEASE_TTL_SECONDS) {
        return Err("Assembly feedback requires an expiration within the next ten minutes".into());
    }
    let (manifest, recipient_review, program, cell): (Vec<u8>, [u8; 32], String, String) =
        connection.query_row(
            "SELECT run.manifest, review.review_digest, placement.program, placement.cell
             FROM assembly_runs AS run
             JOIN director_assembly_inputs AS input ON input.run = run.id
             JOIN executions AS contributor ON contributor.id = input.execution
             JOIN director_assignment_reviews AS review ON review.assignment = contributor.assignment
             JOIN assignment_cells AS placement ON placement.assignment = review.assignment
             WHERE run.id = ?1 AND input.execution = ?2 AND review.assignment = ?3
               AND run.mode = 'compile' AND run.succeeded = 1
               AND NOT EXISTS(SELECT 1 FROM commission_grants WHERE child_assignment = review.assignment)
               AND NOT EXISTS(SELECT 1 FROM director_assembly_inputs AS sibling
                   JOIN execution_revocations AS revoked ON revoked.execution = sibling.execution
                   WHERE sibling.run = run.id)",
            params![draft.run, draft.source_execution, draft.recipient_assignment],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).optional()?.ok_or("Assembly feedback requires the exact contributing root Assignment from a successful managed Assembly")?;
    Ok(Binding {
        manifest: Sha256::digest(manifest).into(),
        recipient_review,
        program,
        cell,
    })
}

pub(super) const LEASE_SCHEMA: &str = "
CREATE TABLE director_assembly_leases (
    run INTEGER PRIMARY KEY REFERENCES assembly_runs(id),
    scratch TEXT NOT NULL UNIQUE,
    directory_identity BLOB NOT NULL CHECK(length(directory_identity) = 16),
    file_identity BLOB NOT NULL CHECK(length(file_identity) = 16),
    program TEXT NOT NULL REFERENCES programs(name),
    recovered_at INTEGER
) STRICT;
CREATE TRIGGER director_assembly_lease_identity_no_update
BEFORE UPDATE OF run, scratch, directory_identity, file_identity, program ON director_assembly_leases
BEGIN SELECT RAISE(ABORT, 'Assembly scratch binding is immutable'); END;
";

pub(crate) enum ManagedAssemblyStart<'a> {
    Reserved(crate::scratch::AssemblyLeaseBinding<'a>),
    Rejected,
    #[cfg(test)]
    Legacy,
}

impl Ledger {
    pub(crate) fn begin_managed_assembly(
        &self,
        manifest: &[u8],
        reviewed_program: &str,
        reviewed_inputs: &[Artifact],
        start: ManagedAssemblyStart<'_>,
    ) -> Result<i64> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let (program, executions) = self.verify_managed_assembly_inputs(&tx, reviewed_inputs)?;
        if program != reviewed_program {
            return Err("managed Assembly Program changed after review".into());
        }
        let run = insert_assembly_run(&tx, manifest, true)?;
        for execution in executions {
            tx.execute(
                "INSERT INTO director_assembly_inputs VALUES (?1, ?2)",
                params![run, execution],
            )?;
        }
        match start {
            ManagedAssemblyStart::Reserved(lease) => {
                tx.execute("INSERT INTO director_assembly_leases (run, scratch, directory_identity, file_identity, program) VALUES (?1, ?2, ?3, ?4, ?5)", params![run, lease.scratch, lease.directory_identity.as_slice(), lease.file_identity.as_slice(), program])?;
            }
            ManagedAssemblyStart::Rejected => {
                tx.execute("UPDATE assembly_runs SET finished_at = unixepoch(), succeeded = 0 WHERE id = ?1", [run])?;
            }
            #[cfg(test)]
            ManagedAssemblyStart::Legacy => {}
        }
        tx.commit()?;
        Ok(run)
    }

    fn verify_managed_assembly_inputs(
        &self,
        tx: &Transaction<'_>,
        reviewed_inputs: &[Artifact],
    ) -> Result<(String, [i64; 3])> {
        let [clamp, invert, severity] = reviewed_inputs else {
            return Err("managed Assembly requires three reviewed inputs".into());
        };
        let executions = [clamp.execution, invert.execution, severity.execution];
        let program = self.require_managed_assembly_program(&executions)?;
        for reviewed in reviewed_inputs {
            let current = Self::read_artifact(tx, reviewed.execution)?;
            if current.capsule != reviewed.capsule
                || current.digest != reviewed.digest
                || current.contents != reviewed.contents
                || current.restrictions != reviewed.restrictions
            {
                return Err(format!(
                    "managed Assembly input {} changed after review",
                    reviewed.execution
                )
                .into());
            }
        }
        Ok((program, executions))
    }

    pub(crate) fn send_managed_assembly_inputs(
        &self,
        run: i64,
        reviewed_inputs: &[Artifact],
        lease: crate::scratch::AssemblyLeaseBinding<'_>,
        send: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // The broker sends only bounded input frames under this transaction.
        // A concurrent revocation must precede those writes or wait until they
        // finish. Neither the guest receipt nor the compiler holds this lock.
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let (program, [clamp, invert, severity]) =
            self.verify_managed_assembly_inputs(&tx, reviewed_inputs)?;
        let current: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM director_assembly_leases AS lease
                JOIN assembly_runs AS assembly ON assembly.id = lease.run
                JOIN assembly_approvals AS approval ON approval.manifest = assembly.manifest
                WHERE lease.run = ?1 AND lease.scratch = ?2 AND lease.directory_identity = ?3
                    AND lease.file_identity = ?4 AND lease.program = ?5 AND lease.recovered_at IS NULL
                    AND assembly.mode = 'compile' AND assembly.finished_at IS NULL
                    AND (SELECT count(*) FROM director_assembly_inputs WHERE run = ?1) = 3
                    AND (SELECT count(*) FROM director_assembly_inputs WHERE run = ?1
                         AND execution IN (?6, ?7, ?8)) = 3)",
            params![
                run, lease.scratch, lease.directory_identity.as_slice(),
                lease.file_identity.as_slice(), program, clamp, invert, severity,
            ],
            |row| row.get(0),
        )?;
        if !current {
            return Err(
                "Assembly staging requires the exact live approved run and scratch lease".into(),
            );
        }
        send()
    }

    // Called only with the verified marker and both exclusive scratch locks held.
    pub(crate) fn reconcile_abandoned_assembly(
        &self,
        lease: crate::scratch::AssemblyLeaseBinding<'_>,
        marker_program: Option<&str>,
    ) -> Result<Option<i64>> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        type StoredLease = (i64, [u8; 16], [u8; 16], String, bool);
        let binding: Option<StoredLease> = tx.query_row(
            "SELECT lease.run, lease.directory_identity, lease.file_identity, lease.program, assembly.finished_at IS NOT NULL
             FROM director_assembly_leases AS lease JOIN assembly_runs AS assembly ON assembly.id = lease.run
             WHERE lease.scratch = ?1",
            [lease.scratch], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        ).optional()?;
        let Some((run, directory_identity, file_identity, program, finished)) = binding else {
            return Ok(None);
        };
        if directory_identity != lease.directory_identity
            || file_identity != lease.file_identity
            || marker_program != Some(program.as_str())
        {
            return Err("abandoned Assembly scratch differs from its exact recorded lease".into());
        }
        if finished {
            return Ok(None);
        }
        let finished = tx.execute(
            "UPDATE assembly_runs SET finished_at = unixepoch(), succeeded = 0
             WHERE id = ?1 AND mode = 'compile' AND finished_at IS NULL",
            [run],
        )?;
        if finished != 1 {
            return Err("could not settle the abandoned Assembly compile run".into());
        }
        tx.execute(
            "UPDATE director_assembly_leases SET recovered_at = unixepoch() WHERE run = ?1",
            [run],
        )?;
        tx.commit()?;
        Ok(Some(run))
    }

    pub(crate) fn pending_assembly_fixture_scratch(
        &self,
        run: i64,
        inputs: [i64; 3],
    ) -> Result<String> {
        self.0
            .query_row(
                "SELECT lease.scratch FROM director_assembly_leases AS lease
             JOIN assembly_runs AS assembly ON assembly.id = lease.run
             WHERE lease.run = ?1 AND assembly.mode = 'compile' AND assembly.finished_at IS NULL
               AND (SELECT count(*) FROM director_assembly_inputs
                    WHERE run = ?1 AND execution IN (?2, ?3, ?4)) = 3",
                params![run, inputs[0], inputs[1], inputs[2]],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| "crash fixture requires the exact live managed Assembly binding".into())
    }

    pub(crate) fn is_terminal_assembly_scratch(
        &self,
        scratch: &str,
        directory_identity: [u8; 16],
    ) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_assembly_leases AS lease
                 JOIN assembly_runs AS assembly ON assembly.id = lease.run
                 WHERE lease.scratch = ?1 AND lease.directory_identity = ?2
                   AND assembly.mode = 'compile' AND assembly.finished_at IS NOT NULL)",
            params![scratch, directory_identity.as_slice()],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn issue_assembly_feedback(&self, run: i64, execution: i64) -> Result<Option<i64>> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        super::assignment::require_execution_deadline(&tx, execution)?;
        let selected: Option<(i64, Vec<u8>, [u8; 32])> = tx.query_row(
            "SELECT approval.id, assembly.manifest, approval.manifest_digest
             FROM director_assembly_feedback AS approval
             JOIN assembly_runs AS assembly ON assembly.id = approval.run
             JOIN executions AS recipient ON recipient.assignment = approval.recipient_assignment
             JOIN director_execution_runs AS live ON live.execution = recipient.id
             JOIN director_assignment_reviews AS review ON review.assignment = recipient.assignment
             WHERE approval.run = ?1 AND live.execution = ?2 AND live.outcome IS NULL
               AND approval.recipient_review = review.review_digest AND approval.policy = ?3 AND approval.payload_digest = ?4
               AND approval.expires_at > unixepoch() AND assembly.mode = 'compile' AND assembly.succeeded = 1
               AND EXISTS(SELECT 1 FROM disclosures WHERE execution = ?2 AND event = 'acknowledged')
               AND NOT EXISTS(SELECT 1 FROM commissions WHERE child_execution = ?2)
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?2)
               AND NOT EXISTS(SELECT 1 FROM director_assembly_feedback_sends WHERE approval = approval.id)
               AND NOT EXISTS(SELECT 1 FROM director_assembly_inputs AS input
                   JOIN execution_revocations AS revoked ON revoked.execution = input.execution
                   WHERE input.run = approval.run)",
            params![run, execution, POLICY, Sha256::digest(MESSAGE).as_slice()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        let Some((approval, manifest, digest)) = selected else {
            return Ok(None);
        };
        if <[u8; 32]>::from(Sha256::digest(manifest)) != digest {
            return Ok(None);
        }
        let exposure =
            super::lineage::projected(&tx, execution, super::lineage::Incoming::Assembly(run))?;
        if exposure.prohibited || exposure.maximum.is_some_and(|max| exposure.cells > max) {
            return Ok(None);
        }
        if !reserve_attempt(&tx, approval, execution)? {
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(approval))
    }

    pub(crate) fn acknowledge_assembly_feedback(
        &self,
        approval: i64,
        execution: i64,
    ) -> Result<()> {
        let changed = self.0.execute(
            "UPDATE director_assembly_feedback_sends SET acknowledged_at = unixepoch()
             WHERE approval = ?1 AND execution = ?2 AND acknowledged_at IS NULL
               AND EXISTS(SELECT 1 FROM director_execution_runs WHERE execution = ?2 AND outcome IS NULL
                   AND (effective_expires_at IS NULL OR effective_expires_at > unixepoch()))
               AND EXISTS(SELECT 1 FROM director_assembly_feedback
                   WHERE id = ?1 AND expires_at > unixepoch())
               AND NOT EXISTS(SELECT 1 FROM director_assembly_feedback AS review
                   JOIN director_assembly_inputs AS input ON input.run = review.run
                   JOIN execution_revocations AS revoked ON revoked.execution = input.execution
                   WHERE review.id = ?1)
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?2)",
            params![approval, execution],
        )?;
        if changed != 1 {
            return Err("Assembly feedback receipt is unavailable".into());
        }
        Ok(())
    }

    pub(crate) fn require_assembly_feedback_attempt_current(
        &self,
        approval: i64,
        execution: i64,
    ) -> Result<()> {
        let active: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_assembly_feedback_sends AS send
             JOIN director_assembly_feedback AS review ON review.id = send.approval
             JOIN director_execution_runs AS recipient ON recipient.execution = send.execution
             WHERE send.approval = ?1 AND send.execution = ?2 AND send.acknowledged_at IS NULL
               AND review.expires_at > unixepoch() AND recipient.outcome IS NULL
               AND (recipient.effective_expires_at IS NULL OR recipient.effective_expires_at > unixepoch())
               AND NOT EXISTS(SELECT 1 FROM director_assembly_inputs AS input
                   JOIN execution_revocations AS revoked ON revoked.execution = input.execution
                   WHERE input.run = review.run)
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?2))",
            params![approval, execution],
            |row| row.get(0),
        )?;
        if !active {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "reserved Assembly feedback is no longer available to send",
            )
            .into());
        }
        Ok(())
    }
}

// Reserve the disclosure using the clock at this write, after checking the
// approved manifest and computing cumulative Cell exposure.
fn reserve_attempt(tx: &Transaction<'_>, approval: i64, execution: i64) -> Result<bool> {
    Ok(tx.execute(
        "INSERT INTO director_assembly_feedback_sends (approval, execution)
         SELECT ?1, ?2 FROM director_assembly_feedback
         WHERE id = ?1 AND expires_at > unixepoch()
           AND EXISTS(SELECT 1 FROM director_execution_runs
               WHERE execution = ?2 AND outcome IS NULL
                 AND (effective_expires_at IS NULL OR effective_expires_at > unixepoch()))",
        params![approval, execution],
    )? == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::Scope;
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    struct Input {
        capsule: TaskCapsule,
        scope: Scope<&'static str>,
        execution: i64,
    }

    fn input(
        ledger: &mut Ledger,
        assignment: u32,
        cell: &'static str,
        file: SourceFile,
    ) -> Result<Input> {
        let scope = Scope {
            program: "Synthetic",
            cell,
        };
        ledger.create_cell(scope.program, scope.cell)?;
        let capsule = TaskCapsule::new(
            assignment,
            SourceRevision { file, revision: 1 },
            "Synthetic input",
        )?;
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &[1; 32],
            crate::ledger::AssignmentGrants::default(),
        )?;
        let execution = review_execution(
            ledger,
            &capsule,
            scope,
            &format!("a51-input{assignment:03}"),
        )?;
        ledger.finish_director_execution(execution, &capsule, Some(b"synthetic"), None)?;
        Ok(Input {
            capsule,
            scope,
            execution,
        })
    }

    fn review_execution(
        ledger: &mut Ledger,
        capsule: &TaskCapsule,
        scope: Scope<&str>,
        scratch: &str,
    ) -> Result<i64> {
        let execution = ledger.begin_director_execution(capsule, scope, 1, scratch, None)?;
        ledger.acknowledge(execution)?;
        Ok(execution)
    }

    fn assembly(
        ledger: &Ledger,
        manifest: &[u8],
        inputs: [&Input; 3],
        succeeded: bool,
    ) -> Result<i64> {
        ledger.approve_assembly(manifest)?;
        let run = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &read_inputs(ledger, inputs.map(|input| input.execution))?,
            ManagedAssemblyStart::Legacy,
        )?;
        ledger.finish_managed_assembly(run, succeeded, None, None)?;
        Ok(run)
    }

    fn read_inputs(ledger: &Ledger, executions: [i64; 3]) -> Result<Vec<Artifact>> {
        executions
            .into_iter()
            .map(|id| ledger.artifact(id))
            .collect()
    }

    fn draft(ledger: &Ledger, run: i64, input: &Input) -> Result<Draft> {
        Ok(Draft {
            run,
            source_execution: input.execution,
            recipient_assignment: input.capsule.assignment(),
            expires_at: ledger
                .0
                .query_row("SELECT unixepoch() + 60", [], |row| row.get(0))?,
        })
    }

    fn seed_feedback(ledger: &Ledger, draft: &Draft, manifest: &[u8]) -> Result<i64> {
        Ok(ledger.0.query_row(
            "INSERT INTO director_assembly_feedback
             (run, source_execution, recipient_assignment, manifest_digest, recipient_review,
              review_digest, payload_digest, expires_at, policy)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?8) RETURNING id",
            params![
                draft.run,
                draft.source_execution,
                draft.recipient_assignment,
                Sha256::digest(manifest).as_slice(),
                [1_u8; 32],
                Sha256::digest(MESSAGE).as_slice(),
                draft.expires_at,
                POLICY
            ],
            |row| row.get(0),
        )?)
    }

    fn sends(ledger: &Ledger) -> Result<Vec<(i64, i64, bool)>> {
        let mut query = ledger.0.prepare(
            "SELECT approval, execution, acknowledged_at IS NOT NULL
             FROM director_assembly_feedback_sends ORDER BY approval",
        )?;
        Ok(query
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    fn exposure(ledger: &Ledger, assignment: u32) -> Result<Vec<(String, String)>> {
        let mut query = ledger.0.prepare(
            "SELECT program, cell FROM lineage_cell_exposure WHERE lineage = ?1 ORDER BY program, cell",
        )?;
        Ok(query
            .query_map([assignment], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    fn expected_cells(cells: &[&str]) -> Vec<(String, String)> {
        cells
            .iter()
            .map(|cell| ("Synthetic".into(), (*cell).into()))
            .collect()
    }

    #[test]
    fn assembly_recovery_requires_exact_released_lease_and_preserves_ordinary_settlement()
    -> Result<()> {
        use crate::{director, scratch::ScratchRoot};
        use std::fs;

        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program("Synthetic")?;
        ledger.set_program_worker_limit("Synthetic", 2)?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let components = [clamp.execution, invert.execution, severity.execution];
        let reviewed = read_inputs(&ledger, components)?;
        let manifest = b"exact synthetic Assembly manifest";
        ledger.approve_assembly(manifest)?;
        let legacy = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Legacy,
        )?;
        ledger
            .0
            .execute_batch("DROP TABLE director_claude_login_claims; DROP TABLE director_assembly_leases; PRAGMA user_version = 44;")?;
        let mut archived_audit = Vec::new();
        ledger.write_operations_log(None, &mut archived_audit)?;
        assert!(
            String::from_utf8(archived_audit)?
                .contains(&format!("\"id\":\"assembly:{legacy}:started\""))
        );
        drop(ledger);
        let mut ledger = Ledger::create_or_open(&state)?;

        let scratch = ScratchRoot::open(&state)?;
        let mut abandoned = scratch.create_for_program("Synthetic", true)?;
        let abandoned_path = abandoned.path().to_owned();
        abandoned.preserve_for_recovery();
        let crashed = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Reserved(abandoned.assembly_binding()?),
        )?;
        assert!(
            ledger
                .begin_managed_assembly(
                    manifest,
                    "Synthetic",
                    &reviewed,
                    ManagedAssemblyStart::Reserved(abandoned.assembly_binding()?)
                )
                .is_err()
        );
        assert_eq!(
            ledger.pending_assembly_fixture_scratch(crashed, components)?,
            abandoned.assembly_binding()?.scratch
        );
        assert!(
            ledger
                .pending_assembly_fixture_scratch(
                    crashed,
                    [components[0], components[1], components[1]]
                )
                .is_err()
        );
        let mut normal = scratch.create_for_program("Synthetic", true)?;
        normal.preserve_for_recovery();
        let normal_path = normal.path().to_owned();
        let completing = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Reserved(normal.assembly_binding()?),
        )?;
        assert!(scratch.create_for_program("Synthetic", true).is_err());
        let rejected = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Rejected,
        )?;
        let unrelated = scratch.path().join("unrelated");
        fs::write(&unrelated, b"synthetic unrelated scratch")?;

        // Recovery opens its own ledger and cannot acquire either held lease
        // even if the integrating Director has already reaped the guest.
        let recover_while_finishing = scratch.recover()?;
        assert_eq!(
            (
                recover_while_finishing.removed,
                recover_while_finishing.active
            ),
            (0, 2)
        );
        assert_eq!(
            ledger.assembly_result(completing)?.unwrap().outcome,
            "unconfirmed"
        );
        assert!(ledger.finish_assembly(completing, true).is_err());
        assert!(
            ledger
                .finish_managed_assembly(
                    completing,
                    true,
                    None,
                    Some(abandoned.assembly_binding()?)
                )
                .is_err()
        );
        ledger.finish_managed_assembly(completing, true, None, Some(normal.assembly_binding()?))?;
        assert_eq!(scratch.recover()?.active, 2);

        drop(abandoned);
        // A different marker inode with otherwise identical bytes cannot settle this run.
        let original = temporary.path().join("original-lease");
        let marker = abandoned_path.join("lease");
        fs::rename(&marker, &original)?;
        fs::copy(&original, &marker)?;
        assert!(scratch.recover().is_err_and(|error| error.to_string()
            == "abandoned Assembly scratch differs from its exact recorded lease"));
        assert_eq!(
            ledger.assembly_result(crashed)?.unwrap().outcome,
            "unconfirmed"
        );
        fs::rename(original, marker)?;
        let recovered = scratch.recover()?;
        assert_eq!(
            (recovered.removed, recovered.active, recovered.unrecognized),
            (1, 1, 1)
        );
        assert_eq!(ledger.assembly_result(crashed)?.unwrap().outcome, "failed");
        assert!(
            ledger
                .pending_assembly_fixture_scratch(crashed, components)
                .is_err()
        );
        assert_eq!(
            ledger.assembly_result(crashed)?.unwrap().guest_diagnostics,
            None
        );
        assert_eq!(
            ledger.assembly_result(completing)?.unwrap().outcome,
            "compiled and tested"
        );
        assert_eq!(ledger.assembly_result(rejected)?.unwrap().outcome, "failed");
        assert_eq!(
            ledger.assembly_result(legacy)?.unwrap().outcome,
            "unconfirmed"
        );
        assert!(
            ledger
                .finish_managed_assembly(crashed, true, None, None)
                .is_err()
        );
        assert!(
            ledger
                .finish_managed_assembly(rejected, true, None, None)
                .is_err()
        );
        assert!(eligibility(&ledger.0, &draft(&ledger, crashed, &clamp)?).is_err());
        assert!(eligibility(&ledger.0, &draft(&ledger, rejected, &clamp)?).is_err());
        assert!(eligibility(&ledger.0, &draft(&ledger, legacy, &clamp)?).is_err());
        eligibility(&ledger.0, &draft(&ledger, completing, &clamp)?)?;
        let recipient = review_execution(&mut ledger, &clamp.capsule, clamp.scope, "a51-receiver")?;
        seed_feedback(&ledger, &draft(&ledger, crashed, &clamp)?, manifest)?;
        let positive = seed_feedback(&ledger, &draft(&ledger, completing, &clamp)?, manifest)?;
        assert_eq!(ledger.issue_assembly_feedback(crashed, recipient)?, None);
        assert_eq!(
            ledger.issue_assembly_feedback(completing, recipient)?,
            Some(positive)
        );
        assert_eq!(sends(&ledger)?, [(positive, recipient, false)]);
        assert!(!abandoned_path.exists());
        assert_eq!(fs::read(&unrelated)?, b"synthetic unrelated scratch");

        // Simulate interruption during terminal cleanup between unlink and rmdir.
        drop(normal);
        fs::remove_file(normal_path.join("lease"))?;
        assert_eq!(scratch.recover()?.removed, 1);
        assert!(!normal_path.exists());
        assert_eq!(scratch.recover()?.removed, 0);
        let mut audit = Vec::new();
        Ledger::open_read_only(&state)?.write_operations_log(None, &mut audit)?;
        let audit = String::from_utf8(audit)?;
        assert_eq!(
            audit
                .matches(&format!("\"id\":\"assembly-recovery:{crashed}:abandoned\""))
                .count(),
            1
        );
        assert!(!audit.contains(&format!(
            "\"id\":\"assembly-recovery:{completing}:abandoned\""
        )));
        Ok(())
    }

    #[test]
    fn managed_assembly_rechecks_reviewed_artifact_binding_before_recording_inputs() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let components = [clamp.execution, invert.execution, severity.execution];
        let reviewed = read_inputs(&ledger, components)?;
        let manifest = b"synthetic originally reviewed Assembly inputs";
        ledger.approve_assembly(manifest)?;

        let start = || {
            ledger.begin_managed_assembly(
                manifest,
                "Synthetic",
                &reviewed,
                ManagedAssemblyStart::Legacy,
            )
        };
        let assert_rejected = || -> Result<()> {
            assert_eq!(
                start().expect_err("crossed review denied").to_string(),
                format!(
                    "managed Assembly input {} changed after review",
                    clamp.execution
                ),
            );
            let rows: (u32, u32) = ledger.0.query_row(
                "SELECT (SELECT count(*) FROM assembly_runs), (SELECT count(*) FROM director_assembly_inputs)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            assert_eq!(rows, (0, 0));
            Ok(())
        };

        let mut writer = Ledger::create_or_open(directory.path())?;
        let crossed = b"different synthetic bytes";
        let digest = Sha256::digest(crossed);
        writer.0.execute(
            "INSERT INTO artifact_objects VALUES (?1, ?2)",
            params![digest.as_slice(), crossed],
        )?;
        writer.0.execute(
            "UPDATE completed_artifacts SET digest = ?2 WHERE execution = ?1",
            params![clamp.execution, digest.as_slice()],
        )?;
        assert_rejected()?;

        writer.0.execute(
            "UPDATE completed_artifacts SET digest = ?2 WHERE execution = ?1",
            params![clamp.execution, reviewed[0].digest.as_slice()],
        )?;
        writer.create_cell("Synthetic", "Additional restriction")?;
        writer.0.execute(
            "INSERT INTO artifact_cell_restrictions VALUES (?1, 'Synthetic', 'Additional restriction')",
            [clamp.execution],
        )?;
        assert_rejected()?;

        let reviewed = read_inputs(&ledger, components)?;
        let manifest = b"synthetic revised Assembly inputs";
        ledger.approve_assembly(manifest)?;
        let run = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Legacy,
        )?;
        assert!(
            ledger
                .finish_managed_assembly(run, true, None, None)
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn assembly_staging_requires_current_inputs_and_holds_the_writer_until_sent() -> Result<()> {
        use crate::scratch::ScratchRoot;
        use std::{cell::Cell, time::Duration};

        let directory = tempfile::tempdir()?;
        let state = directory.path().join("director");
        crate::director::report(Some(&state), true)?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let reviewed = read_inputs(
            &ledger,
            [clamp.execution, invert.execution, severity.execution],
        )?;
        let scratch = ScratchRoot::open(&state)?;
        let active = scratch.create_for_program("Synthetic", true)?;
        let other = scratch.create_for_program("Synthetic", true)?;
        let manifest = b"exact synthetic Assembly manifest";
        ledger.approve_assembly(manifest)?;
        let run = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Reserved(active.assembly_binding()?),
        )?;
        let sent = Cell::new(false);
        let record_send = || {
            sent.set(true);
            Ok(())
        };
        assert!(
            ledger
                .send_managed_assembly_inputs(
                    run,
                    &reviewed,
                    other.assembly_binding()?,
                    record_send
                )
                .is_err()
        );
        assert!(!sent.get());

        let mut writer = Ledger::create_or_open(&state)?;
        writer.0.busy_timeout(Duration::ZERO)?;
        ledger.send_managed_assembly_inputs(run, &reviewed, active.assembly_binding()?, || {
            let error = writer.revoke_execution_tree(clamp.execution).unwrap_err();
            let sqlite_error = error.downcast_ref::<rusqlite::Error>().unwrap();
            assert_eq!(
                sqlite_error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            record_send()
        })?;
        assert!(sent.replace(false));
        ledger.finish_managed_assembly(run, true, None, Some(active.assembly_binding()?))?;

        let pending = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Reserved(other.assembly_binding()?),
        )?;
        writer.revoke_execution_tree(clamp.execution)?;
        assert!(
            ledger
                .send_managed_assembly_inputs(
                    pending,
                    &reviewed,
                    other.assembly_binding()?,
                    record_send
                )
                .is_err()
        );
        assert!(!sent.get());
        ledger.finish_managed_assembly(pending, false, None, Some(other.assembly_binding()?))?;
        active.close()?;
        other.close()?;
        assert_eq!(ledger.assembly_result(pending)?.unwrap().outcome, "failed");
        Ok(())
    }

    #[test]
    fn persists_only_exact_bounded_managed_guest_failure() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let components = [clamp.execution, invert.execution, severity.execution];
        let reviewed = read_inputs(&ledger, components)?;
        let manifest = b"synthetic managed Assembly manifest";
        ledger.approve_assembly(manifest)?;

        let legacy_run = ledger.begin_assembly(manifest, true)?;
        assert!(
            ledger
                .finish_managed_assembly(legacy_run, false, Some(b"invalid"), None)
                .is_err()
        );
        ledger.finish_assembly(legacy_run, false)?;
        ledger.0.execute_batch(
            "DROP TABLE director_claude_login_claims; DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics; PRAGMA user_version = 41;",
        )?;
        drop(ledger);

        let ledger = Ledger::create_or_open(&path)?;
        let legacy = ledger.assembly_result(legacy_run)?.unwrap();
        assert_eq!(legacy.outcome, "failed");
        assert_eq!(legacy.guest_diagnostics, None);

        let run = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Legacy,
        )?;
        let diagnostics = b"compiler bytes\x00\xff";
        for invalid in [&b""[..], &vec![b'x'; area51::agent::MAX_ARTIFACT_BYTES + 1]] {
            assert!(
                ledger
                    .finish_managed_assembly(run, false, Some(invalid), None)
                    .is_err()
            );
        }
        assert!(
            ledger
                .finish_managed_assembly(run, true, Some(diagnostics), None)
                .is_err()
        );
        let unconfirmed = ledger.assembly_result(run)?.unwrap();
        assert_eq!(unconfirmed.outcome, "unconfirmed");
        assert_eq!(unconfirmed.guest_diagnostics, None);
        ledger.finish_managed_assembly(run, false, Some(diagnostics), None)?;
        assert!(
            ledger
                .finish_managed_assembly(run, false, Some(b"overwritten"), None)
                .is_err()
        );

        let host_failure = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Legacy,
        )?;
        ledger.finish_managed_assembly(host_failure, false, None, None)?;
        let success = ledger.begin_managed_assembly(
            manifest,
            "Synthetic",
            &reviewed,
            ManagedAssemblyStart::Legacy,
        )?;
        ledger.finish_managed_assembly(success, true, None, None)?;
        let mut blocked = Vec::new();
        for (succeeded, guest_diagnostics) in [(true, None), (false, Some(diagnostics.as_slice()))]
        {
            let run = ledger.begin_managed_assembly(
                manifest,
                "Synthetic",
                &reviewed,
                ManagedAssemblyStart::Legacy,
            )?;
            assert!(!ledger.settle_managed_assembly(
                run,
                succeeded,
                guest_diagnostics,
                None,
                || false
            )?);
            blocked.push(run);
        }
        drop(ledger);

        let reopened = Ledger::open_read_only(&path)?;
        for blocked in blocked {
            let result = reopened.assembly_result(blocked)?.unwrap();
            assert_eq!(result.outcome, "failed");
            assert_eq!(result.guest_diagnostics, None);
        }
        let result = reopened.assembly_result(run)?.unwrap();
        assert_eq!(result.outcome, "failed");
        assert_eq!(result.manifest.as_bytes(), manifest);
        assert_eq!(
            result.guest_diagnostics.as_deref(),
            Some(diagnostics.as_slice())
        );
        assert_eq!(
            reopened
                .assembly_result(host_failure)?
                .unwrap()
                .guest_diagnostics,
            None
        );
        let successful = reopened.assembly_result(success)?.unwrap();
        assert_eq!(successful.outcome, "compiled and tested");
        assert_eq!(successful.guest_diagnostics, None);
        Ok(())
    }

    #[test]
    fn console_feedback_requires_exact_draft_director_and_current_eligible_manifest() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let state = directory.path().join("state");
        crate::director::report(Some(&state), true)?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let manifest = b"synthetic managed Assembly manifest";
        let run = assembly(&ledger, manifest, [&clamp, &invert, &severity], true)?;
        let stale_run = assembly(&ledger, manifest, [&clamp, &invert, &severity], true)?;
        let draft_file = directory.path().join("feedback.json");
        let write_draft = |prepared: &Draft| -> Result<Vec<u8>> {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "run": prepared.run,
                "source_execution": prepared.source_execution,
                "recipient_assignment": prepared.recipient_assignment,
                "expires_at": prepared.expires_at,
            }))?;
            std::fs::write(&draft_file, &bytes)?;
            Ok(bytes)
        };
        let prepared = draft(&ledger, run, &clamp)?;
        let exact = write_draft(&prepared)?;
        let identity = with_verified_state(&state, false, |_, director| Ok(director))?;
        let preview = preview_for_director(&state, &draft_file, identity)?;
        assert_eq!(
            preview.rendered,
            eligibility(&ledger.0, &prepared)?.preview(&prepared, &identity)
        );
        let mut crossed = identity;
        crossed[0] ^= 1;
        let database = state.join(super::super::DATABASE);
        let before = std::fs::read(&database)?;
        assert!(preview_for_director(&state, &draft_file, crossed).is_err());
        assert!(approve_for_director(&state, &draft_file, crossed, &preview).is_err());
        let mut changed = exact.clone();
        changed.push(b'\n');
        std::fs::write(&draft_file, changed)?;
        assert!(approve_for_director(&state, &draft_file, identity, &preview).is_err());
        assert_eq!(std::fs::read(database)?, before);
        std::fs::write(&draft_file, exact)?;
        assert_eq!(
            approve_for_director(&state, &draft_file, identity, &preview)?,
            (run, clamp.capsule.assignment())
        );
        assert!(approve_for_director(&state, &draft_file, identity, &preview).is_err());

        let stale = draft(&ledger, stale_run, &clamp)?;
        write_draft(&stale)?;
        let preview = preview_for_director(&state, &draft_file, identity)?;
        ledger.revoke_execution_tree(invert.execution)?;
        assert!(approve_for_director(&state, &draft_file, identity, &preview).is_err());
        assert_eq!(
            ledger.0.query_row(
                "SELECT count(*) FROM director_assembly_feedback",
                [],
                |row| row.get::<_, u32>(0)
            )?,
            1
        );
        assert!(sends(&ledger)?.is_empty());
        Ok(())
    }

    #[test]
    fn feedback_cannot_add_both_prohibited_labels_at_once() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let manifest = b"synthetic managed Assembly manifest";
        let run = assembly(&ledger, manifest, [&clamp, &invert, &severity], true)?;
        let approval = seed_feedback(&ledger, &draft(&ledger, run, &clamp)?, manifest)?;
        let recipient = review_execution(&mut ledger, &clamp.capsule, clamp.scope, "a51-pair0001")?;
        assert_eq!(
            exposure(&ledger, clamp.capsule.assignment())?,
            expected_cells(&["Clamp"])
        );

        // Another Program with the same Cell names has no bearing on this Assembly.
        ledger.create_program("Other")?;
        ledger.create_cell("Other", "Invert")?;
        ledger.create_cell("Other", "Severity")?;
        super::super::lineage::approve_fixture(&ledger, "Other", "Invert", "Severity")?;
        let other_run = assembly(&ledger, manifest, [&clamp, &invert, &severity], true)?;
        let positive = seed_feedback(&ledger, &draft(&ledger, other_run, &invert)?, manifest)?;
        let other_recipient =
            review_execution(&mut ledger, &invert.capsule, invert.scope, "a51-pair0002")?;
        assert_eq!(
            ledger.issue_assembly_feedback(other_run, other_recipient)?,
            Some(positive)
        );

        super::super::lineage::approve_fixture(&ledger, "Synthetic", "Invert", "Severity")?;
        assert_eq!(ledger.issue_assembly_feedback(run, recipient)?, None);
        assert_eq!(sends(&ledger)?, [(positive, other_recipient, false)]);
        assert_eq!(
            exposure(&ledger, clamp.capsule.assignment())?,
            expected_cells(&["Clamp"])
        );
        assert_ne!(approval, positive);
        Ok(())
    }

    #[test]
    fn unconfirmed_feedback_still_consumes_authority_and_counts_toward_exposure() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let manifest = b"synthetic managed Assembly manifest";
        let run = assembly(&ledger, manifest, [&clamp, &invert, &severity], true)?;
        let approved = seed_feedback(&ledger, &draft(&ledger, run, &clamp)?, manifest)?;
        seed_feedback(&ledger, &draft(&ledger, run, &invert)?, manifest)?;
        let first = review_execution(&mut ledger, &clamp.capsule, clamp.scope, "a51-first001")?;
        let second = review_execution(&mut ledger, &clamp.capsule, clamp.scope, "a51-retry001")?;
        assert_eq!(ledger.issue_assembly_feedback(run, first)?, Some(approved));
        let reopened = Ledger::open_for_launch(&path)?;
        assert_eq!(reopened.issue_assembly_feedback(run, second)?, None);
        assert!(
            reopened
                .acknowledge_assembly_feedback(approved, second)
                .is_err()
        );
        assert_eq!(sends(&reopened)?, [(approved, first, false)]);
        assert_eq!(
            exposure(&reopened, clamp.capsule.assignment())?,
            expected_cells(&["Clamp", "Invert", "Severity"])
        );

        ledger.approve_lineage_limit(invert.capsule.assignment(), 2)?;
        let limited = review_execution(&mut ledger, &invert.capsule, invert.scope, "a51-limit001")?;
        assert_eq!(ledger.issue_assembly_feedback(run, limited)?, None);
        assert_eq!(sends(&ledger)?, [(approved, first, false)]);
        assert_eq!(
            exposure(&ledger, invert.capsule.assignment())?,
            expected_cells(&["Invert"])
        );
        ledger.revoke_execution_tree(severity.execution)?;
        assert!(
            ledger
                .acknowledge_assembly_feedback(approved, first)
                .is_err()
        );
        assert_eq!(sends(&ledger)?, [(approved, first, false)]);
        Ok(())
    }

    #[test]
    fn assembly_feedback_reservation_rechecks_expiry_after_projection() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut ledger = Ledger::create_or_open(&directory.path().join("state"))?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let manifest = b"synthetic managed Assembly manifest";
        let run = assembly(&ledger, manifest, [&clamp, &invert, &severity], true)?;
        let recipient = review_execution(&mut ledger, &clamp.capsule, clamp.scope, "a51-clock001")?;
        let approval = seed_feedback(&ledger, &draft(&ledger, run, &clamp)?, manifest)?;
        let tx = ledger
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let projected = super::super::lineage::projected(
            &tx,
            recipient,
            super::super::lineage::Incoming::Assembly(run),
        )?;
        assert_eq!(projected.cells, 3);

        // The final reservation must refuse either cutoff even when the
        // historical projection was permitted.
        tx.execute_batch(
            "SAVEPOINT expired_review;
             DROP TRIGGER director_assembly_feedback_no_update;
             UPDATE director_assembly_feedback SET expires_at = unixepoch();",
        )?;
        assert!(!reserve_attempt(&tx, approval, recipient)?);
        tx.execute_batch(
            "ROLLBACK TO expired_review; RELEASE expired_review;
             SAVEPOINT expired_worker;
             DROP TRIGGER director_execution_expiry_no_update;",
        )?;
        tx.execute(
            "UPDATE director_execution_runs SET effective_expires_at = unixepoch()
             WHERE execution = ?1",
            [recipient],
        )?;
        assert!(!reserve_attempt(&tx, approval, recipient)?);
        tx.execute_batch("ROLLBACK TO expired_worker; RELEASE expired_worker;")?;
        tx.commit()?;
        assert!(sends(&ledger)?.is_empty());
        assert_eq!(
            exposure(&ledger, clamp.capsule.assignment())?,
            expected_cells(&["Clamp"])
        );
        assert_eq!(
            ledger.issue_assembly_feedback(run, recipient)?,
            Some(approval)
        );
        assert_eq!(ledger.issue_assembly_feedback(run, recipient)?, None);
        Ok(())
    }

    #[test]
    fn expired_assembly_feedback_preserves_unconfirmed_delivery() -> Result<()> {
        use std::time::{Duration, Instant};

        let directory = tempfile::tempdir()?;
        let mut ledger = Ledger::create_or_open(&directory.path().join("state"))?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let manifest = b"synthetic managed Assembly manifest";
        let run = assembly(&ledger, manifest, [&clamp, &invert, &severity], true)?;
        let recipient = review_execution(&mut ledger, &clamp.capsule, clamp.scope, "a51-expire01")?;
        let mut reviewed = draft(&ledger, run, &clamp)?;
        reviewed.expires_at = ledger
            .0
            .query_row("SELECT unixepoch() + 3", [], |row| row.get(0))?;
        let approval = seed_feedback(&ledger, &reviewed, manifest)?;
        assert_eq!(
            ledger.issue_assembly_feedback(run, recipient)?,
            Some(approval)
        );

        ledger.require_assembly_feedback_attempt_current(approval, recipient)?;
        assert!(
            ledger
                .require_assembly_feedback_attempt_current(approval, clamp.execution)
                .is_err()
        );
        let start = Instant::now();
        while !super::super::assignment::deadline_passed(&ledger.0, Some(reviewed.expires_at))? {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            ledger
                .acknowledge_assembly_feedback(approval, recipient)
                .is_err()
        );
        assert!(
            ledger
                .require_assembly_feedback_attempt_current(approval, recipient)
                .is_err_and(|error| error.to_string()
                    == "reserved Assembly feedback is no longer available to send")
        );
        assert_eq!(sends(&ledger)?, [(approval, recipient, false)]);
        assert_eq!(ledger.issue_assembly_feedback(run, recipient)?, None);
        assert_eq!(
            exposure(&ledger, clamp.capsule.assignment())?,
            expected_cells(&["Clamp", "Invert", "Severity"])
        );
        Ok(())
    }

    #[test]
    fn failed_results_and_repeated_assemblies_cannot_expand_retry_lineage_exposure() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program("Synthetic")?;
        let clamp = input(&mut ledger, 1, "Clamp", SourceFile::Clamp)?;
        let invert = input(&mut ledger, 2, "Invert", SourceFile::Invert)?;
        let severity = input(&mut ledger, 3, "Severity", SourceFile::Severity)?;
        let alternate = input(&mut ledger, 4, "Alternate", SourceFile::Severity)?;
        ledger.approve_lineage_limit(clamp.capsule.assignment(), 3)?;
        ledger.approve_lineage_limit(invert.capsule.assignment(), 3)?;

        let failed_manifest = b"synthetic failed Assembly manifest";
        let first_manifest = b"synthetic first successful Assembly manifest";
        let next_manifest = b"synthetic successful alternative Assembly manifest";
        let failed = assembly(
            &ledger,
            failed_manifest,
            [&clamp, &invert, &alternate],
            false,
        )?;
        let first = assembly(&ledger, first_manifest, [&clamp, &invert, &severity], true)?;
        let next = assembly(&ledger, next_manifest, [&clamp, &invert, &alternate], true)?;

        let rejected = draft(&ledger, failed, &clamp)?;
        assert_eq!(
            eligibility(&ledger.0, &rejected)
                .err()
                .map(|error| error.to_string())
                .as_deref(),
            Some(
                "Assembly feedback requires the exact contributing root Assignment from a successful managed Assembly"
            )
        );
        // Seed an otherwise exact row to verify issuance checks the outcome
        // independently of the Director review path.
        let failed_approval = seed_feedback(&ledger, &rejected, failed_manifest)?;
        let first_draft = draft(&ledger, first, &clamp)?;
        let next_draft = draft(&ledger, next, &clamp)?;
        let independent_draft = draft(&ledger, next, &invert)?;
        for draft in [&first_draft, &next_draft, &independent_draft] {
            eligibility(&ledger.0, draft)?;
        }
        let first_approval = seed_feedback(&ledger, &first_draft, first_manifest)?;
        let next_approval = seed_feedback(&ledger, &next_draft, next_manifest)?;
        let independent_approval = seed_feedback(&ledger, &independent_draft, next_manifest)?;

        let first_execution =
            review_execution(&mut ledger, &clamp.capsule, clamp.scope, "a51-first001")?;
        let retry = review_execution(&mut ledger, &clamp.capsule, clamp.scope, "a51-retry001")?;
        for execution in [first_execution, retry] {
            assert_eq!(ledger.issue_assembly_feedback(failed, execution)?, None);
            assert!(
                ledger
                    .acknowledge_assembly_feedback(failed_approval, execution)
                    .is_err()
            );
        }
        assert!(sends(&ledger)?.is_empty());
        assert_eq!(
            exposure(&ledger, clamp.capsule.assignment())?,
            expected_cells(&["Clamp"])
        );

        assert_eq!(
            ledger.issue_assembly_feedback(first, first_execution)?,
            Some(first_approval)
        );
        ledger.acknowledge_assembly_feedback(first_approval, first_execution)?;
        assert!(
            ledger
                .acknowledge_assembly_feedback(first_approval, first_execution)
                .is_err()
        );
        let reopened = Ledger::open_for_launch(&path)?;
        for execution in [first_execution, retry] {
            assert_eq!(reopened.issue_assembly_feedback(failed, execution)?, None);
            assert_eq!(reopened.issue_assembly_feedback(first, execution)?, None);
            assert_eq!(reopened.issue_assembly_feedback(next, execution)?, None);
            assert!(
                reopened
                    .acknowledge_assembly_feedback(next_approval, execution)
                    .is_err()
            );
        }
        assert_eq!(sends(&reopened)?, [(first_approval, first_execution, true)]);
        assert_eq!(
            exposure(&reopened, clamp.capsule.assignment())?,
            expected_cells(&["Clamp", "Invert", "Severity"])
        );

        // The same alternative success is authorized for a lineage whose
        // previous disclosures leave room for the alternate Cell.
        let independent =
            review_execution(&mut ledger, &invert.capsule, invert.scope, "a51-other001")?;
        assert_eq!(
            ledger.issue_assembly_feedback(next, independent)?,
            Some(independent_approval)
        );
        ledger.acknowledge_assembly_feedback(independent_approval, independent)?;
        assert_eq!(
            sends(&reopened)?,
            [
                (first_approval, first_execution, true),
                (independent_approval, independent, true)
            ]
        );
        assert_eq!(
            exposure(&reopened, invert.capsule.assignment())?,
            expected_cells(&["Alternate", "Clamp", "Invert"])
        );
        assert_eq!(
            exposure(&reopened, clamp.capsule.assignment())?,
            expected_cells(&["Clamp", "Invert", "Severity"])
        );
        Ok(())
    }
}
