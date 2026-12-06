//! Durable consumption of one exact task-free Claude login review.
//!
//! Snapshots retain committed receipts and are read-only. Restoring a live
//! Director database to a pre-claim image is outside this local replay gate.

use std::{io, time::Instant};

use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};
use rusqlite::{Connection, TransactionBehavior, params};

use super::{DIRECTOR_APPLICATION_ID, Ledger, pragma};
use crate::Result;

pub(super) const SCHEMA: &str = "
CREATE TABLE director_claude_login_claims (
    execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    issuance BLOB NOT NULL UNIQUE CHECK(length(issuance) = 16 AND issuance <> zeroblob(16)),
    review_digest BLOB NOT NULL UNIQUE CHECK(length(review_digest) = 32),
    claimed_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER director_claude_login_claim_no_update
    BEFORE UPDATE ON director_claude_login_claims
    BEGIN SELECT RAISE(ABORT, 'Claude login claim is immutable'); END;
CREATE TRIGGER director_claude_login_claim_no_delete
    BEFORE DELETE ON director_claude_login_claims
    BEGIN SELECT RAISE(ABORT, 'Claude login claim is immutable'); END;";

pub(crate) struct ClaudeLoginBinding {
    pub(crate) director: [u8; 16],
    pub(crate) execution: i64,
    pub(crate) assignment: u32,
    pub(crate) issuance: [u8; 16],
    pub(crate) review_digest: [u8; 32],
    pub(crate) expires_at: i64,
}

/// Fixed internal approval metadata. It must never be staged as a task capsule.
pub(crate) fn claude_login_marker(assignment: u32) -> io::Result<TaskCapsule> {
    TaskCapsule::new(
        assignment,
        SourceRevision {
            file: SourceFile::Clamp,
            revision: 1,
        },
        "Task-free offline Claude Enterprise login launch.",
    )
}

impl Ledger {
    pub(crate) fn require_claude_login_claim_available(
        &self,
        review: &ClaudeLoginBinding,
    ) -> Result<()> {
        require_available(&self.0, review)
    }

    pub(crate) fn consume_claude_login_claim(
        &mut self,
        review: &ClaudeLoginBinding,
        deadline: Instant,
    ) -> Result<()> {
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_monotonic_time(deadline)?;
        require_available(&transaction, review)?;
        let inserted = transaction.execute(
            "INSERT INTO director_claude_login_claims(execution, issuance, review_digest)
             SELECT ?1, ?2, ?3 WHERE ?4 > unixepoch()",
            params![
                review.execution,
                review.issuance,
                review.review_digest,
                review.expires_at
            ],
        )?;
        if inserted != 1 {
            return Err(denied("Claude login review expired before claim").into());
        }
        require_monotonic_time(deadline)?;
        transaction.commit()?;
        // A commit that took us past the deadline leaves the claim consumed.
        require_monotonic_time(deadline)?;
        Ok(())
    }
}

fn require_available(connection: &Connection, review: &ClaudeLoginBinding) -> Result<()> {
    if pragma(connection, "application_id")? != DIRECTOR_APPLICATION_ID {
        return Err(denied("Claude login requires its Director-bound ledger").into());
    }
    let mut marker = Vec::new();
    claude_login_marker(review.assignment)?.write(&mut marker)?;
    let (eligible, consumed): (bool, bool) = connection.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM director_execution_runs run
            JOIN executions e ON e.id = run.execution
            JOIN director_assignment_reviews approval ON approval.assignment = e.assignment
            JOIN approvals approved_marker ON approved_marker.assignment = e.assignment
            JOIN director_ledger_origin origin ON origin.singleton = 1
            WHERE run.execution = ?1 AND e.assignment = ?2 AND origin.director = ?3
              AND approval.review_digest = ?4 AND approved_marker.capsule = ?5
              AND run.effective_expires_at = ?6 AND approval.expires_at = ?6 AND ?6 > unixepoch()
              AND run.outcome IS NULL AND approval.replace_output = 0 AND approval.component_check = 0
              AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
              AND NOT EXISTS (SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')
              AND NOT EXISTS (SELECT 1 FROM archive_assignment_grants WHERE assignment = ?2)
              AND NOT EXISTS (SELECT 1 FROM director_archive_proposal_grants WHERE assignment = ?2)
              AND NOT EXISTS (SELECT 1 FROM director_source_grants WHERE assignment = ?2)
              AND NOT EXISTS (SELECT 1 FROM named_source_grants WHERE assignment = ?2)
              AND NOT EXISTS (SELECT 1 FROM commission_grants WHERE parent_assignment = ?2 OR child_assignment = ?2)
              AND NOT EXISTS (SELECT 1 FROM director_contractor_reviews WHERE assignment = ?2)
              AND NOT EXISTS (SELECT 1 FROM inference_bindings WHERE execution = ?1)
         ), EXISTS (
            SELECT 1 FROM director_claude_login_claims
            WHERE execution = ?1 OR review_digest = ?4 OR issuance = ?7
         )",
        params![
            review.execution,
            review.assignment,
            review.director,
            review.review_digest,
            marker,
            review.expires_at,
            review.issuance,
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if !eligible {
        return Err(denied("no exact, current task-free Claude login approval").into());
    }
    if consumed {
        return Err(denied("Claude login launch review was already consumed").into());
    }
    Ok(())
}

fn require_monotonic_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(denied(
            "Claude login launch attempt is outside its monotonic window",
        ));
    }
    Ok(())
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    use std::{fs, time::Duration};

    use super::*;
    use crate::ledger::{AssignmentGrants, DATABASE, SCHEMA_VERSION, Scope};

    #[test]
    fn version_51_migrates_and_snapshots_keep_receipts_without_live_authority() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        // macOS can report the temporary directory through the /var alias.
        // Use its real path so this fixture exercises the SQLite no-follow
        // policy rather than tripping it on a system-owned ancestor symlink.
        let root = temporary.path().canonicalize()?;
        let state = root.join("director");
        crate::director::report(Some(&state), true)?;
        let director = crate::director::with_verified_state(&state, false, |_, id| Ok(id))?;
        let ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Synthetic login schema migration",
            cell: "Receipt",
        };
        ledger.create_program(scope.program)?;
        let mut ledger = ledger;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.0.pragma_update(None, "user_version", 51)?;
        assert!(Ledger::create_or_open(&state).is_err());
        assert_eq!(pragma(&ledger.0, "user_version")?, 51);
        ledger
            .0
            .execute_batch("DROP TABLE director_claude_login_claims;")?;
        let historical = tempfile::tempdir_in(&root)?;
        let historical_image = historical.path().join(DATABASE);
        fs::File::create_new(&historical_image)?;
        fs::set_permissions(
            &historical_image,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;
        ledger.write_snapshot(&historical_image)?;
        let historical_reader = Ledger::open_snapshot(&historical_image)?;
        assert_eq!(pragma(&historical_reader.0, "user_version")?, 51);
        historical_reader.write_organization(&mut Vec::new())?;
        assert!(Ledger::open_for_launch(historical.path()).is_err());
        drop(ledger);

        let mut ledger = Ledger::create_or_open(&state)?;
        assert_eq!(pragma(&ledger.0, "user_version")?, SCHEMA_VERSION);
        let marker = claude_login_marker(701)?;
        let expires_at: i64 = ledger
            .0
            .query_row("SELECT unixepoch() + 60", [], |row| row.get(0))?;
        ledger.approve_director_assignment(
            &marker,
            scope,
            &[7; 32],
            AssignmentGrants {
                expires_at: Some(expires_at),
                ..AssignmentGrants::default()
            },
        )?;
        let execution =
            ledger.begin_director_execution(&marker, scope, 42, "schemaclaim1", None)?;
        let mut exact = ClaudeLoginBinding {
            director,
            execution,
            assignment: marker.assignment(),
            issuance: [2; 16],
            review_digest: [7; 32],
            expires_at,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        assert!(
            ledger
                .consume_claude_login_claim(&exact, Instant::now())
                .is_err()
        );
        exact.expires_at -= 60;
        assert!(ledger.consume_claude_login_claim(&exact, deadline).is_err());
        exact.expires_at = expires_at;
        ledger.consume_claude_login_claim(&exact, deadline)?;
        assert!(
            ledger
                .0
                .execute("DELETE FROM director_claude_login_claims", [])
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute("UPDATE director_claude_login_claims SET claimed_at = 0", [])
                .is_err()
        );

        let archive = tempfile::tempdir_in(&root)?;
        let archive_file = tempfile::NamedTempFile::new_in(archive.path())?;
        ledger.write_snapshot(archive_file.path())?;
        let archive_image = archive.path().join(DATABASE);
        archive_file
            .persist(&archive_image)
            .map_err(|error| error.error)?;
        let archived_reader = Ledger::open_snapshot(&archive_image)?;
        let receipt: (i64, Vec<u8>, Vec<u8>) = archived_reader.0.query_row(
            "SELECT execution, issuance, review_digest FROM director_claude_login_claims",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(
            receipt,
            (
                execution,
                exact.issuance.to_vec(),
                exact.review_digest.to_vec()
            )
        );
        assert!(Ledger::open_for_launch(archive.path()).is_err());
        let mut reopened = Ledger::open_for_launch(&state)?;
        assert!(
            reopened
                .consume_claude_login_claim(&exact, deadline)
                .is_err()
        );
        Ok(())
    }
}
