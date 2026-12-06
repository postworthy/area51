//! One-use Claude recipient approval for an ordinary synthetic Assignment.
//! Like task-free login receipts, consumption is committed before any guest or
//! profile use. A crash burns the claim. A pre-claim backup cannot attest replay.

use rusqlite::params;

use super::Ledger;
use crate::Result;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS director_claude_recipient_claims (
    assignment INTEGER PRIMARY KEY REFERENCES director_contractor_reviews(assignment),
    review_digest BLOB NOT NULL UNIQUE CHECK(length(review_digest) = 32),
    claimed_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER IF NOT EXISTS director_claude_recipient_claim_no_update
    BEFORE UPDATE ON director_claude_recipient_claims
    BEGIN SELECT RAISE(ABORT, 'Claude recipient claim is immutable'); END;
CREATE TRIGGER IF NOT EXISTS director_claude_recipient_claim_no_delete
    BEFORE DELETE ON director_claude_recipient_claims
    BEGIN SELECT RAISE(ABORT, 'Claude recipient claim is immutable'); END;";

pub(crate) struct ClaudeRecipientClaim {
    assignment: u32,
    director: [u8; 16],
    review: [u8; 32],
}

impl Ledger {
    pub(crate) fn consume_director_claude_recipient(
        &self,
        director: [u8; 16],
        assignment: u32,
        assignment_review: &[u8; 32],
        recipient_review: &[u8; 32],
    ) -> Result<ClaudeRecipientClaim> {
        self.require_assignment_current(assignment)?;
        self.require_director_root(assignment)?;
        let changed = self.0.execute(
            "INSERT INTO director_claude_recipient_claims(assignment, review_digest)
             SELECT r.assignment, r.review_digest FROM director_contractor_reviews r
             JOIN director_assignment_reviews a ON a.assignment = r.assignment
             JOIN director_ledger_origin origin ON origin.singleton = 1
             JOIN director_source_grants source ON source.assignment = r.assignment
             WHERE origin.director = ?1 AND r.assignment = ?2
               AND a.review_digest = ?3 AND r.review_digest = ?4
               AND (a.expires_at IS NULL OR a.expires_at > unixepoch())
               AND a.replace_output = 0 AND a.component_check = 0
               AND NOT EXISTS (SELECT 1 FROM archive_assignment_grants WHERE assignment = ?2)
               AND NOT EXISTS (SELECT 1 FROM director_archive_proposal_grants WHERE assignment = ?2)
               AND NOT EXISTS (SELECT 1 FROM named_source_grants WHERE assignment = ?2)
               AND NOT EXISTS (SELECT 1 FROM commission_grants WHERE parent_assignment = ?2 OR child_assignment = ?2)
             ON CONFLICT DO NOTHING",
            params![
                director.as_slice(),
                assignment,
                assignment_review.as_slice(),
                recipient_review.as_slice()
            ],
        )?;
        if changed != 1 {
            return Err("retained Claude recipient has no unused exact Director approval".into());
        }
        Ok(ClaudeRecipientClaim {
            assignment,
            director,
            review: *recipient_review,
        })
    }
}

impl ClaudeRecipientClaim {
    pub(crate) fn bind(self, ledger: &Ledger, execution: i64) -> Result<()> {
        let changed = ledger.0.execute(
            "INSERT INTO director_contractor_runs(execution, assignment)
             SELECT run.execution, claim.assignment FROM director_execution_runs run
             JOIN executions e ON e.id = run.execution
             JOIN director_claude_recipient_claims claim ON claim.assignment = e.assignment
             JOIN director_ledger_origin origin ON origin.singleton = 1
             WHERE run.execution = ?1 AND claim.assignment = ?2
               AND claim.review_digest = ?3 AND origin.director = ?4
               AND run.outcome IS NULL
               AND (run.effective_expires_at IS NULL OR run.effective_expires_at > unixepoch())
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
               AND NOT EXISTS (SELECT 1 FROM director_contractor_runs WHERE assignment = ?2)
               AND NOT EXISTS (SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')",
            params![
                execution,
                self.assignment,
                self.review.as_slice(),
                self.director.as_slice()
            ],
        )?;
        if changed != 1 {
            return Err("exact retained Claude recipient claim cannot bind this execution".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{AssignmentGrants, SCHEMA_VERSION, Scope, pragma};
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    const ASSIGNMENT: u32 = 77;
    const ASSIGNMENT_REVIEW: [u8; 32] = [3; 32];
    const RECIPIENT_REVIEW: [u8; 32] = [4; 32];

    #[test]
    fn claude_recipient_claim_migrates_and_fails_closed_on_replay() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let state = temp.path().canonicalize()?.join("director");
        crate::director::report(Some(&state), true)?;
        let director = crate::director::with_verified_state(&state, false, |_, id| Ok(id))?;
        let ledger = Ledger::create_or_open(&state)?;
        ledger.0.execute_batch(
            "DROP TABLE director_claude_recipient_claims; PRAGMA user_version = 52;",
        )?;
        drop(ledger);
        let mut ledger = Ledger::create_or_open(&state)?;
        assert_eq!(pragma(&ledger.0, "user_version")?, SCHEMA_VERSION);
        let scope = Scope {
            program: "Synthetic recipient",
            cell: "Fixture",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let target = SourceRevision {
            file: SourceFile::Clamp,
            revision: 1,
        };
        let capsule = TaskCapsule::new(ASSIGNMENT, target, "Return an inert synthetic artifact.")?;
        ledger.publish_source(scope, target, "pub fn score() -> u16 { 1 }\n")?;
        let input = ledger.reviewable_source(scope, target)?;
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &ASSIGNMENT_REVIEW,
            AssignmentGrants {
                source_input: Some(&input),
                ..Default::default()
            },
        )?;
        let consume = |ledger: &Ledger| {
            ledger.consume_director_claude_recipient(
                director,
                ASSIGNMENT,
                &ASSIGNMENT_REVIEW,
                &RECIPIENT_REVIEW,
            )
        };
        assert!(consume(&ledger).is_err());
        ledger.approve_director_contractor(ASSIGNMENT, &RECIPIENT_REVIEW)?;
        for (owner, ordinary, recipient) in [
            ([9; 16], ASSIGNMENT_REVIEW, RECIPIENT_REVIEW),
            (director, [9; 32], RECIPIENT_REVIEW),
            (director, ASSIGNMENT_REVIEW, [9; 32]),
        ] {
            assert!(
                ledger
                    .consume_director_claude_recipient(owner, ASSIGNMENT, &ordinary, &recipient)
                    .is_err()
            );
        }
        let claim = consume(&ledger)?;
        assert!(consume(&ledger).is_err());
        let execution =
            ledger.begin_director_execution(&capsule, scope, 1, "a51-claude01", None)?;
        claim.bind(&ledger, execution)?;
        assert!(
            ledger
                .0
                .execute("DELETE FROM director_claude_recipient_claims", [])
                .is_err()
        );
        drop(ledger);
        let reopened = Ledger::open_for_launch(&state)?;
        assert!(consume(&reopened).is_err());
        Ok(())
    }
}
