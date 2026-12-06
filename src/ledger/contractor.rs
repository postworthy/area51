//! Managed contractor approvals and execution bindings.

use rusqlite::params;

use crate::Result;

use super::Ledger;

pub(super) const SCHEMA: &str = "
CREATE TABLE director_contractor_reviews (
    assignment INTEGER PRIMARY KEY REFERENCES director_assignment_reviews(assignment),
    review_digest BLOB NOT NULL CHECK(length(review_digest) = 32)
) STRICT;
CREATE TRIGGER director_contractor_reviews_no_update BEFORE UPDATE ON director_contractor_reviews
    BEGIN SELECT RAISE(ABORT, 'managed contractor review is immutable'); END;
CREATE TRIGGER director_contractor_reviews_no_delete BEFORE DELETE ON director_contractor_reviews
    BEGIN SELECT RAISE(ABORT, 'managed contractor review is immutable'); END;
CREATE TABLE director_contractor_runs (
    execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    assignment INTEGER NOT NULL REFERENCES director_contractor_reviews(assignment),
    bound_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
";

impl Ledger {
    pub(crate) fn approve_director_contractor(
        &self,
        assignment: u32,
        review: &[u8; 32],
    ) -> Result<()> {
        self.0.execute(
            "INSERT INTO director_contractor_reviews VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            params![assignment, review.as_slice()],
        )?;
        self.require_director_contractor(assignment, review)
    }

    pub(crate) fn require_director_contractor(
        &self,
        assignment: u32,
        review: &[u8; 32],
    ) -> Result<()> {
        let exact: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_contractor_reviews WHERE assignment = ?1 AND review_digest = ?2)",
            params![assignment, review.as_slice()], |row| row.get(0),
        )?;
        if !exact {
            return Err("managed contractor has no exact Director approval".into());
        }
        Ok(())
    }

    pub(crate) fn bind_director_contractor(&self, execution: i64, review: &[u8; 32]) -> Result<()> {
        let inserted = self.0.execute(
            "INSERT INTO director_contractor_runs (execution, assignment)
             SELECT run.execution, approved.assignment FROM director_execution_runs AS run
             JOIN executions e ON e.id = run.execution
             JOIN director_contractor_reviews approved ON approved.assignment = e.assignment
             WHERE run.execution = ?1 AND approved.review_digest = ?2 AND run.outcome IS NULL
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)",
            params![execution, review.as_slice()],
        )?;
        if inserted != 1 {
            return Err("managed contractor execution binding was denied".into());
        }
        Ok(())
    }
}
