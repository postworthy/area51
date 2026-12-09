//! Managed contractor approvals and execution bindings.

use rusqlite::params;
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
use rusqlite::{Transaction, TransactionBehavior};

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

pub(super) const OCI_SCHEMA:&str = "
CREATE TABLE IF NOT EXISTS director_contractor_oci(
    assignment INTEGER PRIMARY KEY REFERENCES director_contractor_reviews(assignment),
    catalog_review BLOB NOT NULL REFERENCES director_oci_approvals(review_sha256)
) STRICT;
CREATE TABLE IF NOT EXISTS director_contractor_oci_mounts(
    execution INTEGER PRIMARY KEY REFERENCES director_contractor_runs(execution),
    catalog_review BLOB NOT NULL REFERENCES director_oci_approvals(review_sha256),
    acknowledged_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER IF NOT EXISTS director_contractor_oci_fixed BEFORE UPDATE ON director_contractor_oci
    BEGIN SELECT RAISE(ABORT,'Contractor OCI review is immutable'); END;
CREATE TRIGGER IF NOT EXISTS director_contractor_oci_retained BEFORE DELETE ON director_contractor_oci
    BEGIN SELECT RAISE(ABORT,'Contractor OCI review is retained'); END;
CREATE TRIGGER IF NOT EXISTS director_contractor_mount_fixed BEFORE UPDATE ON director_contractor_oci_mounts
    BEGIN SELECT RAISE(ABORT,'Contractor OCI mount is immutable'); END;
CREATE TRIGGER IF NOT EXISTS director_contractor_mount_retained BEFORE DELETE ON director_contractor_oci_mounts
    BEGIN SELECT RAISE(ABORT,'Contractor OCI mount is retained'); END;
";

impl Ledger {
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    pub(crate) fn approve_contractor_oci(
        &self,
        assignment: u32,
        review: &[u8; 32],
        catalog: [u8; 32],
        director: [u8; 16],
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO director_contractor_reviews VALUES(?1,?2) ON CONFLICT DO NOTHING",
            params![assignment, review],
        )?;
        tx.execute(
            "INSERT INTO director_contractor_oci(assignment,catalog_review)
             SELECT contractor.assignment,oci.review_sha256 FROM director_contractor_reviews contractor
             JOIN assignment_cells placement USING(assignment)
             JOIN director_oci_approvals oci ON (oci.program,oci.cell)=(placement.program,placement.cell)
             WHERE contractor.assignment=?1 AND contractor.review_digest=?2 AND oci.review_sha256=?3
               AND oci.director=?4 AND oci.expires_at>unixepoch()
               AND NOT EXISTS(SELECT 1 FROM director_oci_revocations v WHERE v.review_sha256=oci.review_sha256)
             ON CONFLICT DO NOTHING",
            params![assignment,review,catalog,director],
        )?;
        require_oci(&tx, assignment, review, catalog)?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    pub(crate) fn require_contractor_oci(
        &self,
        assignment: u32,
        review: &[u8; 32],
        catalog: [u8; 32],
    ) -> Result<()> {
        require_oci(&self.0, assignment, review, catalog)
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    pub(crate) fn acknowledge_contractor_oci_mount(
        &self,
        execution: i64,
        catalog: [u8; 32],
    ) -> Result<()> {
        let inserted=self.0.execute(
            "INSERT INTO director_contractor_oci_mounts(execution,catalog_review)
             SELECT binding.execution,base.catalog_review FROM director_contractor_runs binding
             JOIN director_execution_runs run USING(execution)
             JOIN director_contractor_oci base ON base.assignment=binding.assignment
             JOIN director_oci_approvals oci ON oci.review_sha256=base.catalog_review
             WHERE binding.execution=?1 AND base.catalog_review=?2 AND run.outcome IS NULL
                AND (run.effective_expires_at IS NULL OR run.effective_expires_at>unixepoch())
                AND oci.expires_at>unixepoch()
                AND NOT EXISTS(SELECT 1 FROM director_oci_revocations v WHERE v.review_sha256=oci.review_sha256)
                AND NOT EXISTS(SELECT 1 FROM execution_revocations v WHERE v.execution=run.execution)",
            params![execution,catalog],
        )?;
        if inserted != 1 {
            return Err("no active exact Contractor OCI review for mount receipt".into());
        }
        Ok(())
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    pub(crate) fn require_contractor_oci_mount(
        &self,
        execution: i64,
        catalog: [u8; 32],
    ) -> Result<()> {
        self.require_active_execution(execution)?;
        let mounted: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_contractor_oci_mounts
              WHERE execution=?1 AND catalog_review=?2)",
            params![execution, catalog],
            |row| row.get(0),
        )?;
        if !mounted {
            return Err(
                "managed Contractor cannot receive its capsule before the exact mount acknowledgement"
                    .into(),
            );
        }
        Ok(())
    }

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

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn require_oci(
    connection: &rusqlite::Connection,
    assignment: u32,
    review: &[u8; 32],
    catalog: [u8; 32],
) -> Result<()> {
    let active:bool=connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM director_contractor_oci base
         JOIN director_contractor_reviews contractor USING(assignment)
         JOIN director_oci_approvals oci ON oci.review_sha256=base.catalog_review
         JOIN assignment_cells p ON p.assignment=base.assignment AND (p.program,p.cell)=(oci.program,oci.cell)
         WHERE base.assignment=?1 AND contractor.review_digest=?2 AND base.catalog_review=?3
           AND oci.expires_at>unixepoch()
           AND NOT EXISTS(SELECT 1 FROM director_oci_revocations v WHERE v.review_sha256=oci.review_sha256))",
        params![assignment,review,catalog],|row|row.get(0),
    )?;
    if !active {
        return Err("managed Contractor has no current exact OCI review".into());
    }
    Ok(())
}
