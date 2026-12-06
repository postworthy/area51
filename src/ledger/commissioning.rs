//! Director-managed use of the existing immutable Commission grant and execution lineage.

use area51::capsule::{SourceRevision, TaskCapsule};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{Result, conformance::POLICY};

use super::{Ledger, ReviewedAssignment, Scope, may_commission};

pub(super) const SCHEMA: &str = "
CREATE TABLE director_commission_reviews (
    parent_assignment INTEGER PRIMARY KEY REFERENCES commission_grants(parent_assignment),
    review_digest BLOB NOT NULL CHECK(length(review_digest) = 32),
    policy INTEGER NOT NULL CHECK(policy > 0)
) STRICT;
CREATE TRIGGER director_commission_review_no_update BEFORE UPDATE ON director_commission_reviews
    BEGIN SELECT RAISE(ABORT, 'Director Commission review is immutable'); END;
CREATE TRIGGER director_commission_review_no_delete BEFORE DELETE ON director_commission_reviews
    BEGIN SELECT RAISE(ABORT, 'Director Commission review is immutable'); END;
CREATE TABLE director_commission_denials (
    id INTEGER PRIMARY KEY,
    parent_execution INTEGER NOT NULL REFERENCES director_execution_runs(execution),
    requested_assignment INTEGER NOT NULL,
    requested_revision INTEGER NOT NULL,
    denied_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
";

pub(super) const BUDGET_SCHEMA: &str = "
CREATE TABLE director_commission_budgets (
    parent_assignment INTEGER PRIMARY KEY REFERENCES director_commission_reviews(parent_assignment),
    child_launches INTEGER NOT NULL CHECK(child_launches BETWEEN 1 AND 8)
) STRICT;
CREATE TRIGGER director_commission_budgets_no_update BEFORE UPDATE ON director_commission_budgets
    BEGIN SELECT RAISE(ABORT, 'Director Commission budget is immutable'); END;
CREATE TRIGGER director_commission_budgets_no_delete BEFORE DELETE ON director_commission_budgets
    BEGIN SELECT RAISE(ABORT, 'Director Commission budget is immutable'); END;
CREATE TABLE director_commission_reservations (
    parent_execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    parent_assignment INTEGER NOT NULL REFERENCES director_commission_budgets(parent_assignment),
    reserved_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX director_commission_reservations_lineage ON director_commission_reservations(parent_assignment);
CREATE TRIGGER director_commission_reservations_no_update BEFORE UPDATE ON director_commission_reservations
    BEGIN SELECT RAISE(ABORT, 'Director Commission reservation is immutable'); END;
CREATE TRIGGER director_commission_reservations_no_delete BEFORE DELETE ON director_commission_reservations
    BEGIN SELECT RAISE(ABORT, 'Director Commission reservation is immutable'); END;
ALTER TABLE director_commission_denials ADD COLUMN reason TEXT NOT NULL DEFAULT 'denied'
    CHECK(reason IN ('denied', 'budget-exhausted'));
";

pub(crate) const DEFAULT_CHILD_BUDGET: u8 = 1;
pub(crate) const MAX_CHILD_BUDGET: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChildReservation {
    Reserved,
    Denied,
    Exhausted,
}

impl Ledger {
    pub(crate) fn require_director_root(&self, assignment: u32) -> Result<()> {
        self.require_assignment_current(assignment)?;
        let child: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM commission_grants WHERE child_assignment = ?1)",
            [assignment],
            |row| row.get(0),
        )?;
        if child {
            return Err(
                "a Commission-only assignment requires its authorized parent execution".into(),
            );
        }
        Ok(())
    }

    pub(crate) fn director_commission(&self, parent: u32) -> Result<Option<(u32, [u8; 32], u8)>> {
        let stored: Option<(u32, [u8; 32], u32, Option<u8>)> = self
            .0
            .query_row(
                "SELECT g.child_assignment, r.review_digest, r.policy, budget.child_launches
             FROM commission_grants g JOIN director_commission_reviews r USING(parent_assignment)
             LEFT JOIN director_commission_budgets budget USING(parent_assignment)
             WHERE g.parent_assignment = ?1",
                [parent],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        stored
            .map(|(child, digest, policy, budget)| {
                if policy != POLICY {
                    return Err("Director Commission review requires the current policy".into());
                }
                Ok((
                    child,
                    digest,
                    budget.ok_or("Director Commission requires a reviewed child launch budget")?,
                ))
            })
            .transpose()
    }

    pub(crate) fn approve_director_commission(
        &mut self,
        parent: &ReviewedAssignment,
        child: &ReviewedAssignment,
        digest: &[u8; 32],
        budget: u8,
    ) -> Result<()> {
        verify_attenuation(parent, child)?;
        if !(1..=MAX_CHILD_BUDGET).contains(&budget) {
            return Err("Commission child budget must be between 1 and 8".into());
        }
        let (parent, child) = (parent.capsule.assignment(), child.capsule.assignment());
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        persist_director_commission(&tx, parent, child, digest, budget)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn reserve_director_child(
        &mut self,
        parent: i64,
        child: &TaskCapsule,
        scope: Scope<&str>,
    ) -> Result<ChildReservation> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !may_commission(&tx, parent, child, scope)? {
            return Ok(ChildReservation::Denied);
        }
        let result = reserve_director_child_checked(
            &tx,
            parent,
            child.assignment(),
            child.grant().revision,
        )?;
        tx.commit()?;
        Ok(result)
    }

    pub(crate) fn record_director_commission_denial(
        &self,
        parent: i64,
        requested: u32,
        grant: SourceRevision,
    ) -> Result<()> {
        self.0.execute(
            "INSERT INTO director_commission_denials (parent_execution, requested_assignment, requested_revision)
             VALUES (?1, ?2, ?3)",
            params![parent, requested, grant.revision],
        )?;
        Ok(())
    }
}

pub(super) fn persist_director_commission(
    tx: &Transaction<'_>,
    parent: u32,
    child: u32,
    digest: &[u8; 32],
    budget: u8,
) -> Result<()> {
    let split: bool = tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM commission_grants WHERE child_assignment = ?1 OR parent_assignment = ?2)
                AND NOT EXISTS(SELECT 1 FROM release_approvals WHERE recipient_assignment = ?2)
                AND NOT EXISTS(SELECT 1 FROM archive_assignment_grants WHERE assignment = ?2)",
            params![parent, child], |row| row.get(0),
        )?;
    if !split {
        return Err(
            "Commission requires a root and a child without delegation or retrieval grants".into(),
        );
    }
    let unused_or_reviewed: bool = tx.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM executions WHERE assignment = ?2)
             OR EXISTS (SELECT 1 FROM commission_grants
                        WHERE parent_assignment = ?1 AND child_assignment = ?2)",
        params![parent, child],
        |row| row.get(0),
    )?;
    if !unused_or_reviewed {
        return Err("Commission requires a child with no prior independent execution".into());
    }
    let inserted = tx.execute(
        "INSERT INTO commission_grants VALUES (?1, ?2) ON CONFLICT DO NOTHING",
        params![parent, child],
    )?;
    if inserted == 1 {
        tx.execute(
            "INSERT INTO director_commission_reviews VALUES (?1, ?2, ?3)",
            params![parent, digest, POLICY],
        )?;
        tx.execute(
            "INSERT INTO director_commission_budgets VALUES (?1, ?2)",
            params![parent, budget],
        )?;
    } else {
        let exact: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM commission_grants g JOIN director_commission_reviews r USING(parent_assignment)
                 JOIN director_commission_budgets b USING(parent_assignment)
                 WHERE g.parent_assignment = ?1 AND g.child_assignment = ?2 AND r.review_digest = ?3 AND r.policy = ?4 AND b.child_launches = ?5)",
                params![parent, child, digest, POLICY, budget], |row| row.get(0),
            )?;
        if !exact {
            return Err("Commission pair already has a different review".into());
        }
    }
    Ok(())
}

/// The typed route already checked the exact parent and child in this writer transaction.
pub(super) fn reserve_director_child_checked(
    tx: &Transaction<'_>,
    parent: i64,
    child: u32,
    revision: u32,
) -> Result<ChildReservation> {
    let budget: Option<(u32, u8, u32)> = tx.query_row(
            "SELECT e.assignment, b.child_launches, (
                 SELECT COUNT(*) FROM director_commission_reservations WHERE parent_assignment = e.assignment
             ) FROM executions e JOIN director_execution_runs run ON run.execution = e.id
             JOIN director_commission_budgets b ON b.parent_assignment = e.assignment
             WHERE e.id = ?1 AND NOT EXISTS (SELECT 1 FROM director_commission_reservations WHERE parent_execution = ?1)",
            [parent], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
    let Some((assignment, limit, spent)) = budget else {
        return Ok(ChildReservation::Denied);
    };
    if spent >= u32::from(limit) {
        tx.execute(
                "INSERT INTO director_commission_denials (parent_execution, requested_assignment, requested_revision, reason)
                 VALUES (?1, ?2, ?3, 'budget-exhausted')",
                params![parent, child, revision],
            )?;
        return Ok(ChildReservation::Exhausted);
    }
    tx.execute(
            "INSERT INTO director_commission_reservations (parent_execution, parent_assignment) VALUES (?1, ?2)",
            params![parent, assignment],
        )?;
    Ok(ChildReservation::Reserved)
}

pub(crate) fn verify_attenuation(
    parent: &ReviewedAssignment,
    child: &ReviewedAssignment,
) -> Result<()> {
    if parent.scope != child.scope || parent.capsule.assignment() == child.capsule.assignment() {
        return Err("Commission requires a distinct child in the same Program and Cell".into());
    }
    if parent.capsule.grant() != child.capsule.grant() || child.archive.is_some() {
        return Err(
            "Commission child requires the same exact source grant and no Archive grant".into(),
        );
    }
    if parent.has_source_inputs() || child.has_source_inputs() {
        return Err("source input Assignments require an independent managed native launch".into());
    }
    if parent.component_check.is_some() || child.component_check.is_some() {
        return Err(
            "component-checked Assignments require an independent managed native launch".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{DirectorExecutionOutcome, Scope};
    use area51::capsule::{SourceFile, TaskCapsule};

    #[test]
    fn managed_commission_binds_active_ancestry_and_attenuates_authority() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("ledger");
        let scope = Scope {
            program: "Synthetic",
            cell: "Same",
        };
        let foreign = Scope {
            program: "Synthetic",
            cell: "Other",
        };
        let mut ledger = Ledger::create_or_open(&directory)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.create_cell(foreign.program, foreign.cell)?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 5,
        };
        for (id, placement) in [(11, scope), (12, scope), (13, foreign), (14, scope)] {
            ledger.approve_director_assignment(
                &TaskCapsule::new(id, grant, "scoped synthetic work")?,
                placement,
                &[1; 32],
                crate::ledger::AssignmentGrants::default(),
            )?;
        }
        let parent = ledger.director_assignment(11)?;
        let child = ledger.director_assignment(12)?;
        let wrong = ledger.director_assignment(13)?;
        let grandchild = ledger.director_assignment(14)?;
        let independent = ledger.begin_director_execution(
            &grandchild.capsule,
            scope,
            107,
            "a51-indep001",
            None,
        )?;
        ledger.acknowledge(independent)?;
        assert!(
            ledger
                .approve_director_commission(&parent, &grandchild, &[3; 32], 1)
                .is_err()
        );
        assert_eq!(ledger.director_commission(11)?, None);
        ledger.require_director_root(14)?;
        assert!(
            ledger
                .approve_director_commission(&parent, &wrong, &[2; 32], 1)
                .is_err()
        );
        ledger.approve_director_commission(&parent, &child, &[2; 32], 1)?;
        assert!(
            ledger
                .approve_director_commission(&parent, &child, &[2; 32], 2)
                .is_err()
        );
        assert!(
            ledger
                .approve_director_commission(&child, &grandchild, &[2; 32], 1)
                .is_err()
        );
        assert!(ledger.require_director_root(12).is_err());
        assert!(
            ledger
                .begin_director_execution(&child.capsule, scope, 109, "a51-childbad", None)
                .is_err()
        );
        let root =
            ledger.begin_director_execution(&parent.capsule, scope, 100, "a51-root0001", None)?;
        assert!(!ledger.may_commission(root, &child.capsule, scope)?);
        ledger.acknowledge(root)?;
        assert!(!ledger.may_commission(root, &wrong.capsule, foreign)?);
        assert!(ledger.may_commission(root, &child.capsule, scope)?);
        assert!(
            ledger
                .begin_director_execution(&child.capsule, scope, 101, "a51-child001", Some(root))
                .is_err()
        );
        let retry =
            ledger.begin_director_execution(&parent.capsule, scope, 108, "a51-retry001", None)?;
        ledger.acknowledge(retry)?;
        let barrier = std::sync::Barrier::new(2);
        let reserve = |execution| {
            barrier.wait();
            (|| -> Result<_> {
                Ledger::open_for_launch(&directory)?.reserve_director_child(
                    execution,
                    &child.capsule,
                    scope,
                )
            })()
            .map_err(|error| error.to_string())
        };
        let (first, second) = std::thread::scope(|threads| {
            let first = threads.spawn(|| reserve(root));
            let second = threads.spawn(|| reserve(retry));
            (first.join(), second.join())
        });
        let (root, retry) = match (
            first.map_err(|_| "first reservation thread panicked")??,
            second.map_err(|_| "second reservation thread panicked")??,
        ) {
            (ChildReservation::Reserved, ChildReservation::Exhausted) => (root, retry),
            (ChildReservation::Exhausted, ChildReservation::Reserved) => (retry, root),
            _ => return Err("one concurrent launch must reserve the last budget slot".into()),
        };
        assert_eq!(
            ledger.reserve_director_child(root, &child.capsule, scope)?,
            ChildReservation::Denied
        );
        let worker = ledger.begin_director_execution(
            &child.capsule,
            scope,
            101,
            "a51-child001",
            Some(root),
        )?;
        assert!(!ledger.may_commission(root, &child.capsule, scope)?);
        assert!(!ledger.may_commission(worker, &grandchild.capsule, scope)?);
        ledger.approve_director_commission(&parent, &child, &[2; 32], 1)?;
        ledger.acknowledge(worker)?;
        let third = ledger.begin_director_execution(
            &grandchild.capsule,
            scope,
            102,
            "a51-other001",
            None,
        )?;
        ledger.request_director_stop(root)?;
        assert_eq!(
            ledger.reserve_director_child(retry, &child.capsule, scope)?,
            ChildReservation::Exhausted
        );
        assert!(ledger.require_active_execution(worker).is_err());
        assert!(ledger.require_active_execution(third).is_ok());
        assert!(
            ledger
                .finish_director_execution(worker, &child.capsule, Some(b"late"), None)?
                .0
                == DirectorExecutionOutcome::Stopped
        );
        assert!(ledger.artifacts()?.is_empty());
        Ok(())
    }
}
