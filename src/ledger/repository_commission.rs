//! Exact same-Cell Commission authorization for versioned repository Assignments.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::{Result, conformance::POLICY};

use super::{
    ChildReservation, Ledger,
    assignment::{
        Outcome, deadline_passed, earliest_deadline, load_execution, record_expiration,
        require_deadline,
    },
    commissioning::{persist_director_commission, reserve_director_child_checked},
    repository::{ApprovedRepositoryAssignment, load_approved},
    repository_artifact::exact_source_receipts,
};

const CHILD_BUDGET: u8 = 1;

impl Ledger {
    /// The Director review binds the exact parent and child approvals and one launch.
    pub(crate) fn approve_repository_commission(
        &mut self,
        director: [u8; 16],
        parent: &ApprovedRepositoryAssignment,
        child: &ApprovedRepositoryAssignment,
        review_digest: &[u8; 32],
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (parent_id, child_id) = (parent.capsule.assignment(), child.capsule.assignment());
        if load_approved(&tx, director, parent_id)? != *parent
            || load_approved(&tx, director, child_id)? != *child
            || !attenuates(parent, child)
        {
            return Err(
                "repository Commission requires exact reviewed same-Cell attenuation".into(),
            );
        }
        if !child_has_no_external_grants(&tx, child_id)? {
            return Err(
                "repository Commission requires a child without inference or retrieval grants"
                    .into(),
            );
        }
        persist_director_commission(&tx, parent_id, child_id, review_digest, CHILD_BUDGET)?;
        tx.commit()?;
        Ok(())
    }

    /// Lease one child launch across all retries of the exact parent Assignment.
    pub(crate) fn reserve_repository_child(
        &mut self,
        director: [u8; 16],
        parent: i64,
        child: &ApprovedRepositoryAssignment,
    ) -> Result<ChildReservation> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if eligible_pair(&tx, director, parent, child)?.is_none() {
            return Ok(ChildReservation::Denied);
        }
        let result = reserve_director_child_checked(
            &tx,
            parent,
            child.capsule.assignment(),
            child.capsule.output().revision(),
        )?;
        tx.commit()?;
        Ok(result)
    }

    pub(crate) fn settle_repository_child_check(
        &mut self,
        director: [u8; 16],
        execution: i64,
        child: &ApprovedRepositoryAssignment,
        check_verified: impl FnOnce() -> bool,
    ) -> Result<Outcome> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let run = load_execution(&tx, execution)?;
        let registered: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM commissions WHERE child_execution = ?1)",
            [execution],
            |row| row.get(0),
        )?;
        if !registered || run.assignment != child.capsule.assignment() || run.outcome.is_some() {
            return Err("repository check has no exact unsettled child execution".into());
        }
        let outcome = if run.stop_requested {
            Outcome::Stopped
        } else if deadline_passed(&tx, run.effective_expires_at)? {
            record_expiration(&tx, execution)?;
            tx.commit()?;
            return Ok(Outcome::Expired);
        } else if run.acknowledged
            && load_approved(&tx, director, run.assignment).is_ok_and(|approval| &approval == child)
            && registered_deadline(&tx, execution, run.assignment, child.expires_at)
                .is_ok_and(|deadline| deadline == run.effective_expires_at)
            && exact_source_receipts(&tx, execution, &child.capsule, &child.scope)?
            && check_verified()
        {
            Outcome::Completed
        } else {
            Outcome::Failed
        };
        tx.execute(
            "UPDATE director_execution_runs SET outcome = ?2, finished_at = unixepoch()
             WHERE execution = ?1 AND outcome IS NULL",
            params![execution, outcome.name()],
        )?;
        tx.commit()?;
        Ok(outcome)
    }
}

/// Revalidate immediately before registering the separately launched child;
/// insert the common ancestry edge in the same transaction as registration.
pub(super) fn require_child_start(
    connection: &Connection,
    director: [u8; 16],
    parent: i64,
    child: &ApprovedRepositoryAssignment,
) -> Result<Option<i64>> {
    let (parent_assignment, deadline) = eligible_pair(connection, director, parent, child)?
        .ok_or("repository Commission requires its exact current parent execution")?;
    let reserved = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM director_commission_reservations
         WHERE parent_execution = ?1 AND parent_assignment = ?2)",
        params![parent, parent_assignment],
        |row| row.get::<_, bool>(0),
    )?;
    if !reserved {
        return Err("repository Commission has no exact child launch reservation".into());
    }
    Ok(deadline)
}

/// Validate the live parent grant again after the durable ancestry edge exists.
pub(super) fn registered_deadline(
    connection: &Connection,
    execution: i64,
    assignment: u32,
    child_expiry: Option<i64>,
) -> Result<Option<i64>> {
    let parent = connection
        .query_row(
            "SELECT parent_execution FROM commissions WHERE child_execution = ?1",
            [execution],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    let Some(parent) = parent else {
        return Ok(child_expiry);
    };
    let cutoff = connection.query_row(
        "SELECT run.effective_expires_at FROM director_execution_runs AS run
         JOIN executions AS e ON e.id = run.execution
         JOIN director_commission_reservations AS lease ON lease.parent_execution = run.execution
           AND lease.parent_assignment = e.assignment
         JOIN commission_grants AS grant ON grant.parent_assignment = e.assignment
         JOIN director_commission_reviews AS review ON review.parent_assignment = e.assignment
         WHERE run.execution = ?1 AND grant.child_assignment = ?2 AND review.policy = ?3
           AND run.outcome IS NULL AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
           AND EXISTS(SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')",
        params![parent, assignment, POLICY], |row| row.get(0),
    ).optional()?.ok_or("repository child lost its exact live parent")?;
    let deadline = earliest_deadline(cutoff, child_expiry);
    require_deadline(connection, deadline)?;
    Ok(deadline)
}

fn eligible_pair(
    connection: &Connection,
    director: [u8; 16],
    parent: i64,
    child: &ApprovedRepositoryAssignment,
) -> Result<Option<(u32, Option<i64>)>> {
    let child_id = child.capsule.assignment();
    let parent_row: Option<(u32, Option<i64>)> = connection.query_row(
        "SELECT pending.assignment, run.effective_expires_at FROM director_execution_runs AS run
         JOIN executions AS pending ON pending.id = run.execution
         JOIN repository_assignment_approvals AS approval ON approval.assignment = pending.assignment
         JOIN assignment_cells AS approved ON approved.assignment = pending.assignment
         JOIN execution_cells AS placed ON placed.execution = pending.id
             AND placed.program = approved.program AND placed.cell = approved.cell
         JOIN commission_grants AS grant ON grant.parent_assignment = pending.assignment
         JOIN director_commission_reviews AS review USING (parent_assignment)
         JOIN director_commission_budgets AS budget USING (parent_assignment)
         JOIN disclosures AS receipt ON receipt.execution = pending.id AND receipt.event = 'acknowledged'
         WHERE pending.id = ?1 AND grant.child_assignment = ?2 AND review.policy = ?3
           AND budget.child_launches = ?4 AND approval.director = ?5 AND run.outcome IS NULL
           AND (run.effective_expires_at IS NULL OR run.effective_expires_at > unixepoch())
           AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
           AND NOT EXISTS (SELECT 1 FROM commissions WHERE parent_execution = ?1 OR child_execution = ?1)
           AND NOT EXISTS (SELECT 1 FROM commission_grants WHERE child_assignment = pending.assignment)",
        params![parent, child_id, POLICY, CHILD_BUDGET, director.as_slice()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    let Some((parent_id, parent_expiry)) = parent_row else {
        return Ok(None);
    };
    let current_parent = load_approved(connection, director, parent_id)?;
    let current_child = load_approved(connection, director, child_id)?;
    if current_child != *child
        || !attenuates(&current_parent, child)
        || current_parent.expires_at != parent_expiry
        || !child_has_no_external_grants(connection, child_id)?
        || !exact_source_receipts(
            connection,
            parent,
            &current_parent.capsule,
            &current_parent.scope,
        )?
    {
        return Ok(None);
    }
    let deadline = earliest_deadline(parent_expiry, child.expires_at);
    require_deadline(connection, deadline)?;
    Ok(Some((parent_id, deadline)))
}

fn child_has_no_external_grants(connection: &Connection, child: u32) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM inference_approvals AS inference
              JOIN approvals AS approval ON approval.capsule = inference.capsule
              WHERE approval.assignment = ?1)
           AND NOT EXISTS (SELECT 1 FROM archive_assignment_grants WHERE assignment = ?1)
           AND NOT EXISTS (SELECT 1 FROM release_approvals WHERE recipient_assignment = ?1)
           AND NOT EXISTS (SELECT 1 FROM repository_clearance_reviews WHERE recipient_assignment = ?1)
           AND NOT EXISTS (SELECT 1 FROM commission_grants WHERE parent_assignment = ?1)",
        [child],
        |row| row.get(0),
    )?)
}

pub(crate) fn attenuates(
    parent: &ApprovedRepositoryAssignment,
    child: &ApprovedRepositoryAssignment,
) -> bool {
    parent.capsule.require_single_output().is_ok()
        && child.capsule.require_single_output().is_ok()
        && parent.scope == child.scope
        && parent.capsule.assignment() != child.capsule.assignment()
        && parent.capsule.output() == child.capsule.output()
        && child
            .capsule
            .inputs()
            .iter()
            .all(|input| parent.capsule.inputs().contains(input))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{director, ledger::Scope, scratch::ScratchRoot};
    use area51::{
        repository_capsule::{
            RepositoryCapsule, RepositoryInput, RepositoryOutput, RepositoryPath,
        },
        source_bundle::NamedSourceRevision,
    };
    use sha2::{Digest, Sha256};

    const PUZZLES: Scope = Scope {
        program: "Three Locks",
        cell: "Puzzles",
    };
    const SIBLING: Scope = Scope {
        program: PUZZLES.program,
        cell: "Other",
    };
    const BASE: &str = "pub fn puzzle() {}\n";
    const AUX: &str = "A public puzzle contract.\n";
    const REVIEW: [u8; 32] = [4; 32];

    fn fixture() -> Result<(tempfile::TempDir, Ledger, [u8; 16])> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        director::report(Some(&state), true)?;
        let director = director::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program(PUZZLES.program)?;
        for scope in [PUZZLES, SIBLING] {
            ledger.create_cell(scope.program, scope.cell)?;
            ledger.publish_named_source(
                scope,
                &NamedSourceRevision::new("puzzles.rs", 1)?,
                BASE,
            )?;
            ledger.publish_named_source(
                scope,
                &NamedSourceRevision::new("contract.md", 1)?,
                AUX,
            )?;
        }
        Ok((root, ledger, director))
    }

    fn approve(
        ledger: &Ledger,
        director: [u8; 16],
        scope: Scope<&str>,
        id: u32,
        auxiliary: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<ApprovedRepositoryAssignment> {
        let path = RepositoryPath::new("src/puzzles.rs")?;
        let named = NamedSourceRevision::new("puzzles.rs", 1)?;
        let base = Sha256::digest(BASE).into();
        let mut inputs = vec![];
        if let Some(path) = auxiliary {
            inputs.push(RepositoryInput::new(
                RepositoryPath::new(path)?,
                NamedSourceRevision::new("contract.md", 1)?,
                Sha256::digest(AUX).into(),
            ));
        }
        inputs.push(RepositoryInput::new(path.clone(), named, base));
        let capsule = RepositoryCapsule::new(
            id,
            RepositoryOutput::new(path, 2, base)?,
            inputs,
            "Perform the assigned bounded puzzle operation.",
        )?;
        ledger.approve_repository_assignment(director, scope, &capsule, &REVIEW, expires_at)?;
        ledger.approved_repository_assignment(director, id)
    }

    #[test]
    fn repository_commission_uses_one_shared_reservation_and_inherits_deadline() -> Result<()> {
        let (root, mut ledger, director) = fixture()?;
        let expiry: i64 = ledger
            .0
            .query_row("SELECT unixepoch() + 600", [], |row| row.get(0))?;
        let parent = approve(
            &ledger,
            director,
            PUZZLES,
            1,
            Some("CONTRACT.md"),
            Some(expiry),
        )?;
        let child = approve(&ledger, director, PUZZLES, 2, None, None)?;
        ledger.approve_repository_commission(director, &parent, &child, &REVIEW)?;
        assert_eq!(ledger.director_commission(1)?, Some((2, REVIEW, 1)));
        assert!(ledger.require_director_root(2).is_err());
        let scratch = ScratchRoot::open(&root.path().join("state"))?;
        let child_dir = scratch.create_for_program(PUZZLES.program, false)?;
        assert!(
            ledger
                .begin_repository_execution(director, &child, 102, &child_dir)
                .is_err()
        );
        let parent_dir = scratch.create_for_program(PUZZLES.program, false)?;
        let run = ledger.begin_repository_execution(director, &parent, 100, &parent_dir)?;
        assert_eq!(
            ledger.reserve_repository_child(director, run, &child)?,
            ChildReservation::Denied
        );
        ledger.acknowledge_repository_staging(director, run, &parent)?;
        assert!(require_child_start(&ledger.0, director, run, &child).is_err());
        assert_eq!(
            ledger.reserve_repository_child(director, run, &child)?,
            ChildReservation::Reserved
        );
        assert_eq!(
            require_child_start(&ledger.0, director, run, &child)?,
            Some(expiry)
        );
        assert_eq!(
            ledger.reserve_repository_child(director, run, &child)?,
            ChildReservation::Denied
        );
        let retry_dir = scratch.create_for_program(PUZZLES.program, false)?;
        let retry = ledger.begin_repository_execution(director, &parent, 101, &retry_dir)?;
        ledger.acknowledge_repository_staging(director, retry, &parent)?;
        assert_eq!(
            ledger.reserve_repository_child(director, retry, &child)?,
            ChildReservation::Exhausted
        );
        let child_run =
            ledger.begin_repository_child_execution(director, &child, 102, &child_dir, run)?;
        assert_eq!(
            ledger.director_execution(child_run)?.effective_expires_at,
            Some(expiry)
        );
        ledger.acknowledge_repository_staging(director, child_run, &child)?;
        assert!(
            ledger.settle_repository_child_check(director, child_run, &child, || true)?
                == Outcome::Completed
        );
        let artifacts: i64 = ledger.0.query_row(
            "SELECT count(*) FROM completed_artifacts WHERE execution = ?1",
            [child_run],
            |row| row.get(0),
        )?;
        assert_eq!(artifacts, 0);
        ledger.request_director_stop(run)?;
        assert!(require_child_start(&ledger.0, director, run, &child).is_err());
        Ok(())
    }

    #[test]
    fn repository_commission_denies_new_input_paths_and_external_child_grants() -> Result<()> {
        let (_root, mut ledger, director) = fixture()?;
        let parent = approve(&ledger, director, PUZZLES, 1, Some("CONTRACT.md"), None)?;
        let crossed_path = approve(&ledger, director, PUZZLES, 2, Some("DIFFERENT.md"), None)?;
        let crossed_cell = approve(&ledger, director, SIBLING, 3, None, None)?;
        let child = approve(&ledger, director, PUZZLES, 4, None, None)?;
        assert!(
            ledger
                .approve_repository_commission(director, &parent, &crossed_cell, &REVIEW)
                .is_err()
        );
        assert!(
            ledger
                .approve_repository_commission(director, &parent, &crossed_path, &REVIEW)
                .is_err()
        );
        ledger.0.execute(
            "INSERT INTO inference_approvals (manifest, capsule) VALUES (?1, ?2)",
            params![
                b"synthetic preexisting direct recipient",
                child.capsule.encode()?
            ],
        )?;
        assert!(
            ledger
                .approve_repository_commission(director, &parent, &child, &REVIEW)
                .is_err()
        );
        assert!(ledger.director_commission(1)?.is_none());
        Ok(())
    }
}
