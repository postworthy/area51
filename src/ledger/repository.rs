//! Immutable Director approvals for versioned repository capsules.

use std::path::Path;

use area51::repository_capsule::RepositoryCapsule;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    DIRECTOR_APPLICATION_ID, Ledger, ReviewedNamedSource, Scope, assignment::require_deadline,
    pragma, require_catalog_origin, source_bundle::load_revision,
};
use crate::{Result, scratch::RunDirectory};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_assignment_approvals (
    assignment INTEGER PRIMARY KEY REFERENCES approvals(assignment),
    director BLOB NOT NULL CHECK (length(director) = 16),
    review_digest BLOB NOT NULL CHECK (length(review_digest) = 32),
    expires_at INTEGER CHECK (expires_at > 0),
    approved_at INTEGER NOT NULL DEFAULT (unixepoch()),
    FOREIGN KEY (assignment) REFERENCES assignment_cells(assignment)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_approval_no_update
    BEFORE UPDATE ON repository_assignment_approvals
    BEGIN SELECT RAISE(ABORT, 'repository Assignment approval is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_approval_no_delete
    BEFORE DELETE ON repository_assignment_approvals
    BEGIN SELECT RAISE(ABORT, 'repository Assignment approval is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_approval_requires_capsule
    BEFORE INSERT ON repository_assignment_approvals
    WHEN NOT EXISTS (SELECT 1 FROM approvals JOIN assignment_cells USING (assignment)
                     WHERE assignment = NEW.assignment AND substr(capsule, 1, 5) = X'0000000001')
      OR EXISTS (SELECT 1 FROM director_assignment_reviews WHERE assignment = NEW.assignment)
    BEGIN SELECT RAISE(ABORT, 'repository Assignment requires a placed repository capsule'); END;
CREATE TRIGGER IF NOT EXISTS legacy_approval_excludes_repository
    BEFORE INSERT ON approvals
    WHEN substr(NEW.capsule, 1, 4) != X'00000000'
      AND EXISTS (SELECT 1 FROM repository_assignment_approvals WHERE assignment = NEW.assignment)
    BEGIN SELECT RAISE(ABORT, 'Assignment ID is already used by a repository capsule'); END;
CREATE TRIGGER IF NOT EXISTS legacy_review_excludes_repository
    BEFORE INSERT ON director_assignment_reviews
    WHEN EXISTS (SELECT 1 FROM approvals WHERE assignment = NEW.assignment
                 AND substr(capsule, 1, 4) = X'00000000')
    BEGIN SELECT RAISE(ABORT, 'repository capsule cannot have a legacy Director review'); END;
";

/// Register repository metadata on the shared approval store, including unreleased v46 catalogs.
pub(super) fn migrate(tx: &Transaction<'_>) -> Result<()> {
    let disjoint: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('repository_assignment_approvals')
                       WHERE name = 'capsule')",
        [],
        |row| row.get(0),
    )?;
    if disjoint {
        tx.execute_batch(
            "DROP TRIGGER IF EXISTS repository_approval_no_update;
             DROP TRIGGER IF EXISTS repository_approval_no_delete;
             DROP TRIGGER IF EXISTS repository_approval_excludes_legacy;
             DROP TRIGGER IF EXISTS legacy_approval_excludes_repository;
             ALTER TABLE repository_assignment_approvals RENAME TO disjoint_repository_approvals;",
        )?;
    }
    tx.execute_batch(SCHEMA)?;
    if disjoint {
        tx.execute_batch(
            "INSERT INTO approvals (assignment, capsule, approved_at)
               SELECT assignment, capsule, approved_at FROM disjoint_repository_approvals;
             INSERT INTO assignment_cells (assignment, program, cell)
               SELECT assignment, program, cell FROM disjoint_repository_approvals;
             INSERT INTO repository_assignment_approvals
                (assignment, director, review_digest, expires_at, approved_at)
               SELECT assignment, director, review_digest, expires_at, approved_at
               FROM disjoint_repository_approvals;
             DROP TABLE disjoint_repository_approvals;",
        )?;
    }
    Ok(())
}

pub(super) const DISCLOSURE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_source_disclosures (
    execution INTEGER NOT NULL REFERENCES director_execution_runs(execution),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    path TEXT NOT NULL CHECK (length(CAST(path AS BLOB)) BETWEEN 1 AND 1024),
    name TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    acknowledged_at INTEGER CHECK (acknowledged_at >= attempted_at),
    PRIMARY KEY (execution, path),
    UNIQUE (execution, name),
    FOREIGN KEY (program, cell, name, revision)
      REFERENCES named_source_revisions(program, cell, name, revision)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_source_attempt_no_update
    BEFORE UPDATE OF execution, program, cell, path, name, revision, digest, attempted_at
    ON repository_source_disclosures
    BEGIN SELECT RAISE(ABORT, 'repository source attempt is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_source_attempt_no_delete
    BEFORE DELETE ON repository_source_disclosures
    BEGIN SELECT RAISE(ABORT, 'repository source attempt is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_source_ack_once
    BEFORE UPDATE OF acknowledged_at ON repository_source_disclosures
    WHEN OLD.acknowledged_at IS NOT NULL OR NEW.acknowledged_at IS NULL
      OR NOT EXISTS (SELECT 1 FROM director_execution_runs AS run
          JOIN disclosures AS capsule USING (execution)
          WHERE run.execution = NEW.execution AND run.outcome IS NULL AND capsule.event = 'acknowledged'
            AND (run.effective_expires_at IS NULL OR run.effective_expires_at > unixepoch())
            AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = NEW.execution))
    BEGIN SELECT RAISE(ABORT, 'repository source acknowledgement requires its exact active capsule receipt'); END;
";

#[derive(PartialEq, Eq)]
pub(crate) struct ApprovedRepositoryAssignment {
    pub(crate) scope: Scope<String>,
    pub(crate) capsule: RepositoryCapsule,
    pub(crate) review_digest: [u8; 32],
    pub(crate) expires_at: Option<i64>,
    pub(crate) sources: Vec<ReviewedNamedSource>,
}

impl Ledger {
    pub(crate) fn require_repository_publication_root(&self, assignment: u32) -> Result<()> {
        self.require_director_root(assignment)?;
        if !repository_publication_allowed(&self.0, assignment)? {
            return Err(
                "repository Clearance recipient requires its guest-only check route".into(),
            );
        }
        Ok(())
    }
    /// The caller verifies the Director state and hashes the exact repository review.
    pub(crate) fn approve_repository_assignment(
        &self,
        director: [u8; 16],
        scope: Scope<&str>,
        capsule: &RepositoryCapsule,
        review_digest: &[u8; 32],
        expires_at: Option<i64>,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        require_director(&tx, director)?;
        self.require_cell(scope)?;
        require_deadline(&tx, expires_at)?;
        let bytes = capsule.encode()?;
        let assignment = capsule.assignment();
        verify_inputs(&tx, scope, capsule)?;
        let inserted = tx.execute(
            "INSERT INTO approvals (assignment, capsule) VALUES (?1, ?2)
             ON CONFLICT (assignment) DO NOTHING",
            params![assignment, &bytes],
        )?;
        if inserted == 1 {
            tx.execute(
                "INSERT INTO assignment_cells (assignment, program, cell) VALUES (?1, ?2, ?3)",
                params![assignment, scope.program, scope.cell],
            )?;
            tx.execute(
                "INSERT INTO repository_assignment_approvals
                    (assignment, director, review_digest, expires_at) VALUES (?1, ?2, ?3, ?4)",
                params![assignment, director.as_slice(), review_digest, expires_at],
            )?;
        } else {
            let exact: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM repository_assignment_approvals AS repo
                 JOIN assignment_cells AS scope USING (assignment)
                 JOIN approvals AS approved USING (assignment)
                 WHERE repo.assignment = ?1 AND repo.director = ?2 AND scope.program = ?3
                   AND scope.cell = ?4 AND approved.capsule = ?5 AND repo.review_digest = ?6
                   AND repo.expires_at IS ?7)",
                params![
                    assignment,
                    director.as_slice(),
                    scope.program,
                    scope.cell,
                    &bytes,
                    review_digest,
                    expires_at
                ],
                |row| row.get(0),
            )?;
            if !exact {
                return Err("Assignment already has a different immutable approval".into());
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Retrieve one exact, current approval and its verified same-Cell inputs.
    pub(crate) fn approved_repository_assignment(
        &self,
        director: [u8; 16],
        assignment: u32,
    ) -> Result<ApprovedRepositoryAssignment> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let approved = load_approved(&tx, director, assignment)?;
        tx.commit()?;
        Ok(approved)
    }

    /// Record the capsule and each exact staged source attempt before sending any bytes.
    pub(crate) fn begin_repository_execution(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        peer_pid: u32,
        directory: &RunDirectory,
    ) -> Result<i64> {
        self.begin_repository_execution_with_parent(director, approved, peer_pid, directory, None)
    }

    pub(crate) fn begin_repository_child_execution(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        peer_pid: u32,
        directory: &RunDirectory,
        parent: i64,
    ) -> Result<i64> {
        self.begin_repository_execution_with_parent(
            director,
            approved,
            peer_pid,
            directory,
            Some(parent),
        )
    }

    fn begin_repository_execution_with_parent(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        peer_pid: u32,
        directory: &RunDirectory,
        parent: Option<i64>,
    ) -> Result<i64> {
        let state = self
            .0
            .path()
            .and_then(|name| Path::new(name).parent())
            .ok_or("repository execution requires a Director ledger path")?;
        let scratch = directory.require_program_lease(state, director, &approved.scope.program)?;
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let assignment = approved.capsule.assignment();
        if load_approved(&tx, director, assignment)? != *approved {
            return Err("repository execution differs from its exact Director approval".into());
        }
        let expires_at = if let Some(parent) = parent {
            super::repository_commission::require_child_start(&tx, director, parent, approved)?
        } else {
            let child: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM commission_grants WHERE child_assignment = ?1)",
                [assignment],
                |row| row.get(0),
            )?;
            if child {
                return Err(
                    "repository Commission-only Assignment requires its exact parent".into(),
                );
            }
            approved.expires_at
        };
        tx.execute(
            "INSERT INTO executions (assignment, peer_pid) VALUES (?1, ?2)",
            params![assignment, peer_pid],
        )?;
        let execution = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO director_execution_runs (execution, scratch, effective_expires_at)
             VALUES (?1, ?2, ?3)",
            params![execution, scratch, expires_at],
        )?;
        if let Some(parent) = parent {
            tx.execute(
                "INSERT INTO commissions VALUES (?1, ?2)",
                params![parent, execution],
            )?;
        }
        tx.execute(
            "INSERT INTO execution_cells (execution, program, cell) VALUES (?1, ?2, ?3)",
            params![execution, approved.scope.program, approved.scope.cell],
        )?;
        tx.execute(
            "INSERT INTO disclosures (execution, event) VALUES (?1, 'sending')",
            [execution],
        )?;
        for input in approved.capsule.inputs() {
            tx.execute(
                "INSERT INTO repository_source_disclosures (execution, program, cell, path, name, revision, digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![execution, approved.scope.program, approved.scope.cell, input.path().as_str(),
                        input.source().name(), input.source().revision(), input.sha256()],
            )?;
        }
        require_deadline(&tx, expires_at)?;
        tx.commit()?;
        Ok(execution)
    }

    /// Commit the capsule and all input receipts together after their exact wire echo.
    pub(crate) fn acknowledge_repository_staging(
        &self,
        director: [u8; 16],
        execution: i64,
        approved: &ApprovedRepositoryAssignment,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        require_director(&tx, director)?;
        let assignment = approved.capsule.assignment();
        let effective: Option<Option<i64>> = tx
            .query_row(
                "SELECT run.effective_expires_at FROM director_execution_runs AS run
             JOIN executions AS execution ON execution.id = run.execution
             JOIN execution_cells AS scope USING (execution)
             WHERE run.execution = ?1 AND execution.assignment = ?2 AND scope.program = ?3
               AND scope.cell = ?4 AND run.outcome IS NULL
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)",
                params![
                    execution,
                    assignment,
                    approved.scope.program,
                    approved.scope.cell
                ],
                |row| row.get(0),
            )
            .optional()?;
        let expected = super::repository_commission::registered_deadline(
            &tx,
            execution,
            assignment,
            approved.expires_at,
        )?;
        if effective != Some(expected) || load_approved(&tx, director, assignment)? != *approved {
            return Err("repository staging has no exact active execution approval".into());
        }
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM repository_source_disclosures WHERE execution = ?1",
            [execution],
            |row| row.get(0),
        )?;
        if count != approved.capsule.inputs().len() as i64 {
            return Err("repository staging receipt count differs from its exact attempts".into());
        }
        let capsule_ack = tx.execute(
            "INSERT INTO disclosures (execution, event)
             SELECT execution, 'acknowledged' FROM disclosures WHERE execution = ?1 AND event = 'sending'
             ON CONFLICT DO NOTHING",
            [execution],
        )?;
        if capsule_ack != 1 {
            return Err("repository capsule staging receipt has no unacknowledged attempt".into());
        }
        for input in approved.capsule.inputs() {
            let changed = tx.execute(
                "UPDATE repository_source_disclosures SET acknowledged_at = unixepoch()
                 WHERE execution = ?1 AND program = ?2 AND cell = ?3 AND path = ?4 AND name = ?5
                   AND revision = ?6 AND digest = ?7 AND acknowledged_at IS NULL",
                params![
                    execution,
                    approved.scope.program,
                    approved.scope.cell,
                    input.path().as_str(),
                    input.source().name(),
                    input.source().revision(),
                    input.sha256()
                ],
            )?;
            if changed != 1 {
                return Err(
                    "repository source staging receipt differs from its exact attempt".into(),
                );
            }
        }
        require_deadline(&tx, expected)?;
        tx.commit()?;
        Ok(())
    }
}

pub(super) fn repository_publication_allowed(
    connection: &Connection,
    assignment: u32,
) -> Result<bool> {
    Ok(connection.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM commission_grants WHERE child_assignment = ?1)
           AND NOT EXISTS (SELECT 1 FROM repository_clearance_reviews WHERE recipient_assignment = ?1)",
        [assignment], |row| row.get(0),
    )?)
}

pub(super) fn load_approved(
    connection: &Connection,
    director: [u8; 16],
    assignment: u32,
) -> Result<ApprovedRepositoryAssignment> {
    require_director(connection, director)?;
    let (program, cell, bytes, review_digest, expires_at) = connection
            .query_row(
                "SELECT scope.program, scope.cell, approved.capsule, repo.review_digest, repo.expires_at
                 FROM repository_assignment_approvals AS repo
                 JOIN assignment_cells AS scope USING (assignment)
                 JOIN approvals AS approved USING (assignment)
                 JOIN cells AS cell ON cell.program = scope.program AND cell.name = scope.cell
                 WHERE repo.assignment = ?1 AND repo.director = ?2
                   AND substr(approved.capsule, 1, 5) = X'0000000001'
                   AND length(approved.capsule) BETWEEN 1 AND ?3",
                params![
                    assignment,
                    director.as_slice(),
                    RepositoryCapsule::MAX_ENCODED_BYTES as i64
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, [u8; 32]>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .optional()?
            .ok_or("exact repository Assignment approval is unavailable")?;
    require_deadline(connection, expires_at)?;
    let capsule = RepositoryCapsule::from_bytes(&bytes)?;
    if capsule.assignment() != assignment || capsule.encode()? != bytes {
        return Err("stored repository capsule differs from the exact Assignment".into());
    }
    let scope = Scope { program, cell };
    let selected_cell = Scope {
        program: scope.program.as_str(),
        cell: scope.cell.as_str(),
    };
    let sources = verify_inputs(connection, selected_cell, &capsule)?;
    Ok(ApprovedRepositoryAssignment {
        scope,
        capsule,
        review_digest,
        expires_at,
        sources,
    })
}

fn require_director(connection: &Connection, director: [u8; 16]) -> Result<()> {
    let origin = pragma(connection, "application_id")?;
    if origin != DIRECTOR_APPLICATION_ID {
        return Err("repository Assignment requires a Director-owned ledger".into());
    }
    require_catalog_origin(connection, origin, Some(director))
}

fn verify_inputs(
    connection: &Connection,
    scope: Scope<&str>,
    capsule: &RepositoryCapsule,
) -> Result<Vec<ReviewedNamedSource>> {
    capsule
        .inputs()
        .iter()
        .map(|input| {
            let source = load_revision(connection, scope, input.source())?;
            if &source.digest != input.sha256() {
                return Err("repository input digest differs from the exact Cell revision".into());
            }
            if source.checkpoint_origin.is_some() {
                return Err(
                    "repository Assignment requires a directly published named source".into(),
                );
            }
            Ok(source)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::{
        capsule::{SourceFile, SourceRevision, TaskCapsule},
        repository_capsule::{RepositoryInput, RepositoryOutput, RepositoryPath},
        source_bundle::NamedSourceRevision,
    };
    use sha2::{Digest, Sha256};

    const RULES: Scope = Scope {
        program: "Three Locks",
        cell: "Rules",
    };
    const SIBLING: Scope = Scope {
        program: RULES.program,
        cell: "Engine",
    };
    const BASE: &str = "pub fn rules() {}\n";
    const CONTRACT: &str = "pub struct Contract;\n";
    const REVIEW: [u8; 32] = [42; 32];

    fn fixture() -> Result<(tempfile::TempDir, Ledger, [u8; 16])> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        crate::director::report(Some(&state), true)?;
        let director = crate::director::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program(RULES.program)?;
        ledger.create_cell(RULES.program, RULES.cell)?;
        ledger.create_cell(SIBLING.program, SIBLING.cell)?;
        ledger.publish_named_source(RULES, &NamedSourceRevision::new("rules.rs", 1)?, BASE)?;
        Ok((root, ledger, director))
    }

    fn capsule(assignment: u32, contract: &str) -> Result<RepositoryCapsule> {
        let base = Sha256::digest(BASE).into();
        Ok(RepositoryCapsule::new(
            assignment,
            RepositoryOutput::new(RepositoryPath::new("src/rules.rs")?, 2, base)?,
            vec![
                RepositoryInput::new(
                    RepositoryPath::new("src/contract.rs")?,
                    NamedSourceRevision::new("contract.rs", 4)?,
                    Sha256::digest(contract).into(),
                ),
                RepositoryInput::new(
                    RepositoryPath::new("src/rules.rs")?,
                    NamedSourceRevision::new("rules.rs", 1)?,
                    base,
                ),
            ],
            "Revise the allowed rules for this synthetic exercise.",
        )?)
    }

    #[test]
    fn repository_approval_is_exact_and_cross_cell_inputs_leave_no_record() -> Result<()> {
        let (root, ledger, director) = fixture()?;
        let contract = NamedSourceRevision::new("contract.rs", 4)?;
        ledger.publish_named_source(SIBLING, &contract, CONTRACT)?;
        let capsule = capsule(1, CONTRACT)?;
        assert!(
            ledger
                .approve_repository_assignment(director, RULES, &capsule, &REVIEW, None)
                .is_err()
        );
        assert!(ledger.approved_repository_assignment(director, 1).is_err());
        ledger.publish_named_source(RULES, &contract, CONTRACT)?;
        let different_director = [director[0] ^ 1; 16];
        assert!(
            ledger
                .approve_repository_assignment(different_director, RULES, &capsule, &REVIEW, None)
                .is_err()
        );
        let expiry = ledger
            .0
            .query_row("SELECT unixepoch() + 600", [], |r| r.get(0))?;
        ledger.approve_repository_assignment(director, RULES, &capsule, &REVIEW, Some(expiry))?;
        ledger.approve_repository_assignment(director, RULES, &capsule, &REVIEW, Some(expiry))?;
        assert!(
            ledger
                .approve_repository_assignment(director, RULES, &capsule, &[43; 32], Some(expiry))
                .is_err()
        );
        assert!(
            ledger
                .approve_repository_assignment(director, RULES, &capsule, &REVIEW, None)
                .is_err()
        );
        assert!(
            ledger
                .approved_repository_assignment(different_director, 1)
                .is_err()
        );
        let reopened = Ledger::open_director_read_only(&root.path().join("state"))?;
        let approved = reopened.approved_repository_assignment(director, 1)?;
        assert_eq!(approved.scope.program, RULES.program);
        assert_eq!(approved.scope.cell, RULES.cell);
        assert_eq!(approved.capsule, capsule);
        assert_eq!(approved.review_digest, REVIEW);
        assert_eq!(approved.expires_at, Some(expiry));
        assert_eq!(
            approved
                .sources
                .iter()
                .map(|s| s.body.as_str())
                .collect::<Vec<_>>(),
            [CONTRACT, BASE]
        );
        assert!(
            ledger
                .0
                .execute(
                    "UPDATE repository_assignment_approvals SET expires_at = NULL",
                    []
                )
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute("DELETE FROM repository_assignment_approvals", [])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn v46_disjoint_approval_moves_exact_bytes_onto_the_shared_catalog() -> Result<()> {
        let (root, mut ledger, director) = fixture()?;
        let legacy = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "Existing legacy review",
        )?;
        ledger.approve_all(&[(&legacy, RULES)], None)?;
        ledger.publish_named_source(
            RULES,
            &NamedSourceRevision::new("contract.rs", 4)?,
            CONTRACT,
        )?;
        let repo_capsule = capsule(2, CONTRACT)?;
        let bytes = repo_capsule.encode()?;
        let expires_at: i64 = ledger
            .0
            .query_row("SELECT unixepoch() + 600", [], |row| row.get(0))?;
        ledger.0.execute_batch(
            "DROP TRIGGER legacy_approval_excludes_repository;
             DROP TRIGGER legacy_review_excludes_repository;
             DROP TABLE director_claude_login_claims; DROP TABLE repository_assignment_approvals;
             CREATE TABLE repository_assignment_approvals (
                 assignment INTEGER PRIMARY KEY,
                 director BLOB NOT NULL,
                 program TEXT NOT NULL,
                 cell TEXT NOT NULL,
                 capsule BLOB NOT NULL,
                 review_digest BLOB NOT NULL,
                 expires_at INTEGER,
                 approved_at INTEGER NOT NULL
             ) STRICT;
             CREATE TRIGGER repository_approval_no_update BEFORE UPDATE ON repository_assignment_approvals
                 BEGIN SELECT RAISE(ABORT, 'repository Assignment approval is immutable'); END;
             CREATE TRIGGER repository_approval_no_delete BEFORE DELETE ON repository_assignment_approvals
                 BEGIN SELECT RAISE(ABORT, 'repository Assignment approval is immutable'); END;
             CREATE TRIGGER repository_approval_excludes_legacy BEFORE INSERT ON repository_assignment_approvals
                 WHEN EXISTS (SELECT 1 FROM approvals WHERE assignment = NEW.assignment)
                 BEGIN SELECT RAISE(ABORT, 'Assignment ID is already used by a legacy capsule'); END;
             CREATE TRIGGER legacy_approval_excludes_repository BEFORE INSERT ON approvals
                 WHEN EXISTS (SELECT 1 FROM repository_assignment_approvals WHERE assignment = NEW.assignment)
                 BEGIN SELECT RAISE(ABORT, 'Assignment ID is already used by a repository capsule'); END;
             PRAGMA user_version = 46;",
        )?;
        ledger.0.execute(
            "INSERT INTO repository_assignment_approvals VALUES (2, ?1, ?2, ?3, ?4, ?5, ?6, 17)",
            params![
                director.as_slice(),
                RULES.program,
                RULES.cell,
                &bytes,
                REVIEW,
                expires_at
            ],
        )?;
        drop(ledger);
        let migrated = Ledger::create_or_open(&root.path().join("state"))?;
        assert_eq!(
            pragma(&migrated.0, "user_version")?,
            super::super::SCHEMA_VERSION
        );
        assert_eq!(migrated.approved_capsule(&legacy, RULES)?, legacy);
        let approved = migrated.approved_repository_assignment(director, 2)?;
        assert_eq!(approved.capsule, repo_capsule);
        assert_eq!(approved.review_digest, REVIEW);
        assert_eq!(approved.expires_at, Some(expires_at));
        let shared: (Vec<u8>, i64, i64) = migrated.0.query_row(
            "SELECT capsule, approvals.approved_at, repository_assignment_approvals.approved_at
             FROM approvals JOIN repository_assignment_approvals USING(assignment) WHERE assignment = 2",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(shared, (bytes, 17, 17));
        assert!(migrated.0.execute(
            "INSERT INTO director_assignment_reviews (assignment, review_digest) VALUES (2, ?1)",
            [REVIEW],
        ).unwrap_err().to_string().contains("cannot have a legacy Director review"));
        Ok(())
    }

    #[test]
    fn repository_execution_records_exact_inputs_and_acknowledges_only_current_staging()
    -> Result<()> {
        let (root, mut ledger, director) = fixture()?;
        let contract = NamedSourceRevision::new("contract.rs", 4)?;
        ledger.publish_named_source(RULES, &contract, CONTRACT)?;
        let capsule = capsule(1, CONTRACT)?;
        ledger.approve_repository_assignment(director, RULES, &capsule, &REVIEW, None)?;
        let approved = ledger.approved_repository_assignment(director, 1)?;
        let scratch = crate::scratch::ScratchRoot::open(&root.path().join("state"))?;
        let first_dir = scratch.create_for_program(RULES.program, false)?;
        let (other_root, _other_ledger, _other_director) = fixture()?;
        let other_scratch = crate::scratch::ScratchRoot::open(&other_root.path().join("state"))?;
        let other_dir = other_scratch.create_for_program(RULES.program, false)?;
        assert!(
            ledger
                .begin_repository_execution(director, &approved, 100, &other_dir)
                .is_err()
        );
        ledger.create_program("Different Program")?;
        let different_program = scratch.create_for_program("Different Program", false)?;
        assert!(
            ledger
                .begin_repository_execution(director, &approved, 100, &different_program)
                .is_err()
        );
        let mut crossed = ledger.approved_repository_assignment(director, 1)?;
        crossed.review_digest = [43; 32];
        assert!(
            ledger
                .begin_repository_execution(director, &crossed, 100, &first_dir)
                .is_err()
        );
        let first = ledger.begin_repository_execution(director, &approved, 100, &first_dir)?;
        assert!(
            ledger
                .begin_repository_execution(director, &approved, 100, &first_dir)
                .is_err()
        );
        assert!(
            ledger
                .acknowledge_repository_staging(director, first, &crossed)
                .is_err()
        );
        ledger.request_director_stop(first)?;
        assert!(
            ledger
                .acknowledge_repository_staging(director, first, &approved)
                .is_err()
        );

        let retry_dir = scratch.create_for_program(RULES.program, false)?;
        let retry = ledger.begin_repository_execution(director, &approved, 101, &retry_dir)?;
        assert!(ledger.0.execute(
            "UPDATE repository_source_disclosures SET acknowledged_at = unixepoch() WHERE execution = ?1", [retry],
        ).is_err());
        let last = approved
            .capsule
            .inputs()
            .last()
            .expect("second exact input");
        assert!(ledger.0.execute(
            "UPDATE repository_source_disclosures SET digest = zeroblob(32) WHERE execution = ?1 AND path = ?2",
            params![retry, last.path().as_str()],
        ).is_err());
        // Simulate corrupted storage to verify a mismatched final row cannot commit a partial ack.
        ledger
            .0
            .execute_batch("DROP TRIGGER repository_source_attempt_no_update;")?;
        ledger.0.execute(
            "UPDATE repository_source_disclosures SET digest = zeroblob(32) WHERE execution = ?1 AND path = ?2",
            params![retry, last.path().as_str()],
        )?;
        assert!(
            ledger
                .acknowledge_repository_staging(director, retry, &approved)
                .is_err()
        );
        assert_eq!(ledger.0.query_row(
            "SELECT (SELECT count(*) FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')
                 + (SELECT count(*) FROM repository_source_disclosures WHERE execution = ?1 AND acknowledged_at IS NOT NULL)",
            [retry], |row| row.get::<_, i64>(0),
        )?, 0);
        ledger.0.execute(
            "UPDATE repository_source_disclosures SET digest = ?3 WHERE execution = ?1 AND path = ?2",
            params![retry, last.path().as_str(), last.sha256()],
        )?;
        ledger.acknowledge_repository_staging(director, retry, &approved)?;
        assert!(
            ledger
                .acknowledge_repository_staging(director, retry, &approved)
                .is_err()
        );
        assert_eq!(ledger.director_execution(retry)?.assignment, 1);
        assert_eq!(
            ledger
                .0
                .query_row("SELECT count(*) FROM executions", [], |row| row
                    .get::<_, i64>(0))?,
            2
        );
        let mut attempts = ledger.0.prepare(
            "SELECT d.execution, program, cell, path, name, revision, digest, acknowledged_at IS NOT NULL,
                    EXISTS(SELECT 1 FROM disclosures WHERE execution = d.execution AND event = 'acknowledged'),
                    lineage
             FROM repository_source_disclosures AS d JOIN execution_lineages USING(execution)
             ORDER BY d.execution, path",
        )?;
        let mut rows = attempts.query([])?;
        for execution in [first, retry] {
            for input in approved.capsule.inputs() {
                let row = rows.next()?.expect("exact attempted input");
                assert_eq!(row.get::<_, i64>(0)?, execution);
                assert_eq!(row.get::<_, String>(1)?, RULES.program);
                assert_eq!(row.get::<_, String>(2)?, RULES.cell);
                assert_eq!(row.get::<_, String>(3)?, input.path().as_str());
                assert_eq!(row.get::<_, String>(4)?, input.source().name());
                assert_eq!(row.get::<_, u32>(5)?, input.source().revision());
                assert_eq!(&row.get::<_, [u8; 32]>(6)?, input.sha256());
                assert_eq!(row.get::<_, bool>(7)?, execution == retry);
                assert_eq!(row.get::<_, bool>(8)?, execution == retry);
                assert_eq!(row.get::<_, u32>(9)?, approved.capsule.assignment());
            }
        }
        assert!(rows.next()?.is_none());
        Ok(())
    }

    #[test]
    fn repository_approval_rejects_wrong_digest_expiry_and_cross_family_assignment_ids()
    -> Result<()> {
        let (_root, mut ledger, director) = fixture()?;
        ledger.publish_named_source(
            RULES,
            &NamedSourceRevision::new("contract.rs", 4)?,
            CONTRACT,
        )?;
        let legacy = |id| {
            TaskCapsule::new(
                id,
                SourceRevision {
                    file: SourceFile::Clamp,
                    revision: 1,
                },
                "Legacy test",
            )
        };
        ledger.approve_all(&[(&legacy(1)?, RULES)], None)?;
        assert!(
            ledger
                .approve_repository_assignment(
                    director,
                    RULES,
                    &capsule(1, CONTRACT)?,
                    &REVIEW,
                    None
                )
                .is_err()
        );
        assert!(
            ledger
                .approve_repository_assignment(
                    director,
                    RULES,
                    &capsule(2, "different bytes")?,
                    &REVIEW,
                    None
                )
                .is_err()
        );
        assert!(
            ledger
                .approve_repository_assignment(
                    director,
                    RULES,
                    &capsule(2, CONTRACT)?,
                    &REVIEW,
                    Some(1)
                )
                .is_err()
        );
        assert!(ledger.approved_repository_assignment(director, 2).is_err());
        let candidate = capsule(2, CONTRACT)?;
        ledger.approve_repository_assignment(director, RULES, &candidate, &REVIEW, None)?;
        assert!(ledger.approve_all(&[(&legacy(2)?, RULES)], None).is_err());
        assert_eq!(
            ledger.approved_repository_assignment(director, 2)?.capsule,
            candidate
        );
        Ok(())
    }
}
