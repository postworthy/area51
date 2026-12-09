//! Immutable Director approvals for versioned repository capsules.

use std::path::Path;

use area51::{
    hangar_environment::{BundledTool, InitialOci},
    repository_capsule::RepositoryCapsule,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::hangar_environment::CutoverSuccessor;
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
                     WHERE assignment = NEW.assignment AND substr(capsule, 1, 5) IN (X'0000000001', X'0000000002', X'0000000003', X'0000000004', X'0000000005', X'0000000006', X'0000000007', X'0000000008'))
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

pub(super) fn migrate_output_budget(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("DROP TRIGGER IF EXISTS repository_approval_requires_capsule;")?;
    tx.execute_batch(SCHEMA)?;
    Ok(())
}

pub(super) fn migrate_opaque_inputs(tx: &Transaction<'_>) -> Result<()> {
    migrate_output_budget(tx)?;
    let limit = area51::repository_capsule::MAX_OPAQUE_INPUT_BYTES;
    tx.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS repository_opaque_objects(
             program TEXT NOT NULL, cell TEXT NOT NULL,
             digest BLOB NOT NULL CHECK(length(digest)=32),
             body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND {limit}),
             PRIMARY KEY(program,cell,digest),
             FOREIGN KEY(program,cell) REFERENCES cells(program,name)
         ) STRICT;
         CREATE TRIGGER IF NOT EXISTS repository_opaque_fixed BEFORE UPDATE ON repository_opaque_objects
             BEGIN SELECT RAISE(ABORT,'opaque objects are immutable'); END;
         CREATE TRIGGER IF NOT EXISTS repository_opaque_retained BEFORE DELETE ON repository_opaque_objects
             BEGIN SELECT RAISE(ABORT,'opaque objects are retained'); END;
         CREATE TABLE IF NOT EXISTS repository_opaque_disclosures(
             execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
             program TEXT NOT NULL, cell TEXT NOT NULL, name TEXT NOT NULL,
             digest BLOB NOT NULL, bytes INTEGER NOT NULL CHECK(bytes BETWEEN 1 AND {limit}),
             attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
             acknowledged_at INTEGER CHECK(acknowledged_at>=attempted_at),
             FOREIGN KEY(program,cell,digest) REFERENCES repository_opaque_objects(program,cell,digest)
         ) STRICT;
         CREATE TRIGGER IF NOT EXISTS repository_opaque_disclosure_fixed
          BEFORE UPDATE OF execution,program,cell,name,digest,bytes,attempted_at ON repository_opaque_disclosures
             BEGIN SELECT RAISE(ABORT,'opaque disclosures are immutable'); END;
         CREATE TRIGGER IF NOT EXISTS repository_opaque_disclosure_retained
          BEFORE DELETE ON repository_opaque_disclosures
             BEGIN SELECT RAISE(ABORT,'opaque disclosures are retained'); END;
         CREATE TRIGGER IF NOT EXISTS repository_opaque_disclosure_ack_once
          BEFORE UPDATE OF acknowledged_at ON repository_opaque_disclosures
          WHEN OLD.acknowledged_at IS NOT NULL OR NEW.acknowledged_at IS NULL
             BEGIN SELECT RAISE(ABORT,'opaque disclosures can be acknowledged only once'); END;"
    ))?;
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
    pub(crate) initial_oci: Option<InitialOci>,
}

enum RepositoryStart<'a> {
    Root { patch: bool },
    Invocation,
    Child(i64),
    Successor(&'a CutoverSuccessor),
    Implementation(&'a super::repository_implementation::ImplementationSpec),
}

impl Ledger {
    pub(crate) fn publish_repository_opaque(
        &self,
        director: [u8; 16],
        scope: Scope<&str>,
        bytes: &[u8],
    ) -> Result<[u8; 32]> {
        if !(1..=area51::repository_capsule::MAX_OPAQUE_INPUT_BYTES).contains(&bytes.len()) {
            return Err("opaque input exceeds its byte bound".into());
        }
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        require_director(&tx, director)?;
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        tx.execute(
            "INSERT INTO repository_opaque_objects(program,cell,digest,body) VALUES (?1,?2,?3,?4)
             ON CONFLICT DO NOTHING",
            params![scope.program, scope.cell, digest, bytes],
        )?;
        let exact: bool = tx.query_row(
            "SELECT body=?4 FROM repository_opaque_objects WHERE (program,cell,digest)=(?1,?2,?3)",
            params![scope.program, scope.cell, digest, bytes],
            |row| row.get(0),
        )?;
        if !exact {
            return Err("stored opaque input differs from the exact bytes".into());
        }
        tx.commit()?;
        Ok(digest)
    }

    pub(crate) fn review_repository_opaque(
        &self,
        director: [u8; 16],
        scope: Scope<&str>,
        digest: [u8; 32],
        name: area51::repository_capsule::RepositoryPath,
        window: Option<(usize, usize)>,
    ) -> Result<area51::repository_capsule::OpaqueInput> {
        require_director(&self.0, director)?;
        let bytes = opaque_object(&self.0, scope, digest)?;
        let input = area51::repository_capsule::OpaqueInput::new(name, digest, bytes.len())?;
        let Some((offset, length)) = window else {
            return Ok(input);
        };
        if !(1..=area51::repository_capsule::MAX_OPAQUE_WINDOW_BYTES).contains(&length) {
            return Err("opaque observation window exceeds its byte bound".into());
        }
        let end = offset
            .checked_add(length)
            .ok_or("opaque window overflows")?;
        let selected = bytes
            .get(offset..end)
            .ok_or("opaque observation window exceeds the object")?;
        Ok(input.with_window(offset, length, Sha256::digest(selected).into())?)
    }

    pub(crate) fn review_repository_invocation(
        &self,
        director: [u8; 16],
        scope: Scope<&str>,
        digest: [u8; 32],
        name: area51::repository_capsule::RepositoryPath,
        probe: area51::research_observation::Probe,
    ) -> Result<area51::repository_capsule::OpaqueInput> {
        require_director(&self.0, director)?;
        let bytes = opaque_object(&self.0, scope, digest)?;
        area51::research_observation::require_debian_invocation(&bytes)?;
        Ok(
            area51::repository_capsule::OpaqueInput::new(name, digest, bytes.len())?
                .with_invocation(probe)?,
        )
    }

    pub(crate) fn repository_opaque_for_execution(
        &self,
        director: [u8; 16],
        execution: i64,
        approved: &ApprovedRepositoryAssignment,
    ) -> Result<Option<Vec<u8>>> {
        let Some(input) = approved.capsule.opaque_input() else {
            return Ok(None);
        };
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let current = load_approved(&tx, director, approved.capsule.assignment())?;
        if &current != approved {
            return Err("opaque input is outside the current exact Assignment".into());
        }
        super::assignment::require_execution_deadline(&tx, execution)?;
        let sending: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM executions e
             JOIN execution_cells scope ON scope.execution=e.id
             JOIN director_execution_runs run ON run.execution=e.id
             JOIN disclosures d ON d.execution=e.id
             JOIN repository_opaque_disclosures opaque ON opaque.execution=e.id
             WHERE e.id=?1 AND e.assignment=?2 AND scope.program=?3 AND scope.cell=?4
               AND run.outcome IS NULL AND d.event='sending'
               AND (opaque.program,opaque.cell,opaque.name,opaque.digest,opaque.bytes)=(?3,?4,?5,?6,?7)
               AND opaque.acknowledged_at IS NULL
               AND NOT EXISTS(SELECT 1 FROM disclosures ack WHERE ack.execution=e.id AND ack.event='acknowledged')
               AND NOT EXISTS(SELECT 1 FROM execution_revocations v WHERE v.execution=e.id))",
            params![execution,approved.capsule.assignment(),approved.scope.program,approved.scope.cell,
                    input.name().as_str(),input.sha256(),input.bytes() as i64],
            |row| row.get(0),
        )?;
        if !sending {
            return Err("opaque input requires its exact active staging execution".into());
        }
        let bytes = opaque_object(
            &tx,
            Scope {
                program: &approved.scope.program,
                cell: &approved.scope.cell,
            },
            *input.sha256(),
        )?;
        if bytes.len() != input.bytes() {
            return Err("opaque input size differs from the exact review".into());
        }
        Ok(Some(bytes))
    }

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
        self.approve_repository_environment(
            director,
            scope,
            capsule,
            review_digest,
            expires_at,
            None,
        )
    }

    pub(crate) fn approve_repository_environment(
        &self,
        director: [u8; 16],
        scope: Scope<&str>,
        capsule: &RepositoryCapsule,
        review_digest: &[u8; 32],
        expires_at: Option<i64>,
        initial_oci: Option<InitialOci>,
    ) -> Result<()> {
        if let Some(oci) = initial_oci
            && (oci.preapproved_tool == Some(BundledTool::CObject)) != oci.bundle.is_some()
        {
            return Err("the reviewed tool and artifact selection do not match".into());
        }
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        require_director(&tx, director)?;
        self.require_cell(scope)?;
        require_deadline(&tx, expires_at)?;
        let bytes = capsule.encode()?;
        let assignment = capsule.assignment();
        verify_inputs(&tx, scope, capsule)?;
        if let Some(input) = capsule.opaque_input() {
            let invocation = input.invocation().is_some();
            if !initial_oci.is_some_and(|oci| {
                oci.bundle.is_none()
                    && if invocation {
                        cfg!(all(target_os = "linux", target_arch = "x86_64"))
                            && oci.preapproved_tool.is_none()
                    } else {
                        oci.preapproved_tool
                            .is_some_and(|tool| input.permits_tool(tool))
                    }
            }) {
                return Err(
                    "opaque inputs currently require the reviewed OCI inspection profile".into(),
                );
            }
            let object = opaque_object(&tx, scope, *input.sha256())?;
            if object.len() != input.bytes() {
                return Err("opaque input size differs from its exact Cell object".into());
            }
            if invocation {
                area51::research_observation::require_debian_invocation(&object)?;
            } else if initial_oci
                .and_then(|oci| oci.preapproved_tool)
                .and_then(BundledTool::elf_query)
                .is_some()
            {
                area51::hangar_environment::validate_elf_input(&object)?;
            }
            if let Some(window) = input.window()
                && <[u8; 32]>::from(Sha256::digest(window.select(&object)?)) != *window.sha256()
            {
                return Err("opaque observation differs from the exact Cell object".into());
            }
        } else if initial_oci
            .is_some_and(|oci| oci.preapproved_tool.is_some_and(BundledTool::opaque_only))
        {
            return Err(
                "opaque inspection tools require an independently reviewed opaque input".into(),
            );
        }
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
            if let Some(oci) = initial_oci
                && tx.execute(
                    "INSERT INTO assignment_initial_oci(assignment, catalog_review, preapproved_tool, bundle)
                     SELECT ?1, o.review_sha256, ?6, ?7 FROM director_oci_approvals AS o
                     WHERE o.review_sha256=?2 AND o.director=?3 AND o.program=?4 AND o.cell=?5
                       AND o.expires_at>unixepoch() AND NOT EXISTS(
                         SELECT 1 FROM director_oci_revocations WHERE review_sha256=o.review_sha256)",
                    params![assignment, oci.catalog_review, director, scope.program, scope.cell, oci.preapproved_tool.map(|tool| tool as u8), oci.bundle],
                )? != 1
            {
                return Err("initial OCI selection has no current approval for this Cell".into());
            }
        } else {
            let exact: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM repository_assignment_approvals AS repo
                 JOIN assignment_cells AS scope USING (assignment)
                 JOIN approvals AS approved USING (assignment)
                 WHERE repo.assignment = ?1 AND repo.director = ?2 AND scope.program = ?3
                   AND scope.cell = ?4 AND approved.capsule = ?5 AND repo.review_digest = ?6
                   AND repo.expires_at IS ?7 AND
                   (SELECT catalog_review FROM assignment_initial_oci WHERE assignment=repo.assignment) IS ?8
                   AND (SELECT preapproved_tool FROM assignment_initial_oci WHERE assignment=repo.assignment) IS ?9
                   AND (SELECT bundle FROM assignment_initial_oci WHERE assignment=repo.assignment) IS ?10)",
                params![
                    assignment,
                    director.as_slice(),
                    scope.program,
                    scope.cell,
                    &bytes,
                    review_digest,
                    expires_at,
                    initial_oci.map(|oci| oci.catalog_review),
                    initial_oci.and_then(|oci| oci.preapproved_tool).map(|tool| tool as u8),
                    initial_oci.and_then(|oci| oci.bundle)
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
        self.begin_repository_execution_with_parent(
            director,
            approved,
            peer_pid,
            directory,
            RepositoryStart::Root { patch: false },
        )
    }

    pub(crate) fn begin_repository_patch_execution(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        peer_pid: u32,
        directory: &RunDirectory,
    ) -> Result<i64> {
        self.begin_repository_execution_with_parent(
            director,
            approved,
            peer_pid,
            directory,
            RepositoryStart::Root { patch: true },
        )
    }

    pub(crate) fn begin_repository_invocation(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        peer_pid: u32,
        directory: &RunDirectory,
    ) -> Result<i64> {
        self.begin_repository_execution_with_parent(
            director,
            approved,
            peer_pid,
            directory,
            RepositoryStart::Invocation,
        )
    }

    pub(crate) fn preflight_repository_invocation(&self, assignment: u32) -> Result<()> {
        if self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM executions WHERE assignment=?1)",
            [assignment],
            |row| row.get::<_, bool>(0),
        )? {
            return Err("reviewed invocation already used".into());
        }
        Ok(())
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
            RepositoryStart::Child(parent),
        )
    }

    pub(crate) fn begin_repository_cutover_successor(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        peer_pid: u32,
        directory: &RunDirectory,
        successor: &CutoverSuccessor,
    ) -> Result<i64> {
        self.begin_repository_execution_with_parent(
            director,
            approved,
            peer_pid,
            directory,
            RepositoryStart::Successor(successor),
        )
    }

    pub(crate) fn preflight_repository_implementation(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        spec: Option<&super::repository_implementation::ImplementationSpec>,
    ) -> Result<()> {
        if super::repository_implementation::current(&self.0, director, approved)?.as_ref() != spec
        {
            return Err(
                "the ordinary route cannot bypass a separately reviewed implementation release"
                    .into(),
            );
        }
        if spec.is_some() {
            let available: bool = self.0.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM executions WHERE assignment=?1)",
                [approved.capsule.assignment()],
                |row| row.get(0),
            )?;
            if !available {
                return Err("implementation release already used".into());
            }
        }
        Ok(())
    }

    pub(crate) fn begin_repository_implementation(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        peer_pid: u32,
        directory: &RunDirectory,
        spec: &super::repository_implementation::ImplementationSpec,
    ) -> Result<i64> {
        self.begin_repository_execution_with_parent(
            director,
            approved,
            peer_pid,
            directory,
            RepositoryStart::Implementation(spec),
        )
    }

    fn begin_repository_execution_with_parent(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        peer_pid: u32,
        directory: &RunDirectory,
        start: RepositoryStart<'_>,
    ) -> Result<i64> {
        let invocation = matches!(start, RepositoryStart::Invocation);
        if invocation
            != approved
                .capsule
                .opaque_input()
                .is_some_and(|input| input.invocation().is_some())
        {
            return Err("execution route does not match its reviewed invocation grant".into());
        }
        let (parent, patch, successor, implementation) = match start {
            RepositoryStart::Root { patch } => (None, patch, None, None),
            RepositoryStart::Invocation => (None, false, None, None),
            RepositoryStart::Child(parent) => (Some(parent), false, None, None),
            RepositoryStart::Successor(token) => (None, false, Some(token), None),
            RepositoryStart::Implementation(spec) => (None, false, None, Some(spec)),
        };
        if approved.capsule.opaque_input().is_some()
            && (parent.is_some() || patch || successor.is_some())
        {
            return Err("opaque inputs are not available through this execution route".into());
        }
        if successor.is_some() {
            self.require_repository_publication_root(approved.capsule.assignment())?;
        }
        if patch {
            if approved.capsule.patch_grant().is_none() {
                return Err("patch execution requires an exact patch grant".into());
            }
            self.require_repository_publication_root(approved.capsule.assignment())?;
        } else {
            approved.capsule.require_single_output()?;
        }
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
        if super::repository_implementation::current(&tx, director, approved)?.as_ref()
            != implementation
        {
            return Err(
                "repository execution does not match its reviewed implementation release".into(),
            );
        }
        if (implementation.is_some() || invocation)
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM executions WHERE assignment=?1)",
                [assignment],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(if invocation {
                "reviewed invocation already used"
            } else {
                "implementation release already used"
            }
            .into());
        }
        super::hangar_environment::require_repository_start(&tx, director, assignment, successor)?;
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
        if let Some(spec) = implementation {
            tx.execute(
                "INSERT INTO repository_implementation_attempts(assignment,execution) VALUES(?1,?2)",
                params![assignment,execution],
            )?;
            super::repository_implementation::require_execution(&tx, spec, execution)?;
        }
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
        if let Some(input) = approved.capsule.opaque_input() {
            tx.execute(
                "INSERT INTO repository_opaque_disclosures(execution,program,cell,name,digest,bytes)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![execution,approved.scope.program,approved.scope.cell,input.name().as_str(),input.sha256(),input.bytes() as i64],
            )?;
        }
        if let Some(successor) = successor {
            super::hangar_environment::register_successor(&tx, successor, execution)?;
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
        if let Some(input) = approved.capsule.opaque_input()
            && tx.execute(
                "UPDATE repository_opaque_disclosures SET acknowledged_at=unixepoch()
                 WHERE execution=?1 AND (program,cell,name,digest,bytes)=(?2,?3,?4,?5,?6)
                   AND acknowledged_at IS NULL",
                params![
                    execution,
                    approved.scope.program,
                    approved.scope.cell,
                    input.name().as_str(),
                    input.sha256(),
                    input.bytes() as i64
                ],
            )? != 1
        {
            return Err("opaque staging receipt has no exact attempt".into());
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
    let (program, cell, bytes, review_digest, expires_at, initial_oci, preapproved_tool, bundle) = connection
            .query_row(
                "SELECT scope.program, scope.cell, approved.capsule, repo.review_digest, repo.expires_at,
                        oci.catalog_review, oci.preapproved_tool, oci.bundle
                 FROM repository_assignment_approvals AS repo
                 JOIN assignment_cells AS scope USING (assignment)
                 JOIN approvals AS approved USING (assignment)
                 JOIN cells AS cell ON cell.program = scope.program AND cell.name = scope.cell
                 LEFT JOIN assignment_initial_oci AS oci USING (assignment)
                 WHERE repo.assignment = ?1 AND repo.director = ?2
                   AND substr(approved.capsule, 1, 5) IN (X'0000000001', X'0000000002', X'0000000003', X'0000000004', X'0000000005', X'0000000006', X'0000000007', X'0000000008')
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
                        row.get::<_, Option<[u8; 32]>>(5)?,
                        row.get::<_, Option<u8>>(6)?,
                        row.get::<_, Option<[u8; 32]>>(7)?,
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
        initial_oci: initial_oci
            .map(|catalog_review| -> Result<_> {
                Ok(InitialOci {
                    catalog_review,
                    preapproved_tool: preapproved_tool.map(BundledTool::decode).transpose()?,
                    bundle,
                })
            })
            .transpose()?,
    })
}

fn opaque_object(connection: &Connection, scope: Scope<&str>, digest: [u8; 32]) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = connection
        .query_row(
            "SELECT body FROM repository_opaque_objects WHERE (program,cell,digest)=(?1,?2,?3)
           AND length(body) BETWEEN 1 AND ?4",
            params![
                scope.program,
                scope.cell,
                digest,
                area51::repository_capsule::MAX_OPAQUE_INPUT_BYTES as i64
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or("exact opaque input is unavailable in this Cell")?;
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != digest {
        return Err("opaque input failed its content digest".into());
    }
    Ok(bytes)
}

pub(super) fn require_director(connection: &Connection, director: [u8; 16]) -> Result<()> {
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
    let sources = capsule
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
        .collect::<Result<Vec<_>>>()?;
    if capsule.patch_grant().is_some() {
        let mut entries = super::source_bundle::entries(&sources);
        entries.sort_unstable_by_key(|(target, _)| target.name());
        area51::source_bundle::validate_patch_sources(&entries)?;
    }
    Ok(sources)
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

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn repository_invocation_approval_binds_exact_inputs_and_oci_scope() -> Result<()> {
        use area51::research_observation::{DEBIAN_X86_64_INTERPRETER, Probe};
        let (root, ledger, director) = fixture()?;
        ledger.publish_named_source(
            RULES,
            &NamedSourceRevision::new("contract.rs", 4)?,
            CONTRACT,
        )?;
        let expires = crate::research_reference::current_seconds()? + 300;
        let exact = b"synthetic invocation catalog review";
        let selection = InitialOci {
            catalog_review: Sha256::digest(exact).into(),
            preapproved_tool: None,
            bundle: None,
        };
        ledger.approve_oci(
            crate::oci_catalog::LaunchGate {
                director,
                scope: RULES,
                hash: selection.catalog_review,
                expires_at: expires,
            },
            exact,
        )?;
        let mut body = vec![0; 64 + 2 * 56];
        body[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        body[16..24].copy_from_slice(&[3, 0, 62, 0, 1, 0, 0, 0]);
        body[32] = 64;
        body[52] = 64;
        body[54] = 56;
        body[56] = 2;
        body[64] = 1;
        body[120] = 3;
        body[128..136].copy_from_slice(&176u64.to_le_bytes());
        body[152..160]
            .copy_from_slice(&((DEBIAN_X86_64_INTERPRETER.len() + 1) as u64).to_le_bytes());
        body.extend_from_slice(DEBIAN_X86_64_INTERPRETER);
        body.push(0);
        let object = ledger.publish_repository_opaque(director, RULES, &body)?;
        let probe = Probe::new(vec!["a".into(), "b".into()], vec![0xff, 0])?;
        let name = RepositoryPath::new("fixtures/reference.bin")?;
        assert!(
            ledger
                .review_repository_invocation(
                    director,
                    SIBLING,
                    object,
                    name.clone(),
                    probe.clone()
                )
                .is_err()
        );
        let make = |probe| -> Result<_> {
            Ok(
                capsule(812, CONTRACT)?.with_opaque_input(ledger.review_repository_invocation(
                    director,
                    RULES,
                    object,
                    name.clone(),
                    probe,
                )?)?,
            )
        };
        let selected = make(probe.clone())?;
        assert!(
            ledger
                .approve_repository_assignment(director, RULES, &selected, &REVIEW, Some(expires))
                .is_err()
        );
        assert!(
            ledger
                .approve_repository_environment(
                    director,
                    RULES,
                    &selected,
                    &REVIEW,
                    Some(expires),
                    Some(InitialOci {
                        preapproved_tool: Some(BundledTool::Sha256),
                        ..selection
                    })
                )
                .is_err()
        );
        ledger.approve_repository_environment(
            director,
            RULES,
            &selected,
            &REVIEW,
            Some(expires),
            Some(selection),
        )?;
        let changed = make(Probe::new(probe.args().to_vec(), vec![0, 0xff])?)?;
        assert!(
            ledger
                .approve_repository_environment(
                    director,
                    RULES,
                    &changed,
                    &REVIEW,
                    Some(expires),
                    Some(selection)
                )
                .is_err()
        );
        let reopened = Ledger::open_director_read_only(&root.path().join("state"))?;
        let approved = reopened.approved_repository_assignment(director, 812)?;
        assert_eq!(approved.capsule, selected);
        assert_eq!(
            approved
                .capsule
                .opaque_input()
                .and_then(|input| input.invocation()),
            Some(&probe)
        );
        assert_eq!(approved.initial_oci, Some(selection));
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn repository_environment_selection_is_atomic_scoped_and_immutable() -> Result<()> {
        let (_root, ledger, director) = fixture()?;
        let contract = NamedSourceRevision::new("contract.rs", 4)?;
        let base = NamedSourceRevision::new("rules.rs", 1)?;
        ledger.publish_named_source(RULES, &contract, CONTRACT)?;
        ledger.publish_named_source(SIBLING, &base, BASE)?;
        ledger.publish_named_source(SIBLING, &contract, CONTRACT)?;
        let expires = crate::research_reference::current_seconds()? + 300;
        let exact = b"synthetic catalog review fixture";
        let hash = Sha256::digest(exact).into();
        let selection = InitialOci {
            catalog_review: hash,
            preapproved_tool: Some(BundledTool::Sha256),
            bundle: None,
        };
        ledger.approve_oci(
            crate::oci_catalog::LaunchGate {
                director,
                scope: RULES,
                hash,
                expires_at: expires,
            },
            exact,
        )?;
        let root = capsule(9001, CONTRACT)?;
        let crossed = capsule(9002, CONTRACT)?;
        assert!(
            ledger
                .approve_repository_environment(
                    director,
                    SIBLING,
                    &crossed,
                    &REVIEW,
                    Some(expires),
                    Some(selection),
                )
                .is_err()
        );
        assert!(
            ledger
                .approved_repository_assignment(director, 9002)
                .is_err()
        );
        ledger.approve_repository_environment(
            director,
            RULES,
            &root,
            &REVIEW,
            Some(expires),
            Some(selection),
        )?;
        assert_eq!(
            ledger
                .approved_repository_assignment(director, 9001)?
                .initial_oci,
            Some(selection)
        );
        assert!(
            ledger
                .approve_repository_assignment(director, RULES, &root, &REVIEW, Some(expires),)
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute(
                    "DELETE FROM assignment_initial_oci WHERE assignment=9001",
                    []
                )
                .is_err()
        );
        ledger.revoke_oci(director, hash)?;
        assert!(
            ledger
                .approve_repository_environment(
                    director,
                    RULES,
                    &capsule(9003, CONTRACT)?,
                    &REVIEW,
                    Some(expires),
                    Some(selection),
                )
                .is_err()
        );
        assert!(
            ledger
                .approved_repository_assignment(director, 9003)
                .is_err()
        );
        Ok(())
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
    fn opaque_repository_custody_never_crosses_cell_or_director() -> Result<()> {
        let (_root, ledger, director) = fixture()?;
        let bytes = [0, 128, 255, 7];
        let digest = ledger.publish_repository_opaque(director, RULES, &bytes)?;
        assert_eq!(
            ledger
                .review_repository_opaque(
                    director,
                    RULES,
                    digest,
                    RepositoryPath::new("opaque.bin")?,
                    None
                )?
                .bytes(),
            bytes.len()
        );
        assert!(
            ledger
                .review_repository_opaque(
                    director,
                    SIBLING,
                    digest,
                    RepositoryPath::new("opaque.bin")?,
                    None
                )
                .is_err()
        );
        assert!(
            ledger
                .review_repository_opaque(
                    [0; 16],
                    RULES,
                    digest,
                    RepositoryPath::new("opaque.bin")?,
                    None
                )
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute("UPDATE repository_opaque_objects SET body=x'00'", [])
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute("DELETE FROM repository_opaque_objects", [])
                .is_err()
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn repository_local_disclosure_is_exact_ordered_and_non_replayable() -> Result<()> {
        let (root, mut ledger, director) = fixture()?;
        ledger.publish_named_source(
            RULES,
            &NamedSourceRevision::new("contract.rs", 4)?,
            CONTRACT,
        )?;
        let expiry = crate::research_reference::current_seconds()? + 300;
        let exact = b"synthetic catalog review for local disclosure";
        let selection = InitialOci {
            catalog_review: Sha256::digest(exact).into(),
            preapproved_tool: Some(BundledTool::Sha256),
            bundle: None,
        };
        ledger.approve_oci(
            crate::oci_catalog::LaunchGate {
                director,
                scope: RULES,
                hash: selection.catalog_review,
                expires_at: expiry,
            },
            exact,
        )?;
        let object = ledger.publish_repository_opaque(director, RULES, b"guest only")?;
        let opaque = ledger.review_repository_opaque(
            director,
            RULES,
            object,
            RepositoryPath::new("fixture.bin")?,
            None,
        )?;
        let capsule = capsule(1, CONTRACT)?.with_opaque_input(opaque)?;
        ledger.approve_repository_environment(
            director,
            RULES,
            &capsule,
            &REVIEW,
            Some(expiry),
            Some(selection),
        )?;
        let approved = ledger.approved_repository_assignment(director, 1)?;
        let scratch = crate::scratch::ScratchRoot::open(&root.path().join("state"))?;
        let dir = scratch.create_for_program(RULES.program, false)?;
        let execution = ledger.begin_repository_execution(director, &approved, 100, &dir)?;
        let review = [71; 32];
        let prompt = [72; 32];
        let other = [73; 32];
        assert!(
            ledger
                .reserve_local_repository_disclosure(&approved, execution, &review, 1, &prompt)
                .is_err()
        );
        ledger.acknowledge_repository_staging(director, execution, &approved)?;
        let mut altered = ledger.approved_repository_assignment(director, 1)?;
        altered.review_digest = other;
        assert!(
            ledger
                .reserve_local_repository_disclosure(&altered, execution, &review, 1, &prompt)
                .is_err()
        );
        assert!(
            ledger
                .reserve_local_repository_disclosure(&approved, execution, &review, 2, &prompt)
                .is_err()
        );
        ledger.preflight_local_repository_review(&review)?;
        ledger.reserve_local_repository_disclosure(&approved, execution, &review, 1, &prompt)?;
        assert!(ledger.preflight_local_repository_review(&review).is_err());
        assert!(
            ledger
                .reserve_local_repository_disclosure(&approved, execution, &other, 1, &prompt)
                .is_err()
        );
        assert!(
            ledger
                .reserve_local_repository_disclosure(&approved, execution, &review, 2, &prompt)
                .is_err()
        );
        assert!(
            ledger
                .confirm_local_repository_disclosure(execution, &other, 1, 12, 32)
                .is_err()
        );
        assert!(
            ledger
                .confirm_local_repository_disclosure(execution, &review, 1, 8000, 200)
                .is_err()
        );
        ledger.confirm_local_repository_disclosure(execution, &review, 1, 12, 32)?;
        assert!(
            ledger
                .confirm_local_repository_disclosure(execution, &review, 1, 11, 31)
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute(
                    "UPDATE repository_local_disclosures SET prompt_digest=zeroblob(32)",
                    []
                )
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute("DELETE FROM repository_local_disclosures", [])
                .is_err()
        );
        ledger.request_director_stop(execution)?;
        assert!(
            ledger
                .reserve_local_repository_disclosure(&approved, execution, &review, 2, &prompt)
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
