//! Director-side SQLite storage. Workers receive capsules through the broker.

pub(crate) mod assembly_feedback;
mod assignment;
mod checkpoint;
mod claude_login;
mod claude_recipient;
pub(crate) mod claude_tool;
pub(crate) mod clearance;
mod commissioning;
mod contractor;
pub(crate) mod hangar_environment;
mod inference;
mod inference_cost;
mod mission;
mod oci_catalog;
mod operations;
pub(crate) use operations::OPERATIONS_PAGE_ROWS;
pub(crate) mod lineage;
mod repository;
pub(crate) mod repository_assembly;
pub(crate) mod repository_clearance;
pub(crate) mod repository_commission;
pub(crate) mod repository_implementation;
pub(crate) use repository::ApprovedRepositoryAssignment;
mod repository_artifact;
pub(crate) mod repository_evidence;
mod repository_invocation;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod repository_local;
pub(crate) mod repository_patch;
mod research_reference;
mod snapshot;
pub(crate) use snapshot::RecoveryProposal;
mod source_bundle;
mod source_input;
pub(crate) use assignment::ReviewedArchive;
pub(crate) use assignment::ReviewedAssignment;
pub(crate) use assignment::{
    ASSIGNMENT_EXPIRED, AssignmentGrants, Outcome as DirectorExecutionOutcome, earliest_deadline,
};
pub(crate) use claude_login::{ClaudeLoginBinding, claude_login_marker};
pub(crate) use claude_recipient::ClaudeRecipientClaim;
pub(crate) use commissioning::verify_attenuation;
pub(crate) use commissioning::{ChildReservation, DEFAULT_CHILD_BUDGET, MAX_CHILD_BUDGET};
pub(crate) use inference::{
    BudgetDecision, InferenceJournal, PROGRAM_REQUEST_BUDGET_EXHAUSTED, ProgramInferenceTokenUsage,
    RepositoryQueueClaim, RepositoryQueueLaunch, TOKEN_ADMISSION_EXHAUSTED,
};
pub(crate) use inference_cost::{InferenceCostRate, ProgramInferenceCostUsage};
pub(crate) use mission::MAX_NOTE_BYTES;
pub(crate) use source_bundle::{ReviewedNamedSource, entries as source_bundle_entries};
pub(crate) use source_input::ReviewedSource;

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use area51::{agent::MAX_ARTIFACT_BYTES, capsule::TaskCapsule};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::Result;

pub(crate) use assembly_feedback::ManagedAssemblyStart;

const ASSEMBLY_NOT_APPROVED: &str = "exact assembly manifest has no Director approval";
const DATABASE: &str = "disclosures.sqlite3";
// The historical application ID covers legacy synthetic catalogs and detached
// fixture catalogs. Their initial Director origin was never recorded.
const APPLICATION_ID: i64 = 0x4135_3101;
const DIRECTOR_APPLICATION_ID: i64 = 0x4135_3102;
const DIRECTOR_ORIGIN_SCHEMA: &str = "
CREATE TABLE director_ledger_origin (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    director BLOB NOT NULL CHECK(length(director) = 16)
) STRICT;
CREATE TRIGGER director_ledger_origin_no_update BEFORE UPDATE ON director_ledger_origin
    BEGIN SELECT RAISE(ABORT, 'Director ledger origin is immutable'); END;
CREATE TRIGGER director_ledger_origin_no_delete BEFORE DELETE ON director_ledger_origin
    BEGIN SELECT RAISE(ABORT, 'Director ledger origin is immutable'); END;";
const SCHEMA_VERSION: i64 = 95;

fn stop_watch_error(phase: &'static str, error: io::Error) -> io::Error {
    use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked};
    if error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rusqlite::Error>())
        .and_then(rusqlite::Error::sqlite_error_code)
        .is_some_and(|code| matches!(code, DatabaseBusy | DatabaseLocked))
    {
        return io::Error::other(format!("execution authority unavailable {phase}: {error}"));
    }
    error
}
const REPOSITORY_LOCAL_IMPLEMENTATION_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_local_implementation (
    execution INTEGER PRIMARY KEY REFERENCES repository_implementation_attempts(execution),
    recipient_review BLOB NOT NULL CHECK(length(recipient_review)=32),
    release_review BLOB NOT NULL CHECK(length(release_review)=32),
    expires_at INTEGER NOT NULL,
    result_digest BLOB CHECK(length(result_digest)=32)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_local_implementation_fixed
BEFORE UPDATE ON repository_local_implementation
WHEN OLD.result_digest IS NOT NULL OR NEW.result_digest IS NULL
    OR OLD.execution!=NEW.execution OR OLD.recipient_review!=NEW.recipient_review
    OR OLD.release_review!=NEW.release_review OR OLD.expires_at!=NEW.expires_at
BEGIN SELECT RAISE(ABORT,'local implementation receipt is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_local_implementation_retained
BEFORE DELETE ON repository_local_implementation
BEGIN SELECT RAISE(ABORT,'local implementation receipt is retained'); END;";
const REPOSITORY_LOCAL_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_local_disclosures (
    review_digest BLOB NOT NULL CHECK(length(review_digest)=32),
    phase INTEGER NOT NULL CHECK(phase IN(1,2)),
    execution INTEGER NOT NULL REFERENCES director_execution_runs(execution),
    prompt_digest BLOB NOT NULL CHECK(length(prompt_digest)=32),
    input_tokens INTEGER CHECK(input_tokens>=0),
    output_tokens INTEGER CHECK(output_tokens>=0),
    CHECK((input_tokens IS NULL)=(output_tokens IS NULL)),
    PRIMARY KEY(review_digest,phase),
    UNIQUE(execution,phase)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_local_disclosure_fixed
BEFORE UPDATE ON repository_local_disclosures
WHEN OLD.input_tokens IS NOT NULL
    OR OLD.review_digest!=NEW.review_digest OR OLD.phase!=NEW.phase
    OR OLD.execution!=NEW.execution OR OLD.prompt_digest!=NEW.prompt_digest
    OR NEW.input_tokens IS NULL
BEGIN SELECT RAISE(ABORT,'local inference disclosure is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_local_disclosure_retained
BEFORE DELETE ON repository_local_disclosures
BEGIN SELECT RAISE(ABORT,'local inference disclosure is retained'); END;";
pub const RELEASE_TTL_SECONDS: u32 = 600;

const SCHEMA: &str = "
CREATE TABLE approvals (
    assignment INTEGER PRIMARY KEY,
    capsule BLOB NOT NULL,
    approved_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER approvals_no_update BEFORE UPDATE ON approvals
    BEGIN SELECT RAISE(ABORT, 'approval is immutable'); END;
CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
    BEGIN SELECT RAISE(ABORT, 'approval is immutable'); END;
CREATE TABLE executions (
    id INTEGER PRIMARY KEY,
    assignment INTEGER NOT NULL REFERENCES approvals(assignment),
    peer_pid INTEGER NOT NULL CHECK (peer_pid > 0)
) STRICT;
CREATE TABLE disclosures (
    execution INTEGER NOT NULL REFERENCES executions(id),
    event TEXT NOT NULL CHECK (event IN ('sending', 'acknowledged')),
    recorded_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (execution, event)
) STRICT;
";

const ARTIFACT_SCHEMA: &str = "
CREATE TABLE artifact_objects (
    digest BLOB PRIMARY KEY CHECK (length(digest) = 32),
    contents BLOB NOT NULL CHECK (length(contents) BETWEEN 1 AND 4096)
) STRICT;
CREATE TABLE completed_artifacts (
    execution INTEGER PRIMARY KEY REFERENCES executions(id),
    digest BLOB NOT NULL REFERENCES artifact_objects(digest)
) STRICT;
";

// Preserve the parent table name and all completed-artifact references.
// SQLite's DROP records deferred violations even though the new parent has
// the same keys. Check the actual foreign keys before clearing that counter.
fn migrate_repository_artifact_bound(tx: &Connection) -> Result<()> {
    let max = area51::repository_capsule::MAX_REPOSITORY_OUTPUT_BYTES;
    tx.pragma_update(None, "defer_foreign_keys", true)?;
    tx.execute_batch(&format!(
        "CREATE TABLE artifact_objects_next (
            digest BLOB PRIMARY KEY CHECK(length(digest) = 32),
            contents BLOB NOT NULL CHECK(length(contents) BETWEEN 1 AND {max})
         ) STRICT;
         INSERT INTO artifact_objects_next SELECT digest, contents FROM artifact_objects;
         DROP TABLE artifact_objects;
         ALTER TABLE artifact_objects_next RENAME TO artifact_objects;"
    ))?;
    if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err("artifact migration detected an invalid foreign key".into());
    }
    tx.pragma_update(None, "defer_foreign_keys", false)?;
    Ok(())
}

const ASSEMBLY_SCHEMA: &str = "
CREATE TABLE assembly_approvals (
    manifest BLOB PRIMARY KEY,
    approved_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
";

const ASSEMBLY_RUN_SCHEMA: &str = "
CREATE TABLE assembly_runs (
    id INTEGER PRIMARY KEY,
    manifest BLOB NOT NULL REFERENCES assembly_approvals(manifest),
    mode TEXT NOT NULL CHECK(mode IN ('stage', 'compile')),
    started_at INTEGER NOT NULL DEFAULT (unixepoch()),
    finished_at INTEGER,
    succeeded INTEGER CHECK(succeeded IN (0, 1)),
    CHECK((finished_at IS NULL) = (succeeded IS NULL))
) STRICT;
";

const ASSEMBLY_DIAGNOSTICS_SCHEMA: &str = "
ALTER TABLE assembly_runs ADD COLUMN guest_diagnostics BLOB
CHECK(guest_diagnostics IS NULL OR (
    mode = 'compile' AND finished_at IS NOT NULL AND succeeded = 0
    AND typeof(guest_diagnostics) = 'blob' AND length(guest_diagnostics) BETWEEN 1 AND 4096
));";

const CHECKPOINT_SCHEMA: &str = "
CREATE TABLE task_checkpoints (
    source_execution INTEGER PRIMARY KEY REFERENCES executions(id),
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    contents BLOB NOT NULL CHECK(length(contents) BETWEEN 1 AND 4096),
    stopped_at INTEGER
) STRICT;
CREATE TABLE checkpoint_approvals (
    source_execution INTEGER PRIMARY KEY REFERENCES task_checkpoints(source_execution),
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    approved_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE checkpoint_resumes (
    source_execution INTEGER PRIMARY KEY REFERENCES checkpoint_approvals(source_execution),
    recipient_execution INTEGER NOT NULL UNIQUE REFERENCES executions(id),
    attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    acknowledged_at INTEGER,
    CHECK(source_execution != recipient_execution)
) STRICT;
";

const LINEAGE_SCHEMA: &str = "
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
    WHERE request.attempted_at IS NOT NULL;
CREATE TABLE lineage_limits (
    assignment INTEGER PRIMARY KEY REFERENCES approvals(assignment),
    max_cells INTEGER NOT NULL CHECK(max_cells > 0)
) STRICT;
CREATE TRIGGER lineage_limit_no_update BEFORE UPDATE ON lineage_limits
    BEGIN SELECT RAISE(ABORT, 'lineage exposure limit is immutable'); END;
CREATE VIEW execution_lineages AS
    WITH RECURSIVE ancestry(execution, ancestor) AS (
        SELECT id, id FROM executions
        UNION
        SELECT ancestry.execution, commissions.parent_execution
        FROM ancestry JOIN commissions ON commissions.child_execution = ancestry.ancestor
    )
    SELECT ancestry.execution, root.assignment AS lineage FROM ancestry
    JOIN executions AS root ON root.id = ancestry.ancestor
    WHERE NOT EXISTS (SELECT 1 FROM commissions WHERE child_execution = ancestry.ancestor);
CREATE VIEW lineage_cell_exposure AS
    SELECT DISTINCT lineage.lineage, cells.program, cells.cell
    FROM execution_lineages AS lineage JOIN execution_cell_restrictions AS cells USING (execution);
CREATE TABLE release_exposure_denials (
    request INTEGER PRIMARY KEY REFERENCES release_requests(id),
    approval INTEGER NOT NULL REFERENCES release_approvals(id),
    lineage INTEGER NOT NULL REFERENCES approvals(assignment),
    proposed_cells INTEGER NOT NULL,
    max_cells INTEGER NOT NULL,
    denied_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
";

pub struct Checkpoint {
    pub capsule: TaskCapsule,
    pub contents: Vec<u8>,
    pub digest: [u8; 32],
}

const ORGANIZATION_SCHEMA: &str = "
CREATE TABLE programs (
    name TEXT PRIMARY KEY
) STRICT;
CREATE TABLE cells (
    program TEXT NOT NULL REFERENCES programs(name),
    name TEXT NOT NULL,
    PRIMARY KEY (program, name)
) STRICT;
CREATE TABLE assignment_cells (
    assignment INTEGER PRIMARY KEY REFERENCES approvals(assignment),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    FOREIGN KEY (program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER assignment_cells_no_update BEFORE UPDATE ON assignment_cells
    BEGIN SELECT RAISE(ABORT, 'assignment cell is immutable'); END;
CREATE TRIGGER assignment_cells_no_delete BEFORE DELETE ON assignment_cells
    BEGIN SELECT RAISE(ABORT, 'assignment cell is immutable'); END;
CREATE TABLE execution_cells (
    execution INTEGER PRIMARY KEY REFERENCES executions(id),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    FOREIGN KEY (program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER execution_cells_no_update BEFORE UPDATE ON execution_cells
    BEGIN SELECT RAISE(ABORT, 'execution cell is immutable'); END;
CREATE TRIGGER execution_cells_no_delete BEFORE DELETE ON execution_cells
    BEGIN SELECT RAISE(ABORT, 'execution cell is immutable'); END;
";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope<P = &'static str> {
    pub program: P,
    pub cell: P,
}

pub struct Ledger(Connection);

const COMMISSION_SCHEMA: &str = "
CREATE TABLE commission_grants (
    parent_assignment INTEGER PRIMARY KEY REFERENCES approvals(assignment),
    child_assignment INTEGER NOT NULL UNIQUE REFERENCES approvals(assignment),
    CHECK (parent_assignment != child_assignment)
) STRICT;
CREATE TRIGGER commission_grants_no_update BEFORE UPDATE ON commission_grants
    BEGIN SELECT RAISE(ABORT, 'Commission grant is immutable'); END;
CREATE TRIGGER commission_grants_no_delete BEFORE DELETE ON commission_grants
    BEGIN SELECT RAISE(ABORT, 'Commission grant is immutable'); END;
CREATE TABLE commissions (
    parent_execution INTEGER PRIMARY KEY REFERENCES executions(id),
    child_execution INTEGER NOT NULL UNIQUE REFERENCES executions(id),
    CHECK (parent_execution != child_execution)
) STRICT;
";

const REVOCATION_SCHEMA: &str = "
CREATE TABLE execution_revocations (
    execution INTEGER PRIMARY KEY REFERENCES executions(id),
    revoked_by INTEGER NOT NULL REFERENCES executions(id),
    revoked_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
";

const RELEASE_SCHEMA: &str = "
CREATE TABLE release_approvals (
    id INTEGER PRIMARY KEY,
    source_assignment INTEGER NOT NULL REFERENCES approvals(assignment),
    source_digest BLOB NOT NULL CHECK(length(source_digest) = 32),
    recipient_assignment INTEGER NOT NULL REFERENCES approvals(assignment),
    payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 4096),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE release_requests (
    id INTEGER PRIMARY KEY,
    source_execution INTEGER NOT NULL REFERENCES completed_artifacts(execution),
    recipient_execution INTEGER NOT NULL UNIQUE REFERENCES executions(id),
    approval INTEGER REFERENCES release_approvals(id),
    attempted_at INTEGER,
    acknowledged_at INTEGER
) STRICT;
";

const ARCHIVE_SCHEMA: &str = "
CREATE TABLE archive_revisions (
    page INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    director_only INTEGER NOT NULL CHECK(director_only IN (0, 1)),
    title TEXT NOT NULL CHECK(length(CAST(title AS BLOB)) BETWEEN 1 AND 120),
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 4096),
    PRIMARY KEY(page, revision),
    FOREIGN KEY(program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER archive_revision_no_update BEFORE UPDATE ON archive_revisions
    BEGIN SELECT RAISE(ABORT, 'Archive revision is immutable'); END;
CREATE TABLE archive_assignment_grants (
    assignment INTEGER NOT NULL REFERENCES approvals(assignment),
    page INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY(assignment, page),
    FOREIGN KEY(page, revision) REFERENCES archive_revisions(page, revision)
) STRICT;
CREATE TRIGGER archive_assignment_grant_no_update BEFORE UPDATE ON archive_assignment_grants
    BEGIN SELECT RAISE(ABORT, 'Archive assignment grant is immutable'); END;
CREATE TABLE archive_execution_grants (
    execution INTEGER NOT NULL REFERENCES executions(id),
    page INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY(execution, page),
    FOREIGN KEY(page, revision) REFERENCES archive_revisions(page, revision)
) STRICT;
CREATE TRIGGER archive_execution_grant_no_update BEFORE UPDATE ON archive_execution_grants
    BEGIN SELECT RAISE(ABORT, 'Archive execution grant is immutable'); END;
";

pub struct ArchiveRevision<'a> {
    pub page: u32,
    pub revision: u32,
    pub scope: Scope<&'a str>,
    pub director_only: bool,
    pub title: &'a str,
    pub body: &'a str,
}

pub struct ArchiveHeading {
    pub page: u32,
    pub revision: u32,
    pub title: String,
    pub director_only: bool,
}

fn archive_heading(row: &rusqlite::Row<'_>) -> rusqlite::Result<ArchiveHeading> {
    Ok(ArchiveHeading {
        page: row.get(0)?,
        revision: row.get(1)?,
        title: row.get(2)?,
        director_only: row.get(3)?,
    })
}

const ARCHIVE_PROPOSAL_SCHEMA: &str = "
CREATE TABLE archive_proposals (
    id INTEGER PRIMARY KEY,
    producing_execution INTEGER NOT NULL REFERENCES completed_artifacts(execution),
    page INTEGER NOT NULL,
    base_revision INTEGER NOT NULL,
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 4096),
    proposed_at INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE(producing_execution, page),
    FOREIGN KEY(page, base_revision) REFERENCES archive_revisions(page, revision)
) STRICT;
CREATE TRIGGER archive_proposal_no_update BEFORE UPDATE ON archive_proposals
    BEGIN SELECT RAISE(ABORT, 'Archive proposal is immutable'); END;
CREATE TABLE archive_acceptances (
    proposal INTEGER PRIMARY KEY REFERENCES archive_proposals(id),
    page INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    accepted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE(page, revision),
    FOREIGN KEY(page, revision) REFERENCES archive_revisions(page, revision)
) STRICT;
";

const ARCHIVE_DISCLOSURE_SCHEMA: &str = "
CREATE TABLE archive_disclosures (
    id INTEGER PRIMARY KEY,
    execution INTEGER NOT NULL REFERENCES executions(id),
    kind TEXT NOT NULL CHECK(kind IN ('metadata', 'markdown')),
    payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 4096),
    attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    acknowledged_at INTEGER
) STRICT;
CREATE TABLE archive_disclosed_revisions (
    disclosure INTEGER NOT NULL REFERENCES archive_disclosures(id),
    page INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY(disclosure, page, revision),
    FOREIGN KEY(page, revision) REFERENCES archive_revisions(page, revision)
) STRICT;
";

pub struct ArchiveDisclosure {
    pub id: i64,
    pub payload: Vec<u8>,
}

const EXPOSURE_SCHEMA: &str = "
CREATE TABLE archive_proposal_restrictions (
    proposal INTEGER NOT NULL REFERENCES archive_proposals(id),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    PRIMARY KEY(proposal, program, cell),
    FOREIGN KEY(program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER archive_proposal_restriction_no_update BEFORE UPDATE ON archive_proposal_restrictions
    BEGIN SELECT RAISE(ABORT, 'Archive proposal restriction is immutable'); END;
CREATE TRIGGER archive_proposal_restriction_no_delete BEFORE DELETE ON archive_proposal_restrictions
    BEGIN SELECT RAISE(ABORT, 'Archive proposal restriction is immutable'); END;
CREATE VIEW archive_revision_restrictions AS
    SELECT page, revision, program, cell FROM archive_revisions
    UNION
    SELECT a.page, a.revision, p.program, p.cell
    FROM archive_acceptances AS a JOIN archive_proposal_restrictions AS p ON p.proposal = a.proposal;
CREATE VIEW execution_cell_restrictions AS
    SELECT execution, program, cell FROM execution_cells
    UNION
    SELECT d.execution, r.program, r.cell
    FROM archive_disclosures AS d JOIN archive_disclosed_revisions AS source ON source.disclosure = d.id
    JOIN archive_revision_restrictions AS r USING(page, revision)
    UNION
    SELECT request.recipient_execution, source.program, source.cell
    FROM release_requests AS request JOIN execution_cells AS source ON source.execution = request.source_execution
    WHERE request.attempted_at IS NOT NULL;
CREATE VIEW archive_worker_revisions AS
    SELECT page.* FROM archive_revisions AS page WHERE page.director_only = 0
    AND NOT EXISTS (
        SELECT 1 FROM archive_revision_restrictions AS boundary
        WHERE boundary.page = page.page AND boundary.revision = page.revision
          AND (boundary.program != page.program OR boundary.cell != page.cell)
    );
INSERT INTO archive_proposal_restrictions
    SELECT p.id, c.program, c.name
    FROM archive_proposals AS p JOIN archive_revisions AS r
      ON r.page = p.page AND r.revision = p.base_revision
    JOIN cells AS c ON c.program = r.program;
";

pub struct Disclosure {
    pub execution: i64,
    pub peer_pid: u32,
    pub capsule: TaskCapsule,
    pub acknowledged: bool,
    pub scope: Option<Scope<String>>,
    pub parent_execution: Option<i64>,
    pub revoked: bool,
}

pub struct Artifact {
    pub execution: i64,
    pub capsule: TaskCapsule,
    pub digest: [u8; 32],
    pub contents: Vec<u8>,
    pub restrictions: Vec<Scope<String>>,
}

pub(crate) struct AssemblyResult {
    pub(crate) guest_diagnostics: Option<Vec<u8>>,
    pub(crate) mode: String,
    pub(crate) outcome: &'static str,
    pub(crate) manifest: String,
}

fn assembly_outcome(mode: &str, succeeded: Option<bool>) -> Result<&'static str> {
    Ok(match (mode, succeeded) {
        (_, None) => "unconfirmed",
        (_, Some(false)) => "failed",
        ("stage", Some(true)) => "staged",
        ("compile", Some(true)) => "compiled and tested",
        _ => return Err("unknown assembly outcome".into()),
    })
}

const ARTIFACT_RESTRICTION_SCHEMA: &str = "
CREATE TABLE artifact_cell_restrictions (
    execution INTEGER NOT NULL REFERENCES completed_artifacts(execution),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    PRIMARY KEY(execution, program, cell),
    FOREIGN KEY(program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER artifact_restriction_no_update BEFORE UPDATE ON artifact_cell_restrictions
    BEGIN SELECT RAISE(ABORT, 'artifact restriction is immutable'); END;
CREATE TRIGGER artifact_restriction_no_delete BEFORE DELETE ON artifact_cell_restrictions
    BEGIN SELECT RAISE(ABORT, 'artifact restriction is immutable'); END;
INSERT INTO artifact_cell_restrictions
    SELECT a.execution, c.program, c.name FROM completed_artifacts AS a
    JOIN execution_cells AS e ON e.execution = a.execution
    JOIN cells AS c ON c.program = e.program;
";

pub(crate) struct ProgramResourceAccounting {
    pub(crate) worker_limit: Option<u32>,
    pub(crate) guest_memory_limit_mib: Option<u32>,
    pub(crate) request_limit: Option<u32>,
    pub(crate) requests_reserved: u64,
    pub(crate) tokens: ProgramInferenceTokenUsage,
    pub(crate) cost: ProgramInferenceCostUsage,
}

impl Ledger {
    pub fn create_or_open(directory: &Path) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let path = private_database_path(directory)?;
        let director = catalog_director(&path)?;
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        check_private(&path, false)?;
        let mut connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let application_id = pragma(&transaction, "application_id")?;
        let version = pragma(&transaction, "user_version")?;
        require_catalog_origin(&transaction, application_id, director)?;
        match (application_id, version) {
            (0, 0) => {
                let schema_objects: i64 =
                    transaction
                        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
                if schema_objects != 0 {
                    return Err("refusing to migrate a database with an unrecognized schema".into());
                }
                transaction.execute_batch(SCHEMA)?;
                transaction.execute_batch(ARTIFACT_SCHEMA)?;
                transaction.execute_batch(ASSEMBLY_SCHEMA)?;
                if let Some(id) = director {
                    transaction.execute_batch(DIRECTOR_ORIGIN_SCHEMA)?;
                    transaction.execute(
                        "INSERT INTO director_ledger_origin (singleton, director) VALUES (1, ?1)",
                        [id.as_slice()],
                    )?;
                    transaction.pragma_update(None, "application_id", DIRECTOR_APPLICATION_ID)?;
                } else {
                    transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
                }
            }
            (APPLICATION_ID, 1) => {
                transaction.execute_batch(ARTIFACT_SCHEMA)?;
                transaction.execute_batch(ASSEMBLY_SCHEMA)?;
            }
            (APPLICATION_ID, 2) => {
                transaction.execute_batch(ASSEMBLY_SCHEMA)?;
            }
            (APPLICATION_ID | DIRECTOR_APPLICATION_ID, 3..=SCHEMA_VERSION) => {}
            _ => return Err("unsupported disclosure ledger schema".into()),
        }
        if version < 4 {
            transaction.execute_batch(ORGANIZATION_SCHEMA)?;
        }
        if version < 5 {
            transaction.execute_batch(COMMISSION_SCHEMA)?;
        }
        if version < 6 {
            transaction.execute_batch(REVOCATION_SCHEMA)?;
        }
        if version < 7 {
            transaction.execute_batch(RELEASE_SCHEMA)?;
        }
        if version < 8 {
            transaction.execute_batch(ARCHIVE_SCHEMA)?;
        }
        if version < 9 {
            transaction.execute_batch(ARCHIVE_PROPOSAL_SCHEMA)?;
        }
        if version < 10 {
            transaction.execute_batch(ARCHIVE_DISCLOSURE_SCHEMA)?;
        }
        if version < 11 {
            transaction.execute_batch(EXPOSURE_SCHEMA)?;
        }
        if version < 12 {
            transaction.execute_batch(ARTIFACT_RESTRICTION_SCHEMA)?;
        }
        if version < 13 {
            transaction.execute_batch(ASSEMBLY_RUN_SCHEMA)?;
        }
        if version < 14 {
            transaction.execute_batch(CHECKPOINT_SCHEMA)?;
        }
        if version < 15 {
            transaction.execute_batch(LINEAGE_SCHEMA)?;
        }
        if version < 16 {
            transaction.execute_batch(inference::SCHEMA)?;
        }
        if version < 17 {
            transaction.execute_batch(mission::SCHEMA)?;
        }
        if version < 18 {
            transaction.execute_batch(assignment::SCHEMA)?;
        }
        if version < 19 {
            transaction.execute_batch(assignment::EXECUTION_SCHEMA)?;
        }
        if version < 20 {
            transaction.execute_batch(clearance::SCHEMA)?;
        }
        if version < 21 {
            transaction.execute_batch(commissioning::SCHEMA)?;
        }
        if version < 22 {
            transaction.execute_batch(assignment::ARCHIVE_PROPOSAL_GRANT_SCHEMA)?;
        }
        if version < 23 {
            transaction.execute_batch(clearance::INFORMATION_SCHEMA)?;
        }
        if version < 24 {
            transaction.execute_batch(checkpoint::SCHEMA)?;
        }
        if version < 25 {
            transaction.execute_batch(contractor::SCHEMA)?;
        }
        if version < 26 {
            transaction.execute_batch(commissioning::BUDGET_SCHEMA)?;
        }
        if version < 27 {
            transaction.execute_batch(inference::ARCHIVE_SCHEMA)?;
        }
        if version < 28 {
            transaction.execute_batch(source_input::SCHEMA)?;
        }
        if version < 29 {
            transaction.execute_batch(assembly_feedback::SCHEMA)?;
        }
        if version < 30 {
            transaction.execute_batch(
                "CREATE TABLE program_worker_limits (
                    program TEXT PRIMARY KEY REFERENCES programs(name),
                    workers INTEGER NOT NULL CHECK(workers BETWEEN 1 AND 4294967295)
                 ) STRICT;",
            )?;
        }
        if version < 31 {
            transaction.execute_batch(assignment::RECOVERY_SCHEMA)?;
        }
        if version < 32 {
            transaction.execute_batch(assignment::EXPIRY_SCHEMA)?;
        }
        if version < 33 {
            transaction.execute_batch(source_bundle::SCHEMA)?;
        }
        if version < 34 {
            transaction.execute_batch(inference::NAMED_SOURCE_SCHEMA)?;
        }
        if version < 35 {
            transaction.execute_batch(
                "ALTER TABLE director_assignment_reviews ADD COLUMN replace_output INTEGER NOT NULL
                 DEFAULT 0 CHECK(replace_output IN (0, 1));",
            )?;
        }
        if version < 36 {
            transaction.execute_batch(assignment::COMPONENT_SCHEMA)?;
        }
        if version < 37 {
            transaction.execute_batch(
                "CREATE TABLE program_memory_limits (
                    program TEXT PRIMARY KEY REFERENCES programs(name),
                    memory_mib INTEGER NOT NULL CHECK(memory_mib BETWEEN 1 AND 4294967295)
                 ) STRICT;",
            )?;
        }
        if version < 38 {
            transaction.execute_batch(inference::PROGRAM_REQUEST_BUDGET_SCHEMA)?;
        }
        if version < 39 {
            transaction.execute_batch(inference::PROGRAM_TOKEN_ADMISSION_SCHEMA)?;
        }
        if version < 40 {
            transaction.execute_batch(inference_cost::SCHEMA)?;
        }
        if version < 41 {
            transaction.execute_batch(assignment::COMPONENT_PRESET_SCHEMA)?;
        }
        if version < 42 {
            transaction.execute_batch(ASSEMBLY_DIAGNOSTICS_SCHEMA)?;
        }
        if version < 43 {
            transaction.execute_batch(lineage::SCHEMA)?;
        }
        if version < 44 {
            transaction.execute_batch(source_bundle::CHECKPOINT_ORIGINS_SCHEMA)?;
        }
        if version < 45 {
            transaction.execute_batch(assembly_feedback::LEASE_SCHEMA)?;
        }
        if version < 47 {
            repository::migrate(&transaction)?;
        }
        if version < 48 {
            transaction.execute_batch(repository::DISCLOSURE_SCHEMA)?;
        }
        if version < 49 {
            transaction.execute_batch(repository_assembly::SCHEMA)?;
        }
        if version < 50 {
            transaction.execute_batch(repository_clearance::SCHEMA)?;
        }
        if version < 51 {
            transaction.execute_batch(repository_assembly::ORACLE_SCHEMA)?;
        }
        if version < 52 {
            transaction.execute_batch(claude_login::SCHEMA)?;
        }
        if version < 53 {
            transaction.execute_batch(claude_recipient::SCHEMA)?;
        }
        if version < 54 {
            transaction.execute_batch(inference::budget::SCHEMA)?;
        }
        if version < 55 {
            migrate_repository_artifact_bound(&transaction)?;
        }
        if version < 56 {
            source_bundle::migrate_repository_source_capacity(&transaction)?;
        }
        if version < 58 {
            repository::migrate_output_budget(&transaction)?;
        }
        if version < 59 {
            transaction.execute_batch(repository_patch::SCHEMA)?;
        }
        if version < 60 {
            transaction.execute_batch(repository_patch::VERIFIER_LEASE_SCHEMA)?;
        }
        if version < 61 {
            transaction.execute_batch(repository_patch::HANDOFF_SCHEMA)?;
        }
        if version < 62 {
            transaction.execute_batch(repository_assembly::OFFLINE_CARGO_SCHEMA)?;
        }
        if version < 63 {
            transaction.execute_batch(inference::QUEUE_SCHEMA)?;
        }
        if version < 64 {
            transaction.execute_batch(inference::AUTO_QUEUE_SCHEMA)?;
        }
        if version < 65 {
            research_reference::migrate(&transaction)?;
        }
        if version < 66 {
            research_reference::migrate_observation(&transaction)?;
        }
        if version < 67 {
            research_reference::migrate_model_disclosure(&transaction)?;
        }
        if version < 68 {
            research_reference::migrate_spec_clearance(&transaction)?;
        }
        if version < 69 {
            research_reference::migrate_clean_room_verification(&transaction)?;
        }
        if version < 70 {
            research_reference::migrate_clean_room_retry(&transaction)?;
        }
        if version < 71 {
            transaction.execute_batch(oci_catalog::SCHEMA)?;
        }
        if version < 72 {
            research_reference::migrate_tool_requests(&transaction)?;
        }
        if version < 73 {
            transaction.execute_batch(hangar_environment::SCHEMA)?;
        }
        if version < 74 {
            transaction.execute_batch(hangar_environment::INITIAL_OCI_SCHEMA)?;
        }
        if version < 75 {
            hangar_environment::migrate_tool_policy(&transaction)?;
        }
        if version < 76 {
            hangar_environment::migrate_tool_bundle(&transaction)?;
        }
        if version < 77 {
            transaction.execute_batch(hangar_environment::CUTOVER_SCHEMA)?;
        }
        if version < 78 {
            transaction.execute_batch(hangar_environment::SUCCESSOR_SCHEMA)?;
        }
        if version < 79 {
            transaction.execute_batch(inference::CUTOVER_DISPATCH_SCHEMA)?;
        }
        if version < 80 {
            repository::migrate_opaque_inputs(&transaction)?;
        }
        if version == 80 {
            repository::migrate_output_budget(&transaction)?;
        }
        if version < 82 {
            repository_implementation::migrate(&transaction)?;
        }
        if version < 83 {
            transaction.execute_batch(contractor::OCI_SCHEMA)?;
        }
        if version < 84 {
            repository::migrate_output_budget(&transaction)?;
        }
        if version < 85 {
            transaction.execute_batch(repository_invocation::SCHEMA)?;
        }
        if version < 86 {
            transaction.execute_batch(REPOSITORY_LOCAL_SCHEMA)?;
        }
        if version < 87 {
            transaction.execute_batch(REPOSITORY_LOCAL_IMPLEMENTATION_SCHEMA)?;
        }
        if version < 88 {
            transaction.execute_batch(hangar_environment::CATALOG_NEEDS_SCHEMA)?;
        }
        if version < 89 {
            transaction.execute_batch(repository_evidence::SCHEMA)?;
        }
        if version < 90 {
            transaction.execute_batch(inference::TOOL_RESULT_DISCLOSURE_SCHEMA)?;
        }
        if version < 91 {
            transaction.execute_batch(inference::REPOSITORY_TOOL_REVOCATIONS_SCHEMA)?;
        }
        if version < 92 {
            transaction.execute_batch(inference::CONTRACTOR_TOOL_RESULT_SCHEMA)?;
        }
        if version < 93 {
            transaction.execute_batch(claude_tool::SCHEMA)?;
        } else if version < 94 {
            claude_tool::migrate_v93(&transaction)?;
        }
        if version < 95 {
            repository_clearance::migrate_scalable(&transaction)?;
        }
        if version < SCHEMA_VERSION {
            transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        require_current_catalog_director(&path, director)?;
        transaction.commit()?;
        Ok(Self(connection))
    }

    pub fn open_read_only(directory: &Path) -> Result<Self> {
        Ok(Self(Self::open_existing(
            directory,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?))
    }

    pub(crate) fn open_director_read_only(directory: &Path) -> Result<Self> {
        let ledger = Self::open_read_only(directory)?;
        if pragma(&ledger.0, "application_id")? != DIRECTOR_APPLICATION_ID {
            return Err("a Director-bound ledger is required".into());
        }
        Ok(ledger)
    }

    pub(crate) fn open_inference_stop_watch(directory: &Path) -> Result<Self> {
        let ledger = Self::open_read_only(directory)?;
        ledger
            .0
            .busy_timeout(std::time::Duration::from_millis(100))?;
        Ok(ledger)
    }

    pub(crate) fn with_execution_stop_watch<T, E: From<io::Error>>(
        &mut self,
        execution: i64,
        interrupt: impl FnOnce() + Send,
        operation: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        use std::{sync::mpsc, thread, time::Duration};

        self.check_execution_activity(execution, true)
            .map_err(|error| stop_watch_error("before dispatch", error))?;
        thread::scope(|scope| {
            let (finished, completion) = mpsc::channel::<()>();
            let monitor = thread::Builder::new().spawn_scoped(scope, move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    completion.recv_timeout(Duration::from_millis(50))
                {
                    if let Err(error) = self.check_execution_activity(execution, true) {
                        // A completed operation can settle through the normal ledger transaction.
                        if completion.try_recv() != Err(mpsc::TryRecvError::Empty) {
                            return Ok(());
                        }
                        interrupt();
                        return Err(stop_watch_error("during dispatch", error));
                    }
                }
                Ok(())
            })?;
            let result = operation();
            drop(finished);
            monitor
                .join()
                .map_err(|_| io::Error::other("execution stop monitor failed"))??;
            result
        })
    }

    pub fn open_for_launch(directory: &Path) -> Result<Self> {
        let connection = Self::open_existing(directory, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self(connection))
    }

    pub fn director_catalog_exists(directory: &Path) -> Result<bool> {
        match fs::symlink_metadata(directory.join(DATABASE)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub fn create_program(&self, name: &str) -> Result<()> {
        let rows = self.0.execute(
            "INSERT INTO programs (name) VALUES (?1) ON CONFLICT (name) DO NOTHING",
            [name],
        )?;
        if rows == 0 {
            return Err("synthetic Program already exists".into());
        }
        Ok(())
    }

    pub(crate) fn program_worker_limit(&self, program: &str) -> Result<Option<u32>> {
        let limit = self
            .0
            .query_row(
                "SELECT limits.workers FROM programs LEFT JOIN program_worker_limits AS limits
             ON limits.program = programs.name WHERE programs.name = ?1",
                [program],
                |row| row.get::<_, Option<u32>>(0),
            )
            .optional()?;
        limit.ok_or_else(|| "synthetic Program does not exist".into())
    }

    pub(crate) fn set_program_worker_limit(&self, program: &str, limit: u32) -> Result<()> {
        let changed = self.0.execute(
            "INSERT INTO program_worker_limits SELECT name, ?2 FROM programs WHERE name = ?1
             ON CONFLICT(program) DO UPDATE SET workers = excluded.workers",
            params![program, limit],
        )?;
        if changed != 1 {
            return Err("synthetic Program does not exist".into());
        }
        Ok(())
    }

    pub(crate) fn program_memory_limit(&self, program: &str) -> Result<Option<u32>> {
        let limit = self
            .0
            .query_row(
                "SELECT limits.memory_mib FROM programs LEFT JOIN program_memory_limits AS limits
             ON limits.program = programs.name WHERE programs.name = ?1",
                [program],
                |row| row.get::<_, Option<u32>>(0),
            )
            .optional()?;
        limit.ok_or_else(|| "synthetic Program does not exist".into())
    }

    pub(crate) fn set_program_memory_limit(&self, program: &str, limit: u32) -> Result<()> {
        let changed = self.0.execute(
            "INSERT INTO program_memory_limits SELECT name, ?2 FROM programs WHERE name = ?1
             ON CONFLICT(program) DO UPDATE SET memory_mib = excluded.memory_mib",
            params![program, limit],
        )?;
        if changed != 1 {
            return Err("synthetic Program does not exist".into());
        }
        Ok(())
    }

    pub(crate) fn program_resource_accounting(
        &self,
        program: &str,
    ) -> Result<ProgramResourceAccounting> {
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let worker_limit = self.program_worker_limit(program)?;
        let guest_memory_limit_mib = self.program_memory_limit(program)?;
        let (request_limit, requests_reserved) = self.program_inference_request_budget(program)?;
        let tokens = self.program_inference_token_usage_in_snapshot(program)?;
        let cost = self.program_inference_cost_usage_in_snapshot(program)?;
        tx.commit()?;
        Ok(ProgramResourceAccounting {
            worker_limit,
            guest_memory_limit_mib,
            request_limit,
            requests_reserved,
            tokens,
            cost,
        })
    }

    pub fn create_cell(&mut self, program: &str, name: &str) -> Result<()> {
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM programs WHERE name = ?1)",
            [program],
            |row| row.get(0),
        )?;
        if !exists {
            return Err("synthetic Program does not exist".into());
        }
        let rows = transaction.execute(
            "INSERT INTO cells (program, name) VALUES (?1, ?2)
             ON CONFLICT (program, name) DO NOTHING",
            params![program, name],
        )?;
        if rows == 0 {
            return Err("synthetic Cell already exists in this Program".into());
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn show_organization(&self) -> Result<()> {
        self.write_organization(&mut io::stdout().lock())
    }

    pub(crate) fn write_organization(&self, output: &mut impl io::Write) -> Result<()> {
        let assignments = match pragma(&self.0, "user_version")? {
            47.. => "SELECT placement.program, placement.cell, placement.assignment,
                        repository.assignment IS NOT NULL AS repository
                     FROM assignment_cells AS placement
                     LEFT JOIN repository_assignment_approvals AS repository USING (assignment)",
            46 => "SELECT program, cell, assignment, 0 AS repository FROM assignment_cells
                   UNION ALL SELECT program, cell, assignment, 1 FROM repository_assignment_approvals",
            _ => "SELECT program, cell, assignment, 0 AS repository FROM assignment_cells",
        };
        let query = format!(
            "WITH placements AS ({assignments})
             SELECT programs.name, cells.name, placements.assignment, placements.repository
             FROM programs LEFT JOIN cells ON cells.program = programs.name
             LEFT JOIN placements ON placements.program = cells.program AND placements.cell = cells.name
             ORDER BY programs.name, cells.name, placements.assignment"
        );
        let mut statement = self.0.prepare(&query)?;
        let mut rows = statement.query([])?;
        let mut last_program = None;
        let mut last_cell = None;
        while let Some(row) = rows.next()? {
            let program: String = row.get(0)?;
            let cell: Option<String> = row.get(1)?;
            if last_program.as_ref() != Some(&program) {
                writeln!(output, "Program {}", program.escape_debug())?;
                last_program = Some(program);
                last_cell = None;
            }
            if cell != last_cell {
                if let Some(name) = &cell {
                    writeln!(output, "  Cell {}", name.escape_debug())?;
                }
                last_cell = cell;
            }
            if let Some(assignment) = row.get::<_, Option<u32>>(2)? {
                let kind = if row.get::<_, bool>(3)? {
                    "Repository Assignment"
                } else {
                    "Assignment"
                };
                writeln!(output, "    {kind} {assignment}")?;
            }
        }
        Ok(())
    }

    fn open_existing(directory: &Path, mode: OpenFlags) -> Result<Connection> {
        let path = private_database_path(directory)?;
        let director = catalog_director(&path)?;
        check_private(&path, false)?;
        let connection =
            Connection::open_with_flags(&path, mode | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        let application_id = pragma(&connection, "application_id")?;
        if !matches!(application_id, APPLICATION_ID | DIRECTOR_APPLICATION_ID)
            || pragma(&connection, "user_version")? != SCHEMA_VERSION
        {
            return Err("unsupported disclosure ledger schema".into());
        }
        require_catalog_origin(&connection, application_id, director)?;
        require_current_catalog_director(&path, director)?;
        Ok(connection)
    }

    pub fn approve_all(
        &mut self,
        capsules: &[(&TaskCapsule, Scope)],
        commission: Option<(u32, u32)>,
    ) -> Result<()> {
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (capsule, scope) in capsules {
            let mut bytes = Vec::new();
            capsule.write(&mut bytes)?;
            let assignment = capsule.assignment();
            let director_reviewed: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM director_assignment_reviews WHERE assignment = ?1)",
                [assignment],
                |row| row.get(0),
            )?;
            if director_reviewed {
                return Err("fixture cannot reuse a Director-reviewed assignment".into());
            }
            transaction.execute(
                "INSERT INTO approvals (assignment, capsule) VALUES (?1, ?2)
                 ON CONFLICT (assignment) DO NOTHING",
                params![assignment, bytes],
            )?;
            verify_approval(&transaction, assignment, &bytes)?;
            transaction.execute(
                "INSERT INTO programs (name) VALUES (?1) ON CONFLICT DO NOTHING",
                [scope.program],
            )?;
            transaction.execute(
                "INSERT INTO cells (program, name) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                params![scope.program, scope.cell],
            )?;
            transaction.execute(
                "INSERT INTO assignment_cells (assignment, program, cell) VALUES (?1, ?2, ?3)
                 ON CONFLICT (assignment) DO NOTHING",
                params![assignment, scope.program, scope.cell],
            )?;
            verify_scope(&transaction, assignment, *scope)?;
        }
        if let Some((parent, child)) = commission {
            let director_reviewed: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM director_assignment_reviews WHERE assignment IN (?1, ?2))",
                params![parent, child],
                |row| row.get(0),
            )?;
            if director_reviewed {
                return Err(
                    "fixture cannot grant Commission to a Director-reviewed assignment".into(),
                );
            }
            transaction.execute(
                "INSERT INTO commission_grants VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                params![parent, child],
            )?;
            let exact: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM commission_grants WHERE parent_assignment = ?1 AND child_assignment = ?2)",
                params![parent, child],
                |row| row.get(0),
            )?;
            if !exact {
                return Err("stored Commission grant differs from the approved pair".into());
            }
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn approved_capsule(&self, expected: &TaskCapsule, scope: Scope) -> Result<TaskCapsule> {
        use rusqlite::OptionalExtension;

        let bytes: Vec<u8> = self
            .0
            .query_row(
                "SELECT capsule FROM approvals WHERE assignment = ?1
                   AND substr(capsule, 1, 4) <> X'00000000'",
                [expected.assignment()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                format!(
                    "missing approved capsule for assignment {}",
                    expected.assignment()
                )
            })?;
        let mut canonical = Vec::new();
        expected.write(&mut canonical)?;
        if bytes != canonical {
            return Err(format!(
                "stored approval differs from the requested capsule for assignment {}",
                expected.assignment()
            )
            .into());
        }
        verify_scope(&self.0, expected.assignment(), scope)?;
        Ok(TaskCapsule::read(&mut bytes.as_slice())?)
    }
    /// Persist the attempted disclosure before writing any capsule bytes to
    /// the authenticated connection. An interrupted send remains unconfirmed.
    pub fn begin_disclosure(
        &mut self,
        capsule: &TaskCapsule,
        scope: Scope<&str>,
        peer_pid: u32,
        parent: Option<i64>,
    ) -> Result<i64> {
        self.begin_execution(capsule, scope, peer_pid, parent, None)
    }

    fn begin_execution(
        &mut self,
        capsule: &TaskCapsule,
        scope: Scope<&str>,
        peer_pid: u32,
        parent: Option<i64>,
        director_scratch: Option<&str>,
    ) -> Result<i64> {
        let mut bytes = Vec::new();
        capsule.write(&mut bytes)?;
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_approval(&transaction, capsule.assignment(), &bytes)?;
        verify_scope(&transaction, capsule.assignment(), scope)?;
        let director_reviewed: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_assignment_reviews WHERE assignment = ?1)",
            [capsule.assignment()],
            |row| row.get(0),
        )?;
        if director_scratch.is_some() != director_reviewed {
            return Err("assignment requires its exact reviewed execution path".into());
        }
        let mut deadline = assignment::assignment_deadline(&transaction, capsule.assignment())?;
        if let Some(parent) = parent {
            deadline = earliest_deadline(
                deadline,
                assignment::execution_deadline(&transaction, parent)?,
            );
        }
        assignment::require_deadline(&transaction, deadline)?;
        if let Some(parent) = parent {
            if !may_commission(&transaction, parent, capsule, scope)? {
                return Err("Commission authorization denied".into());
            }
            if director_reviewed {
                let reserved: bool = transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM director_commission_reservations WHERE parent_execution = ?1)",
                    [parent], |row| row.get(0),
                )?;
                if !reserved {
                    return Err(
                        "managed Commission requires a prior child launch reservation".into(),
                    );
                }
            }
        } else {
            let child_only: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM commission_grants WHERE child_assignment = ?1)",
                [capsule.assignment()],
                |row| row.get(0),
            )?;
            if child_only {
                return Err(
                    "a Commission-only assignment requires its authorized parent execution".into(),
                );
            }
        }
        transaction.execute(
            "INSERT INTO executions (assignment, peer_pid) VALUES (?1, ?2)",
            params![capsule.assignment(), peer_pid],
        )?;
        let execution = transaction.last_insert_rowid();
        if let Some(scratch) = director_scratch {
            transaction.execute(
                "INSERT INTO director_execution_runs (execution, scratch, effective_expires_at) VALUES (?1, ?2, ?3)",
                params![execution, scratch, deadline],
            )?;
        }
        if let Some(parent) = parent {
            transaction.execute(
                "INSERT INTO commissions VALUES (?1, ?2)",
                params![parent, execution],
            )?;
        }
        transaction.execute(
            "INSERT INTO execution_cells (execution, program, cell) VALUES (?1, ?2, ?3)",
            params![execution, scope.program, scope.cell],
        )?;
        transaction.execute(
            "INSERT INTO archive_execution_grants (execution, page, revision)
             SELECT ?1, grant.page, grant.revision FROM archive_assignment_grants AS grant
             JOIN archive_worker_revisions AS page USING(page, revision)
             WHERE grant.assignment = ?2 AND page.program = ?3 AND page.cell = ?4 AND page.director_only = 0",
            params![execution, capsule.assignment(), scope.program, scope.cell],
        )?;
        transaction.execute(
            "INSERT INTO disclosures (execution, event) VALUES (?1, 'sending')",
            [execution],
        )?;
        transaction.commit()?;
        Ok(execution)
    }

    pub fn may_commission(
        &self,
        parent: i64,
        capsule: &TaskCapsule,
        scope: Scope<&str>,
    ) -> Result<bool> {
        may_commission(&self.0, parent, capsule, scope)
    }

    pub fn revoke_execution_tree(&mut self, execution: i64) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        revoke_tree(&tx, execution)?;
        tx.commit()?;
        Ok(())
    }
}

fn revoke_tree(tx: &Connection, execution: i64) -> Result<()> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM executions WHERE id = ?1)",
        [execution],
        |row| row.get(0),
    )?;
    if !exists {
        return Err("unknown execution for revocation".into());
    }
    tx.execute(
        "WITH RECURSIVE revoked(id) AS (
                 SELECT ?1
                 UNION
                 SELECT commissions.child_execution FROM commissions JOIN revoked
                    ON commissions.parent_execution = revoked.id
             )
             INSERT INTO execution_revocations (execution, revoked_by)
             SELECT id, ?1 FROM revoked WHERE true ON CONFLICT(execution) DO NOTHING",
        [execution],
    )?;
    Ok(())
}

impl Ledger {
    pub fn require_active_execution(&self, execution: i64) -> io::Result<()> {
        self.check_execution_activity(execution, false)
    }

    fn check_execution_activity(&self, execution: i64, require_running: bool) -> io::Result<()> {
        let (expired, active): (bool, bool) = self
            .0
            .query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM director_execution_runs
                    WHERE execution = ?1 AND effective_expires_at <= unixepoch()
                ), EXISTS (
                    SELECT 1 FROM executions WHERE id = ?1
                    AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
                    AND (?2 = 0 OR NOT EXISTS (
                        SELECT 1 FROM director_execution_runs
                        WHERE execution = ?1 AND outcome IS NOT NULL
                    ))
                )",
                params![execution, require_running],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(io::Error::other)?;
        if expired {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                ASSIGNMENT_EXPIRED,
            ));
        }
        if !active {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "execution authority is inactive",
            ));
        }
        Ok(())
    }

    pub fn publish_archive(&self, entry: &ArchiveRevision<'_>) -> Result<()> {
        let values = params![
            entry.page,
            entry.revision,
            entry.scope.program,
            entry.scope.cell,
            entry.director_only,
            entry.title,
            entry.body
        ];
        self.0.execute(
            "INSERT INTO archive_revisions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(page, revision) DO NOTHING",
            values,
        )?;
        let exact: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM archive_revisions
             WHERE page = ?1 AND revision = ?2 AND program = ?3 AND cell = ?4
               AND director_only = ?5 AND title = ?6 AND body = ?7)",
            values,
            |row| row.get(0),
        )?;
        if !exact {
            return Err("stored Archive revision differs from the published revision".into());
        }
        Ok(())
    }

    pub fn grant_archive(&self, assignment: u32, page: u32, revision: u32) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let director_reviewed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_assignment_reviews WHERE assignment = ?1)",
            [assignment],
            |row| row.get(0),
        )?;
        if director_reviewed {
            return Err("Archive grants require a new exact Director Assignment review".into());
        }
        stage_archive_grant(&tx, assignment, page, revision)?;
        tx.commit()?;
        Ok(())
    }
}

fn stage_archive_grant(
    connection: &Connection,
    assignment: u32,
    page: u32,
    revision: u32,
) -> Result<()> {
    connection.execute(
            "INSERT INTO archive_assignment_grants(assignment, page, revision)
             SELECT ?1, ?2, ?3 FROM archive_worker_revisions AS page JOIN assignment_cells AS placement
                ON placement.program = page.program AND placement.cell = page.cell
             WHERE placement.assignment = ?1 AND page.page = ?2 AND page.revision = ?3 AND page.director_only = 0
             ON CONFLICT(assignment, page) DO NOTHING",
             params![assignment, page, revision],
        )?;
    let exact: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM archive_assignment_grants
             JOIN archive_worker_revisions USING(page, revision) WHERE assignment = ?1 AND page = ?2 AND revision = ?3)",
            params![assignment, page, revision], |row| row.get(0),
        )?;
    if !exact {
        return Err("exact Archive grant is unavailable".into());
    }
    Ok(())
}

impl Ledger {
    fn search_archive(
        connection: &Connection,
        execution: i64,
        term: &str,
    ) -> Result<Vec<(u32, u32, String)>> {
        let mut statement = connection.prepare(
            "SELECT page.page, page.revision, page.title FROM archive_execution_grants AS grant
             JOIN archive_worker_revisions AS page USING (page, revision)
             WHERE grant.execution = ?1 AND page.director_only = 0
              AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
             ORDER BY page.page, page.revision",
        )?;
        let rows = statement.query_map([execution], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let term = term.to_ascii_lowercase();
        let mut results = Vec::new();
        for row in rows {
            let entry = row?;
            if entry.2.to_ascii_lowercase().contains(&term) {
                results.push(entry);
            }
        }
        Ok(results)
    }

    fn read_archive(
        connection: &Connection,
        execution: i64,
        page: u32,
        revision: u32,
    ) -> Result<Option<String>> {
        use rusqlite::OptionalExtension;
        Ok(connection.query_row(
            "SELECT page.body FROM archive_execution_grants AS grant
             JOIN archive_worker_revisions AS page USING(page, revision)
             WHERE grant.execution = ?1 AND page.page = ?2 AND page.revision = ?3 AND page.director_only = 0
              AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)",
            params![execution, page, revision], |row| row.get(0),
        ).optional()?)
    }

    pub fn issue_archive_search(&self, execution: i64, term: &str) -> Result<ArchiveDisclosure> {
        self.issue_archive_search_inner(execution, term, false)?
            .ok_or_else(|| "Archive search denied".into())
    }

    pub(crate) fn issue_managed_archive_search(
        &self,
        execution: i64,
        term: &str,
    ) -> Result<Option<ArchiveDisclosure>> {
        self.issue_archive_search_inner(execution, term, true)
    }

    fn issue_archive_search_inner(
        &self,
        execution: i64,
        term: &str,
        managed: bool,
    ) -> Result<Option<ArchiveDisclosure>> {
        use std::fmt::Write as _;
        area51::protocol::validate_archive_query(term)?;
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        require_archive_recipient(&tx, execution)?;
        if managed && !tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?1 AND outcome IS NULL)
             AND EXISTS (SELECT 1 FROM archive_execution_grants WHERE execution = ?1)",
            [execution], |row| row.get::<_, bool>(0),
        )? {
            return Ok(None);
        }
        let mut payload = String::new();
        let mut revisions = Vec::new();
        for (page, revision, title) in Self::search_archive(&tx, execution, term)? {
            writeln!(payload, "{page}@{revision} | {}", title.escape_debug())?;
            revisions.push((page, revision));
        }
        if revisions.is_empty() {
            payload.push_str("No matching revisions.\n");
        }
        let attempt =
            record_archive_attempt(&tx, execution, "metadata", payload.into_bytes(), &revisions)?;
        tx.commit()?;
        Ok(Some(attempt))
    }

    pub fn issue_archive_read(
        &self,
        execution: i64,
        page: u32,
        revision: u32,
    ) -> Result<Option<ArchiveDisclosure>> {
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        require_archive_recipient(&tx, execution)?;
        let Some(body) = Self::read_archive(&tx, execution, page, revision)? else {
            return Ok(None);
        };
        let attempt = record_archive_attempt(
            &tx,
            execution,
            "markdown",
            body.into_bytes(),
            &[(page, revision)],
        )?;
        tx.commit()?;
        Ok(Some(attempt))
    }

    pub fn acknowledge_archive(
        &self,
        disclosure: i64,
        execution: i64,
        received: &[u8],
    ) -> Result<()> {
        let changed = self.0.execute(
            "UPDATE archive_disclosures SET acknowledged_at = unixepoch()
             WHERE id = ?1 AND execution = ?2 AND payload = ?3 AND acknowledged_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?2
                   AND (outcome IS NOT NULL OR effective_expires_at <= unixepoch()))
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?2)",
            params![disclosure, execution, received],
        )?;
        if changed != 1 {
            return Err("Archive disclosure acknowledgement was denied".into());
        }
        Ok(())
    }

    pub fn show_archive_disclosures(&self) -> Result<()> {
        self.write_archive_disclosures(None, &mut io::stdout().lock())
    }

    pub(crate) fn write_archive_disclosures(
        &self,
        execution: Option<i64>,
        output: &mut impl io::Write,
    ) -> Result<()> {
        let mut statements = self.0.prepare(
            "SELECT id, execution, kind, payload, acknowledged_at FROM archive_disclosures
             WHERE ?1 IS NULL OR execution = ?1 ORDER BY id",
        )?;
        let mut rows = statements.query([execution])?;
        let mut revisions = self.0.prepare(
            "SELECT page, revision FROM archive_disclosed_revisions WHERE disclosure = ?1 ORDER BY page, revision"
        )?;
        while let Some(row) = rows.next()? {
            let (id, execution, kind, payload, acknowledged): (
                i64,
                i64,
                String,
                Vec<u8>,
                Option<i64>,
            ) = (
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            );
            let state = if acknowledged.is_some() {
                "acknowledged"
            } else {
                "unconfirmed"
            };
            writeln!(
                output,
                "Archive disclosure {id} | execution {execution} | {kind} | {state}"
            )?;
            let mut source_rows = revisions.query([id])?;
            while let Some(source) = source_rows.next()? {
                let (page, revision): (u32, u32) = (source.get(0)?, source.get(1)?);
                writeln!(output, "  Revision {page}@{revision}")?;
            }
            writeln!(
                output,
                "  Exact payload {:?}",
                std::str::from_utf8(&payload)?
            )?;
        }
        Ok(())
    }

    pub fn archive_index(&self, after: (u32, u32), limit: u32) -> Result<Vec<ArchiveHeading>> {
        let mut statement = self.0.prepare(
            "SELECT page, revision, title, director_only FROM archive_revisions
             WHERE (page, revision) > (?1, ?2) ORDER BY page, revision LIMIT ?3",
        )?;
        Ok(statement
            .query_map(params![after.0, after.1, limit], archive_heading)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn archive_revision(&self, id: (u32, u32)) -> Result<Option<(ArchiveHeading, String)>> {
        use rusqlite::OptionalExtension;

        Ok(self
            .0
            .query_row(
                "SELECT page, revision, title, director_only, body FROM archive_revisions
             WHERE page = ?1 AND revision = ?2",
                params![id.0, id.1],
                |row| Ok((archive_heading(row)?, row.get(4)?)),
            )
            .optional()?)
    }

    pub fn show_archive(&self) -> Result<()> {
        let mut statement = self.0.prepare(
            "SELECT r.page, r.revision, r.title, r.director_only, r.body, a.proposal
             FROM archive_revisions AS r LEFT JOIN archive_acceptances AS a USING (page, revision)
             ORDER BY r.page, r.revision",
        )?;
        let mut rows = statement.query([])?;
        let mut restrictions = self.0.prepare(
            "SELECT program, cell FROM archive_revision_restrictions WHERE page = ?1 AND revision = ?2 ORDER BY program, cell",
        )?;
        while let Some(row) = rows.next()? {
            let (page, revision, title, private, body): (u32, u32, String, bool, String) = (
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            );
            println!("Archive {page}@{revision} | {title} | Director only {private}");
            if let Some(proposal) = row.get::<_, Option<i64>>(5)? {
                println!("  Accepted proposal {proposal}");
                let mut scopes = restrictions.query(params![page, revision])?;
                while let Some(scope) = scopes.next()? {
                    let (program, cell): (String, String) = (scope.get(0)?, scope.get(1)?);
                    println!("  Requires Program {program} | Cell {cell}");
                }
            }
            println!("{body:?}");
        }
        let mut statement = self.0.prepare(
            "SELECT p.id, p.page, p.base_revision, p.producing_execution, a.revision
             FROM archive_proposals AS p LEFT JOIN archive_acceptances AS a ON a.proposal = p.id
             ORDER BY p.id",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let (id, page, base, execution, accepted): (i64, u32, u32, i64, Option<u32>) = (
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            );
            let state = accepted.map_or_else(
                || "pending".to_owned(),
                |revision| format!("accepted as revision {revision}"),
            );
            println!("Proposal {id} | page {page}@{base} | execution {execution} | {state}");
        }
        Ok(())
    }

    pub fn next_archive_revision(&self, page: u32) -> Result<u32> {
        Ok(self.0.query_row(
            "SELECT COALESCE(MAX(revision), 0) + 1 FROM archive_revisions WHERE page = ?1",
            [page],
            |row| row.get(0),
        )?)
    }

    pub fn propose_archive(
        &mut self,
        execution: i64,
        page: u32,
        base_revision: u32,
        body: &str,
    ) -> Result<Option<i64>> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let managed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_execution_runs WHERE execution = ?1)",
            [execution],
            |row| row.get(0),
        )?;
        if managed {
            return Err("managed Archive proposals require the reviewed completion path".into());
        }
        let id = record_archive_proposal(&tx, execution, page, base_revision, body)?;
        tx.commit()?;
        Ok(id)
    }
}

fn record_archive_proposal(
    tx: &Connection,
    execution: i64,
    page: u32,
    base_revision: u32,
    body: &str,
) -> Result<Option<i64>> {
    use rusqlite::OptionalExtension;
    let id: Option<i64> = tx
            .query_row(
                "INSERT INTO archive_proposals (producing_execution, page, base_revision, body)
             SELECT ?1, ?2, ?3, ?4
             FROM archive_execution_grants AS g JOIN archive_worker_revisions AS r USING (page, revision)
             JOIN completed_artifacts AS a ON a.execution = g.execution
             WHERE g.execution = ?1 AND g.page = ?2 AND g.revision = ?3 AND r.director_only = 0
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)
             RETURNING id",
                params![execution, page, base_revision, body],
                |row| row.get(0),
            )
            .optional()?;
    let Some(id) = id else { return Ok(None) };
    tx.execute(
            "INSERT INTO archive_proposal_restrictions(proposal, program, cell)
             SELECT ?1, program, cell FROM execution_cell_restrictions WHERE execution = ?2
             UNION
             SELECT ?1, program, cell FROM archive_revision_restrictions WHERE page = ?3 AND revision = ?4",
            params![id, execution, page, base_revision],
        )?;
    Ok(Some(id))
}

impl Ledger {
    pub fn archive_proposal_preview(&self, proposal: i64) -> Result<String> {
        self.find_archive_proposal_preview(proposal)?
            .ok_or_else(|| "Archive proposal is unavailable".into())
    }

    pub(crate) fn find_archive_proposal_preview(&self, proposal: i64) -> Result<Option<String>> {
        let tx = self.0.unchecked_transaction()?;
        render_archive_proposal(&tx, proposal)
    }

    pub(crate) fn archive_proposal_index(
        &self,
        after: i64,
        limit: u32,
    ) -> Result<Vec<ArchiveProposalHeading>> {
        let mut statement = self.0.prepare(
            "SELECT p.id, p.page, p.base_revision, a.revision
             FROM archive_proposals AS p LEFT JOIN archive_acceptances AS a ON a.proposal = p.id
             WHERE p.id > ?1 ORDER BY p.id LIMIT ?2",
        )?;
        Ok(statement
            .query_map(params![after, limit], |row| {
                Ok(ArchiveProposalHeading {
                    id: row.get(0)?,
                    page: row.get(1)?,
                    base: row.get(2)?,
                    accepted_revision: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn accept_archive_proposal(&mut self, proposal: i64, review: &[u8]) -> Result<u32> {
        self.accept_archive_proposal_checked(proposal, review, || Ok(()))
    }

    pub(crate) fn archive_proposal_actionable(&self, proposal: i64) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM archive_proposals p WHERE p.id = ?1
                  AND p.base_revision = (SELECT MAX(revision) FROM archive_revisions WHERE page = p.page)
                  AND NOT EXISTS(SELECT 1 FROM archive_acceptances WHERE proposal = p.id)
                  AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = p.producing_execution)
            )",
            [proposal],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn accept_archive_proposal_checked(
        &mut self,
        proposal: i64,
        review: &[u8],
        require_current: impl Fn() -> Result<()>,
    ) -> Result<u32> {
        use rusqlite::OptionalExtension;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_current()?;
        let preview =
            render_archive_proposal(&tx, proposal)?.ok_or("Archive proposal is unavailable")?;
        if preview.as_bytes() != review {
            return Err("reviewed Archive proposal differs from the stored proposal".into());
        }
        let accepted: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM archive_acceptances WHERE proposal = ?1)",
            [proposal],
            |row| row.get(0),
        )?;
        if accepted {
            return Err("Archive proposal was already accepted".into());
        }
        let revoked: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM archive_proposals AS proposal
             JOIN execution_revocations ON execution = proposal.producing_execution
             WHERE proposal.id = ?1)",
            [proposal],
            |row| row.get(0),
        )?;
        if revoked {
            return Err("Archive proposal producing execution is revoked".into());
        }
        let revision: Option<u32> = tx.query_row(
            "INSERT INTO archive_revisions (page, revision, program, cell, director_only, title, body)
             SELECT r.page, r.revision + 1, r.program, r.cell, r.director_only, r.title, p.body
             FROM archive_proposals AS p JOIN archive_revisions AS r
               ON r.page = p.page AND r.revision = p.base_revision
             WHERE p.id = ?1 AND r.revision = (SELECT MAX(revision) FROM archive_revisions WHERE page = p.page)
             RETURNING revision",
            [proposal], |row| row.get(0),
        ).optional()?;
        let revision = revision.ok_or("Archive proposal base revision is stale")?;
        tx.execute(
            "INSERT INTO archive_acceptances (proposal, page, revision)
             SELECT id, page, ?2 FROM archive_proposals WHERE id = ?1",
            params![proposal, revision],
        )?;
        require_current()?;
        tx.commit()?;
        Ok(revision)
    }

    pub fn approve_release(
        &self,
        source: u32,
        contents: &[u8],
        recipient: u32,
        payload: &[u8],
    ) -> Result<()> {
        let digest = Sha256::digest(contents);
        let inserted = self.0.execute(
            "INSERT INTO release_approvals (source_assignment, source_digest, recipient_assignment, payload, expires_at)
             VALUES (?1, ?2, ?3, ?4, unixepoch() + ?5)",
            params![source, digest.as_slice(), recipient, payload, RELEASE_TTL_SECONDS],
        )?;
        if inserted != 1 {
            return Err("release approval was not recorded".into());
        }
        Ok(())
    }

    pub fn request_release(&self, source: i64, recipient: i64) -> Result<i64> {
        self.stage_release_request(source, recipient)?
            .ok_or_else(|| {
                "release requires a completed cross-Cell source and acknowledged recipient".into()
            })
    }

    fn stage_release_request(&self, source: i64, recipient: i64) -> Result<Option<i64>> {
        use rusqlite::OptionalExtension;
        // Requests are recorded even when approval is absent. The source selection
        // comes from the fixture's broker, and the recipient is the bound execution.
        Ok(self.0.query_row(
            "INSERT INTO release_requests (source_execution, recipient_execution)
             SELECT ?1, ?2 FROM execution_cells AS sender, execution_cells AS receiver
             WHERE sender.execution = ?1 AND receiver.execution = ?2
               AND sender.program = receiver.program AND sender.cell != receiver.cell
               AND EXISTS (SELECT 1 FROM completed_artifacts WHERE execution = ?1)
               AND EXISTS (SELECT 1 FROM disclosures WHERE execution = ?2 AND event = 'acknowledged')
               AND NOT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?2
                   AND (outcome IS NOT NULL OR effective_expires_at <= unixepoch()))
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?2)
             RETURNING id",
            params![source, recipient], |row| row.get(0),
        ).optional()?)
    }

    pub fn approve_lineage_limit(&self, assignment: u32, max_cells: u32) -> Result<()> {
        clearance::set_lineage_limit(&self.0, assignment, max_cells)
    }

    pub fn take_release(&self, request: i64, recipient: i64) -> Result<Option<Vec<u8>>> {
        self.take_release_with_policy(request, recipient, crate::conformance::POLICY)
    }

    fn take_release_with_policy(
        &self,
        request: i64,
        recipient: i64,
        policy: u32,
    ) -> Result<Option<Vec<u8>>> {
        use rusqlite::OptionalExtension;
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        assignment::require_execution_deadline(&tx, recipient)?;
        let entry: Option<(i64, i64, Vec<u8>)> = tx.query_row(
            "SELECT request.source_execution, approval.id, approval.payload
             FROM release_requests AS request
             JOIN executions AS sender ON sender.id = request.source_execution
             JOIN executions AS receiver ON receiver.id = request.recipient_execution
             JOIN completed_artifacts AS artifact ON artifact.execution = sender.id
             JOIN release_approvals AS approval ON approval.source_assignment = sender.assignment
                  AND approval.source_digest = artifact.digest AND approval.recipient_assignment = receiver.assignment
             LEFT JOIN director_execution_runs AS managed ON managed.execution = receiver.id
             LEFT JOIN director_release_reviews AS review ON review.approval = approval.id
             LEFT JOIN director_information_requests AS info ON info.assignment = receiver.assignment
             LEFT JOIN director_information_clearances AS binding ON binding.request = info.id
             LEFT JOIN director_execution_runs AS origin ON origin.execution = info.execution
             WHERE request.id = ?1 AND request.recipient_execution = ?2
               AND request.attempted_at IS NULL AND unixepoch() < approval.expires_at
               AND NOT EXISTS (SELECT 1 FROM release_exposure_denials WHERE request = ?1)
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution IN (sender.id, receiver.id))
               AND ((managed.execution IS NULL AND review.approval IS NULL)
                    OR (managed.execution IS NOT NULL AND managed.outcome IS NULL
                        AND NOT EXISTS (SELECT 1 FROM commissions WHERE child_execution = receiver.id)
                        AND review.source_execution = sender.id AND review.policy = ?3
                        AND (info.id IS NULL OR (binding.approval = approval.id AND info.policy = ?3
                            AND origin.outcome = 'completed'
                            AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = origin.execution)))
                        AND NOT EXISTS (SELECT 1 FROM release_requests AS prior
                                        WHERE prior.approval = approval.id AND prior.attempted_at IS NOT NULL)))
             ORDER BY approval.id DESC LIMIT 1",
            params![request, recipient, policy], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        let Some((source, approval, payload)) = entry else {
            return Ok(None);
        };
        // Check the object bytes within the same transaction as consuming the release.
        let artifacts = Self::read_artifacts(&tx, Some(source))?;
        if artifacts
            .first()
            .is_none_or(|artifact| artifact.restrictions.is_empty())
        {
            return Err("release source has no recorded Cell restrictions".into());
        }
        let exposure = lineage::projected(&tx, recipient, lineage::Incoming::Artifact(source))?;
        let lineage = exposure.lineage;
        let proposed_cells = exposure.cells;
        let max_cells = exposure.maximum.unwrap_or(1);
        if proposed_cells > max_cells {
            tx.execute(
                "INSERT INTO release_exposure_denials (request, approval, lineage, proposed_cells, max_cells)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![request, approval, lineage, proposed_cells, max_cells],
            )?;
            tx.commit()?;
            return Err("release would exceed the lineage Cell exposure limit".into());
        }
        if exposure.prohibited {
            return Ok(None);
        }
        if !clearance::reserve_attempt(&tx, request, approval)? {
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(payload))
    }

    pub fn acknowledge_release(&self, request: i64, recipient: i64) -> Result<()> {
        let changed = self.0.execute(
            "UPDATE release_requests SET acknowledged_at = unixepoch()
             WHERE id = ?1 AND recipient_execution = ?2 AND attempted_at IS NOT NULL AND acknowledged_at IS NULL
               AND EXISTS (SELECT 1 FROM release_approvals AS reviewed
                   WHERE reviewed.id = release_requests.approval AND reviewed.expires_at > unixepoch())
               AND NOT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?2
                   AND (outcome IS NOT NULL OR effective_expires_at <= unixepoch()))
               AND NOT EXISTS (SELECT 1 FROM execution_revocations
                   WHERE execution IN (release_requests.source_execution, ?2))",
            params![request, recipient],
        )?;
        if changed != 1 {
            return Err("release acknowledgement was denied".into());
        }
        Ok(())
    }

    pub fn acknowledge(&self, execution: i64) -> io::Result<()> {
        self.0
            .execute(
                "INSERT INTO disclosures (execution, event)
             SELECT execution, 'acknowledged' FROM disclosures
             WHERE execution = ?1 AND event = 'sending'
               AND EXISTS (SELECT 1 FROM executions AS run JOIN approvals USING (assignment)
                   WHERE run.id = ?1 AND substr(approvals.capsule, 1, 4) <> X'00000000')
               AND NOT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?1 AND effective_expires_at <= unixepoch())
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)",
                [execution],
            )
            .and_then(|changed| {
                if changed == 1 {
                    Ok(())
                } else {
                    Err(rusqlite::Error::QueryReturnedNoRows)
                }
            })
            .map_err(io::Error::other)
    }

    pub fn record_completed_artifact(
        &mut self,
        execution: i64,
        capsule: &TaskCapsule,
        contents: &[u8],
    ) -> Result<[u8; 32]> {
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let managed: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_execution_runs WHERE execution = ?1)",
            [execution],
            |row| row.get(0),
        )?;
        if managed {
            return Err("managed artifacts require a verified terminal outcome".into());
        }
        let digest = store_completed_artifact(&transaction, execution, capsule, contents)?;
        transaction.commit()?;
        Ok(digest)
    }
}

fn insert_assembly_run(connection: &Connection, manifest: &[u8], compile: bool) -> Result<i64> {
    use rusqlite::OptionalExtension;
    connection
        .query_row(
            "INSERT INTO assembly_runs (manifest, mode)
         SELECT manifest, ?2 FROM assembly_approvals WHERE manifest = ?1 RETURNING id",
            params![manifest, if compile { "compile" } else { "stage" }],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| ASSEMBLY_NOT_APPROVED.into())
}

fn store_completed_artifact(
    transaction: &Connection,
    execution: i64,
    capsule: &TaskCapsule,
    contents: &[u8],
) -> Result<[u8; 32]> {
    assignment::require_execution_deadline(transaction, execution)?;
    if contents.is_empty() || contents.len() > MAX_ARTIFACT_BYTES {
        return Err("completed artifact exceeds the accepted byte bounds".into());
    }
    let mut encoded = Vec::new();
    capsule.write(&mut encoded)?;
    let acknowledged: bool = transaction.query_row(
        "SELECT EXISTS (
                SELECT 1 FROM executions JOIN approvals USING (assignment)
                JOIN disclosures ON disclosures.execution = executions.id
                WHERE executions.id = ?1 AND approvals.assignment = ?2 AND approvals.capsule = ?3
                  AND disclosures.event = 'acknowledged'
                  AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
            )",
        params![execution, capsule.assignment(), encoded],
        |row| row.get(0),
    )?;
    if !acknowledged {
        return Err("artifact requires the execution's exact acknowledged capsule".into());
    }
    store_artifact_bytes(transaction, execution, contents)
}

// The typed caller must verify current exact execution authorization first.
pub(super) fn store_artifact_bytes(
    transaction: &Connection,
    execution: i64,
    contents: &[u8],
) -> Result<[u8; 32]> {
    let digest: [u8; 32] = Sha256::digest(contents).into();
    transaction.execute(
        "INSERT INTO artifact_objects (digest, contents) VALUES (?1, ?2)
             ON CONFLICT (digest) DO NOTHING",
        params![digest.as_slice(), contents],
    )?;
    let exact: bool = transaction.query_row(
        "SELECT contents = ?2 FROM artifact_objects WHERE digest = ?1",
        params![digest.as_slice(), contents],
        |row| row.get(0),
    )?;
    if !exact {
        return Err("stored artifact bytes differ at the computed digest".into());
    }
    let inserted = transaction.execute(
        "INSERT INTO completed_artifacts (execution, digest) VALUES (?1, ?2)
             ON CONFLICT (execution) DO NOTHING",
        params![execution, digest.as_slice()],
    )?;
    let exact: bool = transaction.query_row(
        "SELECT digest = ?2 FROM completed_artifacts WHERE execution = ?1",
        params![execution, digest.as_slice()],
        |row| row.get(0),
    )?;
    if !exact {
        return Err("completed execution already has a different artifact".into());
    }
    if inserted == 1 {
        transaction.execute(
                "INSERT INTO artifact_cell_restrictions
                 SELECT execution, program, cell FROM execution_cell_restrictions WHERE execution = ?1
                 UNION
                 SELECT resume.recipient_execution, required.program, required.cell
                 FROM checkpoint_resumes AS resume JOIN director_checkpoint_restrictions AS required USING (source_execution)
                 WHERE resume.recipient_execution = ?1",
                [execution],
            )?;
    }
    Ok(digest)
}

impl Ledger {
    pub fn capture_checkpoint(&self, execution: i64, contents: &[u8]) -> Result<()> {
        let digest = Sha256::digest(contents);
        let inserted = self.0.execute(
            "INSERT INTO task_checkpoints (source_execution, digest, contents)
             SELECT ?1, ?2, ?3 FROM execution_cells AS placement WHERE placement.execution = ?1
               AND EXISTS (SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
               AND NOT EXISTS (SELECT 1 FROM completed_artifacts WHERE execution = ?1)
               AND NOT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?1)
               AND NOT EXISTS (SELECT 1 FROM execution_cell_restrictions AS r
                  WHERE r.execution = ?1 AND (r.program != placement.program OR r.cell != placement.cell))",
            params![execution, digest.as_slice(), contents],
        )?;
        if inserted != 1 {
            return Err("checkpoint capture denied for this execution".into());
        }
        Ok(())
    }

    pub fn seal_checkpoint(&self, execution: i64) -> Result<()> {
        let changed = self.0.execute(
            "UPDATE task_checkpoints SET stopped_at = unixepoch()
             WHERE source_execution = ?1 AND stopped_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?1)",
            [execution],
        )?;
        if changed != 1 {
            return Err("checkpoint is missing or already sealed".into());
        }
        Ok(())
    }

    pub fn checkpoint(&self, source: i64) -> Result<Checkpoint> {
        self.read_checkpoint(source, false)
    }

    pub(crate) fn director_checkpoint(&self, source: i64) -> Result<Checkpoint> {
        self.read_checkpoint(source, true)
    }

    fn read_checkpoint(&self, source: i64, managed: bool) -> Result<Checkpoint> {
        let (encoded, contents, digest): (Vec<u8>, Vec<u8>, [u8; 32]) = self.0.query_row(
            "SELECT approval.capsule, c.contents, c.digest
             FROM task_checkpoints AS c JOIN executions AS e ON e.id = c.source_execution
             JOIN approvals AS approval ON approval.assignment = e.assignment
             WHERE c.source_execution = ?1 AND c.stopped_at IS NOT NULL
               AND substr(approval.capsule, 1, 4) <> X'00000000'
               AND ?2 = EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?1)
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)",
            params![source, managed],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let computed: [u8; 32] = Sha256::digest(&contents).into();
        if computed != digest {
            return Err("stored checkpoint failed integrity verification".into());
        }
        let mut wire = encoded.as_slice();
        let capsule = TaskCapsule::read(&mut wire)?;
        if !wire.is_empty() {
            return Err("checkpoint capsule has trailing bytes".into());
        }
        Ok(Checkpoint {
            capsule,
            contents,
            digest,
        })
    }

    pub fn approve_checkpoint(&self, source: i64, digest: &[u8; 32]) -> Result<()> {
        let inserted = self.0.execute(
            "INSERT INTO checkpoint_approvals (source_execution, digest)
             SELECT source_execution, digest FROM task_checkpoints WHERE source_execution = ?1
               AND digest = ?2 AND stopped_at IS NOT NULL
               AND NOT EXISTS(SELECT 1 FROM director_execution_runs WHERE execution = ?1)
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)",
            params![source, digest.as_slice()],
        )?;
        if inserted != 1 {
            return Err("exact checkpoint approval denied".into());
        }
        Ok(())
    }

    pub fn require_checkpoint_approval(&self, source: i64, digest: &[u8; 32]) -> Result<()> {
        let approved: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM checkpoint_approvals WHERE source_execution = ?1 AND digest = ?2)
             AND NOT EXISTS(SELECT 1 FROM checkpoint_resumes WHERE source_execution = ?1)
             AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)",
            params![source, digest.as_slice()], |row| row.get(0),
        )?;
        if !approved {
            return Err("checkpoint has no current unused Director approval".into());
        }
        Ok(())
    }

    pub fn begin_checkpoint_resume(
        &self,
        source: i64,
        recipient: i64,
        digest: &[u8; 32],
    ) -> Result<()> {
        self.begin_bound_checkpoint_resume(source, recipient, digest, None)
    }

    pub(crate) fn begin_bound_checkpoint_resume(
        &self,
        source: i64,
        recipient: i64,
        digest: &[u8; 32],
        review: Option<&[u8; 32]>,
    ) -> Result<()> {
        let inserted = self.0.execute(
            "INSERT INTO checkpoint_resumes (source_execution, recipient_execution)
             SELECT ?1, ?2
             FROM checkpoint_approvals AS a JOIN task_checkpoints AS c USING (source_execution)
             JOIN executions AS producer ON producer.id = a.source_execution
             JOIN executions AS consumer ON consumer.assignment = producer.assignment AND consumer.id = ?2
             JOIN execution_cells AS src ON src.execution = producer.id
             JOIN execution_cells AS dst ON dst.execution = consumer.id
             WHERE a.source_execution = ?1 AND a.digest = ?3 AND c.digest = ?3
               AND c.stopped_at IS NOT NULL AND src.program = dst.program AND src.cell = dst.cell
               AND ((?4 IS NULL AND NOT EXISTS(SELECT 1 FROM director_execution_runs WHERE execution IN (?1, ?2)))
                 OR (?4 IS NOT NULL
                     AND EXISTS(SELECT 1 FROM director_execution_runs WHERE execution = ?2 AND outcome IS NULL)
                     AND EXISTS(SELECT 1 FROM director_checkpoint_reviews WHERE source_execution = ?1 AND review_digest = ?4)))
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution IN (?1, ?2))
               AND NOT EXISTS(SELECT 1 FROM disclosures WHERE execution = ?2 AND event = 'acknowledged')",
            params![source, recipient, digest.as_slice(), review.map(<[u8; 32]>::as_slice)],
        )?;
        if inserted != 1 {
            return Err("checkpoint recipient authorization denied".into());
        }
        Ok(())
    }

    pub fn acknowledge_checkpoint_resume(&self, recipient: i64) -> io::Result<()> {
        let tx = self.0.unchecked_transaction().map_err(io::Error::other)?;
        let changed = tx
            .execute(
                "UPDATE checkpoint_resumes SET acknowledged_at = unixepoch()
             WHERE recipient_execution = ?1 AND acknowledged_at IS NULL
               AND NOT EXISTS(SELECT 1 FROM execution_revocations
                   WHERE execution IN (?1, checkpoint_resumes.source_execution))",
                [recipient],
            )
            .map_err(io::Error::other)?;
        if changed != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "checkpoint resume acknowledgement denied",
            ));
        }
        self.acknowledge(recipient)?;
        tx.commit().map_err(io::Error::other)
    }

    pub fn show_checkpoints(&self) -> Result<()> {
        let mut statement = self.0.prepare(
            "SELECT c.source_execution, c.stopped_at, r.recipient_execution, r.acknowledged_at,
                    a.execution IS NOT NULL
             FROM task_checkpoints AS c LEFT JOIN checkpoint_resumes AS r USING(source_execution)
             LEFT JOIN completed_artifacts AS a ON a.execution = r.recipient_execution
             ORDER BY c.source_execution",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let source: i64 = row.get(0)?;
            let recipient: Option<i64> = row.get(2)?;
            let status = match (
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, bool>(4)?,
            ) {
                (_, Some(_), true) => "restored and completed",
                (_, Some(_), false) => "restored",
                (_, None, _) if recipient.is_some() => "unconfirmed resume",
                (Some(_), None, _) => "sealed",
                (None, None, _) => "source teardown unconfirmed",
            };
            if let Some(recipient) = recipient {
                println!("Checkpoint {source} | replacement execution {recipient} | {status}");
            } else {
                println!("Checkpoint {source} | {status}");
            }
        }
        Ok(())
    }

    pub fn artifacts(&self) -> Result<Vec<Artifact>> {
        Self::read_artifacts(&self.0, None)
    }

    pub fn artifact(&self, execution: i64) -> Result<Artifact> {
        Self::read_artifact(&self.0, execution)
    }

    fn read_artifact(connection: &Connection, execution: i64) -> Result<Artifact> {
        Self::read_artifacts(connection, Some(execution))?
            .pop()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no completed artifact for execution {execution}"),
                )
                .into()
            })
    }

    pub fn approve_assembly(&self, manifest: &[u8]) -> Result<()> {
        self.approve_assembly_checked(manifest, || Ok(()))
    }

    pub(crate) fn approve_assembly_checked(
        &self,
        manifest: &[u8],
        check: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO assembly_approvals (manifest) VALUES (?1) ON CONFLICT DO NOTHING",
            [manifest],
        )?;
        check()?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn require_managed_assembly_program(&self, executions: &[i64]) -> Result<String> {
        use rusqlite::OptionalExtension;
        let mut program = None;
        let mut cells = std::collections::BTreeSet::new();
        let mut query = self.0.prepare(
            "SELECT placement.program, placement.cell
             FROM director_execution_runs AS run JOIN execution_cells AS placement USING(execution)
             JOIN completed_artifacts AS artifact USING(execution)
             WHERE run.execution = ?1 AND run.outcome = 'completed'
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = run.execution)",
        )?;
        for id in executions {
            let (current, cell): (String, String) = query
                .query_row([id], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?
                .ok_or("Assembly requires completed unrevoked managed artifacts")?;
            if program
                .as_ref()
                .is_some_and(|expected| expected != &current)
                || !cells.insert(cell)
            {
                return Err("Assembly requires distinct Cells in one Program".into());
            }
            program = Some(current);
        }
        program.ok_or_else(|| "Assembly requires a managed Program".into())
    }

    pub(crate) fn require_approved_assembly(&self, manifest: &[u8]) -> Result<()> {
        let approved: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM assembly_approvals WHERE manifest = ?1)",
            [manifest],
            |row| row.get(0),
        )?;
        if !approved {
            return Err(ASSEMBLY_NOT_APPROVED.into());
        }
        Ok(())
    }

    pub fn begin_assembly(&self, manifest: &[u8], compile: bool) -> Result<i64> {
        insert_assembly_run(&self.0, manifest, compile)
    }

    pub fn finish_assembly(&self, id: i64, succeeded: bool) -> Result<()> {
        let changed = self.0.execute(
            "UPDATE assembly_runs SET finished_at = unixepoch(), succeeded = ?2
             WHERE id = ?1 AND finished_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM director_assembly_inputs WHERE run = ?1)",
            params![id, succeeded],
        )?;
        if changed != 1 {
            return Err("assembly execution is unknown or already finished".into());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn finish_managed_assembly(
        &self,
        id: i64,
        succeeded: bool,
        guest_diagnostics: Option<&[u8]>,
        lease: Option<crate::scratch::AssemblyLeaseBinding<'_>>,
    ) -> Result<()> {
        self.settle_managed_assembly(id, succeeded, guest_diagnostics, lease, || true)?;
        Ok(())
    }

    pub(crate) fn settle_managed_assembly(
        &self,
        id: i64,
        succeeded: bool,
        guest_diagnostics: Option<&[u8]>,
        lease: Option<crate::scratch::AssemblyLeaseBinding<'_>>,
        publication_allowed: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        // Compile results and diagnostics may wait behind another ledger writer.
        let publish = publication_allowed();
        let changed = tx.execute(
            "UPDATE assembly_runs
             SET finished_at = unixepoch(), succeeded = ?2, guest_diagnostics = ?3
             WHERE id = ?1 AND mode = 'compile' AND finished_at IS NULL
               AND (SELECT count(*) FROM director_assembly_inputs WHERE run = ?1) = 3
               AND ((?4 IS NULL AND NOT EXISTS (SELECT 1 FROM director_assembly_leases WHERE run = ?1))
                 OR EXISTS (SELECT 1 FROM director_assembly_leases WHERE run = ?1
                       AND scratch = ?4 AND directory_identity = ?5 AND file_identity = ?6))",
            params![id, succeeded && publish, guest_diagnostics.filter(|_| publish),
                    lease.as_ref().map(|lease| lease.scratch),
                    lease.as_ref().map(|lease| lease.directory_identity.as_slice()),
                    lease.as_ref().map(|lease| lease.file_identity.as_slice())],
        )?;
        if changed != 1 {
            return Err("managed Assembly execution is unknown or already finished".into());
        }
        tx.commit()?;
        Ok(publish)
    }

    pub(crate) fn assembly_result(&self, id: i64) -> Result<Option<AssemblyResult>> {
        const MAX_MANIFEST_BYTES: u32 = 32 * 1024;
        type AssemblyResultRow = (String, Option<bool>, Option<Vec<u8>>, Option<Vec<u8>>);
        let row: Option<AssemblyResultRow> = self
            .0
            .query_row(
                "SELECT mode, succeeded,
                 CASE WHEN length(manifest) BETWEEN 1 AND ?2 THEN manifest END,
                 CASE WHEN mode = 'compile' AND finished_at IS NOT NULL AND succeeded = 0
                      AND length(guest_diagnostics) BETWEEN 1 AND ?3 THEN guest_diagnostics END
             FROM assembly_runs WHERE id = ?1",
                params![id, MAX_MANIFEST_BYTES, MAX_ARTIFACT_BYTES as i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        row.map(|(mode, succeeded, manifest, guest_diagnostics)| {
            Ok(AssemblyResult {
                guest_diagnostics,
                outcome: assembly_outcome(&mode, succeeded)?,
                mode,
                manifest: String::from_utf8(
                    manifest.ok_or("Assembly manifest exceeds its byte bounds")?,
                )?,
            })
        })
        .transpose()
    }

    pub fn show_assembly_runs(&self) -> Result<()> {
        let mut statement = self
            .0
            .prepare("SELECT id, manifest, mode, succeeded FROM assembly_runs ORDER BY id")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let (id, manifest, mode, succeeded): (i64, Vec<u8>, String, Option<bool>) =
                (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?);
            let outcome = assembly_outcome(&mode, succeeded)?;
            println!("Assembly {id} | {mode} | {outcome}");
            print!("{}", std::str::from_utf8(&manifest)?);
        }
        Ok(())
    }

    fn read_artifacts(connection: &Connection, execution: Option<i64>) -> Result<Vec<Artifact>> {
        // Snapshots through v45 predate repository approvals. From v46 onward,
        // the typed metadata is required even if the capsule bytes are corrupt.
        let legacy_only = if pragma(connection, "user_version")? >= 46 {
            "AND NOT EXISTS (SELECT 1 FROM repository_assignment_approvals AS repository
                             WHERE repository.assignment = executions.assignment)"
        } else {
            ""
        };
        let mut statement = connection.prepare(&format!(
            "SELECT completed_artifacts.execution, executions.assignment,
                    CASE WHEN length(approvals.capsule) BETWEEN 1 AND ?2 THEN approvals.capsule END,
                    completed_artifacts.digest,
                    CASE WHEN length(artifact_objects.contents) BETWEEN 1 AND ?3
                         THEN artifact_objects.contents END
             FROM completed_artifacts LEFT JOIN executions ON executions.id = completed_artifacts.execution
             LEFT JOIN approvals USING (assignment)
             LEFT JOIN artifact_objects ON artifact_objects.digest = completed_artifacts.digest
             WHERE (?1 IS NULL OR completed_artifacts.execution = ?1)
               {legacy_only}
             ORDER BY completed_artifacts.execution",
        ))?;
        let mut restriction_query = connection.prepare(
            "SELECT program, cell FROM artifact_cell_restrictions WHERE execution = ?1 ORDER BY program, cell",
        )?;
        let rows = statement.query_map(
            params![
                execution,
                TaskCapsule::MAX_ENCODED_BYTES as i64,
                MAX_ARTIFACT_BYTES as i64
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, [u8; 32]>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                ))
            },
        )?;
        rows.map(|row| {
            let (execution, assignment, encoded, digest, contents) = row?;
            let contents = contents.ok_or_else(|| format!("stored artifact bytes are missing or exceed their bounds for execution {execution}"))?;
            let computed: [u8; 32] = Sha256::digest(&contents).into();
            if computed != digest {
                return Err(format!(
                    "stored artifact failed integrity verification for execution {execution}"
                )
                .into());
            }
            let encoded = encoded.ok_or_else(|| format!("stored artifact capsule is missing or exceeds its bounds for execution {execution}"))?;
            let mut wire = encoded.as_slice();
            let capsule = TaskCapsule::read(&mut wire).map_err(|_| {
                format!("stored artifact capsule is invalid for execution {execution}")
            })?;
            if !wire.is_empty() {
                return Err("artifact capsule has trailing bytes".into());
            }
            if capsule.assignment() != assignment {
                return Err(format!("stored artifact capsule does not match the Assignment for execution {execution}").into());
            }
            let restrictions = restriction_query
                .query_map([execution], |scope| {
                    Ok(Scope {
                        program: scope.get(0)?,
                        cell: scope.get(1)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Artifact {
                execution,
                capsule,
                digest,
                contents,
                restrictions,
            })
        })
        .collect()
    }

    pub fn show_releases(&self) -> Result<()> {
        let mut statement = self.0.prepare(
            "SELECT id, source_execution, recipient_execution, attempted_at, acknowledged_at,
                    denial.lineage, denial.proposed_cells, denial.max_cells
             FROM release_requests LEFT JOIN release_exposure_denials AS denial ON denial.request = release_requests.id
             ORDER BY id",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let request: i64 = row.get(0)?;
            let source: i64 = row.get(1)?;
            let recipient: i64 = row.get(2)?;
            let state = if let Some(lineage) = row.get::<_, Option<u32>>(5)? {
                let proposed: u32 = row.get(6)?;
                let maximum: u32 = row.get(7)?;
                format!("denied by lineage {lineage} exposure limit ({proposed}/{maximum} Cells)")
            } else if row.get::<_, Option<i64>>(4)?.is_some() {
                "acknowledged".to_owned()
            } else if row.get::<_, Option<i64>>(3)?.is_some() {
                "unconfirmed".to_owned()
            } else {
                "pending".to_owned()
            };
            println!(
                "Release {request} | source execution {source} | recipient execution {recipient} | {state}"
            );
        }
        Ok(())
    }

    pub fn disclosures(&self) -> Result<Vec<Disclosure>> {
        let mut statement = self.0.prepare(
            "SELECT executions.id, executions.peer_pid, approvals.capsule,
                EXISTS (SELECT 1 FROM disclosures AS receipt
                        WHERE receipt.execution = executions.id AND receipt.event = 'acknowledged'),
                execution_cells.program, execution_cells.cell, commissions.parent_execution,
                EXISTS (SELECT 1 FROM execution_revocations WHERE execution = executions.id)
             FROM executions JOIN approvals ON approvals.assignment = executions.assignment
             JOIN disclosures AS offer ON offer.execution = executions.id AND offer.event = 'sending'
             LEFT JOIN execution_cells ON execution_cells.execution = executions.id
             LEFT JOIN commissions ON commissions.child_execution = executions.id
             WHERE substr(approvals.capsule, 1, 4) <> X'00000000'
             ORDER BY executions.id",
        )?;
        let rows = statement.query_map([], |row| {
            let scope = row
                .get::<_, Option<String>>(4)?
                .map(|program| {
                    Ok::<_, rusqlite::Error>(Scope {
                        program,
                        cell: row.get(5)?,
                    })
                })
                .transpose()?;
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, bool>(3)?,
                scope,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, bool>(7)?,
            ))
        })?;
        rows.map(|row| {
            let (execution, peer_pid, bytes, acknowledged, scope, parent_execution, revoked) = row?;
            let mut wire = bytes.as_slice();
            let capsule = TaskCapsule::read(&mut wire)?;
            if !wire.is_empty() {
                return Err("stored capsule has trailing bytes".into());
            }
            Ok(Disclosure {
                execution,
                peer_pid,
                capsule,
                acknowledged,
                scope,
                parent_execution,
                revoked,
            })
        })
        .collect()
    }
}

fn require_archive_recipient(connection: &Connection, execution: i64) -> Result<()> {
    assignment::require_execution_deadline(connection, execution)?;
    let ready: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')
           AND NOT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?1 AND outcome IS NOT NULL)
           AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)",
        [execution],
        |row| row.get(0),
    )?;
    if !ready {
        return Err("Archive recipient execution is inactive or unacknowledged".into());
    }
    Ok(())
}

fn record_archive_attempt(
    tx: &rusqlite::Transaction<'_>,
    execution: i64,
    kind: &str,
    payload: Vec<u8>,
    revisions: &[(u32, u32)],
) -> Result<ArchiveDisclosure> {
    tx.execute(
        "INSERT INTO archive_disclosures (execution, kind, payload) VALUES (?1, ?2, ?3)",
        params![execution, kind, payload],
    )?;
    let id = tx.last_insert_rowid();
    for (page, revision) in revisions {
        tx.execute(
            "INSERT INTO archive_disclosed_revisions VALUES (?1, ?2, ?3)",
            params![id, page, revision],
        )?;
    }
    Ok(ArchiveDisclosure { id, payload })
}

pub(crate) struct ArchiveProposalHeading {
    pub id: i64,
    pub page: u32,
    pub base: u32,
    pub accepted_revision: Option<u32>,
}

fn render_archive_proposal(connection: &Connection, proposal: i64) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    use std::fmt::Write as _;
    let row = connection.query_row(
        "SELECT p.page, p.base_revision, p.producing_execution, p.body, a.digest
         FROM archive_proposals AS p JOIN completed_artifacts AS a ON a.execution = p.producing_execution
         WHERE p.id = ?1",
        [proposal],
        |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?, row.get::<_, i64>(2)?,
            row.get::<_, String>(3)?, row.get::<_, [u8; 32]>(4)?)),
    ).optional()?;
    let Some((page, base, execution, body, digest)) = row else {
        return Ok(None);
    };
    Ledger::read_artifacts(connection, Some(execution))?;
    let mut preview = format!(
        "Archive proposal {proposal} | page {page}@{base} | producing execution {execution}\nEvidence SHA-256 "
    );
    for byte in digest {
        write!(preview, "{byte:02x}")?;
    }
    let mut statement = connection.prepare(
        "SELECT program, cell FROM archive_proposal_restrictions WHERE proposal = ?1 ORDER BY program, cell",
    )?;
    let mut rows = statement.query([proposal])?;
    while let Some(row) = rows.next()? {
        let (program, cell): (String, String) = (row.get(0)?, row.get(1)?);
        write!(preview, "\nRequires Program {program} | Cell {cell}")?;
    }
    writeln!(preview, "\nExact Markdown {body:?}")?;
    Ok(Some(preview))
}
fn may_commission(
    connection: &Connection,
    parent: i64,
    child: &TaskCapsule,
    scope: Scope<&str>,
) -> Result<bool> {
    if assignment::deadline_passed(
        connection,
        earliest_deadline(
            assignment::execution_deadline(connection, parent)?,
            assignment::assignment_deadline(connection, child.assignment())?,
        ),
    )? {
        return Ok(false);
    }
    use rusqlite::OptionalExtension;
    let mut child_bytes = Vec::new();
    child.write(&mut child_bytes)?;
    let parent_capsule: Option<Vec<u8>> = connection.query_row(
        "SELECT parent_approval.capsule
         FROM executions AS parent
         JOIN execution_cells AS placement ON placement.execution = parent.id
         JOIN commission_grants AS grant ON grant.parent_assignment = parent.assignment
         JOIN approvals AS parent_approval ON parent_approval.assignment = parent.assignment
         JOIN approvals AS child_approval ON child_approval.assignment = grant.child_assignment
         JOIN assignment_cells AS child_cell ON child_cell.assignment = child_approval.assignment
         JOIN disclosures AS receipt ON receipt.execution = parent.id AND receipt.event = 'acknowledged'
         LEFT JOIN director_execution_runs managed ON managed.execution = parent.id
         LEFT JOIN director_commission_reviews review ON review.parent_assignment = parent.assignment
         WHERE parent.id = ?1 AND child_approval.assignment = ?2 AND child_approval.capsule = ?3
           AND substr(parent_approval.capsule, 1, 4) <> X'00000000'
           AND placement.program = ?4 AND placement.cell = ?5
           AND child_cell.program = placement.program AND child_cell.cell = placement.cell
           AND ((managed.execution IS NULL AND review.parent_assignment IS NULL)
                OR (managed.execution IS NOT NULL AND managed.outcome IS NULL AND review.policy = ?6
                   AND NOT EXISTS(SELECT 1 FROM archive_assignment_grants WHERE assignment = child_approval.assignment)))
           AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = parent.id)
           AND NOT EXISTS(SELECT 1 FROM commissions WHERE parent_execution = parent.id OR child_execution = parent.id)",
        params![parent, child.assignment(), child_bytes, scope.program, scope.cell, crate::conformance::POLICY],
        |row| row.get(0),
    ).optional()?;
    let Some(bytes) = parent_capsule else {
        return Ok(false);
    };
    Ok(TaskCapsule::read(&mut bytes.as_slice())?.grant() == child.grant())
}
fn verify_scope(connection: &Connection, assignment: u32, scope: Scope<&str>) -> Result<()> {
    let exact: bool = connection.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM assignment_cells
             JOIN cells ON cells.program = assignment_cells.program AND cells.name = assignment_cells.cell
             JOIN programs ON programs.name = cells.program
             WHERE assignment_cells.assignment = ?1 AND cells.program = ?2 AND cells.name = ?3
         )",
        params![assignment, scope.program, scope.cell],
        |row| row.get(0),
    )?;
    if !exact {
        return Err(
            format!("no exact Program and Cell approval for assignment {assignment}").into(),
        );
    }
    Ok(())
}

fn verify_approval(connection: &Connection, assignment: u32, bytes: &[u8]) -> Result<()> {
    let exact: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM approvals WHERE assignment = ?1 AND capsule = ?2)",
        params![assignment, bytes],
        |row| row.get(0),
    )?;
    if !exact {
        return Err("capsule bytes do not match an immutable approval".into());
    }
    Ok(())
}

fn catalog_director(path: &Path) -> Result<Option<[u8; 16]>> {
    let directory = path.parent().ok_or("ledger has no state directory")?;
    crate::director::ledger_origin(directory, &check_private(directory, true)?)
}

fn require_current_catalog_director(path: &Path, expected: Option<[u8; 16]>) -> Result<()> {
    if catalog_director(path)? != expected {
        return Err("Director identity changed while opening the ledger".into());
    }
    Ok(())
}

fn require_catalog_origin(
    connection: &Connection,
    application_id: i64,
    director: Option<[u8; 16]>,
) -> Result<()> {
    if application_id == APPLICATION_ID {
        // Never attach an origin to historical catalogs: their original
        // ownership cannot be recovered by opening a copy near a Director.
        let has_origin: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'director_ledger_origin')",
            [],
            |row| row.get(0),
        )?;
        if has_origin {
            return Err("legacy disclosure ledger unexpectedly declares a Director origin".into());
        }
    } else if application_id == DIRECTOR_APPLICATION_ID {
        let expected = director.ok_or("Director-owned ledger requires its origin identity")?;
        let origin: Option<Vec<u8>> = connection
            .query_row(
                "SELECT director FROM main.director_ledger_origin
                 WHERE singleton = 1 AND (SELECT count(*) FROM main.director_ledger_origin) = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if origin.as_deref() != Some(expected.as_slice()) {
            return Err("ledger belongs to a different Director origin".into());
        }
    }
    Ok(())
}

fn private_database_path(directory: &Path) -> Result<PathBuf> {
    let original = check_private(directory, true)?;
    let canonical = directory.canonicalize()?;
    let resolved = check_private(&canonical, true)?;
    if (original.dev(), original.ino()) != (resolved.dev(), resolved.ino()) {
        return Err("ledger directory identity changed during path resolution".into());
    }
    Ok(canonical.join(DATABASE))
}

fn check_private(path: &Path, directory: bool) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no arguments or side effects.
    let owner = unsafe { libc::geteuid() };
    let expected = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    if !expected
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || (!directory && metadata.nlink() != 1)
    {
        return Err(format!(
            "ledger requires a private, user-owned {}",
            if directory {
                "directory"
            } else {
                "database file"
            }
        )
        .into());
    }
    Ok(metadata)
}

fn pragma(connection: &Connection, name: &str) -> Result<i64> {
    Ok(connection.pragma_query_value(None, name, |row| row.get(0))?)
}

pub fn show(directory: &Path) -> Result<()> {
    for disclosure in Ledger::open_read_only(directory)?.disclosures()? {
        let state = if disclosure.acknowledged {
            "acknowledged"
        } else {
            "unconfirmed"
        };
        println!(
            "Execution {} | VMM PID {} | {}",
            disclosure.execution, disclosure.peer_pid, state
        );
        if let Some(scope) = disclosure.scope {
            println!("  Program {} | Cell {}", scope.program, scope.cell);
        }
        if let Some(parent) = disclosure.parent_execution {
            println!("  Commission parent execution {parent}");
        }
        if disclosure.revoked {
            println!("  Execution revoked");
        }
        println!("{}", disclosure.capsule);
    }
    Ok(())
}

pub fn show_organization(directory: &Path) -> Result<()> {
    Ledger::open_read_only(directory)?.show_organization()
}

pub fn show_artifacts(directory: &Path) -> Result<()> {
    for record in Ledger::open_read_only(directory)?.artifacts()? {
        let grant = record.capsule.grant();
        let digest = record
            .digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        println!(
            "Execution {} | assignment {} | {} rev {} | {} bytes | sha256 {}",
            record.execution,
            record.capsule.assignment(),
            grant.file.filename(),
            grant.revision,
            record.contents.len(),
            digest,
        );
        if record.restrictions.is_empty() {
            println!("  Cell restrictions unavailable");
        }
        for scope in record.restrictions {
            println!("  Requires Program {} | Cell {}", scope.program, scope.cell);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "ledger/properties.rs"]
mod properties;

#[cfg(test)]
mod tests {
    use super::*;
    use area51::capsule::{SourceFile, SourceRevision};
    use std::os::unix::fs::PermissionsExt;

    fn private_test_directory() -> io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
    }

    #[test]
    fn live_ledger_resolves_parent_aliases_and_denies_symlink_endpoints() -> Result<()> {
        use std::os::unix::fs::symlink;

        let fixture = private_test_directory()?;
        let real = fixture.path().join("real");
        let alias = fixture.path().join("alias");
        fs::create_dir(&real)?;
        symlink(&real, &alias)?;
        let state = alias.join("state");
        Ledger::create_or_open(&state)?.create_program("Synthetic Program")?;
        let mut organization = Vec::new();
        Ledger::open_read_only(&state)?.write_organization(&mut organization)?;
        assert_eq!(organization, b"Program Synthetic Program\n");

        let crossed = real.join("state-link");
        symlink(real.join("state"), &crossed)?;
        assert!(Ledger::open_read_only(&crossed).is_err());
        assert!(Ledger::create_or_open(&crossed).is_err());

        let active = real.join("state").join(DATABASE);
        let relocated = real.join("stored.sqlite3");
        fs::rename(&active, &relocated)?;
        let original = fs::read(&relocated)?;
        symlink(&relocated, &active)?;
        assert!(Ledger::open_for_launch(&state).is_err());
        assert!(Ledger::open_inference_stop_watch(&state).is_err());
        assert!(Ledger::create_or_open(&state).is_err());
        assert_eq!(fs::read(relocated)?, original);
        Ok(())
    }

    fn assert_origin_denial(directory: &Path, expected: &str) -> Result<()> {
        let contents = fs::read(directory.join(DATABASE))?;
        for open in [
            Ledger::open_read_only,
            Ledger::open_for_launch,
            Ledger::open_inference_stop_watch,
            Ledger::create_or_open,
        ] {
            let error = open(directory).err().ok_or("opened crossed ledger")?;
            assert!(error.to_string().contains(expected), "{error}");
        }
        assert_eq!(fs::read(directory.join(DATABASE))?, contents);
        Ok(())
    }

    #[test]
    fn bound_ledger_denies_crossed_or_missing_origin_and_follows_a_rename() -> Result<()> {
        let fixture = private_test_directory()?;
        let original = fixture.path().join("original");
        crate::director::report(Some(&original), true)?;
        let ledger = Ledger::create_or_open(&original)?;
        assert_eq!(
            pragma(&ledger.0, "application_id")?,
            DIRECTOR_APPLICATION_ID
        );
        ledger.create_program("Origin Canary")?;
        assert!(
            ledger
                .0
                .execute(
                    "UPDATE director_ledger_origin SET director = zeroblob(16)",
                    []
                )
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute("DELETE FROM director_ledger_origin", [])
                .is_err()
        );
        drop(ledger);

        let crossed = fixture.path().join("crossed");
        crate::director::report(Some(&crossed), true)?;
        fs::copy(original.join(DATABASE), crossed.join(DATABASE))?;
        assert_origin_denial(&crossed, "different Director origin")?;
        // Updating an older schema would need to run before a normal read,
        // but cannot run before the origin check on the writable connection.
        let old_copy = Connection::open(crossed.join(DATABASE))?;
        old_copy.pragma_update(None, "user_version", SCHEMA_VERSION - 1)?;
        old_copy.close().map_err(|(_, error)| error)?;
        let prior = fs::read(crossed.join(DATABASE))?;
        let error = Ledger::create_or_open(&crossed)
            .err()
            .ok_or("migrated crossed ledger")?;
        assert!(error.to_string().contains("different Director origin"));
        assert_eq!(fs::read(crossed.join(DATABASE))?, prior);

        let detached = fixture.path().join("detached");
        DirBuilder::new().mode(0o700).create(&detached)?;
        fs::copy(original.join(DATABASE), detached.join(DATABASE))?;
        assert_origin_denial(&detached, "requires its origin identity")?;
        let director_record = original.join("director.json");
        fs::copy(&director_record, detached.join("director.json"))?;
        assert_origin_denial(&detached, "does not match the local account")?;

        let saved = fixture.path().join("saved-origin");
        fs::rename(&director_record, &saved)?;
        assert_origin_denial(&original, "requires its origin identity")?;
        fs::rename(&saved, &director_record)?;
        let moved = fixture.path().join("moved");
        fs::rename(&original, &moved)?;
        crate::director::report(Some(&moved), false)?;
        let mut listing = Vec::new();
        Ledger::open_read_only(&moved)?.write_organization(&mut listing)?;
        assert_eq!(listing, b"Program Origin Canary\n");
        Ledger::open_for_launch(&moved)?;
        Ledger::create_or_open(&moved)?;
        Ok(())
    }

    #[test]
    fn legacy_catalogs_remain_synthetic_without_inventing_origin() -> Result<()> {
        let fixture = private_test_directory()?;
        let detached = fixture.path().join("detached");
        let legacy = Ledger::create_or_open(&detached)?;
        assert_eq!(pragma(&legacy.0, "application_id")?, APPLICATION_ID);
        legacy.create_program("Legacy Program")?;
        drop(legacy);

        let director = fixture.path().join("director");
        crate::director::report(Some(&director), true)?;
        fs::copy(detached.join(DATABASE), director.join(DATABASE))?;
        let legacy = Ledger::create_or_open(&director)?;
        assert_eq!(pragma(&legacy.0, "application_id")?, APPLICATION_ID);
        let origin_rows: i64 = legacy.0.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name = 'director_ledger_origin'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(origin_rows, 0);
        let mut listing = Vec::new();
        Ledger::open_read_only(&director)?.write_organization(&mut listing)?;
        assert_eq!(listing, b"Program Legacy Program\n");
        Ok(())
    }

    const SCOPE: Scope = Scope {
        program: "Synthetic program",
        cell: "Clamp",
    };
    const OTHER_CELL: Scope = Scope {
        program: SCOPE.program,
        cell: "Invert",
    };
    const DROP_ORGANIZATION: &str = "DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; DROP TABLE director_component_passes; DROP TABLE inference_named_source_disclosures; DROP TABLE named_source_disclosures; DROP TABLE named_source_grants; DROP TABLE named_source_revisions; DROP TABLE director_execution_recoveries; DROP TABLE inference_cost_holds; DROP TABLE program_inference_cost_rates; DROP TABLE program_inference_cost_limits; DROP TABLE inference_token_holds; DROP TABLE program_inference_token_limits; DROP TABLE program_inference_request_limits; DROP TABLE program_memory_limits; DROP TABLE program_worker_limits; DROP TABLE director_assembly_feedback_sends; DROP TABLE director_assembly_feedback; DROP TABLE director_assembly_inputs; DROP TABLE director_source_disclosures; DROP TABLE director_source_grants; DROP TABLE director_source_revisions; DROP TABLE inference_archive_disclosures; DROP TABLE director_commission_reservations; DROP TABLE director_commission_budgets; DROP TABLE director_contractor_runs; DROP TABLE director_contractor_reviews; DROP TABLE director_checkpoint_reviews; DROP TABLE director_checkpoint_restrictions; DROP TABLE director_information_clearances; DROP TABLE director_information_requests; DROP TABLE director_archive_proposal_grants; DROP TABLE director_commission_denials; DROP TABLE director_commission_reviews; DROP TRIGGER director_release_no_update; DROP TRIGGER director_release_no_delete; DROP TABLE director_release_denials; DROP TABLE director_release_reviews; DROP TABLE director_execution_runs; DROP TABLE director_assignment_reviews; DROP TABLE director_mission_revisions; DROP TABLE inference_completions; DROP TABLE inference_requests; DROP TABLE inference_bindings; DROP TABLE inference_approvals; DROP TABLE release_exposure_denials; DROP VIEW lineage_cell_exposure; DROP VIEW execution_lineages; DROP TABLE lineage_limits; DROP TABLE checkpoint_resumes; DROP TABLE checkpoint_approvals; DROP TABLE task_checkpoints; DROP TABLE assembly_runs; DROP TABLE artifact_cell_restrictions; DROP VIEW archive_worker_revisions; DROP VIEW execution_cell_restrictions; DROP VIEW archive_revision_restrictions; DROP TABLE archive_proposal_restrictions; DROP TABLE archive_disclosed_revisions; DROP TABLE archive_disclosures; DROP TABLE archive_acceptances; DROP TABLE archive_proposals; DROP TABLE archive_execution_grants; DROP TABLE archive_assignment_grants; DROP TABLE archive_revisions; DROP TABLE release_requests; DROP TABLE release_approvals; DROP TABLE execution_revocations; DROP TABLE commissions; DROP TABLE commission_grants; DROP TABLE execution_cells; DROP TABLE assignment_cells; DROP TABLE cells; DROP TABLE programs;";

    #[test]
    fn lineage_limit_survives_retries_and_is_shared_by_commission_children() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let parent = TaskCapsule::new(1, grant, "parent")?;
        let child = TaskCapsule::new(2, grant, "child")?;
        let first_source = TaskCapsule::new(3, grant, "initial source")?;
        let second_source = TaskCapsule::new(4, grant, "another source")?;
        let extra_cell = Scope {
            program: SCOPE.program,
            cell: "Severity",
        };
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(
            &[
                (&parent, SCOPE),
                (&child, SCOPE),
                (&first_source, OTHER_CELL),
                (&second_source, extra_cell),
            ],
            Some((1, 2)),
        )?;
        ledger.approve_lineage_limit(1, 2)?;
        let first = ledger.begin_disclosure(&first_source, OTHER_CELL, 100, None)?;
        let second = ledger.begin_disclosure(&second_source, extra_cell, 101, None)?;
        let original = ledger.begin_disclosure(&parent, SCOPE, 102, None)?;
        for execution in [first, second, original] {
            ledger.acknowledge(execution)?;
        }
        ledger.record_completed_artifact(first, &first_source, b"first source")?;
        ledger.record_completed_artifact(second, &second_source, b"second source")?;
        ledger.approve_release(3, b"first source", 1, b"first approved")?;
        ledger.approve_release(4, b"second source", 1, b"second approved")?;
        ledger.approve_release(4, b"second source", 2, b"child approved")?;
        let request = ledger.request_release(first, original)?;
        assert!(ledger.take_release(request, original)?.is_some());
        let delegated = ledger.begin_disclosure(&child, SCOPE, 103, Some(original))?;
        ledger.acknowledge(delegated)?;
        let request = ledger.request_release(second, delegated)?;
        assert_eq!(
            ledger
                .take_release(request, delegated)
                .err()
                .unwrap()
                .to_string(),
            "release would exceed the lineage Cell exposure limit"
        );
        drop(ledger);

        let mut ledger = Ledger::open_for_launch(directory.path())?;
        let retry = ledger.begin_disclosure(&parent, SCOPE, 104, None)?;
        ledger.acknowledge(retry)?;
        let request = ledger.request_release(second, retry)?;
        assert_eq!(
            ledger
                .take_release(request, retry)
                .err()
                .unwrap()
                .to_string(),
            "release would exceed the lineage Cell exposure limit"
        );
        assert!(ledger.take_release(request, retry)?.is_none());
        let count: u32 = ledger.0.query_row(
            "SELECT COUNT(*) FROM lineage_cell_exposure WHERE lineage = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(count, 2);
        Ok(())
    }

    #[test]
    fn checkpoint_restore_requires_seal_and_exact_one_use_approval() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let capsule = TaskCapsule::new(1, grant, "source")?;
        let crossed = TaskCapsule::new(
            2,
            SourceRevision {
                revision: 5,
                ..grant
            },
            "another revision",
        )?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&capsule, SCOPE), (&crossed, SCOPE)], None)?;
        let first = ledger.begin_disclosure(&capsule, SCOPE, 100, None)?;
        ledger.acknowledge(first)?;
        ledger.capture_checkpoint(first, b"bounded draft")?;
        assert!(ledger.checkpoint(first).is_err());
        ledger.seal_checkpoint(first)?;
        drop(ledger);
        let mut ledger = Ledger::open_for_launch(directory.path())?;
        let checkpoint = ledger.checkpoint(first)?;
        assert_eq!(checkpoint.capsule, capsule);
        assert_eq!(checkpoint.contents, b"bounded draft");
        assert!(
            ledger
                .require_checkpoint_approval(first, &checkpoint.digest)
                .is_err()
        );
        ledger.approve_checkpoint(first, &checkpoint.digest)?;
        let other = ledger.begin_disclosure(&crossed, SCOPE, 101, None)?;
        assert!(
            ledger
                .begin_checkpoint_resume(first, other, &checkpoint.digest)
                .is_err()
        );
        let replacement = ledger.begin_disclosure(&capsule, SCOPE, 102, None)?;
        ledger.begin_checkpoint_resume(first, replacement, &checkpoint.digest)?;
        ledger.acknowledge_checkpoint_resume(replacement)?;
        assert!(ledger.acknowledge_checkpoint_resume(replacement).is_err());
        ledger.record_completed_artifact(replacement, &capsule, &checkpoint.contents)?;
        assert!(
            ledger
                .require_checkpoint_approval(first, &checkpoint.digest)
                .is_err()
        );
        assert!(ledger.artifact(first).is_err());
        assert_eq!(ledger.artifact(replacement)?.contents, b"bounded draft");
        Ok(())
    }

    #[test]
    fn assembly_runs_require_exact_review_and_preserve_terminal_outcomes() -> Result<()> {
        let directory = private_test_directory()?;
        let ledger = Ledger::create_or_open(directory.path())?;
        let stage_manifest = b"approved staging manifest with exact restrictions";
        let compile_manifest = b"approved compilation manifest with exact restrictions";
        assert!(ledger.begin_assembly(stage_manifest, false).is_err());
        ledger.approve_assembly(stage_manifest)?;
        ledger.approve_assembly(compile_manifest)?;
        let staged = ledger.begin_assembly(stage_manifest, false)?;
        let interrupted = ledger.begin_assembly(stage_manifest, false)?;
        let tested = ledger.begin_assembly(compile_manifest, true)?;
        let failed = ledger.begin_assembly(compile_manifest, true)?;
        ledger.finish_assembly(staged, true)?;
        ledger.finish_assembly(tested, true)?;
        ledger.finish_assembly(failed, false)?;
        assert!(ledger.finish_assembly(failed, true).is_err());
        drop(ledger);

        let reopened = Ledger::open_read_only(directory.path())?;
        let mut statement = reopened
            .0
            .prepare("SELECT id, mode, manifest, succeeded FROM assembly_runs ORDER BY id")?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<bool>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            rows,
            [
                (staged, "stage".into(), stage_manifest.to_vec(), Some(true)),
                (interrupted, "stage".into(), stage_manifest.to_vec(), None),
                (
                    tested,
                    "compile".into(),
                    compile_manifest.to_vec(),
                    Some(true)
                ),
                (
                    failed,
                    "compile".into(),
                    compile_manifest.to_vec(),
                    Some(false)
                ),
            ]
        );
        Ok(())
    }

    #[test]
    fn unconfirmed_cross_cell_release_restricts_later_archive_output() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let producer = TaskCapsule::new(1, grant, "producer")?;
        let receiver = TaskCapsule::new(2, grant, "receiver")?;
        let peer = TaskCapsule::new(3, grant, "peer with no page grant")?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(
            &[
                (&producer, SCOPE),
                (&receiver, OTHER_CELL),
                (&peer, OTHER_CELL),
            ],
            None,
        )?;
        ledger.publish_archive(&ArchiveRevision {
            page: 1,
            revision: 1,
            scope: OTHER_CELL,
            director_only: false,
            title: "Notes",
            body: "existing",
        })?;
        ledger.grant_archive(2, 1, 1)?;
        let source = ledger.begin_disclosure(&producer, SCOPE, 100, None)?;
        let recipient = ledger.begin_disclosure(&receiver, OTHER_CELL, 101, None)?;
        ledger.acknowledge(source)?;
        ledger.acknowledge(recipient)?;
        ledger.record_completed_artifact(source, &producer, b"source evidence")?;
        ledger.record_completed_artifact(recipient, &receiver, b"recipient evidence")?;
        ledger.approve_release(1, b"source evidence", 2, b"approved output")?;
        ledger.approve_lineage_limit(2, 2)?;
        let release = ledger.request_release(source, recipient)?;
        assert!(ledger.take_release(release, recipient)?.is_some());
        let early =
            ledger.record_completed_artifact(recipient, &receiver, b"recipient evidence")?;
        let late_execution = ledger.begin_disclosure(&receiver, OTHER_CELL, 103, None)?;
        ledger.acknowledge(late_execution)?;
        let late_release = ledger.request_release(source, late_execution)?;
        assert!(ledger.take_release(late_release, late_execution)?.is_some());
        let late =
            ledger.record_completed_artifact(late_execution, &receiver, b"recipient evidence")?;
        assert_eq!(early, late);
        assert_eq!(
            ledger
                .artifact(recipient)?
                .restrictions
                .iter()
                .map(|scope| scope.cell.as_str())
                .collect::<Vec<_>>(),
            ["Invert"]
        );
        assert_eq!(
            ledger
                .artifact(late_execution)?
                .restrictions
                .iter()
                .map(|scope| scope.cell.as_str())
                .collect::<Vec<_>>(),
            ["Clamp", "Invert"]
        );
        let proposal = ledger
            .propose_archive(recipient, 1, 1, "an edited note")?
            .ok_or("missing proposal")?;
        let review = ledger.archive_proposal_preview(proposal)?;
        assert!(review.contains("Cell Clamp"));
        assert!(review.contains("Cell Invert"));
        assert_eq!(
            ledger.accept_archive_proposal(proposal, review.as_bytes())?,
            2
        );
        assert!(ledger.grant_archive(3, 1, 2).is_err());
        ledger.grant_archive(3, 1, 1)?;
        let peer_execution = ledger.begin_disclosure(&peer, OTHER_CELL, 102, None)?;
        assert_eq!(Ledger::read_archive(&ledger.0, peer_execution, 1, 2)?, None);
        assert_eq!(
            Ledger::read_archive(&ledger.0, peer_execution, 1, 1)?.as_deref(),
            Some("existing")
        );
        Ok(())
    }

    #[test]
    fn archive_disclosure_persists_exact_bytes_and_denials_create_no_attempt() -> Result<()> {
        let directory = private_test_directory()?;
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved",
        )?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&capsule, SCOPE)], None)?;
        ledger.publish_archive(&ArchiveRevision {
            page: 1,
            revision: 1,
            scope: SCOPE,
            director_only: false,
            title: "Notes",
            body: "exact markdown",
        })?;
        ledger.grant_archive(1, 1, 1)?;
        let execution = ledger.begin_disclosure(&capsule, SCOPE, 100, None)?;
        let other = ledger.begin_disclosure(&capsule, SCOPE, 101, None)?;
        assert!(ledger.issue_archive_search(execution, "notes").is_err());
        ledger.acknowledge(execution)?;
        ledger.acknowledge(other)?;
        assert!(ledger.issue_archive_read(execution, 1, 2)?.is_none());
        assert!(ledger.issue_archive_read(execution, 99, 1)?.is_none());
        assert!(ledger.issue_archive_search(execution, " ").is_err());
        assert!(ledger.issue_archive_search(execution, "notes\n").is_err());
        assert!(
            ledger
                .issue_archive_search(execution, &"x".repeat(129))
                .is_err()
        );
        let search = ledger.issue_archive_search(execution, "notes")?;
        let markdown = ledger
            .issue_archive_read(execution, 1, 1)?
            .ok_or("expected admitted revision")?;
        assert_eq!(search.payload, b"1@1 | Notes\n");
        assert_eq!(markdown.payload, b"exact markdown");
        assert!(
            ledger
                .acknowledge_archive(search.id, other, &search.payload)
                .is_err()
        );
        assert!(
            ledger
                .acknowledge_archive(search.id, execution, b"altered")
                .is_err()
        );
        ledger.acknowledge_archive(search.id, execution, &search.payload)?;
        assert!(
            ledger
                .acknowledge_archive(search.id, execution, &search.payload)
                .is_err()
        );
        drop(ledger);

        let reopened = Ledger::open_read_only(directory.path())?;
        let mut statement = reopened.0.prepare(
            "SELECT d.execution, d.kind, d.payload, d.acknowledged_at IS NOT NULL, r.page, r.revision
             FROM archive_disclosures AS d JOIN archive_disclosed_revisions AS r ON d.id = r.disclosure
             ORDER BY d.id",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, u32>(4)?,
                    row.get::<_, u32>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            rows,
            [
                (execution, "metadata".to_owned(), search.payload, true, 1, 1),
                (
                    execution,
                    "markdown".to_owned(),
                    markdown.payload,
                    false,
                    1,
                    1
                ),
            ]
        );
        let attempts: u32 =
            reopened
                .0
                .query_row("SELECT count(*) FROM archive_disclosures", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(attempts, 2);
        Ok(())
    }

    #[test]
    fn archive_acceptance_is_exact_transactional_and_preserves_grants() -> Result<()> {
        let directory = private_test_directory()?;
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved",
        )?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&capsule, SCOPE)], None)?;
        ledger.publish_archive(&ArchiveRevision {
            page: 1,
            revision: 1,
            scope: SCOPE,
            director_only: false,
            title: "Notes",
            body: "initial",
        })?;
        ledger.grant_archive(1, 1, 1)?;
        let first = ledger.begin_disclosure(&capsule, SCOPE, 100, None)?;
        let second = ledger.begin_disclosure(&capsule, SCOPE, 101, None)?;
        assert_eq!(
            ledger.propose_archive(first, 1, 1, "without evidence")?,
            None
        );
        ledger.acknowledge(first)?;
        ledger.acknowledge(second)?;
        ledger.record_completed_artifact(first, &capsule, b"verified")?;
        ledger.record_completed_artifact(second, &capsule, b"verified independently")?;
        let proposed = ledger
            .propose_archive(first, 1, 1, "first edit")?
            .ok_or("expected first proposal")?;
        let competing = ledger
            .propose_archive(second, 1, 1, "competing edit")?
            .ok_or("expected competing proposal")?;
        let exact = ledger.archive_proposal_preview(proposed)?;
        assert!(
            ledger
                .accept_archive_proposal(proposed, b"changed review")
                .is_err()
        );
        assert_eq!(ledger.next_archive_revision(1)?, 2);
        assert_eq!(
            ledger.accept_archive_proposal(proposed, exact.as_bytes())?,
            2
        );
        let stale = ledger.archive_proposal_preview(competing)?;
        assert!(
            ledger
                .accept_archive_proposal(competing, stale.as_bytes())
                .is_err()
        );
        let replacement = ledger.begin_disclosure(&capsule, SCOPE, 102, None)?;
        for execution in [first, second, replacement] {
            assert_eq!(Ledger::read_archive(&ledger.0, execution, 1, 2)?, None);
            assert_eq!(
                Ledger::read_archive(&ledger.0, execution, 1, 1)?.as_deref(),
                Some("initial")
            );
        }
        assert_eq!(ledger.next_archive_revision(1)?, 3);
        Ok(())
    }

    #[test]
    fn archive_is_revision_bound_and_filters_before_search() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let approved = TaskCapsule::new(1, grant, "approved assignment")?;
        let other = TaskCapsule::new(2, grant, "other assignment")?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&approved, SCOPE), (&other, SCOPE)], None)?;
        let mut page = ArchiveRevision {
            page: 1,
            revision: 1,
            scope: SCOPE,
            director_only: false,
            title: "Shared contract",
            body: "approved body",
        };
        ledger.publish_archive(&page)?;
        ledger.grant_archive(1, 1, 1)?;
        let recipient = ledger.begin_disclosure(&approved, SCOPE, 100, None)?;
        let sibling = ledger.begin_disclosure(&other, SCOPE, 101, None)?;
        let baseline = Ledger::search_archive(&ledger.0, recipient, "contract")?;
        assert_eq!(baseline, vec![(1, 1, "Shared contract".to_owned())]);
        ledger.grant_archive(2, 1, 1)?;
        assert!(Ledger::search_archive(&ledger.0, sibling, "contract")?.is_empty());
        page.revision = 2;
        page.body = "new body";
        ledger.publish_archive(&page)?;
        assert!(ledger.grant_archive(1, 1, 2).is_err());
        page.page = 2;
        page.revision = 1;
        page.director_only = true;
        ledger.publish_archive(&page)?;
        assert!(ledger.grant_archive(2, 2, 1).is_err());
        assert_eq!(
            Ledger::search_archive(&ledger.0, recipient, "contract")?,
            baseline
        );
        assert_eq!(
            Ledger::read_archive(&ledger.0, recipient, 1, 1)?.as_deref(),
            Some("approved body")
        );
        for (page, revision) in [(1, 2), (2, 1), (999, 1)] {
            assert_eq!(
                Ledger::read_archive(&ledger.0, recipient, page, revision)?,
                None
            );
        }
        ledger.revoke_execution_tree(recipient)?;
        assert!(Ledger::search_archive(&ledger.0, recipient, "contract")?.is_empty());
        assert_eq!(Ledger::read_archive(&ledger.0, recipient, 1, 1)?, None);
        Ok(())
    }

    #[test]
    fn release_binds_exact_source_and_execution_and_survives_reopen() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let producer = TaskCapsule::new(1, grant, "producer")?;
        let receiver = TaskCapsule::new(2, grant, "receiver")?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&producer, SCOPE), (&receiver, OTHER_CELL)], None)?;
        let source = ledger.begin_disclosure(&producer, SCOPE, 100, None)?;
        let recipient = ledger.begin_disclosure(&receiver, OTHER_CELL, 101, None)?;
        let replacement = ledger.begin_disclosure(&receiver, OTHER_CELL, 102, None)?;
        ledger.acknowledge(source)?;
        ledger.acknowledge(recipient)?;
        ledger.acknowledge(replacement)?;
        ledger.record_completed_artifact(source, &producer, b"exact revision")?;
        let request = ledger.request_release(source, recipient)?;
        assert_eq!(ledger.take_release(request, recipient)?, None);
        ledger.approve_release(1, b"another revision", 2, b"fixture contract")?;
        ledger.approve_lineage_limit(2, 2)?;
        assert_eq!(ledger.take_release(request, recipient)?, None);
        ledger.approve_release(1, b"exact revision", 2, b"fixture contract")?;
        ledger
            .0
            .execute("UPDATE release_approvals SET expires_at = 0", [])?;
        assert_eq!(ledger.take_release(request, recipient)?, None);
        ledger.approve_release(1, b"exact revision", 2, b"fixture contract")?;
        assert_eq!(ledger.take_release(request, replacement)?, None);
        assert_eq!(
            ledger.take_release(request, recipient)?.as_deref(),
            Some(b"fixture contract".as_slice())
        );
        assert!(ledger.acknowledge_release(request, replacement).is_err());
        ledger.acknowledge_release(request, recipient)?;
        drop(ledger);
        let mut reopened = Ledger::open_for_launch(directory.path())?;
        assert_eq!(reopened.take_release(request, recipient)?, None);
        assert!(reopened.request_release(source, recipient).is_err());
        let second = reopened.request_release(source, replacement)?;
        reopened.revoke_execution_tree(replacement)?;
        assert_eq!(reopened.take_release(second, replacement)?, None);
        Ok(())
    }

    #[test]
    fn revocation_survives_reopen_and_prevents_late_disclosure_and_artifacts() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let parent = TaskCapsule::new(1, grant, "parent")?;
        let child = TaskCapsule::new(2, grant, "child")?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&parent, SCOPE), (&child, SCOPE)], Some((1, 2)))?;
        let first = ledger.begin_disclosure(&parent, SCOPE, 100, None)?;
        let unused = ledger.begin_disclosure(&parent, SCOPE, 101, None)?;
        let unrelated = ledger.begin_disclosure(&parent, SCOPE, 102, None)?;
        ledger.acknowledge(first)?;
        ledger.acknowledge(unused)?;
        assert!(ledger.may_commission(unused, &child, SCOPE)?);
        let second = ledger.begin_disclosure(&child, SCOPE, 103, Some(first))?;
        ledger.revoke_execution_tree(first)?;
        ledger.revoke_execution_tree(first)?;
        ledger.revoke_execution_tree(unused)?;
        drop(ledger);

        let mut reopened = Ledger::open_for_launch(directory.path())?;
        assert!(reopened.require_active_execution(first).is_err());
        assert!(reopened.require_active_execution(second).is_err());
        assert!(reopened.acknowledge(second).is_err());
        assert!(
            reopened
                .record_completed_artifact(first, &parent, b"late")
                .is_err()
        );
        assert!(!reopened.may_commission(unused, &child, SCOPE)?);
        assert!(
            reopened
                .begin_disclosure(&child, SCOPE, 104, Some(unused))
                .is_err()
        );
        reopened.require_active_execution(unrelated)?;
        reopened.acknowledge(unrelated)?;
        Ok(())
    }

    #[test]
    fn commission_requires_an_acknowledged_parent_and_exact_cell_and_revision() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let parent = TaskCapsule::new(1, grant, "parent")?;
        let child = TaskCapsule::new(2, grant, "independent child")?;
        let wider = TaskCapsule::new(
            3,
            SourceRevision {
                revision: 5,
                ..grant
            },
            "wrong revision",
        )?;
        let crossed = TaskCapsule::new(4, grant, "wrong Cell")?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        let other_parent = TaskCapsule::new(5, grant, "another root")?;
        let third_parent = TaskCapsule::new(6, grant, "third root")?;
        let grandchild = TaskCapsule::new(7, grant, "grandchild")?;
        ledger.approve_all(
            &[
                (&parent, SCOPE),
                (&child, SCOPE),
                (&wider, SCOPE),
                (&crossed, OTHER_CELL),
                (&other_parent, SCOPE),
                (&third_parent, SCOPE),
                (&grandchild, SCOPE),
            ],
            Some((1, 2)),
        )?;
        ledger.approve_all(&[], Some((5, 3)))?;
        ledger.approve_all(&[], Some((6, 4)))?;
        ledger.approve_all(&[], Some((2, 7)))?;
        let first = ledger.begin_disclosure(&parent, SCOPE, 100, None)?;
        assert!(!ledger.may_commission(first, &child, SCOPE)?);
        assert!(ledger.begin_disclosure(&child, SCOPE, 101, None).is_err());
        ledger.acknowledge(first)?;
        assert!(!ledger.may_commission(first, &child, OTHER_CELL)?);
        assert!(ledger.may_commission(first, &child, SCOPE)?);
        let second = ledger.begin_disclosure(&child, SCOPE, 101, Some(first))?;
        ledger.acknowledge(second)?;
        assert!(
            ledger
                .begin_disclosure(&child, SCOPE, 102, Some(first))
                .is_err()
        );
        assert!(
            ledger
                .begin_disclosure(&grandchild, SCOPE, 102, Some(second))
                .is_err()
        );
        let wider_parent = ledger.begin_disclosure(&other_parent, SCOPE, 102, None)?;
        ledger.acknowledge(wider_parent)?;
        assert!(!ledger.may_commission(wider_parent, &wider, SCOPE)?);
        let crossed_parent = ledger.begin_disclosure(&third_parent, SCOPE, 103, None)?;
        ledger.acknowledge(crossed_parent)?;
        assert!(!ledger.may_commission(crossed_parent, &crossed, OTHER_CELL)?);
        assert_eq!(ledger.disclosures()?[1].parent_execution, Some(first));
        Ok(())
    }

    #[test]
    fn approvals_bind_exact_bytes_and_reopening_distinguishes_unconfirmed_deliveries() -> Result<()>
    {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let approved = TaskCapsule::new(101, grant, "approved brief")?;
        let changed = TaskCapsule::new(101, grant, "modified brief")?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        assert!(
            ledger
                .begin_disclosure(&approved, SCOPE, 100, None)
                .is_err()
        );
        ledger.approve_all(&[(&approved, SCOPE)], None)?;
        ledger.approve_all(&[(&approved, SCOPE)], None)?;
        assert!(
            ledger
                .approve_all(&[(&approved, OTHER_CELL)], None)
                .is_err()
        );
        assert!(ledger.approved_capsule(&approved, OTHER_CELL).is_err());
        assert!(
            ledger
                .begin_disclosure(&approved, OTHER_CELL, 100, None)
                .is_err()
        );
        let cell_count: u32 = ledger
            .0
            .query_row("SELECT count(*) FROM cells", [], |row| row.get(0))?;
        assert_eq!(cell_count, 1);
        assert!(ledger.approve_all(&[(&changed, SCOPE)], None).is_err());
        let new = TaskCapsule::new(102, grant, "another requested brief")?;
        assert!(
            ledger
                .approve_all(&[(&new, SCOPE), (&changed, SCOPE)], None)
                .is_err()
        );
        assert!(ledger.approved_capsule(&new, SCOPE).is_err());
        assert_eq!(ledger.approved_capsule(&approved, SCOPE)?, approved);
        assert!(ledger.begin_disclosure(&changed, SCOPE, 100, None).is_err());
        let first = ledger.begin_disclosure(&approved, SCOPE, 100, None)?;
        let second = ledger.begin_disclosure(&approved, SCOPE, 101, None)?;
        ledger.acknowledge(first)?;
        assert!(ledger.acknowledge(first).is_err());
        drop(ledger);

        let records = Ledger::open_read_only(directory.path())?.disclosures()?;
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].execution, first);
        assert_eq!(records[1].execution, second);
        assert!(records[0].acknowledged);
        assert!(!records[1].acknowledged);
        assert_eq!(records[0].capsule, approved);
        assert_eq!(records[1].capsule, approved);
        assert_eq!(
            records[0].scope,
            Some(Scope {
                program: SCOPE.program.to_owned(),
                cell: SCOPE.cell.to_owned(),
            })
        );
        Ok(())
    }

    #[test]
    fn artifacts_bind_acknowledged_executions_deduplicate_and_detect_tampering() -> Result<()> {
        let directory = private_test_directory()?;
        let approved = TaskCapsule::new(
            101,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&approved, SCOPE)], None)?;
        let first = ledger.begin_disclosure(&approved, SCOPE, 100, None)?;
        let retry = ledger.begin_disclosure(&approved, SCOPE, 101, None)?;
        ledger.acknowledge(first)?;
        assert!(
            ledger
                .record_completed_artifact(retry, &approved, b"source")
                .is_err()
        );
        assert!(
            ledger
                .record_completed_artifact(first, &approved, &vec![0; MAX_ARTIFACT_BYTES + 1])
                .is_err()
        );
        let digest = ledger.record_completed_artifact(first, &approved, b"source")?;
        assert!(
            ledger
                .record_completed_artifact(first, &approved, b"other")
                .is_err()
        );
        ledger.acknowledge(retry)?;
        assert_eq!(
            ledger.record_completed_artifact(retry, &approved, b"source")?,
            digest
        );
        let count: i64 =
            ledger
                .0
                .query_row("SELECT count(*) FROM artifact_objects", [], |row| {
                    row.get(0)
                })?;
        assert_eq!(count, 1);
        let rows = Ledger::open_read_only(directory.path())?.artifacts()?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].execution, first);
        assert_eq!(rows[1].execution, retry);
        assert_eq!(rows[1].capsule, approved);
        assert_eq!(rows[1].contents, b"source");
        ledger
            .0
            .execute("UPDATE artifact_objects SET contents = x'616c74657221'", [])?;
        let error = Ledger::open_read_only(directory.path())?
            .artifacts()
            .err()
            .unwrap();
        assert!(error.to_string().contains("failed integrity verification"));
        Ok(())
    }

    #[test]
    fn artifact_capsule_must_be_bounded_and_match_its_assignment() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let approved = TaskCapsule::new(101, grant, &"x".repeat(4096))?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&approved, SCOPE)], None)?;
        let execution = ledger.begin_disclosure(&approved, SCOPE, 100, None)?;
        ledger.acknowledge(execution)?;
        ledger.record_completed_artifact(execution, &approved, b"source")?;
        assert_eq!(ledger.artifact(execution)?.capsule, approved);

        ledger
            .0
            .execute_batch("DROP TRIGGER approvals_no_update;")?;
        ledger.0.execute(
            "UPDATE approvals SET capsule = zeroblob(?1) WHERE assignment = ?2",
            params![
                TaskCapsule::MAX_ENCODED_BYTES as i64 + 1,
                approved.assignment()
            ],
        )?;
        assert_eq!(
            ledger.artifact(execution).err().unwrap().to_string(),
            format!(
                "stored artifact capsule is missing or exceeds its bounds for execution {execution}"
            )
        );

        ledger.0.execute(
            "UPDATE approvals SET capsule = X'0000000001' WHERE assignment = ?1",
            [approved.assignment()],
        )?;
        assert_eq!(
            ledger.artifact(execution).err().unwrap().to_string(),
            format!("stored artifact capsule is invalid for execution {execution}")
        );

        let mut wrong = Vec::new();
        TaskCapsule::new(102, grant, "another assignment")?.write(&mut wrong)?;
        ledger.0.execute(
            "UPDATE approvals SET capsule = ?1 WHERE assignment = ?2",
            params![wrong, approved.assignment()],
        )?;
        assert_eq!(
            ledger.artifact(execution).err().unwrap().to_string(),
            format!(
                "stored artifact capsule does not match the Assignment for execution {execution}"
            )
        );
        Ok(())
    }

    #[test]
    fn managed_proposal_commits_with_artifact_and_respects_stop() -> Result<()> {
        use area51::{agent::ArchiveProposal, protocol::ArchiveRef};
        let directory = private_test_directory()?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.create_program(SCOPE.program)?;
        ledger.create_cell(SCOPE.program, SCOPE.cell)?;
        ledger.publish_archive(&ArchiveRevision {
            page: 1,
            revision: 1,
            scope: SCOPE,
            director_only: false,
            title: "Contract",
            body: "old",
        })?;
        let capsule = TaskCapsule::new(
            711,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 42,
            },
            "synthetic",
        )?;
        let reference = ArchiveRef {
            page: 1,
            revision: 1,
        };
        let archive = ledger.reviewable_archive(SCOPE, reference)?;
        ledger.approve_director_assignment(
            &capsule,
            SCOPE,
            &[1; 32],
            AssignmentGrants {
                archive: Some(&archive),
                archive_proposal: true,
                ..Default::default()
            },
        )?;
        assert!(
            ledger
                .approve_director_assignment(
                    &capsule,
                    SCOPE,
                    &[1; 32],
                    AssignmentGrants {
                        archive: Some(&archive),
                        ..Default::default()
                    }
                )
                .is_err()
        );
        let first = ledger.begin_director_execution(&capsule, SCOPE, 100, "a51-struct01", None)?;
        ledger.acknowledge(first)?;
        let proposal = ArchiveProposal {
            base: reference,
            markdown: "pending".into(),
        };
        assert!(ledger.archive_proposal_allowed(first, reference)?);
        assert!(!ledger.archive_proposal_allowed(
            first,
            ArchiveRef {
                revision: 2,
                ..reference
            }
        )?);
        ledger.request_director_stop(first)?;
        assert!(
            ledger.finish_director_execution(first, &capsule, Some(b"late"), Some(&proposal))?
                == (DirectorExecutionOutcome::Stopped, None)
        );
        assert!(ledger.artifact(first).is_err());
        assert!(ledger.archive_proposal_preview(1).is_err());

        for (pid, scratch, allow_first, expected_checks) in [
            (102, "a51-struct03", false, 1),
            (103, "a51-struct04", true, 2),
        ] {
            let denied = ledger.begin_director_execution(&capsule, SCOPE, pid, scratch, None)?;
            ledger.acknowledge(denied)?;
            let checks = std::cell::Cell::new(0);
            let result = ledger.settle_director_execution(
                denied,
                &capsule,
                Some(b"discarded"),
                Some(&proposal),
                None,
                || {
                    let count = checks.get();
                    checks.set(count + 1);
                    count == 0 && allow_first
                },
            )?;
            assert!(result == (DirectorExecutionOutcome::Failed, None));
            assert_eq!(checks.get(), expected_checks);
            assert!(ledger.artifact(denied).is_err());
            assert!(ledger.archive_proposal_preview(1).is_err());
        }

        let second = ledger.begin_director_execution(&capsule, SCOPE, 101, "a51-struct02", None)?;
        ledger.acknowledge(second)?;
        let wrong = ArchiveProposal {
            base: ArchiveRef {
                revision: 2,
                ..reference
            },
            markdown: "wrong".into(),
        };
        assert!(
            ledger
                .finish_director_execution(second, &capsule, Some(b"late"), Some(&wrong))
                .is_err()
        );
        assert!(ledger.artifact(second).is_err());
        assert!(ledger.archive_proposal_preview(1).is_err());
        assert!(
            ledger.finish_director_execution(second, &capsule, Some(b"kept"), Some(&proposal))?
                == (DirectorExecutionOutcome::Completed, Some(1))
        );
        let review = ledger.archive_proposal_preview(1)?;
        assert!(review.contains("pending"));
        assert!(ledger.propose_archive(second, 1, 1, "bypass").is_err());
        ledger.revoke_execution_tree(second)?;
        assert!(
            ledger
                .accept_archive_proposal(1, review.as_bytes())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn director_review_fences_archive_grants_to_exact_approved_revision() -> Result<()> {
        use area51::protocol::ArchiveRef;

        let directory = private_test_directory()?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.create_program(SCOPE.program)?;
        ledger.create_cell(SCOPE.program, SCOPE.cell)?;
        for (page, revision, director_only, body) in [
            (1, 1, false, "old"),
            (1, 2, false, "new"),
            (2, 1, true, "private"),
        ] {
            ledger.publish_archive(&ArchiveRevision {
                page,
                revision,
                scope: SCOPE,
                director_only,
                title: "Contract",
                body,
            })?;
        }
        let a = TaskCapsule::new(
            700,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 42,
            },
            "synthetic",
        )?;
        assert!(
            ledger
                .reviewable_archive(
                    SCOPE,
                    ArchiveRef {
                        page: 2,
                        revision: 1
                    }
                )
                .is_err()
        );
        let old = ledger.reviewable_archive(
            SCOPE,
            ArchiveRef {
                page: 1,
                revision: 1,
            },
        )?;
        let new = ledger.reviewable_archive(
            SCOPE,
            ArchiveRef {
                page: 1,
                revision: 2,
            },
        )?;
        ledger.approve_director_assignment(
            &a,
            SCOPE,
            &[1; 32],
            AssignmentGrants {
                archive: Some(&old),
                ..Default::default()
            },
        )?;
        assert!(
            ledger
                .approve_director_assignment(
                    &a,
                    SCOPE,
                    &[1; 32],
                    AssignmentGrants {
                        archive: Some(&new),
                        ..Default::default()
                    }
                )
                .is_err()
        );
        assert!(
            ledger
                .approve_director_assignment(
                    &a,
                    SCOPE,
                    &[1; 32],
                    crate::ledger::AssignmentGrants::default()
                )
                .is_err()
        );
        assert!(ledger.grant_archive(a.assignment(), 1, 2).is_err());
        assert!(ledger.begin_disclosure(&a, SCOPE, 100, None).is_err());
        let execution = ledger.begin_director_execution(&a, SCOPE, 100, "a51-struct01", None)?;
        ledger.acknowledge(execution)?;
        assert!(ledger.issue_archive_read(execution, 1, 2)?.is_none());
        let disclosure = ledger.issue_archive_read(execution, 1, 1)?.unwrap();
        assert_eq!(disclosure.payload, b"old");
        assert!(
            ledger
                .acknowledge_archive(disclosure.id, execution, b"new")
                .is_err()
        );
        ledger.acknowledge_archive(disclosure.id, execution, b"old")?;
        Ok(())
    }

    #[test]
    fn terminal_execution_interrupts_live_transport() -> Result<()> {
        use std::{sync::mpsc, time::Duration};

        let directory = private_test_directory()?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        let capsule = TaskCapsule::new(
            700,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 42,
            },
            "synthetic transport watch",
        )?;
        ledger.create_program(SCOPE.program)?;
        ledger.create_cell(SCOPE.program, SCOPE.cell)?;
        ledger.approve_director_assignment(
            &capsule,
            SCOPE,
            &[1; 32],
            AssignmentGrants::default(),
        )?;
        let execution =
            ledger.begin_director_execution(&capsule, SCOPE, 100, "a51-struct01", None)?;
        ledger.acknowledge(execution)?;
        let mut watch = Ledger::open_inference_stop_watch(directory.path())?;
        let (interrupt, interrupted) = mpsc::channel();

        let error = watch
            .with_execution_stop_watch(
                execution,
                move || {
                    let _ = interrupt.send(());
                },
                || -> io::Result<()> {
                    ledger
                        .finish_director_execution(execution, &capsule, Some(b"completed"), None)
                        .map_err(|error| io::Error::other(error.to_string()))?;
                    interrupted
                        .recv_timeout(Duration::from_secs(2))
                        .map_err(io::Error::other)
                },
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        // A completed execution remains usable as a historical lineage record.
        ledger.require_active_execution(execution)?;
        let refused: io::Result<()> = watch.with_execution_stop_watch(
            execution,
            || panic!("terminal execution started a stop watch"),
            || panic!("terminal execution started a transport operation"),
        );
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        Ok(())
    }

    #[test]
    fn exclusive_ledger_outage_identifies_the_watch_phase_and_interrupts_transport() -> Result<()> {
        use std::{sync::mpsc, time::Duration};

        let directory = private_test_directory()?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        let capsule = TaskCapsule::new(
            701,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "synthetic authority outage",
        )?;
        ledger.create_program(SCOPE.program)?;
        ledger.create_cell(SCOPE.program, SCOPE.cell)?;
        ledger.approve_director_assignment(
            &capsule,
            SCOPE,
            &[1; 32],
            AssignmentGrants::default(),
        )?;
        let execution =
            ledger.begin_director_execution(&capsule, SCOPE, 100, "a51-struct02", None)?;
        let mut watch = Ledger::open_inference_stop_watch(directory.path())?;
        let writer = Ledger::open_for_launch(directory.path())?;

        writer.0.execute_batch("BEGIN EXCLUSIVE")?;
        let denied: io::Result<()> = watch.with_execution_stop_watch(
            execution,
            || panic!("broker started before it could verify authority"),
            || panic!("dispatch started before authority was verified"),
        );
        writer.0.execute_batch("ROLLBACK")?;
        assert!(
            denied
                .unwrap_err()
                .to_string()
                .contains("execution authority unavailable before dispatch")
        );

        let (sender, receiver) = mpsc::channel();
        let denied = watch.with_execution_stop_watch(
            execution,
            move || {
                let _ = sender.send(());
            },
            || -> io::Result<()> {
                writer
                    .0
                    .execute_batch("BEGIN EXCLUSIVE")
                    .map_err(io::Error::other)?;
                let interrupted = receiver.recv_timeout(Duration::from_secs(2));
                writer
                    .0
                    .execute_batch("ROLLBACK")
                    .map_err(io::Error::other)?;
                interrupted.map_err(io::Error::other)
            },
        );
        assert!(
            denied
                .unwrap_err()
                .to_string()
                .contains("execution authority unavailable during dispatch")
        );
        ledger.require_active_execution(execution)?;
        Ok(())
    }

    #[test]
    fn managed_stop_serializes_with_artifact_publication() -> Result<()> {
        let directory = private_test_directory()?;
        let capsule = TaskCapsule::new(
            700,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 42,
            },
            "synthetic",
        )?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.create_program(SCOPE.program)?;
        ledger.create_cell(SCOPE.program, SCOPE.cell)?;
        ledger.approve_director_assignment(
            &capsule,
            SCOPE,
            &[1; 32],
            crate::ledger::AssignmentGrants::default(),
        )?;
        ledger
            .0
            .execute_batch("DROP TABLE director_claude_login_claims; DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics; DROP TABLE director_component_passes; DROP TABLE inference_named_source_disclosures; DROP TABLE named_source_disclosures; DROP TABLE named_source_grants; DROP TABLE named_source_revisions; ALTER TABLE director_assignment_reviews DROP COLUMN component_preset; ALTER TABLE director_assignment_reviews DROP COLUMN component_check; ALTER TABLE director_assignment_reviews DROP COLUMN replace_output; ALTER TABLE director_assignment_reviews DROP COLUMN expires_at; DROP TABLE director_execution_recoveries; DROP TABLE inference_cost_holds; DROP TABLE program_inference_cost_rates; DROP TABLE program_inference_cost_limits; DROP TABLE inference_token_holds; DROP TABLE program_inference_token_limits; DROP TABLE program_inference_request_limits; DROP TABLE program_memory_limits; DROP TABLE program_worker_limits; DROP TABLE director_assembly_feedback_sends; DROP TABLE director_assembly_feedback; DROP TABLE director_assembly_inputs; DROP TABLE director_source_disclosures; DROP TABLE director_source_grants; DROP TABLE director_source_revisions; DROP TABLE inference_archive_disclosures; DROP TABLE director_commission_reservations; DROP TABLE director_commission_budgets; DROP TABLE director_contractor_runs; DROP TABLE director_contractor_reviews; DROP TABLE director_checkpoint_reviews; DROP TABLE director_checkpoint_restrictions; DROP TABLE director_information_clearances; DROP TABLE director_information_requests; DROP TABLE director_archive_proposal_grants; DROP TABLE director_commission_denials; DROP TABLE director_commission_reviews; DROP TRIGGER director_release_no_update; DROP TRIGGER director_release_no_delete; DROP TABLE director_release_denials; DROP TABLE director_release_reviews; DROP TABLE director_execution_runs; PRAGMA user_version = 18;")?;
        drop(ledger);
        let mut ledger = Ledger::create_or_open(directory.path())?;
        let first = ledger.begin_director_execution(&capsule, SCOPE, 100, "a51-struct01", None)?;
        let second = ledger.begin_director_execution(&capsule, SCOPE, 101, "a51-struct02", None)?;
        ledger.acknowledge(first)?;
        ledger.acknowledge(second)?;
        let mut operator = Ledger::open_for_launch(directory.path())?;
        operator.request_director_stop(first)?;
        assert!(ledger.require_active_execution(first).is_err());
        assert!(ledger.director_execution(first)?.stop_requested);
        ledger.require_active_execution(second)?;
        assert!(
            ledger
                .record_completed_artifact(second, &capsule, b"bypass")
                .is_err()
        );
        assert!(
            ledger
                .finish_director_execution(first, &capsule, Some(b"late"), None)?
                .0
                == DirectorExecutionOutcome::Stopped
        );
        assert!(
            ledger
                .finish_director_execution(second, &capsule, Some(b"kept"), None)?
                .0
                == DirectorExecutionOutcome::Completed
        );
        assert!(operator.request_director_stop(second).is_err());
        assert_eq!(
            operator.director_execution(first)?.outcome.as_deref(),
            Some("stopped")
        );
        assert_eq!(
            operator.director_execution(second)?.outcome.as_deref(),
            Some("completed")
        );
        assert_eq!(operator.artifacts()?.len(), 1);
        assert_eq!(operator.artifact(second)?.contents, b"kept");
        Ok(())
    }

    #[test]
    fn migrates_v17_and_keeps_fixture_and_director_approvals_distinct() -> Result<()> {
        let directory = private_test_directory()?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let fixture = TaskCapsule::new(101, grant, "fixture")?;
        let authored = TaskCapsule::new(700, grant, "Director-authored task")?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&fixture, SCOPE)], None)?;
        ledger.record_mission(SCOPE.program, 0, "private note")?;
        ledger
            .0
            .execute_batch("DROP TABLE director_claude_login_claims; DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics; DROP TABLE director_component_passes; DROP TABLE inference_named_source_disclosures; DROP TABLE named_source_disclosures; DROP TABLE named_source_grants; DROP TABLE named_source_revisions; DROP TABLE director_execution_recoveries; DROP TABLE inference_cost_holds; DROP TABLE program_inference_cost_rates; DROP TABLE program_inference_cost_limits; DROP TABLE inference_token_holds; DROP TABLE program_inference_token_limits; DROP TABLE program_inference_request_limits; DROP TABLE program_memory_limits; DROP TABLE program_worker_limits; DROP TABLE director_assembly_feedback_sends; DROP TABLE director_assembly_feedback; DROP TABLE director_assembly_inputs; DROP TABLE director_source_disclosures; DROP TABLE director_source_grants; DROP TABLE director_source_revisions; DROP TABLE inference_archive_disclosures; DROP TABLE director_commission_reservations; DROP TABLE director_commission_budgets; DROP TABLE director_contractor_runs; DROP TABLE director_contractor_reviews; DROP TABLE director_checkpoint_reviews; DROP TABLE director_checkpoint_restrictions; DROP TABLE director_information_clearances; DROP TABLE director_information_requests; DROP TABLE director_archive_proposal_grants; DROP TABLE director_commission_denials; DROP TABLE director_commission_reviews; DROP TRIGGER director_release_no_update; DROP TRIGGER director_release_no_delete; DROP TABLE director_release_denials; DROP TABLE director_release_reviews; DROP TABLE director_execution_runs; DROP TABLE director_assignment_reviews; PRAGMA user_version = 17;")?;
        drop(ledger);

        let mut migrated = Ledger::create_or_open(directory.path())?;
        assert_eq!(migrated.read_mission(SCOPE.program, None)?, "private note");
        assert_eq!(migrated.approved_capsule(&fixture, SCOPE)?, fixture);
        assert!(
            migrated
                .approve_director_assignment(
                    &fixture,
                    SCOPE,
                    &[1; 32],
                    crate::ledger::AssignmentGrants::default()
                )
                .is_err()
        );
        assert!(migrated.director_assignment(fixture.assignment()).is_err());
        migrated.approve_director_assignment(
            &authored,
            SCOPE,
            &[1; 32],
            crate::ledger::AssignmentGrants::default(),
        )?;
        assert!(migrated.approve_all(&[(&authored, SCOPE)], None).is_err());
        assert!(
            migrated
                .approve_director_assignment(
                    &authored,
                    SCOPE,
                    &[2; 32],
                    crate::ledger::AssignmentGrants::default()
                )
                .is_err()
        );
        assert!(
            migrated
                .0
                .execute("DELETE FROM director_assignment_reviews", [])
                .is_err()
        );
        let stored = migrated.director_assignment(authored.assignment())?;
        assert_eq!(stored.capsule, authored);
        assert_eq!(stored.review_digest, [1; 32]);
        Ok(())
    }

    #[test]
    fn migrates_v16_and_preserves_bindings_with_immutable_mission_revisions() -> Result<()> {
        let directory = private_test_directory()?;
        let approved = TaskCapsule::new(
            101,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&approved, SCOPE)], None)?;
        ledger
            .0
            .execute_batch("DROP TABLE director_claude_login_claims; DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics; DROP TABLE director_component_passes; DROP TABLE inference_named_source_disclosures; DROP TABLE named_source_disclosures; DROP TABLE named_source_grants; DROP TABLE named_source_revisions; DROP TABLE director_execution_recoveries; DROP TABLE inference_cost_holds; DROP TABLE program_inference_cost_rates; DROP TABLE program_inference_cost_limits; DROP TABLE inference_token_holds; DROP TABLE program_inference_token_limits; DROP TABLE program_inference_request_limits; DROP TABLE program_memory_limits; DROP TABLE program_worker_limits; DROP TABLE director_assembly_feedback_sends; DROP TABLE director_assembly_feedback; DROP TABLE director_assembly_inputs; DROP TABLE director_source_disclosures; DROP TABLE director_source_grants; DROP TABLE director_source_revisions; DROP TABLE inference_archive_disclosures; DROP TABLE director_commission_reservations; DROP TABLE director_commission_budgets; DROP TABLE director_contractor_runs; DROP TABLE director_contractor_reviews; DROP TABLE director_checkpoint_reviews; DROP TABLE director_checkpoint_restrictions; DROP TABLE director_information_clearances; DROP TABLE director_information_requests; DROP TABLE director_archive_proposal_grants; DROP TABLE director_commission_denials; DROP TABLE director_commission_reviews; DROP TRIGGER director_release_no_update; DROP TRIGGER director_release_no_delete; DROP TABLE director_release_denials; DROP TABLE director_release_reviews; DROP TABLE director_execution_runs; DROP TABLE director_assignment_reviews; DROP TABLE director_mission_revisions; PRAGMA user_version = 16;")?;
        drop(ledger);
        let mut migrated = Ledger::create_or_open(directory.path())?;
        assert_eq!(migrated.approved_capsule(&approved, SCOPE)?, approved);
        assert_eq!(
            migrated.record_mission(SCOPE.program, 0, "First private note")?,
            1
        );
        assert_eq!(
            migrated.record_mission(SCOPE.program, 1, "Second private note")?,
            2
        );
        assert!(
            migrated
                .0
                .execute("UPDATE director_mission_revisions SET body = 'altered'", [])
                .is_err()
        );
        assert!(
            migrated
                .0
                .execute("DELETE FROM director_mission_revisions", [])
                .is_err()
        );
        drop(migrated);
        let ledger = Ledger::open_read_only(directory.path())?;
        assert_eq!(
            ledger.read_mission(SCOPE.program, Some(1))?,
            "First private note"
        );
        assert_eq!(
            ledger.read_mission(SCOPE.program, None)?,
            "Second private note"
        );
        Ok(())
    }

    #[test]
    fn artifact_capacity_migration_preserves_existing_references_and_foreign_keys() -> Result<()> {
        let mut ledger = Connection::open_in_memory()?;
        ledger.pragma_update(None, "foreign_keys", true)?;
        ledger.execute_batch(SCHEMA)?;
        ledger.execute_batch(ARTIFACT_SCHEMA)?;
        ledger.execute(
            "INSERT INTO approvals(assignment,capsule) VALUES(1,x'01')",
            [],
        )?;
        ledger.execute(
            "INSERT INTO executions(id,assignment,peer_pid) VALUES(1,1,1)",
            [],
        )?;
        let digest = [2u8; 32];
        ledger.execute(
            "INSERT INTO artifact_objects VALUES(?1,x'0102')",
            [&digest[..]],
        )?;
        ledger.execute(
            "INSERT INTO completed_artifacts VALUES(1,?1)",
            [&digest[..]],
        )?;
        let transaction = ledger.transaction()?;
        migrate_repository_artifact_bound(&transaction)?;
        transaction.commit()?;
        let restored: Vec<u8> = ledger.query_row(
            "SELECT contents FROM completed_artifacts JOIN artifact_objects USING(digest) WHERE execution=1",
            [], |row| row.get(0),
        )?;
        assert_eq!(restored, [1, 2]);
        assert!(
            ledger
                .execute(
                    "DELETE FROM artifact_objects WHERE digest=?1",
                    [&digest[..]]
                )
                .is_err()
        );
        let larger = vec![b'x'; area51::repository_capsule::MAX_REPOSITORY_OUTPUT_BYTES];
        ledger.execute(
            "INSERT INTO artifact_objects VALUES(?1,?2)",
            params![[3u8; 32], larger],
        )?;
        assert!(
            ledger
                .execute(
                    "INSERT INTO artifact_objects VALUES(?1,?2)",
                    params![[4u8; 32], vec![b'x'; larger.len() + 1]]
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn migrates_v1_ledger_without_removing_existing_disclosures() -> Result<()> {
        let directory = private_test_directory()?;
        let approved = TaskCapsule::new(
            101,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&approved, SCOPE)], None)?;
        let first = ledger.begin_disclosure(&approved, SCOPE, 100, None)?;
        ledger.acknowledge(first)?;
        ledger.0.execute_batch(DROP_ORGANIZATION)?;
        ledger.0.execute_batch(
            "DROP TABLE director_claude_login_claims; DROP TABLE assembly_approvals; DROP TABLE completed_artifacts; DROP TABLE artifact_objects; PRAGMA user_version = 1;",
        )?;
        drop(ledger);

        let mut migrated = Ledger::create_or_open(directory.path())?;
        assert_eq!(migrated.disclosures()?[0].execution, first);
        assert!(migrated.approved_capsule(&approved, SCOPE).is_err());
        migrated.approve_all(&[(&approved, SCOPE)], None)?;
        assert_eq!(migrated.approved_capsule(&approved, SCOPE)?, approved);
        assert!(migrated.disclosures()?[0].scope.is_none());
        migrated.record_completed_artifact(first, &approved, b"source")?;
        assert_eq!(migrated.artifacts()?[0].capsule, approved);
        Ok(())
    }

    #[test]
    fn migrates_v2_and_requires_exact_persisted_assembly_approval() -> Result<()> {
        let directory = private_test_directory()?;
        let approved = TaskCapsule::new(
            101,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )?;
        let mut ledger = Ledger::create_or_open(directory.path())?;
        ledger.approve_all(&[(&approved, SCOPE)], None)?;
        let execution = ledger.begin_disclosure(&approved, SCOPE, 100, None)?;
        ledger.acknowledge(execution)?;
        let digest = ledger.record_completed_artifact(execution, &approved, b"source")?;
        ledger.0.execute_batch(DROP_ORGANIZATION)?;
        ledger
            .0
            .execute_batch("DROP TABLE director_claude_login_claims; DROP TABLE assembly_approvals; PRAGMA user_version = 2;")?;
        drop(ledger);

        let migrated = Ledger::create_or_open(directory.path())?;
        assert_eq!(migrated.artifact(execution)?.digest, digest);
        assert!(migrated.begin_assembly(b"manifest", false).is_err());
        migrated.approve_assembly(b"manifest")?;
        drop(migrated);

        let reopened = Ledger::open_for_launch(directory.path())?;
        reopened.begin_assembly(b"manifest", false)?;
        assert!(reopened.begin_assembly(b"changed", false).is_err());
        Ok(())
    }
}
