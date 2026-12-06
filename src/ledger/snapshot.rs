use std::{mem::ManuallyDrop, path::Path, ptr::NonNull, slice};

use rusqlite::{
    Connection, OpenFlags, OptionalExtension,
    backup::{Backup, StepResult},
    ffi, params,
};

use super::{
    DIRECTOR_APPLICATION_ID, Ledger, SCHEMA_VERSION, Scope, check_private, pragma,
    repository_artifact::{RepositoryArtifact, read_recorded_repository_artifact},
    require_catalog_origin,
};
use crate::Result;

mod volatile;

const SNAPSHOT_APPLICATION_ID: i64 = 0x4135_3153;
// SQLite documents that a malformed image can cause a few bytes past its logical end to be read.
const DESERIALIZE_PADDING: usize = 20;

struct SnapshotImage {
    pointer: NonNull<u8>,
    len: usize,
    capacity: usize,
}

impl SnapshotImage {
    fn new(len: usize) -> Result<Self> {
        let capacity = len
            .checked_add(DESERIALIZE_PADDING)
            .filter(|capacity| *capacity <= isize::MAX as usize)
            .ok_or("snapshot image is too large")?;
        // SAFETY: SQLite returns an allocation of at least capacity bytes aligned for bytes.
        // Initialize the allocation, including the tail, before making any Rust byte slice.
        let pointer = unsafe {
            let pointer = NonNull::new(ffi::sqlite3_malloc64(capacity as u64).cast::<u8>())
                .ok_or("could not allocate the signed snapshot image")?;
            pointer.as_ptr().write_bytes(0, capacity);
            pointer
        };
        Ok(Self {
            pointer,
            len,
            capacity,
        })
    }

    fn bytes_to_verify(&mut self) -> &mut [u8] {
        // SAFETY: The unique owner exposes only the initialized logical length. The caller
        // cannot alias the image during mutation or touch the zero padding.
        unsafe { slice::from_raw_parts_mut(self.pointer.as_ptr(), self.len) }
    }

    fn open_read_only(self, connection: &mut Connection) -> Result<()> {
        let image = ManuallyDrop::new(self);
        // SAFETY: connection is alive and exclusively borrowed. The exact verified image and
        // padding use SQLite's allocator. FREEONCLOSE transfers ownership in both success
        // and failure cases. READONLY forbids writes and the allocation cannot be resized.
        let code = unsafe {
            ffi::sqlite3_deserialize(
                connection.handle(),
                c"main".as_ptr(),
                image.pointer.as_ptr(),
                image.len as i64,
                image.capacity as i64,
                ffi::SQLITE_DESERIALIZE_FREEONCLOSE | ffi::SQLITE_DESERIALIZE_READONLY,
            )
        };
        if code != ffi::SQLITE_OK {
            return Err(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None).into());
        }
        Ok(())
    }
}

impl Drop for SnapshotImage {
    fn drop(&mut self) {
        // SAFETY: This owner is dropped only before transfer to SQLite, with its original pointer.
        unsafe { ffi::sqlite3_free(self.pointer.as_ptr().cast()) }
    }
}

pub(crate) struct ArchiveRecovery {
    pub(crate) cell: String,
    pub(crate) title: String,
    pub(crate) director_only: bool,
    pub(crate) body: String,
    pub(crate) accepted_proposal: Option<RecoveryProposal>,
    pub(crate) restrictions: Vec<Scope<String>>,
}

#[derive(serde::Serialize)]
pub(crate) struct RecoveryProposal {
    id: i64,
    producing_execution: i64,
    base_revision: u32,
    proposed_at: i64,
    accepted_at: i64,
}

impl Ledger {
    /// Read a repository export after the caller authenticates the snapshot
    /// image and its source Director using a signed manifest.
    pub(crate) fn signed_snapshot_repository_artifact(
        &self,
        execution: i64,
        source_director: [u8; 16],
    ) -> Result<RepositoryArtifact> {
        if pragma(&self.0, "application_id")? != SNAPSHOT_APPLICATION_ID
            || pragma(&self.0, "user_version")? < 48
        {
            return Err("repository recovery requires a snapshot with repository receipts".into());
        }
        // The snapshot has its own application ID and retains its original
        // Director identity separately. Check that immutable origin.
        require_catalog_origin(&self.0, DIRECTOR_APPLICATION_ID, Some(source_director))?;
        read_recorded_repository_artifact(&self.0, execution)
    }

    pub(crate) fn snapshot_archive_recovery(
        &self,
        program: &str,
        page: u32,
        revision: u32,
    ) -> Result<ArchiveRecovery> {
        const MAX_RESTRICTIONS: i64 = 128;
        let mut entry = self
            .0
            .query_row(
                "SELECT r.cell, r.title, r.director_only, r.body, a.proposal,
                    p.producing_execution, p.base_revision, p.proposed_at, a.accepted_at
             FROM archive_revisions AS r
             LEFT JOIN archive_acceptances AS a USING (page, revision)
             LEFT JOIN archive_proposals AS p ON p.id = a.proposal AND p.page = a.page
             WHERE r.page = ?1 AND r.revision = ?2 AND r.program = ?3
               AND length(CAST(r.cell AS BLOB)) BETWEEN 1 AND 64
               AND length(CAST(r.title AS BLOB)) BETWEEN 1 AND 120
               AND length(CAST(r.body AS BLOB)) BETWEEN 1 AND 4096",
                params![page, revision, program],
                |row| {
                    let accepted_proposal = match row.get(4)? {
                        Some(id) => Some(RecoveryProposal {
                            id,
                            producing_execution: row.get(5)?,
                            base_revision: row.get(6)?,
                            proposed_at: row.get(7)?,
                            accepted_at: row.get(8)?,
                        }),
                        None => None,
                    };
                    Ok(ArchiveRecovery {
                        cell: row.get(0)?,
                        title: row.get(1)?,
                        director_only: row.get(2)?,
                        body: row.get(3)?,
                        accepted_proposal,
                        restrictions: Vec::new(),
                    })
                },
            )
            .optional()?
            .ok_or("snapshot Archive revision is unavailable in this Program")?;
        let mut restrictions = self.0.prepare(
            "SELECT CASE WHEN length(CAST(program AS BLOB)) BETWEEN 1 AND 64 THEN program END,
                    CASE WHEN length(CAST(cell AS BLOB)) BETWEEN 1 AND 64 THEN cell END
             FROM archive_revision_restrictions WHERE page = ?1 AND revision = ?2
             ORDER BY program, cell LIMIT ?3",
        )?;
        entry.restrictions = restrictions
            .query_map(params![page, revision, MAX_RESTRICTIONS + 1], |row| {
                Ok(Scope {
                    program: row.get(0)?,
                    cell: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        if entry.restrictions.len() > MAX_RESTRICTIONS as usize
            || !entry
                .restrictions
                .iter()
                .any(|scope| scope.program == program && scope.cell == entry.cell)
        {
            return Err(
                "snapshot Archive restrictions are incomplete or exceed the recovery bound".into(),
            );
        }
        Ok(entry)
    }

    pub(crate) fn write_snapshot(&self, file: &Path) -> Result<()> {
        check_private(file, false)?;
        let mut target = Connection::open_with_flags(
            file,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        target.pragma_update(None, "synchronous", "FULL")?;
        if !matches!(
            Backup::new(&self.0, &mut target)?.step(-1)?,
            StepResult::Done
        ) {
            return Err("SQLite snapshot could not acquire a consistent read".into());
        }
        let mode: String =
            target.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))?;
        if mode != "delete" {
            return Err("SQLite snapshot requires a standalone database".into());
        }
        target.pragma_update(None, "application_id", SNAPSHOT_APPLICATION_ID)?;
        target.close().map_err(|(_, error)| error)?;
        Ok(())
    }

    pub(crate) fn open_snapshot(file: &Path) -> Result<Self> {
        check_private(file, false)?;
        let connection = Connection::open_with_flags(
            file,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        Self::validate_snapshot(connection)
    }

    pub(crate) fn open_snapshot_image(
        len: usize,
        verify: impl FnOnce(&mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        let mut image = SnapshotImage::new(len)?;
        verify(image.bytes_to_verify())?;
        let mut connection = Connection::open_in_memory()?;
        let forces_file: bool = connection.query_row(
            "SELECT sqlite_compileoption_used('TEMP_STORE=0')",
            [],
            |row| row.get(0),
        )?;
        if forces_file {
            return Err("SQLite build requires on-disk temporary storage".into());
        }
        connection.pragma_update(None, "temp_store", "MEMORY")?;
        image.open_read_only(&mut connection)?;
        Self::validate_snapshot(connection)
    }

    pub(crate) fn verify_recorded_snapshot_origin(&self, director: [u8; 16]) -> Result<()> {
        // Historical catalogs had no origin row and remain readable as snapshots.
        let records_origin: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name = 'director_ledger_origin')",
            [],
            |row| row.get(0),
        )?;
        if records_origin {
            require_catalog_origin(&self.0, DIRECTOR_APPLICATION_ID, Some(director))?;
        }
        Ok(())
    }

    fn validate_snapshot(connection: Connection) -> Result<Self> {
        connection.pragma_update(None, "trusted_schema", false)?;
        connection.pragma_update(None, "query_only", true)?;
        if pragma(&connection, "application_id")? != SNAPSHOT_APPLICATION_ID
            || !(31..=SCHEMA_VERSION).contains(&pragma(&connection, "user_version")?)
        {
            return Err("unsupported snapshot database schema".into());
        }
        let integrity: String =
            connection.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
        if integrity != "ok"
            || connection
                .prepare("PRAGMA foreign_key_check")?
                .query([])?
                .next()?
                .is_some()
        {
            return Err("snapshot database failed SQLite integrity checks".into());
        }
        Ok(Self(connection))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_preserves_committed_wal_state_only() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = directory.path().canonicalize()?.join("state");
        let mut writer = Ledger::create_or_open(&state)?;
        let mode: String = writer
            .0
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        assert_eq!(mode, "wal");
        writer.create_program("Committed")?;
        let transaction = writer.0.transaction()?;
        transaction.execute("INSERT INTO programs (name) VALUES ('Pending')", [])?;
        let reader = Ledger::open_read_only(&state)?;
        let snapshot = tempfile::NamedTempFile::new_in(&state)?;
        reader.write_snapshot(snapshot.path())?;
        transaction.commit()?;

        let mut recovered = Vec::new();
        Ledger::open_snapshot(snapshot.path())?.write_organization(&mut recovered)?;
        assert_eq!(recovered, b"Program Committed\n");
        let mut current = Vec::new();
        reader.write_organization(&mut current)?;
        assert_eq!(current, b"Program Committed\nProgram Pending\n");
        Ok(())
    }

    #[test]
    fn reads_pre_deadline_snapshot_operations_log() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = directory.path().canonicalize()?.join("state");
        let writer = Ledger::create_or_open(&state)?;
        writer.0.execute_batch(
            "
            DROP TABLE repository_source_disclosures;
            DROP TABLE named_source_checkpoint_origins; DROP TABLE director_component_passes; DROP TABLE inference_named_source_disclosures; DROP TABLE named_source_disclosures; DROP TABLE named_source_grants; DROP TABLE named_source_revisions;
            DROP TRIGGER director_execution_expiry_no_update;
            DROP TRIGGER director_execution_expired_no_update;
            ALTER TABLE director_execution_runs DROP COLUMN expired_at;
            ALTER TABLE director_execution_runs DROP COLUMN effective_expires_at;
            ALTER TABLE director_assignment_reviews DROP COLUMN component_preset;
            ALTER TABLE director_assignment_reviews DROP COLUMN component_check; ALTER TABLE director_assignment_reviews DROP COLUMN replace_output;
            ALTER TABLE director_assignment_reviews DROP COLUMN expires_at;
            PRAGMA user_version = 31;
        ",
        )?;
        let snapshot = tempfile::NamedTempFile::new_in(&state)?;
        writer.write_snapshot(snapshot.path())?;
        let mut audit = Vec::new();
        Ledger::open_snapshot(snapshot.path())?.write_operations_log(None, &mut audit)?;
        assert!(audit.is_empty());

        let bytes = std::fs::read(snapshot.path())?;
        let image = Ledger::open_snapshot_image(bytes.len(), |target| {
            target.copy_from_slice(&bytes);
            Ok(())
        })?;
        assert!(image.0.path().is_none_or(str::is_empty));
        assert_eq!(pragma(&image.0, "temp_store")?, 2);
        assert_eq!(pragma(&image.0, "trusted_schema")?, 0);
        assert_eq!(pragma(&image.0, "query_only")?, 1);
        assert_eq!(pragma(&image.0, "user_version")?, 31);
        let mut from_image = Vec::new();
        image.write_operations_log(None, &mut from_image)?;
        assert_eq!(from_image, audit);
        image.0.pragma_update(None, "query_only", false)?;
        assert_eq!(
            image
                .0
                .execute("INSERT INTO programs VALUES ('Forbidden')", [])
                .unwrap_err()
                .sqlite_error_code(),
            Some(rusqlite::ErrorCode::ReadOnly)
        );
        Ok(())
    }

    #[test]
    fn snapshot_reads_legacy_artifacts_before_repository_metadata() -> Result<()> {
        use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

        let directory = tempfile::tempdir()?;
        let state = directory.path().canonicalize()?.join("state");
        let mut writer = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Synthetic program",
            cell: "Rules",
        };
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "Recover the exact legacy artifact.",
        )?;
        writer.approve_all(&[(&capsule, scope)], None)?;
        let execution = writer.begin_disclosure(&capsule, scope, 100, None)?;
        writer.acknowledge(execution)?;
        let payload = b"synthetic historical artifact";
        let digest = writer.record_completed_artifact(execution, &capsule, payload)?;
        writer.0.execute_batch(
            "DROP TABLE repository_assembly_oracle_results;
             DROP TABLE repository_clearance_attempts;
             DROP TABLE repository_clearance_reviews;
             DROP TABLE repository_assembly_runs;
             DROP TABLE repository_assembly_approvals;
             DROP TABLE repository_source_disclosures;
             DROP TRIGGER legacy_approval_excludes_repository;
             DROP TRIGGER legacy_review_excludes_repository;
             DROP TABLE repository_assignment_approvals;
             PRAGMA user_version = 45;",
        )?;

        let snapshot = tempfile::NamedTempFile::new_in(&state)?;
        writer.write_snapshot(snapshot.path())?;
        let legacy = Ledger::open_snapshot(snapshot.path())?;
        let metadata_exists: bool = legacy.0.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = 'repository_assignment_approvals')",
            [],
            |row| row.get(0),
        )?;
        assert!(!metadata_exists);
        let artifact = legacy.artifact(execution)?;
        assert_eq!(artifact.capsule, capsule);
        assert_eq!(artifact.digest, digest);
        assert_eq!(artifact.contents, payload);
        assert_eq!(legacy.artifacts()?.len(), 1);

        // A current claimed version with missing authority metadata must fail.
        writer
            .0
            .pragma_update(None, "user_version", SCHEMA_VERSION)?;
        let incomplete = tempfile::NamedTempFile::new_in(&state)?;
        writer.write_snapshot(incomplete.path())?;
        assert!(
            Ledger::open_snapshot(incomplete.path())?
                .artifact(execution)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn snapshot_image_requires_a_valid_standalone_snapshot_database() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = directory.path().canonicalize()?.join("state");
        let writer = Ledger::create_or_open(&state)?;
        let snapshot = tempfile::NamedTempFile::new_in(&state)?;
        writer.write_snapshot(snapshot.path())?;
        let connection = Connection::open(snapshot.path())?;
        connection.pragma_update(None, "application_id", 0)?;
        drop(connection);

        let bytes = std::fs::read(snapshot.path())?;
        assert!(
            Ledger::open_snapshot_image(bytes.len(), |target| {
                target.copy_from_slice(&bytes);
                Ok(())
            })
            .is_err()
        );
        assert!(
            Ledger::open_snapshot_image(16, |target| {
                target.copy_from_slice(b"invalid database");
                Ok(())
            })
            .is_err()
        );
        Ok(())
    }
}
