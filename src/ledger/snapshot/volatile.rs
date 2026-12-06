//! Synthetic prototype for capturing an exact SQLite image without a snapshot file.

use std::time::Instant;

use rusqlite::{
    Connection, MAIN_DB,
    backup::{Backup, StepResult},
    serialize::{Data, OwnedData},
};
use zeroize::Zeroize;

use super::{DIRECTOR_APPLICATION_ID, Ledger, Result, SNAPSHOT_APPLICATION_ID, pragma};

pub(crate) struct VolatileBytes(OwnedData);

impl AsRef<[u8]> for VolatileBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for VolatileBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Ledger {
    pub(crate) fn verify_snapshot_origin(&self, director: [u8; 16]) -> Result<()> {
        super::require_catalog_origin(&self.0, DIRECTOR_APPLICATION_ID, Some(director))
    }

    /// Keep live reads, the capture image and the downstream borrow distinct.
    /// The caller must authenticate any recipient before handing it the image.
    pub(crate) fn capture_volatile_snapshot(
        &self,
        director: [u8; 16],
        max_bytes: u64,
        deadline: Instant,
    ) -> Result<VolatileBytes> {
        check_deadline(deadline)?;
        let source = self.0.unchecked_transaction()?;
        if pragma(&source, "application_id")? != DIRECTOR_APPLICATION_ID {
            return Err("volatile snapshot requires a Director-bound ledger".into());
        }
        super::require_catalog_origin(&source, DIRECTOR_APPLICATION_ID, Some(director))?;
        let page_count = u64::try_from(pragma(&source, "page_count")?)?;
        let page_size = u64::try_from(pragma(&source, "page_size")?)?;
        let image_bytes = page_count
            .checked_mul(page_size)
            .filter(|size| (100..=max_bytes).contains(size))
            .ok_or("volatile snapshot exceeds its size bound")?;
        let mut target = Connection::open_in_memory()?;
        let forces_file: bool = target.query_row(
            "SELECT sqlite_compileoption_used('TEMP_STORE=0')",
            [],
            |row| row.get(0),
        )?;
        if forces_file {
            return Err("SQLite build requires on-disk temporary storage".into());
        }
        target.pragma_update(None, "temp_store", "MEMORY")?;
        {
            let backup = Backup::new(&source, &mut target)?;
            loop {
                check_deadline(deadline)?;
                match backup.step(64)? {
                    StepResult::Done => break,
                    StepResult::More => continue,
                    _ => return Err("volatile snapshot could not acquire a consistent read".into()),
                }
            }
        }
        source.commit()?;
        target.pragma_update(None, "application_id", SNAPSHOT_APPLICATION_ID)?;
        check_deadline(deadline)?;
        let Data::Owned(bytes) = target.serialize(MAIN_DB)? else {
            return Err("volatile snapshot requires separately owned SQLite bytes".into());
        };
        let mut bytes = VolatileBytes(bytes);
        drop(target);
        if bytes.0.len() as u64 != image_bytes || !bytes.0.starts_with(b"SQLite format 3\0") {
            return Err("volatile snapshot image differs from the pinned source".into());
        }
        // A WAL backup carries the header pair from the source. SQLite's
        // deserialize API requires rollback mode for a self-contained image.
        // Normalize only the documented pair, before validation and disclosure.
        match &bytes.0[18..20] {
            [1, 1] => (),
            [2, 2] => bytes.0[18..20].copy_from_slice(&[1, 1]),
            _ => return Err("volatile snapshot has an unsupported SQLite header".into()),
        }
        Ledger::open_snapshot_image(bytes.0.len(), |image| {
            image.copy_from_slice(&bytes.0);
            Ok(())
        })?
        .verify_snapshot_origin(director)?;
        check_deadline(deadline)?;
        Ok(bytes)
    }
}

fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err("volatile snapshot exceeded its capture deadline".into());
    }
    Ok(())
}

#[test]
fn volatile_snapshot_preserves_committed_wal_and_creates_no_file() -> Result<()> {
    use std::{fs, time::Duration};

    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let state = root.join("state");
    crate::director::report(Some(&state), true)?;
    let director = crate::director::with_verified_state(&state, false, |_, id| Ok(id))?;
    let mut writer = Ledger::create_or_open(&state)?;
    let mode: String = writer
        .0
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    assert_eq!(mode, "wal");
    writer.create_program("Committed")?;
    let transaction = writer.0.transaction()?;
    transaction.execute("INSERT INTO programs (name) VALUES ('Pending')", [])?;
    let source = Ledger::open_read_only(&state)?;
    let entries = || {
        let mut names = fs::read_dir(&state)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        Ok::<_, std::io::Error>(names)
    };
    let original = entries()?;
    let captured = source.capture_volatile_snapshot(
        director,
        256 * 1024 * 1024,
        Instant::now() + Duration::from_secs(30),
    )?;
    let bytes = captured.as_ref();
    assert_eq!(&bytes[18..20], &[1, 1]);
    let review = Ledger::open_snapshot_image(bytes.len(), |target| {
        target.copy_from_slice(bytes);
        Ok(())
    })?;
    let mut recovered = Vec::new();
    review.write_organization(&mut recovered)?;
    assert_eq!(recovered, b"Program Committed\n");
    assert!(review.0.execute("DELETE FROM programs", []).is_err());
    assert_eq!(entries()?, original);
    transaction.commit()?;
    let mut current = Vec::new();
    source.write_organization(&mut current)?;
    assert_eq!(current, b"Program Committed\nProgram Pending\n");
    assert_eq!(entries()?, original);
    assert_eq!(fs::read_dir(root)?.count(), 1);
    Ok(())
}

#[test]
fn volatile_snapshot_denies_excess_and_expiry_before_disclosure() -> Result<()> {
    use std::time::Duration;

    let temporary = tempfile::tempdir()?;
    let state = temporary.path().canonicalize()?.join("state");
    crate::director::report(Some(&state), true)?;
    let director = crate::director::with_verified_state(&state, false, |_, id| Ok(id))?;
    drop(Ledger::create_or_open(&state)?);
    let source = Ledger::open_read_only(&state)?;
    let denied = source
        .capture_volatile_snapshot(director, 100, Instant::now() + Duration::from_secs(30))
        .err()
        .ok_or("oversized image unexpectedly captured")?;
    assert_eq!(
        denied.to_string(),
        "volatile snapshot exceeds its size bound"
    );
    let expired = source
        .capture_volatile_snapshot(director, 256 * 1024 * 1024, Instant::now())
        .err()
        .ok_or("expired image unexpectedly captured")?;
    assert_eq!(
        expired.to_string(),
        "volatile snapshot exceeded its capture deadline"
    );
    Ok(())
}
