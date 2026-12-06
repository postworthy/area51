//! Portable ciphertext custody for exact signed synthetic snapshots.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use super::{
    COPY_TIMEOUT, DATABASE, Ledger, MAX_DATABASE_BYTES, MAX_MANIFEST_BYTES,
    check_database_fingerprint, database_len, fingerprint, has_entry, hex, lock_state, open_record,
    package_release, parse_manifest, read_manifest, recovery_destination,
    render_repository_recovery, review_verified_snapshot, state_path, verify_reviewer, witness,
};
use crate::Result;

// Format v1: authenticated magic and BE u64 payload length, 12-byte nonce,
// ciphertext and 16-byte tag. Plaintext: BE u32 manifest length, signature,
// exact manifest bytes, and the standalone SQLite database.
const MAGIC: &[u8; 8] = b"A51SBE01";
const HEADER_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const KEY_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const INNER_PREFIX_BYTES: usize = 4 + SIGNATURE_BYTES;
const MAX_PAYLOAD_BYTES: usize =
    INNER_PREFIX_BYTES + MAX_MANIFEST_BYTES as usize + MAX_DATABASE_BYTES as usize;

pub(super) fn seal(
    snapshot: &Path,
    public: &Path,
    receipt: &Path,
    key_destination: &Path,
    bundle_destination: &Path,
) -> Result<()> {
    let (snapshot, _lock) = lock_state(snapshot, false, false)?;
    let destinations = BackupDestinations::new(&snapshot, key_destination, bundle_destination)?;
    let manifest_bytes = read_manifest(&snapshot)?;
    let public = package_release::trusted_public(public)?;
    let signature = package_release::read_signature(receipt)?;
    verify_reviewer(&public, &manifest_bytes, &signature)?;
    let manifest = parse_manifest(&manifest_bytes)?;
    let database_len = database_len(manifest.database_bytes)?;
    let (mut payload, database_start) = prepare_payload(&manifest_bytes, &signature, database_len)?;

    let database = open_record(&snapshot.join(DATABASE))?.ok_or("snapshot database is missing")?;
    if database.metadata()?.len() != manifest.database_bytes {
        return Err("snapshot database differs from its manifest".into());
    }
    let limit = manifest.database_bytes;
    let deadline = Instant::now() + COPY_TIMEOUT;
    let database_body = &mut payload[database_start..];
    let (size, digest) = fingerprint(
        database.take(limit + 1),
        &mut *database_body,
        (limit, deadline),
    )?;
    check_database_fingerprint(&manifest, size, &digest)?;
    Ledger::open_snapshot_image(database_len, |image| {
        image.copy_from_slice(database_body);
        Ok(())
    })?
    .verify_recorded_snapshot_origin(manifest.source_director)?;

    publish_backup(destinations, payload)
}

pub(super) struct BackupDestinations {
    key: PathBuf,
    backup: PathBuf,
}

impl BackupDestinations {
    pub(super) fn new(source: &Path, key: &Path, backup: &Path) -> Result<Self> {
        let key = recovery_destination(source, key, "backup key")?;
        let backup = recovery_destination(source, backup, "backup")?;
        let key_parent = key.parent().ok_or("backup key requires a parent")?;
        let bundle_parent = backup.parent().ok_or("backup requires a parent")?;
        if key_parent.starts_with(bundle_parent) || bundle_parent.starts_with(key_parent) {
            return Err("backup and recovery key require separate directories".into());
        }
        Ok(Self { key, backup })
    }
}

pub(super) fn prepare_payload(
    manifest: &[u8],
    signature: &[u8],
    image_len: usize,
) -> Result<(Zeroizing<Vec<u8>>, usize)> {
    let manifest_len = u32::try_from(manifest.len())?;
    if manifest_len == 0
        || u64::from(manifest_len) > MAX_MANIFEST_BYTES
        || signature.len() != SIGNATURE_BYTES
    {
        return Err("invalid signed snapshot metadata length".into());
    }
    let image_len = database_len(u64::try_from(image_len)?)?;
    let database_start = INNER_PREFIX_BYTES + manifest.len();
    let mut payload = buffer(database_start + image_len)?;
    payload[..4].copy_from_slice(&manifest_len.to_be_bytes());
    payload[4..INNER_PREFIX_BYTES].copy_from_slice(signature);
    payload[INNER_PREFIX_BYTES..database_start].copy_from_slice(manifest);
    Ok((payload, database_start))
}

pub(super) fn publish_backup(
    destinations: BackupDestinations,
    mut payload: Zeroizing<Vec<u8>>,
) -> Result<()> {
    let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
    getrandom::fill(key.as_mut()).map_err(|_| "OS randomness unavailable for backup key")?;
    let cipher = cipher(&key)?;
    let header = header(payload.len());
    let (nonce, tag) = cipher
        .seal_in_place_separate_tag(Aad::from(header), &mut payload)
        .map_err(|_| "could not encrypt synthetic snapshot")?;
    let pieces = [
        header.as_slice(),
        nonce.as_ref(),
        payload.as_slice(),
        tag.as_ref(),
    ];
    let mut hash = Sha256::new();
    for part in pieces {
        hash.update(part);
    }

    // Publish and sync the key before making the ciphertext visible. If publication
    // of the bundle fails, retain the independent key rather than deleting it.
    persist(&destinations.key, &[key.as_ref()])?;
    persist(&destinations.backup, &pieces)?;
    println!(
        "Sealed synthetic Director backup | SHA-256 {}",
        hex(&hash.finalize())
    );
    Ok(())
}

pub(super) fn review(
    backup: &Path,
    public: &Path,
    key: &Path,
    expected_digest: &OsStr,
    command: &OsStr,
    arguments: &[OsString],
) -> Result<()> {
    let backup = state_path(backup)?;
    let expected_digest = backup_digest(expected_digest)?;
    let public = package_release::trusted_public(public)?;
    let payload = open_ciphertext(&backup, &state_path(key)?, expected_digest)?;
    let (manifest_bytes, signature, database) = split_payload(&payload)?;
    let reviewer = verify_reviewer(&public, manifest_bytes, signature)?;
    let manifest = parse_manifest(manifest_bytes)?;
    let database_len = database_len(manifest.database_bytes)?;
    check_database_fingerprint(
        &manifest,
        database.len() as u64,
        &hex(&Sha256::digest(database)),
    )?;
    let ledger = Ledger::open_snapshot_image(database_len, |image| {
        image.copy_from_slice(database);
        Ok(())
    })?;
    ledger.verify_recorded_snapshot_origin(manifest.source_director)?;
    // Only the recovered SQLite image and the small signed metadata are needed now.
    let manifest_bytes = manifest_bytes.to_vec();
    drop(payload);
    if command == "witness-repository-artifact" {
        let [execution, destination] = arguments else {
            return Err("invalid repository recovery witness arguments".into());
        };
        let execution = super::execution_id(execution)?;
        let rendered =
            render_repository_recovery(&manifest, &manifest_bytes, &reviewer, &ledger, execution)?;
        return witness::write(
            &backup,
            Path::new(destination),
            expected_digest,
            &reviewer,
            &manifest_bytes,
            execution,
            &rendered,
        );
    }
    review_verified_snapshot(
        &backup,
        command,
        arguments,
        &ledger,
        &manifest,
        &manifest_bytes,
        Some(&reviewer),
    )
}

pub(super) fn backup_digest(digest: &OsStr) -> Result<&str> {
    digest
        .to_str()
        .filter(|digest| package_release::valid_digest(digest))
        .ok_or("expected backup SHA-256 requires 64 lowercase hexadecimal characters".into())
}

fn backup_envelope(backup: &Path) -> Result<(File, [u8; HEADER_BYTES], usize)> {
    let mut source = open_record(backup)?.ok_or("encrypted snapshot backup is missing")?;
    let size = source.metadata()?.len();
    if !(envelope_bytes(INNER_PREFIX_BYTES + 2) as u64..=envelope_bytes(MAX_PAYLOAD_BYTES) as u64)
        .contains(&size)
    {
        return Err("encrypted snapshot backup has an invalid size".into());
    }
    let mut header = [0_u8; HEADER_BYTES];
    source.read_exact(&mut header)?;
    let payload_len = payload_len(&header)?;
    if size != envelope_bytes(payload_len) as u64 {
        return Err("encrypted snapshot length differs from its header".into());
    }
    Ok((source, header, payload_len))
}

pub(super) fn verify_ciphertext_digest(backup: &Path, expected_digest: &str) -> Result<()> {
    let deadline = Instant::now() + COPY_TIMEOUT;
    let (source, header, payload_len) = backup_envelope(backup)?;
    let expected_len = envelope_bytes(payload_len) as u64;
    let (length, digest) = fingerprint(
        header.as_slice().chain(source),
        io::sink(),
        (expected_len, deadline),
    )?;
    if length != expected_len {
        return Err("encrypted snapshot length differs from its header".into());
    }
    match_backup_digest(&digest, expected_digest)
}

fn match_backup_digest(digest: &str, expected_digest: &str) -> Result<()> {
    if digest != expected_digest {
        return Err(
            "encrypted snapshot differs from the independently selected backup digest".into(),
        );
    }
    Ok(())
}

fn open_ciphertext(
    backup: &Path,
    key_path: &Path,
    expected_digest: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let deadline = Instant::now() + COPY_TIMEOUT;
    let (mut source, header, payload_len) = backup_envelope(backup)?;
    let mut nonce = [0_u8; NONCE_BYTES];
    source.read_exact(&mut nonce)?;
    let mut payload = buffer(payload_len + TAG_BYTES)?;
    for chunk in payload.chunks_mut(64 * 1024) {
        if Instant::now() >= deadline {
            return Err("encrypted snapshot copy exceeded its time limit".into());
        }
        source.read_exact(chunk)?;
    }
    require_eof(
        &mut source,
        "encrypted snapshot length differs from its header",
    )?;
    if Instant::now() >= deadline {
        return Err("encrypted snapshot copy exceeded its time limit".into());
    }
    let mut hash = Sha256::new();
    hash.update(header);
    hash.update(nonce);
    hash.update(payload.as_slice());
    match_backup_digest(&hex(&hash.finalize()), expected_digest)?;

    let mut key_file = open_record(key_path)?.ok_or("snapshot recovery key is missing")?;
    let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
    key_file.read_exact(key.as_mut())?;
    require_eof(&mut key_file, "snapshot recovery key has an invalid length")?;
    cipher(&key)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(header),
            &mut payload,
        )
        .map_err(|_| "encrypted snapshot authentication failed")?;
    payload.truncate(payload_len);
    Ok(payload)
}

fn header(payload_len: usize) -> [u8; HEADER_BYTES] {
    let mut header = [0_u8; HEADER_BYTES];
    header[..8].copy_from_slice(MAGIC);
    header[8..].copy_from_slice(&(payload_len as u64).to_be_bytes());
    header
}

fn payload_len(header: &[u8; HEADER_BYTES]) -> Result<usize> {
    if &header[..8] != MAGIC {
        return Err("unsupported encrypted snapshot backup format".into());
    }
    let len = u64::from_be_bytes(header[8..].try_into()?);
    let len = usize::try_from(len)?;
    if !(INNER_PREFIX_BYTES + 2..=MAX_PAYLOAD_BYTES).contains(&len) {
        return Err("encrypted snapshot payload has an invalid length".into());
    }
    Ok(len)
}

fn envelope_bytes(payload_len: usize) -> usize {
    HEADER_BYTES + NONCE_BYTES + payload_len + TAG_BYTES
}

fn split_payload(payload: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    let manifest_len = u32::from_be_bytes(payload[..4].try_into()?) as usize;
    if !(1..=MAX_MANIFEST_BYTES as usize).contains(&manifest_len)
        || payload.len() <= INNER_PREFIX_BYTES + manifest_len
    {
        return Err("encrypted snapshot contains an invalid manifest length".into());
    }
    let (first, database) = payload.split_at(INNER_PREFIX_BYTES + manifest_len);
    Ok((
        &first[INNER_PREFIX_BYTES..],
        &first[4..INNER_PREFIX_BYTES],
        database,
    ))
}

fn cipher(key: &[u8; KEY_BYTES]) -> Result<RandomizedNonceKey> {
    RandomizedNonceKey::new(&AES_256_GCM, key)
        .map_err(|_| "could not initialize snapshot encryption".into())
}

fn buffer(size: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer.try_reserve_exact(size)?;
    buffer.resize(size, 0);
    Ok(buffer)
}

fn require_eof(file: &mut File, error: &'static str) -> Result<()> {
    if file.read(&mut [0_u8; 1])? != 0 {
        return Err(error.into());
    }
    Ok(())
}

pub(super) fn persist(destination: &Path, pieces: &[&[u8]]) -> Result<()> {
    if has_entry(destination)? {
        return Err("encrypted backup destination already exists".into());
    }
    let parent = destination
        .parent()
        .ok_or("encrypted backup requires a parent directory")?;
    let mut staging = NamedTempFile::new_in(parent)?;
    for piece in pieces {
        staging.write_all(piece)?;
    }
    staging.as_file().sync_all()?;
    staging.persist_noclobber(destination)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    mod publication;

    use std::{
        ffi::CString,
        fs,
        os::unix::{
            ffi::OsStrExt,
            fs::{PermissionsExt, symlink},
        },
        path::PathBuf,
    };

    use super::*;
    use crate::ledger::{ArchiveRevision, Scope};

    struct Fixture {
        _directory: tempfile::TempDir,
        root: PathBuf,
        live: PathBuf,
        snapshot: PathBuf,
        public: PathBuf,
        receipt: PathBuf,
        backup: PathBuf,
        key: PathBuf,
    }

    const MISSION: &str = "independent synthetic confidential key custody mission\n";
    const ARCHIVE: &str = "synthetic Archive source restricted to this Cell\n";

    impl Fixture {
        fn new() -> Result<Self> {
            let directory = tempfile::tempdir()?;
            let root = directory.path().canonicalize()?;
            let live = root.join("live");
            let snapshot = root.join("snapshot");
            let reviewer = root.join("reviewer");
            let public = root.join("reviewer.pub");
            let receipt = root.join("receipt");
            fs::create_dir(root.join("offline"))?;
            fs::create_dir(root.join("backups"))?;
            let backup = root.join("backups/sealed");
            let key = root.join("offline/key");
            crate::director::report(Some(&live), true)?;
            let mut ledger = Ledger::create_or_open(&live)?;
            ledger.create_program("Synthetic")?;
            ledger.create_cell("Synthetic", "Cell")?;
            ledger.record_mission("Synthetic", 0, MISSION)?;
            ledger.publish_archive(&ArchiveRevision {
                page: 1,
                revision: 1,
                scope: Scope {
                    program: "Synthetic",
                    cell: "Cell",
                },
                director_only: true,
                title: "Synthetic source",
                body: ARCHIVE,
            })?;
            super::super::create(&live, &snapshot)?;
            package_release::command(&[
                "keygen-synthetic".into(),
                reviewer.as_os_str().to_owned(),
                public.as_os_str().to_owned(),
            ])?;
            super::super::sign_snapshot(&snapshot, &reviewer, &receipt)?;
            Ok(Self {
                _directory: directory,
                root,
                live,
                snapshot,
                public,
                receipt,
                backup,
                key,
            })
        }

        fn seal(&self, key: &Path, backup: &Path) -> Result<()> {
            seal(&self.snapshot, &self.public, &self.receipt, key, backup)
        }

        fn digest(path: &Path) -> Result<String> {
            Ok(hex(&Sha256::digest(fs::read(path)?)))
        }
    }

    #[test]
    fn encrypted_copy_recovers_exact_inert_knowledge_and_enforces_the_independent_pin() -> Result<()>
    {
        let fixture = Fixture::new()?;
        let old_key = fixture.key.with_extension("old");
        let old_backup = fixture.backup.with_extension("old");
        fixture.seal(&old_key, &old_backup)?;
        let old_pin = Fixture::digest(&old_backup)?;
        fixture.seal(&fixture.key, &fixture.backup)?;
        let pin = Fixture::digest(&fixture.backup)?;
        assert_ne!(pin, old_pin);
        assert_ne!(fs::read(&fixture.key)?, fs::read(&old_key)?);
        assert_eq!(
            fs::metadata(&fixture.key)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&fixture.backup)?.permissions().mode() & 0o777,
            0o600
        );
        let encrypted = fs::read(&fixture.backup)?;
        for canary in [MISSION.as_bytes(), ARCHIVE.as_bytes(), b"SQLite format 3"] {
            assert!(
                !encrypted
                    .windows(canary.len())
                    .any(|window| window == canary)
            );
        }

        // Model portable recovery using only the ciphertext, separate key and independently
        // retained reviewer key and digest. The new path has no plaintext snapshot files.
        fs::create_dir(fixture.root.join("portable"))?;
        fs::create_dir(fixture.root.join("portable-key"))?;
        let portable = fixture.root.join("portable/backup");
        let portable_key = fixture.root.join("portable-key/key");
        fs::copy(&fixture.backup, &portable)?;
        fs::copy(&fixture.key, &portable_key)?;
        fs::remove_dir_all(&fixture.snapshot)?;
        fs::remove_file(&fixture.receipt)?;
        let destination = fixture.root.join("knowledge");
        let recover = |backup: &Path, key: &Path, public: &Path, pin: &str| {
            review(
                backup,
                public,
                key,
                OsStr::new(pin),
                OsStr::new("recover-knowledge"),
                &[
                    "Synthetic".into(),
                    "1".into(),
                    "1".into(),
                    "1".into(),
                    destination.as_os_str().into(),
                ],
            )
        };
        assert_eq!(
            recover(&old_backup, &old_key, &fixture.public, &pin)
                .unwrap_err()
                .to_string(),
            "encrypted snapshot differs from the independently selected backup digest"
        );
        assert!(
            review(
                &old_backup,
                &fixture.public,
                &old_key,
                OsStr::new(&old_pin),
                OsStr::new("verify"),
                &[]
            )
            .is_ok()
        );
        assert_eq!(
            recover(&portable, &old_key, &fixture.public, &pin)
                .unwrap_err()
                .to_string(),
            "encrypted snapshot authentication failed"
        );
        let wrong_public = fixture.root.join("different.pub");
        persist(&wrong_public, &[&[17_u8; KEY_BYTES]])?;
        assert_eq!(
            recover(&portable, &portable_key, &wrong_public, &pin)
                .unwrap_err()
                .to_string(),
            "invalid synthetic snapshot reviewer signature"
        );
        assert!(!destination.exists());

        Ledger::open_for_launch(&fixture.live)?.record_mission(
            "Synthetic",
            1,
            "later live mission\n",
        )?;
        recover(&portable, &portable_key, &fixture.public, &pin)?;
        assert_eq!(
            fs::read(destination.join("mission.md"))?,
            MISSION.as_bytes()
        );
        assert_eq!(
            fs::read(destination.join("archive.md"))?,
            ARCHIVE.as_bytes()
        );
        assert!(!destination.join(DATABASE).exists());
        assert!(recover(&portable, &portable_key, &fixture.public, &pin).is_err());
        assert!(crate::director::report(Some(&destination), true).is_err());
        assert!(Ledger::open_for_launch(&destination).is_err());
        assert_eq!(fs::read_dir(fixture.root.join("portable"))?.count(), 1);
        assert_eq!(fs::read_dir(fixture.root.join("portable-key"))?.count(), 1);
        Ok(())
    }

    #[test]
    fn snapshot_denies_a_signed_manifest_claiming_a_different_director() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut manifest = parse_manifest(&read_manifest(&fixture.snapshot)?)?;
        manifest.source_director[0] ^= 1;
        let mut bytes = serde_json::to_vec(&manifest)?;
        bytes.push(b'\n');
        fs::write(fixture.snapshot.join(super::super::MANIFEST), &bytes)?;
        let private = fixture.root.join("reviewer");
        let crossed_receipt = fixture.root.join("crossed-receipt");
        let origin_error = "ledger belongs to a different Director origin";
        assert_eq!(
            super::super::sign_snapshot(&fixture.snapshot, &private, &crossed_receipt)
                .unwrap_err()
                .to_string(),
            origin_error
        );
        assert!(!crossed_receipt.exists());

        // Simulate a signer that authenticates the altered manifest without checking
        // the independently recorded origin in the exact database.
        package_release::sign_detached(
            &private,
            &super::super::signature_payload(&bytes),
            &crossed_receipt,
        )?;
        assert_eq!(
            super::super::review_snapshot(
                &fixture.snapshot,
                OsStr::new("verify"),
                &[],
                Some((&fixture.public, &crossed_receipt)),
            )
            .unwrap_err()
            .to_string(),
            origin_error
        );
        assert_eq!(
            seal(
                &fixture.snapshot,
                &fixture.public,
                &crossed_receipt,
                &fixture.key,
                &fixture.backup,
            )
            .unwrap_err()
            .to_string(),
            origin_error
        );
        assert!(!fixture.key.exists() && !fixture.backup.exists());

        let database = fs::read(fixture.snapshot.join(DATABASE))?;
        let mut payload = Vec::new();
        payload.extend((bytes.len() as u32).to_be_bytes());
        payload.extend(package_release::read_signature(&crossed_receipt)?);
        payload.extend(&bytes);
        payload.extend(database);
        let key = [17_u8; KEY_BYTES];
        let header = header(payload.len());
        let (nonce, tag) = cipher(&key)?
            .seal_in_place_separate_tag(Aad::from(header), &mut payload)
            .map_err(|_| "could not encrypt crossed fixture")?;
        persist(&fixture.key, &[&key])?;
        persist(
            &fixture.backup,
            &[&header, nonce.as_ref(), &payload, tag.as_ref()],
        )?;
        assert_eq!(
            review(
                &fixture.backup,
                &fixture.public,
                &fixture.key,
                OsStr::new(&Fixture::digest(&fixture.backup)?),
                OsStr::new("verify"),
                &[],
            )
            .unwrap_err()
            .to_string(),
            origin_error
        );
        Ok(())
    }

    #[test]
    fn encrypted_backup_refuses_forged_payloads_and_invalid_files_without_publication() -> Result<()>
    {
        let fixture = Fixture::new()?;
        fixture.seal(&fixture.key, &fixture.backup)?;
        let original = fs::read(&fixture.backup)?;
        let pin = Fixture::digest(&fixture.backup)?;
        let invalid = fixture.backup.with_extension("invalid");
        let other_key = fixture.key.with_extension("unused");
        assert!(fixture.seal(&other_key, &fixture.backup).is_err());
        assert!(!other_key.exists());
        assert!(fixture.seal(&fixture.key, &invalid).is_err());
        assert!(!invalid.exists());
        let forged_receipt = fixture.root.join("forged-receipt");
        persist(&forged_receipt, &[&[0_u8; SIGNATURE_BYTES]])?;
        assert_eq!(
            seal(
                &fixture.snapshot,
                &fixture.public,
                &forged_receipt,
                &other_key,
                &invalid
            )
            .unwrap_err()
            .to_string(),
            "invalid synthetic snapshot reviewer signature"
        );
        assert!(!other_key.exists() && !invalid.exists());
        assert_eq!(fs::read(&fixture.backup)?, original);

        let check = |bytes: &[u8]| -> Result<()> {
            persist(&invalid, &[bytes])?;
            let actual = Fixture::digest(&invalid)?;
            assert!(open_ciphertext(&invalid, &fixture.key, &actual).is_err());
            fs::remove_file(&invalid)?;
            Ok(())
        };
        for offset in [
            0,
            15,
            16,
            HEADER_BYTES + NONCE_BYTES + 1,
            original.len() - 1,
        ] {
            let mut malformed = original.clone();
            malformed[offset] ^= 1;
            check(&malformed)?;
        }
        check(&original[..original.len() - 1])?;
        let mut trailing = original.clone();
        trailing.push(0);
        check(&trailing)?;
        persist(&invalid, &[b"placeholder"])?;
        File::options()
            .write(true)
            .open(&invalid)?
            .set_len(envelope_bytes(MAX_PAYLOAD_BYTES) as u64 + 1)?;
        assert!(open_ciphertext(&invalid, &fixture.key, &pin).is_err());
        fs::remove_file(&invalid)?;

        symlink(&fixture.backup, &invalid)?;
        assert!(open_ciphertext(&invalid, &fixture.key, &pin).is_err());
        fs::remove_file(&invalid)?;
        fs::hard_link(&fixture.backup, &invalid)?;
        assert!(open_ciphertext(&invalid, &fixture.key, &pin).is_err());
        fs::remove_file(&invalid)?;
        let path = CString::new(invalid.as_os_str().as_bytes())?;
        // SAFETY: The fixture passes a valid pathname in its own temporary directory.
        if unsafe { libc::mkfifo(path.as_ptr(), 0o600) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        assert!(open_ciphertext(&invalid, &fixture.key, &pin).is_err());
        fs::remove_file(&invalid)?;
        fs::set_permissions(&fixture.key, fs::Permissions::from_mode(0o644))?;
        assert!(open_ciphertext(&fixture.backup, &fixture.key, &pin).is_err());
        fs::set_permissions(&fixture.key, fs::Permissions::from_mode(0o600))?;

        // AEAD validity alone cannot authenticate an altered inner review receipt.
        let mut plaintext = open_ciphertext(&fixture.backup, &fixture.key, &pin)?;
        plaintext[4] ^= 1;
        let key = Zeroizing::new(
            fs::read(&fixture.key)?
                .try_into()
                .map_err(|_| "fixture key length")?,
        );
        let header = header(plaintext.len());
        let (nonce, tag) = cipher(&key)?
            .seal_in_place_separate_tag(Aad::from(header), &mut plaintext)
            .map_err(|_| "could not encrypt fixture")?;
        persist(
            &invalid,
            &[&header, nonce.as_ref(), &plaintext, tag.as_ref()],
        )?;
        let tampered_pin = Fixture::digest(&invalid)?;
        assert!(open_ciphertext(&invalid, &fixture.key, &tampered_pin).is_ok());
        assert_eq!(
            review(
                &invalid,
                &fixture.public,
                &fixture.key,
                OsStr::new(&tampered_pin),
                OsStr::new("programs"),
                &[]
            )
            .unwrap_err()
            .to_string(),
            "invalid synthetic snapshot reviewer signature"
        );
        Ok(())
    }
}
