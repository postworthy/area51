//! A detached custody record for one verified synthetic repository recovery.

use std::{ffi::OsStr, fs::File, io::Read, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    RenderedRepositoryRecovery, hex, open_record, package_release, recovery_destination, sealed,
    state_path,
};
use crate::Result;

const FORMAT: &str = "area51-sealed-repository-recovery-witness-v1";
const SIGNING_CONTEXT: &[u8] = b"AREA51 synthetic sealed repository recovery witness v1\0";
const MAX_BYTES: u64 = 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    format: String,
    backup_sha256: String,
    snapshot_reviewer_sha256: String,
    source_manifest_sha256: String,
    execution: i64,
    artifact_sha256: String,
    recovery_descriptor_sha256: String,
}

pub(super) fn write(
    backup: &Path,
    requested: &Path,
    expected_digest: &str,
    reviewer: &str,
    manifest: &[u8],
    execution: i64,
    rendered: &RenderedRepositoryRecovery,
) -> Result<()> {
    let destination = recovery_destination(backup, requested, "repository recovery witness")?;
    let witness = Witness {
        format: FORMAT.into(),
        backup_sha256: expected_digest.into(),
        snapshot_reviewer_sha256: reviewer.into(),
        source_manifest_sha256: hex(&Sha256::digest(manifest)),
        execution,
        artifact_sha256: hex(&Sha256::digest(&rendered.contents)),
        recovery_descriptor_sha256: hex(&Sha256::digest(&rendered.descriptor)),
    };
    sealed::persist(&destination, &[&encode(&witness)?])?;
    println!("Recorded exact sealed synthetic repository recovery witness.");
    Ok(())
}

pub(super) fn sign(
    path: &Path,
    private: &Path,
    expected_attestor: &Path,
    signature: &Path,
) -> Result<()> {
    let path = state_path(path)?;
    let (witness, bytes) = read(&path)?;
    let attestor = package_release::trusted_public(expected_attestor)?;
    let attestor_digest = hex(&Sha256::digest(attestor));
    require_distinct_keys(&witness.snapshot_reviewer_sha256, &attestor_digest)?;
    let signature = recovery_destination(&path, signature, "recovery witness signature")?;
    package_release::sign_detached_for(
        private,
        &signing_payload(&bytes),
        &signature,
        Some(&attestor_digest),
    )?;
    File::open(
        signature
            .parent()
            .ok_or("signature has no parent directory")?,
    )?
    .sync_all()?;
    println!("Signed synthetic recovery witness custody record.");
    Ok(())
}

pub(super) fn verify(
    backup: &Path,
    expected_digest: &OsStr,
    execution: i64,
    expected_reviewer: &Path,
    expected_attestor: &Path,
    path: &Path,
    signature: &Path,
) -> Result<()> {
    let expected_digest = sealed::backup_digest(expected_digest)?;
    let reviewer = package_release::trusted_public(expected_reviewer)?;
    let reviewer_digest = hex(&Sha256::digest(reviewer));
    let attestor = package_release::trusted_public(expected_attestor)?;
    let attestor_digest = hex(&Sha256::digest(attestor));
    require_distinct_keys(&reviewer_digest, &attestor_digest)?;
    let (witness, bytes) = read(&state_path(path)?)?;
    if witness.backup_sha256 != expected_digest
        || witness.snapshot_reviewer_sha256 != reviewer_digest
        || witness.execution != execution
    {
        return Err("recovery witness differs from the independently selected custody pins".into());
    }
    let signature = package_release::read_signature(signature)?;
    package_release::verify_detached(&attestor, &signing_payload(&bytes), &signature)
        .map_err(|_| "invalid synthetic recovery witness custody signature")?;
    sealed::verify_ciphertext_digest(&state_path(backup)?, expected_digest)?;
    println!("Verified synthetic recovery witness and exact sealed backup.");
    Ok(())
}

fn require_distinct_keys(reviewer: &str, attestor: &str) -> Result<()> {
    if reviewer == attestor {
        return Err(
            "recovery witness requires a custody attestor distinct from the snapshot reviewer"
                .into(),
        );
    }
    Ok(())
}

fn read(path: &Path) -> Result<(Witness, Vec<u8>)> {
    let file = open_record(path)?.ok_or("synthetic recovery witness is missing")?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("synthetic recovery witness exceeds its size limit".into());
    }
    let witness: Witness =
        serde_json::from_slice(&bytes).map_err(|_| "malformed synthetic recovery witness")?;
    let digests = [
        &witness.backup_sha256,
        &witness.snapshot_reviewer_sha256,
        &witness.source_manifest_sha256,
        &witness.artifact_sha256,
        &witness.recovery_descriptor_sha256,
    ];
    if witness.format != FORMAT
        || witness.execution <= 0
        || digests
            .iter()
            .any(|digest| !package_release::valid_digest(digest))
        || encode(&witness)? != bytes
    {
        return Err("invalid canonical synthetic recovery witness".into());
    }
    Ok((witness, bytes))
}

fn encode(witness: &Witness) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(witness)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn signing_payload(bytes: &[u8]) -> Vec<u8> {
    [SIGNING_CONTEXT, bytes].concat()
}
