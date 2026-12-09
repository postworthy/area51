//! Exact custody for the bounded offline Cargo Assembly recipe.

use std::io;

use sha2::{Digest, Sha256};

use crate::repository_capsule::RepositoryPath;

const VENDOR: &str = "vendor/";
const MANIFEST: &str = "Cargo.toml";
pub const MAX_CARGO_LOCK_BYTES: usize = 64 * 1024;

/// The reviewed vendor tree and exact post-update lockfile are distinct pins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OfflineCargoPins {
    pub vendor_sha256: [u8; 32],
    pub expected_lock_sha256: [u8; 32],
}

/// Hash the reviewed regular-file inventory. The order on the wire is
/// canonical and names, lengths and content checksums are all bound.
pub fn offline_cargo_vendor_digest(files: &[(RepositoryPath, Vec<u8>)]) -> io::Result<[u8; 32]> {
    let mut digest = Sha256::new();
    digest.update(b"AREA51 offline Cargo vendor inventory v1\0");
    let mut count = 0;
    let mut has_manifest = false;
    for (path, bytes) in files {
        if let Some(relative) = path.as_str().strip_prefix(VENDOR) {
            if relative
                .rsplit_once('/')
                .is_some_and(|(_, file)| file == MANIFEST)
            {
                has_manifest = true;
            }
            digest.update((relative.len() as u32).to_be_bytes());
            digest.update(relative.as_bytes());
            digest.update((bytes.len() as u64).to_be_bytes());
            digest.update(Sha256::digest(bytes));
            count += 1;
        }
    }
    if count == 0 || !has_manifest || files.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return Err(invalid(
            "offline Cargo vendor inventory is missing or noncanonical",
        ));
    }
    Ok(digest.finalize().into())
}

pub(super) fn allowed_path(path: &RepositoryPath) -> bool {
    match path.as_str() {
        MANIFEST | "Cargo.lock" => true,
        name if name.starts_with(VENDOR) => {
            let relative = &name[VENDOR.len()..];
            relative.contains('/')
                && (relative.ends_with("/Cargo.toml") || relative.ends_with(".rs"))
        }
        name => name.ends_with(".rs") && (name.starts_with("src/") || name.starts_with("tests/")),
    }
}

pub(super) fn check(files: &[(RepositoryPath, Vec<u8>)], pins: OfflineCargoPins) -> io::Result<()> {
    if pins.vendor_sha256 == [0; 32]
        || pins.expected_lock_sha256 == [0; 32]
        || pins.vendor_sha256 != offline_cargo_vendor_digest(files)?
        || !files.iter().any(|(path, _)| path.as_str() == "src/lib.rs")
    {
        return Err(invalid(
            "offline Cargo stage differs from its reviewed dependency bundle",
        ));
    }
    let old = files
        .iter()
        .find_map(|(path, body)| (path.as_str() == "Cargo.lock").then_some(body))
        .ok_or_else(|| invalid("offline Cargo stage has no exact previous lockfile"))?;
    if !(1..=MAX_CARGO_LOCK_BYTES).contains(&old.len())
        || <[u8; 32]>::from(Sha256::digest(old)) == pins.expected_lock_sha256
    {
        return Err(invalid(
            "offline update must bind distinct bounded lockfile revisions",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
