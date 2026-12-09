//! Director-provided relocatable executable intake for offline Hangar tools.
//! Import verifies inert bytes only. It never executes an imported file.
use std::{io::Write, os::unix::fs::PermissionsExt, path::Path};

use area51::hangar_environment::{Hash, MAX_TOOL_BUNDLE_BYTES, validate_tool_bundle};

use crate::{
    Result, director::VerifiedStateLease, director_assignment::read_file, oci_catalog::hash_arg,
    oci_layout::private_directory, package_release::digest_hex,
};

const DIRECTORY: &str = "hangar-tool-bundles";

pub(crate) fn import(state: &Path, source: &Path, expected: &str) -> Result<()> {
    let digest = hash_arg(expected)?;
    let bytes = read_file(source, MAX_TOOL_BUNDLE_BYTES)?;
    validate_tool_bundle(&bytes, digest)?;
    let lease = VerifiedStateLease::acquire(state, true)?;
    let root = lease.path.join(DIRECTORY);
    let directory = private_directory(&root, true)?;
    let path = root.join(expected);
    if !path.try_exists()? {
        let mut file = tempfile::NamedTempFile::new_in(&root)?;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o400))?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        lease.require_current()?;
        file.persist_noclobber(&path)?;
        directory.sync_all()?;
    }
    read_from(&lease.path, digest)?;
    println!("Imported verified offline Hangar tool bundle {expected}. No execution authorized.");
    Ok(())
}

pub(crate) fn read_from(state: &Path, digest: Hash) -> Result<Vec<u8>> {
    let root = state.join(DIRECTORY);
    private_directory(&root, false)?;
    let bytes = read_file(&root.join(digest_hex(&digest)), MAX_TOOL_BUNDLE_BYTES)?;
    validate_tool_bundle(&bytes, digest)?;
    Ok(bytes)
}
