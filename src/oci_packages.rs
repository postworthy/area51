//! Pinned offline package base preparation. It neither launches an Assignment
//! nor grants authority to use a prepared disk.
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use area51::research_packages::{
    MAX_INSTALL_SECONDS, MAX_PACKAGE_BYTES, MAX_PACKAGES, MAX_TOTAL_BYTES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    director::VerifiedStateLease,
    director_assignment::read_file,
    krun::{OciDiskPin, check_oci_disk},
    ledger::Scope,
    oci_catalog::{LaunchGate, PackageParentSource},
    oci_layout::{private_directory, write_new},
    package_release::{ReleasePurpose, digest_hex, publish_new_directory},
};

const ROOT: &str = "oci-package-build-v1";
const MAX_REVIEW: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    reason: String,
    #[serde(default)]
    archives: Vec<Archive>,
    acquisition_receipt: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    path: std::path::PathBuf,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    sha256: String,
    bytes: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Review<'a> {
    version: u8,
    action: &'a str,
    director: String,
    program: &'a str,
    cell: &'a str,
    parent_review: String,
    parent_manifest: &'a str,
    parent_disk_sha256: String,
    installation: String,
    expires_at: i64,
    install_seconds: u16,
    builder_memory_mib: u32,
    reason: &'a str,
    archives: Vec<Pin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed_acquisition: Option<SignedAcquisition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_source: Option<PackageParentSource>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAcquisition {
    receipt_sha256: String,
    policy_sha256: String,
    release_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt<'a> {
    version: u8,
    status: &'a str,
    launch_authorized: bool,
    exact_review_sha256: String,
    disk_format: &'a str,
    disk_sha256: String,
    disk_bytes: u64,
}

pub(crate) struct PreparedBase {
    pub(crate) parent_review: [u8; 32],
    pub(crate) parent_manifest: String,
    pub(crate) parent_disk_sha256: String,
    pub(crate) installation: String,
    pub(crate) acquisition_policy: Option<String>,
    pub(crate) parent_source: Option<PackageParentSource>,
    pub(crate) expires_at: i64,
    pub(crate) receipt_sha256: String,
    pub(crate) disk: File,
    pub(crate) pin: OciDiskPin,
}

pub(crate) fn open_prepared(
    authority: &VerifiedStateLease,
    scope: Scope<&str>,
    key: &str,
) -> Result<PreparedBase> {
    let expected = crate::oci_catalog::hash_arg(key)?;
    let parent_dir = authority.path.join(ROOT);
    let _parent = private_directory(&parent_dir, false)?;
    let entry = parent_dir.join(key);
    let _entry = private_directory(&entry, false)?;
    let review = read_file(&entry.join("review.json"), MAX_REVIEW)?;
    let bytes = read_file(&entry.join("receipt.json"), MAX_REVIEW)?;
    if <[u8; 32]>::from(Sha256::digest(&review)) != expected {
        return Err("prepared package review no longer matches its exact digest".into());
    }
    let plan: Review<'_> = serde_json::from_slice(&review)?;
    let receipt: Receipt<'_> = serde_json::from_slice(&bytes)?;
    if plan.version != 1
        || plan.director != digest_hex(&authority.identity)
        || plan.program != scope.program
        || plan.cell != scope.cell
        || receipt.version != 1
        || receipt.status != "packaged-awaiting-catalog-review"
        || receipt.launch_authorized
        || receipt.exact_review_sha256 != key
        || receipt.disk_format != "raw-ext4"
    {
        return Err("prepared package base is not the exact scoped quarantined result".into());
    }
    let parent_review = crate::oci_catalog::hash_arg(&plan.parent_review)?;
    let source = LaunchGate {
        director: authority.identity,
        scope,
        hash: parent_review,
        expires_at: 0,
    }
    .require_package_preparation(authority)?;
    if plan.parent_source != source.review_marker() {
        return Err("prepared package review differs from its parent source".into());
    }
    if let Some(provenance) = &plan.signed_acquisition
        && [
            &provenance.receipt_sha256,
            &provenance.policy_sha256,
            &provenance.release_sha256,
        ]
        .into_iter()
        .any(|id| !crate::package_release::valid_digest(id))
    {
        return Err("prepared package base has invalid acquisition provenance".into());
    }
    let pin = OciDiskPin::parse(receipt.disk_bytes, &receipt.disk_sha256)?;
    let disk = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(entry.join("root.ext4"))?;
    check_oci_disk(&disk, pin)?;
    Ok(PreparedBase {
        parent_review,
        parent_manifest: plan.parent_manifest.to_owned(),
        parent_disk_sha256: plan.parent_disk_sha256,
        installation: plan.installation,
        acquisition_policy: plan.signed_acquisition.map(|signed| signed.policy_sha256),
        parent_source: plan.parent_source,
        expires_at: plan.expires_at,
        receipt_sha256: digest_hex(&Sha256::digest(&bytes)),
        disk,
        pin,
    })
}

fn load(archives: Vec<Archive>) -> Result<(Vec<Pin>, Vec<Vec<u8>>)> {
    if !(1..=MAX_PACKAGES).contains(&archives.len()) {
        return Err("offline package build requires a bounded complete archive set".into());
    }
    let mut seen = BTreeSet::new();
    let mut total = 0;
    let mut pins = Vec::new();
    let mut packages = Vec::new();
    for archive in archives {
        if !archive.path.is_absolute()
            || !crate::package_release::valid_digest(&archive.sha256)
            || !seen.insert(archive.sha256.clone())
        {
            return Err(
                "offline package build needs absolute files with distinct exact pins".into(),
            );
        }
        let bytes = read_file(
            &archive.path,
            MAX_PACKAGE_BYTES.min(MAX_TOTAL_BYTES - total),
        )?;
        total += bytes.len();
        if !bytes.starts_with(b"!<arch>\n") || digest_hex(&Sha256::digest(&bytes)) != archive.sha256
        {
            return Err("offline package archive differs from its exact pin".into());
        }
        pins.push(Pin {
            sha256: archive.sha256,
            bytes: bytes.len(),
        });
        packages.push(bytes);
    }
    Ok((pins, packages))
}

pub(crate) fn prepare(
    state: &Path,
    scope: Scope<&str>,
    parent: [u8; 32],
    draft: &Path,
    exact: Option<&Path>,
    out: &mut impl Write,
) -> Result<()> {
    let installation = crate::conformance::installed_native()?;
    if installation.purpose != ReleasePurpose::Synthetic {
        return Err("offline package preparation requires a synthetic installation".into());
    }
    let authority = VerifiedStateLease::acquire(state, false)?;
    let state = authority.path.clone();
    let original = crate::oci_catalog::authorize(&authority, scope, parent)?;
    let parent_source = original.gate.require_package_preparation(&authority)?;
    let draft: Draft = serde_json::from_slice(&read_file(draft, MAX_REVIEW)?)?;
    if draft.reason.trim().is_empty()
        || draft.reason.len() > 512
        || draft.reason.chars().any(char::is_control)
    {
        return Err("offline package build needs a bounded reason".into());
    }
    let (pins, packages, signed_acquisition, expires_at) =
        if let Some(id) = draft.acquisition_receipt {
            if !draft.archives.is_empty() {
                return Err(
                    "select a signed acquisition receipt or pinned local archives, not both".into(),
                );
            }
            let (receipt, packages, expiry) =
                crate::research_apt::load_catalog(&authority, original.gate, &id)?;
            let pins = receipt
                .packages
                .into_iter()
                .map(|item| Pin {
                    sha256: item.sha256,
                    bytes: item.bytes,
                })
                .collect();
            (
                pins,
                packages,
                Some(SignedAcquisition {
                    receipt_sha256: id,
                    policy_sha256: receipt.policy_sha256,
                    release_sha256: receipt.release_sha256,
                }),
                expiry.min(original.gate.expires_at),
            )
        } else {
            let (pins, packages) = load(draft.archives)?;
            (pins, packages, None, original.gate.expires_at)
        };
    let review = Review {
        version: 1,
        action: "offline isolated package install into a private raw disk copy; no launch authority",
        director: digest_hex(&authority.identity),
        program: scope.program,
        cell: scope.cell,
        parent_review: digest_hex(&parent),
        parent_manifest: &original.manifest,
        parent_disk_sha256: digest_hex(&original.pin.sha256),
        installation: digest_hex(&installation.manifest_digest),
        expires_at,
        install_seconds: MAX_INSTALL_SECONDS,
        builder_memory_mib: crate::krun::guest_memory_mib(true),
        reason: &draft.reason,
        archives: pins,
        signed_acquisition,
        parent_source: parent_source.review_marker(),
    };
    let mut review_bytes = serde_json::to_vec_pretty(&review)?;
    review_bytes.push(b'\n');
    let Some(exact) = exact else {
        out.write_all(&review_bytes)?;
        return Ok(());
    };
    if read_file(exact, MAX_REVIEW)? != review_bytes {
        return Err("offline package build differs from its exact Director review".into());
    }
    let fingerprint = digest_hex(&Sha256::digest(&review_bytes));
    let directory = state.join(ROOT);
    let _ = private_directory(&directory, true)?;
    let destination = directory.join(&fingerprint);
    if destination.symlink_metadata().is_ok() {
        return Err("offline package preparation already has a quarantined result".into());
    }
    let stage = tempfile::Builder::new()
        .prefix(".pending-")
        .tempdir_in(&directory)?;
    let path = stage.path().join("root.ext4");
    let mut disk = OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(&path)?;
    let mut base = &original.backing;
    if io::copy(&mut base, &mut disk)? != original.pin.bytes {
        return Err("offline package copy differs from the reviewed base size".into());
    }
    crate::krun::check_package_disk_copy(&disk, original.pin)?;
    installation.generation.require_current()?;
    original.gate.require_package_preparation(&authority)?;
    drop(authority);
    crate::poc::build_offline_oci_package_copy(
        &state,
        original.gate,
        &disk,
        original.pin,
        &packages,
        review
            .signed_acquisition
            .as_ref()
            .map(|signed| signed.policy_sha256.as_str()),
        review.expires_at,
    )?;
    // The supervisor has reaped the provisioner. Do not mount or probe the
    // guest-written result on the host. The raw backend and size stay pinned.
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    for offset in (0..original.pin.bytes).step_by(buffer.len()) {
        disk.read_exact_at(&mut buffer, offset)?;
        hash.update(buffer);
    }
    let pin = OciDiskPin {
        bytes: original.pin.bytes,
        sha256: hash.finalize().into(),
    };
    disk.set_permissions(fs::Permissions::from_mode(0o400))?;
    disk.sync_all()?;
    drop(disk);
    let sealed = File::open(&path)?;
    check_oci_disk(&sealed, pin)?;
    if pin == original.pin {
        return Err("offline package install did not change the reviewed base".into());
    }
    let authority = VerifiedStateLease::acquire(&state, true)?;
    original.gate.require_package_preparation(&authority)?;
    if let Some(signed) = &review.signed_acquisition {
        crate::research_apt::require_catalog_policy(
            &authority,
            original.gate,
            &signed.policy_sha256,
        )?;
    }
    installation.generation.require_current()?;
    let receipt = Receipt {
        version: 1,
        status: "packaged-awaiting-catalog-review",
        launch_authorized: false,
        exact_review_sha256: fingerprint,
        disk_format: "raw-ext4",
        disk_sha256: digest_hex(&pin.sha256),
        disk_bytes: pin.bytes,
    };
    let mut receipt_bytes = serde_json::to_vec_pretty(&receipt)?;
    receipt_bytes.push(b'\n');
    write_new(&stage.path().join("review.json"), &review_bytes)?;
    write_new(&stage.path().join("receipt.json"), &receipt_bytes)?;
    File::open(stage.path())?.sync_all()?;
    publish_new_directory(stage.path(), &destination)?;
    let _ = stage.keep();
    File::open(directory)?.sync_all()?;
    out.write_all(&receipt_bytes)?;
    Ok(())
}
