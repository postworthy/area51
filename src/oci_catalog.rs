//! Exact Director admission for OCI-derived disks. A quarantine receipt or a
//! materialization receipt alone has no authority to provision a guest.

use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    director::{VerifiedStateLease, organization_name},
    krun::{OciDiskPin, check_oci_disk},
    ledger::{Ledger, Scope},
    oci_layout::{LinuxPlatform, open_quarantined, private_directory, split_intake_selector},
    package_release::{digest_hex, valid_digest},
    research_reference::current_seconds,
};

const MAX_REVIEW_BYTES: usize = 16 * 1024;
const MAX_APPROVAL_SECONDS: i64 = 24 * 60 * 60;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PACKAGE_PROFILE: &str = "synthetic-native-packaged-oci-v1";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PROFILE: &str = "synthetic-read-only-oci-probe-v1";
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const PROFILE: &str = "synthetic-read-only-apple-oci-v1";

#[derive(Clone, Copy)]
pub(crate) struct LaunchGate<'a> {
    pub(crate) director: [u8; 16],
    pub(crate) scope: Scope<&'a str>,
    pub(crate) hash: [u8; 32],
    pub(crate) expires_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PackageParentSource {
    OfflineImport,
    CheckedDefault,
}

impl PackageParentSource {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn review_marker(self) -> Option<Self> {
        (self == Self::CheckedDefault).then_some(self)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn require_preparation_policy(self, authority: &VerifiedStateLease) -> Result<()> {
        match self {
            Self::OfflineImport => crate::oci_registry::require_offline(authority),
            Self::CheckedDefault => crate::oci_registry::require_online(authority),
        }
    }
}

impl LaunchGate<'_> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn require_package_parent(
        self,
        authority: &VerifiedStateLease,
    ) -> Result<PackageParentSource> {
        if self.director != authority.identity {
            return Err("OCI catalog approval belongs to another Director".into());
        }
        let (raw, _) = Ledger::open_director_read_only(&authority.path)?.resolve_oci(self)?;
        let parent: Review<'_> = serde_json::from_slice(&raw)?;
        package_parent_source(authority, &parent)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn require_package_preparation(
        self,
        authority: &VerifiedStateLease,
    ) -> Result<PackageParentSource> {
        let source = self.require_package_parent(authority)?;
        source.require_preparation_policy(authority)?;
        Ok(source)
    }

    pub(crate) fn require_current(self, authority: &VerifiedStateLease) -> Result<()> {
        if authority.identity != self.director {
            return Err("OCI catalog approval belongs to another Director".into());
        }
        let (stored, _) = Ledger::open_director_read_only(&authority.path)?.resolve_oci(self)?;
        let reviewed: Review<'_> = serde_json::from_slice(&stored)?;
        require_default_current(authority, &reviewed)?;
        if let Some(package) = &reviewed.package {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                let parent_gate = LaunchGate {
                    hash: hash_arg(&package.parent_review)?,
                    expires_at: 0,
                    ..self
                };
                let (raw, expiry) =
                    Ledger::open_director_read_only(&authority.path)?.resolve_oci(parent_gate)?;
                let parent: Review<'_> = serde_json::from_slice(&raw)?;
                if reviewed.profile != PACKAGE_PROFILE
                    || reviewed.hub_source.is_some()
                    || reviewed.default_checked_installation.is_some()
                    || parent.manifest != reviewed.manifest
                    || parent.disk_sha256 != package.parent_disk_sha256
                    || reviewed.expires_at > expiry
                {
                    return Err("packaged OCI approval differs from its current OCI parent".into());
                }
                let source = package_parent_source(authority, &parent)?;
                source.require_preparation_policy(authority)?;
                if package.parent_source != source.review_marker() {
                    return Err("packaged OCI review differs from its parent source".into());
                }
                if let Some(id) = &package.acquisition_policy {
                    let policy_expires = crate::research_apt::require_catalog_policy(
                        authority,
                        LaunchGate {
                            expires_at: expiry,
                            ..parent_gate
                        },
                        id,
                    )?;
                    if reviewed.expires_at > policy_expires {
                        return Err(
                            "packaged OCI approval exceeds its signed acquisition policy".into(),
                        );
                    }
                }
                return Ok(());
            }
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            {
                let _ = package;
                return Err("packaged OCI is not qualified on this host".into());
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        crate::oci_registry::require_offline(authority)?;
        if reviewed.hub_source.is_some() {
            crate::oci_registry::require_online(authority)?;
        } else {
            crate::oci_layout::require_offline_digest(authority, reviewed.manifest)?;
        }
        Ok(())
    }
}

pub(crate) struct AuthorizedDisk<'a> {
    pub(crate) backing: File,
    pub(crate) pin: OciDiskPin,
    pub(crate) gate: LaunchGate<'a>,
    pub(crate) manifest: String,
    pub(crate) platform: area51::hangar_environment::Platform,
    packaged: bool,
}

impl AuthorizedDisk<'_> {
    pub(crate) fn base_identity(&self) -> Result<[u8; 32]> {
        if self.packaged {
            return Ok(self.pin.sha256);
        }
        hash_arg(
            self.manifest
                .strip_prefix("sha256:")
                .ok_or("invalid OCI manifest identity")?,
        )
    }
}

#[derive(Deserialize)]
struct Materialized<'a> {
    version: u8,
    status: &'a str,
    launch_authorized: bool,
    director: &'a str,
    manifest: &'a str,
    platform: &'a str,
    quarantine_receipt_sha256: &'a str,
    decompressed_layer_digests_verified: bool,
    disk_format: &'a str,
    disk_bytes: u64,
    disk_sha256: &'a str,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    builder_profile: &'a str,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    tool_backing_sha256: &'a str,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    package_manifest_sha256: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Review<'a> {
    version: u8,
    profile: &'a str,
    director: String,
    program: &'a str,
    cell: &'a str,
    expires_at: i64,
    manifest: &'a str,
    platform: &'a str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hub_source: Option<&'a str>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_checked_installation: Option<String>,
    quarantine_receipt_sha256: String,
    materialization_receipt_sha256: String,
    disk_bytes: u64,
    disk_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package: Option<PackageReview<'a>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageReview<'a> {
    preparation: &'a str,
    parent_review: String,
    parent_disk_sha256: String,
    builder_installation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_source: Option<PackageParentSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acquisition_policy: Option<String>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn package_parent_source(
    authority: &VerifiedStateLease,
    parent: &Review<'_>,
) -> Result<PackageParentSource> {
    if parent.version != 1 || parent.profile != PROFILE || parent.package.is_some() {
        return Err("Debian package preparation requires an ordinary OCI parent".into());
    }
    match (parent.hub_source, parent.default_checked_installation.as_deref()) {
        (None, None) => {
            crate::oci_layout::require_offline_digest(authority, parent.manifest)?;
            Ok(PackageParentSource::OfflineImport)
        }
        (Some(_), Some(installation)) if valid_digest(installation) => {
            require_default_current(authority, parent)?;
            Ok(PackageParentSource::CheckedDefault)
        }
        _ => Err("Debian package preparation accepts only offline imports or the checked official default".into()),
    }
}

pub(crate) fn scope<'a>(program: &'a OsStr, cell: &'a OsStr) -> Result<Scope<&'a str>> {
    Ok(Scope {
        program: organization_name(program)?,
        cell: organization_name(cell)?,
    })
}

pub(crate) fn hash_arg(hex: &str) -> Result<[u8; 32]> {
    if !valid_digest(hex) {
        return Err("expected a lowercase OCI catalog review SHA-256".into());
    }
    let mut bytes = [0u8; 32];
    for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(bytes)
}

fn build_review<'a>(
    authority: &VerifiedStateLease,
    scope: Scope<&'a str>,
    selector: &'a str,
    platform: &'a str,
    expires_at: i64,
    default_checked_installation: Option<&str>,
) -> Result<(Review<'a>, OciDiskPin, File)> {
    let parsed = LinuxPlatform::parse(platform)?;
    let (manifest, hub_source) = split_intake_selector(selector)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if parsed != LinuxPlatform::Amd64 {
        return Err("the Linux x86-64 synthetic OCI catalog requires a Linux amd64 image".into());
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        if parsed != LinuxPlatform::Arm64 || hub_source.is_some() {
            return Err(
                "the Apple synthetic OCI catalog requires offline Linux arm64 intake".into(),
            );
        }
        crate::oci_registry::require_offline(authority)?;
    }
    let (entry, _, quarantine) = open_quarantined(authority, selector, parsed)?;
    if let Some(check) = default_checked_installation {
        require_default_origin(authority, manifest, hub_source, &quarantine, check)?;
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let materialized = entry.join(crate::oci_materialize::RESULT);
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let materialized = entry.join(crate::poc::oci_apple_materialize::RESULT);
    let _dir = private_directory(&materialized, false)?;
    let bytes = crate::director_assignment::read_file(
        &materialized.join("receipt.json"),
        MAX_REVIEW_BYTES,
    )?;
    let receipt: Materialized<'_> = serde_json::from_slice(&bytes)?;
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if receipt.builder_profile != crate::poc::oci_apple_materialize::PROFILE
        || receipt.tool_backing_sha256 != digest_hex(&OciDiskPin::apple_provisioner()?.sha256)
        || !valid_digest(receipt.package_manifest_sha256)
    {
        return Err("Apple OCI backing lacks the reviewed offline provisioner provenance".into());
    }
    let director = digest_hex(&authority.identity);
    let quarantine_sha = digest_hex(&Sha256::digest(quarantine));
    if receipt.version != 1
        || receipt.status != "materialized-awaiting-catalog-review"
        || receipt.launch_authorized
        || receipt.director != director
        || receipt.manifest != manifest
        || receipt.platform != platform
        || receipt.quarantine_receipt_sha256 != quarantine_sha
        || !receipt.decompressed_layer_digests_verified
        || receipt.disk_format != "raw-ext4"
    {
        return Err("OCI materialization receipt is inconsistent with the exact quarantine".into());
    }
    let pin = OciDiskPin::parse(receipt.disk_bytes, receipt.disk_sha256)?;
    let backing = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(materialized.join("root.ext4"))?;
    check_oci_disk(&backing, pin)?;
    let review = Review {
        version: 1,
        profile: PROFILE,
        director,
        program: scope.program,
        cell: scope.cell,
        expires_at,
        manifest,
        platform,
        hub_source,
        default_checked_installation: default_checked_installation.map(str::to_owned),
        quarantine_receipt_sha256: quarantine_sha,
        materialization_receipt_sha256: digest_hex(&Sha256::digest(&bytes)),
        disk_bytes: pin.bytes,
        disk_sha256: digest_hex(&pin.sha256),
        package: None,
    };
    Ok((review, pin, backing))
}

fn require_default_origin(
    authority: &VerifiedStateLease,
    manifest: &str,
    hub_source: Option<&str>,
    quarantine: &[u8],
    checked: &str,
) -> Result<()> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        #[derive(Deserialize)]
        struct Origin<'a> {
            #[serde(borrow)]
            hub: crate::oci_layout::HubOrigin<'a>,
        }
        let origin: Origin<'_> = serde_json::from_slice(quarantine)?;
        if !valid_digest(checked)
            || hub_source.is_none()
            || origin.hub.repository != crate::oci_registry::DEFAULT_REPOSITORY
            || origin.hub.tag != crate::oci_registry::DEFAULT_TAG
        {
            return Err("checked default OCI requires official Stable Slim provenance".into());
        }
        crate::oci_default::require_allowed(authority, manifest)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (authority, manifest, hub_source, quarantine, checked);
        Err("checked default OCI is not qualified on this platform".into())
    }
}

fn require_default_current(authority: &VerifiedStateLease, review: &Review<'_>) -> Result<()> {
    if review.default_checked_installation.is_none() {
        return Ok(());
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if review.hub_source.is_none() || review.package.is_some() {
            return Err("checked default selection is not an ordinary public OCI base".into());
        }
        crate::oci_default::require_allowed(authority, review.manifest)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = authority;
        Err("checked default OCI is not qualified on this platform".into())
    }
}

fn review_bytes(review: &Review<'_>) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(review)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn default_backing(
    authority: &VerifiedStateLease,
    scope: Scope<&str>,
    selector: &str,
) -> Result<(OciDiskPin, File)> {
    if split_intake_selector(selector)?.1.is_none() {
        return Err("default OCI backing cannot use the offline catalog".into());
    }
    Ledger::open_director_read_only(&authority.path)?.require_cell(scope)?;
    let (_, pin, file) = build_review(authority, scope, selector, "linux/amd64", 0, None)?;
    Ok((pin, file))
}

pub(crate) fn review(
    state: &Path,
    scope: Scope<&str>,
    selector: &str,
    platform: &str,
    expires_at: i64,
    approved: Option<&Path>,
    out: &mut dyn Write,
) -> Result<()> {
    review_selection(
        state,
        scope,
        SelectionSource::Exact { selector, platform },
        expires_at,
        approved,
        out,
    )
}

enum SelectionSource<'a> {
    Exact {
        selector: &'a str,
        platform: &'a str,
    },
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    CheckedDefault,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn review_default(
    state: &Path,
    scope: Scope<&str>,
    expires_at: i64,
    approved: Option<&Path>,
    out: &mut dyn Write,
) -> Result<()> {
    review_selection(
        state,
        scope,
        SelectionSource::CheckedDefault,
        expires_at,
        approved,
        out,
    )
}

fn review_selection(
    state: &Path,
    scope: Scope<&str>,
    source: SelectionSource<'_>,
    expires_at: i64,
    approved: Option<&Path>,
    out: &mut dyn Write,
) -> Result<()> {
    let now = current_seconds()?;
    if expires_at <= now || expires_at > now.saturating_add(MAX_APPROVAL_SECONDS) {
        return Err("OCI approval requires an expiry within the next 24 hours".into());
    }
    let authority = VerifiedStateLease::acquire(state, approved.is_some())?;
    let ledger = if approved.is_some() {
        Ledger::create_or_open(&authority.path)?
    } else {
        Ledger::open_director_read_only(&authority.path)?
    };
    ledger.require_cell(scope)?;
    let bytes = match source {
        SelectionSource::Exact { selector, platform } => {
            let (review, _, _) =
                build_review(&authority, scope, selector, platform, expires_at, None)?;
            review_bytes(&review)?
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        SelectionSource::CheckedDefault => {
            let installation = crate::conformance::installed_native()?;
            if installation.purpose != crate::package_release::ReleasePurpose::Synthetic {
                return Err(
                    "default catalog review requires a verified synthetic installation".into(),
                );
            }
            let generation = digest_hex(&installation.manifest_digest);
            let candidate = crate::oci_default::checked_candidate(&authority, &generation)?;
            let (review, pin, _) = build_review(
                &authority,
                scope,
                &candidate.selector,
                "linux/amd64",
                expires_at,
                Some(&generation),
            )?;
            if pin.bytes != candidate.disk_bytes || review.disk_sha256 != candidate.disk_sha256 {
                return Err("default OCI backing differs from its checked preparation".into());
            }
            installation.generation.require_current()?;
            review_bytes(&review)?
        }
    };
    authority.require_current()?;
    if let Some(approved) = approved {
        if crate::director_assignment::read_file(approved, MAX_REVIEW_BYTES)? != bytes {
            return Err("OCI approval requires the byte-exact Director review".into());
        }
        let hash = Sha256::digest(&bytes).into();
        ledger.approve_oci(
            LaunchGate {
                director: authority.identity,
                scope,
                hash,
                expires_at,
            },
            &bytes,
        )?;
        writeln!(
            out,
            "Approved synthetic OCI catalog review {}",
            digest_hex(&hash)
        )?;
    } else {
        out.write_all(&bytes)?;
    }
    Ok(())
}

pub(crate) fn authorize<'a>(
    authority: &VerifiedStateLease,
    scope: Scope<&'a str>,
    hash: [u8; 32],
) -> Result<AuthorizedDisk<'a>> {
    let mut gate = LaunchGate {
        director: authority.identity,
        scope,
        hash,
        expires_at: 0,
    };
    let (stored, expires_at) =
        Ledger::open_director_read_only(&authority.path)?.resolve_oci(gate)?;
    let reviewed: Review<'_> = serde_json::from_slice(&stored)?;
    if reviewed.version != 1
        || reviewed.profile != PROFILE
        || reviewed.expires_at != expires_at
        || reviewed.package.is_some()
    {
        return Err("stored OCI approval is not applicable to the synthetic launch profile".into());
    }
    let selector = reviewed.hub_source.map_or_else(
        || reviewed.manifest.to_owned(),
        |key| format!("{}@hub:{key}", reviewed.manifest),
    );
    require_default_current(authority, &reviewed)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let Some(checked) = &reviewed.default_checked_installation {
        let installation = crate::conformance::installed_native()?;
        if installation.purpose != crate::package_release::ReleasePurpose::Synthetic
            || digest_hex(&installation.manifest_digest) != *checked
        {
            return Err(
                "default catalog approval belongs to a different checked installation".into(),
            );
        }
    }
    let (review, pin, backing) = build_review(
        authority,
        scope,
        &selector,
        reviewed.platform,
        expires_at,
        reviewed.default_checked_installation.as_deref(),
    )?;
    if review_bytes(&review)? != stored || current_seconds()? >= expires_at {
        return Err(
            "launch backing, provenance or authority differs from the approved OCI review".into(),
        );
    }
    authority.require_current()?;
    gate.expires_at = expires_at;
    Ok(AuthorizedDisk {
        backing,
        pin,
        gate,
        manifest: reviewed.manifest.to_owned(),
        platform: match LinuxPlatform::parse(reviewed.platform)? {
            LinuxPlatform::Amd64 => area51::hangar_environment::Platform::LinuxAmd64,
            LinuxPlatform::Arm64 => area51::hangar_environment::Platform::LinuxArm64,
        },
        packaged: false,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn packaged_review<'a>(
    authority: &VerifiedStateLease,
    scope: Scope<&'a str>,
    preparation: &str,
    expires_at: i64,
) -> Result<(Vec<u8>, AuthorizedDisk<'a>)> {
    let prepared = crate::oci_packages::open_prepared(authority, scope, preparation)?;
    let parent = authorize(authority, scope, prepared.parent_review)?;
    let installation = crate::conformance::installed_native()?;
    if prepared.parent_manifest != parent.manifest
        || prepared.parent_disk_sha256 != digest_hex(&parent.pin.sha256)
        || prepared.installation != digest_hex(&installation.manifest_digest)
        || installation.purpose != crate::package_release::ReleasePurpose::Synthetic
        || expires_at > prepared.expires_at.min(parent.gate.expires_at)
        || expires_at <= current_seconds()?
        || prepared.pin.bytes != parent.pin.bytes
        || prepared.pin == parent.pin
    {
        return Err("packaged OCI review no longer matches its parent, builder or expiry".into());
    }
    parent.gate.require_current(authority)?;
    if let Some(id) = &prepared.acquisition_policy {
        let expiry = crate::research_apt::require_catalog_policy(authority, parent.gate, id)?;
        if expires_at > expiry {
            return Err("packaged OCI review exceeds the signed acquisition policy expiry".into());
        }
    }
    let review = Review {
        version: 1,
        profile: PACKAGE_PROFILE,
        director: digest_hex(&authority.identity),
        program: scope.program,
        cell: scope.cell,
        expires_at,
        manifest: &prepared.parent_manifest,
        platform: "linux/amd64",
        hub_source: None,
        default_checked_installation: None,
        quarantine_receipt_sha256: preparation.to_owned(),
        materialization_receipt_sha256: prepared.receipt_sha256,
        disk_bytes: prepared.pin.bytes,
        disk_sha256: digest_hex(&prepared.pin.sha256),
        package: Some(PackageReview {
            preparation,
            parent_review: digest_hex(&prepared.parent_review),
            parent_disk_sha256: prepared.parent_disk_sha256,
            builder_installation: prepared.installation,
            parent_source: prepared.parent_source,
            acquisition_policy: prepared.acquisition_policy,
        }),
    };
    let bytes = review_bytes(&review)?;
    let disk = AuthorizedDisk {
        backing: prepared.disk,
        pin: prepared.pin,
        gate: LaunchGate {
            director: authority.identity,
            scope,
            hash: Sha256::digest(&bytes).into(),
            expires_at,
        },
        manifest: prepared.parent_manifest,
        platform: area51::hangar_environment::Platform::LinuxAmd64,
        packaged: true,
    };
    Ok((bytes, disk))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn review_packaged(
    state: &Path,
    scope: Scope<&str>,
    preparation: &str,
    expires_at: i64,
    exact: Option<&Path>,
    out: &mut impl Write,
) -> Result<()> {
    let authority = VerifiedStateLease::acquire(state, exact.is_some())?;
    let (bytes, disk) = packaged_review(&authority, scope, preparation, expires_at)?;
    authority.require_current()?;
    if let Some(exact) = exact {
        if crate::director_assignment::read_file(exact, MAX_REVIEW_BYTES)? != bytes {
            return Err("packaged OCI admission requires the byte-exact Director review".into());
        }
        Ledger::open_for_launch(&authority.path)?.approve_oci(disk.gate, &bytes)?;
        writeln!(
            out,
            "Approved synthetic packaged OCI catalog review {}",
            digest_hex(&disk.gate.hash)
        )?;
    } else {
        out.write_all(&bytes)?;
    }
    Ok(())
}

pub(crate) fn authorize_native<'a>(
    authority: &VerifiedStateLease,
    scope: Scope<&'a str>,
    hash: [u8; 32],
) -> Result<AuthorizedDisk<'a>> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let (stored, expiry) =
            Ledger::open_director_read_only(&authority.path)?.resolve_oci(LaunchGate {
                director: authority.identity,
                scope,
                hash,
                expires_at: 0,
            })?;
        let review: Review<'_> = serde_json::from_slice(&stored)?;
        if let Some(package) = review.package {
            let (exact, disk) = packaged_review(authority, scope, package.preparation, expiry)?;
            if stored != exact || disk.gate.hash != hash {
                return Err("packaged OCI backing differs from its exact catalog approval".into());
            }
            disk.gate.require_current(authority)?;
            return Ok(disk);
        }
    }
    authorize(authority, scope, hash)
}

pub(crate) fn revoke(state: &Path, hash: [u8; 32]) -> Result<()> {
    let authority = VerifiedStateLease::acquire(state, true)?;
    Ledger::open_for_launch(&authority.path)?.revoke_oci(authority.identity, hash)?;
    println!("Revoked synthetic OCI catalog review {}", digest_hex(&hash));
    Ok(())
}
