//! Detached publisher authentication and installed release verification.

use std::{
    collections::BTreeMap,
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata as FileMetadata, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::Path,
};

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Result, director};

const HEADER: &str = "AREA51 synthetic release v1";
const SEQUENCED_HEADER: &str = "AREA51 synthetic release v2";
const PROTECTED_HEADER: &str = "AREA51 protected release v1";
const INSTALLED_METADATA: &str = ".area51-release";
const INSTALLED_SIGNATURE: &str = ".area51-release.sig";
const MAX_METADATA_BYTES: usize = 512;
const MAX_KEY_BYTES: usize = 1024;
const PUBLIC_KEY_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const MAX_HANDOFF_INVENTORY: usize = 64 * 1024;
const MAX_HANDOFF_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_PACKAGE_FILE_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleasePurpose {
    Synthetic,
    Protected,
}

impl ReleasePurpose {
    fn sequenced_header(self) -> &'static str {
        match self {
            Self::Synthetic => SEQUENCED_HEADER,
            Self::Protected => PROTECTED_HEADER,
        }
    }

    pub(crate) fn inventory_header(self) -> &'static str {
        match self {
            Self::Synthetic => "AREA51 synthetic package v2",
            Self::Protected => "AREA51 protected package v1",
        }
    }
}

struct Metadata<'a> {
    purpose: ReleasePurpose,
    platform: &'a str,
    source: &'a str,
    archive: &'a str,
    inventory: &'a str,
    sequence: u64,
    previous: Option<&'a str>,
}

impl<'a> Metadata<'a> {
    fn parse(bytes: &'a [u8], purpose: ReleasePurpose) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| "invalid release metadata")?;
        let lines: Vec<_> = text.split('\n').collect();
        let (platform, source, archive, inventory, sequence, previous) = match lines.as_slice() {
            [HEADER, platform, source, archive, inventory, ""]
                if purpose == ReleasePurpose::Synthetic =>
            {
                (platform, source, archive, inventory, 0, None)
            }
            [
                header,
                platform,
                source,
                archive,
                inventory,
                sequence,
                previous,
                "",
            ] if *header == purpose.sequenced_header() => {
                let sequence = sequence
                    .strip_prefix("sequence ")
                    .ok_or("invalid synthetic release sequence")?;
                let previous = match previous.strip_prefix("previous-sha256 ") {
                    Some("-") => None,
                    Some(value) if valid_digest(value) => Some(value),
                    _ => return Err("invalid synthetic release predecessor".into()),
                };
                (
                    platform,
                    source,
                    archive,
                    inventory,
                    parse_sequence(sequence)?,
                    previous,
                )
            }
            _ => {
                return Err("release metadata does not match the required release purpose".into());
            }
        };
        let platform = platform
            .strip_prefix("platform ")
            .filter(|value| matches!(*value, "linux-x86_64" | "macos-arm64"))
            .ok_or("invalid synthetic release platform")?;
        Ok(Self {
            purpose,
            platform,
            source: field_digest(source, "source-sha256 ")?,
            archive: field_digest(archive, "archive-sha256 ")?,
            inventory: field_digest(inventory, "inventory-sha256 ")?,
            sequence,
            previous,
        })
    }
}

fn parse_sequence(value: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|sequence| *sequence != 0 && sequence.to_string() == value)
        .ok_or_else(|| "invalid synthetic release sequence".into())
}

fn field_digest<'a>(line: &'a str, prefix: &str) -> Result<&'a str> {
    line.strip_prefix(prefix)
        .filter(|value| valid_digest(value))
        .ok_or_else(|| "invalid synthetic release digest field".into())
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn native_platform() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("linux-x86_64"),
        ("macos", "aarch64") => Ok("macos-arm64"),
        _ => Err("unsupported synthetic release platform".into()),
    }
}

pub(crate) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [command, private, public] if command == "keygen-synthetic" => {
            let key = Ed25519KeyPair::generate()
                .map_err(|_| "synthetic publisher key generation failed")?;
            let document = key
                .to_pkcs8v1()
                .map_err(|_| "synthetic publisher key serialization failed")?;
            write_new(Path::new(private), document.as_ref())?;
            write_new(Path::new(public), key.public_key().as_ref())
        }
        [command, private, metadata, signature] if command == "sign-synthetic" => {
            let metadata = read_bounded(Path::new(metadata), MAX_METADATA_BYTES)?;
            Metadata::parse(&metadata, ReleasePurpose::Synthetic)?;
            sign_detached(Path::new(private), &metadata, Path::new(signature))
        }
        [command, build, sequence, previous, output] if command == "sequence-synthetic" => {
            sequence_metadata(build, sequence, previous, output)
        }
        [command, build, sequence, prefix, public, active, output]
            if command == "sequence-protected" =>
        {
            sequence_protected_metadata(build, sequence, prefix, public, active, output)
        }
        [command, public, metadata, signature, staging] if command == "stage-synthetic" => {
            stage_release(
                public,
                metadata,
                signature,
                staging,
                ReleasePurpose::Synthetic,
            )
        }
        [command, public, metadata, signature, staging, archive]
            if command == "stage-protected" =>
        {
            stage_release(
                public,
                metadata,
                signature,
                staging,
                ReleasePurpose::Protected,
            )?;
            stage_protected_archive(Path::new(archive), Path::new(staging))
        }
        [
            command,
            public,
            metadata,
            signature,
            archive,
            source,
            mode @ ..,
        ] if command == "verify-synthetic" => {
            let release = SignedRelease::read(Path::new(metadata), Path::new(signature))?;
            let public = read_bounded(Path::new(public), PUBLIC_KEY_BYTES)?;
            let signed = release.verify(&public, ReleasePurpose::Synthetic)?;
            require_source(&signed, source)?;
            match mode {
                [] if signed.previous.is_none() => {}
                [installed] => check_upgrade(&signed, &public, Path::new(installed))?,
                _ => return Err("release requires its installed predecessor".into()),
            }
            if archive_digest(open_regular(Path::new(archive))?)? != signed.archive {
                return Err(
                    "archive SHA-256 differs from the authenticated publisher release".into(),
                );
            }
            println!("{}", signed.inventory);
            Ok(())
        }
        [
            command,
            public,
            metadata,
            signature,
            archive,
            source,
            reviewed,
            upgrade @ ..,
        ] if command == "verify-protected" => {
            let public = trusted_public(Path::new(public))?;
            let release = SignedRelease::read(Path::new(metadata), Path::new(signature))?;
            let signed = release.verify(&public, ReleasePurpose::Protected)?;
            require_source(&signed, source)?;
            let receipt = release.review(&signed);
            require_reviewed_protected_release(&receipt, reviewed)?;
            match upgrade {
                [] => require_initial_protected(&signed)?,
                [prefix, active] => {
                    let generation = InstalledGeneration::acquire(Path::new(prefix))?;
                    let active = verify_protected_installation(
                        &generation,
                        &public,
                        protected_digest(active)?,
                    )?;
                    require_protected_predecessor(&signed, &active)?;
                }
                _ => return Err(
                    "protected upgrade requires the active prefix and reviewed predecessor digest"
                        .into(),
                ),
            }
            verify_archived_package(Path::new(archive), &receipt)?;
            println!("{}", receipt.inventory_sha256);
            Ok(())
        }
        [
            command,
            source,
            linux,
            linux_key,
            linux_review,
            macos,
            macos_key,
            macos_review,
        ] if command == "verify-protected-pair" => {
            let linux = verify_retained_protected_release(
                Path::new(linux),
                Path::new(linux_key),
                source,
                linux_review,
                "linux-x86_64",
            )?;
            let macos = verify_retained_protected_release(
                Path::new(macos),
                Path::new(macos_key),
                source,
                macos_review,
                "macos-arm64",
            )?;
            println!(
                "Verified protected rehearsal archives for source {}.",
                linux.source_sha256
            );
            println!("Linux x86-64 archive SHA-256 {}", linux.archive_sha256);
            println!(
                "Apple-silicon macOS archive SHA-256 {}",
                macos.archive_sha256
            );
            println!("Protected deployment qualification is separate.");
            Ok(())
        }
        [command, public, prefix, reviewed] if command == "verify-installed-protected" => {
            let public = trusted_public(Path::new(public))?;
            let reviewed = protected_digest(reviewed)?;
            let generation = InstalledGeneration::acquire(Path::new(prefix))?;
            let release = verify_protected_installation(&generation, &public, reviewed)?;
            println!(
                "Verified protected publisher receipt {} and installed inventory {}. Protected operation remains disabled.",
                release.metadata_sha256, release.inventory_sha256,
            );
            Ok(())
        }
        [command, public, staged, destination, source, operation]
            if command == "activate-synthetic" =>
        {
            let upgrade = match operation.to_str() {
                Some("install") => false,
                Some("upgrade") => true,
                _ => return Err("invalid synthetic package activation operation".into()),
            };
            activate(
                Path::new(public),
                Path::new(staged),
                Path::new(destination),
                source,
                PackageActivation::Synthetic { upgrade },
            )
        }
        [
            command,
            public,
            staged,
            destination,
            source,
            reviewed,
            upgrade @ ..,
        ] if command == "activate-protected" => {
            let predecessor = match upgrade {
                [] => None,
                [active] => Some(protected_digest(active)?),
                _ => {
                    return Err("protected upgrade requires the reviewed predecessor digest".into());
                }
            };
            activate(
                Path::new(public),
                Path::new(staged),
                Path::new(destination),
                source,
                PackageActivation::Protected {
                    reviewed,
                    predecessor,
                },
            )
        }
        _ => Err("invalid synthetic package command; see area51 --help".into()),
    }
}

fn verify_retained_protected_release(
    evidence: &Path,
    publisher: &Path,
    source: &OsStr,
    reviewed: &OsStr,
    platform: &str,
) -> Result<InstalledRelease> {
    let public = trusted_public(publisher)?;
    let release = SignedRelease::read(
        &evidence.join("archive.release"),
        &evidence.join("signer/release.sig"),
    )?;
    let signed = release.verify_signature(&public, ReleasePurpose::Protected)?;
    if signed.platform != platform {
        return Err("retained protected release differs from the selected platform".into());
    }
    require_source(&signed, source)?;
    require_initial_protected(&signed)?;
    let receipt = release.review(&signed);
    require_reviewed_protected_release(&receipt, reviewed)?;
    verify_archived_package(
        &evidence.join(format!("area51-protected-{platform}.tar.gz")),
        &receipt,
    )?;
    Ok(receipt)
}

/// Issue a disposable publisher identity for one synthetic rehearsal archive.
/// The private key never leaves this invocation and the output grants no deployment authority.
pub(crate) fn sign_protected_rehearsal(
    archive: &Path,
    metadata: &Path,
    output: &Path,
) -> Result<()> {
    let bytes = read_bounded(metadata, MAX_METADATA_BYTES)?;
    let review = Metadata::parse(&bytes, ReleasePurpose::Protected)?;
    require_initial_protected(&review)?;
    if review.platform != native_platform()? {
        return Err("rehearsal package platform differs from this host".into());
    }
    let release = InstalledRelease {
        platform: review.platform.into(),
        source_sha256: review.source.into(),
        archive_sha256: review.archive.into(),
        inventory_sha256: review.inventory.into(),
        metadata_sha256: digest_hex(&Sha256::digest(&bytes)),
        sequence: review.sequence,
    };
    verify_archived_package(archive, &release)?;
    let parent = output
        .parent()
        .ok_or("rehearsal evidence requires a parent directory")?;
    private_directory(parent)?;
    let staged = tempfile::tempdir_in(parent)?;
    let publisher =
        Ed25519KeyPair::generate().map_err(|_| "rehearsal publisher entropy unavailable")?;
    write_new(
        &staged.path().join("publisher.pub"),
        publisher.public_key().as_ref(),
    )?;
    write_new(
        &staged.path().join("release.sig"),
        publisher.sign(&bytes).as_ref(),
    )?;
    publish_new_directory(staged.path(), output)?;
    println!(
        "Signed the disposable protected Native rehearsal archive. The evidence has synthetic scope."
    );
    Ok(())
}

fn stage_release(
    public: &OsStr,
    metadata: &OsStr,
    signature: &OsStr,
    staging: &OsStr,
    purpose: ReleasePurpose,
) -> Result<()> {
    let staging = Path::new(staging);
    let key = read_bounded(Path::new(public), PUBLIC_KEY_BYTES)?;
    let release = SignedRelease::read(Path::new(metadata), Path::new(signature))?;
    Metadata::parse(&release.metadata, purpose)?;
    write_new(&staging.join("publisher.pub"), &key)?;
    write_new(&staging.join("release"), &release.metadata)?;
    write_new(&staging.join("release.sig"), &release.signature)
}

fn stage_protected_archive(archive: &Path, staging: &Path) -> Result<()> {
    let archive = open_regular(archive)?;
    let size = archive.metadata()?.len();
    if size == 0 || size > MAX_HANDOFF_ARCHIVE_BYTES {
        return Err("protected archive exceeds its supported size bound".into());
    }
    let mut destination = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(staging.join("package.tar.gz"))?;
    let copied = io::copy(&mut archive.take(size + 1), &mut destination)?;
    if copied != size {
        return Err("protected archive changed size while staging".into());
    }
    Ok(())
}

struct SignedRelease {
    metadata: Vec<u8>,
    signature: Vec<u8>,
}

impl SignedRelease {
    fn read(metadata: &Path, signature: &Path) -> Result<Self> {
        Ok(Self {
            metadata: read_bounded(metadata, MAX_METADATA_BYTES)?,
            signature: read_bounded(signature, SIGNATURE_BYTES)?,
        })
    }

    fn installed(directory: &Path) -> Result<Self> {
        Self::read(
            &directory.join(INSTALLED_METADATA),
            &directory.join(INSTALLED_SIGNATURE),
        )
    }

    fn verify_signature(&self, public: &[u8], purpose: ReleasePurpose) -> Result<Metadata<'_>> {
        verify_detached(public, &self.metadata, &self.signature).map_err(|_| match purpose {
            ReleasePurpose::Synthetic => "invalid synthetic publisher signature",
            ReleasePurpose::Protected => "invalid protected publisher signature",
        })?;
        Metadata::parse(&self.metadata, purpose)
    }

    fn verify(&self, public: &[u8], purpose: ReleasePurpose) -> Result<Metadata<'_>> {
        let signed = self.verify_signature(public, purpose)?;
        if signed.platform != native_platform()? {
            return Err("authenticated release platform differs from this host".into());
        }
        Ok(signed)
    }

    fn review(&self, signed: &Metadata<'_>) -> InstalledRelease {
        InstalledRelease {
            platform: signed.platform.into(),
            source_sha256: signed.source.into(),
            archive_sha256: signed.archive.into(),
            inventory_sha256: signed.inventory.into(),
            metadata_sha256: digest_hex(&Sha256::digest(&self.metadata)),
            sequence: signed.sequence,
        }
    }
}

pub(crate) fn sign_detached(private: &Path, bytes: &[u8], signature: &Path) -> Result<()> {
    sign_detached_for(private, bytes, signature, None)
}

pub(crate) fn sign_detached_for(
    private: &Path,
    bytes: &[u8],
    signature: &Path,
    expected_public_sha256: Option<&str>,
) -> Result<()> {
    write_new(
        signature,
        &sign_detached_bytes(private, bytes, expected_public_sha256)?,
    )
}

pub(crate) fn sign_detached_bytes(
    private: &Path,
    bytes: &[u8],
    expected_public_sha256: Option<&str>,
) -> Result<[u8; SIGNATURE_BYTES]> {
    let file = director::open_record(private)?.ok_or("synthetic signing key is missing")?;
    let mut document = Zeroizing::new(Vec::new());
    file.take(MAX_KEY_BYTES as u64 + 1)
        .read_to_end(&mut document)?;
    if document.len() > MAX_KEY_BYTES {
        return Err("synthetic signing key exceeds its size limit".into());
    }
    let key = Ed25519KeyPair::from_pkcs8(&document).map_err(|_| "invalid synthetic signing key")?;
    if expected_public_sha256
        .is_some_and(|expected| digest_hex(&Sha256::digest(key.public_key().as_ref())) != expected)
    {
        return Err("synthetic signing key differs from the reviewed key fingerprint".into());
    }
    Ok(key.sign(bytes).as_ref().try_into()?)
}

pub(crate) fn trusted_public(path: &Path) -> Result<[u8; PUBLIC_KEY_BYTES]> {
    read_bounded(path, PUBLIC_KEY_BYTES)?
        .try_into()
        .map_err(|_| "invalid synthetic public key length".into())
}

pub(crate) fn read_signature(path: &Path) -> Result<Vec<u8>> {
    read_bounded(path, SIGNATURE_BYTES)
}

pub(crate) fn verify_detached(public: &[u8], bytes: &[u8], signature: &[u8]) -> Result<()> {
    if public.len() != PUBLIC_KEY_BYTES || signature.len() != SIGNATURE_BYTES {
        return Err("invalid synthetic key or signature length".into());
    }
    UnparsedPublicKey::new(&ED25519, public)
        .verify(bytes, signature)
        .map_err(|_| "invalid synthetic detached signature".into())
}

#[derive(PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstalledRelease {
    pub(crate) platform: String,
    pub(crate) source_sha256: String,
    pub(crate) archive_sha256: String,
    pub(crate) inventory_sha256: String,
    pub(crate) metadata_sha256: String,
    pub(crate) sequence: u64,
}

pub(crate) fn verify_handoff_release(
    installation: &Path,
    public: &[u8],
    expected_inventory: &[u8; 32],
) -> Result<InstalledRelease> {
    verify_installed_release(
        installation,
        public,
        ReleasePin::SyntheticInventory(expected_inventory),
    )
}

pub(crate) fn verify_protected_installation(
    generation: &InstalledGeneration,
    public: &[u8; PUBLIC_KEY_BYTES],
    reviewed_metadata: &str,
) -> Result<InstalledRelease> {
    generation.require_current()?;
    let release = verify_installed_release(
        generation.path(),
        public,
        ReleasePin::ProtectedMetadata(reviewed_metadata),
    )?;
    generation.require_current()?;
    Ok(release)
}

enum ReleasePin<'a> {
    SyntheticInventory(&'a [u8; 32]),
    ProtectedMetadata(&'a str),
}

fn verify_installed_release(
    installation: &Path,
    public: &[u8],
    pin: ReleasePin<'_>,
) -> Result<InstalledRelease> {
    let root = private_directory(installation)?;
    let release = SignedRelease::installed(installation)?;
    let purpose = match pin {
        ReleasePin::SyntheticInventory(_) => ReleasePurpose::Synthetic,
        ReleasePin::ProtectedMetadata(_) => ReleasePurpose::Protected,
    };
    let signed = release.verify(public, purpose)?;
    let reviewed = release.review(&signed);
    if let ReleasePin::ProtectedMetadata(expected) = pin
        && reviewed.metadata_sha256 != expected
    {
        return Err(
            "installed protected publisher receipt differs from the reviewed digest".into(),
        );
    }
    let inventory = read_bounded(
        &installation.join("PACKAGE-MANIFEST"),
        MAX_HANDOFF_INVENTORY,
    )?;
    let inventory_sha256 = digest_hex(&Sha256::digest(&inventory));
    if inventory_sha256 != signed.inventory
        || matches!(pin, ReleasePin::SyntheticInventory(expected) if inventory_sha256 != digest_hex(expected))
    {
        return Err("installed inventory differs from the authenticated publisher release".into());
    }
    verify_handoff_inventory(installation, &inventory, &signed)?;
    let end = private_directory(installation)?.metadata()?;
    let start = root.metadata()?;
    let end_release = SignedRelease::installed(installation)?;
    if (start.dev(), start.ino()) != (end.dev(), end.ino())
        || end_release.metadata != release.metadata
        || end_release.signature != release.signature
        || read_bounded(
            &installation.join("PACKAGE-MANIFEST"),
            MAX_HANDOFF_INVENTORY,
        )? != inventory
    {
        return Err("installed release changed during handoff verification".into());
    }
    Ok(reviewed)
}

pub(crate) fn verify_archived_handoff_release(
    directory: &Path,
    public: &[u8],
) -> Result<InstalledRelease> {
    let release = SignedRelease::installed(directory)?;
    let signed = release.verify_signature(public, ReleasePurpose::Synthetic)?;
    let inventory = read_bounded(&directory.join("PACKAGE-MANIFEST"), MAX_HANDOFF_INVENTORY)?;
    if digest_hex(&Sha256::digest(&inventory)) != signed.inventory {
        return Err(
            "archived package inventory differs from authenticated publisher release".into(),
        );
    }
    Ok(release.review(&signed))
}

enum InventoryEntry<'a> {
    File { mode: u32, digest: &'a str },
    Directory { mode: u32 },
    Link { target: &'a str },
}

fn verify_handoff_inventory(root: &Path, bytes: &[u8], release: &Metadata<'_>) -> Result<()> {
    let invalid = || "invalid authenticated handoff inventory";
    let mut lines = std::str::from_utf8(bytes)?.lines();
    if lines.next() != Some(release.purpose.inventory_header())
        || lines.next().and_then(|line| line.strip_prefix("platform ")) != Some(release.platform)
        || lines
            .next()
            .and_then(|line| line.strip_prefix("source-sha256 "))
            != Some(release.source)
    {
        return Err(invalid().into());
    }
    let mut expected = BTreeMap::new();
    for line in lines {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let parse_mode = |value| {
            u32::from_str_radix(value, 8)
                .ok()
                .filter(|mode| mode & !0o755 == 0)
        };
        let (name, entry) = match fields.as_slice() {
            ["file", name, mode, digest] if valid_digest(digest) => (
                *name,
                InventoryEntry::File {
                    mode: parse_mode(mode).ok_or_else(invalid)?,
                    digest,
                },
            ),
            ["directory", name, mode] => (
                *name,
                InventoryEntry::Directory {
                    mode: parse_mode(mode).ok_or_else(invalid)?,
                },
            ),
            ["link", name, target] if inventory_component(target) => {
                (*name, InventoryEntry::Link { target })
            }
            _ => return Err(invalid().into()),
        };
        let relative = name.strip_prefix("./").ok_or_else(invalid)?;
        if !relative.split('/').all(inventory_component)
            || relative.split('/').count() > 32
            || expected.insert(relative, entry).is_some()
        {
            return Err(invalid().into());
        }
    }
    // SAFETY: fixed identity query with no memory effects.
    let uid = unsafe { libc::geteuid() };
    verify_handoff_entries(root, root, uid, &mut expected)?;
    if !expected.is_empty() {
        return Err("installed handoff inventory is missing a signed entry".into());
    }
    Ok(())
}

fn inventory_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
}

fn verify_handoff_entries(
    root: &Path,
    directory: &Path,
    uid: u32,
    expected: &mut BTreeMap<&str, InventoryEntry<'_>>,
) -> Result<()> {
    for file in fs::read_dir(directory)? {
        let path = file?.path();
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .ok_or("invalid installed entry name")?;
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.uid() != uid {
            return Err(
                "installed handoff inventory contains an entry owned by another user".into(),
            );
        }
        if matches!(
            relative,
            "PACKAGE-MANIFEST" | INSTALLED_METADATA | INSTALLED_SIGNATURE
        ) {
            if !metadata.is_file() || metadata.mode() & 0o7022 != 0 {
                return Err("invalid installed handoff release receipt or manifest".into());
            }
            continue;
        }
        let mode = metadata.mode() & 0o7777;
        match expected.remove(relative) {
            Some(InventoryEntry::Directory {
                mode: expected_mode,
            }) if metadata.is_dir() && mode == expected_mode => {
                verify_handoff_entries(root, &path, uid, expected)?
            }
            Some(InventoryEntry::Link { target })
                if metadata.is_symlink() && fs::read_link(&path)? == Path::new(target) => {}
            Some(InventoryEntry::File {
                mode: expected_mode,
                digest,
            }) if metadata.is_file()
                && mode == expected_mode
                && metadata.len() <= MAX_PACKAGE_FILE_BYTES =>
            {
                let file = open_regular(&path)?;
                let opened = file.metadata()?;
                if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino())
                    || archive_digest(file)? != digest
                {
                    return Err(format!(
                        "installed handoff payload differs from its signed inventory: {relative}"
                    )
                    .into());
                }
            }
            _ => {
                return Err(
                    format!("unexpected or changed installed handoff entry: {relative}").into(),
                );
            }
        }
    }
    Ok(())
}

fn require_source(signed: &Metadata<'_>, source: &OsStr) -> Result<()> {
    let expected = source
        .to_str()
        .filter(|value| valid_digest(value))
        .ok_or("expected a lowercase SHA-256 source fingerprint")?;
    if signed.source != expected {
        return Err(
            "authenticated release source fingerprint differs from the reviewed source".into(),
        );
    }
    Ok(())
}

fn sequence_metadata(
    build: &OsStr,
    sequence: &OsStr,
    previous: &OsStr,
    output: &OsStr,
) -> Result<()> {
    let bytes = read_bounded(Path::new(build), MAX_METADATA_BYTES)?;
    let build = Metadata::parse(&bytes, ReleasePurpose::Synthetic)?;
    if build.sequence != 0 {
        return Err("sequence-synthetic needs unsequenced build metadata".into());
    }
    let sequence = parse_sequence(sequence.to_str().unwrap_or_default())?;
    let predecessor = if previous == "-" {
        "-".to_owned()
    } else {
        let bytes = read_bounded(Path::new(previous), MAX_METADATA_BYTES)?;
        let previous = Metadata::parse(&bytes, ReleasePurpose::Synthetic)?;
        if previous.platform != build.platform || previous.sequence >= sequence {
            return Err("predecessor platform or sequence is incompatible".into());
        }
        digest_hex(&Sha256::digest(bytes))
    };
    let metadata = format!(
        "{SEQUENCED_HEADER}\nplatform {}\nsource-sha256 {}\narchive-sha256 {}\ninventory-sha256 {}\nsequence {sequence}\nprevious-sha256 {predecessor}\n",
        build.platform, build.source, build.archive, build.inventory,
    );
    write_new(Path::new(output), metadata.as_bytes())
}

fn verify_inventory(directory: &Path, release: &Metadata<'_>) -> Result<()> {
    if archive_digest(open_regular(&directory.join("PACKAGE-MANIFEST"))?)? != release.inventory {
        return Err("installed inventory differs from the authenticated publisher release".into());
    }
    Ok(())
}

fn sequence_protected_metadata(
    build: &OsStr,
    sequence: &OsStr,
    prefix: &OsStr,
    public: &OsStr,
    active: &OsStr,
    output: &OsStr,
) -> Result<()> {
    let bytes = read_bounded(Path::new(build), MAX_METADATA_BYTES)?;
    let build = Metadata::parse(&bytes, ReleasePurpose::Protected)?;
    require_initial_protected(&build)?;
    let public = trusted_public(Path::new(public))?;
    let generation = InstalledGeneration::acquire(Path::new(prefix))?;
    let active = verify_protected_installation(&generation, &public, protected_digest(active)?)?;
    let sequence = parse_sequence(sequence.to_str().unwrap_or_default())?;
    if build.platform != active.platform || sequence <= active.sequence {
        return Err(
            "protected upgrade metadata requires the active platform and a newer sequence".into(),
        );
    }
    let metadata = format!(
        "{PROTECTED_HEADER}\nplatform {}\nsource-sha256 {}\narchive-sha256 {}\ninventory-sha256 {}\nsequence {sequence}\nprevious-sha256 {}\n",
        build.platform, build.source, build.archive, build.inventory, active.metadata_sha256,
    );
    generation.require_current()?;
    write_new(Path::new(output), metadata.as_bytes())
}

fn check_upgrade(candidate: &Metadata<'_>, public: &[u8], destination: &Path) -> Result<()> {
    private_directory(destination)?;
    let current = SignedRelease::installed(destination)?;
    let installed = current.verify(public, ReleasePurpose::Synthetic)?;
    if candidate.sequence <= installed.sequence {
        return Err("synthetic release sequence is not newer".into());
    }
    let installed_digest = digest_hex(&Sha256::digest(&current.metadata));
    if candidate.previous != Some(installed_digest.as_str()) {
        return Err("synthetic release does not name the active predecessor".into());
    }
    verify_inventory(destination, &installed)
}

fn private_directory(path: &Path) -> Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    let stat = directory.metadata()?;
    // SAFETY: geteuid has no arguments or memory effects.
    if stat.uid() != unsafe { libc::geteuid() } || stat.mode() & 0o022 != 0 {
        return Err("synthetic release requires an owner-controlled directory".into());
    }
    Ok(directory)
}

fn require_same_directory(path: &Path, directory: &File) -> Result<()> {
    let pinned = directory.metadata()?;
    let current = private_directory(path)?.metadata()?;
    if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino()) {
        return Err(
            "installed directory changed while acquiring or holding its generation lease".into(),
        );
    }
    Ok(())
}

fn lock_installation_parent(parent: &Path, operation: libc::c_int) -> Result<File> {
    let directory = private_directory(parent)?;
    // SAFETY: the owned directory descriptor remains open for the lock lifetime.
    if unsafe { libc::flock(directory.as_raw_fd(), operation) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    require_same_directory(parent, &directory)?;
    Ok(directory)
}

const GENERATION_LOCK: &str = ".area51-generation.lock";

fn require_generation_marker(marker: &FileMetadata) -> Result<()> {
    // SAFETY: geteuid has no arguments or memory effects.
    if !marker.is_file()
        || marker.uid() != unsafe { libc::geteuid() }
        || marker.mode() & 0o7777 != 0o600
        || marker.nlink() != 1
        || marker.len() != 0
    {
        return Err(
            "installed generation requires an empty, singly linked owner-only lock file".into(),
        );
    }
    Ok(())
}

fn require_same_generation_marker(path: &Path, file: &File) -> Result<()> {
    let pinned = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    require_generation_marker(&pinned)?;
    require_generation_marker(&current)?;
    if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino()) {
        return Err("installed generation lock file changed".into());
    }
    Ok(())
}

/// The caller holds the matching parent lock before opening this persistent inode.
fn lock_generation_file(parent: &Path, operation: libc::c_int) -> Result<File> {
    let path = parent.join(GENERATION_LOCK);
    let mut open = OpenOptions::new();
    open.read(true)
        .write(operation & libc::LOCK_EX != 0)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match open.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)
            {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            open.open(&path)?
        }
        Err(error) => return Err(error.into()),
    };
    require_same_generation_marker(&path, &file)?;
    // SAFETY: flock acts only on the validated, owned marker descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    require_same_generation_marker(&path, &file)?;
    Ok(file)
}

fn lock_signed_activation(parent: &Path, operation: libc::c_int) -> Result<(File, File)> {
    let parent_lock = lock_installation_parent(parent, operation)?;
    let generation_lock = lock_generation_file(parent, operation)?;
    require_same_directory(parent, &parent_lock)?;
    Ok((parent_lock, generation_lock))
}

#[derive(Clone, Copy)]
pub(crate) struct GenerationDescriptor {
    pub(crate) fd: RawFd,
    device: u64,
    inode: u64,
}

impl GenerationDescriptor {
    pub(crate) fn argument(self) -> String {
        format!("{},{},{}", self.fd, self.device, self.inode)
    }

    pub(crate) fn parse(argument: &OsStr) -> Result<Self> {
        let invalid = "invalid installed generation descriptor";
        let mut parts = argument.to_str().ok_or(invalid)?.split(',');
        let fd = parts.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
        let device = parts.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
        let inode = parts.next().ok_or(invalid)?.parse().map_err(|_| invalid)?;
        if parts.next().is_some() {
            return Err(invalid.into());
        }
        Ok(Self { fd, device, inode })
    }
}

/// The single-threaded VMM helper owns this dedicated inherited description.
pub(crate) fn inherited_generation(expected: GenerationDescriptor) -> Result<File> {
    let fd = expected.fd;
    if fd <= libc::STDERR_FILENO {
        return Err("invalid inherited installed generation descriptor".into());
    }
    // SAFETY: inspect flags and restore CLOEXEC before taking ownership of the inherited FD.
    let (flags, access) = unsafe {
        (
            libc::fcntl(fd, libc::F_GETFD),
            libc::fcntl(fd, libc::F_GETFL),
        )
    };
    if flags != 0
        || access < 0
        || access & libc::O_ACCMODE != libc::O_RDONLY
        || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0
    {
        return Err("installed generation descriptor was not inherited read-only".into());
    }
    // SAFETY: no other owning handle exists for this dedicated descriptor in the helper.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    require_generation_marker(&metadata)?;
    if (metadata.dev(), metadata.ino()) != (expected.device, expected.inode) {
        return Err(
            "inherited descriptor does not identify the verified installation generation".into(),
        );
    }
    // SAFETY: this reasserts the same shared mode on the inherited open file description.
    // The helper never explicitly unlocks it; the last close releases the parent's original lease.
    if unsafe { libc::flock(fd, libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(file)
}

/// Pins the installed generation against cooperating signed activation. Only the
/// regular-file lease is inherited by the trusted VMM helper.
pub(crate) struct InstalledGeneration {
    path: std::path::PathBuf,
    prefix: File,
    parent: File,
    marker: File,
}

impl InstalledGeneration {
    pub(crate) fn acquire(path: &Path) -> Result<Self> {
        let parent = path.parent().ok_or("installation has no parent")?;
        if !path.is_absolute()
            || parent
                .file_name()
                .is_some_and(|name| name.as_bytes().starts_with(b".area51-install."))
        {
            return Err("runtime verification requires an active installation path".into());
        }
        let prefix = private_directory(path)?;
        let busy = |error: Box<dyn std::error::Error>| {
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::WouldBlock)
            {
                "signed installation activation is in progress".into()
            } else {
                error
            }
        };
        let parent_lock =
            lock_installation_parent(parent, libc::LOCK_SH | libc::LOCK_NB).map_err(busy)?;
        let marker = lock_generation_file(parent, libc::LOCK_SH | libc::LOCK_NB).map_err(busy)?;
        let generation = Self {
            path: path.to_owned(),
            prefix,
            parent: parent_lock,
            marker,
        };
        generation.require_current()?;
        Ok(generation)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn require_current(&self) -> Result<()> {
        let parent = self.path.parent().ok_or("installation has no parent")?;
        require_same_directory(parent, &self.parent)?;
        require_same_directory(&self.path, &self.prefix)?;
        require_same_generation_marker(&parent.join(GENERATION_LOCK), &self.marker)
    }

    pub(crate) fn descriptor(&self) -> Result<GenerationDescriptor> {
        let metadata = self.marker.metadata()?;
        Ok(GenerationDescriptor {
            fd: self.marker.as_raw_fd(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

enum PackageActivation<'a> {
    Synthetic {
        upgrade: bool,
    },
    Protected {
        reviewed: &'a OsStr,
        predecessor: Option<&'a str>,
    },
}

fn activate(
    public: &Path,
    staged: &Path,
    destination: &Path,
    source: &OsStr,
    operation: PackageActivation<'_>,
) -> Result<()> {
    let parent = destination.parent().ok_or("installation has no parent")?;
    let staging = staged.parent().ok_or("staged installation has no parent")?;
    if !destination.is_absolute()
        || staging.parent() != Some(parent)
        || !staging
            .file_name()
            .is_some_and(|name| name.as_bytes().starts_with(b".area51-install."))
        || staged.file_name() != Some(OsStr::new("area51"))
    {
        return Err("invalid package staging location".into());
    }
    let _activation = lock_signed_activation(parent, libc::LOCK_EX)?;
    private_directory(staging)?;
    private_directory(staged)?;
    let public = read_bounded(public, PUBLIC_KEY_BYTES)?;
    let release = SignedRelease::installed(staged)?;
    let purpose = match operation {
        PackageActivation::Synthetic { .. } => ReleasePurpose::Synthetic,
        PackageActivation::Protected { .. } => ReleasePurpose::Protected,
    };
    let candidate = release.verify(&public, purpose)?;
    require_source(&candidate, source)?;
    match operation {
        PackageActivation::Synthetic { upgrade } => {
            verify_inventory(staged, &candidate)?;
            if upgrade {
                check_upgrade(&candidate, &public, destination)?;
            } else if candidate.previous.is_some() {
                return Err("release requires its installed predecessor".into());
            }
            atomic_activate(staged, destination, upgrade)
        }
        PackageActivation::Protected {
            reviewed,
            predecessor,
        } => {
            let receipt = release.review(&candidate);
            require_reviewed_protected_release(&receipt, reviewed)?;
            verify_installed_release(
                staged,
                &public,
                ReleasePin::ProtectedMetadata(&receipt.metadata_sha256),
            )?;
            if let Some(predecessor) = predecessor {
                // The exclusive activation lock above excludes a cooperating
                // replacement since the installer verified the active prefix.
                let active = verify_installed_release(
                    destination,
                    &public,
                    ReleasePin::ProtectedMetadata(predecessor),
                )?;
                require_protected_predecessor(&candidate, &active)?;
            } else {
                require_initial_protected(&candidate)?;
            }
            atomic_activate(staged, destination, predecessor.is_some())
        }
    }
}

fn require_initial_protected(release: &Metadata<'_>) -> Result<()> {
    if release.sequence != 1 || release.previous.is_some() {
        return Err("initial protected installation requires sequence 1 and no predecessor".into());
    }
    Ok(())
}

fn protected_digest(digest: &OsStr) -> Result<&str> {
    digest
        .to_str()
        .filter(|value| valid_digest(value))
        .ok_or_else(|| "expected a lowercase SHA-256 reviewed release digest".into())
}

fn require_protected_predecessor(
    candidate: &Metadata<'_>,
    active: &InstalledRelease,
) -> Result<()> {
    if candidate.sequence <= active.sequence {
        return Err("protected release sequence is not newer".into());
    }
    if candidate.previous != Some(active.metadata_sha256.as_str()) {
        return Err("protected release does not name the active predecessor".into());
    }
    Ok(())
}

fn require_reviewed_protected_release(release: &InstalledRelease, expected: &OsStr) -> Result<()> {
    if expected.to_str() != Some(release.metadata_sha256.as_str()) {
        return Err("protected publisher receipt differs from the reviewed digest".into());
    }
    Ok(())
}

fn atomic_activate(staged: &Path, destination: &Path, upgrade: bool) -> Result<()> {
    rename_directory(staged, destination, upgrade)
        .map_err(|error| format!("atomic package activation failed: {error}").into())
}

// Callers prepare the complete directory on the destination filesystem.
pub(crate) fn publish_new_directory(staged: &Path, destination: &Path) -> io::Result<()> {
    rename_directory(staged, destination, false)
}

fn rename_directory(staged: &Path, destination: &Path, upgrade: bool) -> io::Result<()> {
    let from = CString::new(staged.as_os_str().as_bytes())?;
    let to = CString::new(destination.as_os_str().as_bytes())?;
    // SAFETY: both arguments are valid nul-terminated paths used only for
    // this syscall. Atomic replacement requires the caller to hold its lock.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        let flag = if upgrade {
            libc::RENAME_EXCHANGE
        } else {
            libc::RENAME_NOREPLACE
        };
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            flag,
        )
    };
    // SAFETY: same path and replacement semantics as the Linux call.
    #[cfg(target_os = "macos")]
    let result = unsafe {
        let flag = if upgrade {
            libc::RENAME_SWAP
        } else {
            libc::RENAME_EXCL
        };
        libc::renamex_np(from.as_ptr(), to.as_ptr(), flag)
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn open_regular(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err("synthetic release requires regular input files".into());
    }
    Ok(file)
}

pub(crate) fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("synthetic release input exceeds its size limit".into());
    }
    Ok(bytes)
}

pub(crate) fn verify_archived_package(path: &Path, release: &InstalledRelease) -> Result<()> {
    let mut archive = open_regular(path)?;
    if archive.metadata()?.len() > MAX_HANDOFF_ARCHIVE_BYTES {
        return Err("archived package exceeds its size limit".into());
    }
    let digest = archive_digest((&mut archive).take(MAX_HANDOFF_ARCHIVE_BYTES))?;
    if archive.read(&mut [0])? != 0 {
        return Err("archived package exceeds its size limit".into());
    }
    if digest != release.archive_sha256 {
        return Err("archive SHA-256 differs from the authenticated publisher release".into());
    }
    Ok(())
}

fn archive_digest(mut archive: impl Read) -> Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let len = archive.read(&mut buffer)?;
        if len == 0 {
            return Ok(digest_hex(&digest.finalize()));
        }
        digest.update(&buffer[..len]);
    }
}

pub(crate) fn digest_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_pair_verifies_both_archives_from_one_reviewed_source() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = "a".repeat(64);
        let fixture = |platform: &str, source: &str| -> Result<Vec<OsString>> {
            let evidence = tempfile::tempdir_in(temp.path())?.keep();
            let signer = evidence.join("signer");
            fs::create_dir(&signer)?;
            let archive = evidence.join(format!("area51-protected-{platform}.tar.gz"));
            fs::write(archive, platform)?;
            let archive = digest_hex(&Sha256::digest(platform));
            let inventory = "b".repeat(64);
            let metadata = format!(
                "{PROTECTED_HEADER}\nplatform {platform}\nsource-sha256 {source}\narchive-sha256 {archive}\ninventory-sha256 {inventory}\nsequence 1\nprevious-sha256 -\n"
            );
            fs::write(evidence.join("archive.release"), &metadata)?;
            let key = Ed25519KeyPair::generate().map_err(|_| "fixture key generation failed")?;
            let public = signer.join("publisher.pub");
            fs::write(&public, key.public_key().as_ref())?;
            fs::write(
                signer.join("release.sig"),
                key.sign(metadata.as_bytes()).as_ref(),
            )?;
            Ok(vec![
                evidence.into_os_string(),
                public.into_os_string(),
                digest_hex(&Sha256::digest(metadata)).into(),
            ])
        };
        let linux = fixture("linux-x86_64", &source)?;
        let macos = fixture("macos-arm64", &source)?;
        let pair = |left: &[OsString], right: &[OsString]| {
            command(
                &[
                    &[
                        OsString::from("verify-protected-pair"),
                        source.clone().into(),
                    ],
                    left,
                    right,
                ]
                .concat(),
            )
        };
        pair(&linux, &macos)?;
        assert!(pair(&macos, &linux).is_err());
        assert!(pair(&linux, &fixture("macos-arm64", &"c".repeat(64))?).is_err());
        let mut crossed = macos.clone();
        crossed[1] = linux[1].clone();
        assert!(pair(&linux, &crossed).is_err());
        crossed = macos.clone();
        crossed[2] = linux[2].clone();
        assert!(pair(&linux, &crossed).is_err());
        fs::write(
            Path::new(&macos[0]).join("area51-protected-macos-arm64.tar.gz"),
            b"modified archive",
        )?;
        assert!(pair(&linux, &macos).is_err());
        Ok(())
    }
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn protected_installation_binds_purpose_publisher_review_and_payload() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let prefix = parent.path().join("installed");
        fs::create_dir(&prefix)?;
        let payload = prefix.join("fixture");
        fs::write(&payload, b"publisher test bytes")?;
        fs::set_permissions(&payload, fs::Permissions::from_mode(0o600))?;
        let key = Ed25519KeyPair::generate().map_err(|_| "test key generation failed")?;
        let other = Ed25519KeyPair::generate().map_err(|_| "test key generation failed")?;
        let publisher: &[u8; PUBLIC_KEY_BYTES] = key.public_key().as_ref().try_into()?;
        let other_publisher: &[u8; PUBLIC_KEY_BYTES] = other.public_key().as_ref().try_into()?;
        let generation = InstalledGeneration::acquire(&prefix)?;
        let platform = native_platform()?;
        let source = "a".repeat(64);
        let archive = "b".repeat(64);
        let payload_digest = digest_hex(&Sha256::digest(fs::read(&payload)?));
        let stage = |header: &str, purpose: ReleasePurpose| -> Result<(String, [u8; 32])> {
            let inventory = format!(
                "{}\nplatform {platform}\nsource-sha256 {source}\nfile ./fixture 0600 {payload_digest}\n",
                purpose.inventory_header(),
            );
            let digest: [u8; 32] = Sha256::digest(&inventory).into();
            let metadata = format!(
                "{header}\nplatform {platform}\nsource-sha256 {source}\narchive-sha256 {archive}\ninventory-sha256 {}\nsequence 1\nprevious-sha256 -\n",
                digest_hex(&digest),
            );
            fs::write(prefix.join("PACKAGE-MANIFEST"), inventory)?;
            fs::write(prefix.join(INSTALLED_METADATA), &metadata)?;
            fs::write(
                prefix.join(INSTALLED_SIGNATURE),
                key.sign(metadata.as_bytes()).as_ref(),
            )?;
            Ok((digest_hex(&Sha256::digest(metadata)), digest))
        };

        let (synthetic, inventory) = stage(SEQUENCED_HEADER, ReleasePurpose::Synthetic)?;
        verify_handoff_release(&prefix, publisher, &inventory)?;
        assert!(verify_protected_installation(&generation, publisher, &synthetic).is_err());

        let (crossed, _) = stage(PROTECTED_HEADER, ReleasePurpose::Synthetic)?;
        assert!(verify_protected_installation(&generation, publisher, &crossed).is_err());

        let (reviewed, inventory) = stage(PROTECTED_HEADER, ReleasePurpose::Protected)?;
        let verified = verify_protected_installation(&generation, publisher, &reviewed)?;
        assert_eq!(verified.metadata_sha256, reviewed);
        assert_eq!(verified.inventory_sha256, digest_hex(&inventory));
        assert!(verify_handoff_release(&prefix, publisher, &inventory).is_err());
        assert!(verify_archived_handoff_release(&prefix, publisher).is_err());
        assert!(verify_protected_installation(&generation, other_publisher, &reviewed).is_err());
        assert!(verify_protected_installation(&generation, publisher, &synthetic).is_err());

        fs::write(payload, b"altered payload")?;
        assert!(verify_protected_installation(&generation, publisher, &reviewed).is_err());
        Ok(())
    }

    #[test]
    fn installed_generation_readers_exclude_the_signed_activation_writer() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let prefix = parent.path().join("installed");
        fs::create_dir(&prefix)?;
        let first = InstalledGeneration::acquire(&prefix)?;
        let second = InstalledGeneration::acquire(&prefix)?;
        let try_writer = || lock_signed_activation(parent.path(), libc::LOCK_EX | libc::LOCK_NB);
        let require_writer_blocked = || {
            let error =
                try_writer().expect_err("signed activation acquired a live reader's parent");
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
        };

        require_writer_blocked();
        drop(first);
        second.require_current()?;
        require_writer_blocked();
        drop(second);
        let writer = try_writer()?;
        let error = InstalledGeneration::acquire(&prefix)
            .err()
            .expect("installed reader acquired the signed activation writer's parent");
        assert_eq!(
            error.to_string(),
            "signed installation activation is in progress"
        );
        drop(writer);
        InstalledGeneration::acquire(&prefix)?.require_current()?;
        Ok(())
    }

    #[test]
    fn installed_generation_rejects_unsafe_marker_replacements() -> Result<()> {
        use std::os::unix::fs::symlink;

        let parent = tempfile::tempdir()?;
        let prefix = parent.path().join("installed");
        fs::create_dir(&prefix)?;
        let marker = parent.path().join(GENERATION_LOCK);
        let initial = InstalledGeneration::acquire(&prefix)?;
        let renamed = parent.path().join("old");
        fs::rename(&marker, &renamed)?;
        assert!(initial.require_current().is_err());
        drop(initial);
        symlink(&renamed, &marker)?;
        assert!(InstalledGeneration::acquire(&prefix).is_err());
        fs::remove_file(&marker)?;
        fs::hard_link(&renamed, &marker)?;
        assert!(InstalledGeneration::acquire(&prefix).is_err());
        fs::remove_file(&marker)?;
        fs::rename(&renamed, &marker)?;
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o640))?;
        assert!(InstalledGeneration::acquire(&prefix).is_err());
        Ok(())
    }

    #[test]
    fn installed_generation_survives_abrupt_supervisor_exit() -> Result<()> {
        use std::{
            env,
            os::{
                fd::OwnedFd,
                unix::{net::UnixStream, process::CommandExt},
            },
            process::{Command, Stdio},
            time::Duration,
        };

        const ROLE: &str = "AREA51_TEST_INSTALLED_GENERATION_ROLE";
        const INPUT: &str = "AREA51_TEST_INSTALLED_GENERATION_INPUT";
        const TIMEOUT: Duration = Duration::from_secs(10);

        let subprocess = |role, input: &OsStr, channel: UnixStream| -> Result<Command> {
            let mut command = Command::new(env::current_exe()?);
            command
                .args([
                    "--exact",
                    "package_release::tests::installed_generation_survives_abrupt_supervisor_exit",
                ])
                .env(ROLE, role)
                .env(INPUT, input)
                .stdin(Stdio::from(OwnedFd::from(channel)))
                .stdout(Stdio::null());
            Ok(command)
        };

        if let Some(role) = env::var_os(ROLE) {
            let input = env::var_os(INPUT).ok_or("missing generation test input")?;
            // SAFETY: these private subprocesses receive the test socket as their stdin,
            // and do not read from the standard stdin handle.
            let mut channel = unsafe { UnixStream::from_raw_fd(libc::STDIN_FILENO) };
            channel.set_read_timeout(Some(TIMEOUT))?;
            if role == "supervisor" {
                let generation = InstalledGeneration::acquire(Path::new(&input))?;
                let descriptor = generation.descriptor()?;
                let mut helper = subprocess("helper", OsStr::new(&descriptor.argument()), channel)?;
                // SAFETY: only change this fixed generation descriptor in the forked test helper.
                unsafe {
                    helper.pre_exec(move || {
                        if libc::fcntl(descriptor.fd, libc::F_SETFD, 0) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                assert!(helper.spawn()?.wait()?.success());
                return Ok(());
            }
            assert_eq!(role, "helper");
            let descriptor = GenerationDescriptor::parse(&input)?;
            let generation = inherited_generation(descriptor)?;
            crate::host::close_inherited_fds_except(&[descriptor.fd])?;
            channel.write_all(b"R")?;
            let mut release = [0];
            channel.read_exact(&mut release)?;
            assert_eq!(release, *b"X");
            drop(generation);
            return Ok(());
        }

        let parent = tempfile::tempdir()?;
        let prefix = parent.path().join("installed");
        fs::create_dir(&prefix)?;
        let (mut channel, supervisor_socket) = UnixStream::pair()?;
        channel.set_read_timeout(Some(TIMEOUT))?;
        let mut supervisor =
            subprocess("supervisor", prefix.as_os_str(), supervisor_socket)?.spawn()?;
        let mut ready = [0];
        channel.read_exact(&mut ready)?;
        assert_eq!(ready, *b"R");

        supervisor.kill()?;
        assert!(!supervisor.wait()?.success());
        let mode = libc::LOCK_EX | libc::LOCK_NB;
        // The supervisor directory descriptor is gone, while its helper still owns
        // the read-only regular-file lease used by the real signed activation writer.
        drop(lock_installation_parent(parent.path(), mode)?);
        let denied =
            lock_signed_activation(parent.path(), mode).expect_err("helper lost its lease");
        assert_eq!(
            denied.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );

        channel.write_all(b"X")?;
        assert_eq!(channel.read(&mut ready)?, 0);
        lock_signed_activation(parent.path(), mode)?;
        Ok(())
    }

    #[test]
    fn installed_generation_rejects_replaced_parent_and_prefix_paths() -> Result<()> {
        let root = tempfile::tempdir()?;
        let parent = root.path().join("installations");
        let path = parent.join("installed");
        fs::create_dir_all(&path)?;
        let original = InstalledGeneration::acquire(&path)?;
        fs::rename(&path, parent.join("old"))?;
        fs::create_dir(&path)?;
        assert!(original.require_current().is_err());
        drop(original);

        let generation = InstalledGeneration::acquire(&path)?;
        fs::rename(&parent, root.path().join("old-parent"))?;
        fs::create_dir_all(&path)?;
        assert!(generation.require_current().is_err());
        Ok(())
    }
}
