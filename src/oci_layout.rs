//! Verify a selected OCI image graph as inert data. Private import stores only
//! the verified bytes. Neither inspection nor import can authorize execution.

use std::{
    ffi::{CStr, CString},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    director::VerifiedStateLease,
    package_release::{digest_hex, publish_new_directory},
};

pub(crate) const INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub(crate) const DOCKER_INDEX: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub(crate) const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub(crate) const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const DOCKER_CONFIG: &str = "application/vnd.docker.container.image.v1+json";
const LAYER_MEDIA: &[&str] = &[
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
];

pub(crate) const MAX_METADATA_BYTES: u64 = 1024 * 1024;
const MAX_INDEX_CHILDREN: usize = 128;
const MAX_BRANCHES: usize = 32;
const MAX_DEPTH: usize = 4;
const MAX_LAYERS: usize = 128;
const MAX_STORED_LAYER_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const INTAKE: &str = "oci-intake-v1";
const PUBLIC_INTAKE: &str = "oci-docker-hub-intake-v1";
const OFFLINE_ALLOWLIST: &str = "oci-offline-allowlist-v1.json";
const MAX_ALLOWED_OFFLINE_DIGESTS: usize = 128;
const MAX_ARCHIVE_BYTES: u64 = MAX_STORED_LAYER_BYTES + 16 * MAX_METADATA_BYTES;
const MAX_ARCHIVE_ENTRIES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LinuxPlatform {
    Amd64,
    Arm64,
}

impl LinuxPlatform {
    pub(crate) fn parse(platform: &str) -> Result<Self> {
        match platform {
            "linux/amd64" => Ok(Self::Amd64),
            "linux/arm64" => Ok(Self::Arm64),
            _ => Err("OCI inspection requires linux/amd64 or linux/arm64".into()),
        }
    }

    pub(crate) fn arch(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    fn matches(self, os: &str, arch: &str, variant: Option<&str>) -> bool {
        os == "linux"
            && match self {
                Self::Amd64 => arch == "amd64" && variant.is_none(),
                Self::Arm64 => arch == "arm64" && matches!(variant, None | Some("v8")),
            }
    }
}

#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
    variant: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Blob {
    pub(crate) digest: String,
    pub(crate) bytes: u64,
    pub(crate) media_type: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    digest: String,
    size: u64,
    media_type: String,
    platform: Option<Platform>,
    #[serde(default)]
    urls: Vec<String>,
    data: Option<String>,
}

impl Descriptor {
    fn validate(&self, media_types: &[&str], max_bytes: u64) -> Result<()> {
        sha256_component(&self.digest)?;
        if !media_types.contains(&self.media_type.as_str())
            || self.size == 0
            || self.size > max_bytes
            || !self.urls.is_empty()
        {
            return Err("OCI descriptor uses unsupported media, an external URL or a size outside the intake bounds".into());
        }
        if let Some(data) = &self.data {
            use base64::prelude::*;
            let bytes = BASE64_STANDARD.decode(data)?;
            if bytes.len() as u64 != self.size || digest(&bytes) != self.digest {
                return Err("OCI inline descriptor data disagrees with its digest or size".into());
            }
        }
        Ok(())
    }

    fn blob(&self) -> Blob {
        Blob {
            digest: self.digest.clone(),
            bytes: self.size,
            media_type: self.media_type.clone(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    schema_version: u32,
    manifests: Vec<Descriptor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    media_type: Option<String>,
    config: Descriptor,
    layers: Vec<Descriptor>,
    artifact_type: Option<String>,
}

#[derive(Deserialize)]
struct Config {
    #[serde(flatten)]
    platform: Platform,
    rootfs: RootFs,
}

#[derive(Deserialize)]
struct RootFs {
    #[serde(rename = "type")]
    kind: String,
    diff_ids: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct VerifiedImage {
    os: &'static str,
    architecture: LinuxPlatform,
    pub(crate) manifest: Blob,
    pub(crate) config: Blob,
    pub(crate) layers: Vec<Blob>,
    pub(crate) layer_diff_ids: Vec<String>,
    stored_layer_bytes: u64,
}

#[derive(Serialize)]
struct Inspection {
    version: u8,
    origin: &'static str,
    publisher_provenance: &'static str,
    decompressed_layers_verified: bool,
    launch_authorized: bool,
    image: VerifiedImage,
}

#[derive(Serialize)]
struct IntakeReceipt<'a> {
    version: u8,
    director: String,
    origin: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hub: Option<HubOrigin<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hub_selector: Option<String>,
    publisher_provenance: &'static str,
    status: &'static str,
    decompressed_layers_verified: bool,
    launch_authorized: bool,
    image: &'a VerifiedImage,
}

pub(crate) fn write_inspection(
    root: &Path,
    manifest: &str,
    platform: &str,
    out: &mut dyn io::Write,
) -> Result<()> {
    let image = verify(root, manifest, LinuxPlatform::parse(platform)?)?;
    serde_json::to_writer_pretty(
        &mut *out,
        &Inspection {
            version: 1,
            origin: "local OCI image layout",
            publisher_provenance: "not verified",
            decompressed_layers_verified: false,
            launch_authorized: false,
            image,
        },
    )?;
    writeln!(out)?;
    Ok(())
}

pub(crate) fn verify(
    root: &Path,
    manifest: &str,
    platform: LinuxPlatform,
) -> Result<VerifiedImage> {
    inspect_graph(root, manifest, platform, None)
}

pub(crate) fn import_layout(
    state: &Path,
    layout: &Path,
    manifest: &str,
    platform: &str,
    out: &mut dyn Write,
) -> Result<()> {
    let platform = LinuxPlatform::parse(platform)?;
    let authority = VerifiedStateLease::acquire(state, true)?;
    store_layout(&authority, layout, manifest, platform, None, out)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OfflineAllowlist {
    director: String,
    manifests: Vec<String>,
}

fn read_offline_allowlist(authority: &VerifiedStateLease) -> Result<Option<OfflineAllowlist>> {
    let path = authority.path.join(OFFLINE_ALLOWLIST);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let bytes = crate::director_assignment::read_file(&path, 16 * 1024)?;
    let policy: OfflineAllowlist = serde_json::from_slice(&bytes)?;
    if policy.director != digest_hex(&authority.identity)
        || policy.manifests.len() > MAX_ALLOWED_OFFLINE_DIGESTS
        || !policy
            .manifests
            .iter()
            .all(|value| sha256_component(value).is_ok())
        || policy.manifests.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err("offline OCI digest allowlist is invalid for this Director".into());
    }
    Ok(Some(policy))
}

pub(crate) fn require_offline_digest(authority: &VerifiedStateLease, manifest: &str) -> Result<()> {
    sha256_component(manifest)?;
    if read_offline_allowlist(authority)?.is_some_and(|policy| {
        policy
            .manifests
            .binary_search_by(|pin| pin.as_str().cmp(manifest))
            .is_err()
    }) {
        return Err("offline OCI manifest is not in the Director's exact digest allowlist".into());
    }
    Ok(())
}

pub(crate) fn offline_allowlist(
    state: &Path,
    values: Option<&[&str]>,
    out: &mut dyn Write,
) -> Result<()> {
    let authority = VerifiedStateLease::acquire(state, values.is_some())?;
    let policy = if let Some(values) = values {
        if values.len() > MAX_ALLOWED_OFFLINE_DIGESTS {
            return Err("offline OCI digest allowlist permits at most 128 manifests".into());
        }
        let mut manifests = Vec::with_capacity(values.len());
        for value in values {
            sha256_component(value)?;
            manifests.push((*value).to_owned());
        }
        manifests.sort_unstable();
        if manifests.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("offline OCI allowlist requires unique manifest digests".into());
        }
        let record = OfflineAllowlist {
            director: digest_hex(&authority.identity),
            manifests,
        };
        let mut pending = tempfile::NamedTempFile::new_in(&authority.path)?;
        pending
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        serde_json::to_writer(&mut pending, &record)?;
        pending.as_file().sync_all()?;
        authority.require_current()?;
        pending.persist(authority.path.join(OFFLINE_ALLOWLIST))?;
        File::open(&authority.path)?.sync_all()?;
        Some(record)
    } else {
        read_offline_allowlist(&authority)?
    };
    let result = serde_json::json!({
        "enforced": policy.is_some(),
        "manifests": policy.map(|record| record.manifests),
        "scope": "offline imports and launches",
        "launch_authorized": false
    });
    serde_json::to_writer_pretty(&mut *out, &result)?;
    writeln!(out)?;
    Ok(())
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HubOrigin<'a> {
    pub(crate) repository: &'a str,
    pub(crate) tag: &'a str,
    pub(crate) tag_digest: &'a str,
}

impl HubOrigin<'_> {
    pub(crate) fn key(self) -> Result<String> {
        Ok(digest_hex(&Sha256::digest(serde_json::to_vec(&self)?)))
    }
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn split_intake_selector(selector: &str) -> Result<(&str, Option<&str>)> {
    let (manifest, hub) = selector
        .split_once("@hub:")
        .map_or((selector, None), |(manifest, key)| (manifest, Some(key)));
    sha256_component(manifest)?;
    if hub.is_some_and(|key| !crate::package_release::valid_digest(key)) {
        return Err("OCI Hub selector requires an exact lowercase source SHA-256".into());
    }
    Ok((manifest, hub))
}

pub(crate) fn store_layout(
    authority: &VerifiedStateLease,
    layout: &Path,
    manifest: &str,
    platform: LinuxPlatform,
    hub: Option<HubOrigin<'_>>,
    out: &mut dyn Write,
) -> Result<()> {
    let hex = sha256_component(manifest)?;
    if hub.is_none() {
        require_offline_digest(authority, manifest)?;
    }
    let intake = authority
        .path
        .join(if hub.is_some() { PUBLIC_INTAKE } else { INTAKE });
    let intake_handle = private_directory(&intake, true)?;
    let pending = tempfile::Builder::new()
        .prefix(".pending-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&intake)?;
    let selected = pending.path().join("layout");
    let blobs = selected.join("blobs");
    let hashes = blobs.join("sha256");
    for directory in [&selected, &blobs, &hashes] {
        fs::DirBuilder::new().mode(0o700).create(directory)?;
    }
    let source = fs::symlink_metadata(layout)?;
    let image = if source.is_dir() {
        inspect_graph(layout, manifest, platform, Some(&hashes))?
    } else if source.is_file() {
        let unpacked = tempfile::Builder::new()
            .prefix("archive-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(pending.path())?;
        read_oci_archive(layout, unpacked.path())?;
        let image = inspect_graph(unpacked.path(), manifest, platform, Some(&hashes))?;
        unpacked.close()?;
        image
    } else {
        return Err("OCI import requires a regular archive or a layout directory".into());
    };
    write_graph_root(&selected, &image, platform)?;
    let bytes = receipt_bytes(&image, authority.identity, hub)?;
    write_new(&pending.path().join("receipt.json"), &bytes)?;
    for directory in [
        hashes.as_path(),
        blobs.as_path(),
        selected.as_path(),
        pending.path(),
    ] {
        File::open(directory)?.sync_all()?;
    }
    authority.require_current()?;
    if hub.is_some() {
        crate::oci_registry::require_online(authority)?;
    }
    let current = private_directory(&intake, false)?.metadata()?;
    let original = intake_handle.metadata()?;
    if (current.dev(), current.ino()) != (original.dev(), original.ino()) {
        return Err("OCI intake directory changed before publication".into());
    }
    let identity = if let Some(origin) = hub {
        format!("{hex}-{}", origin.key()?)
    } else {
        hex.to_owned()
    };
    let destination = intake.join(identity);
    match publish_new_directory(pending.path(), &destination) {
        Ok(()) => {
            let _ = pending.keep();
            intake_handle.sync_all()?;
            File::open(&authority.path)?.sync_all()?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            // An idempotent retry cannot overwrite altered bytes or create a
            // clean result from a damaged prior entry.
            let published = private_directory(&destination, false)?;
            if metadata_at(&published, c"receipt.json")? != bytes
                || verify(&destination.join("layout"), manifest, platform)? != image
            {
                return Err("existing OCI intake does not match the verified import".into());
            }
        }
        Err(error) => return Err(error.into()),
    }
    out.write_all(&bytes)?;
    Ok(())
}

fn receipt_bytes(
    image: &VerifiedImage,
    director: [u8; 16],
    hub: Option<HubOrigin<'_>>,
) -> Result<Vec<u8>> {
    let receipt = IntakeReceipt {
        version: 1,
        director: digest_hex(&director),
        origin: if hub.is_some() {
            "public Docker Hub"
        } else {
            "offline OCI import"
        },
        hub,
        hub_selector: hub
            .map(|origin| -> Result<_> {
                Ok(format!("{}@hub:{}", image.manifest.digest, origin.key()?))
            })
            .transpose()?,
        publisher_provenance: "not verified",
        status: "quarantined",
        decompressed_layers_verified: false,
        launch_authorized: false,
        image,
    };
    let mut bytes = serde_json::to_vec_pretty(&receipt)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn open_quarantined(
    authority: &VerifiedStateLease,
    selector: &str,
    platform: LinuxPlatform,
) -> Result<(PathBuf, File, Vec<u8>)> {
    let (manifest, key) = split_intake_selector(selector)?;
    if key.is_some() {
        crate::oci_registry::require_online(authority)?;
    } else {
        require_offline_digest(authority, manifest)?;
    }
    let intake = authority
        .path
        .join(if key.is_some() { PUBLIC_INTAKE } else { INTAKE });
    let _intake_handle = private_directory(&intake, false)?;
    let hex = sha256_component(manifest)?;
    let entry = key.map_or_else(
        || intake.join(hex),
        |key| intake.join(format!("{hex}-{key}")),
    );
    let handle = private_directory(&entry, false)?;
    let layout = entry.join("layout");
    let _layout_handle = private_directory(&layout, false)?;
    let image = verify_normalized_layout(&layout, manifest, platform)?;
    let stored = metadata_at(&handle, c"receipt.json")?;
    let hub = if let Some(key) = key {
        #[derive(Deserialize)]
        struct ReceiptOrigin<'a> {
            #[serde(borrow)]
            hub: HubOrigin<'a>,
        }
        let origin = serde_json::from_slice::<ReceiptOrigin<'_>>(&stored)?.hub;
        sha256_component(origin.tag_digest)?;
        if origin.key()? != key {
            return Err("OCI quarantine origin differs from the exact Hub selector".into());
        }
        Some(origin)
    } else {
        None
    };
    let expected = receipt_bytes(&image, authority.identity, hub)?;
    if stored != expected {
        return Err("OCI quarantine receipt differs from the verified Director intake".into());
    }
    Ok((entry, handle, expected))
}

pub(crate) fn private_directory(path: &Path, create: bool) -> Result<File> {
    if create {
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = handle.metadata()?;
    // SAFETY: geteuid only queries the identity managing this state.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o7777 != 0o700 {
        return Err("OCI intake requires a private owner-only directory".into());
    }
    Ok(handle)
}

fn new_output(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)
}

pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = new_output(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn write_graph_root(root: &Path, image: &VerifiedImage, platform: LinuxPlatform) -> Result<()> {
    write_new(
        &root.join("oci-layout"),
        b"{\"imageLayoutVersion\":\"1.0.0\"}\n",
    )?;
    write_new(&root.join("index.json"), &selected_index(image, platform)?)?;
    Ok(())
}

fn selected_index(image: &VerifiedImage, platform: LinuxPlatform) -> Result<Vec<u8>> {
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [{
            "digest": image.manifest.digest,
            "mediaType": image.manifest.media_type,
            "size": image.manifest.bytes,
            "platform": {"os":"linux","architecture":platform.arch()},
            "annotations": {"org.opencontainers.image.ref.name":"area51-selected"}
        }]
    });
    Ok(serde_json::to_vec(&index)?)
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn verify_normalized_layout(
    root: &Path,
    manifest: &str,
    platform: LinuxPlatform,
) -> Result<VerifiedImage> {
    let image = verify(root, manifest, platform)?;
    let handle = private_directory(root, false)?;
    if metadata_at(&handle, c"index.json")? != selected_index(&image, platform)? {
        return Err("OCI materializer selection differs from the exact normalized index".into());
    }
    Ok(image)
}

// The outer TAR is just transport for the OCI layout. Do not use general
// extraction here: construct every output path from known constants or a
// validated SHA-256 name, and never apply archive filesystem attributes.
fn read_oci_archive(path: &Path, output: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let name = CString::new(
        path.file_name()
            .ok_or("missing OCI archive name")?
            .as_bytes(),
    )?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = File::open(parent)?;
    let (file, original) = regular_at(&parent, &name)?;
    if original.len() == 0 || original.len() > MAX_ARCHIVE_BYTES {
        return Err("OCI archive exceeds the transport size bound".into());
    }
    let blobs = output.join("blobs");
    let hashes = blobs.join("sha256");
    for dir in [&blobs, &hashes] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let mut archive = tar::Archive::new((&file).take(original.len() + 1));
    let mut names = std::collections::BTreeSet::new();
    for (i, entry) in archive.entries()?.raw(true).enumerate() {
        if i >= MAX_ARCHIVE_ENTRIES {
            return Err("OCI archive exceeds the transport entry bound".into());
        }
        let mut entry = entry?;
        let raw_name = entry.path_bytes();
        let raw_name = std::str::from_utf8(&raw_name)?;
        let name = raw_name.strip_prefix("./").unwrap_or(raw_name);
        if entry.header().entry_type().is_dir() {
            if entry.size() != 0
                || !matches!(
                    name,
                    "" | "." | "blobs" | "blobs/" | "blobs/sha256" | "blobs/sha256/"
                )
            {
                return Err("unexpected directory in OCI archive".into());
            }
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err("OCI archive rejects links, special files and extended headers".into());
        }
        let (destination, limit) = match name {
            "index.json" | "oci-layout" => (output.join(name), MAX_METADATA_BYTES),
            _ => {
                let hex = name
                    .strip_prefix("blobs/sha256/")
                    .filter(|hex| crate::package_release::valid_digest(hex))
                    .ok_or("unexpected path in OCI archive")?;
                (hashes.join(hex), MAX_STORED_LAYER_BYTES)
            }
        };
        if entry.size() == 0 || entry.size() > limit || !names.insert(destination.clone()) {
            return Err("duplicate or oversized file in OCI archive".into());
        }
        let mut out = new_output(&destination)?;
        let declared = entry.size();
        if io::copy(&mut entry, &mut out)? != declared {
            return Err("truncated file in OCI archive".into());
        }
    }
    let mut tail = archive.into_inner();
    let mut padding = 0usize;
    let mut chunk = [0; 4096];
    loop {
        let read = tail.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        padding += read;
        if chunk[..read].iter().any(|&byte| byte != 0) {
            return Err("OCI archive contains appended data".into());
        }
    }
    // The TAR reader consumes the first zero block. Expect a second one.
    if padding < 512 {
        return Err("OCI archive is missing a complete end marker".into());
    }
    require_unchanged(&file, &original, original.len() + 1 - tail.limit())?;
    Ok(())
}

fn inspect_graph(
    root: &Path,
    manifest: &str,
    platform: LinuxPlatform,
    copy_layers_into: Option<&Path>,
) -> Result<VerifiedImage> {
    sha256_component(manifest)?;
    let root: PathBuf = root.components().collect();
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)?;
    let layout = metadata_at(&root, c"oci-layout")?;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Layout {
        image_layout_version: String,
    }
    if serde_json::from_slice::<Layout>(&layout)?.image_layout_version != "1.0.0" {
        return Err("unsupported OCI layout version".into());
    }
    let blobs = open_component(&root, c"blobs", libc::O_DIRECTORY)?;
    let blobs = open_component(&blobs, c"sha256", libc::O_DIRECTORY)?;
    let index = serde_json::from_slice(&metadata_at(&root, c"index.json")?)?;
    let mut remaining = MAX_BRANCHES;
    let selected = find_manifest(&blobs, index, manifest, platform, 0, &mut remaining)?
        .ok_or("exact OCI image manifest was not found for the selected platform")?;
    selected.validate(&[MANIFEST, DOCKER_MANIFEST], MAX_METADATA_BYTES)?;
    let manifest_bytes = read_blob(&blobs, &selected)?;
    let (image, stored_layer_bytes) = parse_manifest(&manifest_bytes, &selected.media_type)?;
    let config_bytes = read_blob(&blobs, &image.config)?;
    let diff_ids = verified_config(&config_bytes, platform, image.layers.len())?;
    if let Some(dst) = copy_layers_into {
        write_new(
            &dst.join(sha256_component(&selected.digest)?),
            &manifest_bytes,
        )?;
        write_new(
            &dst.join(sha256_component(&image.config.digest)?),
            &config_bytes,
        )?;
        let mut copied = std::collections::BTreeMap::new();
        for layer in &image.layers {
            match copied.insert(layer.digest.as_str(), layer.size) {
                Some(bytes) if bytes == layer.size => {}
                Some(_) => {
                    return Err("OCI layer descriptors disagree about their stored size".into());
                }
                None => {
                    let mut file = new_output(&dst.join(sha256_component(&layer.digest)?))?;
                    verify_blob(&blobs, layer, &mut file)?;
                    file.sync_all()?;
                }
            }
        }
    } else {
        for layer in &image.layers {
            verify_blob(&blobs, layer, &mut io::sink())?;
        }
    }
    Ok(VerifiedImage {
        os: "linux",
        architecture: platform,
        manifest: selected.blob(),
        config: image.config.blob(),
        layers: image.layers.iter().map(Descriptor::blob).collect(),
        layer_diff_ids: diff_ids,
        stored_layer_bytes,
    })
}

pub(crate) fn verified_config(
    body: &[u8],
    platform: LinuxPlatform,
    layers: usize,
) -> Result<Vec<String>> {
    let config: Config = serde_json::from_slice(body)?;
    if !platform.matches(
        &config.platform.os,
        &config.platform.architecture,
        config.platform.variant.as_deref(),
    ) || config.rootfs.kind != "layers"
        || config.rootfs.diff_ids.len() != layers
    {
        return Err("OCI config does not match the reviewed platform or layer graph".into());
    }
    for diff_id in &config.rootfs.diff_ids {
        sha256_component(diff_id)?;
    }
    Ok(config.rootfs.diff_ids)
}

fn parse_manifest(body: &[u8], media_type: &str) -> Result<(Manifest, u64)> {
    let image: Manifest = serde_json::from_slice(body)?;
    if image.schema_version != 2
        || image.artifact_type.is_some()
        || image
            .media_type
            .as_ref()
            .is_some_and(|kind| kind != media_type)
        || image.layers.len() > MAX_LAYERS
        || ![MANIFEST, DOCKER_MANIFEST].contains(&media_type)
    {
        return Err("unsupported OCI runnable image manifest".into());
    }
    image
        .config
        .validate(&[CONFIG, DOCKER_CONFIG], MAX_METADATA_BYTES)?;
    let mut total = 0u64;
    for layer in &image.layers {
        layer.validate(LAYER_MEDIA, MAX_STORED_LAYER_BYTES)?;
        total += layer.size;
        if total > MAX_STORED_LAYER_BYTES {
            return Err("OCI image exceeds the total stored-layer size bound".into());
        }
    }
    Ok((image, total))
}

pub(crate) fn registry_manifest_blobs(body: &[u8], media_type: &str) -> Result<Vec<Blob>> {
    let (image, _) = parse_manifest(body, media_type)?;
    Ok(std::iter::once(image.config.blob())
        .chain(image.layers.iter().map(Descriptor::blob))
        .collect())
}

pub(crate) fn select_registry_platform(body: &[u8], platform: LinuxPlatform) -> Result<Blob> {
    let index: Index = serde_json::from_slice(body)?;
    if index.schema_version != 2 || index.manifests.len() > MAX_INDEX_CHILDREN {
        return Err("unsupported or unbounded registry image index".into());
    }
    let mut selected = None;
    for descriptor in index.manifests {
        if descriptor
            .platform
            .as_ref()
            .is_some_and(|p| platform.matches(&p.os, &p.architecture, p.variant.as_deref()))
            && [MANIFEST, DOCKER_MANIFEST].contains(&descriptor.media_type.as_str())
        {
            descriptor.validate(&[MANIFEST, DOCKER_MANIFEST], MAX_METADATA_BYTES)?;
            if selected.replace(descriptor.blob()).is_some() {
                return Err("multiple registry manifests match the requested platform".into());
            }
        }
    }
    selected.ok_or_else(|| "registry has no exact image for the requested platform".into())
}

fn find_manifest(
    blobs: &File,
    index: Index,
    target: &str,
    platform: LinuxPlatform,
    depth: usize,
    remaining: &mut usize,
) -> Result<Option<Descriptor>> {
    if index.schema_version != 2 || index.manifests.len() > MAX_INDEX_CHILDREN || depth > MAX_DEPTH
    {
        return Err("unsupported or unbounded OCI index".into());
    }
    let mut found = None;
    for descriptor in index.manifests {
        if descriptor
            .platform
            .as_ref()
            .is_some_and(|p| !platform.matches(&p.os, &p.architecture, p.variant.as_deref()))
        {
            continue;
        }
        let candidate = match descriptor.media_type.as_str() {
            MANIFEST | DOCKER_MANIFEST if descriptor.digest == target => Some(descriptor),
            INDEX | DOCKER_INDEX => {
                *remaining = remaining
                    .checked_sub(1)
                    .ok_or("OCI nested-index budget exceeded")?;
                descriptor.validate(&[INDEX, DOCKER_INDEX], MAX_METADATA_BYTES)?;
                let child = serde_json::from_slice(&read_blob(blobs, &descriptor)?)?;
                find_manifest(blobs, child, target, platform, depth + 1, remaining)?
            }
            _ => None,
        };
        if let Some(candidate) = candidate
            && found.replace(candidate).is_some()
        {
            return Err("OCI index contains an ambiguous selected manifest".into());
        }
    }
    Ok(found)
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", digest_hex(&Sha256::digest(bytes)))
}

pub(crate) fn sha256_component(value: &str) -> Result<&str> {
    value
        .strip_prefix("sha256:")
        .filter(|hex| crate::package_release::valid_digest(hex))
        .ok_or_else(|| "OCI descriptor requires a lowercase SHA-256 digest".into())
}

fn open_component(parent: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: parent owns the live directory descriptor. Every name is one
    // fixed or validated hex component. A successful open yields an owned fd.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | flags,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn regular_at(parent: &File, name: &CStr) -> Result<(File, Metadata)> {
    let mut selected = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the path is one component, parent is live, and fstatat
    // initializes the struct on success.
    let status = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            selected.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let selected = unsafe { selected.assume_init() };
    if selected.st_mode & libc::S_IFMT != libc::S_IFREG || selected.st_nlink != 1 {
        return Err("OCI input requires a singly linked regular file".into());
    }
    let file = open_component(parent, name, libc::O_NONBLOCK | libc::O_NOCTTY)?;
    let meta = file.metadata()?;
    #[cfg(target_os = "linux")]
    let device = selected.st_dev;
    #[cfg(target_os = "macos")]
    let device = selected.st_dev as u64;
    if !meta.is_file() || meta.nlink() != 1 || (meta.dev(), meta.ino()) != (device, selected.st_ino)
    {
        return Err("OCI input changed during opening".into());
    }
    Ok((file, meta))
}

fn require_unchanged(file: &File, before: &Metadata, bytes_read: u64) -> Result<()> {
    let after = file.metadata()?;
    if bytes_read != before.len()
        || after.len() != before.len()
        || after.nlink() != 1
        || (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) != (
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        )
    {
        return Err("OCI input changed during verification".into());
    }
    Ok(())
}

fn metadata_at(dir: &File, name: &CStr) -> Result<Vec<u8>> {
    let (file, before) = regular_at(dir, name)?;
    if before.len() > MAX_METADATA_BYTES {
        return Err("OCI JSON metadata exceeds the inspection limit".into());
    }
    let mut body = Vec::new();
    (&file)
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut body)?;
    require_unchanged(&file, &before, body.len() as u64)?;
    Ok(body)
}

fn read_blob(blobs: &File, descriptor: &Descriptor) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    verify_blob(blobs, descriptor, &mut bytes)?;
    Ok(bytes)
}

fn verify_blob(blobs: &File, descriptor: &Descriptor, mut out: impl io::Write) -> Result<()> {
    let name = CString::new(sha256_component(&descriptor.digest)?)?;
    let (file, before) = regular_at(blobs, &name)?;
    if before.len() != descriptor.size {
        return Err("OCI blob length differs from the reviewed descriptor".into());
    }
    let mut reader = (&file).take(descriptor.size + 1);
    let mut hash = Sha256::new();
    let mut chunk = [0; 64 * 1024];
    let mut bytes_read = 0u64;
    loop {
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        bytes_read += count as u64;
        hash.update(&chunk[..count]);
        out.write_all(&chunk[..count])?;
    }
    require_unchanged(&file, &before, bytes_read)?;
    if format!("sha256:{}", digest_hex(&hash.finalize())) != descriptor.digest {
        return Err("OCI blob does not match its reviewed digest".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use serde_json::{Value, json};

    use super::*;

    struct Fixture(tempfile::TempDir);

    impl Fixture {
        fn new() -> Result<Self> {
            let root = tempfile::tempdir()?;
            fs::create_dir_all(root.path().join("blobs/sha256"))?;
            fs::write(
                root.path().join("oci-layout"),
                r#"{"imageLayoutVersion":"1.0.0"}"#,
            )?;
            Ok(Self(root))
        }

        fn blob_path(&self, descriptor: &Value) -> PathBuf {
            self.0.path().join("blobs/sha256").join(
                sha256_component(descriptor["digest"].as_str().expect("fixture digest"))
                    .expect("fixture sha256"),
            )
        }

        fn blob(&self, media_type: &str, body: &[u8]) -> Result<Value> {
            let descriptor =
                json!({"digest":digest(body),"size":body.len(),"mediaType":media_type});
            fs::write(self.blob_path(&descriptor), body)?;
            Ok(descriptor)
        }

        fn image(&self, arch: &str, layer: &Value, diff_ids: Vec<String>) -> Result<Value> {
            let config = self.blob(
                CONFIG,
                &serde_json::to_vec(&json!({
                    "os":"linux","architecture":arch,"rootfs":{"type":"layers","diff_ids":diff_ids},
                    "config":{"Entrypoint":["/ignored"],"Env":["SECRET=untrusted"]}
                }))?,
            )?;
            self.blob(
                MANIFEST,
                &serde_json::to_vec(&json!({
                    "schemaVersion":2,"mediaType":MANIFEST,"config":config,"layers":[layer]
                }))?,
            )
        }

        fn index(&self, descriptors: Vec<Value>) -> Result<()> {
            fs::write(
                self.0.path().join("index.json"),
                serde_json::to_vec(&json!({
                    "schemaVersion":2,"manifests":descriptors
                }))?,
            )?;
            Ok(())
        }

        fn verify(&self, image: &Value) -> Result<VerifiedImage> {
            verify(
                self.0.path(),
                image["digest"].as_str().expect("fixture manifest"),
                LinuxPlatform::Amd64,
            )
        }
    }

    #[test]
    fn exact_nested_graph_is_inspected_without_granting_launch() -> Result<()> {
        let f = Fixture::new()?;
        let layer = f.blob(LAYER_MEDIA[0], b"inert layer fixture")?;
        let mut image = f.image("amd64", &layer, vec![digest(b"inert layer fixture")])?;
        image["platform"] = json!({"os":"linux","architecture":"amd64"});
        let child = f.blob(
            INDEX,
            &serde_json::to_vec(&json!({
                "schemaVersion":2,"manifests":[image]
            }))?,
        )?;
        f.index(vec![child])?;
        let verified = f.verify(&image)?;
        assert_eq!(verified.manifest.digest, image["digest"]);
        assert_eq!(verified.stored_layer_bytes, 19);
        let mut out = Vec::new();
        write_inspection(
            f.0.path(),
            &verified.manifest.digest,
            "linux/amd64",
            &mut out,
        )?;
        let inspection: Value = serde_json::from_slice(&out)?;
        assert_eq!(inspection["launch_authorized"], false);
        assert_eq!(inspection["publisher_provenance"], "not verified");
        assert_eq!(inspection["decompressed_layers_verified"], false);
        assert!(!String::from_utf8(out)?.contains("SECRET"));
        Ok(())
    }

    #[test]
    fn changed_layer_bytes_and_link_substitutions_fail_closed() -> Result<()> {
        let f = Fixture::new()?;
        let layer = f.blob(LAYER_MEDIA[0], b"good")?;
        let image = f.image("amd64", &layer, vec![digest(b"good")])?;
        f.index(vec![image.clone()])?;
        let path = f.blob_path(&layer);
        fs::write(&path, b"evil")?;
        assert!(
            f.verify(&image)
                .unwrap_err()
                .to_string()
                .contains("reviewed digest")
        );
        fs::write(&path, b"good")?;
        let alias = f.0.path().join("alias");
        fs::hard_link(&path, &alias)?;
        assert!(f.verify(&image).is_err());
        fs::remove_file(&path)?;
        symlink(&alias, &path)?;
        assert!(f.verify(&image).is_err());
        fs::remove_file(&path)?;
        let name = CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: name is a valid NUL-terminated path in this test fixture.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(f.verify(&image).is_err());
        Ok(())
    }

    #[test]
    fn wrong_platform_ambiguous_selection_and_invalid_descriptor_are_denied() -> Result<()> {
        let f = Fixture::new()?;
        let layer = f.blob(LAYER_MEDIA[0], b"legitimate")?;
        let diff_ids = vec![digest(b"legitimate")];
        let image = f.image("arm64", &layer, diff_ids.clone())?;
        f.index(vec![image.clone()])?;
        assert!(
            f.verify(&image)
                .unwrap_err()
                .to_string()
                .contains("platform")
        );
        let image = f.image("amd64", &layer, diff_ids.clone())?;
        f.index(vec![image.clone(), image.clone()])?;
        assert!(
            f.verify(&image)
                .unwrap_err()
                .to_string()
                .contains("ambiguous")
        );
        let mut descriptor = layer.clone();
        descriptor["urls"] = json!(["https://untrusted.invalid/blob"]);
        let image = f.image("amd64", &descriptor, diff_ids.clone())?;
        f.index(vec![image.clone()])?;
        assert!(
            f.verify(&image)
                .unwrap_err()
                .to_string()
                .contains("external URL")
        );
        descriptor = layer;
        descriptor["digest"] = json!("sha256:../../elsewhere");
        let image = f.image("amd64", &descriptor, diff_ids)?;
        f.index(vec![image.clone()])?;
        assert!(
            f.verify(&image)
                .unwrap_err()
                .to_string()
                .contains("SHA-256")
        );
        Ok(())
    }

    #[test]
    fn oversized_layout_metadata_and_unsupported_layer_media_are_denied() -> Result<()> {
        let f = Fixture::new()?;
        let layer = f.blob("application/octet-stream", b"fixture")?;
        let image = f.image("amd64", &layer, vec![digest(b"fixture")])?;
        f.index(vec![image.clone()])?;
        assert!(
            f.verify(&image)
                .unwrap_err()
                .to_string()
                .contains("unsupported media")
        );
        File::options()
            .write(true)
            .open(f.0.path().join("index.json"))?
            .set_len(MAX_METADATA_BYTES + 1)?;
        assert!(
            f.verify(&image)
                .unwrap_err()
                .to_string()
                .contains("inspection limit")
        );
        Ok(())
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn public_intake_requires_its_exact_origin_and_current_source_policy() -> Result<()> {
        let f = Fixture::new()?;
        let layer = f.blob(LAYER_MEDIA[0], b"shared bytes")?;
        let image = f.image("amd64", &layer, vec![digest(b"shared bytes")])?;
        f.index(vec![image.clone()])?;
        let t = tempfile::tempdir()?;
        let state = t.path().join("state");
        crate::director::report(Some(&state), true)?;
        let pin = image["digest"].as_str().unwrap();
        let platform = LinuxPlatform::Amd64;
        let tag_digest = digest(b"synthetic tag index");
        let mut public = Vec::new();
        {
            let authority = VerifiedStateLease::acquire(&state, true)?;
            store_layout(
                &authority,
                f.0.path(),
                pin,
                platform,
                Some(HubOrigin {
                    repository: "library/debian",
                    tag: "stable-slim",
                    tag_digest: &tag_digest,
                }),
                &mut public,
            )?;
        }
        import_layout(&state, f.0.path(), pin, "linux/amd64", &mut io::sink())?;
        let value: Value = serde_json::from_slice(&public)?;
        let selector = value["hub_selector"].as_str().unwrap();
        {
            let authority = VerifiedStateLease::acquire(&state, false)?;
            let (hub, _, exact_receipt) = open_quarantined(&authority, selector, platform)?;
            let (local, _, _) = open_quarantined(&authority, pin, platform)?;
            assert!(hub.starts_with(state.join(PUBLIC_INTAKE)));
            assert!(local.starts_with(state.join(INTAKE)));
            assert_eq!(exact_receipt, public);
            let wrong = format!("{pin}@hub:{}", "0".repeat(64));
            assert!(open_quarantined(&authority, &wrong, platform).is_err());
        }
        crate::oci_registry::policy(&state, Some("offline-only"), &mut io::sink())?;
        let authority = VerifiedStateLease::acquire(&state, false)?;
        assert!(
            open_quarantined(&authority, selector, platform)
                .unwrap_err()
                .to_string()
                .contains("offline-only")
        );
        open_quarantined(&authority, pin, platform)?;
        Ok(())
    }

    #[test]
    fn local_import_publishes_only_selected_bytes_once_without_launch_authority() -> Result<()> {
        let f = Fixture::new()?;
        let layer = f.blob(LAYER_MEDIA[0], b"selected")?;
        let unrelated = f.blob(LAYER_MEDIA[0], b"unrelated")?;
        let image = f.image("amd64", &layer, vec![digest(b"selected")])?;
        let other = f.image("arm64", &unrelated, vec![digest(b"unrelated")])?;
        f.index(vec![image.clone(), other])?;
        let tmp = tempfile::tempdir()?;
        let state = tmp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let pin = image["digest"].as_str().unwrap();
        let hex = sha256_component(pin)?;
        let entry = state.join(INTAKE).join(hex);
        let mut receipt = Vec::new();
        import_layout(&state, f.0.path(), pin, "linux/amd64", &mut receipt)?;
        let value: Value = serde_json::from_slice(&receipt)?;
        assert_eq!(value["status"], "quarantined");
        assert_eq!(value["launch_authorized"], false);
        assert_eq!(fs::read(entry.join("receipt.json"))?, receipt);
        assert_eq!(fs::read_dir(entry.join("layout/blobs/sha256"))?.count(), 3);
        assert_eq!(
            verify(&entry.join("layout"), pin, LinuxPlatform::Amd64)?,
            f.verify(&image)?
        );
        let mut duplicate = Vec::new();
        import_layout(&state, f.0.path(), pin, "linux/amd64", &mut duplicate)?;
        assert_eq!(receipt, duplicate);
        assert_eq!(fs::read_dir(state.join(INTAKE))?.count(), 1);

        let published_layer = entry
            .join("layout/blobs/sha256")
            .join(sha256_component(layer["digest"].as_str().unwrap())?);
        fs::set_permissions(&published_layer, fs::Permissions::from_mode(0o600))?;
        fs::write(&published_layer, b"tampered")?;
        duplicate.clear();
        assert!(import_layout(&state, f.0.path(), pin, "linux/amd64", &mut duplicate).is_err());
        assert!(duplicate.is_empty());
        assert_eq!(fs::read(&published_layer)?, b"tampered");
        assert_eq!(fs::read_dir(state.join(INTAKE))?.count(), 1);
        Ok(())
    }

    #[test]
    fn enterprise_offline_allowlist_checks_before_intake_and_rechecks_cached_graphs() -> Result<()>
    {
        let f = Fixture::new()?;
        let layer = f.blob(LAYER_MEDIA[0], b"allowlisted fixture")?;
        let image = f.image("amd64", &layer, vec![digest(b"allowlisted fixture")])?;
        f.index(vec![image.clone()])?;
        let pin = image["digest"].as_str().unwrap();
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        crate::director::report(Some(&state), true)?;
        crate::oci_registry::policy(&state, Some("offline-only"), &mut io::sink())?;
        offline_allowlist(&state, Some(&[]), &mut io::sink())?;
        assert!(
            import_layout(&state, f.0.path(), pin, "linux/amd64", &mut io::sink())
                .unwrap_err()
                .to_string()
                .contains("exact digest allowlist")
        );
        assert!(!state.join(INTAKE).exists());
        offline_allowlist(&state, Some(&[pin]), &mut io::sink())?;
        import_layout(&state, f.0.path(), pin, "linux/amd64", &mut io::sink())?;
        offline_allowlist(&state, Some(&[]), &mut io::sink())?;
        let authority = VerifiedStateLease::acquire(&state, false)?;
        assert!(require_offline_digest(&authority, pin).is_err());
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert!(open_quarantined(&authority, pin, LinuxPlatform::Amd64).is_err());
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn materializer_cannot_follow_a_changed_index_tag_after_exact_digest_verification() -> Result<()>
    {
        let f = Fixture::new()?;
        let layer = f.blob(LAYER_MEDIA[0], b"selected")?;
        let image = f.image("amd64", &layer, vec![digest(b"selected")])?;
        f.index(vec![image.clone()])?;
        let tmp = tempfile::tempdir()?;
        let state = tmp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let pin = image["digest"].as_str().unwrap();
        import_layout(&state, f.0.path(), pin, "linux/amd64", &mut Vec::new())?;
        let root = state
            .join(INTAKE)
            .join(sha256_component(pin)?)
            .join("layout");
        let platform = LinuxPlatform::Amd64;
        verify_normalized_layout(&root, pin, platform)?;
        let index = root.join("index.json");
        let mut body: Value = serde_json::from_slice(&fs::read(&index)?)?;
        body["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"] = json!("renamed");
        fs::set_permissions(&index, fs::Permissions::from_mode(0o600))?;
        fs::write(&index, serde_json::to_vec(&body)?)?;
        verify(&root, pin, platform)?;
        assert!(
            verify_normalized_layout(&root, pin, platform)
                .unwrap_err()
                .to_string()
                .contains("exact normalized index")
        );
        Ok(())
    }

    #[test]
    fn failed_local_import_does_not_publish_partial_state() -> Result<()> {
        let f = Fixture::new()?;
        let layer = f.blob(LAYER_MEDIA[0], b"valid")?;
        let image = f.image("amd64", &layer, vec![digest(b"valid")])?;
        f.index(vec![image.clone()])?;
        fs::write(f.blob_path(&layer), b"alter")?;
        let tmp = tempfile::tempdir()?;
        let state = tmp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let mut receipt = Vec::new();
        assert!(
            import_layout(
                &state,
                f.0.path(),
                image["digest"].as_str().unwrap(),
                "linux/amd64",
                &mut receipt,
            )
            .is_err()
        );
        assert!(receipt.is_empty());
        assert_eq!(fs::read_dir(state.join(INTAKE))?.count(), 0);
        Ok(())
    }

    #[test]
    fn oci_tar_and_directory_converge_on_one_inert_intake() -> Result<()> {
        let f = Fixture::new()?;
        let l = f.blob(LAYER_MEDIA[0], b"transport")?;
        let image = f.image("amd64", &l, vec![digest(b"transport")])?;
        f.index(vec![image.clone()])?;
        let tmp = tempfile::tempdir()?;
        let archive = tmp.path().join("layout.tar");
        let mut tar = tar::Builder::new(File::create(&archive)?);
        tar.append_dir_all(".", f.0.path())?;
        tar.finish()?;
        drop(tar);
        let state = tmp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let pin = image["digest"].as_str().unwrap();
        let mut from_tar = Vec::new();
        import_layout(&state, &archive, pin, "linux/amd64", &mut from_tar)?;
        let mut from_dir = Vec::new();
        import_layout(&state, f.0.path(), pin, "linux/amd64", &mut from_dir)?;
        assert_eq!(from_tar, from_dir);
        let root = state.join(INTAKE);
        assert_eq!(fs::read_dir(&root)?.count(), 1);
        assert_eq!(fs::read_dir(root.join(sha256_component(pin)?))?.count(), 2);

        // Concatenated archives are not a second way to supply image bytes.
        OpenOptions::new()
            .append(true)
            .open(&archive)?
            .write_all(b"appended fixture data")?;
        assert!(import_layout(&state, &archive, pin, "linux/amd64", &mut Vec::new()).is_err());
        assert_eq!(fs::read_dir(&root)?.count(), 1);
        Ok(())
    }

    #[test]
    fn oci_tar_rejects_link_and_nonlayout_member_without_publishing() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let pin = digest(b"manifest");
        let state = tmp.path().join("state");
        crate::director::report(Some(&state), true)?;
        for (file, kind, name) in [
            ("link.tar", tar::EntryType::Symlink, "index.json"),
            ("outside.tar", tar::EntryType::Regular, "unexpected.txt"),
        ] {
            let archive = tmp.path().join(file);
            let mut builder = tar::Builder::new(File::create(&archive)?);
            let mut header = tar::Header::new_ustar();
            header.set_mode(0o600);
            header.set_entry_type(kind);
            if kind.is_symlink() {
                header.set_size(0);
                builder.append_link(&mut header, name, "elsewhere.json")?;
            } else {
                header.set_size(7);
                builder.append_data(&mut header, name, b"fixture".as_slice())?;
            }
            builder.finish()?;
            drop(builder);
            let mut receipt = Vec::new();
            let error =
                import_layout(&state, &archive, &pin, "linux/amd64", &mut receipt).unwrap_err();
            assert!(
                error.to_string().contains(if kind.is_symlink() {
                    "rejects links"
                } else {
                    "unexpected path"
                }),
                "{error}"
            );
            assert!(receipt.is_empty());
        }
        assert_eq!(fs::read_dir(state.join(INTAKE))?.count(), 0);
        Ok(())
    }
}
