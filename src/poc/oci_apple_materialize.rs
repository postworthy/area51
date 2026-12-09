//! The Director sends only the verified OCI graph to a disposable Apple
//! provisioning Hangar. The host never unpacks image layers or executes their code.

use area51::{
    hangar_environment::MOUNT_OCI_BACKING,
    oci_provision_wire::{self as wire, *},
    protocol as p,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Duration,
};

use super::{ManagedPayload, with_clean_room_guest};
use crate::{
    Result,
    director::VerifiedStateLease,
    krun::{OciDiskPin, check_oci_disk},
    ledger::{Ledger, Scope},
    oci_layout::{self, Blob, LinuxPlatform},
    package_release::{digest_hex, publish_new_directory},
    research_reference::current_seconds,
};

pub(crate) const RESULT: &str = "materialized-v1";
pub(crate) const PROFILE: &str = "apple-offline-oci-provisioner-v1";

#[derive(Serialize)]
struct Receipt<'a> {
    version: u8,
    status: &'static str,
    launch_authorized: bool,
    director: String,
    manifest: &'a str,
    platform: &'static str,
    quarantine_receipt_sha256: String,
    decompressed_layer_digests_verified: bool,
    disk_format: &'static str,
    disk_bytes: u64,
    disk_sha256: String,
    builder_profile: &'static str,
    tool_backing_sha256: String,
    package_manifest_sha256: String,
}

fn hash(value: &str) -> Result<Hash> {
    let value = oci_layout::sha256_component(value)?;
    let mut output = [0; 32];
    for (byte, pair) in output.iter_mut().zip(value.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(output)
}

fn blob(value: &Blob, layer: Option<Layer>) -> Result<Object> {
    Ok(Object {
        entry: Entry::Blob(layer),
        bytes: value.bytes,
        digest: hash(&value.digest)?,
    })
}

fn open(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?)
}

fn plan(root: &Path, manifest: &str) -> Result<Vec<Object>> {
    let image = oci_layout::verify_normalized_layout(root, manifest, LinuxPlatform::Arm64)?;
    let mut objects = Vec::new();
    for (name, entry) in [("oci-layout", Entry::Layout), ("index.json", Entry::Index)] {
        let bytes = crate::director_assignment::read_file(&root.join(name), MIB as usize)?;
        objects.push(Object {
            entry,
            bytes: bytes.len() as u64,
            digest: Sha256::digest(bytes).into(),
        });
    }
    objects.push(blob(&image.manifest, None)?);
    objects.push(blob(&image.config, None)?);
    for (layer, diff) in image.layers.iter().zip(&image.layer_diff_ids) {
        let digest = hash(diff)?;
        let format = match layer.media_type.as_str() {
            "application/vnd.oci.image.layer.v1.tar" => Layer::Tar(digest),
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Layer::Gzip(digest),
            "application/vnd.oci.image.layer.v1.tar+zstd" => Layer::Zstd(digest),
            _ => return Err("unsupported OCI provisioning layer compression".into()),
        };
        objects.push(blob(layer, Some(format))?);
    }
    wire::write_plan(&mut std::io::sink(), &objects)?;
    Ok(objects)
}

pub(crate) fn prepare(
    state: &Path,
    scope: Scope<&str>,
    manifest: &str,
    tools: &Path,
    out: &mut impl Write,
) -> Result<()> {
    // Only a plain manifest digest is accepted, never a tag or cached Hub selector.
    hash(manifest)?;
    let authority = VerifiedStateLease::acquire(state, false)?;
    crate::oci_registry::require_offline(&authority)?;
    let state = authority.path.clone();
    let director = authority.identity;
    Ledger::open_director_read_only(&state)?.require_cell(scope)?;
    let (entry, entry_handle, receipt) =
        oci_layout::open_quarantined(&authority, manifest, LinuxPlatform::Arm64)?;
    let layout = entry.join("layout");
    let objects = plan(&layout, manifest)?;
    let final_path = entry.join(RESULT);
    match fs::symlink_metadata(&final_path) {
        Ok(_) => return Err("OCI materialization already exists; nothing was changed".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let tool_disk = open(tools)?;
    let tool_pin = OciDiskPin::apple_provisioner()?;
    check_oci_disk(&tool_disk, tool_pin)?;
    let installation = crate::conformance::installed_native()?;
    let package = installation.manifest_digest;
    let temp = tempfile::Builder::new()
        .prefix(".apple-materialize-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&entry)?;
    let staged = temp.path().join("result");
    fs::DirBuilder::new().mode(0o700).create(&staged)?;
    let disk = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(staged.join("root.ext4"))?;
    drop(authority);
    let (size, digest) = with_clean_room_guest(
        &state,
        director,
        scope.program,
        current_seconds()?.saturating_add(120),
        "Apple offline OCI provisioner",
        ManagedPayload::OciAppleProvisioner(&tool_disk),
        |broker| {
            let lease = VerifiedStateLease::acquire(&state, false)?;
            crate::oci_registry::require_offline(&lease)?;
            let (_, _, current) =
                oci_layout::open_quarantined(&lease, manifest, LinuxPlatform::Arm64)?;
            if lease.identity != director || current != receipt {
                return Err("OCI intake changed before provisioning".into());
            }
            installation.generation.require_current()?;
            broker.write_all(&[p::GUEST_VIRTIO_BROKER_OPEN_DENIAL])?;
            p::expect(broker, p::REPLY)?;
            broker.write_all(&[MOUNT_OCI_BACKING])?;
            p::expect(broker, p::REPLY)?;
            broker.set_read_timeout(Some(Duration::from_secs(75)))?;
            broker.write_all(&[MATERIALIZE_OCI])?;
            wire::write_plan(broker, &objects)?;
            for object in &objects {
                let mut file = open(&layout.join(object.relative_path()))?;
                let meta = file.metadata()?;
                if !meta.is_file() || meta.nlink() != 1 || meta.len() != object.bytes {
                    return Err("OCI materialization input differs from the verified graph".into());
                }
                wire::copy_verified(&mut file, broker, object.bytes, object.digest)?;
            }
            p::expect(broker, MATERIALIZED_OCI)?;
            let expanded = u64::from_be_bytes(p::read(broker)?);
            let size = u64::from_be_bytes(p::read(broker)?);
            let digest: Hash = p::read(broker)?;
            if expanded > MAX_EXPANDED || size != wire::output_size(expanded) {
                return Err("Apple OCI guest disk size differs from its bounded result".into());
            }
            wire::copy_verified(broker, &mut &disk, size, digest)?;
            broker.set_read_timeout(Some(super::IO_TIMEOUT))?;
            Ok((size, digest))
        },
    )?;
    // The installer and its guest are gone before a launch-visible disk can be published.
    let mut magic = [0; 2];
    disk.read_exact_at(&mut magic, 1080)?;
    if magic != [0x53, 0xef] || disk.metadata()?.len() != size {
        return Err("Apple OCI guest returned an invalid ext4 disk".into());
    }
    disk.set_permissions(fs::Permissions::from_mode(0o400))?;
    disk.sync_all()?;
    drop(disk);
    let pin = OciDiskPin::parse(size, &digest_hex(&digest))?;
    check_oci_disk(&open(&staged.join("root.ext4"))?, pin)?;
    check_oci_disk(&tool_disk, tool_pin)?;
    let result = Receipt {
        version: 1,
        status: "materialized-awaiting-catalog-review",
        launch_authorized: false,
        director: digest_hex(&director),
        manifest,
        platform: "linux/arm64",
        quarantine_receipt_sha256: digest_hex(&Sha256::digest(&receipt)),
        decompressed_layer_digests_verified: true,
        disk_format: "raw-ext4",
        disk_bytes: size,
        disk_sha256: digest_hex(&digest),
        builder_profile: PROFILE,
        tool_backing_sha256: digest_hex(&tool_pin.sha256),
        package_manifest_sha256: digest_hex(&package),
    };
    let mut bytes = serde_json::to_vec_pretty(&result)?;
    bytes.push(b'\n');
    oci_layout::write_new(&staged.join("receipt.json"), &bytes)?;
    File::open(&staged)?.sync_all()?;
    let authority = VerifiedStateLease::acquire(&state, true)?;
    crate::oci_registry::require_offline(&authority)?;
    let (_, now, current) =
        oci_layout::open_quarantined(&authority, manifest, LinuxPlatform::Arm64)?;
    let before = entry_handle.metadata()?;
    let after = now.metadata()?;
    if authority.identity != director
        || current != receipt
        || (before.dev(), before.ino()) != (after.dev(), after.ino())
    {
        return Err("OCI intake changed during Apple provisioning".into());
    }
    installation.generation.require_current()?;
    publish_new_directory(&staged, &final_path)?;
    entry_handle.sync_all()?;
    out.write_all(&bytes)?;
    Ok(())
}
