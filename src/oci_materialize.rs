//! Linux qualification materializer. The only writable host mount is one
//! fresh output file. Image data and tool execution stay in a bounded,
//! network-disabled helper namespace. Nothing here admits a disk for launch.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    Result,
    director::VerifiedStateLease,
    oci_layout::{
        self, LinuxPlatform, open_quarantined, private_directory, sha256_component, write_new,
    },
    package_release::{digest_hex, publish_new_directory},
};

const BWRAP: &str = "/usr/bin/bwrap";
const GZIP: &str = "/usr/bin/gzip";
const ZSTD: &str = "/usr/bin/zstd";
const MKE2FS: &str = "/usr/sbin/mke2fs";
const MIB: u64 = 1024 * 1024;
const MAX_LAYERS_EXPANDED: u64 = 512 * MIB;
const MAX_DISK_BYTES: u64 = 768 * MIB;
const MAX_TOOL_BYTES: usize = 32 * MIB as usize;
const SCRATCH_BYTES: &str = "1073741824";
const WALL_LIMIT: Duration = Duration::from_secs(90);
pub(crate) const RESULT: &str = "materialized-v1";

#[derive(Serialize)]
struct ToolPin {
    name: &'static str,
    sha256: String,
}

#[derive(Serialize)]
struct Receipt<'a> {
    version: u8,
    status: &'static str,
    launch_authorized: bool,
    director: String,
    manifest: &'a str,
    platform: &'a str,
    quarantine_receipt_sha256: String,
    decompressed_layer_digests_verified: bool,
    disk_format: &'static str,
    disk_bytes: u64,
    disk_sha256: String,
    helper_binaries: Vec<ToolPin>,
}

/// Stage only an exact offline image using the installed unpacker. Neither
/// importing the graph nor materializing it creates a Cell approval.
pub(crate) fn prepare_offline(
    state: &Path,
    layout: &Path,
    manifest: &str,
    platform: &str,
    out: &mut dyn Write,
) -> Result<()> {
    sha256_component(manifest)?;
    if platform != "linux/amd64" || !layout.is_absolute() {
        return Err("offline OCI preparation needs an absolute path and linux/amd64".into());
    }
    let installation = crate::conformance::installed_native()?;
    if installation.purpose != crate::package_release::ReleasePurpose::Synthetic {
        return Err("offline OCI preparation requires the verified synthetic installation".into());
    }
    {
        let authority = VerifiedStateLease::acquire(state, true)?;
        crate::oci_registry::require_offline(&authority)?;
        oci_layout::store_layout(
            &authority,
            layout,
            manifest,
            LinuxPlatform::parse(platform)?,
            None,
            &mut io::sink(),
        )?;
    }
    prepare(
        state,
        manifest,
        platform,
        &installation
            .path
            .join("runtime")
            .join(crate::oci_default::HELPER),
        crate::oci_default::HELPER_PIN,
        out,
    )
}

pub(crate) fn prepare(
    state: &Path,
    selector: &str,
    platform: &str,
    helper: &Path,
    helper_pin: &str,
    out: &mut dyn Write,
) -> Result<()> {
    let parsed_platform = LinuxPlatform::parse(platform)?;
    let (manifest, hub) = oci_layout::split_intake_selector(selector)?;
    let expected = sha256_component(helper_pin)?;
    let authority = VerifiedStateLease::acquire(state, true)?;
    let (entry, entry_handle, quarantine) =
        open_quarantined(&authority, selector, parsed_platform)?;
    let destination = entry.join(RESULT);
    match fs::symlink_metadata(&destination) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) => return Err("OCI materialization already exists; nothing was changed".into()),
    }

    // Stage the operator-pinned executable by bytes. No path supplied by a
    // package or the OCI image is used as code in the host helper.
    let bytes = crate::director_assignment::read_file(helper, MAX_TOOL_BYTES)?;
    if !bytes.starts_with(b"\x7fELF") || digest_hex(&Sha256::digest(&bytes)) != expected {
        return Err("OCI unpacker differs from the operator-pinned ELF".into());
    }
    let temp = tempfile::Builder::new()
        .prefix(".materialize-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&entry)?;
    let tools = temp.path().join("umoci");
    write_new(&tools, &bytes)?;
    fs::set_permissions(&tools, fs::Permissions::from_mode(0o500))?;
    let etc = temp.path().join("etc");
    fs::DirBuilder::new().mode(0o700).create(&etc)?;
    for (name, content) in [
        ("hosts", b"127.0.0.1 localhost\n".as_slice()),
        ("hostname", b"area51-oci\n".as_slice()),
        ("resolv.conf", b"".as_slice()),
    ] {
        write_new(&etc.join(name), content)?;
    }
    let staged = temp.path().join("result");
    fs::DirBuilder::new().mode(0o700).create(&staged)?;
    let disk = staged.join("root.ext4");
    let backing = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&disk)?;

    let mut helper_binaries = vec![ToolPin {
        name: "umoci",
        sha256: expected.to_owned(),
    }];
    let executable = fs::canonicalize("/proc/self/exe")?;
    helper_binaries.push(ToolPin {
        name: "area51",
        sha256: file_digest(&File::open(&executable)?, 256 * MIB)?,
    });
    let bwrap = system_binary(BWRAP, "bubblewrap", &mut helper_binaries)?;
    let gzip = system_binary(GZIP, "gzip", &mut helper_binaries)?;
    let zstd = system_binary(ZSTD, "zstd", &mut helper_binaries)?;
    let mkfs = system_binary(MKE2FS, "mke2fs", &mut helper_binaries)?;

    let mut command = Command::new(bwrap);
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .args([
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--as-pid-1",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--setenv",
            "LC_ALL",
            "C",
            "--setenv",
            "TMPDIR",
            "/work",
            "--size",
            SCRATCH_BYTES,
            "--tmpfs",
            "/work",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--ro-bind-try",
            "/usr/lib64",
            "/usr/lib64",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--ro-bind",
        ])
        .arg(&etc)
        .args(["/etc", "--ro-bind"])
        .arg(&tools)
        .args(["/umoci", "--ro-bind"])
        .arg(&executable)
        .args(["/area51", "--ro-bind"])
        .arg(gzip)
        .args([GZIP, "--ro-bind"])
        .arg(zstd)
        .args([ZSTD, "--ro-bind"])
        .arg(mkfs)
        .args([MKE2FS, "--ro-bind"])
        .arg(entry.join("layout"))
        .args(["/input", "--bind"])
        .arg(&disk)
        .args([
            "/disk",
            "--chdir",
            "/work",
            "--",
            "/area51",
            "--oci-materialize-helper",
            manifest,
            platform,
        ]);
    // SAFETY: only the forked command changes these fixed resource limits.
    unsafe {
        command.pre_exec(|| {
            for (kind, max) in [
                (libc::RLIMIT_FSIZE, MAX_DISK_BYTES),
                (libc::RLIMIT_AS, 2 * 1024 * MIB),
                (libc::RLIMIT_CPU, 60),
                (libc::RLIMIT_CORE, 0),
            ] {
                if libc::setrlimit(
                    kind,
                    &libc::rlimit {
                        rlim_cur: max,
                        rlim_max: max,
                    },
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let status = wait_bounded(command.spawn()?, Instant::now() + WALL_LIMIT)?;
    if !status.success() {
        return Err(
            format!("isolated OCI materializer failed ({status}); no disk was published").into(),
        );
    }
    let mut magic = [0; 2];
    backing.read_exact_at(&mut magic, 1080)?;
    let disk_bytes = backing.metadata()?.len();
    if magic != [0x53, 0xef]
        || !(128 * MIB..=MAX_DISK_BYTES).contains(&disk_bytes)
        || disk_bytes % MIB != 0
    {
        return Err("OCI helper returned an unexpected ext4 disk size or format".into());
    }
    let disk_sha256 = file_digest(&backing, MAX_DISK_BYTES)?;
    backing.set_permissions(fs::Permissions::from_mode(0o400))?;
    backing.sync_all()?;
    drop(backing);

    let receipt = Receipt {
        version: 1,
        status: "materialized-awaiting-catalog-review",
        launch_authorized: false,
        director: digest_hex(&authority.identity),
        manifest,
        platform,
        quarantine_receipt_sha256: digest_hex(&Sha256::digest(quarantine)),
        decompressed_layer_digests_verified: true,
        disk_format: "raw-ext4",
        disk_bytes,
        disk_sha256,
        helper_binaries,
    };
    let mut bytes = serde_json::to_vec_pretty(&receipt)?;
    bytes.push(b'\n');
    write_new(&staged.join("receipt.json"), &bytes)?;
    File::open(&staged)?.sync_all()?;
    authority.require_current()?;
    if hub.is_some() {
        crate::oci_registry::require_online(&authority)?;
    }
    let current = private_directory(&entry, false)?.metadata()?;
    let pinned = entry_handle.metadata()?;
    if (pinned.dev(), pinned.ino()) != (current.dev(), current.ino()) {
        return Err("OCI intake changed before materialization publication".into());
    }
    publish_new_directory(&staged, &destination)?;
    entry_handle.sync_all()?;
    out.write_all(&bytes)?;
    Ok(())
}

fn system_binary(path: &str, name: &'static str, pins: &mut Vec<ToolPin>) -> Result<PathBuf> {
    let canonical = fs::canonicalize(path)?;
    let file = File::open(&canonical)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o7022 != 0 {
        return Err(
            format!("OCI system helper {name} is not a root-owned ordinary executable").into(),
        );
    }
    pins.push(ToolPin {
        name,
        sha256: file_digest(&file, MAX_TOOL_BYTES as u64)?,
    });
    Ok(canonical)
}

fn file_digest(file: &File, bound: u64) -> Result<String> {
    let a = file.metadata()?;
    if !a.is_file() || a.len() > bound {
        return Err("OCI helper or disk is not a bounded regular file".into());
    }
    let (size, digest) = stream_digest(file.take(bound + 1), bound)?;
    let b = file.metadata()?;
    if size != a.len()
        || (
            a.len(),
            a.mtime(),
            a.mtime_nsec(),
            a.ctime(),
            a.ctime_nsec(),
        ) != (
            b.len(),
            b.mtime(),
            b.mtime_nsec(),
            b.ctime(),
            b.ctime_nsec(),
        )
    {
        return Err("OCI helper or disk changed during verification".into());
    }
    Ok(digest)
}

fn wait_bounded(mut child: Child, until: Instant) -> Result<ExitStatus> {
    let failure = loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(15)),
            Ok(None) => {
                break io::Error::new(
                    io::ErrorKind::TimedOut,
                    "OCI materializer deadline exceeded",
                );
            }
            Err(error) => break error,
        }
    };
    let _ = child.kill();
    child.wait()?;
    Err(failure.into())
}

fn stream_digest(mut input: impl Read, max_bytes: u64) -> Result<(u64, String)> {
    let mut bytes = 0u64;
    let mut buffer = [0; 64 * 1024];
    let mut hash = Sha256::new();
    loop {
        let window = ((max_bytes - bytes + 1) as usize).min(buffer.len());
        let count = input.read(&mut buffer[..window])?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if bytes > max_bytes {
            return Err("OCI decompression or hashing exceeded its byte bound".into());
        }
        hash.update(&buffer[..count]);
    }
    Ok((bytes, digest_hex(&hash.finalize())))
}

pub(crate) fn helper(manifest: &str, platform: &str) -> Result<()> {
    // SAFETY: getpid reads the identity in the current PID namespace. The
    // helper must be launched as the disposable namespace's init process.
    if unsafe { libc::getpid() } != 1 || std::env::current_dir()? != Path::new("/work") {
        return Err("OCI materializer is only available inside its helper namespace".into());
    }
    let image = oci_layout::verify_normalized_layout(
        Path::new("/input"),
        manifest,
        LinuxPlatform::parse(platform)?,
    )?;
    let mut expanded = 0u64;
    for (layer, expected) in image.layers.iter().zip(&image.layer_diff_ids) {
        let input = Path::new("/input/blobs/sha256").join(sha256_component(&layer.digest)?);
        let left = MAX_LAYERS_EXPANDED - expanded;
        let (bytes, digest) = match layer.media_type.as_str() {
            "application/vnd.oci.image.layer.v1.tar" => stream_digest(File::open(input)?, left)?,
            "application/vnd.oci.image.layer.v1.tar+zstd" => decode(ZSTD, &input, left)?,
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip" => decode(GZIP, &input, left)?,
            _ => return Err("unsupported OCI compression".into()),
        };
        if digest != sha256_component(expected)? {
            return Err("OCI uncompressed layer digest differs from its image config".into());
        }
        expanded += bytes;
    }
    let status = Command::new("/umoci")
        .env("GOMAXPROCS", "2")
        .args([
            "unpack",
            "--rootless",
            "--image",
            "/input:area51-selected",
            "/work/bundle",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("OCI rootless unpack failed within its scratch budget".into());
    }
    let mib = disk_mib(expanded);
    let status = Command::new(MKE2FS)
        .args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-O",
            "^has_journal",
            "-E",
            "root_owner=0:0,lazy_itable_init=0",
            "-d",
            "/work/bundle/rootfs",
            "/disk",
        ])
        .arg(format!("{mib}M"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() || fs::metadata("/disk")?.len() != mib * MIB {
        return Err("OCI ext4 disk construction did not complete".into());
    }
    Ok(())
}

fn disk_mib(expanded: u64) -> u64 {
    (expanded + expanded / 8)
        .div_ceil(MIB)
        .saturating_add(64)
        .clamp(128, MAX_DISK_BYTES / MIB)
}

fn decode(tool: &str, input: &Path, max_bytes: u64) -> Result<(u64, String)> {
    let mut child = Command::new(tool)
        .args(["-dc", "--"])
        .arg(input)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = stream_digest(
        child.stdout.take().ok_or("OCI decoder has no stdout")?,
        max_bytes,
    );
    if result.is_err() {
        let _ = child.kill();
    }
    let exited = child.wait()?;
    let value = result?;
    if !exited.success() {
        return Err("OCI layer decompression failed".into());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_limit_distinguishes_exact_size_and_one_extra_byte() -> Result<()> {
        assert_eq!(
            stream_digest(&b"abc"[..], 3)?,
            (3, digest_hex(&Sha256::digest(b"abc")))
        );
        assert!(stream_digest(&b"abcd"[..], 3).is_err());
        assert!(stream_digest(&b"x"[..], 0).is_err());
        assert_eq!(stream_digest(&b""[..], 0)?.0, 0);
        assert_eq!(disk_mib(0), 128);
        assert!(disk_mib(MAX_LAYERS_EXPANDED) * MIB <= MAX_DISK_BYTES);
        Ok(())
    }
}
