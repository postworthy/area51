//! Mount the verified read-only OCI backing selected by the host broker.
use area51::{
    hangar_environment::{
        BundledTool, Hash, MAX_OBJECT_BYTES, validate_c_object, validate_tool_bundle,
    },
    repository_native::GuestTools,
};
use sha2::Digest as _;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::fd::AsRawFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
    process::Command,
};

pub(super) const OCI_ROOT: &std::ffi::CStr = c"/dev/shm/area51-oci-base";
const BUILD_ROOT: &std::ffi::CStr = c"/dev/shm/area51-build-tool";
const BUILD_SCRATCH: &std::ffi::CStr = c"/dev/shm/area51-build-tool/scratch";

pub(super) fn mount_oci_base() -> io::Result<()> {
    mount_read_only(c"/dev/vda")
}

/// The retained profile stays on the first disk. The second disk can only
/// be attached here as a kernel-verified read-only backing.
pub(super) fn mount_retained_oci_base() -> io::Result<()> {
    mount_read_only(c"/dev/vdb")
}

fn mount_read_only(device_path: &std::ffi::CStr) -> io::Result<()> {
    let root = Path::new(std::ffi::OsStr::from_bytes(OCI_ROOT.to_bytes()));
    let path = Path::new(std::ffi::OsStr::from_bytes(device_path.to_bytes()));
    let disk = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let device = disk.metadata()?;
    if !device.file_type().is_block_device() || device.uid() != 0 || device.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Linux UAPI _IO(0x12,94) on x86-64 and AArch64. Verify the block
    // device's RO bit, not just the filesystem mount option below.
    const BLKROGET: libc::c_ulong = 0x125e;
    let mut readonly: libc::c_int = 0;
    // SAFETY: BLKROGET writes one int to valid storage for this open disk.
    if unsafe { libc::ioctl(disk.as_raw_fd(), BLKROGET as _, &mut readonly) } != 0 || readonly != 1
    {
        return Err(io::Error::other("OCI block device is not read-only"));
    }
    fs::DirBuilder::new().mode(0o700).create(root)?;
    // SAFETY: the trusted worker mounts only the fixed guest disk and mount
    // point. noload prevents journal replay even for a read-only mount.
    if unsafe {
        libc::mount(
            device_path.as_ptr(),
            OCI_ROOT.as_ptr(),
            c"ext4".as_ptr(),
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            c"noload".as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let write_attempt = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join(".area51-write-probe"));
    if write_attempt.err().and_then(|err| err.raw_os_error()) != Some(libc::EROFS) {
        return Err(io::Error::other(
            "OCI backing filesystem did not deny a write",
        ));
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
pub(super) fn apple_portability_fixture(broker: &mut impl Write) -> io::Result<()> {
    let mut command = Command::new("/usr/bin/dpkg");
    command
        .arg("--print-architecture")
        .env_clear()
        .env("LC_ALL", "C");
    let result =
        super::offline_tool_process::run_confined_as(&mut command, &[], OCI_ROOT, 2, 64, 1001)?
            .map_err(|error| error.into_error())?;
    if result.code != 0 || !result.stderr.is_empty() || result.stdout != b"arm64\n" {
        return Err(io::Error::other(
            "OCI fixture did not report ARM64 userspace",
        ));
    }
    broker.write_all(&checksum(
        area51::hangar_environment::OCI_PORTABILITY_INPUT,
    )?)
}

pub(super) struct ReviewedTools;

impl GuestTools for ReviewedTools {
    fn enable(&mut self, tool: BundledTool, bundle: Option<(Hash, &[u8])>) -> io::Result<Hash> {
        match (tool, bundle) {
            (BundledTool::Sha256, None) => checksum(&[]),
            #[cfg(target_arch = "x86_64")]
            (BundledTool::ElfMain | BundledTool::ElfMetadata | BundledTool::ElfImports, None) => {
                analyzer_proof(tool.elf_query().expect("ELF tool"))
            }
            #[cfg(target_arch = "x86_64")]
            (BundledTool::ByteWindow, None) => {
                let empty = observe_window(&[])?;
                Ok(sha2::Sha256::digest(empty).into())
            }
            #[cfg(target_arch = "x86_64")]
            (BundledTool::CObject, Some((digest, bytes))) => {
                validate_tool_bundle(bytes, digest)?;
                let root = Path::new(std::ffi::OsStr::from_bytes(BUILD_ROOT.to_bytes()));
                fs::DirBuilder::new().mode(0o700).create(root)?;
                // SAFETY: this root is a trusted fixed path in the guest only.
                if unsafe {
                    libc::mount(
                        c"tmpfs".as_ptr(),
                        BUILD_ROOT.as_ptr(),
                        c"tmpfs".as_ptr(),
                        libc::MS_NOSUID | libc::MS_NODEV,
                        c"mode=0755,size=3m".as_ptr().cast(),
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                fs::DirBuilder::new()
                    .mode(0o755)
                    .create(root.join("scratch"))?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o555)
                    .open(root.join("compiler"))?;
                file.write_all(bytes)?;
                drop(file);
                // SAFETY: freeze the dedicated tool mount after staging. No
                // task material is present and no host path is mounted.
                if unsafe {
                    libc::mount(
                        std::ptr::null(),
                        BUILD_ROOT.as_ptr(),
                        std::ptr::null(),
                        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if OpenOptions::new()
                    .write(true)
                    .open(root.join("compiler"))
                    .err()
                    .and_then(|error| error.raw_os_error())
                    != Some(libc::EROFS)
                {
                    return Err(io::Error::other("build-tool root is not read-only"));
                }
                Ok(digest)
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    fn run(&mut self, tool: BundledTool, input: &[u8]) -> io::Result<Vec<u8>> {
        match tool {
            BundledTool::Sha256 => Ok(checksum(input)?.to_vec()),
            #[cfg(target_arch = "x86_64")]
            BundledTool::ElfMain | BundledTool::ElfMetadata | BundledTool::ElfImports => {
                analyze_elf(tool.elf_query().expect("ELF tool"), input)
            }
            #[cfg(target_arch = "x86_64")]
            BundledTool::CObject => compile(input),
            #[cfg(target_arch = "x86_64")]
            BundledTool::ByteWindow => observe_window(input),
            #[cfg(not(target_arch = "x86_64"))]
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn invoke_opaque(
        &mut self,
        input: &[u8],
        probe: &area51::research_observation::Probe,
    ) -> io::Result<area51::research_observation::ProbeOutcome> {
        super::research_reference::invoke_from_reviewed_oci(input, probe)
    }
}

#[cfg(target_arch = "x86_64")]
fn analyzer_proof(query: area51::research_observation::BinaryAnalysis) -> io::Result<Hash> {
    use area51::hangar_environment::*;
    use sha2::{Digest, Sha256};
    let root = Path::new(std::ffi::OsStr::from_bytes(OCI_ROOT.to_bytes()));
    for (path, expected, limit) in [
        (ELF_ANALYZER_PATH, ELF_ANALYZER_SHA256, 32 * 1024u64),
        (
            ELF_ANALYZER_PLUGIN,
            ELF_ANALYZER_PLUGIN_SHA256,
            16 * 1024 * 1024,
        ),
    ] {
        let path = root.join(path.strip_prefix('/').ok_or(io::ErrorKind::InvalidData)?);
        let fixed = path.canonicalize()?;
        if !fixed.starts_with(root) {
            return Err(io::Error::other(
                "reviewed analyzer file points outside the OCI root",
            ));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() || file.metadata()?.len() > limit {
            return Err(io::Error::other("invalid reviewed analyzer file"));
        }
        let mut digest = Sha256::new();
        let mut limited = std::io::Read::take(&mut file, limit + 1);
        let mut buffer = [0u8; 16384];
        loop {
            let bytes = std::io::Read::read(&mut limited, &mut buffer)?;
            if bytes == 0 {
                break;
            }
            digest.update(&buffer[..bytes]);
        }
        let hex: String = digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if hex != expected {
            return Err(io::Error::other(
                "OCI backing does not contain the pinned analyzer",
            ));
        }
    }
    Ok(elf_analyzer_proof(query))
}

#[cfg(target_arch = "x86_64")]
fn analyze_elf(
    query: area51::research_observation::BinaryAnalysis,
    input: &[u8],
) -> io::Result<Vec<u8>> {
    use area51::hangar_environment::*;
    validate_elf_input(input)?;
    let slot = bind_elf_input(input).map_err(|error| {
        // Only a fixed stage classification crosses the guest boundary.
        io::Error::new(io::ErrorKind::AddrNotAvailable, error)
    })?;
    let mut command = Command::new(ELF_ANALYZER_PATH);
    // The pinned CLI's stdin mode opens a buffer without the normal ELF
    // loader. Provide the fixed, non-executable file instead. Nothing
    // supplied by an agent enters the command or its argument vector.
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("HOME", "/nonexistent")
        .env("R2_LIBR_PLUGINS", "/usr/lib/radare2/6.2.6")
        .args([
            "-qq",
            "-N",
            "-x",
            "-e",
            "scr.color=0",
            "-e",
            "bin.relocs.apply=true",
            "-c",
            query.command(),
            ELF_ANALYZER_INPUT,
        ]);
    let result = super::offline_tool_process::run_confined_as(
        &mut command,
        &[],
        OCI_ROOT,
        u64::from(ELF_ANALYSIS_SECONDS),
        ELF_ANALYSIS_BYTES,
        1001,
    )?
    .map_err(|reason| reason.into_error())?;
    slot.close()?;
    if result.code != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pinned ELF analyzer exited unsuccessfully",
        ));
    }
    // radare2 may emit progress or version warnings to stderr. It remains
    // capped by the scoped process runner and is never returned to the model.
    use area51::research_observation::BinaryAnalysis;
    if query == BinaryAnalysis::Imports && result.stdout.iter().all(u8::is_ascii_whitespace) {
        // Empty is a valid bounded result for a static ELF.
        return Ok(b"[]".to_vec());
    }
    let text = validate_elf_analysis(&result.stdout)?;
    if query == BinaryAnalysis::Metadata {
        let value: serde_json::Value = serde_json::from_str(text).map_err(io::Error::other)?;
        if !value.is_object() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ELF metadata is not an object",
            ));
        }
    }
    Ok(result.stdout)
}

#[cfg(target_arch = "x86_64")]
struct InputMount(Option<std::ffi::CString>);

#[cfg(target_arch = "x86_64")]
impl InputMount {
    fn close(mut self) -> io::Result<()> {
        let target = self.0.as_ref().expect("live input bind mount");
        // SAFETY: the target is a fixed private guest mount.
        if unsafe { libc::umount2(target.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.0.take();
        Ok(())
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for InputMount {
    fn drop(&mut self) {
        if let Some(target) = &self.0 {
            // SAFETY: only this trusted worker can set up the fixed mount.
            unsafe {
                libc::umount2(target.as_ptr(), libc::MNT_DETACH);
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn bind_elf_input(input: &[u8]) -> io::Result<InputMount> {
    let root = Path::new(std::ffi::OsStr::from_bytes(OCI_ROOT.to_bytes()));
    let path = root.join(area51::hangar_environment::ELF_ANALYZER_INPUT.trim_start_matches('/'));
    let metadata = path.symlink_metadata()?;
    if path.canonicalize()? != path
        || !metadata.is_file()
        || metadata.len() != 0
        || metadata.mode() & 0o7777 != 0o444
    {
        return Err(io::Error::other(
            "OCI analysis input slot is not the expected inert file",
        ));
    }
    // A fresh root-only directory in guest RAM provides a normal
    // filesystem inode. No host path or other Assignment data is accessible.
    let staging = Path::new("/dev/shm/area51-analyzer-input");
    fs::DirBuilder::new().mode(0o700).create(staging)?;
    let source = staging.join("input");
    let mut data = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&source)?;
    data.write_all(input)?;
    data.set_permissions(fs::Permissions::from_mode(0o444))?;
    drop(data);
    let target = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let source_c = std::ffi::CString::new(source.as_os_str().as_bytes())?;
    // SAFETY: both paths are guest-local. Source is created by this worker
    // behind a private directory. Target is a verified immutable placeholder.
    if unsafe {
        libc::mount(
            source_c.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mounted = InputMount(Some(target));
    let target = mounted.0.as_ref().expect("live input bind mount");
    // SAFETY: narrow the attributes of this private bind mount only.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // The bind mount is the only remaining path to the reference now.
    fs::remove_file(&source)?;
    fs::remove_dir(staging)?;
    let mut attributes = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: this writes the stat structure only, for the fixed guest path.
    if unsafe { libc::statvfs(target.as_ptr(), attributes.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let required = libc::ST_RDONLY | libc::ST_NOEXEC | libc::ST_NOSUID | libc::ST_NODEV;
    if unsafe { attributes.assume_init() }.f_flag & required != required {
        return Err(io::Error::other(
            "analysis bind mount is not read-only and noexec",
        ));
    }
    Ok(mounted)
}

fn observe_window(input: &[u8]) -> io::Result<Vec<u8>> {
    observe_window_as(input, None)
}

fn observe_window_as(input: &[u8], uid: Option<u32>) -> io::Result<Vec<u8>> {
    use area51::repository_capsule::MAX_OPAQUE_WINDOW_BYTES;
    if input.len() > MAX_OPAQUE_WINDOW_BYTES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // The validated slice is the only input. The file path, arguments and
    // environment are fixed by the adapter, not accepted from the model.
    let mut command = Command::new("/usr/bin/od");
    command
        .args(["-An", "-v", "-t", "x1"])
        .env_clear()
        .env("LC_ALL", "C");
    let ceiling = 4 * MAX_OPAQUE_WINDOW_BYTES;
    let result = match uid {
        Some(uid) => super::offline_tool_process::run_confined_as(
            &mut command,
            input,
            OCI_ROOT,
            2,
            ceiling,
            uid,
        ),
        None => {
            super::offline_tool_process::run_confined(&mut command, input, OCI_ROOT, 2, ceiling)
        }
    }?
    .map_err(|error| error.into_error())?;
    if result.code != 0 || !result.stderr.is_empty() {
        return Err(io::Error::other("byte observation tool failed"));
    }
    let text = std::str::from_utf8(&result.stdout).map_err(io::Error::other)?;
    let bytes = text
        .split_ascii_whitespace()
        .map(|pair| {
            if pair.len() != 2 {
                return Err(io::Error::other("invalid byte observation"));
            }
            u8::from_str_radix(pair, 16).map_err(io::Error::other)
        })
        .collect::<io::Result<Vec<_>>>()?;
    if bytes != input {
        return Err(io::Error::other(
            "byte observation differs from the selected input",
        ));
    }
    Ok(bytes)
}

/// Portable static Contractor fixture. Run the reviewed OCI's `od` under
/// the tool UID and pass it only the immutable header, never the object
/// payload or a filesystem path. The output cannot be a byte dump to MCP.
pub(super) fn inspect_contractor_elf() -> io::Result<String> {
    use area51::contractor_elf_fixture as fixture;
    let header = &fixture::INPUT[..fixture::HEADER_BYTES];
    let observed = observe_window_as(header, Some(1001))?;
    fixture::project_header(&observed)
}

fn checksum(input: &[u8]) -> io::Result<Hash> {
    // One fixed path in the verified OCI tree, no user arguments,
    // ambient credentials, or task filesystem passed to the child.
    let mut command = Command::new("/usr/bin/sha256sum");
    command.env_clear().env("LC_ALL", "C");
    // A distinct guest UID keeps the subprocess quota and process access
    // separate from an already-running Contractor app-server (UID 1000).
    let result =
        super::offline_tool_process::run_confined_as(&mut command, input, OCI_ROOT, 2, 128, 1001)?
            .map_err(|error| error.into_error())?;
    if result.code != 0
        || !result.stderr.is_empty()
        || result.stdout.len() != 68
        || result.stdout[64..] != *b"  -\n"
    {
        return Err(io::Error::other(
            "the checksum tool returned an invalid result",
        ));
    }
    let mut digest = [0_u8; 32];
    for (byte, hex) in digest.iter_mut().zip(result.stdout[..64].chunks_exact(2)) {
        let hex = std::str::from_utf8(hex).map_err(io::Error::other)?;
        *byte = u8::from_str_radix(hex, 16).map_err(io::Error::other)?;
    }
    Ok(digest)
}

fn compile(input: &[u8]) -> io::Result<Vec<u8>> {
    if !(1..=65536).contains(&input.len()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: only this invocation sees writable scratch. The parent owns
    // the mount and never stages the rest of the Assignment inside it.
    if unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            BUILD_SCRATCH.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            c"mode=0700,uid=1000,gid=1000,size=1m".as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut command = Command::new("/compiler");
    command.env_clear().env("LC_ALL", "C");
    let result = super::offline_tool_process::run_confined(
        &mut command,
        input,
        BUILD_ROOT,
        2,
        MAX_OBJECT_BYTES,
    );
    // SAFETY: detach the fixed private scratch after the only child exited.
    if unsafe { libc::umount2(BUILD_SCRATCH.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let result = result?.map_err(|error| error.into_error())?;
    if result.code != 0 || !result.stderr.is_empty() {
        return Err(io::Error::other("isolated C object build failed"));
    }
    validate_c_object(&result.stdout)?;
    Ok(result.stdout)
}
