//! Narrow binding to the libkrun v1.19.8 C header. Runs only in a helper process.

use std::{
    ffi::{CString, c_char},
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::Path,
    ptr,
};

use libloading::Library;
use sha2::{Digest, Sha256};

use crate::Result;
use area51::protocol::BROKER_PORT;

pub const CPUS: u8 = 1;
pub const MEMORY_MIB: u32 = 128;
// x86-64 reserves an additional low range and maps the bundled kernel above it.
// The v5.6.2 x86-64 payload starts at 16 MiB and spans 21,184 KiB.
pub const MAX_GUEST_MEMORY_KIB: u32 = MEMORY_MIB * 1024
    + if cfg!(target_arch = "x86_64") {
        16 * 1024 + 21_184
    } else {
        0
    };
pub const MAX_WORKER_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const COMPILER_MEMORY_MIB: u32 = 768;

pub(crate) const fn guest_memory_mib(expanded: bool) -> u32 {
    if expanded {
        COMPILER_MEMORY_MIB
    } else {
        MEMORY_MIB
    }
}
pub(crate) const MAX_COMPILER_BYTES: u64 =
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        // The pinned aarch64-musl Rust/Cargo overlay measured 808,714,249
        // bytes on Apple silicon. Leave 8 MiB beyond the x86_64 cap without
        // changing the signed overlay, guest RAM or sampled VMM RSS limit.
        776 * 1024 * 1024
    } else {
        768 * 1024 * 1024
    };
pub(crate) const MAX_ASSEMBLY_PYTHON_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_COMPILER_ENTRIES: usize = 128;

pub(crate) struct CompilerByteBudget {
    core: u64,
    python: u64,
}

impl CompilerByteBudget {
    pub(crate) fn new() -> Self {
        Self {
            core: MAX_COMPILER_BYTES,
            python: MAX_ASSEMBLY_PYTHON_BYTES,
        }
    }

    /// This allowance only applies under the exact optional interpreter
    /// subtree. It cannot be used to expand the ordinary Rust/Cargo overlay.
    pub(crate) fn remaining(&mut self, relative: &Path) -> &mut u64 {
        if relative.starts_with("compiler/python") {
            &mut self.python
        } else {
            &mut self.core
        }
    }
}

#[cfg(test)]
#[test]
fn compiler_python_budget_cannot_expand_the_core_overlay() {
    let mut budget = CompilerByteBudget::new();
    *budget.remaining(Path::new("compiler/bin/rustc")) = 0;
    assert_eq!(
        *budget.remaining(Path::new("compiler/python/bin/python3.13")),
        MAX_ASSEMBLY_PYTHON_BYTES
    );
    assert_eq!(
        *budget.remaining(Path::new("compiler/python-extra/binary")),
        0
    );
    assert_eq!(*budget.remaining(Path::new("lib/loader")), 0);
}
pub const CODEX_VERSION: &str = "0.173.0";
pub(crate) const MAX_CODEX_BYTES: u64 = 360 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct GuestFiles<'a> {
    pub compiler: Option<&'a Path>,
    pub codex: Option<&'a Path>,
    pub(crate) imported_codex: Option<&'a File>,
    pub(crate) imported_claude: Option<(&'a File, &'a File)>,
    pub(crate) imported_claude_login_fixture: bool,
    pub(crate) operator_terminal: Option<libc::c_int>,
    pub(crate) claude_callback_fd: Option<libc::c_int>,
    pub(crate) claude_disk: Option<&'a File>,
    pub(crate) oci_probe_disk: Option<&'a File>,
    pub(crate) oci_provisioned: bool,
    pub(crate) oci_package_builder: bool,
    pub(crate) oci_claude_fixture: bool,
    pub(crate) retained_claude_oci: bool,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) oci_catalog_pin: Option<OciDiskPin>,
    pub(crate) attended_claude_org: Option<&'a str>,
    pub(crate) claude_preflight: Option<ClaudePreflightFiles<'a>>,
    #[cfg(target_os = "linux")]
    pub(crate) managed_claude_binary: Option<(ClaudePreflightFiles<'a>, ManagedClaudeBinary)>,
    #[cfg(target_os = "linux")]
    pub(crate) managed_claude_terminal: bool,
    pub compiler_digest: Option<[u8; 32]>,
}

impl GuestFiles<'_> {
    pub(crate) const EMPTY: Self = Self {
        compiler: None,
        codex: None,
        imported_codex: None,
        imported_claude: None,
        imported_claude_login_fixture: false,
        operator_terminal: None,
        claude_callback_fd: None,
        claude_disk: None,
        oci_probe_disk: None,
        oci_provisioned: false,
        oci_package_builder: false,
        oci_claude_fixture: false,
        retained_claude_oci: false,
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        oci_catalog_pin: None,
        attended_claude_org: None,
        claude_preflight: None,
        #[cfg(target_os = "linux")]
        managed_claude_binary: None,
        #[cfg(target_os = "linux")]
        managed_claude_terminal: false,
        compiler_digest: None,
    };
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManagedClaudeBinary {
    Relay,
    LoginHelp,
    LoginOpener,
}

#[derive(Clone, Copy)]
pub(crate) struct ClaudePreflightFiles<'a> {
    pub(crate) binary: &'a Path,
    pub(crate) loader: &'a Path,
    pub(crate) credential_read_denial: bool,
}

pub(crate) type CompilerInventoryEntry = (Vec<u8>, u32, Option<[u8; 32]>);

pub(crate) fn compiler_overlay_file_mode(host_mode: u32) -> u32 {
    // The host package is private. Guest executables must also be executable by
    // the unprivileged Assembly account, while the overlay stays read-only.
    if host_mode & 0o100 != 0 {
        0o100555
    } else {
        0o100444
    }
}

pub(crate) fn compiler_inventory_digest(mut entries: Vec<CompilerInventoryEntry>) -> [u8; 32] {
    entries.sort_unstable();
    let mut digest = Sha256::new();
    digest.update(b"AREA51 compiler overlay v1");
    for (name, mode, contents) in entries {
        digest.update((name.len() as u64).to_be_bytes());
        digest.update(name);
        digest.update(mode.to_be_bytes());
        if let Some(contents) = contents {
            digest.update(contents);
        }
    }
    digest.finalize().into()
}

type Ctx = u32;
type Status = i32;

struct GuestChannels {
    broker: Option<libc::c_int>,
    operator_terminal: Option<libc::c_int>,
    claude_callback_fd: Option<libc::c_int>,
    claude_disk_fd: Option<libc::c_int>,
    oci_probe_disk_fd: Option<libc::c_int>,
    oci_package_builder: bool,
}

pub fn run(
    library: &Path,
    socket: Option<&Path>,
    worker: Option<&Path>,
    files: GuestFiles<'_>,
) -> Result<()> {
    run_with_transport(library, socket, worker, files, None)
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn run_inherited_broker(
    library: &Path,
    worker: &Path,
    fd: libc::c_int,
    files: GuestFiles<'_>,
) -> Result<()> {
    run_with_transport(library, None, Some(worker), files, Some(fd))
}

fn run_with_transport(
    library: &Path,
    socket: Option<&Path>,
    worker: Option<&Path>,
    files: GuestFiles<'_>,
    broker_fd: Option<libc::c_int>,
) -> Result<()> {
    let worker = match worker {
        Some(path) => {
            let mut bytes = Vec::new();
            File::open(path)?
                .take(MAX_WORKER_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if !bytes.starts_with(b"\x7fELF") || bytes.len() as u64 > MAX_WORKER_BYTES {
                return Err("worker must be a bounded static Linux ELF binary".into());
            }
            bytes
        }
        // Preflight exercises the same configuration APIs without entering the VM.
        None => vec![0],
    };
    let mut overlay = Vec::new();
    if let Some(path) = files.compiler {
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err("compiler root must be a directory".into());
        }
        let mut budget = CompilerByteBudget::new();
        read_compiler(path, path, &mut overlay, &mut budget)?;
        if let Some(expected) = files.compiler_digest {
            let actual = compiler_inventory_digest(
                overlay
                    .iter()
                    .map(|entry| {
                        (
                            entry.name.to_bytes().to_vec(),
                            entry.mode,
                            entry
                                .bytes
                                .as_ref()
                                .map(|bytes| Sha256::digest(bytes).into()),
                        )
                    })
                    .collect(),
            );
            if actual != expected {
                return Err("Assembly compiler overlay differs from the approved inventory".into());
            }
        }
        // Overlay files support named lookup. rustc also needs directory
        // enumeration, so the guest builds its own index of library links.
        let triple = format!("{}-unknown-linux-musl", std::env::consts::ARCH);
        let prefix = format!("compiler/lib/rustlib/{triple}/lib/");
        let mut index = Vec::new();
        for entry in overlay.iter().filter(|entry| entry.bytes.is_some()) {
            if let Some(path) = entry.name.to_bytes().strip_prefix(prefix.as_bytes()) {
                index.extend_from_slice(path);
                index.push(b'\n');
            }
        }
        if index.is_empty() || index.len() > 16 * 1024 {
            return Err("invalid assembly compiler library index".into());
        }
        overlay.push(OverlayEntry {
            name: CString::new("compiler/library-index")?,
            mode: 0o100444,
            bytes: Some(index),
        });
    }
    if let Some(path) = files.codex {
        overlay.extend(codex_payload(path)?);
    }
    if let Some(file) = files.imported_codex {
        check_imported_codex_file(file)?;
        overlay.extend(read_codex_payload(file)?);
    }
    if files.imported_claude_login_fixture && files.imported_claude.is_none() {
        return Err("Claude login fixture requires imported pinned descriptors".into());
    }
    if files.claude_disk.is_some() && files.attended_claude_org.is_none() {
        return Err("Claude disk is only available to the attended Contractor profile".into());
    }
    if files.claude_callback_fd.is_some() != files.attended_claude_org.is_some() {
        return Err("callback channel is exclusive to attended Claude login".into());
    }
    if files.attended_claude_org.is_some()
        && (files.operator_terminal.is_none()
            || files.imported_claude.is_none()
            || files.imported_claude_login_fixture)
    {
        return Err(
            "attended login requires only its pinned binary and a dedicated terminal".into(),
        );
    }
    if files.operator_terminal.is_some()
        && !files.imported_claude_login_fixture
        && files.attended_claude_org.is_none()
    {
        return Err(
            "separate terminal is only available to the isolated Claude login fixture".into(),
        );
    }
    if let Some((binary, loader)) = files.imported_claude {
        if !overlay.is_empty() || (broker_fd.is_none() && socket.is_none()) {
            return Err("imported Claude smoke requires an exclusive managed broker guest".into());
        }
        let [(binary_size, binary_hash), (loader_size, loader_hash)] = claude_preflight_pins();
        overlay.extend(claude_overlay(
            read_imported_claude(binary, binary_size, binary_hash)?,
            read_imported_claude(loader, loader_size, loader_hash)?,
            false,
        )?);
        if files.imported_claude_login_fixture {
            overlay.extend(claude_terminal_policy()?);
            overlay.extend(claude_login_opener(&worker)?);
        }
        if let Some(org) = files.attended_claude_org {
            overlay.extend(claude_policy_overlay(crate::poc::claude_login_settings(
                org,
            )?)?);
            overlay.extend(claude_login_opener(&worker)?);
        }
    }
    if let Some(files) = files.claude_preflight {
        if !overlay.is_empty() || broker_fd.is_some() || socket.is_none() {
            return Err("Claude preflight requires a separate standalone guest".into());
        }
        overlay.extend(claude_preflight_payload(files)?);
    }
    #[cfg(target_os = "linux")]
    if let Some((pins, fixture)) = files.managed_claude_binary {
        if !overlay.is_empty()
            || broker_fd.is_none()
            || socket.is_some()
            || pins.credential_read_denial
            || files.managed_claude_terminal
        {
            return Err("Claude binary fixture requires its own inherited broker guest".into());
        }
        overlay.extend(claude_preflight_payload(pins)?);
        if fixture != ManagedClaudeBinary::Relay {
            // The binary fixture already supplies the shared etc directory.
            overlay.extend(claude_terminal_policy()?);
        }
        if fixture == ManagedClaudeBinary::LoginOpener {
            // Use the exact bytes already staged as the worker init executable.
            // The inherited managed helper verifies the installation before load.
            overlay.extend(claude_login_opener(&worker)?);
        }
    }
    let expanded = !overlay.is_empty();
    if files.oci_package_builder
        && (!cfg!(all(target_os = "linux", target_arch = "x86_64"))
            || files.oci_probe_disk.is_none()
            || !files.oci_provisioned
            || expanded
            || broker_fd.is_none()
            || socket.is_some()
            || files.claude_disk.is_some()
            || files.operator_terminal.is_some()
            || files.claude_callback_fd.is_some())
    {
        return Err("package provisioning requires one exclusive managed raw disk copy".into());
    }
    let codex_oci = (files.codex.is_some() ^ files.imported_codex.is_some())
        && files.compiler.is_none()
        && files.imported_claude.is_none()
        && files.claude_preflight.is_none()
        && !files.oci_provisioned;
    #[cfg(target_os = "linux")]
    let codex_oci =
        codex_oci && files.managed_claude_binary.is_none() && !files.managed_claude_terminal;
    let claude_oci = files.oci_claude_fixture
        && files.oci_probe_disk.is_some()
        && files.imported_claude.is_some()
        && !files.imported_claude_login_fixture
        && !files.oci_provisioned
        && files.operator_terminal.is_none()
        && files.claude_callback_fd.is_none()
        && files.attended_claude_org.is_none()
        && files.claude_disk.is_none()
        && files.compiler.is_none()
        && files.codex.is_none()
        && files.imported_codex.is_none()
        && files.claude_preflight.is_none()
        && socket.is_none();
    #[cfg(target_os = "linux")]
    let claude_oci =
        claude_oci && files.managed_claude_binary.is_none() && !files.managed_claude_terminal;
    if files.oci_claude_fixture && !claude_oci {
        return Err("Claude OCI requires an isolated signed-out fixture".into());
    }
    // Only this distinct helper mode may combine the pinned RO OCI disk and
    // the CLI's private RW profile. The block devices are attached in that
    // order by role below: profile first, then read-only OCI.
    let retained_oci = files.retained_claude_oci
        && files.oci_probe_disk.is_some()
        && files.claude_disk.is_some()
        && files.imported_claude.is_some()
        && files.attended_claude_org.is_some()
        && files.operator_terminal.is_some()
        && files.claude_callback_fd.is_some()
        && files.compiler.is_none()
        && files.codex.is_none()
        && files.imported_codex.is_none()
        && files.claude_preflight.is_none()
        && !files.imported_claude_login_fixture
        && !files.oci_provisioned
        && !files.oci_package_builder
        && !files.oci_claude_fixture
        && broker_fd.is_some()
        && socket.is_none();
    #[cfg(target_os = "linux")]
    let retained_oci =
        retained_oci && files.managed_claude_binary.is_none() && !files.managed_claude_terminal;
    if files.retained_claude_oci && !retained_oci {
        return Err(
            "retained Claude OCI requires its paired profile and pinned read-only backing".into(),
        );
    }
    if let Some(disk) = files.oci_probe_disk {
        if broker_fd.is_none()
            || (expanded && !(codex_oci || claude_oci || retained_oci))
            || (files.claude_disk.is_some() && !retained_oci)
        {
            return Err("OCI backing requires the exclusive managed synthetic disk profile".into());
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            if (expanded && !(claude_oci || codex_oci || retained_oci))
                || socket.is_some()
                || ((claude_oci || codex_oci || retained_oci) && files.oci_catalog_pin.is_none())
            {
                return Err(
                    "Apple OCI qualification requires a standalone authenticated broker".into(),
                );
            }
            check_oci_disk(
                disk,
                if files.oci_provisioned {
                    OciDiskPin::apple_provisioner()?
                } else {
                    files
                        .oci_catalog_pin
                        .unwrap_or(OciDiskPin::apple_fixture()?)
                },
            )?;
        }
        #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
        {
            let _ = disk;
            if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                return Err("OCI backing is unavailable on this platform".into());
            }
        }
    }
    if files.oci_provisioned && files.oci_probe_disk.is_none() {
        return Err("expanded OCI provisioning requires its read-only backing disk".into());
    }
    #[cfg(target_os = "linux")]
    if files.managed_claude_terminal {
        if expanded || broker_fd.is_none() || socket.is_some() {
            return Err("Claude terminal fixture requires its own inherited broker guest".into());
        }
        overlay.push(OverlayEntry {
            name: c"etc".into(),
            mode: 0o040755,
            bytes: None,
        });
        overlay.extend(claude_terminal_policy()?);
    }
    let socket = socket
        .map(|path| CString::new(path.as_os_str().as_encoded_bytes()))
        .transpose()?;
    let firmware_name = if cfg!(target_os = "macos") {
        "libkrunfw.5.dylib"
    } else {
        "libkrunfw.so.5"
    };
    let firmware = library
        .parent()
        .ok_or("missing runtime directory")?
        .join(firmware_name);

    // SAFETY: The synthetic operator supplies trusted native libraries. Symbol types
    // mirror the pinned header. C strings and worker bytes remain live through start.
    unsafe {
        let firmware = Library::new(firmware)?;
        let _: libloading::Symbol<
            unsafe extern "C" fn(*mut u64, *mut u64, *mut usize) -> *mut c_char,
        > = firmware.get(b"krunfw_get_kernel")?;
        let lib = Library::new(library)?;
        if (socket.is_none() && broker_fd.is_none())
            || files.oci_probe_disk.is_some()
            || files.claude_disk.is_some()
        {
            // The pinned version can be built without the block feature.
            // Check it during bundle preflight and before creating a disk-backed VM.
            type AddDisk3 = unsafe extern "C" fn(
                Ctx,
                *const c_char,
                *const c_char,
                u32,
                bool,
                bool,
                u32,
            ) -> Status;
            let _ = lib.get::<AddDisk3>(b"krun_add_disk3").map_err(
                |_| "pinned libkrun does not export krun_add_disk3; build it with block support",
            )?;
        }
        let create = lib.get::<unsafe extern "C" fn() -> Status>(b"krun_create_ctx")?;
        let free = lib.get::<unsafe extern "C" fn(Ctx) -> Status>(b"krun_free_ctx")?;
        let start = lib.get::<unsafe extern "C" fn(Ctx) -> Status>(b"krun_start_enter")?;
        let ctx = check("krun_create_ctx", create())? as Ctx;
        if let Err(error) = configure(
            &lib,
            ctx,
            socket.as_ref(),
            &worker,
            &overlay,
            GuestChannels {
                broker: broker_fd,
                operator_terminal: files.operator_terminal,
                claude_callback_fd: files.claude_callback_fd,
                claude_disk_fd: files.claude_disk.map(std::os::fd::AsRawFd::as_raw_fd),
                oci_probe_disk_fd: files.oci_probe_disk.map(AsRawFd::as_raw_fd),
                oci_package_builder: files.oci_package_builder,
            },
            expanded || files.oci_provisioned,
        ) {
            check("krun_free_ctx", free(ctx))?;
            return Err(error);
        }

        if socket.is_none() && broker_fd.is_none() {
            check("krun_free_ctx", free(ctx))?;
            return Ok(());
        }
        // start_enter consumes the context, including when a boot error returns.
        check("krun_start_enter", start(ctx))?;
        Err("krun_start_enter returned without running the VM".into())
    }
}

fn codex_payload(path: &Path) -> Result<Vec<OverlayEntry>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no arguments and does not access Rust memory.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != uid
        || metadata.len() > MAX_CODEX_BYTES
    {
        return Err("Codex payload must be an owned, bounded regular file".into());
    }
    read_codex_payload(&file)
}

pub(crate) const CLAUDE_DISK_BYTES: u64 = 1024 * 1024;

pub(crate) fn check_claude_disk(file: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let info = file.metadata()?;
    // SAFETY: geteuid only queries the local helper identity.
    if !info.is_file()
        || info.len() != CLAUDE_DISK_BYTES
        || info.nlink() != 1
        || info.mode() & 0o777 != 0o600
        || info.uid() != unsafe { libc::geteuid() }
    {
        return Err("Claude profile disk is not a private, exact-sized regular file".into());
    }
    Ok(())
}

pub(crate) fn claude_disk_descriptor_path(fd: libc::c_int) -> String {
    if cfg!(target_os = "macos") {
        format!("/dev/fd/{fd}")
    } else {
        format!("/proc/self/fd/{fd}")
    }
}

// Only for the fixed feasibility image. Replace this fixture pin with a
// catalog-bound backing descriptor before admitting additional images.
pub(crate) const OCI_PROBE_DISK_SHA256: &str =
    "feaaa91010ec5c3ab1d8952cedeefa4be064ede40ddf42306a875082e61a4963";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct OciDiskPin {
    pub(crate) bytes: u64,
    pub(crate) sha256: [u8; 32],
}

impl OciDiskPin {
    pub(crate) fn parse(bytes: u64, sha256: &str) -> Result<Self> {
        const MIB: u64 = 1024 * 1024;
        if !(128 * MIB..=768 * MIB).contains(&bytes)
            || !bytes.is_multiple_of(MIB)
            || !crate::package_release::valid_digest(sha256)
        {
            return Err("invalid verified OCI backing disk size or digest".into());
        }
        let mut result = [0u8; 32];
        for (byte, pair) in result.iter_mut().zip(sha256.as_bytes().chunks_exact(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
        }
        Ok(Self {
            bytes,
            sha256: result,
        })
    }

    pub(crate) fn fixture() -> Result<Self> {
        Self::parse(160 * 1024 * 1024, OCI_PROBE_DISK_SHA256)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn apple_fixture() -> Result<Self> {
        // Qualification-only artifact. No catalog, user disk, or provider
        // authorization is implied by this hardware probe pin.
        Self::parse(
            175 * 1024 * 1024,
            "38578af4087e439e132ccc074f70c98f0cd108f7b85ad52c4048b25dfd73255a",
        )
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn apple_provisioner() -> Result<Self> {
        Self::parse(
            192 * 1024 * 1024,
            "f567f1fe0c7698c54c75088be42691d0aaf2ecff614d1379a14b248ef26488d3",
        )
    }
}

pub(crate) fn check_oci_disk(file: &File, pin: OciDiskPin) -> Result<()> {
    check_oci_disk_access(file, pin, false)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn check_package_disk_copy(file: &File, pin: OciDiskPin) -> Result<()> {
    check_oci_disk_access(file, pin, true)
}

fn check_oci_disk_access(file: &File, pin: OciDiskPin, package_copy: bool) -> Result<()> {
    let a = file.metadata()?;
    // SAFETY: both calls only inspect this handle and the helper identity.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || flags & libc::O_ACCMODE
            != if package_copy {
                libc::O_RDWR
            } else {
                libc::O_RDONLY
            }
        || !a.is_file()
        || a.uid() != unsafe { libc::geteuid() }
        || a.nlink() != 1
        || a.mode() & 0o7777 != if package_copy { 0o600 } else { 0o400 }
        || a.len() != pin.bytes
    {
        return Err(if package_copy {
            "package provisioning requires a private writable copy"
        } else {
            "OCI launch requires a private read-only backing disk"
        }
        .into());
    }
    let mut superblock_magic = [0; 2];
    file.read_exact_at(&mut superblock_magic, 1080)?;
    if superblock_magic != [0x53, 0xef] {
        return Err("OCI backing disk is not ext4".into());
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    for offset in (0..a.len()).step_by(buffer.len()) {
        file.read_exact_at(&mut buffer, offset)?;
        hash.update(buffer);
    }
    let b = file.metadata()?;
    if (
        a.len(),
        a.nlink(),
        a.mode(),
        a.mtime(),
        a.mtime_nsec(),
        a.ctime(),
        a.ctime_nsec(),
    ) != (
        b.len(),
        b.nlink(),
        b.mode(),
        b.mtime(),
        b.mtime_nsec(),
        b.ctime(),
        b.ctime_nsec(),
    ) || <[u8; 32]>::from(hash.finalize()) != pin.sha256
    {
        return Err("OCI backing disk differs from the verified digest".into());
    }
    Ok(())
}

pub(crate) fn check_imported_codex_file(file: &File) -> Result<()> {
    check_imported_payload_file(file, MAX_CODEX_BYTES)
}

pub(crate) fn check_imported_payload_file(file: &File, max_bytes: u64) -> Result<()> {
    let metadata = file.metadata()?;
    // SAFETY: both calls only inspect the current identity or this open descriptor.
    let uid = unsafe { libc::geteuid() };
    let access = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o400
        || metadata.len() == 0
        || metadata.len() > max_bytes
        || access < 0
        || access & libc::O_ACCMODE != libc::O_RDONLY
        || access & libc::O_NONBLOCK == 0
    {
        return Err(
            "imported Contractor payload requires a private read-only regular file descriptor"
                .into(),
        );
    }
    Ok(())
}

pub(crate) fn require_pinned_codex(digest: &[u8; 32]) -> Result<()> {
    let expected = if cfg!(target_arch = "x86_64") {
        "fd23df981d9e8453e0ce40dd40017ea0d171bc46d78e47dde3ce793ee31d9d63"
    } else {
        "873b852e63cd9f3b0fb7da3f7429c74ab5fd8a5b0fb84f8d227f517da031415a"
    };
    if crate::package_release::digest_hex(digest) != expected {
        return Err(format!(
            "Codex payload digest does not match the pinned {CODEX_VERSION} Linux musl release for {}",
            std::env::consts::ARCH,
        ).into());
    }
    Ok(())
}

fn read_codex_payload(file: &File) -> Result<Vec<OverlayEntry>> {
    let size = file.metadata()?.len();
    if size == 0 || size > MAX_CODEX_BYTES {
        return Err("Codex payload size is outside the guest limit".into());
    }
    let mut binary = vec![0; size as usize];
    file.read_exact_at(&mut binary, 0)?;
    if file.metadata()?.len() != size {
        return Err("Codex payload size changed during verification".into());
    }
    require_pinned_codex(&Sha256::digest(&binary).into())?;
    Ok(vec![
        OverlayEntry {
            name: CString::new("contractor")?,
            mode: 0o040755,
            bytes: None,
        },
        OverlayEntry {
            name: CString::new("contractor/codex")?,
            mode: 0o100555,
            bytes: Some(binary),
        },
        OverlayEntry {
            name: CString::new("etc")?,
            mode: 0o040755,
            bytes: None,
        },
        OverlayEntry {
            name: CString::new("etc/passwd")?,
            mode: 0o100444,
            bytes: Some(b"area51:x:1000:1000:AREA51:/dev/shm/area51-contractor:/bin/sh\n".to_vec()),
        },
    ])
}

pub(crate) fn claude_preflight_pins() -> [(u64, &'static str); 2] {
    #[cfg(target_arch = "x86_64")]
    let pins = [
        (
            386_855_640,
            "81f466623d672aed9504ad29b8bb2f240b24f3cc05c255054649250720a1900f",
        ),
        (
            666_216,
            "01e3b793ecda1146c4853dfa350e0515f2137f380fb9fa2370428f7bf9481148",
        ),
    ];
    #[cfg(target_arch = "aarch64")]
    let pins = [
        (
            373_170_864,
            "122dd3751257a9e769d8c08b19d16e45f3e86c43a09e18d7182fc01c81143246",
        ),
        (
            723_480,
            "652a04bcb0326733f762eca799887bbc9e070df0a0d6668238769f6dfcdc77c2",
        ),
    ];
    pins
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_managed_claude_binary_inputs(files: ClaudePreflightFiles<'_>) -> Result<()> {
    if files.credential_read_denial {
        return Err(
            "managed Claude binary fixtures cannot use the standalone credential overlay".into(),
        );
    }
    for (path, (size, expected)) in [files.binary, files.loader]
        .into_iter()
        .zip(claude_preflight_pins())
    {
        if !path.is_absolute() || path.canonicalize()? != path {
            return Err(
                "managed Claude binary fixtures need canonical nonsymlink input paths".into(),
            );
        }
        let mut file = open_claude_preflight_input(path, size)?.take(size + 1);
        let mut digest = Sha256::new();
        let mut bytes = [0; 16384];
        let mut total = 0;
        loop {
            let count = file.read(&mut bytes)?;
            if count == 0 {
                break;
            }
            digest.update(&bytes[..count]);
            total += count as u64;
        }
        require_claude_preflight_digest(total, size, digest.finalize().as_slice(), expected)?;
    }
    Ok(())
}

fn claude_preflight_payload(files: ClaudePreflightFiles<'_>) -> Result<Vec<OverlayEntry>> {
    let [(binary_size, binary_hash), (loader_size, loader_hash)] = claude_preflight_pins();
    let binary = read_claude_preflight_input(files.binary, binary_size, binary_hash)?;
    let loader = read_claude_preflight_input(files.loader, loader_size, loader_hash)?;
    claude_overlay(binary, loader, files.credential_read_denial)
}

fn read_imported_claude(file: &File, size: u64, expected: &str) -> Result<Vec<u8>> {
    check_imported_payload_file(file, size)?;
    if file.metadata()?.len() != size {
        return Err("imported Claude input has the wrong size".into());
    }
    let mut bytes = vec![0; size as usize];
    file.read_exact_at(&mut bytes, 0)?;
    require_claude_preflight_digest(
        file.metadata()?.len(),
        size,
        &Sha256::digest(&bytes),
        expected,
    )?;
    Ok(bytes)
}

fn claude_overlay(
    binary: Vec<u8>,
    loader: Vec<u8>,
    credential_read_denial: bool,
) -> Result<Vec<OverlayEntry>> {
    let arch = std::env::consts::ARCH;
    let mut overlay = vec![
        OverlayEntry {
            name: c"contractor".into(),
            mode: 0o040755,
            bytes: None,
        },
        OverlayEntry {
            name: c"lib".into(),
            mode: 0o040755,
            bytes: None,
        },
        OverlayEntry {
            name: c"etc".into(),
            mode: 0o040755,
            bytes: None,
        },
        OverlayEntry {
            name: c"contractor/claude".into(),
            mode: 0o100555,
            bytes: Some(binary),
        },
        OverlayEntry {
            name: CString::new(format!("lib/ld-musl-{arch}.so.1"))?,
            mode: 0o100555,
            bytes: Some(loader.clone()),
        },
        OverlayEntry {
            name: CString::new(format!("lib/libc.musl-{arch}.so.1"))?,
            mode: 0o100555,
            bytes: Some(loader),
        },
        OverlayEntry {
            name: c"etc/passwd".into(),
            mode: 0o100444,
            bytes: Some(b"area51:x:1000:1000:AREA51:/dev/shm/area51-claude:/bin/sh\n".to_vec()),
        },
    ];
    if credential_read_denial {
        overlay.extend([
            OverlayEntry {
                name: c"etc/claude-code".into(),
                mode: 0o040755,
                bytes: None,
            },
            OverlayEntry {
                name: CString::new(&area51::protocol::CLAUDE_MANAGED_SETTINGS[1..])?,
                mode: 0o100444,
                bytes: Some(area51::protocol::claude_fixture_read_policy().into_bytes()),
            },
        ]);
    }
    Ok(overlay)
}

fn claude_terminal_policy() -> Result<[OverlayEntry; 2]> {
    claude_policy_overlay(area51::protocol::CLAUDE_TERMINAL_POLICY.to_vec())
}

fn claude_policy_overlay(bytes: Vec<u8>) -> Result<[OverlayEntry; 2]> {
    Ok([
        OverlayEntry {
            name: c"etc/claude-code".into(),
            mode: 0o040755,
            bytes: None,
        },
        OverlayEntry {
            name: CString::new(&area51::protocol::CLAUDE_MANAGED_SETTINGS[1..])?,
            mode: 0o100444,
            bytes: Some(bytes),
        },
    ])
}

fn claude_login_opener(worker: &[u8]) -> Result<[OverlayEntry; 2]> {
    if !worker.starts_with(b"\x7fELF") || worker.len() as u64 > MAX_WORKER_BYTES {
        return Err("Claude opener fixture requires the pinned worker ELF".into());
    }
    Ok([
        OverlayEntry {
            name: c"login-probe".into(),
            mode: 0o040755,
            bytes: None,
        },
        OverlayEntry {
            name: c"login-probe/xdg-open".into(),
            mode: 0o100555,
            bytes: Some(worker.to_vec()),
        },
    ])
}

fn open_claude_preflight_input(path: &Path, size: u64) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid only reads the effective identity of this process.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != uid
        || metadata.len() != size
    {
        return Err(
            "Claude preflight input must be an owned regular file of the pinned size".into(),
        );
    }
    Ok(file)
}

fn require_claude_preflight_digest(
    actual_size: u64,
    expected_size: u64,
    digest: &[u8],
    sha256: &str,
) -> Result<()> {
    if actual_size != expected_size || crate::package_release::digest_hex(digest) != sha256 {
        return Err("Claude preflight input differs from its pinned SHA-256".into());
    }
    Ok(())
}

fn read_claude_preflight_input(path: &Path, size: u64, sha256: &str) -> Result<Vec<u8>> {
    let file = open_claude_preflight_input(path, size)?;
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(size + 1).read_to_end(&mut bytes)?;
    require_claude_preflight_digest(bytes.len() as u64, size, &Sha256::digest(&bytes), sha256)?;
    Ok(bytes)
}

struct OverlayEntry {
    name: CString,
    mode: u32,
    bytes: Option<Vec<u8>>,
}

fn read_compiler(
    root: &Path,
    directory: &Path,
    overlay: &mut Vec<OverlayEntry>,
    budget: &mut CompilerByteBudget,
) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if overlay.len() >= MAX_COMPILER_ENTRIES {
            return Err("compiler overlay exceeds its entry limit".into());
        }
        let path = entry.path();
        let relative = path.strip_prefix(root)?;
        let name = CString::new(relative.as_os_str().as_encoded_bytes())?;
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            overlay.push(OverlayEntry {
                name,
                mode: 0o040755,
                bytes: None,
            });
            read_compiler(root, &path, overlay, budget)?;
        } else if metadata.is_file() && metadata.nlink() == 1 {
            let mut bytes = Vec::new();
            use std::os::unix::fs::OpenOptionsExt;
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o7022 != 0 {
                return Err("compiler overlay file changed type or permissions".into());
            }
            let remaining = budget.remaining(relative);
            file.take(*remaining + 1).read_to_end(&mut bytes)?;
            *remaining = remaining
                .checked_sub(bytes.len() as u64)
                .ok_or("compiler overlay exceeds its byte limit")?;
            let mode = compiler_overlay_file_mode(metadata.mode());
            overlay.push(OverlayEntry {
                name,
                mode,
                bytes: Some(bytes),
            });
        } else {
            return Err("compiler overlay contains a link or special file".into());
        }
    }
    Ok(())
}

unsafe fn configure(
    lib: &Library,
    ctx: Ctx,
    socket: Option<&CString>,
    worker: &[u8],
    overlay: &[OverlayEntry],
    channels: GuestChannels,
    expanded: bool,
) -> Result<()> {
    type Char = *const c_char;
    type CharArray = *const Char;
    let broker_env = if channels.broker.is_some() {
        c"AREA51_BROKER=virtio".as_ptr()
    } else {
        ptr::null()
    };
    let package_env = if channels.oci_package_builder {
        c"AREA51_PACKAGE_BUILDER=1".as_ptr()
    } else {
        ptr::null()
    };
    let env = [c"HOME=/".as_ptr(), broker_env, package_env, ptr::null()];
    let argv = [ptr::null()];

    // SAFETY: the caller owns a live library and context. All non-null pointers
    // are backed by valid storage. Overlay bytes outlive the configured VM.
    unsafe {
        macro_rules! call {
            ($name:literal, ($($ty:ty),*) $(, $arg:expr)*) => {{
                let symbol = lib.get::<unsafe extern "C" fn(Ctx, $($ty),*) -> Status>(
                    concat!($name, "\0").as_bytes()
                ).map_err(|error| format!("pinned libkrun lacks {}: {error}", $name))?;
                check($name, symbol(ctx $(, $arg)*))?;
            }};
        }

        let init = lib.get::<unsafe extern "C" fn(*mut *const u8, *mut usize) -> Status>(
            b"krun_get_default_init",
        )?;
        let (mut init_bytes, mut init_len) = (ptr::null(), 0);
        check(
            "krun_get_default_init",
            init(&mut init_bytes, &mut init_len),
        )?;
        if init_bytes.is_null() || init_len == 0 {
            return Err("libkrun has no bundled init".into());
        }

        let memory = guest_memory_mib(expanded);
        call!("krun_set_vm_config", (u8, u32), CPUS, memory);
        // A null host path selects NullFs in v1.19.8. No directory is exported.
        let tag = c"/dev/root".as_ptr();
        call!(
            "krun_add_virtiofs4",
            (Char, Char, u64, bool, u32),
            tag,
            ptr::null(),
            0,
            true,
            0
        );
        for directory in [c"dev", c"proc", c"sys"] {
            call!(
                "krun_fs_add_overlay_dir",
                (Char, Char, u32),
                tag,
                directory.as_ptr(),
                0o040755
            );
        }
        if expanded {
            call!(
                "krun_fs_add_overlay_dir",
                (Char, Char, u32),
                tag,
                c"workspace".as_ptr(),
                0o040755
            );
        }
        for entry in overlay {
            if let Some(bytes) = &entry.bytes {
                call!(
                    "krun_fs_add_overlay_file",
                    (Char, Char, *const u8, usize, u32, bool),
                    tag,
                    entry.name.as_ptr(),
                    bytes.as_ptr(),
                    bytes.len(),
                    entry.mode,
                    false
                );
            } else {
                call!(
                    "krun_fs_add_overlay_dir",
                    (Char, Char, u32),
                    tag,
                    entry.name.as_ptr(),
                    entry.mode
                );
            }
        }
        call!(
            "krun_fs_add_overlay_file",
            (Char, Char, *const u8, usize, u32, bool),
            tag,
            c"worker".as_ptr(),
            worker.as_ptr(),
            worker.len(),
            0o100555,
            false
        );
        call!(
            "krun_set_exec",
            (Char, CharArray, CharArray),
            c"/worker".as_ptr(),
            argv.as_ptr(),
            env.as_ptr()
        );
        if let Some(fd) = channels.claude_disk_fd {
            let path = CString::new(claude_disk_descriptor_path(fd))?;
            // Raw only, no format detection, network, or host directory mount.
            call!(
                "krun_add_disk3",
                (Char, Char, u32, bool, bool, u32),
                c"area51-claude-profile".as_ptr(),
                path.as_ptr(),
                0u32,
                false,
                false,
                2u32
            );
        }
        if let Some(fd) = channels.oci_probe_disk_fd {
            let path = CString::new(claude_disk_descriptor_path(fd))?;
            call!(
                "krun_add_disk3",
                (Char, Char, u32, bool, bool, u32),
                c"area51-oci-base".as_ptr(),
                path.as_ptr(),
                0u32,
                !channels.oci_package_builder,
                false,
                2u32
            );
        }
        call!("krun_disable_implicit_vsock", ());
        if let Some(fd) = channels.broker {
            let add = lib
                .get::<unsafe extern "C" fn(Ctx) -> Status>(b"krun_add_virtio_console_multiport")?;
            let console = check("krun_add_virtio_console_multiport", add(ctx))? as u32;
            call!(
                "krun_add_console_port_inout",
                (u32, Char, libc::c_int, libc::c_int),
                console,
                c"area51-broker".as_ptr(),
                fd,
                fd
            );
        } else {
            call!("krun_add_vsock", (u32), 0);
            let socket = socket.map_or(c"/dev/null".as_ptr(), |path| path.as_ptr());
            call!(
                "krun_add_vsock_port2",
                (u32, Char, bool),
                BROKER_PORT,
                socket,
                false
            );
        }
        for (name, fd) in [
            (c"area51-operator", channels.operator_terminal),
            (c"area51-callback", channels.claude_callback_fd),
        ] {
            let Some(fd) = fd else { continue };
            let add = lib
                .get::<unsafe extern "C" fn(Ctx) -> Status>(b"krun_add_virtio_console_multiport")?;
            let console = check("krun_add_virtio_console_multiport", add(ctx))? as u32;
            call!(
                "krun_add_console_port_inout",
                (u32, Char, libc::c_int, libc::c_int),
                console,
                name.as_ptr(),
                fd,
                fd
            );
        }
        // Discard the stock init console. Only the dedicated port reaches the terminal.
        call!("krun_set_console_output", (Char), c"/dev/null".as_ptr());
    }
    Ok(())
}

fn check(operation: &str, value: Status) -> Result<Status> {
    if value < 0 {
        return Err(format!("{operation}: {}", io::Error::from_raw_os_error(-value)).into());
    }
    Ok(value)
}

#[cfg(test)]
mod claude_preflight_tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_claude_login_help_overlay_has_only_the_static_readonly_policy() -> Result<()> {
        let [directory, policy] = claude_terminal_policy()?;
        assert_eq!(directory.name.as_c_str(), c"etc/claude-code");
        assert_eq!(directory.mode, 0o040755);
        assert!(directory.bytes.is_none());
        assert_eq!(
            policy.name.to_bytes(),
            &area51::protocol::CLAUDE_MANAGED_SETTINGS.as_bytes()[1..]
        );
        assert_eq!(policy.mode, 0o100444);
        assert_eq!(
            policy.bytes.as_deref(),
            Some(area51::protocol::CLAUDE_TERMINAL_POLICY)
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_claude_login_opener_overlay_uses_only_the_supplied_worker_image() -> Result<()> {
        let worker = b"\x7fELFtest worker image";
        let [directory, opener] = claude_login_opener(worker)?;
        assert_eq!(directory.name.as_c_str(), c"login-probe");
        assert_eq!(directory.mode, 0o040755);
        assert!(directory.bytes.is_none());
        assert_eq!(opener.name.as_c_str(), c"login-probe/xdg-open");
        assert_eq!(opener.mode, 0o100555);
        assert_eq!(opener.bytes.as_deref(), Some(worker.as_slice()));
        assert!(claude_login_opener(b"#!/bin/sh").is_err());
        assert!(claude_login_opener(&[0]).is_err());
        Ok(())
    }

    #[test]
    fn preflight_payload_requires_the_exact_hash_and_denies_links() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("binary");
        let alias = directory.path().join("alias");
        fs::write(&file, b"abc")?;
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(read_claude_preflight_input(&file, 3, digest)?, b"abc");
        assert!(read_claude_preflight_input(&file, 4, digest).is_err());
        fs::write(&file, b"bad")?;
        assert!(read_claude_preflight_input(&file, 3, digest).is_err());
        fs::write(&file, b"abc")?;
        std::os::unix::fs::symlink(&file, &alias)?;
        assert!(read_claude_preflight_input(&alias, 3, digest).is_err());
        fs::remove_file(&alias)?;
        fs::hard_link(&file, &alias)?;
        assert!(read_claude_preflight_input(&file, 3, digest).is_err());
        Ok(())
    }
}
