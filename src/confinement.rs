//! Host-side confinement probes for the synthetic native VMM profile.

use std::{
    fs::{File, OpenOptions},
    io,
    os::fd::{FromRawFd, RawFd},
    path::Path,
    process::Command,
};

use crate::{Result, host, krun};

mod network;
pub(crate) use network::HostNetworkCanaries;
mod process;
pub(crate) use process::{ProcessCanary, run_process_canary};
mod shared_memory;
pub(crate) use shared_memory::Canary as SharedMemoryCanary;
mod system_v;
pub(crate) use system_v::Canary as SystemVCanary;

#[cfg(target_os = "linux")]
pub(crate) fn check_kernel_enforcement() -> Result<()> {
    linux::abi()?;
    linux::check_seccomp_actions()
}

pub fn capability() -> Result<()> {
    #[cfg(target_os = "linux")]
    println!(
        "Linux Landlock ABI {} available for the synthetic VMM probe.",
        linux::abi()?
    );
    #[cfg(target_os = "macos")]
    {
        macos_probe_available()?;
        println!(
            "macOS sandbox-exec available for synthetic testing (deprecated). Supported App Sandbox confinement is unqualified."
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_probe_available() -> Result<()> {
    if !Path::new("/usr/bin/sandbox-exec").is_file() {
        return Err("macOS synthetic sandbox-exec probe is unavailable".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn command(executable: &Path, _protected: &Path) -> Result<Command> {
    linux::abi()?;
    Ok(Command::new(executable))
}

#[cfg(target_os = "macos")]
pub(crate) fn command(executable: &Path, protected: &Path) -> Result<Command> {
    use std::ffi::OsString;

    macos_probe_available()?;
    // This experimental policy protects the declared Director-only subtree.
    // The path is passed as data so it cannot alter the policy.
    const PROFILE: &str = r#"
(version 1)
(allow default)
(deny file-read* file-write* (subpath (param "PROTECTED")))
"#;
    let mut command = Command::new("/usr/bin/sandbox-exec");
    let mut parameter = OsString::from("PROTECTED=");
    parameter.push(protected);
    command
        .args(["-p", PROFILE])
        .arg("-D")
        .arg(parameter)
        .arg(executable);
    Ok(command)
}

pub(crate) fn run_helper(
    library: &Path,
    socket: &Path,
    worker: &Path,
    canary: &Path,
    app_sandbox: bool,
) -> Result<()> {
    host::close_inherited_fds()?;
    run_after_descriptor_cleanup(library, socket, worker, canary, app_sandbox, None)
}

pub(crate) fn run_managed_helper(
    lease: std::os::fd::RawFd,
    generation: crate::package_release::GenerationDescriptor,
    library: &Path,
    socket: &Path,
    worker: &Path,
    [
        endpoints,
        abstract_name,
        process_canary,
        shared_memory_canary,
        system_v_canary,
    ]: [&std::ffi::OsStr; 5],
    arguments: &[std::ffi::OsString],
) -> Result<()> {
    let ManagedHelperArgs {
        mut files,
        credential,
        codex_fd,
        claude_fds,
        claude_disk_fd,
        oci_probe_disk_fd,
    } = managed_helper_args(arguments)?;
    if lease == generation.fd {
        return Err("scratch and installed generation descriptors must be distinct".into());
    }
    let target = process::Target::inherited(process_canary, lease)?;
    let _lease = crate::scratch::inherited_lease(lease, socket)?;
    let _generation = crate::package_release::inherited_generation(generation)?;
    let mut keep = vec![lease, generation.fd];
    let codex = if let Some(fd) = codex_fd {
        let file = claim_imported_fd(fd, &mut keep)?;
        krun::check_imported_codex_file(&file)?;
        Some(file)
    } else {
        None
    };
    let claude = if let Some([binary, loader]) = claude_fds {
        let binary = claim_imported_fd(binary, &mut keep)?;
        let loader = claim_imported_fd(loader, &mut keep)?;
        let [(binary_size, _), (loader_size, _)] = krun::claude_preflight_pins();
        krun::check_imported_payload_file(&binary, binary_size)?;
        krun::check_imported_payload_file(&loader, loader_size)?;
        Some((binary, loader))
    } else {
        None
    };
    let _operator_terminal = if let Some(fd) = files.operator_terminal {
        let terminal = claim_imported_fd(fd, &mut keep)?;
        // SAFETY: the File owns this inherited descriptor.
        if unsafe { libc::isatty(fd) } != 1 {
            return Err("Claude operator descriptor must be a TTY".into());
        }
        Some(terminal)
    } else {
        None
    };
    let _callback = if let Some(fd) = files.claude_callback_fd {
        let file = claim_imported_fd(fd, &mut keep)?;
        let socket = std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from(file));
        socket.peer_addr()?;
        Some(socket)
    } else {
        None
    };
    let disk = if let Some(fd) = claude_disk_fd {
        let file = claim_imported_fd(fd, &mut keep)?;
        krun::check_claude_disk(&file)?;
        Some(file)
    } else {
        None
    };
    files.claude_disk = disk.as_ref();
    let oci_disk = if let Some((fd, pin)) = oci_probe_disk_fd {
        let file = claim_imported_fd(fd, &mut keep)?;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if files.oci_package_builder {
            krun::check_package_disk_copy(&file, pin)?;
        } else {
            krun::check_oci_disk(&file, pin)?;
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        krun::check_oci_disk(&file, pin)?;
        Some(file)
    } else {
        None
    };
    files.oci_probe_disk = oci_disk.as_ref();
    if let (Some(profile), Some(oci)) = (&disk, &oci_disk) {
        use std::os::unix::fs::MetadataExt as _;
        let profile = profile.metadata()?;
        let oci = oci.metadata()?;
        if (profile.dev(), profile.ino()) == (oci.dev(), oci.ino()) {
            return Err("Claude profile and OCI backing cannot alias".into());
        }
    }
    host::close_inherited_fds_except(&keep)?;
    files.imported_codex = codex.as_ref();
    files.imported_claude = claude.as_ref().map(|(binary, loader)| (binary, loader));
    target.require_extra_closed()?;
    #[cfg(target_os = "linux")]
    if files.managed_claude_binary.is_some() || files.managed_claude_terminal {
        // Recheck the synthetic installation in the helper itself. The inherited
        // generation descriptor pins the exact activated files through launch.
        let runtime = library
            .parent()
            .ok_or("missing managed runtime directory")?;
        crate::conformance::verify_managed_installation(runtime, worker)?;
    }
    eprintln!("Managed VMM closed its extra inherited descriptor.");
    run_after_descriptor_cleanup(
        library,
        socket,
        worker,
        &socket.with_file_name("host-canary"),
        cfg!(target_os = "macos"),
        Some(ManagedChecks {
            endpoints,
            abstract_name,
            target,
            shared_memory_canary,
            system_v_canary,
            credential,
            files,
        }),
    )
}

fn claim_imported_fd(fd: RawFd, keep: &mut Vec<RawFd>) -> Result<File> {
    if fd < 3 || keep.contains(&fd) {
        return Err("imported Contractor descriptor overlaps another retained descriptor".into());
    }
    // SAFETY: this helper owns the expressly inherited descriptor, after
    // checking it is open and disjoint from stdio and other retained descriptors.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    keep.push(fd);
    Ok(unsafe { File::from_raw_fd(fd) })
}

struct ManagedHelperArgs<'a> {
    files: krun::GuestFiles<'a>,
    credential: Option<(&'a Path, &'a str)>,
    codex_fd: Option<RawFd>,
    claude_fds: Option<[RawFd; 2]>,
    claude_disk_fd: Option<RawFd>,
    oci_probe_disk_fd: Option<(RawFd, krun::OciDiskPin)>,
}

fn managed_helper_args(arguments: &[std::ffi::OsString]) -> Result<ManagedHelperArgs<'_>> {
    let (credential, overlay) = match arguments {
        [path, locator, rest @ ..]
            if Path::new(path).is_absolute() && !locator.as_encoded_bytes().starts_with(b"-") =>
        {
            let locator = locator
                .to_str()
                .ok_or("invalid synthetic credential identity")?;
            (Some((Path::new(path), locator)), rest)
        }
        _ => (None, arguments),
    };
    let parse_fd = |descriptor: &std::ffi::OsStr| {
        descriptor
            .to_str()
            .and_then(|value| value.parse::<RawFd>().ok())
            .filter(|fd| *fd >= 3)
            .ok_or("invalid imported Contractor descriptor")
    };
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    if let [
        oci,
        backing,
        bytes,
        hash,
        flag,
        binary,
        loader,
        terminal,
        callback,
        org,
        profile,
    ] = overlay
        && oci
            == if cfg!(target_os = "macos") {
                "--oci-apple-reviewed-fd"
            } else {
                "--oci-probe-disk-fd"
            }
        && flag == "--attended-claude-oci-fds"
        && credential.is_none()
    {
        let [backing, binary, loader, terminal, callback, profile] = [
            parse_fd(backing)?,
            parse_fd(binary)?,
            parse_fd(loader)?,
            parse_fd(terminal)?,
            parse_fd(callback)?,
            parse_fd(profile)?,
        ];
        let mut distinct = [backing, binary, loader, terminal, callback, profile];
        distinct.sort_unstable();
        if distinct.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("retained Claude OCI requires distinct inherited descriptors".into());
        }
        let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
        crate::poc::claude_login_settings(org)?;
        if org == area51::protocol::CLAUDE_TERMINAL_ORG {
            return Err("reserved synthetic organization cannot use retained Claude OCI".into());
        }
        let pin = krun::OciDiskPin::parse(
            bytes.to_str().ok_or("invalid reviewed OCI size")?.parse()?,
            hash.to_str().ok_or("invalid reviewed OCI digest")?,
        )?;
        return Ok(ManagedHelperArgs {
            files: krun::GuestFiles {
                retained_claude_oci: true,
                attended_claude_org: Some(org),
                operator_terminal: Some(terminal),
                claude_callback_fd: Some(callback),
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                oci_catalog_pin: Some(pin),
                ..krun::GuestFiles::EMPTY
            },
            credential: None,
            codex_fd: None,
            claude_fds: Some([binary, loader]),
            claude_disk_fd: Some(profile),
            oci_probe_disk_fd: Some((backing, pin)),
        });
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if let [flag, descriptor] = overlay
        && (flag == "--oci-apple-fixture-fd" || flag == "--oci-apple-provisioner-fd")
        && credential.is_none()
    {
        return Ok(ManagedHelperArgs {
            files: krun::GuestFiles {
                oci_provisioned: flag == "--oci-apple-provisioner-fd",
                ..krun::GuestFiles::EMPTY
            },
            credential: None,
            codex_fd: None,
            claude_fds: None,
            claude_disk_fd: None,
            oci_probe_disk_fd: Some((
                parse_fd(descriptor)?,
                if flag == "--oci-apple-provisioner-fd" {
                    krun::OciDiskPin::apple_provisioner()?
                } else {
                    krun::OciDiskPin::apple_fixture()?
                },
            )),
        });
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if let [flag, descriptor, bytes, digest] = overlay
        && flag == "--oci-apple-reviewed-fd"
        && credential.is_none()
    {
        let pin = krun::OciDiskPin::parse(
            bytes
                .to_str()
                .ok_or("invalid reviewed Apple OCI size")?
                .parse()?,
            digest.to_str().ok_or("invalid reviewed Apple OCI digest")?,
        )?;
        return Ok(ManagedHelperArgs {
            files: krun::GuestFiles {
                oci_catalog_pin: Some(pin),
                ..krun::GuestFiles::EMPTY
            },
            credential: None,
            codex_fd: None,
            claude_fds: None,
            claude_disk_fd: None,
            oci_probe_disk_fd: Some((parse_fd(descriptor)?, pin)),
        });
    }
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    if let [oci, disk, size, digest, flag, binary, loader] = overlay
        && oci
            == if cfg!(target_os = "macos") {
                "--oci-apple-reviewed-fd"
            } else {
                "--oci-probe-disk-fd"
            }
        && flag == "--oci-claude-fixture-fds"
        && credential.is_none()
    {
        let (disk, binary, loader) = (parse_fd(disk)?, parse_fd(binary)?, parse_fd(loader)?);
        if disk == binary || disk == loader || binary == loader {
            return Err("Claude OCI fixture requires three distinct descriptors".into());
        }
        let pin = krun::OciDiskPin::parse(
            size.to_str().ok_or("invalid OCI size")?.parse()?,
            digest.to_str().ok_or("invalid OCI digest")?,
        )?;
        return Ok(ManagedHelperArgs {
            files: krun::GuestFiles {
                oci_claude_fixture: true,
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                oci_catalog_pin: Some(pin),
                ..krun::GuestFiles::EMPTY
            },
            credential: None,
            codex_fd: None,
            claude_fds: Some([binary, loader]),
            claude_disk_fd: None,
            oci_probe_disk_fd: Some((disk, pin)),
        });
    }
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    if let [oci, descriptor, size, digest, flag, operand] = overlay
        && oci
            == if cfg!(target_os = "macos") {
                "--oci-apple-reviewed-fd"
            } else {
                "--oci-probe-disk-fd"
            }
        && credential.is_none()
        && (flag == "--codex" || flag == "--imported-codex-fd")
    {
        let disk = parse_fd(descriptor)?;
        let (path, codex_fd) = if flag == "--codex" {
            if !Path::new(operand).is_absolute() {
                return Err("Codex OCI payload requires an absolute installed path".into());
            }
            (Some(Path::new(operand)), None)
        } else {
            let fd = parse_fd(operand)?;
            if fd == disk {
                return Err("Codex and OCI require distinct descriptors".into());
            }
            (None, Some(fd))
        };
        let pin = krun::OciDiskPin::parse(
            size.to_str().ok_or("invalid OCI size")?.parse()?,
            digest.to_str().ok_or("invalid OCI digest")?,
        )?;
        return Ok(ManagedHelperArgs {
            files: krun::GuestFiles {
                codex: path,
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                oci_catalog_pin: Some(pin),
                ..krun::GuestFiles::EMPTY
            },
            credential: None,
            codex_fd,
            claude_fds: None,
            claude_disk_fd: None,
            oci_probe_disk_fd: Some((disk, pin)),
        });
    }
    if let [flag, descriptor] = overlay
        && flag == "--imported-codex-fd"
    {
        return Ok(ManagedHelperArgs {
            files: krun::GuestFiles::EMPTY,
            credential,
            codex_fd: Some(parse_fd(descriptor)?),
            claude_fds: None,
            claude_disk_fd: None,
            oci_probe_disk_fd: None,
        });
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let [flag, descriptor, size, digest] = overlay
        && (flag == "--oci-probe-disk-fd"
            || flag == "--oci-provision-disk-fd"
            || flag == "--oci-package-copy-fd")
        && credential.is_none()
    {
        return Ok(ManagedHelperArgs {
            files: krun::GuestFiles {
                oci_provisioned: flag != "--oci-probe-disk-fd",
                oci_package_builder: flag == "--oci-package-copy-fd",
                ..krun::GuestFiles::EMPTY
            },
            credential: None,
            codex_fd: None,
            claude_fds: None,
            claude_disk_fd: None,
            oci_probe_disk_fd: Some((
                parse_fd(descriptor)?,
                krun::OciDiskPin::parse(
                    size.to_str()
                        .ok_or("invalid OCI backing disk size")?
                        .parse()?,
                    digest.to_str().ok_or("invalid OCI backing disk digest")?,
                )?,
            )),
        });
    }
    if let [flag, binary, loader, tail @ ..] = overlay
        && matches!(
            flag.to_str(),
            Some(
                "--imported-claude-fds"
                    | "--synthetic-claude-login-fds"
                    | "--synthetic-claude-terminal-fds"
                    | "--attended-claude-login-fds"
            )
        )
        && credential.is_none()
    {
        let fds = [parse_fd(binary)?, parse_fd(loader)?];
        if fds[0] == fds[1] {
            return Err("Claude binary and loader descriptors must be distinct".into());
        }
        let (operator_terminal, claude_callback_fd, claude_disk_fd, attended_claude_org) =
            match (flag.to_str(), tail) {
                (Some("--synthetic-claude-terminal-fds"), [terminal]) => {
                    let terminal = parse_fd(terminal)?;
                    if fds.contains(&terminal) {
                        return Err(
                            "Claude operator descriptor overlaps a Contractor payload".into()
                        );
                    }
                    (Some(terminal), None, None, None)
                }
                (Some("--attended-claude-login-fds"), [terminal, callback, org, disk @ ..])
                    if disk.len() <= 1 =>
                {
                    let terminal = parse_fd(terminal)?;
                    if fds.contains(&terminal) {
                        return Err(
                            "Claude operator descriptor overlaps a Contractor payload".into()
                        );
                    }
                    let callback = parse_fd(callback)?;
                    if fds.contains(&callback) || callback == terminal {
                        return Err("Claude callback descriptor must be distinct".into());
                    }
                    let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
                    crate::poc::claude_login_settings(org)?;
                    let disk = disk.first().map(|fd| parse_fd(fd)).transpose()?;
                    if disk.is_some_and(|fd| fd == terminal || fd == callback || fds.contains(&fd))
                    {
                        return Err("Claude disk descriptor must be distinct".into());
                    }
                    (Some(terminal), Some(callback), disk, Some(org))
                }
                (Some("--imported-claude-fds" | "--synthetic-claude-login-fds"), []) => {
                    (None, None, None, None)
                }
                _ => return Err("invalid synthetic Claude terminal descriptors".into()),
            };
        return Ok(ManagedHelperArgs {
            files: krun::GuestFiles {
                imported_claude_login_fixture: matches!(
                    flag.to_str(),
                    Some("--synthetic-claude-login-fds" | "--synthetic-claude-terminal-fds")
                ),
                operator_terminal,
                claude_callback_fd,
                attended_claude_org,
                ..krun::GuestFiles::EMPTY
            },
            credential: None,
            codex_fd: None,
            claude_fds: Some(fds),
            claude_disk_fd,
            oci_probe_disk_fd: None,
        });
    }
    let files = match overlay {
        [] => krun::GuestFiles::EMPTY,
        [flag, path] if flag == "--codex" && Path::new(path).is_absolute() => krun::GuestFiles {
            codex: Some(Path::new(path)),
            ..krun::GuestFiles::EMPTY
        },
        [flag, path, encoded] if flag == "--compiler" && Path::new(path).is_absolute() => {
            let encoded = encoded.as_encoded_bytes();
            if encoded.len() != 64 || !encoded.iter().all(u8::is_ascii_hexdigit) {
                return Err("invalid approved compiler inventory digest".into());
            }
            let mut digest = [0; 32];
            for (byte, pair) in digest.iter_mut().zip(encoded.chunks_exact(2)) {
                *byte = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
            }
            krun::GuestFiles {
                compiler: Some(Path::new(path)),
                compiler_digest: Some(digest),
                ..krun::GuestFiles::EMPTY
            }
        }
        #[cfg(target_os = "linux")]
        [flag, binary, loader]
            if credential.is_none()
                && Path::new(binary).is_absolute()
                && Path::new(loader).is_absolute() =>
        {
            let fixture = match flag.as_encoded_bytes() {
                b"--synthetic-claude-relay" => krun::ManagedClaudeBinary::Relay,
                b"--synthetic-claude-login-help" => krun::ManagedClaudeBinary::LoginHelp,
                b"--synthetic-claude-login-opener" => krun::ManagedClaudeBinary::LoginOpener,
                _ => return Err("invalid managed overlay arguments".into()),
            };
            let pins = krun::ClaudePreflightFiles {
                binary: Path::new(binary),
                loader: Path::new(loader),
                credential_read_denial: false,
            };
            krun::GuestFiles {
                managed_claude_binary: Some((pins, fixture)),
                ..krun::GuestFiles::EMPTY
            }
        }
        #[cfg(target_os = "linux")]
        [flag] if flag == "--synthetic-claude-terminal" && credential.is_none() => {
            krun::GuestFiles {
                managed_claude_terminal: true,
                ..krun::GuestFiles::EMPTY
            }
        }
        _ => return Err("invalid managed overlay or synthetic credential probe arguments".into()),
    };
    Ok(ManagedHelperArgs {
        files,
        credential,
        codex_fd: None,
        claude_fds: None,
        claude_disk_fd: None,
        oci_probe_disk_fd: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn arguments(parts: &[&str]) -> Vec<OsString> {
        parts.iter().map(OsString::from).collect()
    }

    #[test]
    fn managed_credential_probe_combines_only_with_one_pinned_overlay() -> Result<()> {
        let path = "/tmp/a51-keyring.synthetic/bus";
        let locator = "fixture-canary-00000000000000000000000000000001";
        let codex = "/installed/codex-0.173.0";
        let compiler = "/installed/compiler-1.96.0";
        let digest = "13".repeat(32);

        let plain = arguments(&[path, locator]);
        let parsed = managed_helper_args(&plain)?;
        assert_eq!(parsed.credential, Some((Path::new(path), locator)));
        assert_eq!((parsed.files.codex, parsed.files.compiler), (None, None));

        let codex_only = arguments(&["--codex", codex]);
        let parsed = managed_helper_args(&codex_only)?;
        assert_eq!(parsed.credential, None);
        assert_eq!(parsed.files.codex, Some(Path::new(codex)));

        let codex_probe = arguments(&[path, locator, "--codex", codex]);
        let parsed = managed_helper_args(&codex_probe)?;
        assert_eq!(parsed.credential, Some((Path::new(path), locator)));
        assert_eq!(parsed.files.codex, Some(Path::new(codex)));
        assert_eq!(parsed.files.compiler, None);

        let imported = arguments(&["--imported-codex-fd", "8"]);
        let parsed = managed_helper_args(&imported)?;
        assert_eq!(parsed.codex_fd, Some(8));
        assert_eq!(parsed.files.codex, None);
        let claude = arguments(&["--imported-claude-fds", "8", "9"]);
        let parsed = managed_helper_args(&claude)?;
        assert_eq!(parsed.claude_fds, Some([8, 9]));
        assert_eq!(parsed.codex_fd, None);
        assert!(parsed.credential.is_none());
        assert!(!parsed.files.imported_claude_login_fixture);
        let login_fixture = arguments(&["--synthetic-claude-login-fds", "8", "9"]);
        let parsed = managed_helper_args(&login_fixture)?;
        assert_eq!(parsed.claude_fds, Some([8, 9]));
        assert!(parsed.credential.is_none());
        assert!(parsed.files.imported_claude_login_fixture);
        let terminal_fixture = arguments(&["--synthetic-claude-terminal-fds", "8", "9", "10"]);
        let parsed = managed_helper_args(&terminal_fixture)?;
        assert!(parsed.files.imported_claude_login_fixture);
        assert_eq!(parsed.files.operator_terminal, Some(10));

        let compiler_probe = arguments(&[path, locator, "--compiler", compiler, &digest]);
        let parsed = managed_helper_args(&compiler_probe)?;
        assert_eq!(parsed.credential, Some((Path::new(path), locator)));
        assert_eq!(parsed.files.compiler, Some(Path::new(compiler)));
        assert_eq!(parsed.files.compiler_digest, Some([0x13; 32]));
        assert_eq!(parsed.files.codex, None);

        for malformed in [
            arguments(&["--codex", "--compiler"]),
            arguments(&[path, "--codex"]),
            arguments(&[path, locator, "--codex", codex, "--codex", codex]),
            arguments(&["--imported-codex-fd", "0"]),
            arguments(&["--imported-codex-fd", "8", "--codex", codex]),
            arguments(&["--imported-claude-fds", "8", "8"]),
            arguments(&["--imported-claude-fds", "0", "8"]),
            arguments(&[path, locator, "--imported-claude-fds", "8", "9"]),
            arguments(&[path, locator, "--synthetic-claude-login-fds", "8", "9"]),
            arguments(&["--synthetic-claude-login-fds", "8", "8"]),
            arguments(&["--synthetic-claude-login-fds", "8", "9", "--codex", codex]),
            arguments(&["--synthetic-claude-terminal-fds", "8", "9", "9"]),
            arguments(&["--synthetic-claude-terminal-fds", "8", "9", "0"]),
            arguments(&["--imported-claude-fds", "8", "9", "10"]),
            arguments(&[
                path,
                locator,
                "--synthetic-claude-terminal-fds",
                "8",
                "9",
                "10",
            ]),
            arguments(&[path, locator, path, locator]),
            arguments(&[path, locator, "--compiler", compiler, "wrong digest"]),
            arguments(&["--compiler", compiler, &digest, path, locator]),
        ] {
            assert!(managed_helper_args(&malformed).is_err(), "{malformed:?}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_claude_relay_fixture_cannot_combine_with_other_overlays_or_credentials() -> Result<()>
    {
        let flag = "--synthetic-claude-relay";
        let binary = "/synthetic/claude";
        let loader = "/synthetic/loader";
        let valid = arguments(&[flag, binary, loader]);
        let parsed = managed_helper_args(&valid)?;
        let (files, fixture) = parsed
            .files
            .managed_claude_binary
            .ok_or("missing Claude relay fixture")?;
        assert!(fixture == krun::ManagedClaudeBinary::Relay);
        assert_eq!(files.binary, Path::new(binary));
        assert_eq!(files.loader, Path::new(loader));
        assert!(!files.credential_read_denial);
        assert!(parsed.files.claude_preflight.is_none() && parsed.credential.is_none());
        for invalid in [
            arguments(&[flag, "relative", loader]),
            arguments(&[flag, binary]),
            arguments(&["/synthetic/bus", "locator", flag, binary, loader]),
            arguments(&[flag, binary, loader, "--codex", "/synthetic/codex"]),
            arguments(&["--claude", binary, loader]),
        ] {
            assert!(managed_helper_args(&invalid).is_err(), "{invalid:?}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_claude_terminal_fixture_accepts_only_the_exact_uncombined_flag() -> Result<()> {
        let flag = "--synthetic-claude-terminal";
        let valid = arguments(&[flag]);
        let parsed = managed_helper_args(&valid)?;
        assert!(parsed.files.managed_claude_terminal);
        assert!(parsed.files.managed_claude_binary.is_none() && parsed.credential.is_none());
        for invalid in [
            arguments(&[flag, "/synthetic/policy.json"]),
            arguments(&["/synthetic/bus", "locator", flag]),
            arguments(&[flag, "--codex", "/synthetic/codex"]),
            arguments(&[flag, "--compiler", "/synthetic/compiler", &"13".repeat(32)]),
            arguments(&[
                flag,
                "--synthetic-claude-relay",
                "/synthetic/claude",
                "/synthetic/loader",
            ]),
        ] {
            assert!(managed_helper_args(&invalid).is_err(), "{invalid:?}");
        }
        Ok(())
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    #[test]
    fn managed_claude_oci_never_admits_account_or_overlapping_descriptors() -> Result<()> {
        let root = if cfg!(target_os = "macos") {
            "--oci-apple-reviewed-fd"
        } else {
            "--oci-probe-disk-fd"
        };
        let hash = "ab".repeat(32);
        let overlay = [
            root,
            "8",
            "167772160",
            &hash,
            "--oci-claude-fixture-fds",
            "9",
            "10",
        ];
        let overlay_args = arguments(&overlay);
        let accepted = managed_helper_args(&overlay_args)?;
        assert_eq!(accepted.claude_fds, Some([9, 10]));
        assert!(accepted.files.oci_claude_fixture && !accepted.files.oci_provisioned);
        assert!(accepted.credential.is_none() && accepted.claude_disk_fd.is_none());
        for (index, changed) in [
            (0, "--oci-apple-provisioner-fd"),
            (4, "--imported-claude-fds"),
            (4, "--attended-claude-login-fds"),
            (5, "8"),
            (6, "9"),
            (6, "2"),
        ] {
            let mut forged = overlay;
            forged[index] = changed;
            assert!(managed_helper_args(&arguments(&forged)).is_err());
        }
        let mut combined = arguments(&["/synthetic/credential-bus", "locator"]);
        combined.extend(arguments(&overlay));
        assert!(managed_helper_args(&combined).is_err());
        combined = arguments(&overlay);
        combined.extend(arguments(&["--attended-claude-login-fds", "11", "12"]));
        assert!(managed_helper_args(&combined).is_err());
        Ok(())
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    #[test]
    fn retained_claude_oci_admits_only_the_explicit_paired_descriptor_profile() -> Result<()> {
        let digest = "ab".repeat(32);
        let root = if cfg!(target_os = "macos") {
            "--oci-apple-reviewed-fd"
        } else {
            "--oci-probe-disk-fd"
        };
        let org = "4618b16c-47b0-4928-a323-f06bdfb074f5";
        let argv = [
            root,
            "8",
            "167772160",
            &digest,
            "--attended-claude-oci-fds",
            "9",
            "10",
            "11",
            "12",
            org,
            "13",
        ];
        let valid = arguments(&argv);
        let parsed = managed_helper_args(&valid)?;
        assert!(parsed.files.retained_claude_oci);
        assert!(!parsed.files.oci_claude_fixture && !parsed.files.oci_provisioned);
        assert_eq!(parsed.files.attended_claude_org, Some(org));
        assert_eq!(parsed.claude_fds, Some([9, 10]));
        assert_eq!(parsed.claude_disk_fd, Some(13));
        assert_eq!(parsed.oci_probe_disk_fd.map(|pair| pair.0), Some(8));
        for (index, replacement) in [
            (0, "--oci-package-copy-fd"),
            (4, "--attended-claude-login-fds"),
            (4, "--oci-claude-fixture-fds"),
            (10, "8"),
            (8, "11"),
            (7, "2"),
            (9, area51::protocol::CLAUDE_TERMINAL_ORG),
        ] {
            let mut changed = argv;
            changed[index] = replacement;
            assert!(managed_helper_args(&arguments(&changed)).is_err());
        }
        assert!(managed_helper_args(&valid[..valid.len() - 1]).is_err());
        let mut extra = arguments(&["/synthetic/credential-bus", "locator"]);
        extra.extend(valid);
        assert!(managed_helper_args(&extra).is_err());
        Ok(())
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    #[test]
    fn managed_codex_oci_requires_uncombined_read_only_backing() -> Result<()> {
        let digest = "ab".repeat(32);
        let flag = if cfg!(target_os = "macos") {
            "--oci-apple-reviewed-fd"
        } else {
            "--oci-probe-disk-fd"
        };
        let size = "167772160";
        let valid = arguments(&[flag, "8", size, &digest, "--codex", "/p/codex"]);
        let parsed = managed_helper_args(&valid)?;
        assert_eq!(parsed.files.codex, Some(Path::new("/p/codex")));
        assert_eq!(parsed.oci_probe_disk_fd.map(|(fd, _)| fd), Some(8));
        assert!(parsed.credential.is_none() && !parsed.files.oci_provisioned);
        let valid = arguments(&[flag, "8", size, &digest, "--imported-codex-fd", "9"]);
        assert_eq!(managed_helper_args(&valid)?.codex_fd, Some(9));
        for invalid in [
            arguments(&[flag, "8", size, &digest, "--imported-codex-fd", "8"]),
            arguments(&[flag, "8", size, &digest, "--codex", "relative"]),
            arguments(&[flag, "8", size, &digest, "--compiler", "/p/compiler"]),
            arguments(&[
                "--oci-provision-disk-fd",
                "8",
                size,
                &digest,
                "--codex",
                "/p/codex",
            ]),
            arguments(&[
                "/p/bus", "locator", flag, "8", size, &digest, "--codex", "/p/codex",
            ]),
        ] {
            assert!(managed_helper_args(&invalid).is_err(), "{invalid:?}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_claude_login_help_fixture_accepts_only_its_pins_and_no_credentials() -> Result<()> {
        assert_managed_claude_login_fixture(
            "--synthetic-claude-login-help",
            krun::ManagedClaudeBinary::LoginHelp,
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_claude_login_opener_fixture_accepts_only_its_pins_and_no_credentials() -> Result<()>
    {
        assert_managed_claude_login_fixture(
            "--synthetic-claude-login-opener",
            krun::ManagedClaudeBinary::LoginOpener,
        )
    }

    #[cfg(target_os = "linux")]
    fn assert_managed_claude_login_fixture(
        flag: &str,
        expected: krun::ManagedClaudeBinary,
    ) -> Result<()> {
        let binary = "/synthetic/claude";
        let loader = "/synthetic/loader";
        let valid = arguments(&[flag, binary, loader]);
        let parsed = managed_helper_args(&valid)?;
        let (pins, fixture) = parsed
            .files
            .managed_claude_binary
            .ok_or("missing Claude login fixture")?;
        assert!(fixture == expected);
        assert_eq!(pins.binary, Path::new(binary));
        assert_eq!(pins.loader, Path::new(loader));
        assert!(!pins.credential_read_denial);
        assert!(parsed.files.claude_preflight.is_none());
        assert!(!parsed.files.managed_claude_terminal);
        assert!(parsed.credential.is_none());
        let digest = "13".repeat(32);
        for invalid in [
            arguments(&[flag]),
            arguments(&[flag, binary, "relative"]),
            arguments(&[flag, "relative", loader]),
            arguments(&[flag, binary, loader, "/synthetic/policy.json"]),
            arguments(&[flag, binary, loader, "/synthetic/xdg-open"]),
            arguments(&["/synthetic/bus", "locator", flag, binary, loader]),
            arguments(&[flag, binary, loader, "--synthetic-claude-terminal"]),
            arguments(&[
                flag,
                binary,
                loader,
                "--synthetic-claude-relay",
                binary,
                loader,
            ]),
            arguments(&[flag, binary, loader, "--codex", "/synthetic/codex"]),
            arguments(&[
                flag,
                binary,
                loader,
                "--compiler",
                "/synthetic/compiler",
                &digest,
            ]),
        ] {
            assert!(managed_helper_args(&invalid).is_err(), "{invalid:?}");
        }
        Ok(())
    }
}

struct ManagedChecks<'a> {
    endpoints: &'a std::ffi::OsStr,
    abstract_name: &'a std::ffi::OsStr,
    target: process::Target,
    shared_memory_canary: &'a std::ffi::OsStr,
    system_v_canary: &'a std::ffi::OsStr,
    credential: Option<(&'a Path, &'a str)>,
    files: krun::GuestFiles<'a>,
}

fn run_after_descriptor_cleanup(
    library: &Path,
    socket: &Path,
    worker: &Path,
    canary: &Path,
    app_sandbox: bool,
    managed: Option<ManagedChecks<'_>>,
) -> Result<()> {
    let files = managed
        .as_ref()
        .map_or(krun::GuestFiles::EMPTY, |checks| checks.files);
    #[cfg(target_os = "linux")]
    linux::apply(library, worker, managed.is_some(), &files)?;
    for opened in [
        File::open(canary),
        OpenOptions::new().write(true).open(canary),
    ] {
        match opened {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            Err(error) => {
                return Err(
                    format!("confinement canary did not return a policy denial: {error}").into(),
                );
            }
            Ok(_) => return Err("VMM helper opened a host file outside the allowed profile".into()),
        }
    }
    eprintln!("VMM helper observed host-only file read and write denials.");
    #[cfg(target_os = "linux")]
    {
        match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            Err(error) => {
                return Err(
                    format!("helper TCP probe did not return a policy denial: {error}").into(),
                );
            }
            Ok(_) => return Err("VMM helper was able to create a TCP listener".into()),
        }
    }
    host::probe()?;
    if let Some(ManagedChecks {
        endpoints,
        abstract_name,
        target,
        shared_memory_canary,
        system_v_canary,
        credential,
        ..
    }) = managed
    {
        network::probe_denials(endpoints)?;
        target.probe_denials()?;
        if !shared_memory_canary.is_empty() {
            shared_memory::probe_denial(shared_memory_canary)?;
        }
        if !system_v_canary.is_empty() {
            system_v::probe_denial(system_v_canary)?;
        }
        if let Some((path, locator)) = credential {
            crate::signin::probe_credential_canary(path, locator)?;
        }
        #[cfg(target_os = "linux")]
        network::probe_linux_unix(
            abstract_name,
            &socket.with_file_name(area51::protocol::HOST_UNIX_CANARY),
        )?;
        #[cfg(target_os = "macos")]
        if !abstract_name.is_empty() {
            return Err("abstract Unix sockets are unavailable on macOS".into());
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::{fd::AsFd, unix::net::UnixStream};
            let channel = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
            // SAFETY: getppid reads the PID of the process that provisioned stdin.
            let director = unsafe { libc::getppid() };
            if director <= 1 {
                return Err("managed VMM lost its Director".into());
            }
            host::verify_peer(&channel, director as u32)?;
            eprintln!(
                "Managed Linux VMM uses its inherited descriptor and a dedicated virtio broker port."
            );
            return krun::run_inherited_broker(library, worker, libc::STDIN_FILENO, files);
        }
    }
    if app_sandbox {
        #[cfg(target_os = "macos")]
        return run_app_sandbox(library, socket, worker, files);
        #[cfg(target_os = "linux")]
        return Err("App Sandbox is available only on macOS".into());
    }
    krun::run(library, Some(socket), Some(worker), files)
}

#[cfg(target_os = "macos")]
fn run_app_sandbox(
    library: &Path,
    outside_socket: &Path,
    worker: &Path,
    files: krun::GuestFiles<'_>,
) -> Result<()> {
    use std::{
        fs::Permissions,
        os::{
            fd::AsFd,
            unix::{
                fs::PermissionsExt,
                net::{UnixListener, UnixStream},
            },
        },
        thread,
        time::Duration,
    };

    match UnixStream::connect(outside_socket) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
        Err(error) => {
            return Err(
                format!("external Unix socket did not return a policy denial: {error}").into(),
            );
        }
        Ok(_) => return Err("sandbox helper reached the unapproved external Unix socket".into()),
    }
    eprintln!("App Sandbox denied the external Unix socket.");

    // Only the selected helper inherits this socketpair end as stdin. Check
    // the kernel peer identity before sending any bytes back to the Director.
    let bridge = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    // SAFETY: getppid only reads the current process's parent PID.
    let director = unsafe { libc::getppid() };
    if director <= 1 {
        return Err("App Sandbox helper lost its Director".into());
    }
    host::verify_peer(&bridge, director as u32)?;
    thread::Builder::new()
        .name("Director liveness".into())
        .spawn(move || {
            loop {
                // SAFETY: getppid reads this helper's current parent PID.
                if unsafe { libc::getppid() } != director {
                    // SAFETY: This dedicated VMM has lost its authenticated
                    // supervisor. Stop all its threads without waiting for I/O.
                    unsafe { libc::_exit(1) }
                }
                thread::sleep(Duration::from_millis(20));
            }
        })?;

    #[cfg(target_arch = "aarch64")]
    if files.oci_probe_disk.is_some() {
        use std::os::fd::AsRawFd;
        eprintln!(
            "App Sandbox authenticated the Director and attached the dedicated virtio broker port."
        );
        return krun::run_inherited_broker(library, worker, bridge.as_raw_fd(), files);
    }
    let scratch = tempfile::Builder::new()
        .prefix("a51-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir())?;
    let endpoint = scratch.path().join("b");
    let listener = UnixListener::bind(&endpoint)?;
    thread::Builder::new().name("sandbox broker".into()).spawn(move || {
        let relay = || -> Result<()> {
            let (guest, _) = listener.accept()?;
            host::verify_peer(&guest, std::process::id())?;
            drop(listener);
            scratch.close()?;
            eprintln!("App Sandbox authenticated the VMM peer and removed its private socket directory.");
            thread::scope(|scope| -> io::Result<()> {
                let upstream = scope.spawn(|| relay_half(&guest, &bridge));
                let downstream = relay_half(&bridge, &guest);
                upstream.join().map_err(|_| io::Error::other("broker relay panicked"))??;
                downstream
            })?;
            Ok(())
        };
        if let Err(error) = relay() {
            eprintln!("App Sandbox broker relay: {error}");
            std::process::exit(1);
        }
    })?;
    krun::run(library, Some(&endpoint), Some(worker), files)
}

#[cfg(target_os = "macos")]
fn relay_half(
    mut reader: &std::os::unix::net::UnixStream,
    mut writer: &std::os::unix::net::UnixStream,
) -> io::Result<()> {
    use std::net::Shutdown;
    let result = io::copy(&mut reader, &mut writer);
    let _ = writer.shutdown(if result.is_ok() {
        Shutdown::Write
    } else {
        Shutdown::Both
    });
    if result.is_err() {
        let _ = reader.shutdown(Shutdown::Both);
    }
    result.map(|_| ())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        fs::OpenOptions,
        io,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::fs::OpenOptionsExt,
        },
        path::Path,
    };

    use crate::Result;

    const MIN_ABI: libc::c_long = 6;
    const READ_FILE: u64 = 1 << 2;
    const READ_DIR: u64 = 1 << 3;
    const WRITE_FILE: u64 = 1 << 1;
    const IOCTL_DEV: u64 = 1 << 15;
    // ABI 5 defines filesystem access bits 0 through 15 and the two TCP rights.
    const HANDLED_FS: u64 = (1 << 16) - 1;
    const HANDLED_TCP: u64 = 3;
    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1;
    const SCOPE_SIGNAL: u64 = 2;

    #[repr(C)]
    struct Ruleset {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    // Linux UAPI struct landlock_path_beneath_attr is explicitly packed.
    #[repr(C, packed)]
    struct PathRule {
        allowed_access: u64,
        parent_fd: i32,
    }

    pub(super) fn abi() -> Result<libc::c_long> {
        // SAFETY: the version query requires a null attribute, size zero and flag 1.
        let abi = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<Ruleset>(),
                0_usize,
                1_u32,
            )
        };
        if abi < 0 {
            return Err(format!("Landlock unavailable: {}", io::Error::last_os_error()).into());
        }
        if abi < MIN_ABI {
            return Err(format!(
                "Landlock ABI {abi} is below the synthetic profile minimum {MIN_ABI}"
            )
            .into());
        }
        Ok(abi)
    }

    pub(super) fn check_seccomp_actions() -> Result<()> {
        for (name, mut action) in [
            ("kill-process", libc::SECCOMP_RET_KILL_PROCESS),
            ("errno", libc::SECCOMP_RET_ERRNO),
            ("allow", libc::SECCOMP_RET_ALLOW),
        ] {
            // SAFETY: GET_ACTION_AVAIL is a read-only query. It takes zero
            // flags and reads one initialized u32. It installs no filter.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_GET_ACTION_AVAIL,
                    0_u32,
                    &raw mut action,
                )
            };
            if result != 0 {
                return Err(format!(
                    "Linux seccomp action unavailable ({name}): {}",
                    io::Error::last_os_error()
                )
                .into());
            }
        }
        Ok(())
    }

    pub(super) fn apply(
        library: &Path,
        worker: &Path,
        inherited_broker: bool,
        files: &crate::krun::GuestFiles<'_>,
    ) -> Result<()> {
        abi()?;
        let rules = Ruleset {
            handled_access_fs: HANDLED_FS,
            handled_access_net: HANDLED_TCP,
            scoped: SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL,
        };
        // SAFETY: a C-compatible attribute with exactly its declared byte size.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const rules,
                std::mem::size_of::<Ruleset>(),
                0_u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: a successful ruleset creation returns a fresh file descriptor.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let firmware = library
            .parent()
            .ok_or("missing runtime path")?
            .join("libkrunfw.so.5");
        for path in [library, worker, &firmware] {
            allow(&ruleset, path, READ_FILE)?;
        }
        if let Some(codex) = files.codex {
            allow(&ruleset, codex, READ_FILE)?;
        }
        if let Some(compiler) = files.compiler {
            allow(&ruleset, compiler, READ_DIR | READ_FILE)?;
        }
        if let Some((claude, _)) = files.managed_claude_binary {
            // Grant exactly the two pinned file paths. The runtime only stages
            // bytes matching the reviewed size and SHA-256 after confinement.
            for path in [claude.binary, claude.loader] {
                if path.canonicalize()? != path {
                    return Err("Claude binary fixture requires canonical pinned file paths".into());
                }
                allow(&ruleset, path, READ_FILE)?;
            }
        }
        if let Some(disk) = files.claude_disk {
            use std::os::fd::AsRawFd;
            let path = crate::krun::claude_disk_descriptor_path(disk.as_raw_fd());
            allow(&ruleset, Path::new(&path), READ_FILE | WRITE_FILE)?;
        }
        if let Some(disk) = files.oci_probe_disk {
            use std::os::fd::AsRawFd;
            let path = crate::krun::claude_disk_descriptor_path(disk.as_raw_fd());
            let access = if files.oci_package_builder {
                READ_FILE | WRITE_FILE
            } else {
                READ_FILE
            };
            allow(&ruleset, Path::new(&path), access)?;
        }
        allow(
            &ruleset,
            Path::new("/dev/kvm"),
            READ_FILE | WRITE_FILE | IOCTL_DEV,
        )?;
        allow(&ruleset, Path::new("/dev/null"), READ_FILE | WRITE_FILE)?;
        let gcc = match std::env::consts::ARCH {
            "x86_64" => "/lib/x86_64-linux-gnu/libgcc_s.so.1",
            "aarch64" => "/lib/aarch64-linux-gnu/libgcc_s.so.1",
            _ => return Err("unsupported Landlock probe architecture".into()),
        };
        for path in ["/etc/ld.so.cache", gcc] {
            if Path::new(path).is_file() {
                allow(&ruleset, Path::new(path), READ_FILE)?;
            }
        }
        // SAFETY: fixed prctl arguments and a live ruleset. This helper is single
        // threaded and enters the policy before loading libkrun or creating VMM threads.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
            || unsafe {
                libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0_u32)
            } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        install_syscall_filter(inherited_broker)
    }

    fn install_syscall_filter(inherited_broker: bool) -> Result<()> {
        // Linux audit ABI values for the supported, little-endian architectures.
        #[cfg(target_arch = "x86_64")]
        const ARCH: u32 = 0xc000_003e;
        #[cfg(target_arch = "aarch64")]
        const ARCH: u32 = 0xc000_00b7;
        const LD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        const EQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        const GE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
        const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
        const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
        let insn = |code, k, jt, jf| libc::sock_filter { code, jt, jf, k };
        let mut filter = [
            insn(
                LD,
                std::mem::offset_of!(libc::seccomp_data, arch) as u32,
                0,
                0,
            ),
            insn(EQ, ARCH, 1, 0),
            insn(RET, libc::SECCOMP_RET_KILL_PROCESS, 0, 0),
            insn(
                LD,
                std::mem::offset_of!(libc::seccomp_data, nr) as u32,
                0,
                0,
            ),
            // Reject the x32 syscall selector and higher syscall numbers.
            insn(GE, 0x4000_0000, 0, 1),
            insn(RET, DENY, 0, 0),
            if inherited_broker {
                insn(EQ, libc::SYS_connect as u32, 0, 1)
            } else {
                insn(EQ, 0, 1, 1)
            },
            insn(RET, DENY, 0, 0),
            insn(EQ, libc::SYS_ptrace as u32, 0, 1),
            insn(RET, DENY, 0, 0),
            insn(EQ, libc::SYS_process_vm_readv as u32, 0, 1),
            insn(RET, DENY, 0, 0),
            insn(EQ, libc::SYS_process_vm_writev as u32, 0, 1),
            insn(RET, DENY, 0, 0),
            insn(EQ, libc::SYS_pidfd_getfd as u32, 0, 1),
            insn(RET, DENY, 0, 0),
            insn(EQ, libc::SYS_kcmp as u32, 0, 1),
            insn(RET, DENY, 0, 0),
            // These are separate IPC syscalls on both supported Linux ABIs.
            insn(EQ, libc::SYS_shmget as u32, 3, 0),
            insn(EQ, libc::SYS_shmat as u32, 2, 0),
            insn(EQ, libc::SYS_shmdt as u32, 1, 0),
            insn(EQ, libc::SYS_shmctl as u32, 0, 1),
            insn(RET, DENY, 0, 0),
            // Both socket constructors share the domain check below.
            insn(EQ, libc::SYS_socket as u32, 5, 0),
            insn(EQ, libc::SYS_socketpair as u32, 4, 0),
            // No asynchronous syscall entry through io_uring in this profile.
            insn(EQ, libc::SYS_io_uring_setup as u32, 2, 0),
            insn(EQ, libc::SYS_io_uring_enter as u32, 1, 0),
            insn(EQ, libc::SYS_io_uring_register as u32, 0, 4),
            insn(RET, DENY, 0, 0),
            insn(
                LD,
                std::mem::offset_of!(libc::seccomp_data, args) as u32,
                0,
                0,
            ),
            if inherited_broker {
                insn(RET, DENY, 0, 0)
            } else {
                insn(EQ, libc::AF_UNIX as u32, 1, 0)
            },
            insn(RET, DENY, 0, 0),
            insn(RET, libc::SECCOMP_RET_ALLOW, 0, 0),
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: the single-threaded helper already set NO_NEW_PRIVS. The
        // kernel validates and copies the live, fixed-length filter before return.
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const program,
                0,
                0,
            )
        } != 0
        {
            return Err(format!(
                "cannot install VMM socket seccomp filter: {}",
                io::Error::last_os_error()
            )
            .into());
        }
        Ok(())
    }

    fn allow(ruleset: &OwnedFd, path: &Path, access: u64) -> Result<()> {
        let target = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)?;
        let rule = PathRule {
            allowed_access: access,
            parent_fd: target.as_raw_fd(),
        };
        // SAFETY: this passes a fixed PATH_BENEATH rule without transferring its descriptors.
        if unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                1_u32,
                &raw const rule,
                0_u32,
            )
        } != 0
        {
            return Err(format!(
                "Landlock rule for {} failed: {}",
                path.display(),
                io::Error::last_os_error()
            )
            .into());
        }
        Ok(())
    }
}
