//! The guest stages one fixed reference. A separate mode may observe one
//! reviewed invocation with no host access and no storage after VM teardown.

use std::{
    fs::{self, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::{
        unix::ffi::OsStrExt,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use area51::{
    clean_room_wire::{COMPILE_REJECTED, COMPILED, MAX_VERIFY_CASES},
    protocol,
    repository_assembly::RepositoryAssembly,
    research_observation::{MAX_OUTPUT_BYTES, MAX_WALL_SECONDS, Probe, ProbeOutcome, Rejection},
    research_staging,
};
use sha2::{Digest, Sha256};

use super::{
    oci_backing::{OCI_ROOT, mount_oci_base},
    offline_packages::{PROVISIONED_ROOT, PROVISIONED_STAGE},
    offline_tool_process::run_confined,
};

const RESEARCH_ID: u32 = 1000;
const OBSERVATION_ROOT: &std::ffi::CStr = c"/dev/shm/area51-research-observe";
const VERIFY_ROOT: &std::ffi::CStr = c"/dev/shm/area51-clean-room-verify";
const OCI_STAGE: &std::ffi::CStr = c"/dev/shm/area51-oci-base/tmp";

// Fixed feasibility probe. No broker data selects a command or an image path.
pub fn probe_oci_base(broker: &mut impl Write) -> io::Result<()> {
    mount_oci_base()?;

    let mut command = Command::new("/usr/bin/dpkg");
    command
        .arg("--print-architecture")
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: only the child changes root, closes inherited descriptors on exec,
    // and drops its identity. Arguments are fixed and no parent state is changed.
    unsafe {
        command.pre_exec(|| {
            if libc::chroot(OCI_ROOT.as_ptr()) != 0
                || libc::chdir(c"/".as_ptr()) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(RESEARCH_ID, RESEARCH_ID, RESEARCH_ID) != 0
                || libc::setresuid(RESEARCH_ID, RESEARCH_ID, RESEARCH_ID) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let mut observed = Vec::new();
    let check = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("OCI probe child has no output"))?
        .take(7)
        .read_to_end(&mut observed);
    if check.is_err() || observed != b"amd64\n" {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "OCI probe got unexpected architecture output",
        ));
    }
    if !child.wait()?.success() {
        return Err(io::Error::other("OCI probe executable failed"));
    }
    broker.write_all(b"amd64\n")?;
    broker.flush()
}

pub fn spec_only(broker: &mut (impl Read + Write)) -> io::Result<()> {
    area51::clean_room_wire::receive(broker, |spec| {
        for path in [
            "/dev/shm/area51-research",
            "/dev/shm/area51-research-observe",
        ] {
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => {
                    return Err(io::Error::other(
                        "Implementation guest found Research scratch",
                    ));
                }
            }
        }
        let root = Path::new("/dev/shm/area51-implementation");
        fs::DirBuilder::new().mode(0o700).create(root)?;
        let path = root.join("spec.md");
        {
            let mut staged = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            staged.write_all(spec)?;
            staged.set_permissions(Permissions::from_mode(0o444))?;
        }
        fs::set_permissions(root, Permissions::from_mode(0o555))?;
        drop_workload_privileges()?;
        require_denial(OpenOptions::new().write(true).open(&path))?;
        let (length, digest) = measure(&path, spec.len(), 0o444)?;
        if length != spec.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(digest)
    })
}

pub fn observe(broker: &mut (impl Read + Write)) -> io::Result<()> {
    let root = mount_invocation_root(OBSERVATION_ROOT)?;
    stage_observation(broker, root)?;
    report_probe(broker, OBSERVATION_ROOT)
}

pub fn observe_oci(broker: &mut (impl Read + Write)) -> io::Result<()> {
    mount_oci_base()?;
    observe_in_oci_root(broker, OCI_ROOT, OCI_STAGE)
}

pub fn observe_provisioned(
    broker: &mut (impl Read + Write),
    analysis: Option<area51::research_observation::BinaryAnalysis>,
) -> io::Result<()> {
    let mut phase = 1;
    if let Err(error) = super::offline_packages::install_overlay(broker, &mut phase, || {
        prepare_oci_invocation(PROVISIONED_STAGE)
    }) {
        return area51::research_packages::reject(
            broker,
            phase,
            error.raw_os_error().unwrap_or_default(),
        );
    }
    stage_observation_mode(
        broker,
        guest_path(PROVISIONED_STAGE),
        if analysis.is_some() { 0o444 } else { 0o555 },
    )?;
    let probe = Probe::receive(broker)?;
    let result = if let Some(query) = analysis {
        run_analysis(&probe, query)
    } else {
        run_invocation(&probe, PROVISIONED_ROOT, "/tmp/reference")
    };
    match result {
        Ok(Ok(observation)) if analysis.is_some() => observation.return_analysis(broker),
        Ok(result) => report_outcome(broker, result),
        Err(error) => {
            let rejected = match error.raw_os_error() {
                Some(libc::ENOENT) => Rejection::RuntimeMissing,
                _ => Rejection::RuntimeDenied,
            };
            rejected.report(broker)
        }
    }
}

fn guest_path(path: &'static std::ffi::CStr) -> &'static Path {
    Path::new(std::ffi::OsStr::from_bytes(path.to_bytes()))
}

fn observe_in_oci_root(
    broker: &mut (impl Read + Write),
    root: &'static std::ffi::CStr,
    work: &'static std::ffi::CStr,
) -> io::Result<()> {
    prepare_oci_invocation(work)?;
    stage_observation(broker, guest_path(work))?;
    let probe = Probe::receive(broker)?;
    report_outcome(broker, run_invocation(&probe, root, "/tmp/reference")?)
}

fn prepare_oci_invocation(work: &'static std::ffi::CStr) -> io::Result<()> {
    let stage = guest_path(work);
    // The image is already mounted read-only. In particular, an image's /tmp
    // symlink cannot redirect this mount into the trusted worker's root.
    if !fs::symlink_metadata(stage)?.is_dir() {
        return Err(io::Error::other(
            "OCI observation requires a real /tmp directory",
        ));
    }
    mount_invocation_tmpfs(work)
}

/// The input is the authenticated opaque object from the Native capsule,
/// not a path or executable supplied by the workload during its run.
#[cfg(target_arch = "x86_64")]
pub(super) fn invoke_from_reviewed_oci(input: &[u8], probe: &Probe) -> io::Result<ProbeOutcome> {
    area51::research_observation::require_debian_invocation(input)?;
    prepare_oci_invocation(OCI_STAGE)?;
    let result = (|| {
        let slot = guest_path(OCI_STAGE).join("reference");
        write_observation_file(&slot, input, 0o555)?;
        // SAFETY: this is the fixed guest-private tmpfs just staged above.
        // Unlike the analysis bind, it is executable, but never writable
        // by the payload. The parent OCI block device remains read-only.
        if unsafe {
            libc::mount(
                std::ptr::null(),
                OCI_STAGE.as_ptr(),
                std::ptr::null(),
                libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        match run_invocation(probe, OCI_ROOT, "/tmp/reference") {
            Ok(outcome) => Ok(outcome),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
                Ok(Err(Rejection::RuntimeMissing))
            }
            Err(_) => Ok(Err(Rejection::RuntimeDenied)),
        }
    })();
    // SAFETY: the run has ended (or never started) and this is its private
    // mount. An unmount failure must not yield a successful broker receipt.
    if unsafe { libc::umount2(OCI_STAGE.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    result
}

fn stage_observation(broker: &mut (impl Read + Write), root: &Path) -> io::Result<()> {
    stage_observation_mode(broker, root, 0o555)
}

fn stage_observation_mode(
    broker: &mut (impl Read + Write),
    root: &Path,
    mode: u32,
) -> io::Result<()> {
    research_staging::receive(broker, |body| {
        let file = root.join("reference");
        write_observation_file(&file, body, mode)?;
        measure(&file, body.len(), mode)
    })
}

fn write_observation_file(path: &Path, body: &[u8], mode: u32) -> io::Result<()> {
    let mut staged = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    staged.write_all(body)?;
    staged.set_permissions(Permissions::from_mode(mode))
}

pub fn verify(
    broker: &mut (impl Read + Write),
    prepare_workspace: impl FnOnce() -> io::Result<&'static str>,
) -> io::Result<()> {
    let [count] = protocol::read(broker)?;
    if !(1..=MAX_VERIFY_CASES).contains(&usize::from(count)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let plan = RepositoryAssembly::read(broker)?;
    if plan.entry().as_str() != "main.rs"
        || plan.files().len() != 1
        || plan.oracle_case().is_some()
        || plan.offline_cargo_pins().is_some()
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let result = super::repository::compile_repository(
        &plan,
        prepare_workspace,
        Instant::now() + Duration::from_secs(30),
        false,
    );
    let Ok(mut compiled) = result else {
        // Do not return compiler-controlled text to an Implementation model.
        broker.write_all(&[COMPILE_REJECTED])?;
        return broker.flush();
    };
    let root = mount_invocation_root(VERIFY_ROOT)?;
    let cap = 8 * 1024 * 1024;
    let length = compiled.metadata()?.len();
    if !(1..=cap).contains(&length) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    {
        let mut binary = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("reference"))?;
        if io::copy(&mut (&mut compiled).take(cap + 1), &mut binary)? != length {
            return Err(io::ErrorKind::InvalidData.into());
        }
        binary.set_permissions(Permissions::from_mode(0o555))?;
    }
    broker.write_all(&[COMPILED])?;
    broker.flush()?;
    for _ in 0..count {
        report_probe(broker, VERIFY_ROOT)?;
    }
    Ok(())
}

fn mount_invocation_root(path: &'static std::ffi::CStr) -> io::Result<&'static Path> {
    let root = Path::new(std::ffi::OsStr::from_bytes(path.to_bytes()));
    fs::DirBuilder::new().mode(0o700).create(root)?;
    mount_invocation_tmpfs(path)?;
    Ok(root)
}

fn mount_invocation_tmpfs(path: &'static std::ffi::CStr) -> io::Result<()> {
    // SAFETY: the separate guest-only mount is RAM-backed and has no device
    // nodes or setuid support. Its fixed path is also the child's chroot.
    if unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            path.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NODEV | libc::MS_NOSUID,
            c"mode=0555,size=10m".as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn report_probe(broker: &mut (impl Read + Write), root: &'static std::ffi::CStr) -> io::Result<()> {
    let probe = Probe::receive(broker)?;
    report_outcome(broker, run_invocation(&probe, root, "/reference")?)
}

fn report_outcome(broker: &mut (impl Read + Write), result: ProbeOutcome) -> io::Result<()> {
    match result {
        Ok(observation) => observation.return_to_director(broker),
        Err(denied) => denied.report(broker),
    }
}

fn run_invocation(
    probe: &Probe,
    root: &'static std::ffi::CStr,
    executable: &'static str,
) -> io::Result<ProbeOutcome> {
    let mut command = Command::new(executable);
    command.args(probe.args()).env_clear().env("LC_ALL", "C");
    run_confined(
        &mut command,
        probe.stdin(),
        root,
        MAX_WALL_SECONDS,
        MAX_OUTPUT_BYTES,
    )
}

fn run_analysis(
    probe: &Probe,
    query: area51::research_observation::BinaryAnalysis,
) -> io::Result<ProbeOutcome> {
    use area51::research_observation::{
        ANALYSIS_OUTPUT_BYTES, ANALYSIS_WALL_SECONDS, BinaryAnalysis,
    };
    if !probe.args().is_empty() || !probe.stdin().is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let operation = query.command();
    let mut command = Command::new("/usr/bin/radare2");
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("HOME", "/nonexistent");
    // No user settings, package manager, debugger, or agent-supplied r2 script.
    command.args([
        "-qq",
        "-N",
        "-e",
        "scr.color=0",
        "-e",
        "bin.relocs.apply=true",
    ]);
    if matches!(query, BinaryAnalysis::MainDecompile) {
        command.args(["-l", "/usr/lib/radare2/6.2.6/core_ghidra.so"]);
    }
    command.args(["-c", operation, "/tmp/reference"]);
    run_confined(
        &mut command,
        &[],
        PROVISIONED_ROOT,
        ANALYSIS_WALL_SECONDS,
        ANALYSIS_OUTPUT_BYTES,
    )
}

pub fn run(broker: &mut (impl Read + Write)) -> io::Result<()> {
    research_staging::receive(broker, |body| {
        let dir = Path::new("/dev/shm/area51-research");
        let path = dir.join("reference");
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        {
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            output.write_all(body)?;
            output.set_permissions(Permissions::from_mode(0o444))?;
        }
        fs::set_permissions(dir, Permissions::from_mode(0o555))?;

        drop_workload_privileges()?;
        require_denial(OpenOptions::new().write(true).open(&path))?;
        require_denial(fs::rename(&path, dir.join("moved")))?;
        measure(&path, body.len(), 0o444)
    })
}

fn drop_workload_privileges() -> io::Result<()> {
    // SAFETY: dedicated ingress mode never returns to privileged dispatch.
    if unsafe {
        libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(RESEARCH_ID, RESEARCH_ID, RESEARCH_ID) != 0
            || libc::setresuid(RESEARCH_ID, RESEARCH_ID, RESEARCH_ID) != 0
    } {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn measure(path: &Path, length: usize, mode: u32) -> io::Result<(usize, [u8; 32])> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o777 != mode {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hash = Sha256::new();
    let mut reader = file.take(length as u64 + 1);
    let mut bytes = 0;
    let mut buffer = [0; 4096];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        bytes += n;
    }
    Ok((bytes, hash.finalize().into()))
}

fn require_denial<T>(attempt: io::Result<T>) -> io::Result<()> {
    match attempt {
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        _ => Err(io::Error::other(
            "guest Research write restriction did not hold",
        )),
    }
}
