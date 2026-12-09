//! Child process confinement shared by offline, broker-selected guest tools.
use area51::research_observation::{Observation, ProbeOutcome, Rejection};
use std::{
    fs::File,
    io,
    os::{
        fd::FromRawFd,
        unix::{
            fs::FileExt,
            process::{CommandExt, ExitStatusExt},
        },
    },
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const TOOL_ID: u32 = 1000;

pub(super) fn run_confined(
    command: &mut Command,
    stdin: &[u8],
    root: &'static std::ffi::CStr,
    wall_seconds: u64,
    output_bytes: usize,
) -> io::Result<ProbeOutcome> {
    run_confined_as(command, stdin, root, wall_seconds, output_bytes, TOOL_ID)
}

pub(super) fn run_confined_as(
    command: &mut Command,
    stdin: &[u8],
    root: &'static std::ffi::CStr,
    wall_seconds: u64,
    output_bytes: usize,
    uid: u32,
) -> io::Result<ProbeOutcome> {
    let input = sealed_input(stdin)?;
    let stdout = anonymous_file(0)?;
    let stderr = anonymous_file(0)?;
    command
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(stdout.try_clone()?))
        .stderr(Stdio::from(stderr.try_clone()?));
    // SAFETY: child-only, async-signal-safe calls with fixed arguments. The
    // broker is close-on-exec, and the child cannot write the chroot or fork.
    unsafe {
        command.pre_exec(move || {
            let fsize = (output_bytes + 1) as libc::rlim_t;
            let limit = |resource, max| {
                libc::setrlimit(
                    resource,
                    &libc::rlimit {
                        rlim_cur: max,
                        rlim_max: max,
                    },
                )
            };
            if libc::chroot(root.as_ptr()) != 0
                || libc::chdir(c"/".as_ptr()) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(uid, uid, uid) != 0
                || libc::setresuid(uid, uid, uid) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                || limit(libc::RLIMIT_FSIZE, fsize) != 0
                || limit(libc::RLIMIT_CORE, 0) != 0
                || limit(libc::RLIMIT_NPROC, 1) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let deadline = Instant::now() + Duration::from_secs(wall_seconds);
    let mut child = command.spawn()?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            return Ok(Err(Rejection::Deadline));
        }
        thread::sleep(Duration::from_millis(5));
    };
    if stdout.metadata()?.len() > output_bytes as u64
        || stderr.metadata()?.len() > output_bytes as u64
        || status.signal() == Some(libc::SIGXFSZ)
    {
        return Ok(Err(Rejection::OutputLimit));
    }
    let Some(code) = status.code().and_then(|code| u8::try_from(code).ok()) else {
        return Ok(Err(Rejection::AbnormalExit));
    };
    Ok(Ok(Observation {
        code,
        stdout: capture(&stdout, output_bytes)?,
        stderr: capture(&stderr, output_bytes)?,
    }))
}

pub(super) fn sealed_input(bytes: &[u8]) -> io::Result<File> {
    let input = anonymous_file(libc::MFD_ALLOW_SEALING)?;
    input.write_all_at(bytes, 0)?;
    // SAFETY: fcntl seals the owned anonymous input after its exact bytes
    // are staged. The child cannot change, grow or shrink the reviewed input.
    if unsafe {
        use std::os::fd::AsRawFd;
        libc::fcntl(
            input.as_raw_fd(),
            libc::F_ADD_SEALS,
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(input)
}

fn anonymous_file(flags: libc::c_uint) -> io::Result<File> {
    // SAFETY: memfd_create returns one owned descriptor on success.
    let fd =
        unsafe { libc::memfd_create(c"offline-tool-stdio".as_ptr(), libc::MFD_CLOEXEC | flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn capture(file: &File, limit: usize) -> io::Result<Vec<u8>> {
    let bytes = file.metadata()?.len();
    if bytes > limit as u64 {
        return Err(io::Error::other("Research program exceeded its output cap"));
    }
    let mut body = vec![0; bytes as usize];
    file.read_exact_at(&mut body, 0)?;
    Ok(body)
}
