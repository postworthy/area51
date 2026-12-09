//! Observe one reviewed executable invocation in a fresh Assembly guest.

use area51::repository_oracle::{OracleCase, OracleObservation};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const APPLICATION_UID: u32 = 1000;
const ROOT: &str = "/workspace/repository-oracle";
const MAX_EXECUTABLE_BYTES: u64 = 16 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// `executable` is the already-open, reviewed compiler result. The caller must
/// use a fresh guest per case and tear down its whole VM after this returns.
/// The root is created once and left present so this guest cannot run a second
/// case. The executable must be static to run inside the case root.
pub(super) fn run_reviewed_oracle_case(
    executable: &File,
    case: &OracleCase,
    deadline: Instant,
) -> io::Result<OracleObservation> {
    require_time(deadline)?;
    let root = Path::new(ROOT);
    fs::create_dir(root)?;
    fs::set_permissions(root, Permissions::from_mode(0o755))?;
    stage_executable(executable, &root.join("program"), deadline)?;

    let scratch = root.join("scratch");
    fs::create_dir(&scratch)?;
    fs::set_permissions(&scratch, Permissions::from_mode(0o700))?;
    chown(&scratch, Some(APPLICATION_UID), Some(APPLICATION_UID))?;

    // The child receives a bounded read-only input on fd 0. Unlink the staging
    // name before exec so the only remaining reference is the open descriptor.
    let input_path = root.join("stdin");
    create_private_file(&input_path)?.write_all(case.stdin())?;
    let input = File::open(&input_path)?;
    fs::remove_file(input_path)?;

    let mut command = Command::new("/program");
    command
        .args(case.argv())
        .env_clear()
        .env("HOME", "/scratch")
        .env("TMPDIR", "/scratch")
        .process_group(0)
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: This closure runs only in the child after fork. It uses fixed
    // paths and async-signal-safe Linux calls. Dropping privileges after chroot
    // and chdir leaves no root identity or directory outside the case. CLOEXEC
    // preserves Rust's spawn-error descriptor until exec and closes all extra
    // descriptors on success, including the supervisor's broker stream.
    unsafe {
        command.pre_exec(|| {
            let zero: libc::c_ulong = 0;
            let one: libc::c_ulong = 1;
            if libc::chroot(c"/workspace/repository-oracle".as_ptr()) != 0
                || libc::chdir(c"/scratch".as_ptr()) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(APPLICATION_UID) != 0
                || libc::setuid(APPLICATION_UID) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) != 0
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

    require_time(deadline)?;
    observe(command.spawn()?, case.stdout_len(), deadline)
}

fn create_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn stage_executable(executable: &File, destination: &Path, deadline: Instant) -> io::Result<()> {
    let initial = executable.metadata()?;
    if !initial.is_file()
        || initial.nlink() != 1
        || initial.uid() != APPLICATION_UID
        || initial.mode() & 0o111 == 0
        || !(1..=MAX_EXECUTABLE_BYTES).contains(&initial.len())
    {
        return Err(invalid(
            "reviewed Oracle executable is not a bounded compiler output",
        ));
    }
    let mut staged = create_private_file(destination)?;
    let mut offset = 0;
    let mut buffer = [0; 16 * 1024];
    while offset < initial.len() {
        require_time(deadline)?;
        let count = (initial.len() - offset).min(buffer.len() as u64) as usize;
        executable.read_exact_at(&mut buffer[..count], offset)?;
        staged.write_all(&buffer[..count])?;
        offset += count as u64;
    }
    let current = executable.metadata()?;
    if current.len() != initial.len()
        || current.nlink() != initial.nlink()
        || current.mode() != initial.mode()
        || current.uid() != initial.uid()
        || current.ctime() != initial.ctime()
        || current.ctime_nsec() != initial.ctime_nsec()
    {
        return Err(invalid("reviewed Oracle executable changed while staging"));
    }
    staged.set_permissions(Permissions::from_mode(0o555))
}

pub(super) fn observe(
    mut child: Child,
    stdout_len: usize,
    deadline: Instant,
) -> io::Result<OracleObservation> {
    let mut exit = None;
    let result = collect(&mut child, &mut exit, stdout_len, deadline);
    if result.is_err() && exit.is_none() {
        // SAFETY: before try_wait reports an exit, the direct child is unreaped
        // and owns the new process-group ID created at spawn. Its ID cannot be
        // recycled while it is unreaped. The host still stops the entire VM.
        unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
        let _ = child.kill();
        child.wait()?;
    }
    result
}

fn collect(
    child: &mut Child,
    exit: &mut Option<ExitStatus>,
    stdout_len: usize,
    deadline: Instant,
) -> io::Result<OracleObservation> {
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| invalid("missing Oracle stdout pipe"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| invalid("missing Oracle stderr pipe"))?;
    nonblocking(stdout.as_raw_fd())?;
    nonblocking(stderr.as_raw_fd())?;
    let mut output = Vec::with_capacity(stdout_len);
    let mut stdout_closed = false;
    let mut stderr_empty = None;
    let mut buffer = [0; 1024];
    loop {
        require_time(deadline)?;
        if !stdout_closed {
            // Read up to one extra byte to distinguish exact output from a
            // prefix followed by more bytes, even when stdout_len is zero.
            let room = (stdout_len + 1 - output.len()).min(buffer.len());
            if let Some(count) = poll_read(&mut stdout, &mut buffer[..room])? {
                if output.len() + count > stdout_len {
                    return Err(invalid("Oracle stdout exceeds the reviewed length"));
                }
                stdout_closed = count == 0;
                output.extend_from_slice(&buffer[..count]);
            }
        }
        if stderr_empty.is_none() {
            stderr_empty = poll_read(&mut stderr, &mut [0])?.map(|count| count == 0);
        }
        if exit.is_none() {
            *exit = child.try_wait()?;
        }
        if let (Some(status), true, Some(stderr_empty)) = (*exit, stdout_closed, stderr_empty) {
            let code = status.code().and_then(|code| u8::try_from(code).ok());
            return OracleObservation::new(code, output, stderr_empty);
        }
        thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
}

fn nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: the caller owns the pipe read end throughout these operations.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn poll_read(stream: &mut impl Read, buffer: &mut [u8]) -> io::Result<Option<usize>> {
    match stream.read(buffer) {
        Ok(count) => Ok(Some(count)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn require_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Oracle case deadline exceeded",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    // These fixed, trusted fixtures exercise pipe collection. The product
    // path above can only launch the staged application inside its guest root.
    fn fixture(program: &str, arguments: &[&str]) -> io::Result<Child> {
        Command::new(program)
            .args(arguments)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    #[test]
    fn observation_preserves_raw_stdout_exit_and_stderr_presence() -> io::Result<()> {
        let child = fixture(
            "/bin/sh",
            &["-c", "printf '\\377a'; printf 'fixture' >&2; exit 7"],
        )?;
        let observed = observe(child, 2, deadline())?;
        assert_eq!(observed.stdout(), &[255, b'a']);
        assert_eq!(observed.exit_code(), Some(7));
        assert!(!observed.stderr_empty());

        let signaled = fixture("/bin/sh", &["-c", "kill -TERM $$"])?;
        let observed = observe(signaled, 0, deadline())?;
        assert_eq!(observed.exit_code(), None);
        assert!(observed.stderr_empty());
        assert!(observed.stdout().is_empty());
        Ok(())
    }

    #[test]
    fn observation_denies_excess_stdout_even_with_zero_reviewed_bytes() -> io::Result<()> {
        for limit in [0, 1] {
            let child = fixture("/usr/bin/printf", &["abc"])?;
            assert_eq!(
                observe(child, limit, deadline()).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        Ok(())
    }

    #[test]
    fn observation_enforces_deadline_and_reaps_direct_child() -> io::Result<()> {
        let child = fixture("/bin/sleep", &["10"])?;
        let pid = child.id() as libc::pid_t;
        assert_eq!(
            observe(child, 0, Instant::now() + Duration::from_millis(20))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        // SAFETY: WNOHANG only queries whether this PID is still our child.
        let wait = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        assert_eq!(wait, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        Ok(())
    }
}
