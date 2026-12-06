//! Kernel-enforced guest-local file and pathname-socket checks for two fixed UIDs.

use std::{
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, chown},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const ROOT: &str = "/dev/shm/area51-principal";
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
struct Principal {
    id: u32,
    name: &'static str,
    argument: &'static str,
    marker: u8,
}

const CLI: Principal = Principal {
    id: 1000,
    name: "cli",
    argument: "--synthetic-cli-principal",
    marker: b'C',
};
const EXECUTION: Principal = Principal {
    id: 1001,
    name: "execution",
    argument: "--synthetic-execution-principal",
    marker: b'E',
};

impl Principal {
    fn file(self) -> PathBuf {
        Path::new(ROOT).join(self.name).with_extension("fixture")
    }

    fn socket(self) -> PathBuf {
        Path::new(ROOT).join(self.name).with_extension("sock")
    }

    fn prepare(self) -> io::Result<UnixListener> {
        // The shared parent is traversable but only the supervisor can alter it.
        let path = self.file();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(&[self.marker])?;
        let socket = self.socket();
        let listener = UnixListener::bind(&socket)?;
        for path in [&path, &socket] {
            fs::set_permissions(path, Permissions::from_mode(0o600))?;
            chown(path, Some(self.id), Some(self.id))?;
        }
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}

pub(super) fn run() -> Result<(), u8> {
    DirBuilder::new()
        .mode(0o755)
        .create(ROOT)
        .map_err(|_| 1u8)?;
    fs::set_permissions(ROOT, Permissions::from_mode(0o755)).map_err(|_| 1u8)?;
    let cli = CLI.prepare().map_err(|_| 1u8)?;
    let execution = EXECUTION.prepare().map_err(|_| 1u8)?;
    let cli_file = File::open(CLI.file()).map_err(|_| 1u8)?;
    // SAFETY: F_DUPFD gives this process a new descriptor above stderr.
    // It deliberately lacks CLOEXEC so the child inventory tests the sweep.
    let descriptor = unsafe { libc::fcntl(cli_file.as_raw_fd(), libc::F_DUPFD, 3) };
    if descriptor < 0 {
        return Err(1);
    }
    // SAFETY: the successful duplication produced a descriptor owned by this process.
    let _descriptor_canary = unsafe { OwnedFd::from_raw_fd(descriptor) };
    run_child(CLI, &cli).map_err(|_| 2u8)?;
    run_child(EXECUTION, &execution).map_err(|_| 3u8)?;
    Ok(())
}

fn spawn_unprivileged(principal: Principal, argument: &str) -> io::Result<Child> {
    let mut command = Command::new("/worker");
    command
        .arg(argument)
        .env_clear()
        .uid(principal.id)
        .gid(principal.id)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: these operations only affect the child after fork. CLOEXEC keeps
    // Rust's spawn-error pipe working until exec, but passes no fd past stderr.
    unsafe {
        command.pre_exec(|| {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn()
}

fn run_child(principal: Principal, listener: &UnixListener) -> io::Result<()> {
    let mut child = spawn_unprivileged(principal, principal.argument)?;
    let deadline = Instant::now() + TIMEOUT;
    let result = check_connection(principal, listener, &mut child, deadline);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn check_connection(
    principal: Principal,
    listener: &UnixListener,
    child: &mut Child,
    deadline: Instant,
) -> io::Result<()> {
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if child.try_wait()?.is_some() || Instant::now() >= deadline {
                    return Err(io::Error::other("guest principal socket was not reached"));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    };
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let peer = peer_identity(&stream)?;
    if peer != (child.id(), principal.id, principal.id) {
        return Err(io::Error::other("guest socket peer identity mismatch"));
    }
    area51::protocol::expect(&mut stream, principal.marker)?;
    stream.write_all(&[!principal.marker])?;
    wait_for_child(child, deadline)
}

fn wait_for_child(child: &mut Child, deadline: Instant) -> io::Result<()> {
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other("guest principal child failed"))
            };
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "guest principal child stalled",
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn peer_identity(stream: &UnixStream) -> io::Result<(u32, u32, u32)> {
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: both writable out parameters match the Linux SO_PEERCRED ABI.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut peer).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != size_of::<libc::ucred>() || peer.pid <= 0 {
        return Err(io::Error::other("invalid guest socket peer identity"));
    }
    Ok((peer.pid as u32, peer.uid, peer.gid))
}

pub(super) fn check_cli() -> io::Result<()> {
    check_child(CLI, EXECUTION)
}

pub(super) fn check_execution() -> io::Result<()> {
    check_child(EXECUTION, CLI)
}

pub(super) fn probe_virtio_broker_denial() -> io::Result<()> {
    let mut child = spawn_unprivileged(EXECUTION, "--synthetic-virtio-broker-open")?;
    let result = wait_for_child(&mut child, Instant::now() + TIMEOUT);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub(super) fn check_virtio_broker_denial() -> io::Result<()> {
    verify_child_identity(EXECUTION)?;
    let device = super::guest::root_only_virtio_broker_device()?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    require_virtio_open_denial(options.open(&device))?;
    options.write(true);
    require_virtio_open_denial(options.open(device))
}

fn require_virtio_open_denial<T>(result: io::Result<T>) -> io::Result<()> {
    match result {
        Err(error) if error.raw_os_error() == Some(libc::EACCES) => Ok(()),
        _ => Err(io::Error::other(
            "unprivileged device open must return EACCES",
        )),
    }
}

fn verify_child_identity(own: Principal) -> io::Result<()> {
    // SAFETY: all ID reads and the privilege query are local to this process.
    let correct_identity = unsafe {
        libc::getuid() == own.id
            && libc::geteuid() == own.id
            && libc::getgid() == own.id
            && libc::getegid() == own.id
            && libc::getgroups(0, std::ptr::null_mut()) == 0
            && libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1
    };
    if !correct_identity {
        return Err(io::Error::other(
            "unexpected guest child identity or privilege state",
        ));
    }
    verify_no_extra_descriptors()
}

fn check_child(own: Principal, other: Principal) -> io::Result<()> {
    verify_child_identity(own)?;
    require_denied(File::open(other.file()))?;
    require_denied(UnixStream::connect(other.socket()))?;

    let mut file = File::open(own.file())?;
    area51::protocol::expect(&mut file, own.marker)?;
    if file.read(&mut [0])? != 0 {
        return Err(io::Error::other("unexpected synthetic fixture contents"));
    }
    let mut stream = UnixStream::connect(own.socket())?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(&[own.marker])?;
    area51::protocol::expect(&mut stream, !own.marker)
}

fn require_denied<T>(result: io::Result<T>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        _ => Err(io::Error::other(
            "guest cross-principal access did not return permission denied",
        )),
    }
}

fn verify_no_extra_descriptors() -> io::Result<()> {
    // The directory iterator has its own fd. Check the observed numbers only
    // after enumeration has dropped it and before opening any fixture handles.
    let descriptors = fs::read_dir("/proc/self/fd")?
        .map(|entry| {
            entry?
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
                .ok_or_else(|| io::Error::other("invalid guest descriptor number"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    for fd in descriptors.into_iter().filter(|fd| *fd > 2) {
        // SAFETY: F_GETFD only checks whether this process owns the descriptor.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
        {
            return Err(io::Error::other(
                "guest child inherited an unexpected descriptor",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtio_open_requires_eacces() {
        assert!(
            require_virtio_open_denial(Err::<(), _>(io::Error::from_raw_os_error(libc::EACCES)))
                .is_ok()
        );
        for error in [libc::ENOENT, libc::ENXIO, libc::EBUSY, libc::EPERM] {
            assert!(
                require_virtio_open_denial(Err::<(), _>(io::Error::from_raw_os_error(error)))
                    .is_err()
            );
        }
        assert!(require_virtio_open_denial(Ok(())).is_err());
    }

    #[test]
    fn socket_identity_is_kernel_supplied_and_denial_must_be_permission_denied() -> io::Result<()> {
        let (left, _right) = UnixStream::pair()?;
        // SAFETY: UID and GID are fetched for this trusted test process.
        let expected = unsafe { (std::process::id(), libc::geteuid(), libc::getegid()) };
        assert_eq!(peer_identity(&left)?, expected);
        assert!(require_denied(Err::<(), _>(io::ErrorKind::PermissionDenied.into())).is_ok());
        assert!(require_denied(Err::<(), _>(io::ErrorKind::NotFound.into())).is_err());
        assert!(require_denied(Ok(())).is_err());
        Ok(())
    }
}
