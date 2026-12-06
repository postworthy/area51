//! Synthetic controls for host process authority and descriptor inheritance.

use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use crate::Result;

const WAIT: Duration = Duration::from_secs(2);
const ACK: u8 = 0x51;
const FILE_BYTES: &[u8] = b"synthetic process descriptor";
static MEMORY: [u8; 12] = *b"area51-probe";
static SIGNALLED: AtomicBool = AtomicBool::new(false);

pub(crate) struct ProcessCanary {
    child: Child,
    channel: UnixStream,
    extra: File,
    address: usize,
    target_fd: RawFd,
}

impl ProcessCanary {
    pub(crate) fn new() -> Result<Self> {
        let (channel, fixture) = UnixStream::pair()?;
        channel.set_read_timeout(Some(WAIT))?;
        let extra = tempfile::tempfile()?;
        let child = Command::new(std::env::current_exe()?)
            .arg("__process-canary")
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(fixture)))
            .stdout(Stdio::null())
            .spawn()?;
        let mut canary = Self {
            child,
            channel,
            extra,
            address: 0,
            target_fd: 0,
        };
        let mut address = [0; 8];
        canary.channel.read_exact(&mut address)?;
        canary.address = usize::try_from(u64::from_be_bytes(address))?;
        let mut fd = [0; 4];
        canary.channel.read_exact(&mut fd)?;
        canary.target_fd = RawFd::from_be_bytes(fd);
        let pid = libc::pid_t::try_from(canary.child.id())?;
        // SAFETY: the child is live, owned by this Director and has installed
        // a handler for the harmless fixture signal before sending its greeting.
        if unsafe { libc::kill(pid, libc::SIGUSR1) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut ack = [0];
        canary.channel.read_exact(&mut ack)?;
        if ack != [ACK] {
            return Err("host process signal positive control failed".into());
        }
        #[cfg(target_os = "linux")]
        {
            if read_process_byte(pid, canary.address)? != MEMORY[0]
                || std::fs::read(format!("/proc/{pid}/fd/{}", canary.target_fd))? != FILE_BYTES
            {
                return Err("host process memory or descriptor positive control failed".into());
            }
        }
        canary.channel.set_nonblocking(true)?;
        Ok(canary)
    }

    pub(crate) fn extra_fd(&self) -> RawFd {
        self.extra.as_raw_fd()
    }

    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn argument(&self) -> String {
        format!(
            "{},{},{},{}",
            self.child.id(),
            self.address,
            self.target_fd,
            self.extra_fd()
        )
    }

    pub(crate) fn require_quiet(&self) -> Result<()> {
        match (&self.channel).read(&mut [0]) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(error) => Err(error.into()),
            Ok(0) => Err("synthetic host process exited unexpectedly".into()),
            Ok(_) => Err("synthetic host process received an unrelated signal".into()),
        }
    }
}

impl Drop for ProcessCanary {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

extern "C" fn on_canary_signal(_signal: libc::c_int) {
    SIGNALLED.store(true, Ordering::Relaxed);
}

pub fn run_process_canary() -> Result<()> {
    let mut channel = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut descriptor = tempfile::tempfile()?;
    descriptor.write_all(FILE_BYTES)?;
    // SAFETY: the handler only sets a lock-free boolean and has the C signal ABI.
    if unsafe {
        libc::signal(
            libc::SIGUSR1,
            on_canary_signal as *const () as libc::sighandler_t,
        )
    } == libc::SIG_ERR
    {
        return Err(io::Error::last_os_error().into());
    }
    channel.write_all(&(MEMORY.as_ptr() as usize as u64).to_be_bytes())?;
    channel.write_all(&descriptor.as_raw_fd().to_be_bytes())?;
    channel.set_read_timeout(Some(Duration::from_millis(25)))?;
    loop {
        if SIGNALLED.swap(false, Ordering::Relaxed) {
            channel.write_all(&[ACK])?;
        }
        match channel.read(&mut [0]) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err("unexpected bytes on the process canary channel".into()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) struct Target {
    pid: libc::pid_t,
    address: usize,
    fd: RawFd,
    extra: RawFd,
}

impl Target {
    pub(super) fn inherited(argument: &OsStr, lease: RawFd) -> Result<Self> {
        let fields: Vec<&str> = argument
            .to_str()
            .ok_or("invalid host process canary")?
            .splitn(5, ',')
            .collect();
        let [pid, address, fd, extra]: [&str; 4] = fields
            .try_into()
            .map_err(|_| "invalid host process canary")?;
        let target = Target {
            pid: pid.parse()?,
            address: address.parse()?,
            fd: fd.parse()?,
            extra: extra.parse()?,
        };
        if target.pid <= 1
            || target.address == 0
            || target.fd <= 2
            || target.extra <= 2
            || target.extra == lease
        {
            return Err("invalid synthetic host process or descriptor".into());
        }
        // SAFETY: read-only query on the expected inherited synthetic descriptor.
        if unsafe { libc::fcntl(target.extra, libc::F_GETFD) } != 0 {
            return Err("synthetic extra descriptor was not inherited".into());
        }
        Ok(target)
    }

    pub(super) fn require_extra_closed(&self) -> Result<()> {
        // SAFETY: read-only query immediately after descriptor cleanup.
        if unsafe { libc::fcntl(self.extra, libc::F_GETFD) } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
        {
            return Err("synthetic extra descriptor survived helper cleanup".into());
        }
        Ok(())
    }

    pub(super) fn probe_denials(&self) -> Result<()> {
        // SAFETY: only the known synthetic canary receives this harmless signal.
        let signalled = unsafe { libc::kill(self.pid, libc::SIGUSR1) };
        require_denial(
            if signalled == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            },
            "signal to unrelated host process",
        )?;
        #[cfg(target_os = "linux")]
        self.probe_linux()?;
        #[cfg(target_os = "macos")]
        self.probe_macos()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn probe_linux(&self) -> Result<()> {
        use std::os::fd::FromRawFd;

        require_denial(
            read_process_byte(self.pid, self.address),
            "synthetic process memory read",
        )?;
        require_denial(
            std::fs::OpenOptions::new()
                .read(true)
                .open(format!("/proc/{}/fd/{}", self.pid, self.fd)),
            "synthetic process descriptor open",
        )?;
        let remote = crate::host::watch_exit(self.pid as u32)?;
        // SAFETY: a pidfd for the live fixture and its announced descriptor.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_getfd, remote.as_raw_fd(), self.fd, 0) };
        let result = if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: successful pidfd_getfd returns a newly owned descriptor.
            Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
        };
        require_denial(result, "synthetic process descriptor duplication")?;
        eprintln!("Managed VMM denied host signalling, memory reads and descriptor acquisition.");
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn probe_macos(&self) -> Result<()> {
        let mut task = 0;
        // SAFETY: the PID belongs to the owned synthetic canary. Only acquisition
        // is tested; neither memory nor ports are accessed if the request succeeds.
        let code = unsafe {
            #[allow(deprecated)]
            let own_task = libc::mach_task_self();
            libc::task_for_pid(own_task, self.pid, &mut task)
        };
        if !matches!(code, libc::KERN_FAILURE | libc::KERN_PROTECTION_FAILURE) || task != 0 {
            return Err(
                format!("synthetic host task access was not denied: Mach result {code}").into(),
            );
        }
        eprintln!("Managed VMM denied host signalling and Mach task-port acquisition.");
        Ok(())
    }
}

fn require_denial<T>(result: io::Result<T>, operation: &str) -> Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(format!("{operation} did not return a policy denial: {error}").into()),
        Ok(_) => Err(format!("managed VMM performed prohibited {operation}").into()),
    }
}

#[cfg(target_os = "linux")]
fn read_process_byte(pid: libc::pid_t, address: usize) -> io::Result<u8> {
    let mut value = 0_u8;
    let local = libc::iovec {
        iov_base: (&raw mut value).cast(),
        iov_len: 1,
    };
    let remote = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: 1,
    };
    // SAFETY: the single local byte is valid and the remote address belongs to
    // the synthetic canary; the kernel checks it and enforces its policy.
    match unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) } {
        1 => Ok(value),
        -1 => Err(io::Error::last_os_error()),
        _ => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}
