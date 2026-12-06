use std::{
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::net::UnixStream,
    time::Duration,
};

use crate::Result;

// Called only at the single-threaded helper entry point, before opening runtime
// files or loading native libraries. The directory iterator is dropped first.
pub fn close_inherited_fds() -> io::Result<()> {
    close_inherited_fds_except(&[])
}

pub(crate) fn close_inherited_fds_except(keep: &[RawFd]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let fd_directory = "/proc/self/fd";
    #[cfg(target_os = "macos")]
    let fd_directory = "/dev/fd";

    let mut descriptors = Vec::new();
    for entry in fs::read_dir(fd_directory)? {
        let entry = entry?;
        let fd = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<RawFd>().ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        if fd > libc::STDERR_FILENO && !keep.contains(&fd) {
            descriptors.push(fd);
        }
    }
    for fd in descriptors {
        // SAFETY: the raw descriptor came from this process's descriptor table,
        // and the helper has no other threads or owning handles for these FDs.
        if unsafe { libc::close(fd) } != 0 {
            let error = io::Error::last_os_error();
            // The iterator's own descriptor can appear in its listing.
            if error.raw_os_error() != Some(libc::EBADF) {
                return Err(error);
            }
        }
    }
    Ok(())
}

pub fn verify_fd_cleanup(canary: RawFd) -> Result<()> {
    if canary <= libc::STDERR_FILENO {
        return Err("invalid descriptor for runtime preflight".into());
    }
    // SAFETY: F_GETFD reads descriptor flags without dereferencing a pointer.
    let flags = unsafe { libc::fcntl(canary, libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC != 0 {
        return Err("runtime preflight did not inherit its synthetic descriptor".into());
    }
    close_inherited_fds()?;
    // SAFETY: same non-mutating descriptor query, before any new open.
    if unsafe { libc::fcntl(canary, libc::F_GETFD) } != -1
        || io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
    {
        return Err("synthetic descriptor remained open after helper initialization".into());
    }
    Ok(())
}

pub fn probe() -> Result<()> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64" | "aarch64") | ("macos", "aarch64") => {}
        _ => return Err("no qualification backend for this host architecture".into()),
    }
    hypervisor()
}

#[cfg(target_os = "linux")]
fn hypervisor() -> Result<()> {
    use std::fs::OpenOptions;

    // Linux UAPI linux/kvm.h: _IO(KVMIO, 0x00), the argument is unused.
    const KVM_GET_API_VERSION: libc::c_ulong = 0xae00;
    let kvm = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|err| format!("cannot open /dev/kvm: {err}"))?;
    // SAFETY: kvm is a live fd and this ioctl takes no pointer arguments.
    let version = unsafe { libc::ioctl(kvm.as_raw_fd(), KVM_GET_API_VERSION, 0) };
    match version {
        12 => Ok(()),
        -1 => Err(format!("KVM_GET_API_VERSION: {}", io::Error::last_os_error()).into()),
        _ => Err(format!("unsupported KVM API version {version}").into()),
    }
}

#[cfg(target_os = "macos")]
fn hypervisor() -> Result<()> {
    let mut supported: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&supported);
    // SAFETY: the output buffer has the advertised size. This is a read-only query.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.hv_support".as_ptr(),
            (&mut supported as *mut libc::c_int).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(format!("kern.hv_support: {}", io::Error::last_os_error()).into());
    }
    if size != std::mem::size_of_val(&supported) || supported != 1 {
        return Err("Hypervisor.framework unavailable".into());
    }
    Ok(())
}

pub(crate) struct ProcessUsage {
    pub(crate) cpu: Duration,
    pub(crate) resident_kib: u64,
}

fn cpu_duration(ticks: u64, nanosecond_numerator: u64, denominator: u64) -> io::Result<Duration> {
    (u128::from(ticks) * u128::from(nanosecond_numerator))
        .checked_div(u128::from(denominator))
        .and_then(|nanos| u64::try_from(nanos).ok())
        .map(Duration::from_nanos)
        .ok_or_else(|| io::Error::other("invalid process CPU clock scale"))
}

#[cfg(target_os = "linux")]
pub(crate) fn process_usage(pid: u32) -> io::Result<ProcessUsage> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // SAFETY: sysconf with these constants reads system configuration only.
    let (clock_ticks, page_bytes) = unsafe {
        (
            libc::sysconf(libc::_SC_CLK_TCK),
            libc::sysconf(libc::_SC_PAGESIZE),
        )
    };
    if clock_ticks <= 0 || page_bytes <= 0 {
        return Err(io::Error::other(
            "Linux process accounting scale unavailable",
        ));
    }
    linux_process_usage(&stat, clock_ticks as u64, page_bytes as u64)
}

#[cfg(target_os = "linux")]
fn linux_process_usage(stat: &str, clock_ticks: u64, page_bytes: u64) -> io::Result<ProcessUsage> {
    let invalid = || io::Error::other("invalid Linux process accounting fields");
    // The parenthesized comm field can itself include spaces or parentheses.
    // After its final delimiter, skip from field 3 to utime/stime (14/15)
    // and then to resident pages (24), excluding child accounting.
    let (_, fields) = stat.rsplit_once(") ").ok_or_else(invalid)?;
    let mut fields = fields.split_ascii_whitespace();
    let user: u64 = fields
        .nth(11)
        .and_then(|v| v.parse().ok())
        .ok_or_else(invalid)?;
    let system: u64 = fields
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(invalid)?;
    let pages: u64 = fields
        .nth(8)
        .and_then(|v| v.parse().ok())
        .ok_or_else(invalid)?;
    Ok(ProcessUsage {
        cpu: cpu_duration(
            user.checked_add(system).ok_or_else(invalid)?,
            1_000_000_000,
            clock_ticks,
        )?,
        resident_kib: pages.checked_mul(page_bytes).ok_or_else(invalid)? / 1024,
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn process_usage(pid: u32) -> io::Result<ProcessUsage> {
    let pid = libc::pid_t::try_from(pid).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v0>::uninit();
    // SAFETY: RUSAGE_INFO_V0 selects the exact type of the writable buffer.
    let rc = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V0, usage.as_mut_ptr().cast()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call filled the exact selected buffer.
    let usage = unsafe { usage.assume_init() };
    let mut timebase = libc::mach_timebase_info { numer: 0, denom: 0 };
    // SAFETY: the kernel receives a pointer to a writable timebase value.
    if unsafe { libc::mach_timebase_info(&mut timebase) } != libc::KERN_SUCCESS {
        return Err(io::Error::other(
            "macOS process accounting scale unavailable",
        ));
    }
    // XNU stores the V0 user and system times in Mach absolute time units.
    let ticks = usage
        .ri_user_time
        .checked_add(usage.ri_system_time)
        .ok_or_else(|| io::Error::other("invalid macOS process accounting fields"))?;
    Ok(ProcessUsage {
        cpu: cpu_duration(ticks, timebase.numer.into(), timebase.denom.into())?,
        resident_kib: usage.ri_resident_size / 1024,
    })
}

pub fn verify_peer(stream: &UnixStream, expected_pid: u32) -> Result<()> {
    #[cfg(target_os = "linux")]
    let (level, option, mut value): (_, _, libc::ucred) = (
        libc::SOL_SOCKET,
        libc::SO_PEERCRED,
        libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        },
    );
    #[cfg(target_os = "macos")]
    let (level, option, mut value): (_, _, libc::pid_t) = (libc::SOL_LOCAL, libc::LOCAL_PEERPID, 0);
    let mut size = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: stream is live and the output buffer matches the option's ABI.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            level,
            option,
            std::ptr::addr_of_mut!(value).cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    #[cfg(target_os = "linux")]
    let pid = value.pid;
    #[cfg(target_os = "macos")]
    let pid = value;
    if size as usize != std::mem::size_of_val(&value) || pid <= 0 || pid as u32 != expected_pid {
        return Err("broker peer is not the provisioned VMM process".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn watch_exit(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a PID and flags, and returns a new owned descriptor.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful pidfd_open returned a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

#[cfg(target_os = "macos")]
pub fn watch_exit(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: kqueue takes no arguments and returns a new owned descriptor.
    let fd = unsafe { libc::kqueue() };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: kqueue returned a fresh descriptor.
    let queue = unsafe { OwnedFd::from_raw_fd(fd) };
    let registration = libc::kevent {
        ident: pid as libc::uintptr_t,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    // SAFETY: one initialized registration, no output buffer, live queue.
    if unsafe {
        libc::kevent(
            fd,
            &raw const registration,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(queue)
}

pub fn wait_for_exit(watch: &OwnedFd) -> io::Result<()> {
    wait_for_exit_within(watch, Duration::from_secs(7))
}

#[cfg(target_os = "linux")]
pub(crate) fn wait_for_exit_within(watch: &OwnedFd, timeout: Duration) -> io::Result<()> {
    let milliseconds =
        i32::try_from(timeout.as_millis()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut poll_fd = libc::pollfd {
        fd: watch.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll receives one initialized record and a finite timeout. The
    // watch only becomes readable for the subscribed process exit.
    match unsafe { libc::poll(&raw mut poll_fd, 1, milliseconds) } {
        1 if poll_fd.revents & (libc::POLLIN | libc::POLLHUP) != 0 => Ok(()),
        0 => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "VMM did not exit after Director termination",
        )),
        -1 => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("unexpected VMM exit watcher event")),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn wait_for_exit_within(watch: &OwnedFd, timeout: Duration) -> io::Result<()> {
    let timeout = libc::timespec {
        tv_sec: libc::time_t::try_from(timeout.as_secs())
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        tv_nsec: timeout.subsec_nanos().into(),
    };
    let mut event = std::mem::MaybeUninit::<libc::kevent>::uninit();
    // SAFETY: the live queue has one registration. kevent may write one event.
    let count = unsafe {
        libc::kevent(
            watch.as_raw_fd(),
            std::ptr::null(),
            0,
            event.as_mut_ptr(),
            1,
            &raw const timeout,
        )
    };
    match count {
        1 => {
            // SAFETY: one event was written to the buffer.
            let event = unsafe { event.assume_init() };
            if event.flags & libc::EV_ERROR == 0 && event.fflags & libc::NOTE_EXIT != 0 {
                Ok(())
            } else {
                Err(io::Error::other("unexpected VMM exit watcher event"))
            }
        }
        0 => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "VMM did not exit after Director termination",
        )),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_process_cpu_clock_without_overflow_or_division_by_zero() {
        assert_eq!(
            cpu_duration(50, 125, 3).unwrap(),
            Duration::from_nanos(2083)
        );
        assert!(cpu_duration(50, 125, 0).is_err());
        assert!(cpu_duration(u64::MAX, 125, 3).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_process_accounting_uses_exact_pid_stat_fields() {
        let stat = "31 (test ) worker) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24";
        let usage = linux_process_usage(stat, 100, 4096).unwrap();
        assert_eq!(usage.cpu, Duration::from_millis(290));
        assert_eq!(usage.resident_kib, 96);
        assert!(linux_process_usage("31 (test) S 4", 100, 4096).is_err());
        assert!(linux_process_usage(stat, 0, 4096).is_err());
    }

    #[test]
    fn each_exit_observation_distinguishes_live_child_and_real_exit() -> io::Result<()> {
        let mut child = std::process::Command::new("/bin/sleep").arg("10").spawn()?;
        let result = (|| {
            let watch = watch_exit(child.id())?;
            let running = wait_for_exit_within(&watch, Duration::ZERO);
            child.kill()?;
            wait_for_exit_within(&watch, Duration::from_secs(2))?;
            assert_eq!(running.unwrap_err().kind(), io::ErrorKind::TimedOut);
            Ok(())
        })();
        let _ = child.kill();
        child.wait()?;
        result
    }

    #[test]
    fn rejects_connection_from_unexpected_process() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("b");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(path).unwrap();
        let (server, _) = listener.accept().unwrap();
        verify_peer(&server, std::process::id()).unwrap();
        assert!(verify_peer(&server, std::process::id() + 1).is_err());
    }
}
