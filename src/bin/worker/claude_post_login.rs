//! Synthetic credential-custody exercise. Neither child is a provider CLI.

use area51::protocol::{
    self as p, CLAUDE_POST_LOGIN_ABORT, CLAUDE_POST_LOGIN_ADMIT, CLAUDE_POST_LOGIN_CUSTODY,
    CLAUDE_POST_LOGIN_NONCE_BYTES, CLAUDE_POST_LOGIN_TASK, CONTRACTOR_FAILED, REPLY,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use super::claude_terminal::{
    DeadlineIo, read_settings, set_nonblocking, verify_no_extra_descriptors, wait_for_status,
};

pub(super) const LOGIN_CHILD: &str = "--synthetic-claude-login-custodian";
pub(super) const TASK_CHILD: &str = "--synthetic-claude-post-login-task";
const ROOT: &str = "/dev/shm/area51-post-login";
const PRIVATE: &str = "/dev/shm/area51-post-login/login";
const CREDENTIAL: &str = "/dev/shm/area51-post-login/login/.credentials.json";
const SYNTHETIC_CREDENTIAL: &[u8] = b"AREA51_SYNTHETIC_ONLY_NOT_A_PROVIDER_CREDENTIAL\n";
const LOGIN_UID: u32 = 1000;
const TASK_UID: u32 = 1001;
const PROBE_FD: i32 = 64;
type PhaseError = (u8, io::Error);

#[derive(Debug)]
enum Admission {
    Abort,
    Task(Vec<u8>),
}

pub(super) fn run(broker: &mut (impl Read + Write + AsRawFd)) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let fd = broker.as_raw_fd();
    let flags = set_nonblocking(fd)?;
    let outcome = run_proof(&mut DeadlineIo::new(broker, deadline), deadline);
    if let Err((stage, _)) = &outcome {
        let short = Instant::now() + Duration::from_millis(100);
        let _ = DeadlineIo::new(broker, short).write_all(&[CONTRACTOR_FAILED, *stage]);
    }
    // SAFETY: fd still refers to the exclusively borrowed broker.
    let restored = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    outcome.map_err(|(_, error)| error)?;
    if restored == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn run_proof(broker: &mut (impl Read + Write), deadline: Instant) -> Result<(), PhaseError> {
    let policy = read_settings().map_err(|error| (1, error))?;
    let fixture = Fixture::prepare().map_err(|error| (2, error))?;
    let held_credential = fixture.hold_descriptor().map_err(|error| (2, error))?;
    let mut login = child_command(LOGIN_UID, LOGIN_CHILD)
        .spawn()
        .map_err(|error| (3, error))?;
    require_clean_exit(&mut login, deadline).map_err(|error| (3, error))?;

    broker
        .write_all(&[REPLY, CLAUDE_POST_LOGIN_CUSTODY])
        .map_err(|error| (4, error))?;
    p::write_bounded_bytes(broker, &policy).map_err(|error| (4, error))?;
    // No task exists yet. No assignment is even read until explicit admission.
    let Admission::Task(marker) = read_admission(broker)? else {
        drop(held_credential);
        drop(fixture);
        return broker
            .write_all(&[REPLY, CLAUDE_POST_LOGIN_ABORT])
            .map_err(|error| (8, error));
    };
    let digest = run_task(&marker, deadline).map_err(|error| (7, error))?;
    drop(held_credential);
    drop(fixture);
    broker.write_all(&[REPLY, 0]).map_err(|error| (8, error))?;
    broker.write_all(&digest).map_err(|error| (8, error))
}

fn read_admission(input: &mut impl Read) -> Result<Admission, PhaseError> {
    match p::read::<1>(input).map_err(|error| (5, error))? {
        [CLAUDE_POST_LOGIN_ABORT] => return Ok(Admission::Abort),
        [CLAUDE_POST_LOGIN_ADMIT] => {}
        _ => {
            return Err((
                5,
                io::Error::other("wrong synthetic post-login admission control"),
            ));
        }
    }
    let marker = p::read_bounded_bytes(input).map_err(|error| (6, error))?;
    if !is_task_marker(&marker) {
        return Err((
            6,
            io::Error::other("wrong synthetic post-login assignment marker"),
        ));
    }
    Ok(Admission::Task(marker))
}

fn is_task_marker(marker: &[u8]) -> bool {
    marker
        .strip_prefix(CLAUDE_POST_LOGIN_TASK)
        .is_some_and(|nonce| {
            nonce.len() == CLAUDE_POST_LOGIN_NONCE_BYTES && nonce.iter().any(|&byte| byte != 0)
        })
}

struct Fixture;

impl Fixture {
    fn prepare() -> io::Result<Self> {
        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: static C path and writable statfs storage. Only read on success.
        if unsafe { libc::statfs(c"/dev/shm".as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful statfs initialized the entire output.
        if i128::from(unsafe { stat.assume_init() }.f_type) != i128::from(libc::TMPFS_MAGIC) {
            return Err(io::Error::other("synthetic credential store is not tmpfs"));
        }
        DirBuilder::new().mode(0o700).create(ROOT)?;
        let fixture = Self;
        DirBuilder::new().mode(0o700).create(PRIVATE)?;
        let mut credential = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(CREDENTIAL)?;
        credential.write_all(SYNTHETIC_CREDENTIAL)?;
        fs::set_permissions(CREDENTIAL, Permissions::from_mode(0o600))?;
        chown(CREDENTIAL, Some(LOGIN_UID), Some(LOGIN_UID))?;
        fs::set_permissions(PRIVATE, Permissions::from_mode(0o700))?;
        chown(PRIVATE, Some(LOGIN_UID), Some(LOGIN_UID))?;
        fs::set_permissions(ROOT, Permissions::from_mode(0o711))?;
        Ok(fixture)
    }

    fn hold_descriptor(&self) -> io::Result<OwnedFd> {
        let credential = open_credential()?;
        // SAFETY: F_DUPFD returns a new independent descriptor. Deliberately
        // leave CLOEXEC unset so the child's sweep has a live receipt to deny.
        let raw = unsafe { libc::fcntl(credential.as_raw_fd(), libc::F_DUPFD, PROBE_FD) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: this was returned fresh by F_DUPFD.
        let held = unsafe { OwnedFd::from_raw_fd(raw) };
        if raw != PROBE_FD {
            return Err(io::Error::other(
                "synthetic credential descriptor slot unavailable",
            ));
        }
        Ok(held)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(CREDENTIAL);
        let _ = fs::remove_dir(PRIVATE);
        let _ = fs::remove_dir(ROOT);
    }
}

fn open_credential() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(CREDENTIAL)
}

fn child_command(uid: u32, arg: &'static str) -> Command {
    let mut command = Command::new("/worker");
    command
        .arg(arg)
        .env_clear()
        .current_dir("/")
        .uid(uid)
        .gid(uid)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: child-only syscalls preserve Rust's spawn-error pipe up to exec.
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
    command
}

fn require_clean_exit(child: &mut Child, deadline: Instant) -> io::Result<()> {
    match wait_for_status(child, deadline) {
        Ok(status) if status.success() => Ok(()),
        Ok(_) => Err(io::Error::other(
            "synthetic post-login principal rejected its boundary",
        )),
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
    }
}

fn run_task(marker: &[u8], deadline: Instant) -> io::Result<[u8; 32]> {
    let mut child = child_command(TASK_UID, TASK_CHILD)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = (|| {
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing task input pipe"))?;
        // One fixed small marker fits the empty pipe without blocking.
        input.write_all(marker)?;
        drop(input);
        require_clean_exit(&mut child, deadline)?;
        let mut output = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing task output pipe"))?;
        let digest = p::read::<32>(&mut output)?;
        if digest != task_digest(marker) || output.read(&mut [0])? != 0 {
            return Err(io::Error::other("synthetic task returned the wrong digest"));
        }
        Ok(digest)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn task_digest(marker: &[u8]) -> [u8; 32] {
    Sha256::digest(marker).into()
}

fn require_role(uid: u32) -> io::Result<()> {
    // SAFETY: these operations query only the current child's identity.
    let expected = unsafe {
        libc::getuid() == uid
            && libc::geteuid() == uid
            && libc::getgid() == uid
            && libc::getegid() == uid
            && libc::getgroups(0, std::ptr::null_mut()) == 0
            && libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1
    };
    if !expected || std::env::vars_os().next().is_some() {
        return Err(io::Error::other(
            "unexpected synthetic post-login principal",
        ));
    }
    verify_no_extra_descriptors()
}

pub(super) fn login_child() -> io::Result<()> {
    require_role(LOGIN_UID)?;
    let directory = fs::symlink_metadata(PRIVATE)?;
    let credential = open_credential()?;
    let metadata = credential.metadata()?;
    if !directory.is_dir()
        || directory.uid() != LOGIN_UID
        || directory.gid() != LOGIN_UID
        || directory.mode() & 0o7777 != 0o700
        || !metadata.is_file()
        || metadata.uid() != LOGIN_UID
        || metadata.gid() != LOGIN_UID
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::other(
            "unexpected synthetic credential ownership or mode",
        ));
    }
    let mut content = Vec::new();
    credential
        .take((SYNTHETIC_CREDENTIAL.len() + 1) as u64)
        .read_to_end(&mut content)?;
    if content != SYNTHETIC_CREDENTIAL {
        return Err(io::Error::other("unexpected synthetic credential"));
    }
    Ok(())
}

pub(super) fn task_child() -> io::Result<()> {
    require_role(TASK_UID)?;
    require_denied(open_credential())?;
    require_denied(fs::read_dir(PRIVATE))?;
    // SAFETY: getppid queries the supervising worker, which still holds slot 64.
    let supervisor = unsafe { libc::getppid() };
    if supervisor < 1 {
        return Err(io::Error::other("missing synthetic custody supervisor"));
    }
    let ref_path = format!("/proc/{supervisor}/fd/{PROBE_FD}");
    require_denied(File::open(Path::new(&ref_path)))?;
    let mut marker = Vec::new();
    io::stdin()
        .take((CLAUDE_POST_LOGIN_TASK.len() + CLAUDE_POST_LOGIN_NONCE_BYTES + 1) as u64)
        .read_to_end(&mut marker)?;
    if !is_task_marker(&marker) {
        return Err(io::Error::other("wrong synthetic task marker"));
    }
    io::stdout().write_all(&task_digest(&marker))
}

fn require_denied<T>(result: io::Result<T>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        _ => Err(io::Error::other(
            "synthetic task did not observe kernel permission denial",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incorrect_admission_never_reads_the_assignment() {
        let mut invalid = [REPLY, 0xff, 0xff].as_slice();
        assert_eq!(read_admission(&mut invalid).unwrap_err().0, 5);
        assert_eq!(invalid, [0xff, 0xff]);
        let mut aborted = [CLAUDE_POST_LOGIN_ABORT, 0xff].as_slice();
        assert!(matches!(read_admission(&mut aborted), Ok(Admission::Abort)));
        assert_eq!(aborted, [0xff]);
    }

    #[test]
    fn correct_admission_still_requires_exact_marker() {
        let mut wrong = vec![CLAUDE_POST_LOGIN_ADMIT];
        p::write_bounded_bytes(&mut wrong, b"synthetic wrong marker").unwrap();
        assert_eq!(read_admission(&mut wrong.as_slice()).unwrap_err().0, 6);
        let mut right = vec![CLAUDE_POST_LOGIN_ADMIT];
        let mut marker = CLAUDE_POST_LOGIN_TASK.to_vec();
        marker.extend([0; CLAUDE_POST_LOGIN_NONCE_BYTES]);
        assert!(!is_task_marker(&marker));
        *marker.last_mut().unwrap() = 1;
        p::write_bounded_bytes(&mut right, &marker).unwrap();
        assert!(
            matches!(read_admission(&mut right.as_slice()), Ok(Admission::Task(read)) if read == marker)
        );
        assert_ne!(task_digest(&marker), task_digest(b"synthetic wrong marker"));
    }

    #[test]
    fn only_a_kernel_permission_error_is_custody_evidence() {
        assert!(require_denied(Err::<(), _>(io::ErrorKind::PermissionDenied.into())).is_ok());
        assert!(require_denied(Err::<(), _>(io::ErrorKind::NotFound.into())).is_err());
        assert!(require_denied(Ok(())).is_err());
    }
}
