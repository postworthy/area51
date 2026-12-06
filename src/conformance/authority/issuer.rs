//! One exact response from independently maintained custodian records.

use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    mem::MaybeUninit,
    num::NonZeroU64,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::{Duration, Instant},
};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    Challenge, ClockSample, LIFETIME_SECONDS, MAX_RESPONSE, Response, lowercase_hex, read_line,
    signing_bytes,
};
use crate::{Result, package_release::digest_hex};

const MAX_CHALLENGE: usize = 1024;
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RECORD: usize = 2048;
const MAX_KEY: usize = 1024;
const POLICY: &str = "policy.json";
const APPROVAL: &str = "approval.json";
const KEY: &str = "reviewer.pkcs8";

#[cfg_attr(
    not(test),
    allow(dead_code, reason = "Claude login authority is offline only")
)]
pub(crate) mod claude_login;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy<'a> {
    purpose: &'a str,
    active: bool,
    epoch: NonZeroU64,
    valid_until: u64,
    deployment_sha256: &'a str,
    network_scope_sha256: &'a str,
    reviewer_key_sha256: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval<'a> {
    purpose: &'a str,
    epoch: NonZeroU64,
    approved_at: u64,
    expires_at: u64,
    #[serde(borrow)]
    challenge: Challenge<'a>,
}

pub(crate) fn command(directory: &Path) -> Result<()> {
    let stdout = io::stdout();
    let output = RelayPipe::new(stdout.as_fd())?;
    let started = ClockSample::current()?;
    let deadline = Instant::now() + Duration::from_secs(LIFETIME_SECONDS);
    let challenge = {
        let input = io::stdin();
        let _input_lock = input.lock();
        read_line(input.as_fd(), deadline, MAX_CHALLENGE)?
    };
    issue(
        directory,
        &challenge,
        started,
        |response, require_current| output.send(response, RELAY_WRITE_TIMEOUT, require_current),
    )
}

fn issue(
    directory: &Path,
    bytes: &[u8],
    started: ClockSample,
    send: impl FnOnce(&[u8], &dyn Fn() -> Result<()>) -> Result<()>,
) -> Result<()> {
    let challenge = checked_challenge(bytes)?;
    let custody = Custody::open(directory)?;
    let policy_bytes = custody.read(POLICY, MAX_RECORD)?;
    let approval_bytes = custody.read(APPROVAL, MAX_RECORD)?;
    let policy: Policy<'_> = serde_json::from_slice(&policy_bytes)?;
    let approval: Approval<'_> = serde_json::from_slice(&approval_bytes)?;
    let require_current = || {
        custody.require_current(directory)?;
        if custody.read(POLICY, MAX_RECORD)? != policy_bytes
            || custody.read(APPROVAL, MAX_RECORD)? != approval_bytes
        {
            return Err("custodian policy or approval changed during issuance".into());
        }
        let clock = ClockSample::current()?;
        started.require_current(clock, LIFETIME_SECONDS)?;
        let now = clock.epoch_seconds();
        if policy.purpose != "protected-native-authority-policy-v1"
            || approval.purpose != "protected-native-authority-approval-v1"
            || !policy.active
            || now >= policy.valid_until
            || approval.epoch != policy.epoch
            || approval.approved_at > now
            || now >= approval.expires_at
            || approval.expires_at.saturating_sub(approval.approved_at) > LIFETIME_SECONDS
            || policy.deployment_sha256 != challenge.deployment_sha256
            || policy.network_scope_sha256 != challenge.network_scope_sha256
            || approval.challenge != challenge
            || !lowercase_hex(policy.reviewer_key_sha256, 64)
        {
            return Err("no current custodian approval for this exact authority challenge".into());
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    require_current()?;

    let encoded = Zeroizing::new(custody.read(KEY, MAX_KEY)?);
    let key = Ed25519KeyPair::from_pkcs8(&encoded).map_err(|_| "invalid custodian reviewer key")?;
    if digest_hex(&Sha256::digest(key.public_key().as_ref())) != policy.reviewer_key_sha256 {
        return Err("custodian reviewer key differs from its current policy".into());
    }

    // Commit consumption before making any signing or output attempt.
    custody.consume(&challenge.nonce)?;
    require_current()?;
    let signature = key.sign(&signing_bytes(bytes, policy.epoch));
    let mut response = serde_json::to_vec(&Response {
        epoch: policy.epoch,
        signature: digest_hex(signature.as_ref()),
    })?;
    response.push(b'\n');
    send(&response, &require_current)
}

/// The trusted supervisor transfers the exclusive write end of a nonblocking
/// pipe. One bounded response fits within the POSIX atomic write threshold.
struct RelayPipe<'a>(BorrowedFd<'a>);

impl<'a> RelayPipe<'a> {
    fn new(fd: BorrowedFd<'a>) -> Result<Self> {
        let raw = fd.as_raw_fd();
        let mut metadata = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fd is live and metadata points to a writable stat value.
        if unsafe { libc::fstat(raw, metadata.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful fstat initialized the output.
        let metadata = unsafe { metadata.assume_init() };
        if metadata.st_mode & libc::S_IFMT != libc::S_IFIFO {
            return Err("authority issuer stdout requires a dedicated nonblocking pipe".into());
        }
        // SAFETY: raw is an open pipe; these operations do not change its flags.
        let capacity = unsafe { libc::fpathconf(raw, libc::_PC_PIPE_BUF) };
        if capacity < MAX_RESPONSE as libc::c_long {
            return Err("authority issuer pipe must support atomic response writes".into());
        }
        let output = Self(fd);
        output.require_nonblocking()?;
        Ok(output)
    }

    fn require_nonblocking(&self) -> Result<()> {
        // SAFETY: the borrowed pipe remains open while reading its status flags.
        let flags = unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if flags & libc::O_ACCMODE != libc::O_WRONLY || flags & libc::O_NONBLOCK == 0 {
            return Err("authority issuer requires a nonblocking pipe write endpoint".into());
        }
        Ok(())
    }

    fn send(
        &self,
        response: &[u8],
        timeout: Duration,
        require_current: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        if !(1..=MAX_RESPONSE).contains(&response.len()) {
            return Err("authority issuer response exceeds the atomic write bound".into());
        }
        let deadline = Instant::now() + timeout;
        loop {
            remaining(deadline)?;
            self.require_nonblocking()?;
            require_current()?;
            remaining(deadline)?;
            // SAFETY: the descriptor and buffer remain valid through one
            // nonblocking write no larger than this pipe's PIPE_BUF.
            let written = unsafe {
                libc::write(self.0.as_raw_fd(), response.as_ptr().cast(), response.len())
            };
            if written == response.len() as isize {
                return Ok(());
            }
            if written >= 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "incomplete atomic authority response",
                )
                .into());
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::WouldBlock => self.wait_writable(deadline)?,
                io::ErrorKind::Interrupted => {}
                _ => return Err(error.into()),
            }
        }
    }

    fn wait_writable(&self, deadline: Instant) -> io::Result<()> {
        let mut event = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        loop {
            let timeout = i32::try_from(remaining(deadline)?.as_nanos().div_ceil(1_000_000))
                .unwrap_or(i32::MAX);
            // SAFETY: one initialized poll record remains live through poll.
            match unsafe { libc::poll(&raw mut event, 1, timeout) } {
                1 if event.revents == libc::POLLOUT => return Ok(()),
                0 => continue,
                -1 => {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "authority relay pipe unavailable",
                    ));
                }
            }
        }
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "authority relay pipe write timed out",
        ));
    }
    Ok(remaining)
}

fn checked_challenge(bytes: &[u8]) -> Result<Challenge<'_>> {
    if bytes.len() > MAX_CHALLENGE || !bytes.ends_with(b"\n") {
        return Err("invalid authority issuer challenge framing".into());
    }
    let challenge: Challenge<'_> = serde_json::from_slice(bytes)?;
    let Some(operation) = &challenge.operation else {
        return Err("authority issuer requires a commissioning operation".into());
    };
    let Some(disclosure) = challenge.disclosure_sha256 else {
        return Err("authority issuer requires an exact disclosure".into());
    };
    if challenge.purpose != "protected-native-disclosure-review-v1"
        || !matches!(
            operation.boundary,
            "worker-start" | "inference" | "publication"
        )
        || [
            challenge.nonce.as_str(),
            challenge.deployment_sha256,
            challenge.network_scope_sha256,
            disclosure,
            operation.payload_sha256,
        ]
        .into_iter()
        .any(|value| !lowercase_hex(value, 64))
    {
        return Err("invalid protected Native authority scope".into());
    }
    let mut canonical = serde_json::to_vec(&challenge)?;
    canonical.push(b'\n');
    if bytes != canonical {
        return Err("noncanonical protected Native authority challenge".into());
    }
    Ok(challenge)
}

/// Policy changes and responses serialize on the pinned owner-only directory.
/// Every cooperating custodian writer uses this same exclusive flock.
struct Custody(File);

impl Custody {
    fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err("custodian directory requires an absolute local path".into());
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path)?;
        let custody = Self(directory);
        custody.require_current(path)?;
        // SAFETY: self owns a live directory descriptor through issuance.
        if unsafe { libc::flock(custody.0.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        custody.require_current(path)?;
        Ok(custody)
    }

    fn require_current(&self, path: &Path) -> Result<()> {
        let pinned = self.0.metadata()?;
        let named = fs::symlink_metadata(path)?;
        // SAFETY: geteuid accepts no pointers or external state.
        let owner = unsafe { libc::geteuid() };
        if !named.is_dir()
            || named.uid() != owner
            || named.mode() & 0o7777 != 0o700
            || (pinned.dev(), pinned.ino()) != (named.dev(), named.ino())
        {
            return Err("custodian directory must remain the same owner-only directory".into());
        }
        Ok(())
    }

    fn open_at(&self, name: &str, flags: libc::c_int) -> Result<File> {
        let name = CString::new(name)?;
        // SAFETY: the directory and C string are live, names are fixed or
        // derived from validated hex, and the O_CREAT mode is promoted to a
        // C integer for the variadic ABI, including Darwin's 16-bit mode_t.
        let descriptor = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                0o600 as libc::c_uint,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful openat transferred one new descriptor to us.
        let file = unsafe { File::from_raw_fd(descriptor) };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != self.0.metadata()?.uid()
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
        {
            return Err("custodian records require private, singly linked regular files".into());
        }
        Ok(file)
    }

    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        let mut contents = Vec::new();
        self.open_at(name, libc::O_RDONLY)?
            .take(limit as u64 + 1)
            .read_to_end(&mut contents)?;
        if contents.len() > limit {
            return Err("custodian record exceeds its size limit".into());
        }
        Ok(contents)
    }

    fn consume(&self, nonce: &str) -> Result<()> {
        self.create_consumed_marker(&format!("used-{nonce}"))
    }

    /// Called only after an independent, current approval of the exact login
    /// review. This stable receipt outlives attempt nonces, executions and
    /// epochs. The custodian store must be outside the Director restore domain.
    #[allow(
        dead_code,
        reason = "Claude login issuance has no protocol entry point"
    )]
    fn consume_claude_login_issuance(
        &self,
        directory: &Path,
        director: [u8; 16],
        issuance: [u8; 16],
    ) -> Result<()> {
        if director == [0; 16] || issuance == [0; 16] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Claude login receipt requires a Director and an issuance",
            )
            .into());
        }
        self.require_current(directory)?;
        let mut key = Sha256::new();
        key.update(b"AREA51 custodian Claude login issuance v1\0");
        key.update(director);
        key.update(issuance);
        self.create_consumed_marker(&format!(
            "used-claude-login-{}",
            digest_hex(&key.finalize())
        ))?;
        self.require_current(directory)
    }

    fn create_consumed_marker(&self, name: &str) -> Result<()> {
        let marker = self.open_at(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        marker.sync_all()?;
        self.0.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        os::unix::fs::{DirBuilderExt, symlink},
        sync::Barrier,
        thread,
    };

    use serde_json::json;

    use super::*;
    use crate::conformance::authority::{Operation, challenge, verify};

    const EPOCH: u64 = 7;

    struct Fixture {
        directory: tempfile::TempDir,
        started: ClockSample,
        challenge: Vec<u8>,
        public: [u8; 32],
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let directory = tempfile::Builder::new()
                .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .tempdir()?;
            let started = ClockSample::current()?;
            let challenge = challenge(
                &[1; 32],
                &"a".repeat(64),
                &"b".repeat(64),
                Some(&"c".repeat(64)),
                Some(Operation {
                    boundary: "worker-start",
                    payload_sha256: &"d".repeat(64),
                }),
            )?;
            let private = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
                .map_err(|_| "could not generate issuer fixture key")?;
            let public = Ed25519KeyPair::from_pkcs8(private.as_ref())
                .map_err(|_| "could not read issuer fixture key")?
                .public_key()
                .as_ref()
                .try_into()?;
            let fixture = Self {
                directory,
                started,
                challenge,
                public,
            };
            fixture.write(KEY, private.as_ref())?;
            fixture.policy(EPOCH, true)?;
            fixture.approve(EPOCH, fixture.now() + 60)?;
            Ok(fixture)
        }

        fn write(&self, name: &str, contents: &[u8]) -> Result<()> {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(self.directory.path().join(name))?
                .write_all(contents)?;
            Ok(())
        }

        fn now(&self) -> u64 {
            self.started.epoch_seconds()
        }

        fn policy(&self, epoch: u64, active: bool) -> Result<()> {
            self.write(
                POLICY,
                &serde_json::to_vec(&json!({
                    "purpose": "protected-native-authority-policy-v1",
                    "active": active,
                    "epoch": epoch,
                    "valid_until": self.now() + 120,
                    "deployment_sha256": "a".repeat(64),
                    "network_scope_sha256": "b".repeat(64),
                    "reviewer_key_sha256": digest_hex(&Sha256::digest(self.public)),
                }))?,
            )
        }

        fn approve(&self, epoch: u64, expiry: u64) -> Result<()> {
            self.write(
                APPROVAL,
                &serde_json::to_vec(&json!({
                    "purpose": "protected-native-authority-approval-v1",
                    "epoch": epoch,
                    "approved_at": self.now(),
                    "expires_at": expiry,
                    "challenge": serde_json::from_slice::<serde_json::Value>(&self.challenge)?,
                }))?,
            )
        }

        fn issue(&self, challenge: &[u8], output: &mut impl Write) -> Result<()> {
            issue(
                self.directory.path(),
                challenge,
                self.started,
                |response, current| {
                    current()?;
                    output.write_all(response)?;
                    output.flush()?;
                    Ok(())
                },
            )
        }

        fn deny(&self, challenge: &[u8]) {
            let mut written = Vec::new();
            assert!(self.issue(challenge, &mut written).is_err());
            assert!(written.is_empty());
        }

        fn marker(&self) -> std::path::PathBuf {
            self.directory
                .path()
                .join(format!("used-{}", "01".repeat(32)))
        }
    }

    fn claude_receipt_key(director: [u8; 16], issuance: [u8; 16]) -> String {
        let parts: &[&[u8]] = &[
            b"AREA51 custodian Claude login issuance v1\0",
            &director,
            &issuance,
        ];
        digest_hex(&Sha256::digest(parts.concat()))
    }

    #[test]
    fn claude_login_issuance_denies_a_fresh_attempt_nonce_after_reopen() -> Result<()> {
        let directory = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()?;
        let path = directory.path();
        let director = [2; 16];
        let issuance = [3; 16];
        let first_nonce = digest_hex(&[4; 32]);
        let next_nonce = digest_hex(&[5; 32]);
        let receipt = format!(
            "used-claude-login-{}",
            claude_receipt_key(director, issuance)
        );
        {
            let custody = Custody::open(path)?;
            custody.consume(&first_nonce)?;
            custody.consume_claude_login_issuance(path, director, issuance)?;
        }
        let custody = Custody::open(path)?;
        assert!(custody.read(&receipt, 0)?.is_empty());
        assert!(custody.consume(&first_nonce).is_err());
        custody.consume(&next_nonce)?;
        let duplicate = custody
            .consume_claude_login_issuance(path, director, issuance)
            .unwrap_err();
        assert_eq!(
            duplicate.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read_dir(path)?.count(), 3);
        Ok(())
    }

    #[test]
    fn claude_login_receipt_is_scoped_by_director_issuance_and_purpose() -> Result<()> {
        let directory = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()?;
        let path = directory.path();
        let custody = Custody::open(path)?;
        let director = [2; 16];
        let issuance = [3; 16];
        // Even an existing ordinary nonce marker with the same hash cannot
        // consume the Claude login issuance in the separate namespace.
        custody.consume(&claude_receipt_key(director, issuance))?;
        custody.consume_claude_login_issuance(path, director, issuance)?;
        custody.consume_claude_login_issuance(path, [8; 16], issuance)?;
        custody.consume_claude_login_issuance(path, director, [9; 16])?;
        assert!(
            custody
                .consume_claude_login_issuance(path, [0; 16], issuance)
                .is_err()
        );
        assert!(
            custody
                .consume_claude_login_issuance(path, director, [0; 16])
                .is_err()
        );
        assert_eq!(fs::read_dir(path)?.count(), 4);
        Ok(())
    }

    #[test]
    fn claude_login_denies_existing_marker_and_replaced_custody() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("custody");
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let director = [2; 16];
        let issuance = [3; 16];
        let key = claude_receipt_key(director, issuance);
        let receipt = path.join(format!("used-claude-login-{key}"));
        let canary = directory.path().join("outside-canary");
        fs::write(&canary, b"synthetic canary")?;
        symlink(&canary, &receipt)?;
        let custody = Custody::open(&path)?;
        assert!(
            custody
                .consume_claude_login_issuance(&path, director, issuance)
                .is_err()
        );
        assert_eq!(fs::read(&canary)?, b"synthetic canary");

        let moved = directory.path().join("original");
        fs::rename(&path, &moved)?;
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        assert!(
            custody
                .consume_claude_login_issuance(&path, director, [9; 16])
                .is_err()
        );
        assert_eq!(fs::read_dir(&path)?.count(), 0);
        assert_eq!(fs::read_dir(&moved)?.count(), 1);
        Ok(())
    }

    #[test]
    fn issuer_exact_review_allows_only_one_concurrent_response() -> Result<()> {
        let fixture = Fixture::new()?;
        let barrier = Barrier::new(2);
        let successful = thread::scope(|scope| {
            let issue_together = || {
                let mut out = Vec::new();
                barrier.wait();
                fixture
                    .issue(&fixture.challenge, &mut out)
                    .map(|()| out)
                    .ok()
            };
            let a = scope.spawn(issue_together);
            let b = scope.spawn(issue_together);
            [a.join().unwrap(), b.join().unwrap()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
        });
        assert_eq!(successful.len(), 1);
        assert_eq!(
            verify(&fixture.public, &fixture.challenge, &successful[0])?.get(),
            EPOCH
        );
        assert!(fixture.marker().is_file());
        fixture.deny(&fixture.challenge);
        Ok(())
    }

    #[test]
    fn issuer_denies_changed_scope_previous_epoch_stale_or_revoked_approval() -> Result<()> {
        let fixture = Fixture::new()?;
        let exact = std::str::from_utf8(&fixture.challenge)?;
        for (before, after) in [
            ("a".repeat(64), "8".repeat(64)),
            ("b".repeat(64), "8".repeat(64)),
            ("c".repeat(64), "8".repeat(64)),
            ("d".repeat(64), "8".repeat(64)),
            ("01".repeat(32), "80".repeat(32)),
            ("worker-start".into(), "publication".into()),
            ("worker-start".into(), "unrecognized".into()),
            (
                "protected-native-disclosure-review-v1".into(),
                "claude-login-issuance-v1".into(),
            ),
        ] {
            fixture.deny(exact.replacen(&before, &after, 1).as_bytes());
        }
        fixture.policy(EPOCH + 1, true)?;
        fixture.deny(&fixture.challenge);
        fixture.policy(EPOCH, false)?;
        fixture.deny(&fixture.challenge);
        fixture.policy(EPOCH, true)?;
        fixture.approve(EPOCH, fixture.now())?;
        fixture.deny(&fixture.challenge);
        fs::remove_file(fixture.directory.path().join(APPROVAL))?;
        fixture.deny(&fixture.challenge);
        assert!(!fixture.marker().exists());
        Ok(())
    }

    #[test]
    fn issuer_denies_uncommittable_marker_and_consumes_on_output_failure() -> Result<()> {
        struct NoOutput;
        impl Write for NoOutput {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                unreachable!()
            }
        }

        let fixture = Fixture::new()?;
        let marker = fixture.marker();
        fs::create_dir(&marker)?;
        fixture.deny(&fixture.challenge);
        fs::remove_dir(&marker)?;
        assert!(fixture.issue(&fixture.challenge, &mut NoOutput).is_err());
        assert!(marker.is_file());
        fixture.deny(&fixture.challenge);

        let fixture = Fixture::new()?;
        let policy = fixture.directory.path().join(POLICY);
        fs::rename(&policy, fixture.directory.path().join("old-policy"))?;
        symlink("old-policy", &policy)?;
        fixture.deny(&fixture.challenge);
        assert!(!fixture.marker().exists());
        Ok(())
    }

    fn enable_nonblocking(writer: &impl AsFd) -> io::Result<()> {
        let fd = writer.as_fd().as_raw_fd();
        // SAFETY: the fixture exclusively owns the live writer.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[test]
    fn issuer_full_relay_pipe_times_out_consumes_nonce_and_releases_policy_lock() -> Result<()> {
        let fixture = Fixture::new()?;
        let (mut reader, mut writer) = io::pipe()?;
        assert!(RelayPipe::new(writer.as_fd()).is_err());
        enable_nonblocking(&writer)?;

        let mut filled = 0;
        for block in [&[0xa5; 4096][..], &[0xa5][..]] {
            loop {
                match writer.write(block) {
                    Ok(0) => return Err("fixture pipe did not accept a fill write".into()),
                    Ok(len) => filled += len,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error.into()),
                }
                assert!(filled < 16 * 1024 * 1024, "unbounded fixture pipe");
            }
        }
        let output = RelayPipe::new(writer.as_fd())?;
        let start = Instant::now();
        let denied = issue(
            fixture.directory.path(),
            &fixture.challenge,
            fixture.started,
            |response, current| output.send(response, Duration::from_millis(40), current),
        )
        .unwrap_err();
        let elapsed = start.elapsed();
        assert_eq!(
            denied.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        assert!((Duration::from_millis(40)..Duration::from_secs(2)).contains(&elapsed));
        assert!(fixture.marker().is_file());
        assert!(Custody::open(fixture.directory.path()).is_ok());
        drop(writer);

        let mut observed = Vec::new();
        reader.read_to_end(&mut observed)?;
        assert_eq!(observed, vec![0xa5; filled]);
        fixture.deny(&fixture.challenge);
        Ok(())
    }

    #[test]
    fn issuer_nonblocking_pipe_sends_one_verifiable_atomic_frame() -> Result<()> {
        let fixture = Fixture::new()?;
        let regular = File::open(fixture.directory.path().join(POLICY))?;
        assert!(RelayPipe::new(regular.as_fd()).is_err());
        let (socket, _peer) = std::os::unix::net::UnixStream::pair()?;
        socket.set_nonblocking(true)?;
        assert!(RelayPipe::new(socket.as_fd()).is_err());
        let (mut reader, writer) = io::pipe()?;
        enable_nonblocking(&writer)?;
        let output = RelayPipe::new(writer.as_fd())?;
        issue(
            fixture.directory.path(),
            &fixture.challenge,
            fixture.started,
            |response, current| output.send(response, Duration::from_millis(100), current),
        )?;
        drop(writer);
        let mut observed = Vec::new();
        reader.read_to_end(&mut observed)?;
        assert_eq!(
            verify(&fixture.public, &fixture.challenge, &observed)?.get(),
            EPOCH
        );
        assert!(fixture.marker().is_file());
        Ok(())
    }

    #[test]
    fn issuer_denies_uncanonical_malformed_unknown_and_duplicate_fields() -> Result<()> {
        let fixture = Fixture::new()?;
        let exact = std::str::from_utf8(&fixture.challenge)?;
        for challenge in [
            exact.trim_end().to_owned(),
            format!(" {exact}"),
            format!("{}\n{{}}\n", exact.trim_end()),
            exact.replacen('{', "{\"extra\":true,", 1),
            exact.replacen('{', "{\"nonce\":\"duplicate\",", 1),
            exact.replacen("\"boundary\"", "\"boundary\":\"inference\",\"boundary\"", 1),
            exact.replacen("\"boundary\"", "\"unknown\":1,\"boundary\"", 1),
        ] {
            fixture.deny(challenge.as_bytes());
        }
        let approval = fs::read_to_string(fixture.directory.path().join(APPROVAL))?;
        for invalid in [
            approval.replacen('{', "{\"unknown\":true,", 1),
            approval.replacen('{', "{\"epoch\":7,", 1),
        ] {
            fixture.write(APPROVAL, invalid.as_bytes())?;
            fixture.deny(&fixture.challenge);
        }
        assert!(!fixture.marker().exists());
        Ok(())
    }
}
