//! Disposable CLI-owned manual prompt joined to a synthetic Director control terminal.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    mem::MaybeUninit,
    num::NonZeroU64,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use area51::protocol::{
    self as p, CLAUDE_LOGIN_TERMINAL, CLAUDE_LOGIN_TERMINAL_FINISH, CLAUDE_TERMINAL_ORG,
    CLAUDE_TERMINAL_POLICY, CONTRACTOR_FAILED, REPLY,
};
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use sha2::{Digest, Sha256};

use super::{
    ManagedPayload, Result,
    destinations::{
        GuestPhase, ReviewedLoginDestinations,
        reviewed_connect::{
            HostPinnedAddress,
            launch_attempt::{Attempt, CustodianPins, DirectorLaunchReview, ReviewedLaunch},
        },
    },
    director, krun, managed_authority,
    organization::ReviewedOrganizationPolicy,
    relay::GuardedBroker,
    require_phase, run_reviewed_probe_with,
    terminal::{open_director_tty, read_challenge, require_foreground},
};
use crate::{
    conformance::authority::issuer::claude_login::{
        LaunchBinding, approval_bytes, challenge_binding, issue_offline,
    },
    ledger::AssignmentGrants,
    package_release::digest_hex,
};

const LABEL: &str = "Managed offline Claude Director terminal";
const READY: &[u8] = b"Offline Claude manual prompt ready. Type AREA51_SYNTHETIC_TERMINAL_INPUT, then Enter. No credentials.\n";
const WAIT: Duration = Duration::from_secs(2);
const ASSIGNMENT: u32 = 117;

pub(crate) fn managed_login_terminal(
    files: krun::ClaudePreflightFiles<'_>,
    revoke: bool,
) -> Result<()> {
    let tty = open_director_tty()?;
    let mut terminal = SilentTerminal::new(tty)?;
    let policy = ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
    policy.verify_staged(CLAUDE_TERMINAL_POLICY)?;
    let route = ReviewedLoginDestinations::new(&policy)?;
    // The only address in the digest is a reserved documentation address.
    // This fixture has no connection operation.
    let pin = HostPinnedAddress::new(&route, GuestPhase::Login, "192.0.2.20:443".parse()?)?;
    let epoch = NonZeroU64::MIN;
    let mut issuance = [0; 16];
    getrandom::fill(&mut issuance).map_err(|_| "offline terminal issuance entropy unavailable")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let expires = now
        .checked_add(60)
        .ok_or("offline terminal expiry overflow")?;
    let expires_at = i64::try_from(expires)?;
    let review = |identity| {
        ReviewedLaunch::new(
            &route,
            &pin,
            DirectorLaunchReview {
                identity,
                assignment: ASSIGNMENT,
                issuance,
                expires_at,
                window_seconds: 10,
            },
        )
    };

    let outcome = run_reviewed_probe_with(
        ManagedPayload::ClaudeLoginHelp(files),
        LABEL,
        true,
        |_, identity| {
            let review = review(identity)?;
            Ok((
                review.ledger_marker()?,
                review.review_digest(),
                AssignmentGrants {
                    expires_at: Some(expires_at),
                    ..AssignmentGrants::default()
                },
            ))
        },
        |broker, ledger, execution, state| {
            let result = (|| -> Result<()> {
                require_foreground(&terminal.file)?;
                let identity = director::with_verified_state(state, false, |_, id| Ok(id))?;
                let review = review(identity)?;
                let binding = LaunchBinding {
                    director: identity,
                    issuance,
                    execution,
                    review_sha256: review.review_digest(),
                    expires_at: expires,
                    epoch,
                    deployment_sha256: Sha256::digest(
                        b"AREA51 offline login terminal fixture only",
                    )
                    .into(),
                    network_scope_sha256: Sha256::digest(
                        b"AREA51 offline login terminal no network",
                    )
                    .into(),
                };
                let custody = state
                    .parent()
                    .ok_or("synthetic custody path absent")?
                    .join("synthetic-custodian");
                let key = prepare_custodian(&custody, &binding)?;
                let pins = CustodianPins {
                    reviewer_key: &key,
                    deployment_sha256: binding.deployment_sha256,
                    network_scope_sha256: binding.network_scope_sha256,
                    epoch,
                };
                let mut attempt = Attempt::begin(state, execution, review, Instant::now())?;
                {
                    let current = managed_authority(
                        ledger,
                        execution,
                        Instant::now() + Duration::from_secs(5),
                    );
                    let mut link = GuardedBroker::new(broker, &current)?;
                    link.write_all(&[CLAUDE_LOGIN_TERMINAL])?;
                    p::write_bounded_bytes(&mut link, b"{}")?;
                    if p::read::<2>(&mut link)? != [CONTRACTOR_FAILED, 2] {
                        return Err("offline terminal failed to deny missing policy".into());
                    }
                    link.write_all(&[CLAUDE_LOGIN_TERMINAL])?;
                    p::write_bounded_bytes(&mut link, policy.staged_bytes())?;
                    require_phase(&mut link)?;
                    policy.verify_staged(&p::read_bounded_bytes(&mut link)?)?;
                    attempt.claim_terminal(&pins, |bytes| {
                        if challenge_binding(bytes)? != binding {
                            return Err("synthetic custodian challenge does not match its independently selected binding".into());
                        }
                        write_record(&custody, "claude-login-approval.json", &approval_bytes(bytes, now)?)?;
                        issue_offline(&custody, bytes)
                    })?;
                    require_foreground(&terminal.file)?;
                    link.write_all(&[REPLY])?;
                    require_phase(&mut link)?;
                }
                terminal.file.write_all(READY)?;
                if revoke {
                    ledger.request_director_stop(execution)?;
                }
                let deadline = Instant::now() + WAIT;
                let current = managed_authority(ledger, execution, deadline);
                let read_tty = terminal.file.try_clone()?;
                let check = || {
                    if Instant::now() >= deadline {
                        return Err("offline Director terminal deadline elapsed".into());
                    }
                    require_foreground(&read_tty)?;
                    current()
                };
                read_challenge(&mut terminal.file, &check)?;
                check()?;
                let mut link = GuardedBroker::new(broker, &current)?;
                link.write_all(&[CLAUDE_LOGIN_TERMINAL_FINISH])?;
                require_phase(&mut link)?;
                p::expect(&mut link, 0)?;
                current()?;
                Ok(())
            })();
            // Treat an expected terminal denial as an exercise outcome so the
            // supervisor must verify actual reap and Stopped before returning it.
            ledger.request_director_stop(execution)?;
            Ok(result)
        },
    )?;
    outcome?;
    println!(
        "Offline Director terminal passed: signed claim, visible CLI prompt, fixed continuation, signed-out guest, and confirmed teardown."
    );
    Ok(())
}

fn prepare_custodian(path: &Path, binding: &LaunchBinding) -> Result<[u8; 32]> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    let private = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "synthetic key unavailable")?;
    let key = Ed25519KeyPair::from_pkcs8(private.as_ref()).map_err(|_| "synthetic key invalid")?;
    let public: [u8; 32] = key.public_key().as_ref().try_into()?;
    write_record(path, "reviewer.pkcs8", private.as_ref())?;
    write_record(
        path,
        "policy.json",
        &serde_json::to_vec(&serde_json::json!({
            "purpose": "protected-native-authority-policy-v1",
            "active": true,
            "epoch": binding.epoch,
            "valid_until": binding.expires_at,
            "deployment_sha256": digest_hex(&binding.deployment_sha256),
            "network_scope_sha256": digest_hex(&binding.network_scope_sha256),
            "reviewer_key_sha256": digest_hex(&Sha256::digest(public)),
        }))?,
    )?;
    Ok(public)
}

fn write_record(path: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path.join(name))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

struct SilentTerminal {
    file: File,
    original: libc::termios,
}

impl SilentTerminal {
    fn new(file: File) -> Result<Self> {
        let mut original = MaybeUninit::uninit();
        // SAFETY: the foreground TTY descriptor is live and the output buffer writable.
        if unsafe { libc::tcgetattr(file.as_raw_fd(), original.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: tcgetattr initialized the full value on success.
        let original: libc::termios = unsafe { original.assume_init() };
        let mut no_echo = original;
        no_echo.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ISIG);
        // SAFETY: the descriptor and termios value remain valid for the call.
        if unsafe { libc::tcsetattr(file.as_raw_fd(), libc::TCSAFLUSH, &no_echo) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { file, original })
    }
}

impl Drop for SilentTerminal {
    fn drop(&mut self) {
        if require_foreground(&self.file).is_ok() {
            // SAFETY: restore the settings from the same live foreground terminal.
            let _ =
                unsafe { libc::tcsetattr(self.file.as_raw_fd(), libc::TCSAFLUSH, &self.original) };
        }
    }
}
