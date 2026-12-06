//! Single-use offline gate for one task-free Claude login launch.

use std::{
    io,
    num::NonZeroU64,
    path::Path,
    time::{Duration, Instant},
};

use area51::capsule::TaskCapsule;
use sha2::{Digest, Sha256};

use super::{HostPinnedAddress, OfflineConnectDecision, ReviewedLoginDestinations, Scope};
use crate::{
    Result,
    conformance::authority::issuer::claude_login::{LaunchBinding, LaunchChallenge},
    director,
    ledger::{ClaudeLoginBinding, Ledger, claude_login_marker},
};

const DOMAIN: &[u8] = b"AREA51 task-free offline Claude Enterprise login attempt v1\0";
const MAX_WINDOW_SECONDS: u32 = 300;

pub(in crate::poc::claude_egress) struct DirectorLaunchReview {
    pub(in crate::poc::claude_egress) identity: [u8; 16],
    pub(in crate::poc::claude_egress) assignment: u32,
    pub(in crate::poc::claude_egress) issuance: [u8; 16],
    pub(in crate::poc::claude_egress) expires_at: i64,
    pub(in crate::poc::claude_egress) window_seconds: u32,
}

pub(in crate::poc::claude_egress) struct ReviewedLaunch<'a> {
    director: DirectorLaunchReview,
    pin: &'a HostPinnedAddress,
    digest: [u8; 32],
}

impl<'a> ReviewedLaunch<'a> {
    pub(in crate::poc::claude_egress) fn new(
        route: &ReviewedLoginDestinations,
        pin: &'a HostPinnedAddress,
        director: DirectorLaunchReview,
    ) -> io::Result<Self> {
        if pin.scope != Scope::from_review(route)
            || director.identity == [0; 16]
            || director.assignment == 0
            || director.issuance == [0; 16]
            || director.expires_at <= 0
            || !(1..=MAX_WINDOW_SECONDS).contains(&director.window_seconds)
        {
            return Err(denied("invalid task-free Claude login launch review"));
        }

        let mut digest = Sha256::new();
        digest.update(DOMAIN);
        digest.update(director.identity);
        digest.update(director.assignment.to_be_bytes());
        digest.update(director.issuance);
        digest.update(director.expires_at.to_be_bytes());
        digest.update(director.window_seconds.to_be_bytes());
        digest.update(pin.scope.review_sha256);
        digest.update(pin.phase.authority().as_bytes());
        digest.update(b"\0");
        digest.update(pin.address.to_string().as_bytes());
        Ok(Self {
            director,
            pin,
            digest: digest.finalize().into(),
        })
    }

    pub(in crate::poc::claude_egress) fn review_digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The existing Director ledger requires a capsule marker. This marker
    /// contains only fixed metadata and must never be staged as a task capsule.
    pub(in crate::poc::claude_egress) fn ledger_marker(&self) -> io::Result<TaskCapsule> {
        claude_login_marker(self.director.assignment)
    }

    fn binding(&self, execution: i64) -> ClaudeLoginBinding {
        ClaudeLoginBinding {
            director: self.director.identity,
            execution,
            assignment: self.director.assignment,
            issuance: self.director.issuance,
            review_digest: self.review_digest(),
            expires_at: self.director.expires_at,
        }
    }

    fn require_current(&self, state: &Path, execution: i64) -> Result<()> {
        director::with_verified_state(state, false, |state, identity| {
            if identity != self.director.identity {
                return Err(denied("Claude login review belongs to a different Director").into());
            }
            Ledger::open_director_read_only(state)?
                .require_claude_login_claim_available(&self.binding(execution))
        })
    }

    fn consume(&self, state: &Path, execution: i64, deadline: Instant) -> Result<()> {
        director::with_verified_state(state, true, |state, identity| {
            if identity != self.director.identity {
                return Err(denied("Claude login review belongs to a different Director").into());
            }
            Ledger::open_for_launch(state)?
                .consume_claude_login_claim(&self.binding(execution), deadline)
        })
    }
}

pub(in crate::poc::claude_egress) struct Attempt<'a> {
    review: ReviewedLaunch<'a>,
    state: &'a Path,
    execution: i64,
    started_at: Instant,
    deadline: Instant,
    claimed: bool,
}

/// The trusted caller selects these pins independently of guest input and the
/// Director's database. No CLI or network transport takes this type.
pub(in crate::poc::claude_egress) struct CustodianPins<'a> {
    pub(in crate::poc::claude_egress) reviewer_key: &'a [u8; 32],
    pub(in crate::poc::claude_egress) deployment_sha256: [u8; 32],
    pub(in crate::poc::claude_egress) network_scope_sha256: [u8; 32],
    pub(in crate::poc::claude_egress) epoch: NonZeroU64,
}

impl<'a> Attempt<'a> {
    pub(in crate::poc::claude_egress) fn begin(
        state: &'a Path,
        execution: i64,
        review: ReviewedLaunch<'a>,
        now: Instant,
    ) -> Result<Self> {
        let window = Duration::from_secs(u64::from(review.director.window_seconds));
        let deadline = now
            .checked_add(window)
            .ok_or_else(|| denied("Claude login launch deadline could not be set"))?;
        review.require_current(state, execution)?;
        Ok(Self {
            review,
            state,
            execution,
            started_at: now,
            deadline,
            claimed: false,
        })
    }

    pub(in crate::poc::claude_egress) fn claim<'wire>(
        &mut self,
        decision: OfflineConnectDecision<'wire>,
        pins: &CustodianPins<'_>,
        exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<OfflineLaunchClaim<'wire>> {
        self.prepare(&decision, Instant::now())?;
        self.claim_custodian(pins, exchange)?;
        self.settle(decision)
    }

    /// No CONNECT decision or egress authority is produced for the offline
    /// terminal. Its local review and signed issuance are still required.
    pub(in crate::poc::claude_egress) fn claim_terminal(
        &mut self,
        pins: &CustodianPins<'_>,
        exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<()> {
        self.prepare_attempt(Instant::now())?;
        self.claim_custodian(pins, exchange)?;
        self.review
            .consume(self.state, self.execution, self.deadline)
    }

    fn claim_custodian(
        &self,
        pins: &CustodianPins<'_>,
        exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<()> {
        let binding = self.review.binding(self.execution);
        let challenge = LaunchChallenge::new(LaunchBinding {
            director: binding.director,
            issuance: binding.issuance,
            execution: binding.execution,
            review_sha256: binding.review_digest,
            expires_at: u64::try_from(binding.expires_at)?,
            deployment_sha256: pins.deployment_sha256,
            network_scope_sha256: pins.network_scope_sha256,
            epoch: pins.epoch,
        })?;
        let response = exchange(challenge.bytes())?;
        challenge.verify(pins.reviewer_key, &response)
    }

    fn prepare(&mut self, decision: &OfflineConnectDecision<'_>, now: Instant) -> Result<()> {
        self.prepare_attempt(now)?;
        if decision.pin.scope != self.review.pin.scope
            || decision.pin.phase != self.review.pin.phase
            || decision.pin.address != self.review.pin.address
        {
            return Err(denied("Claude login decision crossed its reviewed peer or phase").into());
        }
        Ok(())
    }

    fn prepare_attempt(&mut self, now: Instant) -> Result<()> {
        if std::mem::replace(&mut self.claimed, true) {
            return Err(denied("Claude login launch attempt was already claimed").into());
        }
        if now < self.started_at || now >= self.deadline {
            return Err(
                denied("Claude login launch attempt is outside its monotonic window").into(),
            );
        }
        self.review.require_current(self.state, self.execution)
    }

    fn settle<'wire>(
        &self,
        decision: OfflineConnectDecision<'wire>,
    ) -> Result<OfflineLaunchClaim<'wire>> {
        self.review
            .consume(self.state, self.execution, self.deadline)?;
        Ok(OfflineLaunchClaim {
            execution: self.execution,
            decision,
        })
    }

    // Only the unit tests isolating the local transaction can use this path.
    #[cfg(test)]
    fn test_local_claim<'wire>(
        &mut self,
        decision: OfflineConnectDecision<'wire>,
        now: Instant,
    ) -> Result<OfflineLaunchClaim<'wire>> {
        self.prepare(&decision, now)?;
        self.settle(decision)
    }
}

/// Metadata for a successful offline claim. No transport takes this type.
pub(in crate::poc::claude_egress) struct OfflineLaunchClaim<'wire> {
    execution: i64,
    decision: OfflineConnectDecision<'wire>,
}

impl<'wire> OfflineLaunchClaim<'wire> {
    pub(in crate::poc::claude_egress) fn into_evidence(
        self,
    ) -> (i64, OfflineConnectDecision<'wire>) {
        (self.execution, self.decision)
    }
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        net::SocketAddr,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use serde_json::json;

    use super::*;
    use crate::{
        conformance::authority::issuer::claude_login::{
            approval_bytes, challenge_binding, issue_offline,
        },
        ledger::{AssignmentGrants, Scope as CellScope},
        package_release::digest_hex,
        poc::claude_egress::{
            client_hello, destinations::GuestPhase, organization::ReviewedOrganizationPolicy,
        },
    };

    const ORG: &str = "b29b9dad-f400-4381-88b3-84033a2c87a5";
    const CELL: CellScope<&str> = CellScope {
        program: "Synthetic login launch",
        cell: "Task-free rehearsal",
    };
    const DATABASE_FILE: &str = "disclosures.sqlite3";
    const DEPLOYMENT: [u8; 32] = [0x4a; 32];
    const NETWORK: [u8; 32] = [0x6c; 32];

    struct Fixture {
        _temporary: tempfile::TempDir,
        state: PathBuf,
        director: [u8; 16],
        expires_at: i64,
        route: ReviewedLoginDestinations,
        pin: HostPinnedAddress,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let temporary = tempfile::tempdir()?;
            let state = temporary.path().join("director");
            director::report(Some(&state), true)?;
            let director = director::with_verified_state(&state, false, |_, id| Ok(id))?;
            let mut ledger = Ledger::create_or_open(&state)?;
            ledger.create_program(CELL.program)?;
            ledger.create_cell(CELL.program, CELL.cell)?;
            let expires_at =
                i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())? + 60;
            let route = ReviewedLoginDestinations::new(&ReviewedOrganizationPolicy::new(ORG)?)?;
            let pin = HostPinnedAddress::new(&route, GuestPhase::Login, "192.0.2.20:443".parse()?)?;
            Ok(Self {
                _temporary: temporary,
                state,
                director,
                expires_at,
                route,
                pin,
            })
        }

        fn review(&self, issuance: u8) -> io::Result<ReviewedLaunch<'_>> {
            ReviewedLaunch::new(
                &self.route,
                &self.pin,
                DirectorLaunchReview {
                    identity: self.director,
                    assignment: 818,
                    issuance: [issuance; 16],
                    expires_at: self.expires_at,
                    window_seconds: 15,
                },
            )
        }

        fn approve_and_register(
            &self,
            review: &ReviewedLaunch<'_>,
            marker: &TaskCapsule,
            replace_output: bool,
        ) -> Result<i64> {
            let mut ledger = Ledger::open_for_launch(&self.state)?;
            ledger.approve_director_assignment(
                marker,
                CELL,
                &review.review_digest(),
                AssignmentGrants {
                    expires_at: Some(self.expires_at),
                    replace_output,
                    ..AssignmentGrants::default()
                },
            )?;
            ledger.begin_director_execution(marker, CELL, 123, "testlaunch01", None)
        }

        fn decision<'a>(
            &self,
            pin: &'a HostPinnedAddress,
            hello: &'a [u8],
        ) -> Result<OfflineConnectDecision<'a>> {
            let authority = pin.phase.authority();
            let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            Ok(super::super::review_connect(
                &self.route,
                pin.phase,
                pin,
                connect.as_bytes(),
                hello,
            )?)
        }
    }

    struct CustodianFixture {
        directory: PathBuf,
        public: [u8; 32],
        approved_at: u64,
        epoch: NonZeroU64,
    }

    impl CustodianFixture {
        fn new(fixture: &Fixture) -> Result<Self> {
            let directory = fixture._temporary.path().join("independent-custodian");
            fs::DirBuilder::new().mode(0o700).create(&directory)?;
            let private = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| "cannot generate synthetic custodian key")?;
            let public = Ed25519KeyPair::from_pkcs8(private.as_ref())
                .map_err(|_| "cannot reopen synthetic custodian key")?
                .public_key()
                .as_ref()
                .try_into()?;
            let custody = Self {
                directory,
                public,
                approved_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                epoch: NonZeroU64::new(7).unwrap(),
            };
            custody.write_record("reviewer.pkcs8", private.as_ref())?;
            custody.write_record(
                "policy.json",
                &serde_json::to_vec(&json!({
                    "purpose": "protected-native-authority-policy-v1",
                    "active": true,
                    "epoch": custody.epoch,
                    "valid_until": custody.approved_at + 90,
                    "deployment_sha256": digest_hex(&DEPLOYMENT),
                    "network_scope_sha256": digest_hex(&NETWORK),
                    "reviewer_key_sha256": digest_hex(&Sha256::digest(custody.public)),
                }))?,
            )?;
            Ok(custody)
        }

        fn pins(&self) -> CustodianPins<'_> {
            CustodianPins {
                reviewer_key: &self.public,
                deployment_sha256: DEPLOYMENT,
                network_scope_sha256: NETWORK,
                epoch: self.epoch,
            }
        }

        fn write_record(&self, name: &str, bytes: &[u8]) -> Result<()> {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(self.directory.join(name))?
                .write_all(bytes)?;
            Ok(())
        }

        fn review_fixture_attempt(
            &self,
            bytes: &[u8],
            expected: &ClaudeLoginBinding,
        ) -> Result<()> {
            // The fixture deliberately supplies a new exact approval during
            // both attempts. This isolates stable consumption from merely
            // stale or mismatched independent approval and from nonce replay.
            assert_eq!(
                challenge_binding(bytes)?,
                LaunchBinding {
                    director: expected.director,
                    issuance: expected.issuance,
                    execution: expected.execution,
                    review_sha256: expected.review_digest,
                    expires_at: u64::try_from(expected.expires_at)?,
                    deployment_sha256: DEPLOYMENT,
                    network_scope_sha256: NETWORK,
                    epoch: self.epoch,
                }
            );
            self.write_record(
                "claude-login-approval.json",
                &approval_bytes(bytes, self.approved_at)?,
            )
        }
    }

    #[test]
    fn restored_director_database_cannot_reuse_consumed_review_with_a_fresh_nonce() -> Result<()> {
        let fixture = Fixture::new()?;
        let custody = CustodianFixture::new(&fixture)?;
        let review = fixture.review(3)?;
        let marker = review.ledger_marker()?;
        let first = fixture.approve_and_register(&review, &marker, false)?;
        let live = fixture.state.join(DATABASE_FILE);
        let before = fixture._temporary.path().join("pre-claim.db");
        for suffix in ["-journal", "-wal", "-shm"] {
            assert!(
                !fixture
                    .state
                    .join(format!("{DATABASE_FILE}{suffix}"))
                    .exists()
            );
        }
        // All connections are closed. Copy the actual Director-bound file to
        // simulate a raw storage rollback, not a supported Archive restore.
        fs::copy(&live, &before)?;
        let hello = client_hello("platform.claude.com", true)?;
        let mut first_nonce = serde_json::Value::Null;
        {
            let binding = review.binding(first);
            let mut attempt = Attempt::begin(&fixture.state, first, review, Instant::now())?;
            let received = attempt
                .claim(
                    fixture.decision(&fixture.pin, &hello)?,
                    &custody.pins(),
                    |bytes| {
                        let challenge: serde_json::Value = serde_json::from_slice(bytes)?;
                        first_nonce = challenge["nonce"].clone();
                        assert_eq!(first_nonce.as_array().map(Vec::len), Some(32));
                        custody.review_fixture_attempt(bytes, &binding)?;
                        issue_offline(&custody.directory, bytes)
                    },
                )?
                .into_evidence();
            assert_eq!(received.0, first);
        }
        assert!(Attempt::begin(&fixture.state, first, fixture.review(3)?, Instant::now()).is_err());
        fs::rename(&before, &live)?;
        let second = Ledger::open_for_launch(&fixture.state)?.begin_director_execution(
            &marker,
            CELL,
            124,
            "rollback0002",
            None,
        )?;
        assert_ne!(second, first);
        let review = fixture.review(3)?;
        let binding = review.binding(second);
        let mut attempt = Attempt::begin(&fixture.state, second, review, Instant::now())?;
        let mut reached_custody = false;
        let result = attempt.claim(
            fixture.decision(&fixture.pin, &hello)?,
            &custody.pins(),
            |bytes| {
                let challenge: serde_json::Value = serde_json::from_slice(bytes)?;
                assert_eq!(challenge["nonce"].as_array().map(Vec::len), Some(32));
                assert_ne!(challenge["nonce"], first_nonce);
                custody.review_fixture_attempt(bytes, &binding)?;
                reached_custody = true;
                issue_offline(&custody.directory, bytes)
            },
        );
        assert!(reached_custody);
        let error = result
            .err()
            .ok_or("rolled-back review unexpectedly issued a receipt")?;
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::AlreadyExists)
        );
        // The failed custodian exchange did not consume the restored ledger.
        Attempt::begin(&fixture.state, second, fixture.review(3)?, Instant::now())?;
        Ok(())
    }

    #[test]
    fn revocation_after_issuance_burns_custodian_receipt_without_a_local_claim() -> Result<()> {
        let fixture = Fixture::new()?;
        let custody = CustodianFixture::new(&fixture)?;
        let review = fixture.review(4)?;
        let marker = review.ledger_marker()?;
        let first = fixture.approve_and_register(&review, &marker, false)?;
        let binding = review.binding(first);
        let hello = client_hello("platform.claude.com", true)?;
        let mut attempt = Attempt::begin(&fixture.state, first, review, Instant::now())?;
        let error = attempt
            .claim(
                fixture.decision(&fixture.pin, &hello)?,
                &custody.pins(),
                |bytes| {
                    custody.review_fixture_attempt(bytes, &binding)?;
                    let signed = issue_offline(&custody.directory, bytes)?;
                    // Commit a legitimate Director stop while the independent response
                    // is in flight. The local claim must recheck in its transaction.
                    Ledger::open_for_launch(&fixture.state)?.request_director_stop(first)?;
                    Ok(signed)
                },
            )
            .err()
            .ok_or("revoked execution unexpectedly claimed login")?;
        assert!(
            error
                .to_string()
                .contains("no exact, current task-free Claude login approval")
        );
        let second = Ledger::open_for_launch(&fixture.state)?.begin_director_execution(
            &marker,
            CELL,
            124,
            "revokesign02",
            None,
        )?;
        let review = fixture.review(4)?;
        let binding = review.binding(second);
        let mut attempt = Attempt::begin(&fixture.state, second, review, Instant::now())?;
        let error = attempt
            .claim(
                fixture.decision(&fixture.pin, &hello)?,
                &custody.pins(),
                |bytes| {
                    custody.review_fixture_attempt(bytes, &binding)?;
                    issue_offline(&custody.directory, bytes)
                },
            )
            .err()
            .ok_or("failed local claim improperly refunded independent issuance")?;
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::AlreadyExists)
        );
        Ok(())
    }

    #[test]
    fn exact_active_review_claims_once_and_retains_the_same_offline_decision() -> Result<()> {
        let fixture = Fixture::new()?;
        let review = fixture.review(1)?;
        let execution = fixture.approve_and_register(&review, &review.ledger_marker()?, false)?;
        let now = Instant::now();
        let tls = client_hello("platform.claude.com", true)?;
        {
            let mut attempt = Attempt::begin(&fixture.state, execution, review, now)?;
            let (observed_run, decision) = attempt
                .test_local_claim(fixture.decision(&fixture.pin, &tls)?, now)?
                .into_evidence();
            assert_eq!(execution, observed_run);
            assert_eq!(
                decision.candidate_peer(),
                "192.0.2.20:443".parse::<SocketAddr>()?
            );
            assert!(std::ptr::eq(decision.first_tls_record(), tls.as_slice()));
            let replay = attempt
                .test_local_claim(fixture.decision(&fixture.pin, &tls)?, now)
                .err()
                .unwrap();
            assert!(replay.to_string().contains("already claimed"));
        }
        let reopened = Attempt::begin(&fixture.state, execution, fixture.review(1)?, now)
            .err()
            .unwrap();
        assert!(reopened.to_string().contains("already consumed"));
        Ok(())
    }

    #[test]
    fn racing_distinct_executions_cannot_consume_the_same_review_twice() -> Result<()> {
        let fixture = Fixture::new()?;
        let review = fixture.review(1)?;
        let marker = review.ledger_marker()?;
        let first = fixture.approve_and_register(&review, &marker, false)?;
        let second = Ledger::open_for_launch(&fixture.state)?.begin_director_execution(
            &marker,
            CELL,
            124,
            "testlaunch02",
            None,
        )?;
        let now = Instant::now();
        let first_try = Attempt::begin(&fixture.state, first, fixture.review(1)?, now)?;
        let second_try = Attempt::begin(&fixture.state, second, fixture.review(1)?, now)?;
        let hello = client_hello("platform.claude.com", true)?;
        let first_decision = fixture.decision(&fixture.pin, &hello)?;
        let second_decision = fixture.decision(&fixture.pin, &hello)?;
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let launch = |mut attempt: Attempt<'_>, decision| {
                start.wait();
                attempt.test_local_claim(decision, now).is_ok()
            };
            let first_claim = scope.spawn(move || launch(first_try, first_decision));
            let second_claim = scope.spawn(move || launch(second_try, second_decision));
            assert_ne!(first_claim.join().unwrap(), second_claim.join().unwrap());
        });
        assert!(Attempt::begin(&fixture.state, first, fixture.review(1)?, now).is_err());
        assert!(Attempt::begin(&fixture.state, second, fixture.review(1)?, now).is_err());
        Ok(())
    }

    #[test]
    fn enforces_monotonic_cutoff_and_does_not_reuse_a_denied_attempt() -> Result<()> {
        let fixture = Fixture::new()?;
        let review = fixture.review(1)?;
        let execution = fixture.approve_and_register(&review, &review.ledger_marker()?, false)?;
        let tls = client_hello("platform.claude.com", true)?;
        let earlier = Instant::now();
        let now = earlier + Duration::from_secs(1);
        for invalid_time in [earlier, now + Duration::from_secs(15)] {
            let mut attempt = Attempt::begin(&fixture.state, execution, fixture.review(1)?, now)?;
            let denied = attempt
                .test_local_claim(fixture.decision(&fixture.pin, &tls)?, invalid_time)
                .err()
                .unwrap();
            assert!(denied.to_string().contains("monotonic window"));
            let replay = attempt
                .test_local_claim(fixture.decision(&fixture.pin, &tls)?, now)
                .err()
                .unwrap();
            assert!(replay.to_string().contains("already claimed"));
        }
        Ok(())
    }

    #[test]
    fn rejects_crossed_peer_phase_and_newly_revoked_execution() -> Result<()> {
        let fixture = Fixture::new()?;
        let review = fixture.review(1)?;
        let execution = fixture.approve_and_register(&review, &review.ledger_marker()?, false)?;
        let now = Instant::now();
        let tls = client_hello("platform.claude.com", true)?;
        let policy_tls = client_hello("api.anthropic.com", true)?;
        let peer =
            HostPinnedAddress::new(&fixture.route, GuestPhase::Login, "192.0.2.21:443".parse()?)?;
        let phase = HostPinnedAddress::new(
            &fixture.route,
            GuestPhase::VerifyPolicy,
            "192.0.2.20:443".parse()?,
        )?;
        for decision in [
            fixture.decision(&peer, &tls)?,
            fixture.decision(&phase, &policy_tls)?,
        ] {
            let mut attempt = Attempt::begin(&fixture.state, execution, fixture.review(1)?, now)?;
            assert!(
                attempt
                    .test_local_claim(decision, now)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("crossed")
            );
        }
        let mut attempt = Attempt::begin(&fixture.state, execution, fixture.review(1)?, now)?;
        Ledger::open_for_launch(&fixture.state)?.request_director_stop(execution)?;
        assert!(
            attempt
                .test_local_claim(fixture.decision(&fixture.pin, &tls)?, now)
                .is_err()
        );
        assert!(Attempt::begin(&fixture.state, execution, fixture.review(1)?, now).is_err());
        Ok(())
    }

    #[test]
    fn requires_exact_approved_review_marker_without_task_grants() -> Result<()> {
        let fixture = Fixture::new()?;
        let review = fixture.review(1)?;
        let execution = fixture.approve_and_register(&review, &review.ledger_marker()?, false)?;
        assert!(
            Attempt::begin(
                &fixture.state,
                execution,
                fixture.review(2)?,
                Instant::now()
            )
            .is_err()
        );
        for replace_output in [false, true] {
            let fixture = Fixture::new()?;
            let review = fixture.review(1)?;
            let mut marker = review.ledger_marker()?;
            if !replace_output {
                marker =
                    TaskCapsule::new(marker.assignment(), marker.grant(), "Synthetic task canary")?;
            }
            let execution = fixture.approve_and_register(&review, &marker, replace_output)?;
            assert!(Attempt::begin(&fixture.state, execution, review, Instant::now()).is_err());
        }
        Ok(())
    }
}
