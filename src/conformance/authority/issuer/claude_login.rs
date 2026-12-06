//! Offline signed proof for one independently approved Claude login issuance.
//!
//! No command, transport or worker recognizes this proof. It carries only
//! the task-free reviewed identifiers and digests needed by an offline test.

use std::{num::NonZeroU64, path::Path};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{
    ClockSample, Custody, Digest, Ed25519KeyPair, KEY, KeyPair, LIFETIME_SECONDS, MAX_CHALLENGE,
    MAX_KEY, MAX_RECORD, MAX_RESPONSE, POLICY, Policy, Sha256, Zeroizing, digest_hex,
    lowercase_hex,
};
use crate::{Result, package_release::verify_detached};

const CHALLENGE_PURPOSE: &str = "claude-login-issuance-v1";
const APPROVAL_PURPOSE: &str = "claude-login-issuance-approval-v1";
const RESPONSE_PURPOSE: &str = "claude-login-issuance-response-v1";
const SIGNING_CONTEXT: &[u8] = b"AREA51 Claude login issuance authority response v1\0";
const APPROVAL_FILE: &str = "claude-login-approval.json";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LaunchBinding {
    pub(crate) director: [u8; 16],
    pub(crate) issuance: [u8; 16],
    pub(crate) execution: i64,
    pub(crate) review_sha256: [u8; 32],
    pub(crate) expires_at: u64,
    pub(crate) deployment_sha256: [u8; 32],
    pub(crate) network_scope_sha256: [u8; 32],
    pub(crate) epoch: NonZeroU64,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ChallengeFrame {
    purpose: String,
    nonce: [u8; 32],
    binding: LaunchBinding,
}

impl ChallengeFrame {
    fn require_current(&self, now: u64) -> Result<()> {
        if self.purpose != CHALLENGE_PURPOSE
            || self.nonce == [0; 32]
            || self.binding.director == [0; 16]
            || self.binding.issuance == [0; 16]
            || self.binding.execution <= 0
            || self.binding.review_sha256 == [0; 32]
            || self.binding.deployment_sha256 == [0; 32]
            || self.binding.network_scope_sha256 == [0; 32]
            || !(1..=LIFETIME_SECONDS).contains(&self.binding.expires_at.saturating_sub(now))
        {
            return Err("invalid or expired Claude login authority challenge".into());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    purpose: String,
    approved_at: u64,
    expires_at: u64,
    challenge: ChallengeFrame,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    purpose: String,
    epoch: NonZeroU64,
    signature: String,
}

pub(crate) struct LaunchChallenge {
    bytes: Vec<u8>,
    binding: LaunchBinding,
    issued: ClockSample,
}

impl LaunchChallenge {
    pub(crate) fn new(binding: LaunchBinding) -> Result<Self> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| "Claude login challenge entropy unavailable")?;
        let issued = ClockSample::current()?;
        let frame = ChallengeFrame {
            purpose: CHALLENGE_PURPOSE.into(),
            nonce,
            binding,
        };
        frame.require_current(issued.epoch_seconds())?;
        let bytes = encode(&frame, MAX_CHALLENGE)?;
        Ok(Self {
            bytes,
            binding: frame.binding,
            issued,
        })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn verify(&self, reviewer_key: &[u8; 32], bytes: &[u8]) -> Result<()> {
        self.require_current()?;
        let response: Reply = decode(bytes, MAX_RESPONSE)?;
        if response.purpose != RESPONSE_PURPOSE
            || response.epoch != self.binding.epoch
            || !lowercase_hex(&response.signature, 128)
        {
            return Err("invalid Claude login authority response scope".into());
        }
        let mut signature = [0; 64];
        for (byte, hex) in signature
            .iter_mut()
            .zip(response.signature.as_bytes().chunks_exact(2))
        {
            *byte = u8::from_str_radix(std::str::from_utf8(hex)?, 16)?;
        }
        verify_detached(reviewer_key, &signing_bytes(self.bytes()), &signature)
            .map_err(|_| "Claude login authority signature does not match this challenge")?;
        self.require_current()
    }

    fn require_current(&self) -> Result<()> {
        let now = ClockSample::current()?;
        self.issued.require_current(now, LIFETIME_SECONDS)?;
        if now.epoch_seconds() >= self.binding.expires_at {
            return Err("Claude login authority response expired".into());
        }
        Ok(())
    }
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn challenge_binding(exact_challenge: &[u8]) -> Result<LaunchBinding> {
    let challenge: ChallengeFrame = decode(exact_challenge, MAX_CHALLENGE)?;
    challenge.require_current(ClockSample::current()?.epoch_seconds())?;
    Ok(challenge.binding)
}

/// Fixture serialization only. The caller selects the exact expected binding.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn approval_bytes(exact_challenge: &[u8], approved_at: u64) -> Result<Vec<u8>> {
    let challenge: ChallengeFrame = decode(exact_challenge, MAX_CHALLENGE)?;
    encode(
        &Approval {
            purpose: APPROVAL_PURPOSE.into(),
            approved_at,
            expires_at: challenge.binding.expires_at,
            challenge,
        },
        MAX_RECORD,
    )
}

pub(crate) fn issue_offline(directory: &Path, exact_challenge: &[u8]) -> Result<Vec<u8>> {
    let started = ClockSample::current()?;
    let challenge: ChallengeFrame = decode(exact_challenge, MAX_CHALLENGE)?;
    challenge.require_current(started.epoch_seconds())?;
    let custody = Custody::open(directory)?;
    let policy_bytes = custody.read(POLICY, MAX_RECORD)?;
    let approval_bytes = custody.read(APPROVAL_FILE, MAX_RECORD)?;
    let policy: Policy<'_> = serde_json::from_slice(&policy_bytes)?;
    let approval: Approval = decode(&approval_bytes, MAX_RECORD)?;
    let binding = &challenge.binding;
    let deployment = digest_hex(&binding.deployment_sha256);
    let network_scope = digest_hex(&binding.network_scope_sha256);
    let require_current = || -> Result<()> {
        custody.require_current(directory)?;
        if custody.read(POLICY, MAX_RECORD)? != policy_bytes
            || custody.read(APPROVAL_FILE, MAX_RECORD)? != approval_bytes
        {
            return Err("Claude login custodian policy or approval changed".into());
        }
        let clock = ClockSample::current()?;
        started.require_current(clock, LIFETIME_SECONDS)?;
        let now = clock.epoch_seconds();
        challenge.require_current(now)?;
        if policy.purpose != "protected-native-authority-policy-v1"
            || !policy.active
            || now >= policy.valid_until
            || binding.expires_at > policy.valid_until
            || policy.epoch != binding.epoch
            || policy.deployment_sha256 != deployment
            || policy.network_scope_sha256 != network_scope
            || !lowercase_hex(policy.reviewer_key_sha256, 64)
            || approval.purpose != APPROVAL_PURPOSE
            || approval.approved_at > now
            || approval.expires_at != binding.expires_at
            || approval.expires_at.saturating_sub(approval.approved_at) > LIFETIME_SECONDS
            || approval.challenge != challenge
        {
            return Err(
                "no independent current custodian approval for this exact Claude login challenge"
                    .into(),
            );
        }
        Ok(())
    };
    require_current()?;
    let encoded_key = Zeroizing::new(custody.read(KEY, MAX_KEY)?);
    let key =
        Ed25519KeyPair::from_pkcs8(&encoded_key).map_err(|_| "invalid custodian reviewer key")?;
    if digest_hex(&Sha256::digest(key.public_key().as_ref())) != policy.reviewer_key_sha256 {
        return Err("custodian reviewer key differs from its current policy".into());
    }
    require_current()?;
    custody.consume_claude_login_issuance(directory, binding.director, binding.issuance)?;
    require_current()?;
    let signature = key.sign(&signing_bytes(exact_challenge));
    let reply = encode(
        &Reply {
            purpose: RESPONSE_PURPOSE.into(),
            epoch: policy.epoch,
            signature: digest_hex(signature.as_ref()),
        },
        MAX_RESPONSE,
    )?;
    require_current()?;
    Ok(reply)
}

fn signing_bytes(challenge: &[u8]) -> Vec<u8> {
    [SIGNING_CONTEXT, challenge].concat()
}

fn encode(record: &impl Serialize, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(record)?;
    bytes.push(b'\n');
    if bytes.len() > limit {
        return Err("Claude login authority record exceeds its size limit".into());
    }
    Ok(bytes)
}

fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8], limit: usize) -> Result<T> {
    if bytes.len() > limit || !bytes.ends_with(b"\n") {
        return Err("invalid Claude login authority record framing".into());
    }
    let record = serde_json::from_slice(bytes)?;
    if encode(&record, limit)? != bytes {
        return Err("noncanonical Claude login authority record".into());
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};

    use serde_json::json;

    use super::*;

    struct Fixture {
        directory: tempfile::TempDir,
        public: [u8; 32],
        now: u64,
        binding: LaunchBinding,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let directory = tempfile::tempdir()?;
            let now = ClockSample::current()?.epoch_seconds();
            let key = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
                .map_err(|_| "generate synthetic Claude issuer key")?;
            let public = Ed25519KeyPair::from_pkcs8(key.as_ref())
                .map_err(|_| "read synthetic Claude issuer key")?
                .public_key()
                .as_ref()
                .try_into()?;
            let fixture = Self {
                directory,
                public,
                now,
                binding: LaunchBinding {
                    director: [1; 16],
                    issuance: [2; 16],
                    execution: 42,
                    review_sha256: [3; 32],
                    expires_at: now + 60,
                    deployment_sha256: [4; 32],
                    network_scope_sha256: [5; 32],
                    epoch: NonZeroU64::new(7).unwrap(),
                },
            };
            fixture.write(KEY, key.as_ref())?;
            fixture.policy(true, &fixture.public)?;
            Ok(fixture)
        }

        fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(self.directory.path().join(name))?
                .write_all(bytes)?;
            Ok(())
        }

        fn policy(&self, active: bool, expected_key: &[u8; 32]) -> Result<()> {
            self.write(
                POLICY,
                &serde_json::to_vec(&json!({
                    "purpose": "protected-native-authority-policy-v1",
                    "active": active,
                    "epoch": self.binding.epoch,
                    "valid_until": self.now + 120,
                    "deployment_sha256": digest_hex(&self.binding.deployment_sha256),
                    "network_scope_sha256": digest_hex(&self.binding.network_scope_sha256),
                    "reviewer_key_sha256": digest_hex(&Sha256::digest(expected_key)),
                }))?,
            )
        }

        fn approve(&self, challenge: &LaunchChallenge) -> Result<()> {
            self.write(APPROVAL_FILE, &approval_bytes(challenge.bytes(), self.now)?)
        }

        fn issue(&self, exact: &[u8]) -> Result<Vec<u8>> {
            issue_offline(self.directory.path(), exact)
        }
    }

    #[test]
    fn exact_independent_approval_signs_once_even_with_a_fresh_challenge() -> Result<()> {
        let fixture = Fixture::new()?;
        let first = LaunchChallenge::new(fixture.binding.clone())?;
        assert_eq!(challenge_binding(first.bytes())?, fixture.binding);
        assert!(fixture.issue(first.bytes()).is_err());
        fixture.approve(&first)?;
        let proof = fixture.issue(first.bytes())?;
        first.verify(&fixture.public, &proof)?;
        assert!(first.verify(&[6; 32], &proof).is_err());
        assert!(super::super::super::verify(&fixture.public, first.bytes(), &proof).is_err());

        let mut retry_binding = fixture.binding.clone();
        retry_binding.execution += 1;
        let retry = LaunchChallenge::new(retry_binding)?;
        assert_ne!(retry.bytes(), first.bytes());
        assert!(retry.verify(&fixture.public, &proof).is_err());
        fixture.approve(&retry)?;
        let denied = fixture.issue(retry.bytes()).unwrap_err();
        assert_eq!(
            denied.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::AlreadyExists
        );

        let mut new_binding = fixture.binding.clone();
        new_binding.issuance = [9; 16];
        let new_issuance = LaunchChallenge::new(new_binding)?;
        fixture.approve(&new_issuance)?;
        new_issuance.verify(&fixture.public, &fixture.issue(new_issuance.bytes())?)?;
        Ok(())
    }

    #[test]
    fn refuses_crossed_or_noncanonical_challenges_and_inactive_policy_without_burning_review()
    -> Result<()> {
        let fixture = Fixture::new()?;
        let exact = LaunchChallenge::new(fixture.binding.clone())?;
        fixture.approve(&exact)?;
        for altered in [
            ("director", json!([9; 16].as_slice())),
            ("issuance", json!([9; 16].as_slice())),
            ("execution", json!(43)),
            ("review_sha256", json!([9; 32].as_slice())),
            ("expires_at", json!(fixture.now + 59)),
            ("deployment_sha256", json!([9; 32].as_slice())),
            ("network_scope_sha256", json!([9; 32].as_slice())),
            ("epoch", json!(8)),
        ] {
            let mut crossed: serde_json::Value = serde_json::from_slice(exact.bytes())?;
            crossed["binding"][altered.0] = altered.1;
            let frame: ChallengeFrame = serde_json::from_value(crossed)?;
            assert!(fixture.issue(&encode(&frame, MAX_CHALLENGE)?).is_err());
        }
        let mut noncanonical = vec![b' '];
        noncanonical.extend_from_slice(exact.bytes());
        assert!(fixture.issue(&noncanonical).is_err());
        fixture.policy(false, &fixture.public)?;
        assert!(fixture.issue(exact.bytes()).is_err());
        fixture.policy(true, &[9; 32])?;
        assert!(fixture.issue(exact.bytes()).is_err());
        let mut expired = fixture.binding.clone();
        expired.expires_at = fixture.now;
        assert!(LaunchChallenge::new(expired).is_err());
        fixture.policy(true, &fixture.public)?;
        exact.verify(&fixture.public, &fixture.issue(exact.bytes())?)?;
        Ok(())
    }
}
