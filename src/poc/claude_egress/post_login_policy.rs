//! Fresh host-owned synthetic refresh evidence only. This module does not run
//! Claude, contact Anthropic, inspect account state, or prove live remote policy.
//! A staged guest acknowledgment orders the rehearsal, but cannot sign or
//! substitute for a fresh observation by the host fixture.

use std::{
    io,
    time::{Duration, Instant},
};

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};

use super::organization::ReviewedOrganizationPolicy;

const REVIEW_DOMAIN: &[u8] = b"AREA51 Claude synthetic post-login policy review v1\0";
const RECEIPT_DOMAIN: &[u8] = b"AREA51 Claude synthetic post-login policy refresh v1\0";
const FRESH_HOST_FIXTURE_SOURCE: u8 = 1;
const MAX_POLICY_BYTES: usize = 4096;
const HEADER_BYTES: usize = 1 + 32 + 8;
const RECEIPT_BYTES: usize = HEADER_BYTES + 64;

pub(super) const POLICY_PROOF_TTL: Duration = Duration::from_secs(15);

pub(super) struct SyntheticPolicyAuthority(Ed25519KeyPair);

impl SyntheticPolicyAuthority {
    pub(super) fn new() -> io::Result<Self> {
        Ed25519KeyPair::generate()
            .map(Self)
            .map_err(|_| denied("synthetic policy receipt signing key unavailable"))
    }

    fn public_key(&self) -> io::Result<[u8; 32]> {
        self.0
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| denied("invalid synthetic policy receipt public key"))
    }

    /// Only the trusted fixture supplies the independently observed remote
    /// policy bytes. Guest documents and guest success claims are not a source.
    pub(super) fn sign_refresh(
        &self,
        challenge: &PolicyRefreshChallenge,
        observed_remote_policy: &[u8],
        now: Instant,
    ) -> io::Result<[u8; RECEIPT_BYTES]> {
        if self.public_key()? != challenge.binding.fixture_key {
            return Err(denied("synthetic policy refresh authority differs"));
        }
        let observed_age = elapsed_ns(challenge.issued_at, now)?;
        let remote_sha256 = policy_digest(observed_remote_policy)?;
        self.sign_observation(
            challenge,
            FRESH_HOST_FIXTURE_SOURCE,
            remote_sha256,
            observed_age,
        )
    }

    fn sign_observation(
        &self,
        challenge: &PolicyRefreshChallenge,
        source: u8,
        remote_sha256: [u8; 32],
        observed_age: u64,
    ) -> io::Result<[u8; RECEIPT_BYTES]> {
        let mut receipt = [0; RECEIPT_BYTES];
        receipt[0] = source;
        receipt[1..33].copy_from_slice(&remote_sha256);
        receipt[33..HEADER_BYTES].copy_from_slice(&observed_age.to_be_bytes());
        let signature = self
            .0
            .try_sign(&challenge.signature_message(&receipt[..HEADER_BYTES]))
            .map_err(|_| denied("could not sign synthetic policy refresh receipt"))?;
        receipt[HEADER_BYTES..].copy_from_slice(signature.as_ref());
        Ok(receipt)
    }
}

struct ReviewBinding {
    review_sha256: [u8; 32],
    remote_sha256: [u8; 32],
    fixture_key: [u8; 32],
}

pub(super) struct PostLoginPolicyGate<'a> {
    reviewed: &'a ReviewedOrganizationPolicy,
    binding: ReviewBinding,
}

impl<'a> PostLoginPolicyGate<'a> {
    pub(super) fn new(
        reviewed: &'a ReviewedOrganizationPolicy,
        reviewed_remote_policy: &[u8],
        launch_binding: [u8; 32],
        authority: &SyntheticPolicyAuthority,
    ) -> io::Result<Self> {
        if launch_binding == [0; 32] || reviewed_remote_policy == reviewed.staged_bytes() {
            return Err(denied(
                "invalid independent synthetic policy review binding",
            ));
        }
        let fixture_key = authority.public_key()?;
        let remote_sha256 = policy_digest(reviewed_remote_policy)?;
        let mut review = Sha256::new();
        review.update(REVIEW_DOMAIN);
        review.update(launch_binding);
        review.update(reviewed.organization().as_bytes());
        review.update(Sha256::digest(reviewed.staged_bytes()));
        review.update(remote_sha256);
        review.update(fixture_key);
        Ok(Self {
            reviewed,
            binding: ReviewBinding {
                review_sha256: review.finalize().into(),
                remote_sha256,
                fixture_key,
            },
        })
    }

    pub(super) fn confirm_staged(self, staged_policy: &[u8]) -> io::Result<StagedPolicyGate> {
        self.reviewed.verify_staged(staged_policy)?;
        Ok(StagedPolicyGate(self.binding))
    }
}

pub(super) struct StagedPolicyGate(ReviewBinding);

impl StagedPolicyGate {
    pub(super) fn issue(self, now: Instant) -> io::Result<PendingPolicyProof> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce)
            .map_err(|_| denied("could not generate fresh synthetic policy challenge"))?;
        self.issue_with_nonce(nonce, now)
    }

    fn issue_with_nonce(
        self,
        nonce: [u8; 32],
        issued_at: Instant,
    ) -> io::Result<PendingPolicyProof> {
        if nonce == [0; 32] {
            return Err(denied("missing synthetic policy challenge nonce"));
        }
        Ok(PendingPolicyProof(Some(PolicyRefreshChallenge {
            binding: self.0,
            nonce,
            issued_at,
        })))
    }
}

pub(super) struct PolicyRefreshChallenge {
    binding: ReviewBinding,
    nonce: [u8; 32],
    issued_at: Instant,
}

impl PolicyRefreshChallenge {
    fn signature_message(&self, receipt_header: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(RECEIPT_DOMAIN.len() + 32 + 32 + HEADER_BYTES);
        message.extend_from_slice(RECEIPT_DOMAIN);
        message.extend_from_slice(&self.binding.review_sha256);
        message.extend_from_slice(&self.nonce);
        message.extend_from_slice(receipt_header);
        message
    }
}

pub(super) struct PendingPolicyProof(Option<PolicyRefreshChallenge>);

/// Indicates only that a synthetic fixture answered this one host challenge.
pub(super) struct SyntheticPolicyEvidence {
    _verified: (),
}

impl PendingPolicyProof {
    pub(super) fn challenge(&self) -> io::Result<&PolicyRefreshChallenge> {
        self.0
            .as_ref()
            .ok_or_else(|| denied("synthetic policy challenge already consumed"))
    }

    pub(super) fn verify(
        &mut self,
        receipt: Option<&[u8]>,
        now: Instant,
    ) -> io::Result<SyntheticPolicyEvidence> {
        // Even a missing, malformed or stale receipt ends this attempt.
        let challenge = self
            .0
            .take()
            .ok_or_else(|| denied("synthetic policy challenge already consumed"))?;
        let now_age = elapsed_ns(challenge.issued_at, now)?;
        let receipt = receipt.ok_or_else(|| denied("missing synthetic policy refresh receipt"))?;
        let receipt: &[u8; RECEIPT_BYTES] = receipt
            .try_into()
            .map_err(|_| denied("malformed synthetic policy refresh receipt"))?;
        if receipt[0] != FRESH_HOST_FIXTURE_SOURCE {
            return Err(denied("synthetic policy receipt uses an unreviewed source"));
        }
        let (header, signature) = receipt.split_at(HEADER_BYTES);
        UnparsedPublicKey::new(&ED25519, challenge.binding.fixture_key)
            .verify(&challenge.signature_message(header), signature)
            .map_err(|_| denied("synthetic policy receipt signature or challenge differs"))?;
        let observed_age = u64::from_be_bytes(std::array::from_fn(|i| header[33 + i]));
        if observed_age > now_age {
            return Err(denied(
                "synthetic policy receipt observation is in the future",
            ));
        }
        if header[1..33] != challenge.binding.remote_sha256 {
            return Err(denied(
                "synthetic policy receipt differs from the reviewed remote policy",
            ));
        }
        Ok(SyntheticPolicyEvidence { _verified: () })
    }
}

fn elapsed_ns(issued_at: Instant, now: Instant) -> io::Result<u64> {
    now.checked_duration_since(issued_at)
        .filter(|elapsed| *elapsed < POLICY_PROOF_TTL)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .ok_or_else(|| denied("synthetic policy challenge outside its monotonic freshness window"))
}

fn policy_digest(policy: &[u8]) -> io::Result<[u8; 32]> {
    if policy.is_empty() || policy.len() > MAX_POLICY_BYTES {
        return Err(denied("invalid synthetic remote policy size"));
    }
    Ok(Sha256::digest(policy).into())
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: &str = "11111111-2222-4333-8444-555555555555";
    const OTHER_ORG: &str = "11111111-2222-4333-8444-666666666666";
    const REMOTE: &[u8] = b"host fixture remote policy revision 1";
    const OTHER_REMOTE: &[u8] = b"host fixture crossed remote policy revision";
    const LAUNCH: [u8; 32] = [7; 32];
    const NONCE: [u8; 32] = [13; 32];

    fn authority(seed: u8) -> io::Result<SyntheticPolicyAuthority> {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32])
            .map(SyntheticPolicyAuthority)
            .map_err(|_| denied("test fixture signing key unavailable"))
    }

    fn pending(
        authority: &SyntheticPolicyAuthority,
        now: Instant,
        organization: &str,
        launch: [u8; 32],
        nonce: [u8; 32],
    ) -> io::Result<PendingPolicyProof> {
        let local = ReviewedOrganizationPolicy::new(organization)?;
        PostLoginPolicyGate::new(&local, REMOTE, launch, authority)?
            .confirm_staged(local.staged_bytes())?
            .issue_with_nonce(nonce, now)
    }

    #[test]
    fn post_login_policy_accepts_one_fresh_receipt_after_exact_local_stage() -> io::Result<()> {
        let authority = authority(1)?;
        let now = Instant::now();
        let mut pending = pending(&authority, now, ORG, LAUNCH, NONCE)?;
        let receipt = authority.sign_refresh(pending.challenge()?, REMOTE, now)?;
        assert_eq!(
            receipt,
            authority.sign_refresh(pending.challenge()?, REMOTE, now)?
        );
        pending.verify(Some(&receipt), now)?;
        assert!(pending.verify(Some(&receipt), now).is_err());
        assert!(pending.challenge().is_err());
        Ok(())
    }

    #[test]
    fn post_login_policy_refuses_inexact_stage_and_non_independent_review() -> io::Result<()> {
        let authority = authority(1)?;
        let local = ReviewedOrganizationPolicy::new(ORG)?;
        let crossed = ReviewedOrganizationPolicy::new(OTHER_ORG)?;
        for wrong in [b"{}".as_slice(), crossed.staged_bytes()] {
            assert!(
                PostLoginPolicyGate::new(&local, REMOTE, LAUNCH, &authority)?
                    .confirm_staged(wrong)
                    .is_err()
            );
        }
        for wrong in [
            b"".as_slice(),
            local.staged_bytes(),
            &[1; MAX_POLICY_BYTES + 1],
        ] {
            assert!(PostLoginPolicyGate::new(&local, wrong, LAUNCH, &authority).is_err());
        }
        assert!(PostLoginPolicyGate::new(&local, REMOTE, [0; 32], &authority).is_err());
        assert!(pending(&authority, Instant::now(), ORG, LAUNCH, [0; 32]).is_err());
        Ok(())
    }

    #[test]
    fn post_login_policy_denies_crossed_authority_organization_launch_nonce_and_remote()
    -> io::Result<()> {
        let a = authority(1)?;
        let b = authority(2)?;
        let now = Instant::now();
        let primary = pending(&a, now, ORG, LAUNCH, NONCE)?;
        let receipt = a.sign_refresh(primary.challenge()?, REMOTE, now)?;
        assert!(b.sign_refresh(primary.challenge()?, REMOTE, now).is_err());
        for mut crossed in [
            pending(&a, now, OTHER_ORG, LAUNCH, NONCE)?,
            pending(&a, now, ORG, [8; 32], NONCE)?,
            pending(&a, now, ORG, LAUNCH, [14; 32])?,
            pending(&b, now, ORG, LAUNCH, NONCE)?,
        ] {
            assert!(crossed.verify(Some(&receipt), now).is_err());
        }
        let mut changed = pending(&a, now, ORG, LAUNCH, NONCE)?;
        let crossed = a.sign_refresh(changed.challenge()?, OTHER_REMOTE, now)?;
        assert!(changed.verify(Some(&crossed), now).is_err());
        Ok(())
    }

    #[test]
    fn post_login_policy_rejects_stale_replay_and_wrong_freshness_window() -> io::Result<()> {
        let authority = authority(1)?;
        let now = Instant::now();
        let past = now
            .checked_sub(Duration::from_millis(1))
            .ok_or("test monotonic clock too small")
            .map_err(denied)?;
        let mut stale = pending(&authority, now, ORG, LAUNCH, NONCE)?;
        let receipt = authority.sign_refresh(stale.challenge()?, REMOTE, now)?;
        assert!(
            authority
                .sign_refresh(stale.challenge()?, REMOTE, past)
                .is_err()
        );
        assert!(
            authority
                .sign_refresh(stale.challenge()?, REMOTE, now + POLICY_PROOF_TTL)
                .is_err()
        );
        assert!(
            stale
                .verify(Some(&receipt), now + POLICY_PROOF_TTL)
                .is_err()
        );
        assert!(stale.verify(Some(&receipt), now).is_err());

        let mut stale_cache = pending(&authority, now, ORG, LAUNCH, [14; 32])?;
        assert!(stale_cache.verify(Some(&receipt), now).is_err());
        let mut future = pending(&authority, now, ORG, LAUNCH, [15; 32])?;
        let early =
            authority.sign_refresh(future.challenge()?, REMOTE, now + Duration::from_secs(1))?;
        assert!(future.verify(Some(&early), now).is_err());
        Ok(())
    }

    #[test]
    fn post_login_policy_denies_missing_malformed_forged_and_cached_source_receipts()
    -> io::Result<()> {
        let authority = authority(1)?;
        let now = Instant::now();
        let preview = pending(&authority, now, ORG, LAUNCH, NONCE)?;
        let valid = authority.sign_refresh(preview.challenge()?, REMOTE, now)?;
        let cached_source =
            authority.sign_observation(preview.challenge()?, 0, policy_digest(REMOTE)?, 0)?;
        let mut forged = valid;
        forged[HEADER_BYTES] ^= 1;
        let mut overlong = valid.to_vec();
        overlong.push(0);
        for invalid in [
            None,
            Some(&valid[..RECEIPT_BYTES - 1]),
            Some(overlong.as_slice()),
            Some(&forged),
            Some(&cached_source),
        ] {
            let mut p = pending(&authority, now, ORG, LAUNCH, NONCE)?;
            assert!(p.verify(invalid, now).is_err());
            assert!(p.verify(Some(&valid), now).is_err());
        }
        Ok(())
    }
}
