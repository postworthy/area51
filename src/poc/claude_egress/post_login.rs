//! Credential custody and fresh-policy sequencing. No provider or CLI runs here.

use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

use area51::protocol::{
    self as p, CLAUDE_POST_LOGIN, CLAUDE_POST_LOGIN_ABORT, CLAUDE_POST_LOGIN_ADMIT,
    CLAUDE_POST_LOGIN_CUSTODY, CLAUDE_POST_LOGIN_TASK, CLAUDE_TERMINAL_ORG, CLAUDE_TERMINAL_POLICY,
    REPLY,
};
use sha2::{Digest, Sha256};

use super::{
    ManagedPayload, Result, managed_authority,
    organization::ReviewedOrganizationPolicy,
    post_login_policy::{POLICY_PROOF_TTL, PostLoginPolicyGate, SyntheticPolicyAuthority},
    relay::GuardedBroker,
    run_reviewed_probe,
};

const EXPECTED_POLICY: &[u8] =
    b"{\"fixture\":\"area51-post-login-v1\",\"mode\":\"synthetic-task-only\"}\n";
const CROSSED_POLICY: &[u8] = b"{\"fixture\":\"area51-post-login-v1\",\"mode\":\"different\"}\n";

#[derive(Clone, Copy)]
enum Scenario {
    Fresh,
    Missing,
    Crossed,
    Stale,
}

impl Scenario {
    fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh signed fixture policy",
            Self::Missing => "missing fixture policy",
            Self::Crossed => "mismatched signed fixture policy",
            Self::Stale => "stale signed fixture policy",
        }
    }

    fn denial(self) -> Option<&'static str> {
        match self {
            Self::Fresh => None,
            Self::Missing => Some("missing synthetic policy refresh receipt"),
            Self::Crossed => {
                Some("synthetic policy receipt differs from the reviewed remote policy")
            }
            Self::Stale => {
                Some("synthetic policy challenge outside its monotonic freshness window")
            }
        }
    }
}

pub(crate) fn managed_post_login() -> Result<()> {
    let review = ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
    review.verify_staged(CLAUDE_TERMINAL_POLICY)?;
    let authority = SyntheticPolicyAuthority::new()?;

    for scenario in [
        Scenario::Fresh,
        Scenario::Missing,
        Scenario::Crossed,
        Scenario::Stale,
    ] {
        let mut launch_binding = [0; 32];
        getrandom::fill(&mut launch_binding)
            .map_err(|_| "synthetic custody launch entropy unavailable")?;
        run_reviewed_probe(
            ManagedPayload::ClaudeTerminal,
            "Managed synthetic Claude post-login custody",
            false,
            "Rehearse separate disposable roles with fixed synthetic credentials and no provider.",
            launch_binding,
            |broker, ledger, execution| {
                let result = {
                    let current = managed_authority(
                        ledger,
                        execution,
                        Instant::now() + Duration::from_secs(6),
                    );
                    exchange(
                        broker,
                        &current,
                        &review,
                        &authority,
                        launch_binding,
                        scenario,
                    )
                };
                ledger.request_director_stop(execution)?;
                result
            },
        )?;
        println!("Offline custody verified: {}.", scenario.name());
    }
    println!(
        "Post-login rehearsal passed: distinct credential and task UIDs, no early delivery, three rejected policy cases and one exact synthetic task receipt."
    );
    Ok(())
}

fn exchange(
    broker: &mut UnixStream,
    current: &impl Fn() -> Result<()>,
    review: &ReviewedOrganizationPolicy,
    authority: &SyntheticPolicyAuthority,
    launch_binding: [u8; 32],
    scenario: Scenario,
) -> Result<()> {
    let mut link = GuardedBroker::new(broker, current)?;
    link.write_all(&[CLAUDE_POST_LOGIN])?;
    if p::read::<2>(&mut link)? != [REPLY, CLAUDE_POST_LOGIN_CUSTODY] {
        return Err("guest did not verify separate synthetic custody readiness".into());
    }
    let staged = p::read_bounded_bytes(&mut link)?;
    review.verify_staged(&staged)?;
    drop(link);

    // No guest byte is used as freshness or provider evidence. Silence also
    // checks that the fixture task is not dispatched during policy review.
    require_no_assignment_receipt(broker, current)?;
    let gate = PostLoginPolicyGate::new(review, EXPECTED_POLICY, launch_binding, authority)?;
    let issued = Instant::now();
    let mut pending = gate.confirm_staged(&staged)?.issue(issued)?;
    let receipt = match scenario {
        Scenario::Missing => None,
        Scenario::Crossed => {
            Some(authority.sign_refresh(pending.challenge()?, CROSSED_POLICY, Instant::now())?)
        }
        Scenario::Fresh | Scenario::Stale => {
            Some(authority.sign_refresh(pending.challenge()?, EXPECTED_POLICY, Instant::now())?)
        }
    };
    let verification_time = if matches!(scenario, Scenario::Stale) {
        issued + POLICY_PROOF_TTL
    } else {
        Instant::now()
    };
    let evidence = pending.verify(
        receipt.as_ref().map(|bytes| bytes.as_slice()),
        verification_time,
    );
    if let Some(expected) = scenario.denial() {
        let error = evidence
            .err()
            .ok_or("synthetic assignment would have been admitted on invalid policy")?;
        if error.kind() != io::ErrorKind::PermissionDenied || error.to_string() != expected {
            return Err(error.into());
        }
        require_no_assignment_receipt(broker, current)?;
        let mut link = GuardedBroker::new(broker, current)?;
        link.write_all(&[CLAUDE_POST_LOGIN_ABORT])?;
        if p::read::<2>(&mut link)? != [REPLY, CLAUDE_POST_LOGIN_ABORT] {
            return Err("guest did not confirm abort before receiving any assignment".into());
        }
        return Ok(());
    }
    let _evidence = evidence?;
    let mut marker = [0; p::CLAUDE_POST_LOGIN_NONCE_BYTES];
    getrandom::fill(&mut marker).map_err(|_| "synthetic task marker entropy unavailable")?;
    let task = [CLAUDE_POST_LOGIN_TASK, &marker].concat();
    let mut link = GuardedBroker::new(broker, current)?;
    link.write_all(&[CLAUDE_POST_LOGIN_ADMIT])?;
    p::write_bounded_bytes(&mut link, &task)?;
    if p::read::<2>(&mut link)? != [REPLY, 0] {
        return Err("guest did not complete the separate synthetic task role".into());
    }
    let digest: [u8; 32] = Sha256::digest(&task).into();
    if p::read::<32>(&mut link)? != digest {
        return Err("guest task receipt differs from the authorized fixed assignment".into());
    }
    current()
}

fn require_no_assignment_receipt(
    stream: &mut UnixStream,
    current: &impl Fn() -> Result<()>,
) -> Result<()> {
    stream.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_millis(60);
    let result = (|| -> Result<()> {
        loop {
            current()?;
            match stream.read(&mut [0]) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
                Ok(_) => {
                    return Err(
                        "unexpected task receipt or closed guest before policy admission".into(),
                    );
                }
            }
            if Instant::now() >= deadline {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    stream.set_nonblocking(false)?;
    result
}
