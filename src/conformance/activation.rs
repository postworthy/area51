//! Director activation for one exact protected Native disclosure.

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{ClockSample, POLICY};
use crate::{Result, director, director_assignment, ledger::Ledger, package_release};

const MAX_PREVIEW_BYTES: usize = 256 * 1024;
const MAX_ACTIVATION_BYTES: usize = 1024;
const LIFETIME_SECONDS: u64 = 3600;

pub(crate) struct Disclosure {
    pub(crate) assignment: u32,
    pub(crate) inference: i64,
    pub(crate) execution: Option<i64>,
}

#[derive(PartialEq, Eq)]
pub(super) struct VerifiedActivation {
    pub(super) disclosure_sha256: String,
    pub(super) issuance: [u8; 16],
    pub(super) expires_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Purpose {
    ProtectedNativeDirectorActivationV1,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    director: [u8; 16],
    policy: u32,
    assignment: u32,
    inference: i64,
    deployment_sha256: String,
    assignment_sha256: String,
    inference_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Activation {
    purpose: Purpose,
    target: Selection,
    issuance: [u8; 16],
    issued_at: u64,
    expires_at: u64,
}

pub(crate) fn command(mode: &OsStr, args: &[OsString]) -> Result<()> {
    if mode == "protected-revoke" {
        let [state, assignment] = args else {
            return Err("provide the state and Assignment to revoke".into());
        };
        let assignment = director_assignment::assignment_id(assignment)?;
        return director::with_verified_state(Path::new(state), true, |state, director| {
            let path = activation_path(state, assignment);
            let activation = read_activation(&path)?;
            if activation.target.director != director || activation.target.assignment != assignment
            {
                return Err(
                    "protected Director activation belongs to a different Director or Assignment"
                        .into(),
                );
            }
            let mut ledger = Ledger::open_for_launch(state)?;
            let stopped = ledger.stop_bound_protected_native(
                activation.target.inference,
                assignment,
                &activation.target.inference_sha256,
            )?;
            fs::remove_file(path)?;
            File::open(state)?.sync_all()?;
            println!("Revoked the protected Director activation for Assignment {assignment}.");
            if let Some(execution) = stopped {
                println!("Requested stop of protected execution {execution}.");
            }
            Ok(())
        });
    }

    let [state, assignment, inference, deployment, tail @ ..] = args else {
        return Err(
            "provide state, Assignment, inference approval and the exact deployment review digest"
                .into(),
        );
    };
    let reviewed = match (mode.to_str(), tail) {
        (Some("protected-approve"), [path]) => Some(Path::new(path)),
        (Some("protected-preview" | "protected-verify"), []) => None,
        _ => return Err("invalid protected Commission activation command".into()),
    };
    let assignment = director_assignment::assignment_id(assignment)?;
    let inference = director_assignment::execution_id(inference)?;
    let deployment = deployment
        .to_str()
        .filter(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or("expected a lowercase SHA-256 deployment review digest")?;

    director::with_verified_state(Path::new(state), reviewed.is_some(), |state, director| {
        let ledger = Ledger::open_director_read_only(state)?;
        ledger.require_director_root(assignment)?;
        ledger.require_assignment_current(assignment)?;
        let approved = ledger.director_assignment(assignment)?;
        let recipient =
            ledger.protected_native_recipient_review(inference, &approved.capsule, None)?;
        let target = selection(
            director,
            assignment,
            inference,
            deployment,
            &approved.review_digest,
            &recipient,
        );
        let path = activation_path(state, assignment);
        if mode == "protected-verify" {
            let activation = verify_activation(&path, &target, None)?;
            println!(
                "Verified exact protected Director activation. Protected operation remains disabled."
            );
            println!("Disclosure SHA-256 {}", activation.disclosure_sha256);
            return Ok(());
        }
        let mut preview = format!(
            "AREA51 protected Native activation preview v1\nDirector {} | policy {}\nProgram {} | Cell {}\nAssignment {} | review SHA-256 {}\nInference approval {} | review SHA-256 {}\nDeployment review SHA-256 {}\nActivation expires after {LIFETIME_SECONDS} seconds or at the earlier Assignment cutoff.\nAssignment cutoff {:?}\nExact inference review follows.\n",
            package_release::digest_hex(&director), POLICY, approved.scope.program,
            approved.scope.cell, assignment, target.assignment_sha256, inference,
            target.inference_sha256, target.deployment_sha256, approved.expires_at,
        ).into_bytes();
        preview.extend_from_slice(&recipient);
        if preview.len() > MAX_PREVIEW_BYTES {
            return Err("protected Director activation preview exceeds its size limit".into());
        }
        let Some(reviewed) = reviewed else {
            std::io::stdout().lock().write_all(&preview)?;
            return Ok(());
        };
        if package_release::read_bounded(reviewed, MAX_PREVIEW_BYTES)? != preview {
            return Err("protected Director activation differs from the exact preview".into());
        }
        let now = ClockSample::current()?.epoch_seconds();
        let mut expires_at = now
            .checked_add(LIFETIME_SECONDS)
            .ok_or("Director activation expiration overflow")?;
        if let Some(cutoff) = approved.expires_at {
            expires_at = expires_at.min(u64::try_from(cutoff)?);
        }
        if expires_at <= now {
            return Err("protected Director activation window has expired".into());
        }
        let mut issuance = [0; 16];
        getrandom::fill(&mut issuance).map_err(|_| "Director activation entropy unavailable")?;
        let approval = Activation {
            purpose: Purpose::ProtectedNativeDirectorActivationV1,
            target,
            issuance,
            issued_at: now,
            expires_at,
        };
        director::open_record(&path)?;
        let mut staged = tempfile::NamedTempFile::new_in(state)?;
        staged.write_all(&encode(&approval)?)?;
        staged.as_file().sync_all()?;
        staged.persist(&path)?;
        File::open(state)?.sync_all()?;
        println!(
            "Recorded exact protected Director activation. Protected operation remains disabled."
        );
        Ok(())
    })
}

pub(super) fn require_current(
    ledger: &Ledger,
    state: &Path,
    director: [u8; 16],
    disclosure: &Disclosure,
    deployment: &str,
) -> Result<VerifiedActivation> {
    let Disclosure {
        assignment,
        inference,
        execution,
    } = *disclosure;
    ledger.require_director_root(assignment)?;
    ledger.require_assignment_current(assignment)?;
    let approved = ledger.director_assignment(assignment)?;
    let recipient =
        ledger.protected_native_recipient_review(inference, &approved.capsule, execution)?;
    let target = selection(
        director,
        assignment,
        inference,
        deployment,
        &approved.review_digest,
        &recipient,
    );
    verify_activation(&activation_path(state, assignment), &target, execution)
}

fn selection(
    director: [u8; 16],
    assignment: u32,
    inference: i64,
    deployment: &str,
    assignment_review: &[u8; 32],
    recipient: &[u8],
) -> Selection {
    Selection {
        director,
        policy: POLICY,
        assignment,
        inference,
        deployment_sha256: deployment.to_owned(),
        assignment_sha256: package_release::digest_hex(assignment_review),
        inference_sha256: package_release::digest_hex(&Sha256::digest(recipient)),
    }
}

fn verify_activation(
    path: &Path,
    target: &Selection,
    execution: Option<i64>,
) -> Result<VerifiedActivation> {
    let activation = read_activation(path)?;
    if &activation.target != target {
        return Err("protected Director activation differs from the reviewed disclosure".into());
    }
    let now = ClockSample::current()?.epoch_seconds();
    if now < activation.issued_at
        || now >= activation.expires_at
        || activation
            .expires_at
            .checked_sub(activation.issued_at)
            .is_none_or(|seconds| seconds > LIFETIME_SECONDS)
    {
        return Err("protected Director activation is expired or has an invalid lifetime".into());
    }
    // Bind the approval including its issuance and the stage-specific execution.
    // The authority sees only the digest.
    let mut digest = Sha256::new();
    digest.update(b"AREA51 protected Native disclosure binding v1\0");
    digest.update(serde_json::to_vec(&(&activation, execution))?);
    Ok(VerifiedActivation {
        disclosure_sha256: package_release::digest_hex(&digest.finalize()),
        issuance: activation.issuance,
        expires_at: activation.expires_at,
    })
}

fn activation_path(state: &Path, assignment: u32) -> PathBuf {
    state.join(format!("protected-native-activation-{assignment}.json"))
}

fn encode(activation: &Activation) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(activation)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn read_activation(path: &Path) -> Result<Activation> {
    let file = director::open_record(path)?.ok_or("protected Director activation is missing")?;
    let mut bytes = Vec::new();
    file.take((MAX_ACTIVATION_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ACTIVATION_BYTES {
        return Err("protected Director activation exceeds its size limit".into());
    }
    let activation: Activation =
        serde_json::from_slice(&bytes).map_err(|_| "invalid protected Director activation")?;
    if encode(&activation)? != bytes {
        return Err("protected Director activation is noncanonical".into());
    }
    Ok(activation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ledger::Scope,
        responses::{ManagedInferenceReview, SubscriptionApproval},
    };
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    #[test]
    fn protected_revoke_stops_only_exactly_bound_protected_execution() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let identity = director::with_verified_state(&state, false, |_, director| Ok(director))?;
        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Revocation fixture",
            cell: "Native",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let now = ClockSample::current()?.epoch_seconds();
        let mut fixtures = Vec::new();
        let mut executions = Vec::new();
        for (assignment, protected, scratch) in
            [(10, true, "a51-revk0001"), (11, false, "a51-revk0002")]
        {
            let capsule = TaskCapsule::new(
                assignment,
                SourceRevision {
                    file: SourceFile::Clamp,
                    revision: 1,
                },
                "Synthetic revocation fixture",
            )?;
            let assignment_review = [u8::try_from(assignment)?; 32];
            ledger.approve_director_assignment(
                &capsule,
                scope,
                &assignment_review,
                Default::default(),
            )?;
            let recipient = SubscriptionApproval::new(
                &capsule,
                "fixture",
                "fixture",
                "http://127.0.0.1:1/v1/responses",
                1,
                20,
            )?;
            let managed = ManagedInferenceReview {
                director: identity,
                assignment_review,
                package_manifest: [7; 32],
                policy: POLICY,
                replace_output: false,
                component_check: None,
                archive: None,
                named_sources: vec![],
                search_named_source: false,
            };
            let approval = if protected {
                recipient.with_protected_native_review(managed)
            } else {
                recipient.with_managed_review(managed)
            };
            let review = approval.review()?;
            let inference = ledger.approve_inference(&capsule, &approval, review.as_bytes())?;
            let execution = ledger.begin_director_execution(&capsule, scope, 100, scratch, None)?;
            Ledger::open_for_launch(&state)?.bind_inference(execution, approval)?;
            ledger.acknowledge(execution)?;
            executions.push(execution);

            let expected = selection(
                identity,
                assignment,
                inference,
                &"03".repeat(32),
                &assignment_review,
                review.as_bytes(),
            );
            let activation = Activation {
                purpose: Purpose::ProtectedNativeDirectorActivationV1,
                target: expected,
                issuance: [4; 16],
                issued_at: now,
                expires_at: now + 60,
            };
            fixtures.push((protected, execution, capsule, activation));
        }
        for (protected, execution, capsule, mut activation) in fixtures {
            let assignment = activation.target.assignment;
            let inference = activation.target.inference;
            let path = activation_path(&state, assignment);
            let write = |approval: &Activation| -> Result<()> {
                let mut staged = tempfile::NamedTempFile::new_in(&state)?;
                staged.write_all(&encode(approval)?)?;
                staged.persist(&path)?;
                Ok(())
            };
            let revoke = || {
                command(
                    OsStr::new("protected-revoke"),
                    &[state.as_os_str().to_owned(), assignment.to_string().into()],
                )
            };
            if protected {
                let digest = activation.target.inference_sha256.clone();
                activation.target.inference_sha256 = "00".repeat(32);
                write(&activation)?;
                assert!(revoke().is_err());
                ledger.require_active_execution(execution)?;
                activation.target.inference_sha256 = digest;
                write(&activation)?;
                revoke()?;
                assert!(!path.exists());
            } else {
                assert!(
                    ledger
                        .protected_native_recipient_review(inference, &capsule, Some(execution))
                        .is_err()
                );
                write(&activation)?;
                assert!(revoke().is_err());
                ledger.require_active_execution(execution)?;
                assert!(path.exists());
            }
        }
        let ledger = Ledger::open_director_read_only(&state)?;
        assert!(ledger.require_active_execution(executions[0]).is_err());
        assert!(ledger.director_execution(executions[0])?.stop_requested);
        ledger.require_active_execution(executions[1])?;
        Ok(())
    }
}
