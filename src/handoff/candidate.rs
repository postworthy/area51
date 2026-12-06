//! Qualification exercises only an exact built-in Native task with synthetic inference.

use super::*;
use crate::{director_assignment, poc};

const APPROVAL: &str = "native-qualification-director-approval.json";
const APPROVAL_PURPOSE: ApprovalScope = ApprovalScope::NativeQualificationCandidateDirectorApproval;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Purpose {
    NativeQualificationCandidateV1,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateReview {
    purpose: Purpose,
    policy: u32,
    director: String,
    state: PathBuf,
    installation: PathBuf,
    host: Host,
    release: InstalledRelease,
    publisher_key_sha256: String,
    reviewer_key_sha256: String,
    evidence: ProfileReview,
    fixed_capsule_sha256: String,
    fixed_capsule_preview: String,
    inference_destination: String,
}

impl CandidateReview {
    fn render(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_REVIEW_BYTES {
            return Err("Native candidate review exceeds its size limit".into());
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let review: Self = serde_json::from_slice(bytes)
            .map_err(|_| "invalid Native qualification candidate review")?;
        if review.policy != conformance::POLICY || review.render()? != bytes {
            return Err(
                "Native candidate review is noncanonical or uses a different policy".into(),
            );
        }
        Ok(review)
    }

    fn current(
        state: &Path,
        director: [u8; 16],
        installation: &VerifiedNativeInstallation,
        publisher: &[u8],
        reviewer: &[u8],
    ) -> Result<Self> {
        if publisher == reviewer {
            return Err("Native candidate requires distinct publisher and reviewer keys".into());
        }
        let release = package_release::verify_handoff_release(
            &installation.path,
            publisher,
            &installation.manifest_digest,
        )?;
        let (host, evidence) =
            conformance::native_candidate_evidence(state, director, installation)?;
        let capsule = poc::native_qualification_capsule()?;
        let mut fixed_capsule = Vec::new();
        capsule.write(&mut fixed_capsule)?;
        Ok(Self {
            purpose: Purpose::NativeQualificationCandidateV1,
            policy: conformance::POLICY,
            director: digest_hex(&director),
            state: state.to_owned(),
            installation: installation.path.clone(),
            host,
            release,
            publisher_key_sha256: digest_hex(&Sha256::digest(publisher)),
            reviewer_key_sha256: digest_hex(&Sha256::digest(reviewer)),
            evidence,
            fixed_capsule_sha256: digest_hex(&Sha256::digest(fixed_capsule)),
            fixed_capsule_preview: capsule.to_string(),
            inference_destination: "in-process deterministic synthetic provider".into(),
        })
    }
}

/// Private issuance through the candidate command. No protected workload can use this gate.
pub(crate) struct NativeQualificationGate<'a> {
    state: &'a Path,
    installation: &'a VerifiedNativeInstallation,
    publisher: [u8; 32],
    reviewer: [u8; 32],
    review_path: &'a Path,
    signature_path: &'a Path,
    expected_review: [u8; 32],
    expected_approval: Option<[u8; 32]>,
}

fn read_signed_review(
    path: &Path,
    signature_path: &Path,
    trusted_reviewer: &[u8],
    expected_digest: [u8; 32],
) -> Result<Vec<u8>> {
    let bytes = package_release::read_bounded(path, MAX_REVIEW_BYTES)?;
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != expected_digest {
        return Err("Native candidate review changed".into());
    }
    let signature = package_release::read_signature(signature_path)?;
    package_release::verify_detached(trusted_reviewer, &bytes, &signature)
        .map_err(|_| "invalid Native candidate reviewer signature")?;
    Ok(bytes)
}

impl NativeQualificationGate<'_> {
    fn verify_review(&self, state: &Path, director: [u8; 16]) -> Result<Vec<u8>> {
        let bytes = read_signed_review(
            self.review_path,
            self.signature_path,
            &self.reviewer,
            self.expected_review,
        )?;
        let current = CandidateReview::current(
            state,
            director,
            self.installation,
            &self.publisher,
            &self.reviewer,
        )?;
        if current.render()? != bytes {
            return Err(
                "Native candidate review differs from current evidence or deployment".into(),
            );
        }
        self.installation.generation.require_current()?;
        Ok(bytes)
    }

    pub(crate) fn with_current<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.with_current_approval(|_| operation())?
    }

    pub(crate) fn with_current_approval<T>(
        &self,
        operation: impl FnOnce(&dyn Fn() -> bool) -> T,
    ) -> Result<T> {
        director::with_verified_state(self.state, false, |state, director| {
            let bytes = self.verify_review(state, director)?;
            let approval = current_approval(
                state,
                director,
                &bytes,
                self.expected_approval,
                epoch_seconds()?,
            )?;
            // Hold the shared Director lock until the caller settles. A writer
            // cannot revoke or replace this receipt during the transaction.
            Ok(operation(&|| {
                epoch_seconds().is_ok_and(|now| approval.valid_at(now))
            }))
        })
    }
}

fn current_approval(
    state: &Path,
    director: [u8; 16],
    review: &[u8],
    expected: Option<[u8; 32]>,
    now: u64,
) -> Result<DirectorApproval> {
    let approval = read_approval(&state.join(APPROVAL))?;
    approval.verify_for(APPROVAL_PURPOSE, director, ProfileKind::Native, review, now)?;
    let current_digest = <[u8; 32]>::from(Sha256::digest(approval.render()?));
    if expected != Some(current_digest) {
        return Err("Native candidate Director approval changed".into());
    }
    Ok(approval)
}

fn revoke(state: &Path) -> Result<bool> {
    director::with_verified_state(state, true, |state, director| {
        let path = state.join(APPROVAL);
        let Some(approval) = read_optional_approval(&path)? else {
            return Ok(false);
        };
        if !approval.matches_recipient(APPROVAL_PURPOSE, director, ProfileKind::Native) {
            return Err(
                "Native candidate approval belongs to a different purpose or Director".into(),
            );
        }
        std::fs::remove_file(&path)?;
        File::open(state)?.sync_all()?;
        Ok(true)
    })
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [verb, state] if verb == "revoke" => {
            let revoked = revoke(Path::new(state))?;
            println!(
                "{} Protected operation remains disabled.",
                if revoked {
                    "Revoked the Native qualification candidate approval."
                } else {
                    "No Native qualification candidate approval was present."
                }
            );
            Ok(())
        }
        [verb, state] if verb == "record" => conformance::record_native_candidate(Path::new(state)),
        [verb, state, publisher, reviewer] if verb == "preview" => {
            let publisher = package_release::trusted_public(Path::new(publisher))?;
            let reviewer = package_release::trusted_public(Path::new(reviewer))?;
            let installation = conformance::installed_native()?;
            director::with_verified_state(Path::new(state), false, |state, director| {
                let review = CandidateReview::current(
                    state,
                    director,
                    &installation,
                    &publisher,
                    &reviewer,
                )?;
                io::stdout().lock().write_all(&review.render()?)?;
                Ok(())
            })
        }
        [verb, private, review, signature] if verb == "sign" => {
            let bytes = package_release::read_bounded(Path::new(review), MAX_REVIEW_BYTES)?;
            let review = CandidateReview::decode(&bytes)?;
            if review.publisher_key_sha256 == review.reviewer_key_sha256 {
                return Err(
                    "Native candidate requires distinct publisher and reviewer keys".into(),
                );
            }
            package_release::sign_detached_for(
                Path::new(private),
                &bytes,
                Path::new(signature),
                Some(&review.reviewer_key_sha256),
            )
        }
        [verb, state, publisher, reviewer, review, signature]
            if verb == "approve" || verb == "run" =>
        {
            let review_path = Path::new(review);
            let bytes = package_release::read_bounded(review_path, MAX_REVIEW_BYTES)?;
            CandidateReview::decode(&bytes)?;
            let installation = conformance::installed_native()?;
            let mut gate = NativeQualificationGate {
                state: Path::new(state),
                installation: &installation,
                publisher: package_release::trusted_public(Path::new(publisher))?,
                reviewer: package_release::trusted_public(Path::new(reviewer))?,
                review_path,
                signature_path: Path::new(signature),
                expected_review: Sha256::digest(&bytes).into(),
                expected_approval: None,
            };
            if verb == "approve" {
                director::with_verified_state(gate.state, true, |state, director| {
                    gate.verify_review(state, director)?;
                    let approval = DirectorApproval::issue_for(
                        APPROVAL_PURPOSE,
                        director,
                        ProfileKind::Native,
                        &bytes,
                        epoch_seconds()?,
                    )?;
                    write_approval(state, &state.join(APPROVAL), &approval)
                })?;
                println!(
                    "Approved the fixed Native qualification candidate. Protected operation remains disabled."
                );
                return Ok(());
            }
            gate.expected_approval = Some(director::with_verified_state(
                gate.state,
                false,
                |state, _| {
                    let approval = read_approval(&state.join(APPROVAL))?;
                    Ok(Sha256::digest(approval.render()?).into())
                },
            )?);
            director_assignment::native_qualification_rehearsal(&installation, &gate)?;
            println!(
                "Native qualification candidate rehearsal passed. Protected operation remains disabled."
            );
            Ok(())
        }
        _ => Err(concat!(
            "usage: area51 handoff candidate record STATE | preview STATE PUBLISHER REVIEWER | ",
            "sign REVIEWER-PRIVATE REVIEW SIGNATURE | revoke STATE | ",
            "approve|run STATE PUBLISHER REVIEWER REVIEW SIGNATURE"
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn candidate_render() -> Result<Vec<u8>> {
        let digest = "00".repeat(32);
        let json = serde_json::json!({
            "purpose":"native-qualification-candidate-v1",
            "policy":conformance::POLICY,
            "director":"01".repeat(16),
            "state":"/fixture/state",
            "installation":"/fixture/install",
            "host":{
                "os":"linux","arch":"x86_64","product_version":"fixture",
                "kernel_release":"fixture","kernel_build":"fixture","boot_session":"fixture"
            },
            "release":{
                "platform":"linux-x86_64","source_sha256":digest,"archive_sha256":digest,
                "inventory_sha256":digest,"metadata_sha256":digest,"sequence":1
            },
            "publisher_key_sha256":digest,"reviewer_key_sha256":"02".repeat(32),
            "evidence":{
                "kind":"native","collected_at":1,"evidence_sha256":digest,"passed_checks":[],
                "configuration":{
                    "name":"fixture","vcpus":1,"memory_mib":128,"filesystem":"private",
                    "network":"denied","broker_port":null,"time_limit":"fixture","host_confinement":"fixture"
                }
            },
            "fixed_capsule_sha256":digest,
            "fixed_capsule_preview":"fixture",
            "inference_destination":"in-process deterministic synthetic provider"
        });
        serde_json::from_value::<CandidateReview>(json)?.render()
    }

    fn key(directory: &Path, label: &str) -> Result<(PathBuf, [u8; 32])> {
        let private = directory.join(format!("{label}.key"));
        let public = directory.join(format!("{label}.pub"));
        package_release::command(&[
            "keygen-synthetic".into(),
            private.as_os_str().into(),
            public.as_os_str().into(),
        ])?;
        Ok((private, package_release::trusted_public(&public)?))
    }

    #[test]
    fn native_candidate_requires_exact_signed_purpose_and_bytes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let review = directory.path().join("review");
        let signature = directory.path().join("signature");
        let bytes = candidate_render()?;
        CandidateReview::decode(&bytes)?;
        fs::write(&review, &bytes)?;
        assert!(Handoff::read_canonical(&review).is_err());
        let crossed = std::str::from_utf8(&bytes)?
            .replace("native-qualification-candidate-v1", "synthetic-handoff");
        assert!(CandidateReview::decode(crossed.as_bytes()).is_err());
        let (private, reviewer) = key(directory.path(), "reviewer")?;
        let (_, publisher) = key(directory.path(), "publisher")?;
        package_release::sign_detached(&private, &bytes, &signature)?;
        let digest = Sha256::digest(&bytes).into();
        read_signed_review(&review, &signature, &reviewer, digest)?;
        assert!(read_signed_review(&review, &signature, &publisher, digest).is_err());
        fs::write(&review, crossed)?;
        assert!(read_signed_review(&review, &signature, &reviewer, digest).is_err());
        Ok(())
    }

    #[test]
    fn candidate_revocation_and_reapproval_deny_publication_for_the_old_run() -> Result<()> {
        use crate::ledger::{AssignmentGrants, DirectorExecutionOutcome, Ledger, Scope};
        use std::cell::Cell;

        let directory = tempfile::tempdir()?;
        let state = directory.path().join("state");
        director::report(Some(&state), true)?;
        let review = candidate_render()?;
        let now = 10_000;
        let (identity, original) =
            director::with_verified_state(&state, true, |state, identity| {
                let candidate = DirectorApproval::issue_for(
                    APPROVAL_PURPOSE,
                    identity,
                    ProfileKind::Native,
                    &review,
                    now,
                )?;
                write_approval(state, &state.join(APPROVAL), &candidate)?;
                let synthetic =
                    DirectorApproval::issue(identity, ProfileKind::Native, &review, now)?;
                write_approval(
                    state,
                    &approval_record(state, ProfileKind::Native),
                    &synthetic,
                )?;
                Ok((identity, candidate))
            })?;
        let expected = Some(Sha256::digest(original.render()?).into());
        current_approval(&state, identity, &review, expected, now)?;

        assert!(revoke(&state)?);
        assert!(!revoke(&state)?);
        assert!(current_approval(&state, identity, &review, expected, now).is_err());
        read_approval(&approval_record(&state, ProfileKind::Native))?.verify(
            identity,
            ProfileKind::Native,
            &review,
            now,
        )?;
        let replacement = director::with_verified_state(&state, true, |state, identity| {
            let replacement = DirectorApproval::issue_for(
                APPROVAL_PURPOSE,
                identity,
                ProfileKind::Native,
                &review,
                now,
            )?;
            write_approval(state, &state.join(APPROVAL), &replacement)?;
            Ok(replacement)
        })?;
        assert!(current_approval(&state, identity, &review, expected, now).is_err());
        let new_digest = Some(Sha256::digest(replacement.render()?).into());

        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Qualification",
            cell: "Native",
        };
        let capsule = poc::native_qualification_capsule()?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &[1; 32],
            AssignmentGrants::default(),
        )?;
        let run = ledger.begin_director_execution(&capsule, scope, 100, "a51-reap0001", None)?;
        ledger.acknowledge(run)?;
        director::with_verified_state(&state, false, |state, identity| {
            let receipt = current_approval(state, identity, &review, new_digest, now)?;
            let checks = Cell::new(0);
            let (outcome, _) = ledger.settle_director_execution(
                run,
                &capsule,
                Some(poc::CLAMP_SOURCE),
                None,
                None,
                || {
                    let check = checks.get();
                    checks.set(check + 1);
                    receipt.valid_at(if check == 0 {
                        now
                    } else {
                        replacement.expires_at
                    })
                },
            )?;
            assert_eq!(checks.get(), 2);
            assert!(outcome == DirectorExecutionOutcome::Failed);
            Ok(())
        })?;
        assert!(ledger.artifact(run).is_err());
        Ok(())
    }

    #[test]
    fn candidate_revocation_preserves_wrong_purpose_records() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = directory.path().join("state");
        director::report(Some(&state), true)?;
        let record = state.join(APPROVAL);
        director::with_verified_state(&state, true, |state, identity| {
            let ordinary =
                DirectorApproval::issue(identity, ProfileKind::Native, b"ordinary", 10_000)?;
            write_approval(state, &record, &ordinary)
        })?;
        let before = fs::read(&record)?;
        assert!(revoke(&state).is_err());
        assert_eq!(fs::read(record)?, before);
        Ok(())
    }

    #[test]
    fn native_candidate_requires_separate_current_director_approval() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = directory.path().join("state");
        director::report(Some(&state), true)?;
        director::with_verified_state(&state, true, |state, identity| {
            let bytes = candidate_render()?;
            let now = 10_000;
            let old = DirectorApproval::issue(identity, ProfileKind::Native, &bytes, now)?;
            assert!(
                old.verify_for(APPROVAL_PURPOSE, identity, ProfileKind::Native, &bytes, now)
                    .is_err()
            );
            let path = state.join(APPROVAL);
            assert!(read_approval(&path).is_err());
            let approved = DirectorApproval::issue_for(
                APPROVAL_PURPOSE,
                identity,
                ProfileKind::Native,
                &bytes,
                now,
            )?;
            write_approval(state, &path, &approved)?;
            let stored = read_approval(&path)?;
            stored.verify_for(APPROVAL_PURPOSE, identity, ProfileKind::Native, &bytes, now)?;
            assert!(
                stored
                    .verify(identity, ProfileKind::Native, &bytes, now)
                    .is_err()
            );
            assert!(
                stored
                    .verify_for(
                        APPROVAL_PURPOSE,
                        identity,
                        ProfileKind::Native,
                        &bytes,
                        approved.expires_at
                    )
                    .is_err()
            );
            assert!(
                stored
                    .verify_for(APPROVAL_PURPOSE, [42; 16], ProfileKind::Native, &bytes, now)
                    .is_err()
            );
            assert!(
                stored
                    .verify_for(
                        APPROVAL_PURPOSE,
                        identity,
                        ProfileKind::Native,
                        b"changed",
                        now
                    )
                    .is_err()
            );
            Ok(())
        })
    }
}
