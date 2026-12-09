//! Exact, single-use recipient review for the managed Codex Contractor.

use std::{
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::mpsc,
};

use area51::{
    capsule::{SourceFile, SourceRevision, TaskCapsule},
    contractor_tool_result::ProbeKind,
    protocol,
};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::{self, VerifiedNativeInstallation},
    ledger::{Ledger, ReviewedAssignment, Scope},
    poc::{
        CONTRACTOR_SOURCE,
        managed_contractor::{Launch, Scenario},
    },
    responses::{
        ContractorResponses, ManagedInferenceReview, SubscriptionApproval, SubscriptionCredential,
        SubscriptionRoute,
    },
    scratch::{RunDirectory, ScratchRoot},
    signin,
};

use super::{MAX_INPUT_BYTES, assignment_id, checked_review, read_file, with_verified_state};

const FIXED_ID: u32 = 107;
const PROGRAM: &str = "Synthetic live-contractor qualification";
const CELL: &str = "Clamp";
const MODEL: &str = "area51-synthetic-contractor";
const TOOL_ID: u32 = 108;
const ELF_TOOL_ID: u32 = 109;

fn fixed_capsule() -> Result<TaskCapsule> {
    Ok(TaskCapsule::new(
        FIXED_ID,
        SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        },
        &format!(
            "Return the exact synthetic Rust source in the structured artifact. Preserve the final newline.\n\n{CONTRACTOR_SOURCE}"
        ),
    )?)
}

pub(crate) fn draft() -> Result<()> {
    let capsule = fixed_capsule()?;
    println!(
        "{}",
        serde_json::json!({
            "assignment": FIXED_ID, "program": PROGRAM, "cell": CELL,
            "file": capsule.grant().file.filename(), "revision": capsule.grant().revision,
            "brief": capsule.brief(),
        })
    );
    Ok(())
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn tool_draft(probe: ProbeKind) -> Result<()> {
    let capsule = tool_capsule(probe)?;
    println!(
        "{}",
        serde_json::json!({"assignment": capsule.assignment(), "program": PROGRAM, "cell": CELL,
        "file":capsule.grant().file.filename(), "revision":capsule.grant().revision, "brief":capsule.brief()})
    );
    Ok(())
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn tool_capsule(probe: ProbeKind) -> Result<TaskCapsule> {
    let (id, brief) = match probe {
        ProbeKind::Checksum => (
            TOOL_ID,
            "Use the reviewed Hangar checksum tool. After the confirmed result, return a structured Rust artifact that defines pub const REVIEWED_SHA256: &str with exactly the reported lowercase digest. Preserve the final newline.",
        ),
        ProbeKind::ElfHeader => (ELF_TOOL_ID, area51::contractor_elf_fixture::BRIEF),
    };
    Ok(TaskCapsule::new(
        id,
        SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        },
        brief,
    )?)
}

struct Recipient {
    state: PathBuf,
    installation: VerifiedNativeInstallation,
    codex: crate::contractor_import::CodexSource,
    payload: [u8; 32],
    director: [u8; 16],
    assignment: ReviewedAssignment,
    review: [u8; 32],
}

impl Recipient {
    fn prepare(state: &Path, assignment: u32) -> Result<Self> {
        let installation = conformance::installed_native()?;
        let (codex, payload) = conformance::installed_contractor(&installation)?;
        let (state, director, assignment, review) =
            with_verified_state(state, false, |path, director| {
                let ledger = Ledger::open_read_only(path)?;
                let (approved, review) =
                    checked_review(&ledger, assignment, director, &installation, payload)?;
                let digest = Sha256::digest(review.as_bytes()).into();
                ledger.require_director_contractor(assignment, &digest)?;
                Ok((path.to_owned(), director, approved, digest))
            })?;
        Ok(Self {
            state,
            installation,
            codex,
            payload,
            director,
            assignment,
            review,
        })
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    fn tool_assignment_review(
        state: &Path,
        assignment: u32,
        catalog: [u8; 32],
        authority: &crate::director::VerifiedStateLease,
    ) -> Result<(Self, String, i64)> {
        use std::fmt::Write as _;
        let installation = conformance::installed_native()?;
        let (codex, payload) = conformance::installed_contractor(&installation)?;
        let director = authority.identity;
        let ledger = Ledger::open_director_read_only(&authority.path)?;
        let (assignment, mut exact) =
            checked_review(&ledger, assignment, director, &installation, payload)?;
        let probe = ProbeKind::from_brief(assignment.capsule.brief());
        if assignment.capsule != tool_capsule(probe)?
            || assignment.scope.program != PROGRAM
            || assignment.scope.cell != CELL
        {
            return Err("expected the exact synthetic Contractor tool Assignment".into());
        }
        let backing = crate::oci_catalog::authorize(
            authority,
            Scope {
                program: PROGRAM,
                cell: CELL,
            },
            catalog,
        )?;
        exact.truncate(
            exact
                .find("Fixed host loopback fixture")
                .ok_or("missing Contractor review header")?,
        );
        writeln!(
            exact,
            "Managed Codex synthetic tool qualification v1\nExact OCI catalog review SHA-256 {}\nBacking SHA-256 {}\n{} input revision 1 SHA-256 {}\nExpiry {}\nThis review allows the worker to request the tool. The Director must approve activation and result disclosure separately.",
            crate::package_release::digest_hex(&catalog),
            crate::package_release::digest_hex(&backing.pin.sha256),
            if probe == ProbeKind::Checksum {
                "Checksum"
            } else {
                "Static ELF"
            },
            crate::package_release::digest_hex(&probe.input_sha256()),
            backing.gate.expires_at
        )?;
        let review = Sha256::digest(exact.as_bytes()).into();
        Ok((
            Self {
                state: state.to_owned(),
                installation,
                codex,
                payload,
                director,
                assignment,
                review,
            },
            exact,
            backing.gate.expires_at,
        ))
    }

    fn approval(
        &self,
        route: &SubscriptionRoute,
        account: &str,
        model: &str,
        tokens: u64,
    ) -> Result<SubscriptionApproval> {
        let capsule = &self.assignment.capsule;
        Ok(self
            .base_approval(route, account, model, 1, tokens)?
            .with_contractor(self.review, self.payload, capsule)?)
    }

    fn base_approval(
        &self,
        route: &SubscriptionRoute,
        account: &str,
        model: &str,
        requests: u32,
        tokens: u64,
    ) -> Result<SubscriptionApproval> {
        Ok(SubscriptionApproval::new(
            &self.assignment.capsule,
            account,
            model,
            route.endpoint(),
            requests,
            tokens,
        )?
        .with_managed_review(ManagedInferenceReview {
            director: self.director,
            assignment_review: self.assignment.review_digest,
            package_manifest: self.installation.manifest_digest,
            policy: conformance::POLICY,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: Vec::new(),
            search_named_source: false,
        }))
    }

    fn approve(&self, approval: &SubscriptionApproval, exact: &[u8]) -> Result<i64> {
        with_verified_state(&self.state, true, |path, director| {
            if director != self.director {
                return Err("Director identity changed during Contractor review".into());
            }
            Ledger::open_for_launch(path)?.approve_inference(
                &self.assignment.capsule,
                approval,
                exact,
            )
        })
    }

    fn launch(
        &self,
        route: SubscriptionRoute,
        approval: SubscriptionApproval,
        load: impl FnOnce() -> Result<SubscriptionCredential>,
    ) -> Result<()> {
        self.launch_responses(route, approval, load, None)
    }

    fn launch_responses(
        &self,
        route: SubscriptionRoute,
        approval: SubscriptionApproval,
        load: impl FnOnce() -> Result<SubscriptionCredential>,
        synthetic_outage_writer: Option<&Ledger>,
    ) -> Result<()> {
        let ledger = with_verified_state(&self.state, false, |path, director| {
            let contractor = approval.contractor();
            if director != self.director
                || !contractor.is_some_and(|review| {
                    review.review_digest == self.review && review.payload_digest == self.payload
                })
                || !approval.managed_review().is_some_and(|review| {
                    review.director == director
                        && review.assignment_review == self.assignment.review_digest
                        && review.package_manifest == self.installation.manifest_digest
                        && review.policy == conformance::POLICY
                })
            {
                return Err(
                    "Contractor recipient review does not match the current Director or runtime"
                        .into(),
                );
            }
            let ledger = Ledger::open_for_launch(path)?;
            ledger.require_assignment_current(self.assignment.capsule.assignment())?;
            ledger.require_unused_inference(&approval)?;
            Ok(ledger)
        })?;
        let scratch = ScratchRoot::open_checked(&self.state, Some(self.director))?;
        let (reservation, delivery) = reserve_responses(
            &scratch,
            &self.assignment.scope.program,
            route,
            approval,
            load,
        )?;
        Launch {
            state: &self.state,
            director: self.director,
            installation: &self.installation,
            capsule: &self.assignment.capsule,
            scope: Scope {
                program: &self.assignment.scope.program,
                cell: &self.assignment.scope.cell,
            },
            codex: &self.codex,
            review: &self.review,
            oci_review: delivery
                .approval
                .contractor_checksum()
                .map(|policy| policy.catalog_review),
        }
        .run(
            ledger,
            Scenario::Responses {
                delivery: &delivery,
                synthetic_outage_writer,
                reservation: Some(reservation),
            },
        )
    }
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn tool_assignment(
    state: &Path,
    assignment: &OsStr,
    catalog: &OsStr,
    exact: Option<&Path>,
) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let catalog =
        crate::oci_catalog::hash_arg(catalog.to_str().ok_or("invalid OCI review digest")?)?;
    let authority = crate::director::VerifiedStateLease::acquire(state, exact.is_some())?;
    let (recipient, preview, _) =
        Recipient::tool_assignment_review(&authority.path, assignment, catalog, &authority)?;
    if let Some(exact) = exact {
        if read_file(exact, MAX_INPUT_BYTES)? != preview.as_bytes() {
            return Err("Contractor tool Assignment differs from the exact reviewed bytes".into());
        }
        Ledger::open_for_launch(&authority.path)?.approve_contractor_oci(
            assignment,
            &recipient.review,
            catalog,
            recipient.director,
        )?;
        println!("Approved synthetic Codex tool eligibility for Assignment {assignment}.");
    } else {
        io::stdout().lock().write_all(preview.as_bytes())?;
    }
    Ok(())
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn tool_recipient(mode: &OsStr, args: &[OsString]) -> Result<()> {
    use crate::responses::contractor_tool::ContractorChecksumReview;
    let [
        state,
        assignment,
        profiles,
        profile,
        model,
        tokens,
        policy,
        tail @ ..,
    ] = args
    else {
        return Err("tool recipient preview requires state, Assignment, profiles, profile, model, token threshold and result policy".into());
    };
    let (dispatch, reviewed_file) = match (mode.to_str(), tail) {
        (Some("contractor-tool-preview"), []) => (false, None),
        (Some("contractor-tool-approve"), [file]) => (false, Some(Path::new(file))),
        (Some("contractor-tool-run"), [consent]) if consent == "--accept-provider-usage-without-hard-cap" => (true, None),
        _ => return Err("synthetic Contractor tool launch requires exact approval and explicit provider usage consent".into()),
    };
    let checksum: ContractorChecksumReview =
        serde_json::from_slice(&read_file(Path::new(policy), MAX_INPUT_BYTES)?)?;
    if checksum.input_sha256 != checksum.probe.input_sha256() || checksum.input_revision != 1 {
        return Err(
            "tool recipient preview requires the exact synthetic checksum Assignment and input"
                .into(),
        );
    }
    let authority = crate::director::VerifiedStateLease::acquire(Path::new(state), false)?;
    let (recipient, _, oci_expiry) = Recipient::tool_assignment_review(
        &authority.path,
        assignment_id(assignment)?,
        checksum.catalog_review,
        &authority,
    )?;
    if ProbeKind::from_brief(recipient.assignment.capsule.brief()) != checksum.probe {
        return Err("tool result case differs from the reviewed Contractor Assignment".into());
    }
    Ledger::open_director_read_only(&authority.path)?.require_contractor_oci(
        recipient.assignment.capsule.assignment(),
        &recipient.review,
        checksum.catalog_review,
    )?;
    if checksum.expires_at <= i64::try_from(jsonwebtoken::get_current_timestamp())?
        || checksum.expires_at > oci_expiry
    {
        return Err("tool result approval expiry is outside the reviewed OCI lifetime".into());
    }
    drop(authority);
    let tokens = crate::budget_policy::parse_live_tokens(tokens)?;
    signin::with_inference_recipient(
        Path::new(profiles),
        profile.to_str().ok_or("invalid profile name")?,
        dispatch,
        |account, load| {
            let route = signin::host_inference_route(None);
            let approval = recipient
                .base_approval(
                    &route,
                    account,
                    model.to_str().ok_or("invalid model")?,
                    2,
                    tokens,
                )?
                .with_contractor_checksum(
                    recipient.review,
                    recipient.payload,
                    &recipient.assignment.capsule,
                    checksum,
                )?;
            if let Some(load) = load {
                recipient.launch(route, approval, load)?;
            } else if let Some(file) = reviewed_file {
                let id = recipient.approve(&approval, &read_file(file, MAX_INPUT_BYTES)?)?;
                println!("Approved exact standalone Contractor tool result recipient {id}.");
            } else {
                io::stdout()
                    .lock()
                    .write_all(approval.review()?.as_bytes())?;
            }
            Ok(())
        },
    )
}

fn reserve_responses(
    scratch: &ScratchRoot,
    program: &str,
    route: SubscriptionRoute,
    approval: SubscriptionApproval,
    load: impl FnOnce() -> Result<SubscriptionCredential>,
) -> Result<(RunDirectory, ContractorResponses)> {
    // The inherited scratch lease serializes the exact unused approval before
    // either credential access or worker provisioning. Binding consumes it.
    let reservation = scratch.reserve_inference(program, true, &approval)?;
    let delivery = ContractorResponses {
        route,
        approval,
        credential: load()?,
    };
    delivery.require_recipient()?;
    Ok((reservation, delivery))
}

#[cfg(test)]
#[test]
fn contractor_launch_reserves_one_unused_review_before_loading_credentials() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let state = temporary.path().join("state");
    crate::director::report(Some(&state), true)?;
    let director = with_verified_state(&state, false, |_, identity| Ok(identity))?;
    let scratch = ScratchRoot::open_checked(&state, Some(director))?;
    let mut ledger = Ledger::create_or_open(&state)?;
    let scope = Scope {
        program: PROGRAM,
        cell: CELL,
    };
    ledger.create_program(scope.program)?;
    ledger.create_cell(scope.program, scope.cell)?;
    let capsule = fixed_capsule()?;
    let assignment_review = [1; 32];
    let contractor_review = [2; 32];
    ledger.approve_director_assignment(&capsule, scope, &assignment_review, Default::default())?;
    ledger.approve_director_contractor(capsule.assignment(), &contractor_review)?;
    let route = SubscriptionRoute::new(
        "https://127.0.0.1:1234/v1/responses".into(),
        ureq::Agent::config_builder().build(),
    );
    let account = "synthetic account";
    let approval = SubscriptionApproval::new(&capsule, account, MODEL, route.endpoint(), 1, 42)?
        .with_managed_review(ManagedInferenceReview {
            director,
            assignment_review,
            package_manifest: [3; 32],
            policy: conformance::POLICY,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: Vec::new(),
            search_named_source: false,
        })
        .with_contractor(contractor_review, [4; 32], &capsule)?;
    let reserve = |load| {
        reserve_responses(
            &scratch,
            scope.program,
            route.clone(),
            approval.clone(),
            load,
        )
    };
    let deny_load = || panic!("rejected review attempted credential access");
    let unused_denial = "exact inference approval is absent or already used";
    assert!(reserve(deny_load).is_err_and(|error| error.to_string() == unused_denial));

    ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
    let credential = |identity: &str| {
        SubscriptionCredential::new(
            identity.into(),
            zeroize::Zeroizing::new("unused-synthetic-token".into()),
            jsonwebtoken::get_current_timestamp().saturating_add(60),
        )
    };
    assert!(
        reserve_responses(
            &scratch,
            scope.program,
            route.clone(),
            approval.clone(),
            || { Err("synthetic credential access failed".into()) }
        )
        .is_err()
    );
    assert!(
        reserve_responses(
            &scratch,
            scope.program,
            route.clone(),
            approval.clone(),
            || { Ok(credential("other synthetic account")) }
        )
        .is_err()
    );
    let (reserved, _) = reserve_responses(
        &scratch,
        scope.program,
        route.clone(),
        approval.clone(),
        || Ok(credential(account)),
    )?;
    assert!(reserve(deny_load).is_err_and(|error| {
        error.to_string() == "exact inference approval already has a worker scratch lease"
    }));
    reserved.close()?;
    let (retried, _) = reserve_responses(
        &scratch,
        scope.program,
        route.clone(),
        approval.clone(),
        || Ok(credential(account)),
    )?;
    let scratch_name = retried
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("missing synthetic scratch name")?;
    let execution = ledger.begin_director_execution(&capsule, scope, 100, scratch_name, None)?;
    ledger.bind_director_contractor(execution, &contractor_review)?;
    ledger.acknowledge(execution)?;
    let journal = Ledger::open_for_launch(&state)?.bind_inference(execution, approval.clone())?;
    assert_eq!(journal.usage()?, crate::responses::Usage::default());
    retried.close()?;
    assert!(reserve(deny_load).is_err_and(|error| error.to_string() == unused_denial));
    for entry in std::fs::read_dir(scratch.path())? {
        assert!(!entry?.file_type()?.is_dir());
    }
    Ok(())
}

pub(crate) fn live(mode: &OsStr, args: &[OsString]) -> Result<()> {
    let [
        state,
        assignment,
        profiles,
        profile,
        model,
        tokens,
        tail @ ..,
    ] = args
    else {
        return Err("Contractor inference requires state, assignment, profile directory, profile, model and token threshold".into());
    };
    let reviewed = match (mode.to_str(), tail) {
        (Some("live-preview"), []) => None,
        (Some("live-approve"), [file]) => Some(Path::new(file)),
        (Some("live-run"), [consent]) if consent == "--accept-provider-usage-without-hard-cap" => None,
        _ => return Err("Contractor inference requires an exact review file for approval and explicit usage consent for launch".into()),
    };
    let recipient = Recipient::prepare(Path::new(state), assignment_id(assignment)?)?;
    if recipient.assignment.capsule != fixed_capsule()?
        || recipient.assignment.scope.program != PROGRAM
        || recipient.assignment.scope.cell != CELL
    {
        return Err("live Contractor inference requires the exact built-in synthetic qualification Assignment".into());
    }
    let model = model.to_str().ok_or("invalid model")?;
    let tokens = crate::budget_policy::parse_live_tokens(tokens)?;
    signin::with_inference_recipient(
        Path::new(profiles),
        profile.to_str().ok_or("invalid profile name")?,
        mode == "live-run",
        |account, load| {
            let route = signin::host_inference_route(None);
            let approval = recipient.approval(&route, account, model, tokens)?;
            if let Some(load) = load {
                recipient.launch(route, approval, load)?;
            } else if let Some(reviewed) = reviewed {
                let id = recipient.approve(&approval, &read_file(reviewed, MAX_INPUT_BYTES)?)?;
                println!("Saved managed Contractor inference approval {id}.");
            } else {
                io::stdout()
                    .lock()
                    .write_all(approval.review()?.as_bytes())?;
            }
            Ok(())
        },
    )
}

pub(crate) fn request_limit_fixture(
    state: &Path,
    assignment: &OsStr,
    kind: super::super::inference::ProgramBudgetKind,
) -> Result<()> {
    use super::super::inference::{ProgramBudgetSnapshot, verify_program_request_denial};
    let recipient = Recipient::prepare(state, assignment_id(assignment)?)?;
    signin::with_inference_fixture(|account, credential| {
        let program = &recipient.assignment.scope.program;
        let before = ProgramBudgetSnapshot::exhausted(&recipient.state, program, kind)?;
        let (route, listener) = signin::no_dispatch_responses()?;
        let approval = recipient.approval(&route, account, MODEL, kind.fixture_allowance())?;
        let id = recipient.approve(&approval, approval.review()?.as_bytes())?;
        let outcome = recipient.launch(route, approval, || Ok(credential));
        verify_program_request_denial(&recipient.state, program, id, before, listener, outcome)?;
        println!(
            "Managed Contractor Responses denied the exhausted Program {} before provider dispatch.",
            kind.label()
        );
        Ok(())
    })
}

pub(crate) fn fixture(state: &Path, assignment: &OsStr) -> Result<()> {
    let recipient = Recipient::prepare(state, assignment_id(assignment)?)?;
    let capsule = &recipient.assignment.capsule;
    let grant = capsule.grant();
    let text = serde_json::json!({"file":grant.file.filename(),"revision":grant.revision,"contents":CONTRACTOR_SOURCE}).to_string();
    let mut body: serde_json::Value =
        serde_json::from_slice(&protocol::contractor_request(Some(capsule)))?;
    body["model"] = serde_json::json!(MODEL);
    let bytes = serde_json::to_vec(&body)?;
    for (cancel, budget) in [(false, 42), (true, 42), (false, 16)] {
        signin::with_inference_fixture(|account, credential| {
            let (send, receive) = mpsc::channel();
            let stop_state = recipient.state.clone();
            let stop = cancel.then(|| {
                Box::new(move || -> Result<()> {
                    let approval = receive.recv_timeout(std::time::Duration::from_secs(1))?;
                    let execution = Ledger::open_read_only(&stop_state)?
                        .pending_inference_execution(approval)?;
                    super::super::stop(&stop_state, OsStr::new(&execution.to_string()))
                }) as Box<dyn FnOnce() -> Result<()> + Send>
            });
            let (route, server) =
                signin::synthetic_contractor_responses(bytes.clone(), text.clone(), stop)?;
            let approval = recipient.approval(&route, account, MODEL, budget)?;
            let denied = || Err("unexpected credential load in denied Contractor case".into());
            let missing = recipient.launch(route.clone(), approval.clone(), denied);
            if !missing.is_err_and(|error| {
                error.to_string() == "exact inference approval is absent or already used"
            }) {
                return Err("missing Contractor recipient approval did not fail closed".into());
            }
            let manifest = approval.review()?;
            let id = recipient.approve(&approval, manifest.as_bytes())?;
            let wrong_payload =
                approval
                    .clone()
                    .with_contractor(recipient.review, [0; 32], capsule)?;
            let runtime = recipient.launch(route.clone(), wrong_payload, denied);
            if !runtime.is_err_and(|error| {
                error.to_string()
                    == "Contractor recipient review does not match the current Director or runtime"
            }) {
                return Err("mismatched Contractor payload did not fail closed".into());
            }
            let wrong_credential = recipient.launch(route.clone(), approval.clone(), || {
                Ok(SubscriptionCredential::new(
                    "other-synthetic-account".into(),
                    zeroize::Zeroizing::new("unused-other-synthetic-token".into()),
                    jsonwebtoken::get_current_timestamp().saturating_add(60),
                ))
            });
            if !wrong_credential.is_err_and(|error| error.to_string() == "Contractor subscription runtime, account, destination, or credential differs from review") {
                return Err("mismatched Contractor credential did not fail closed".into());
            }
            let wrong = recipient.approval(&route, "another-synthetic-account", MODEL, budget)?;
            let mismatch = recipient.launch(route.clone(), wrong, denied);
            if !mismatch.is_err_and(|error| {
                error.to_string() == "exact inference approval is absent or already used"
            }) {
                return Err("mismatched Contractor recipient approval did not fail closed".into());
            }
            if cancel {
                send.send(id)?;
            }
            let result = recipient.launch(route.clone(), approval.clone(), || Ok(credential));
            server
                .join()
                .map_err(|_| "synthetic Contractor provider panicked")??;
            let ledger = Ledger::open_read_only(&recipient.state)?;
            let execution = ledger.inference_execution(id)?;
            let usage = ledger.inference_usage(execution)?;
            let run = ledger.director_execution(execution)?;
            if cancel {
                result?;
                if run.outcome.as_deref() != Some("stopped")
                    || usage.unconfirmed_requests != 1
                    || usage.completed_requests != 0
                    || ledger.artifact(execution).is_ok()
                {
                    return Err(
                        "Contractor cancellation did not preserve conservative accounting".into(),
                    );
                }
            } else {
                if usage.completed_requests != 1
                    || usage.unconfirmed_requests != 0
                    || usage.input != 12
                    || usage.output != 5
                {
                    return Err("Contractor usage differs from the verified stream".into());
                }
                if budget == 16 {
                    if !result.is_err_and(|error| {
                        error.to_string()
                            == "Contractor Responses usage exceeded the confirmed token budget"
                    }) || run.outcome.as_deref() != Some("failed")
                        || ledger.artifact(execution).is_ok()
                    {
                        return Err("over-budget Contractor published an artifact".into());
                    }
                } else {
                    result?;
                    if run.outcome.as_deref() != Some("completed")
                        || ledger.artifact(execution)?.contents != CONTRACTOR_SOURCE.as_bytes()
                    {
                        return Err(
                            "Contractor recipient fixture did not publish the exact artifact"
                                .into(),
                        );
                    }
                }
            }
            let replay = recipient.launch(route, approval, denied);
            if !replay.is_err_and(|error| {
                error.to_string() == "exact inference approval is absent or already used"
            }) {
                return Err("Contractor recipient approval accepted a replay".into());
            }
            Ok(())
        })?;
    }
    reservation_outage_fixture(&recipient)?;
    println!(
        "Contractor Responses passed exact recipient, isolated artifact, usage, replay and cancellation checks."
    );
    Ok(())
}

fn reservation_outage_fixture(recipient: &Recipient) -> Result<()> {
    use super::super::inference::{ProgramBudgetKind, ProgramBudgetSnapshot};
    use crate::{responses::Usage, scratch::ScratchRoot};

    let writer = Ledger::open_for_launch(&recipient.state)?;
    let program = &recipient.assignment.scope.program;
    let before = ProgramBudgetSnapshot::read(&writer, program, ProgramBudgetKind::Requests)?;
    let cost_before = writer.program_inference_cost_usage(program)?;
    signin::with_inference_fixture(|account, credential| {
        let (route, listener) = signin::no_dispatch_responses()?;
        let approval = recipient.approval(&route, account, MODEL, 42)?;
        let id = recipient.approve(&approval, approval.review()?.as_bytes())?;
        let result = recipient.launch_responses(route, approval, || Ok(credential), Some(&writer));
        match listener.accept() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Ok(_) => {
                return Err(
                    "Contractor inference journal outage reached the provider listener".into(),
                );
            }
            Err(error) => return Err(error.into()),
        }
        let locked = result.is_err_and(|error| {
            error
                .downcast_ref::<rusqlite::Error>()
                .is_some_and(|error| {
                    error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)
                })
        });
        if !locked {
            return Err("managed Contractor did not report the exact reservation outage".into());
        }

        let ledger = Ledger::open_read_only(&recipient.state)?;
        let execution = ledger.inference_execution(id)?;
        let finished = ledger.director_execution(execution)?;
        let scratch = ScratchRoot::open_checked(&recipient.state, Some(recipient.director))?;
        if !finished.acknowledged
            || finished.outcome.as_deref() != Some("failed")
            || ledger.inference_usage(execution)? != Usage::default()
            || ProgramBudgetSnapshot::read(&ledger, program, ProgramBudgetKind::Requests)? != before
            || ledger.program_inference_cost_usage(program)? != cost_before
            || ledger
                .artifacts()?
                .iter()
                .any(|artifact| artifact.execution == execution)
            || !scratch
                .path()
                .join(&finished.scratch)
                .symlink_metadata()
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        {
            return Err(
                "Contractor journal outage left unexpected accounting, artifact, or scratch".into(),
            );
        }
        println!(
            "Managed Contractor Responses execution {execution} denied an unavailable journal before provider dispatch."
        );
        Ok(())
    })
}
