//! Exact Director recipient review for synthetic repository Native execution.

pub(crate) mod queue_fixture;

use sha2::Digest;

use std::{
    ffi::{OsStr, OsString},
    io::{self, Write},
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{
    Result,
    budget_policy::{
        BudgetPolicy, MANUAL_WAIT_SECONDS, MAX_REPOSITORY_WORKER_SECONDS, RepositoryTiming,
    },
    conformance,
    ledger::{
        BudgetDecision, Ledger, RepositoryQueueClaim, RepositoryQueueLaunch, source_bundle_entries,
    },
    poc::repository_native,
    responses::{
        RepositoryInferenceReview, RepositoryToolResultPolicy, SubscriptionApproval,
        repository::{RepositoryAction, RepositoryResponsesProvider, RepositoryToolResult},
    },
    signin,
};

use super::{
    assignment_id, read_file,
    repository::{parse_sha256, require_installation_review},
    with_verified_state,
};

const MAX_REVIEW_BYTES: usize = 512 * 1024;
const MAX_BUDGET_POLICY_BYTES: usize = 1024;
const MANUAL_POLL: Duration = Duration::from_millis(250);

fn tool_request_id(request: &OsStr) -> Result<[u8; 16]> {
    let request = request
        .to_str()
        .filter(|token| token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or("expected an exact tool request identifier")?;
    Ok(u128::from_str_radix(request, 16)?.to_be_bytes())
}

pub(crate) fn revoke_tool_grant(state: &Path, execution: &OsStr, request: &OsStr) -> Result<()> {
    let execution = super::execution_id(execution)?;
    let request = tool_request_id(request)?;
    with_verified_state(state, true, |path, director| {
        Ledger::open_for_launch(path)?.revoke_worker_environment(director, execution, request)
    })?;
    println!(
        "Revoked this worker tool grant for execution {execution}. Recipient approval is unchanged."
    );
    Ok(())
}

pub(crate) fn revoke_recipient(state: &Path, approval: &OsStr) -> Result<()> {
    let approval = super::execution_id(approval)?;
    with_verified_state(state, true, |path, director| {
        Ledger::open_for_launch(path)?.revoke_repository_recipient(director, approval)
    })?;
    println!("Revoked repository inference recipient {approval}. Prior disclosures are retained.");
    Ok(())
}

pub(crate) fn tool_grant(
    state: &Path,
    execution: &OsStr,
    request: &OsStr,
    exact: Option<&Path>,
) -> Result<()> {
    let execution = super::execution_id(execution)?;
    let id = tool_request_id(request)?;
    let exact = exact
        .map(|file| read_file(file, MAX_REVIEW_BYTES))
        .transpose()?;
    with_verified_state(state, exact.is_some(), |path, director| {
        let ledger = Ledger::open_director_read_only(path)?;
        let (scope, digest, policy, preview) =
            ledger.preview_worker_environment(director, execution, id)?;
        if let Some(exact) = exact {
            if exact != preview {
                return Err("tool grant differs from its exact reviewed bytes".into());
            }
            Ledger::open_for_launch(path)?.approve_environment(
                scope,
                id,
                digest,
                Some(policy),
                crate::ledger::hangar_environment::Approval::Director,
            )?;
            println!(
                "Approved the worker's exact tool request for execution {execution}. Result disclosure authority is unchanged."
            );
        } else {
            io::stdout().lock().write_all(&preview)?;
        }
        Ok(())
    })
}

pub(crate) fn live(mode: &OsStr, args: &[OsString]) -> Result<()> {
    let [
        state,
        assignment,
        profiles,
        profile,
        model,
        requests,
        tokens,
        remaining @ ..,
    ] = args
    else {
        return Err("repository inference requires state, Assignment, profile directory, profile, model, requests and tokens".into());
    };
    let (mut policy, mut timing, mut remaining) = (None, None, remaining);
    let mut tool_result = None;
    let mut implementation_release = None;
    let mut catalog_review = false;
    loop {
        if let [flag, rest @ ..] = remaining
            && flag == "--catalog-needs"
            && !catalog_review
        {
            catalog_review = true;
            remaining = rest;
            continue;
        }
        let [flag, config, rest @ ..] = remaining else {
            break;
        };
        if flag == "--budget-policy" && policy.is_none() {
            policy = Some(
                serde_json::from_slice::<BudgetPolicy>(&read_file(
                    Path::new(config),
                    MAX_BUDGET_POLICY_BYTES,
                )?)
                .map_err(|_| "invalid repository token extension policy")?,
            );
        } else if flag == "--timing-policy" && timing.is_none() {
            timing = Some(
                serde_json::from_slice::<RepositoryTiming>(&read_file(
                    Path::new(config),
                    MAX_BUDGET_POLICY_BYTES,
                )?)
                .map_err(|_| "invalid repository timing policy")?,
            );
        } else if flag == "--tool-result-policy" && tool_result.is_none() {
            tool_result = Some(
                serde_json::from_slice::<RepositoryToolResultPolicy>(&read_file(
                    Path::new(config),
                    MAX_BUDGET_POLICY_BYTES,
                )?)
                .map_err(|_| "invalid repository tool-result disclosure policy")?,
            );
        } else if flag == "--implementation-spec" && implementation_release.is_none() {
            implementation_release = Some(parse_sha256(
                config.to_str().ok_or("invalid release SHA-256")?,
            )?);
        } else {
            break;
        }
        remaining = rest;
    }
    let timing = timing.unwrap_or_default().validate(policy.is_some())?;
    let (run, reviewed) = match (mode.to_str(), remaining) {
        (Some("repository-inference-preview"), []) => (false, None),
        (Some("repository-inference-approve"), [review]) => (false, Some(Path::new(review))),
        (Some("repository-inference-run"), [consent]) if consent == ACCEPT_USAGE => (true, None),
        _ => return Err("repository inference approval requires exact reviewed bytes and execution requires explicit usage consent".into()),
    };
    let state = Path::new(state);
    let assignment = assignment_id(assignment)?;
    let launch = RepositoryQueueLaunch {
        // Keep the selected pathname absolute for the detached process, but
        // leave symlink and directory trust checks to the account boundary.
        profiles: std::path::absolute(profiles)?,
        profile: profile
            .to_str()
            .ok_or("invalid account profile name")?
            .to_owned(),
        model: model.to_str().ok_or("invalid model name")?.to_owned(),
        requests: requests.to_str().ok_or("invalid request limit")?.parse()?,
        tokens: crate::budget_policy::parse_live_tokens(tokens)?,
        policy,
        timing,
        catalog_review,
        tool_result,
        implementation_release,
    };
    recipient_operation(state, assignment, &launch, reviewed, run, None)
}

fn recipient_operation(
    state: &Path,
    assignment: u32,
    launch: &RepositoryQueueLaunch,
    reviewed: Option<&Path>,
    run: bool,
    expected: Option<([u8; 16], i64, i64)>,
) -> Result<()> {
    signin::with_inference_recipient(
        &launch.profiles,
        &launch.profile,
        run,
        |account, credential| {
            let installation = conformance::installed_native()?;
            let route = signin::host_inference_route(None);
            let (path, director, approved, approval) = with_verified_state(
                state,
                reviewed.is_some(),
                |path, director| {
                    if expected.is_some_and(|(owner, _, _)| director != owner) {
                        return Err("repository queue Director changed".into());
                    }
                    let ledger = if reviewed.is_some() {
                        Ledger::open_for_launch(path)?
                    } else {
                        Ledger::open_director_read_only(path)?
                    };
                    let approved = ledger.approved_repository_assignment(director, assignment)?;
                    require_installation_review(director, &approved, &installation)?;
                    if launch.tool_result.is_some() && approved.initial_oci.is_none() {
                        return Err("a tool result policy requires reviewed OCI backing".into());
                    }
                    let mut approval =
                        SubscriptionApproval::new_repository_with_tool_result_policy(
                            &approved.capsule,
                            account,
                            &launch.model,
                            &route,
                            launch.requests,
                            launch.tokens,
                            RepositoryInferenceReview {
                                oci_tool: approved
                                    .initial_oci
                                    .and_then(|environment| environment.preapproved_tool),
                                director,
                                assignment_review: approved.review_digest,
                                package_manifest: installation.manifest_digest,
                                policy: conformance::POLICY,
                                program: approved.scope.program.clone(),
                                cell: approved.scope.cell.clone(),
                                expires_at: approved.expires_at,
                                sources: approved.sources.clone(),
                            },
                            launch.tool_result.clone(),
                        )?;
                    if launch.catalog_review {
                        if approved.initial_oci.is_none() {
                            return Err(
                                "catalog suggestions require a reviewed OCI Assignment".into()
                            );
                        }
                        approval = approval.with_repository_catalog_review()?;
                    }
                    if let Some(policy) = launch.policy {
                        approval = approval.with_repository_budget(policy)?;
                    }
                    match (
                        ledger.implementation_spec(director, &approved)?,
                        launch.implementation_release,
                    ) {
                        (Some(spec), Some(review)) if spec.hosted && spec.review == review => {
                            approval = approval.with_implementation_spec(spec)?;
                        }
                        (None, None) => {}
                        _ => {
                            return Err(
                                "hosted Implementation requires the exact reviewed release SHA-256"
                                    .into(),
                            );
                        }
                    }
                    approval = approval.with_repository_timing(launch.timing)?;
                    if let Some(reviewed) = reviewed {
                        let id = ledger.approve_repository_inference_with_launch(
                            director,
                            &approved,
                            &approval,
                            &read_file(reviewed, MAX_REVIEW_BYTES)?,
                            &installation,
                            Some(launch),
                        )?;
                        println!("Saved repository inference recipient approval {id}.");
                    } else if !run {
                        io::stdout()
                            .lock()
                            .write_all(approval.review()?.as_bytes())?;
                    } else {
                        let actual = ledger.require_unused_repository_inference(&approval)?;
                        if expected.is_some_and(|(_, _, pinned)| actual != pinned) {
                            return Err("repository queue no longer resolves to its exact recipient approval".into());
                        }
                    }
                    Ok((path.to_path_buf(), director, approved, approval))
                },
            )?;
            if !run {
                return Ok(());
            }
            let credential =
                credential.ok_or("repository inference credential store unavailable")?;
            let ledger = Ledger::open_for_launch(&path)?;
            // signin holds the process-wide credential lock for this entire
            // closure. Any earlier automatic claim still marked dispatched
            // has lost its runner and is terminal, even before a binding.
            ledger.fail_abandoned_automatic_repository_claims(director)?;
            let claim = ledger.claim_repository_inference(
                director,
                &approval,
                expected.map(|(_, job, _)| job),
            )?;
            let result = ReviewedInference {
                path: &path,
                director,
                approved: &approved,
                installation: &installation,
                approval: &approval,
                claim: claim.as_ref(),
            }
            .run(route, credential);
            if let Some(claim) = claim {
                ledger.finish_repository_inference_claim(&claim, result.is_ok())?;
            }
            result?;
            Ok(())
        },
    )
}

pub(crate) const ACCEPT_USAGE: &str = "--accept-provider-usage-without-hard-cap";
const DISPATCH_WAIT: Duration = Duration::from_secs(MAX_REPOSITORY_WORKER_SECONDS as u64 + 60);

pub(crate) fn start_queue_dispatch(state: &Path, director: [u8; 16]) -> Result<()> {
    let mut command = Command::new(std::env::current_exe()?);
    for key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENROUTER_API_KEY",
        "AREA51_ASSISTANT_KEY",
    ] {
        command.env_remove(key);
    }
    // SAFETY: setsid is async-signal-safe. The child does no other work
    // before exec and gains no privilege from dropping the controlling tty.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .arg("__repository-queue-dispatch")
        .arg(state)
        .arg(crate::package_release::digest_hex(&director))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

pub(crate) fn dispatch_queue(state: &Path, expected_director: &OsStr) -> Result<()> {
    let mut deadline = Instant::now() + DISPATCH_WAIT;
    loop {
        let (director, next, reconcile) = with_verified_state(state, false, |path, director| {
            if expected_director != OsStr::new(&crate::package_release::digest_hex(&director)) {
                return Err("repository queue Director changed".into());
            }
            let ledger = Ledger::open_for_launch(path)?;
            let next = ledger.next_automatic_repository_job(director)?;
            let reconcile =
                next.is_none() && ledger.automatic_repository_claim_pending(director)?;
            Ok((director, next, reconcile))
        })?;
        let (job_id, result) = match next {
            Some(job) => (
                Some(job.job),
                recipient_operation(
                    state,
                    job.assignment,
                    &job.launch,
                    None,
                    true,
                    Some((director, job.job, job.approval)),
                ),
            ),
            None if reconcile => (
                None,
                signin::with_managed_dispatch_lock(|| {
                    with_verified_state(state, false, |path, current| {
                        if current != director {
                            return Err("repository queue Director changed".into());
                        }
                        Ledger::open_for_launch(path)?
                            .fail_abandoned_automatic_repository_claims(director)
                    })
                }),
            ),
            None => return Ok(()),
        };
        match result {
            Ok(()) => deadline = Instant::now() + DISPATCH_WAIT,
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock) =>
            {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                thread::sleep(MANUAL_POLL);
            }
            Err(error) if job_id.is_none() => return Err(error),
            Err(error) => {
                // A second dispatcher or the Director may have settled this
                // job since selection. Continue only if it is no longer the
                // eligible job. Never replay an uncertain provider outcome.
                let still_pending = with_verified_state(state, false, |path, current| {
                    if current != director {
                        return Err("repository queue Director changed".into());
                    }
                    Ok(Ledger::open_director_read_only(path)?
                        .next_automatic_repository_job(director)?
                        .is_some_and(|next| Some(next.job) == job_id))
                })?;
                if still_pending {
                    return Err(error);
                }
                deadline = Instant::now() + DISPATCH_WAIT;
            }
        }
    }
}

struct ReviewedInference<'a> {
    path: &'a Path,
    director: [u8; 16],
    approved: &'a crate::ledger::ApprovedRepositoryAssignment,
    installation: &'a crate::conformance::VerifiedNativeInstallation,
    approval: &'a SubscriptionApproval,
    claim: Option<&'a RepositoryQueueClaim>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchFixture {
    path: String,
    revision: u32,
    offset: usize,
    length: usize,
    page: String,
    excluded: Vec<String>,
    files: Vec<serde_json::Value>,
    finish: bool,
    checksum_sha256: Option<String>,
    c_object: Option<ExpectedObject>,
    #[serde(default)]
    catalog_need: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedObject {
    sha256: String,
    bytes: usize,
}

impl PatchFixture {
    fn expected_tool(&self) -> Option<area51::hangar_environment::BundledTool> {
        use area51::hangar_environment::BundledTool;
        if self.c_object.is_some() {
            Some(BundledTool::CObject)
        } else if self.checksum_sha256.is_some() {
            Some(BundledTool::Sha256)
        } else {
            None
        }
    }

    fn validate(&self) -> Result<()> {
        if self.page.len() != self.length
            || !(1..=area51::repository_capsule::MAX_MODEL_PAGE_BYTES).contains(&self.length)
            || self.excluded.len() > 16
            || self.excluded.iter().any(|text| {
                text.is_empty()
                    || text.len() > 128
                    || !text
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
            || self
                .checksum_sha256
                .as_deref()
                .is_some_and(|digest| !crate::package_release::valid_digest(digest))
            || self.c_object.as_ref().is_some_and(|object| {
                self.checksum_sha256.is_some()
                    || !crate::package_release::valid_digest(&object.sha256)
                    || !(64..=area51::hangar_environment::MAX_OBJECT_BYTES).contains(&object.bytes)
            })
        {
            return Err(
                "patch inference fixture requires a bounded exact page and ASCII canaries".into(),
            );
        }
        Ok(())
    }

    fn response(&self, turn: usize, body: &str) -> Result<Vec<serde_json::Value>> {
        use crate::responses::WORKSPACE_NAMESPACE;
        use serde_json::{Value, json};
        let request: Value = serde_json::from_str(body)?;
        if self.excluded.iter().any(|canary| body.contains(canary)) {
            return Err("repository inference fixture observed an unapproved canary".into());
        }
        let (name, args) = match turn {
            1 => {
                let initial: Value = serde_json::from_str(
                    request["input"][0]["content"]
                        .as_str()
                        .ok_or("missing fixture initial context")?,
                )?;
                if initial["reviewed_patch"].is_null()
                    || initial["reviewed_inputs"]
                        .as_array()
                        .ok_or("missing fixture grants")?
                        .iter()
                        .any(|item| item.get("contents").is_some())
                    || body.contains(&self.page)
                {
                    return Err(
                        "repository patch initial request exceeded reviewed metadata".into(),
                    );
                }
                (
                    "read_range",
                    json!({"path":self.path,"revision":self.revision,
                    "offset":self.offset,"length":self.length}),
                )
            }
            2 => {
                let returned: Value = serde_json::from_str(
                    request["input"][2]["output"]
                        .as_str()
                        .ok_or("missing fixture range result")?,
                )?;
                if returned["contents"] != self.page
                    || returned["path"] != self.path
                    || returned["offset"] != self.offset
                    || returned["length"] != self.length
                {
                    return Err("repository inference fixture received different page bytes".into());
                }
                if let Some(tool) = self.expected_tool() {
                    let exposed = request["tools"].as_array().is_some_and(|namespaces| {
                        namespaces.iter().any(|namespace| {
                            namespace["name"] == WORKSPACE_NAMESPACE
                                && namespace["tools"].as_array().is_some_and(|tools| {
                                    tools
                                        .iter()
                                        .any(|tool| tool["name"] == "request_environment_tool")
                                })
                        })
                    });
                    if !exposed {
                        return Err(
                            "the synthetic recipient did not receive the reviewed tool schema"
                                .into(),
                        );
                    }
                    (
                        "request_environment_tool",
                        json!({"key":tool.key(),
                        "justification":"Check the staged source with the reviewed tool before preparing a patch"}),
                    )
                } else {
                    ("prepare_patch", json!({"files":self.files}))
                }
            }
            3 if self.expected_tool().is_some() => {
                let returned: Value = serde_json::from_str(
                    request["input"][2]["output"]
                        .as_str()
                        .ok_or("missing fixture activation result")?,
                )?;
                if returned != json!({"status":"tool_activated"}) {
                    return Err("the reviewed tool did not activate".into());
                }
                (
                    if self.c_object.is_some() {
                        "compile_with_tool"
                    } else {
                        "checksum_with_tool"
                    },
                    json!({"path":self.path,"revision":self.revision}),
                )
            }
            4 if self.expected_tool().is_some() => {
                let returned: Value = serde_json::from_str(
                    request["input"][2]["output"]
                        .as_str()
                        .ok_or("missing fixture checksum result")?,
                )?;
                let expected = if let Some(object) = &self.c_object {
                    json!({"status":"compiled_object","sha256":object.sha256,"bytes":object.bytes})
                } else {
                    json!({"status":"verified_checksum","sha256":self.checksum_sha256})
                };
                if returned != expected {
                    return Err(
                        "the guest tool result differs from the independent fixture evidence"
                            .into(),
                    );
                }
                ("prepare_patch", json!({"files":self.files}))
            }
            n if self.finish && n == if self.expected_tool().is_some() { 5 } else { 3 } => {
                let returned: Value = serde_json::from_str(
                    request["input"][2]["output"]
                        .as_str()
                        .ok_or("missing fixture patch receipt")?,
                )?;
                if returned["status"] != "quarantined_preparation"
                    || returned["published"] != false
                    || returned["files"] != self.files.len()
                {
                    return Err(
                        "repository inference fixture received different patch receipt".into(),
                    );
                }
                ("finish", json!({}))
            }
            _ => return Err("repository inference fixture received an unexpected turn".into()),
        };
        println!("Pinned loopback patch inference turn {turn} checked.");
        Ok(vec![json!({"type":"response.completed","response":{
            "status":"completed",
            "output":[{"type":"function_call","namespace":WORKSPACE_NAMESPACE,
                "call_id":format!("area51-fixture-{turn}"),"name":name,"arguments":args.to_string()}],
            "usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}
        }})])
    }
}

/// A disposable qualification recipient. This never opens an account store
/// and can only use the in-process pinned loopback TLS endpoint.
pub(crate) fn patch_fixture(state: &Path, assignment: &OsStr, fixture: &Path) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let fixture: PatchFixture =
        serde_json::from_slice(&read_file(fixture, super::MAX_INPUT_BYTES)?)
            .map_err(|_| "invalid repository patch inference fixture")?;
    fixture.validate()?;
    let installation = conformance::installed_native()?;
    let wants_tool = fixture.expected_tool();
    let catalog_need = fixture.catalog_need;
    let requests = (if fixture.finish { 3 } else { 2 })
        + if wants_tool.is_some() { 2 } else { 0 }
        + usize::from(catalog_need);
    let mut turn = 0;
    let (route, credential, server) = signin::synthetic_repository_responses(
        requests,
        move |body| {
            turn += 1;
            if fixture.excluded.iter().any(|canary| body.contains(canary)) {
                return Err("repository inference fixture observed an unapproved canary".into());
            }
            if catalog_need && turn == 1 {
                use serde_json::json;
                let wire: serde_json::Value = serde_json::from_str(body)?;
                if !wire["tools"].as_array().is_some_and(|groups| {
                    groups.iter().any(|group| {
                        group["tools"].as_array().is_some_and(|tools| {
                            tools
                                .iter()
                                .any(|tool| tool["name"] == "request_catalog_review")
                        })
                    })
                }) {
                    return Err("missing reviewed catalog suggestion tool".into());
                }
                return Ok(vec![json!({"type":"response.completed","response":{
                    "status":"completed","output":[{"type":"function_call","namespace":"workspace",
                        "call_id":"fixture-catalog-need","name":"request_catalog_review",
                        "arguments":json!({"key":"format.json-formatter","justification":"Format the synthetic project fixtures consistently"}).to_string()}],
                    "usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}
                }})]);
            }
            if catalog_need && turn == 2 {
                let wire: serde_json::Value = serde_json::from_str(body)?;
                let result: serde_json::Value = serde_json::from_str(
                    wire["input"][2]["output"]
                        .as_str()
                        .ok_or("missing catalog suggestion receipt")?,
                )?;
                if result
                    != serde_json::json!({"status":"catalog_review_recorded","authority":"none"})
                {
                    return Err("catalog suggestion returned unexpected authority".into());
                }
            }
            fixture.response(turn - usize::from(catalog_need), body)
        },
    )?;
    let (path, director, approved, approval) =
        with_verified_state(state, true, |path, director| {
            let ledger = Ledger::open_for_launch(path)?;
            let approved = ledger.approved_repository_assignment(director, assignment)?;
            require_installation_review(director, &approved, &installation)?;
            if approved.capsule.patch_grant().is_none() {
                return Err("repository patch fixture requires a reviewed v5 Assignment".into());
            }
            if approved
                .initial_oci
                .and_then(|environment| environment.preapproved_tool)
                != wants_tool
            {
                return Err(
                    "the fixture tool request must match the approved Assignment profile".into(),
                );
            }
            let mut approval = SubscriptionApproval::repository_fixture(
                &approved.capsule,
                &route,
                requests.try_into()?,
                8192,
                RepositoryInferenceReview {
                    oci_tool: approved
                        .initial_oci
                        .and_then(|environment| environment.preapproved_tool),
                    director,
                    assignment_review: approved.review_digest,
                    package_manifest: installation.manifest_digest,
                    policy: conformance::POLICY,
                    program: approved.scope.program.clone(),
                    cell: approved.scope.cell.clone(),
                    expires_at: approved.expires_at,
                    sources: approved.sources.clone(),
                },
            )?;
            if catalog_need {
                if approved.initial_oci.is_none() {
                    return Err("catalog suggestion fixture requires reviewed OCI backing".into());
                }
                approval = approval.with_repository_catalog_review()?;
            }
            ledger.approve_repository_inference(
                director,
                &approved,
                &approval,
                approval.review()?.as_bytes(),
                &installation,
            )?;
            Ok((path.to_owned(), director, approved, approval))
        })?;
    let result = ReviewedInference {
        path: &path,
        director,
        approved: &approved,
        installation: &installation,
        approval: &approval,
        claim: None,
    }
    .run(route, || Ok(credential));
    let server = server
        .join()
        .map_err(|_| "repository inference fixture panicked");
    result?;
    server??;
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn synthetic_elf_spec(
    query: area51::research_observation::BinaryAnalysis,
    body: &str,
) -> Result<String> {
    use area51::research_observation::BinaryAnalysis;
    match query {
        BinaryAnalysis::MainDecompile => synthetic_exit_spec(body),
        BinaryAnalysis::Metadata => {
            let value: serde_json::Value = serde_json::from_str(body)?;
            let metadata = value.get("bin").unwrap_or(&value);
            if metadata["arch"] != "x86" || metadata["bits"] != 64 {
                return Err(
                    "synthetic ELF metadata did not match the reference architecture".into(),
                );
            }
            Ok("ELF metadata\nArchitecture: x86\nBits: 64\n".into())
        }
        BinaryAnalysis::Imports => {
            if !body.contains("__libc_start_main") {
                return Err("synthetic ELF import observation lacked the expected entry".into());
            }
            Ok("ELF imports\n__libc_start_main\n".into())
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn synthetic_exit_spec(pseudocode: &str) -> Result<String> {
    // This deterministic fixture understands only a single literal return
    // in the synthetic main. It does not evaluate the tool output.
    let mut returns = pseudocode
        .lines()
        .filter_map(|line| line.trim().strip_prefix("return ")?.strip_suffix(';'));
    let value = returns
        .next()
        .ok_or("synthetic ELF observation did not contain a literal return")?;
    if returns.next().is_some() {
        return Err("synthetic ELF observation has multiple returns".into());
    }
    let code = if let Some(value) = value.strip_prefix("0x") {
        u8::from_str_radix(value, 16)?
    } else {
        value.parse::<u8>()?
    };
    Ok(format!(
        "Behavioral specification\nProcess exit status: {code}\nStandard output: empty\nStandard error: empty\n"
    ))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn opaque_fixture(
    state: &Path,
    assignment: &OsStr,
    replacement: Option<&Path>,
    reviewed_text_ceiling: Option<usize>,
) -> Result<()> {
    use serde_json::{Value, json};
    let assignment = assignment_id(assignment)?;
    let installation = conformance::installed_native()?;
    let (path, director, approved, catalog_expiry) =
        with_verified_state(state, false, |path, director| {
            let ledger = Ledger::open_director_read_only(path)?;
            let approved = ledger.approved_repository_assignment(director, assignment)?;
            let catalog_expiry = if reviewed_text_ceiling.is_some() {
                let initial = approved.initial_oci.ok_or("missing fixture backing")?;
                Some(
                    ledger
                        .resolve_oci(crate::oci_catalog::LaunchGate {
                            director,
                            scope: crate::ledger::Scope {
                                program: &approved.scope.program,
                                cell: &approved.scope.cell,
                            },
                            hash: initial.catalog_review,
                            expires_at: 0,
                        })?
                        .1,
                )
            } else {
                None
            };
            Ok((path.to_owned(), director, approved, catalog_expiry))
        })?;
    let opaque = approved
        .capsule
        .opaque_input()
        .ok_or("Assignment has no reviewed opaque input")?;
    let name = opaque.name().as_str().to_owned();
    let hash = crate::package_release::digest_hex(opaque.sha256());
    let window = opaque.window().cloned();
    let tool = approved
        .initial_oci
        .and_then(|oci| oci.preapproved_tool)
        .filter(|tool| opaque.permits_tool(*tool))
        .ok_or("missing exact OCI inspection tool")?;
    let elf_query = tool.elf_query();
    let output = approved.capsule.output();
    let mut replace = json!({"path":output.path().as_str(),"revision":output.revision(),
        "base_sha256":crate::package_release::digest_hex(output.base_sha256())});
    let fixed = replacement
        .map(|file| -> Result<String> {
            Ok(String::from_utf8(read_file(file, output.max_bytes())?)?)
        })
        .transpose()?;
    if (window.is_some() || elf_query.is_some()) == fixed.is_some() {
        return Err("select the matching opaque checksum or observation fixture".into());
    }
    let mut turn = 0;
    let (route, credential, server) = signin::synthetic_repository_responses(4, move |body| {
        turn += 1;
        let wire: Value = serde_json::from_str(body)?;
        let initial = wire["input"][0]["content"]
            .as_str()
            .ok_or("missing model context")?;
        if initial.contains(&name) || initial.contains(&hash) || body.contains(&name) {
            return Err("opaque object identity leaked into model context".into());
        }
        if turn != 3 && body.contains(&hash) {
            return Err("opaque digest was sent outside its approved tool receipt".into());
        }
        let result = || -> Result<Value> {
            Ok(serde_json::from_str(
                wire["input"][2]["output"]
                    .as_str()
                    .ok_or("missing opaque fixture receipt")?,
            )?)
        };
        let (name, args) = match turn {
            1 => (
                "request_environment_tool",
                json!({"key":tool.key(),"justification":"Inspect only the authorized observation without reading the guest-only file"}),
            ),
            2 if result()? == json!({"status":"tool_activated"}) => (
                if elf_query.is_some() {
                    "analyze_opaque_elf"
                } else if window.is_some() {
                    "observe_opaque"
                } else {
                    "checksum_opaque"
                },
                json!({}),
            ),
            3 => {
                let observation = result()?;
                let contents = if let Some(query) = elf_query {
                    if observation["status"] != "reviewed_elf_observation" {
                        return Err("fixture did not receive a reviewed ELF observation".into());
                    }
                    let body = observation[query.result_field()]
                        .as_str()
                        .ok_or("missing exactly selected ELF observation")?;
                    if reviewed_text_ceiling.is_some() {
                        if observation.as_object().map(|value| value.len()) != Some(3)
                            || observation["trust"] != "untrusted_tool_output"
                            || wire.to_string().contains("opaque-elf-never-model-visible")
                        {
                            return Err(
                                "fixture received material outside the reviewed text projection"
                                    .into(),
                            );
                        }
                        println!(
                            "Pinned synthetic receiver verified projection SHA-256 {} | bytes {}",
                            crate::package_release::digest_hex(&sha2::Sha256::digest(
                                body.as_bytes()
                            )),
                            body.len()
                        );
                    }
                    synthetic_elf_spec(query, body)?
                } else if let Some(window) = &window {
                    let hex = observation["bytes_hex"]
                        .as_str()
                        .ok_or("missing reviewed observation")?;
                    if observation["status"] != "reviewed_opaque_observation"
                        || hex.len() != window.length() * 2
                        || !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                    {
                        return Err(
                            "fixture received something other than the approved window".into()
                        );
                    }
                    let bytes = (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    if <[u8; 32]>::from(sha2::Sha256::digest(&bytes)) != *window.sha256() {
                        return Err("synthetic model received a different observation".into());
                    }
                    synthetic_table_spec(&bytes)?
                } else {
                    if observation != json!({"status":"verified_opaque_checksum","sha256":hash}) {
                        return Err("synthetic model received a different opaque checksum".into());
                    }
                    fixed
                        .as_ref()
                        .ok_or("missing checksum fixture replacement")?
                        .clone()
                };
                replace["contents"] = contents.into();
                ("replace_file", replace.clone())
            }
            4 if result()?["status"] == "replaced" => ("finish", json!({})),
            _ => return Err("unexpected opaque inspection fixture transition".into()),
        };
        println!("Pinned loopback opaque inspection turn {turn} checked.");
        Ok(vec![json!({"type":"response.completed","response":{
            "status":"completed",
            "output":[{"type":"function_call","namespace":"workspace","call_id":format!("synthetic-opaque-{turn}"),
                "name":name,"arguments":args.to_string()}],
            "usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}
        }})])
    })?;
    let result_policy =
        reviewed_text_ceiling
            .zip(catalog_expiry)
            .map(|(max_bytes, catalog_expiry)| RepositoryToolResultPolicy {
                tool: tool.key().into(),
                projection: crate::responses::ToolResultProjection::BoundedUtf8TextV1,
                max_bytes,
                max_results: 1,
                expires_at: catalog_expiry.min(approved.expires_at.unwrap_or(i64::MAX)),
            });
    let approval = SubscriptionApproval::repository_fixture_with_tool_result_policy(
        &approved.capsule,
        &route,
        4,
        8192,
        RepositoryInferenceReview {
            oci_tool: Some(tool),
            director,
            assignment_review: approved.review_digest,
            package_manifest: installation.manifest_digest,
            policy: conformance::POLICY,
            program: approved.scope.program.clone(),
            cell: approved.scope.cell.clone(),
            expires_at: approved.expires_at,
            sources: approved.sources.clone(),
        },
        result_policy,
    )?;
    with_verified_state(&path, true, |path, director| {
        Ledger::open_for_launch(path)?.approve_repository_inference(
            director,
            &approved,
            &approval,
            approval.review()?.as_bytes(),
            &installation,
        )?;
        Ok(())
    })?;
    ReviewedInference {
        path: &path,
        director,
        approved: &approved,
        installation: &installation,
        approval: &approval,
        claim: None,
    }
    .run(route, || Ok(credential))?;
    server
        .join()
        .map_err(|_| "opaque inference fixture panicked")??;
    Ok(())
}

// Synthetic-only model behavior. It is not part of tool admission or
// parsing, and it has no reference object handle, expected rows, or oracle.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn synthetic_table_spec(bytes: &[u8]) -> Result<String> {
    if bytes.len() != 8 {
        return Err("the synthetic table contract expects four pairs".into());
    }
    let mut rows = std::collections::BTreeMap::new();
    for pair in bytes.chunks_exact(2) {
        if rows.insert(pair[0], pair[1]).is_some() {
            return Err("the synthetic table has repeated inputs".into());
        }
    }
    use std::fmt::Write as _;
    let mut result = String::from("lookup-table-v1\ninput,output\n");
    for (input, output) in rows {
        writeln!(result, "{input},{output}")?;
    }
    Ok(result)
}

pub(crate) fn implementation_fixture(
    state: &Path,
    assignment: &OsStr,
    mismatch: bool,
) -> Result<()> {
    use serde_json::{Value, json};
    let assignment = assignment_id(assignment)?;
    let installation = conformance::installed_native()?;
    let (path, director, approved, spec) = with_verified_state(state, false, |path, director| {
        let ledger = Ledger::open_director_read_only(path)?;
        let approved = ledger.approved_repository_assignment(director, assignment)?;
        let spec = ledger
            .implementation_spec(director, &approved)?
            .ok_or("implementation fixture requires a separately reviewed spec release")?;
        ledger.preflight_repository_implementation(director, &approved, Some(&spec))?;
        Ok((path.to_owned(), director, approved, spec))
    })?;
    let output = approved.capsule.output();
    let mut replacement = json!({"path":output.path().as_str(),"revision":output.revision(),
        "base_sha256":crate::package_release::digest_hex(output.base_sha256())});
    let expected = spec.digest;
    let mut turn = 0;
    let (route, credential, server) = signin::synthetic_repository_responses(2, move |body| {
        turn += 1;
        let wire: Value = serde_json::from_str(body)?;
        let context: Value = serde_json::from_str(
            wire["input"][0]["content"]
                .as_str()
                .ok_or("missing approved context")?,
        )?;
        let text = context["approved_implementation_spec"]["text"]
            .as_str()
            .ok_or("missing approved spec")?;
        if <[u8; 32]>::from(sha2::Sha256::digest(text.as_bytes())) != expected
            || context.get("opaque_guest_input").is_some()
            || context.get("reviewed_observation").is_some()
        {
            return Err("implementation model received unauthorized context".into());
        }
        let (name, args) = match turn {
            1 => {
                replacement["contents"] = synthetic_implementation(text, mismatch)?.into();
                ("replace_file", replacement.clone())
            }
            2 => {
                let result: Value = serde_json::from_str(
                    wire["input"][2]["output"]
                        .as_str()
                        .ok_or("missing implementation receipt")?,
                )?;
                if result["status"] != "replaced" {
                    return Err("implementation was not accepted by the worker".into());
                }
                ("finish", json!({}))
            }
            _ => return Err("unexpected implementation fixture turn".into()),
        };
        println!("Pinned loopback implementation turn {turn} checked.");
        Ok(vec![json!({"type":"response.completed","response":{
            "status":"completed","output":[{"type":"function_call","namespace":"workspace",
            "call_id":format!("implementation-{turn}"),"name":name,"arguments":args.to_string()}],
            "usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}
        }})])
    })?;
    let approval = SubscriptionApproval::repository_fixture(
        &approved.capsule,
        &route,
        2,
        8192,
        RepositoryInferenceReview {
            oci_tool: None,
            director,
            assignment_review: approved.review_digest,
            package_manifest: installation.manifest_digest,
            policy: conformance::POLICY,
            program: approved.scope.program.clone(),
            cell: approved.scope.cell.clone(),
            expires_at: approved.expires_at,
            sources: approved.sources.clone(),
        },
    )?
    .with_implementation_spec(spec)?;
    with_verified_state(&path, true, |path, director| {
        Ledger::open_for_launch(path)?.approve_repository_inference(
            director,
            &approved,
            &approval,
            approval.review()?.as_bytes(),
            &installation,
        )?;
        Ok(())
    })?;
    ReviewedInference {
        path: &path,
        director,
        approved: &approved,
        installation: &installation,
        approval: &approval,
        claim: None,
    }
    .run(route, || Ok(credential))?;
    server
        .join()
        .map_err(|_| "implementation fixture panicked")??;
    Ok(())
}

// This deterministic fixture is a consumer of the released text only.
// It never reads a binary or an Assembly oracle.
fn synthetic_implementation(spec: &str, mismatch: bool) -> Result<String> {
    let exit_spec = [
        (
            "Behavioral specification\nProcess exit status: ",
            "\nStandard output: empty\nStandard error: empty\n",
        ),
        (
            "Behavioral specification; Process exit status: ",
            "; Standard output: empty; Standard error: empty\n",
        ),
    ];
    if let Some(decimal) = exit_spec
        .iter()
        .find_map(|(prefix, suffix)| spec.strip_prefix(prefix)?.strip_suffix(suffix))
    {
        let mut exit = decimal.parse::<u8>()?;
        if mismatch {
            exit = exit.wrapping_add(1);
        }
        return Ok(format!("fn main() {{ std::process::exit({exit}); }}\n"));
    }
    synthetic_table_implementation(spec, mismatch)
}

fn synthetic_table_implementation(spec: &str, mismatch: bool) -> Result<String> {
    use std::fmt::Write as _;
    let mut lines = spec.lines();
    if lines.next() != Some("lookup-table-v1") || lines.next() != Some("input,output") {
        return Err("unexpected synthetic lookup spec".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut source = String::from(
        "fn main() {\n  let input = std::env::args().nth(1).and_then(|x| x.parse::<u8>().ok());\n  match input {\n",
    );
    for (index, line) in lines.enumerate() {
        let (key, value) = line
            .split_once(',')
            .ok_or("malformed synthetic lookup row")?;
        let key = key.parse::<u8>()?;
        let mut value = value.parse::<u8>()?;
        if !seen.insert(key) || seen.len() > 4 {
            return Err("invalid synthetic lookup key set".into());
        }
        if mismatch && index == 0 {
            value = value.wrapping_add(1);
        }
        writeln!(source, "    Some({key}) => println!(\"{value}\"),")?;
    }
    if seen.len() != 4 {
        return Err("incomplete synthetic lookup table".into());
    }
    source.push_str("    _ => std::process::exit(2),\n  }\n}\n");
    Ok(source)
}

/// Installed qualification for the ordinary Native inference loop. The
/// fixture is the model recipient, not a Director-side tool dispatcher.
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn cutover_fixture(
    state: &Path,
    assignment: &OsStr,
    target: &OsStr,
    replacement: &Path,
    note: &Path,
    failure_fixture: Option<&OsStr>,
) -> Result<()> {
    use serde_json::{Value, json};
    let (restage, revoke, staged_only) = match failure_fixture.and_then(OsStr::to_str) {
        None if failure_fixture.is_none() => (false, false, false),
        Some("--restage") => (true, false, false),
        Some("--revoke-target-before-restore") => (false, true, false),
        Some("--staged-only") => (false, false, true),
        _ => return Err("unknown synthetic cutover smoke mode".into()),
    };
    let requests = if restage {
        6
    } else if revoke || staged_only {
        3
    } else {
        4
    };
    let assignment = assignment_id(assignment)?;
    let target = target.to_str().ok_or("invalid target OCI review digest")?;
    let target_digest = crate::oci_catalog::hash_arg(target)?;
    let installation = conformance::installed_native()?;
    let (path, director, approved) = with_verified_state(state, false, |path, director| {
        let ledger = Ledger::open_director_read_only(path)?;
        Ok((
            path.to_owned(),
            director,
            ledger.approved_repository_assignment(director, assignment)?,
        ))
    })?;
    approved.capsule.require_single_output()?;
    let output = approved.capsule.output();
    let edit = String::from_utf8(read_file(replacement, output.max_bytes())?)?;
    let note = String::from_utf8(read_file(
        note,
        area51::hangar_checkpoint::MAX_CHECKPOINT_NOTE_BYTES,
    )?)?;
    let policy = crate::responses::RepositoryCutoverRecipient {
        target: target_digest,
        note_sha256: sha2::Sha256::digest(note.as_bytes()).into(),
    };
    let target = crate::package_release::digest_hex(&target_digest);
    let replace = json!({"path":output.path().as_str(),"revision":output.revision(),
        "base_sha256":crate::package_release::digest_hex(output.base_sha256()),"contents":edit});
    let stage = |no_work| json!({"target":target,"note":note,"no_work":no_work});
    let stage_only = stage(true);
    let stage_edit = stage(false);
    let mut turn = 0;
    let mut seal: Option<String> = None;
    let (route, credential, server) = signin::synthetic_repository_responses(
        requests,
        move |body| {
            turn += 1;
            let request: Value = serde_json::from_str(body)?;
            let input = request["input"].as_array().ok_or("no fixture input")?;
            let final_turn = turn == requests && !revoke && !staged_only;
            if !final_turn && body.contains(&note) {
                return Err("continuation note escaped before verified restore".into());
            }
            let receipt = || -> Result<Value> {
                Ok(serde_json::from_str(
                    input
                        .get(2)
                        .and_then(|part| part["output"].as_str())
                        .ok_or("no previous tool receipt")?,
                )?)
            };
            let read_seal = || -> Result<String> {
                let receipt = receipt()?;
                if receipt["status"] != "checkpoint_staged" {
                    return Err("fixture did not receive an immutable checkpoint".into());
                }
                let exact = receipt["seal"].as_str().ok_or("no checkpoint seal")?;
                crate::oci_catalog::hash_arg(exact)?;
                Ok(exact.to_owned())
            };
            let (tool, args) = match (restage, turn) {
                (false, 1) if input.len() == 1 => ("replace_file", replace.clone()),
                (false, 2) if receipt()?["status"] == "replaced" => {
                    ("stage_environment_change", stage_edit.clone())
                }
                (false, 3) if staged_only => {
                    read_seal()?;
                    ("finish", json!({}))
                }
                (true, 1) if input.len() == 1 => ("stage_environment_change", stage_only.clone()),
                (true, 2) => {
                    seal = Some(read_seal()?);
                    ("replace_file", replace.clone())
                }
                (true, 3) if receipt()?["status"] == "replaced" => (
                    "apply_environment_change",
                    json!({"target":target,"seal":seal.as_deref().ok_or("no pre-edit seal")?}),
                ),
                (true, 4) if receipt()?["status"] == "checkpoint_stale" => {
                    ("stage_environment_change", stage_edit.clone())
                }
                (false, 3) | (true, 5) => {
                    let updated = read_seal()?;
                    if seal.as_deref() == Some(updated.as_str()) {
                        return Err("stale checkpoint seal did not change".into());
                    }
                    seal = Some(updated);
                    (
                        "apply_environment_change",
                        json!({"target":target,"seal":seal}),
                    )
                }
                // The restaging sequence uses six requests, including the successor.
                _ if final_turn
                    && input.len() == 2
                    && input.iter().all(|context| context["role"] == "user") =>
                {
                    let resumed: Value = serde_json::from_str(
                        input[1]["content"].as_str().ok_or("no successor context")?,
                    )?;
                    if resumed
                        != json!({"status":"environment_restored","target":target,
                    "checkpoint_seal":seal.as_deref().ok_or("no original seal")?,"continuation_note":note})
                    {
                        return Err(
                            "successor context differed from the exact staged note and seal".into(),
                        );
                    }
                    ("finish", json!({}))
                }
                _ => {
                    return Err(
                        "fixture observed an unexpected turn or inherited tool history".into(),
                    );
                }
            };
            println!("Pinned loopback Native cutover turn {turn} checked.");
            Ok(vec![json!({"type":"response.completed","response":{
                "status":"completed",
                "output":[{"type":"function_call","namespace":"workspace","call_id":format!("synthetic-cutover-{turn}"),
                    "name":tool,"arguments":args.to_string()}],
                "usage":{"input_tokens":11,"output_tokens":7,"total_tokens":18}
            }})])
        },
    )?;
    let approval = SubscriptionApproval::repository_fixture(
        &approved.capsule,
        &route,
        requests.try_into()?,
        8192,
        RepositoryInferenceReview {
            oci_tool: None,
            director,
            assignment_review: approved.review_digest,
            package_manifest: installation.manifest_digest,
            policy: conformance::POLICY,
            program: approved.scope.program.clone(),
            cell: approved.scope.cell.clone(),
            expires_at: approved.expires_at,
            sources: approved.sources.clone(),
        },
    )?
    .with_repository_cutover(policy)?;
    with_verified_state(&path, true, |path, director| {
        Ledger::open_for_launch(path)?.approve_repository_inference(
            director,
            &approved,
            &approval,
            approval.review()?.as_bytes(),
            &installation,
        )?;
        Ok(())
    })?;
    let result = ReviewedInference {
        path: &path,
        director,
        approved: &approved,
        installation: &installation,
        approval: &approval,
        claim: None,
    }
    .run_with_pre_admission(
        route,
        || Ok(credential),
        || {
            if revoke {
                crate::oci_catalog::revoke(&path, target_digest)?;
            }
            Ok(())
        },
    );
    // The server expects a bounded number of requests. On early failure do not wait for
    // traffic the fail-closed runner will never send.
    result?;
    server
        .join()
        .map_err(|_| "repository cutover fixture panicked")??;
    Ok(())
}

impl ReviewedInference<'_> {
    fn run(
        self,
        route: crate::responses::SubscriptionRoute,
        credential: impl FnOnce() -> Result<crate::responses::SubscriptionCredential>,
    ) -> Result<i64> {
        self.run_with_pre_admission(route, credential, || Ok(()))
    }

    fn run_with_pre_admission(
        self,
        route: crate::responses::SubscriptionRoute,
        credential: impl FnOnce() -> Result<crate::responses::SubscriptionCredential>,
        before_admission: impl FnOnce() -> Result<()>,
    ) -> Result<i64> {
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        )))]
        let _ = before_admission;
        let Self {
            path,
            director,
            approved,
            installation,
            approval,
            claim,
        } = self;
        let timing = approval.repository_timing().unwrap_or_default();
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if !approval.matches_repository_fixture(&route) || approved.initial_oci.is_none() {
            return Err("Apple repository inference requires the pinned local fixture and reviewed OCI backing".into());
        }
        let requests = approval.limits().0;
        let worker_deadline =
            Instant::now() + Duration::from_secs(u64::from(timing.worker_seconds));
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        if let Some(policy) = approval.repository_cutover() {
            let entries = source_bundle_entries(&approved.sources);
            let mut route = Some(route);
            let mut provider = None;
            return repository_native::ModelCutoverLaunch {
                state: path,
                director,
                approved,
                installation,
                target: policy.target,
                seconds: timing.worker_seconds,
                deadline: worker_deadline,
            }
            .execute(
                |scratch| {
                    let lease =
                        scratch.reserve_inference(&approved.scope.program, false, approval)?;
                    Ok((lease, credential()?))
                },
                before_admission,
                |execution, ledger, guest, credential, phase| {
                    let journal = Ledger::open_for_launch(path)?
                        .bind_repository_inference_with_claim(
                            execution,
                            approval.clone(),
                            installation,
                            claim,
                        )?;
                    let control = match phase {
                        repository_native::ModelNativePhase::Origin(control) => {
                            provider = Some(
                                RepositoryResponsesProvider::subscription(
                                    route
                                        .take()
                                        .ok_or("origin inference route already consumed")?,
                                    journal,
                                    credential.ok_or("origin inference credential missing")?,
                                    &approved.capsule,
                                    &entries,
                                )?
                                .with_stop_watch(path, execution)?
                                .with_worker_deadline(worker_deadline),
                            );
                            Some(control)
                        }
                        repository_native::ModelNativePhase::Successor(successor) => {
                            provider
                                .as_mut()
                                .ok_or("original repository inference is missing")?
                                .resume_after_cutover(path, execution, journal, successor)?;
                            None
                        }
                    };
                    drive_repository_inference(
                        path,
                        director,
                        approved,
                        execution,
                        ledger,
                        guest,
                        provider.as_mut().ok_or("repository provider is missing")?,
                        requests,
                        worker_deadline,
                        control,
                    )
                },
            );
        }
        repository_native::execute_inference(
            path,
            director,
            approved,
            installation,
            timing.worker_seconds,
            approval.implementation_spec(),
            |scratch| {
                let lease = scratch.reserve_inference(&approved.scope.program, false, approval)?;
                let credential = credential()?;
                Ok((lease, credential))
            },
            |execution, ledger, guest, credential| {
                let entries = source_bundle_entries(&approved.sources);
                let journal = Ledger::open_for_launch(path)?.bind_repository_inference_with_claim(
                    execution,
                    approval.clone(),
                    installation,
                    claim,
                )?;
                let mut provider = RepositoryResponsesProvider::subscription(
                    route,
                    journal,
                    credential,
                    &approved.capsule,
                    &entries,
                )?
                .with_stop_watch(path, execution)?
                .with_worker_deadline(worker_deadline);
                drive_repository_inference(
                    path,
                    director,
                    approved,
                    execution,
                    ledger,
                    guest,
                    &mut provider,
                    requests,
                    worker_deadline,
                    #[cfg(any(
                        all(target_os = "linux", target_arch = "x86_64"),
                        all(target_os = "macos", target_arch = "aarch64")
                    ))]
                    None,
                )
            },
        )
    }
}

// Both legs use the same Native model/tool dispatch. The broker supplies an
// origin-only transition capability after a separate Director review.
#[allow(clippy::too_many_arguments)]
fn drive_repository_inference(
    path: &Path,
    director: [u8; 16],
    approved: &crate::ledger::ApprovedRepositoryAssignment,
    execution: i64,
    ledger: &Ledger,
    guest: &mut area51::repository_native::HostRepository<'_, std::os::unix::net::UnixStream>,
    provider: &mut RepositoryResponsesProvider<'_>,
    requests: u32,
    worker_deadline: Instant,
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    mut cutover: Option<repository_native::ModelCutoverControl<'_>>,
) -> Result<()> {
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    let mut active_tool = None;
    for _ in 0..requests {
        ledger.require_active_execution(execution)?;
        let action = provider.turn(&mut |_| ledger.require_active_execution(execution))?;
        ledger.require_active_execution(execution)?;
        let read;
        let result = match action {
            RepositoryAction::Read { path, revision } => {
                read = guest.read(&path, revision)?;
                read.as_deref()
                    .map_or(RepositoryToolResult::Denied, RepositoryToolResult::Read)
            }
            RepositoryAction::ReadRange {
                path,
                revision,
                offset,
                length,
            } => {
                read = guest.read_range(&path, revision, offset, length)?;
                read.as_deref()
                    .map_or(RepositoryToolResult::Denied, RepositoryToolResult::Read)
            }
            RepositoryAction::Replace {
                path,
                revision,
                base_sha256,
                contents,
            } => {
                if guest.replace(&path, revision, &base_sha256, &contents)? {
                    RepositoryToolResult::Replaced
                } else {
                    RepositoryToolResult::Denied
                }
            }
            RepositoryAction::PreparePatch(offer) => RepositoryToolResult::PatchPrepared(
                offer.with_patches(|patches| guest.prepare_patch(patches))?,
            ),
            RepositoryAction::RequestEnvironment(request) => {
                #[cfg(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                ))]
                {
                    let scope = crate::poc::repository_environment::NativeToolScope {
                        state: path,
                        director,
                        approved,
                        execution,
                    };
                    active_tool = Some(
                        if approved
                            .initial_oci
                            .is_some_and(|oci| oci.preapproved_tool.is_none())
                        {
                            scope.activate_with_director_review(guest, &request, worker_deadline)?
                        } else {
                            scope.activate(
                                guest,
                                area51::hangar_environment::Requester::Worker,
                                &request,
                            )?
                        },
                    );
                    println!(
                        "Execution {execution} activated reviewed environment tool {}",
                        request.catalog_key()
                    );
                    RepositoryToolResult::ToolActivated
                }
                #[cfg(not(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                )))]
                {
                    let _ = request;
                    return Err("Native OCI tool activation is not supported here".into());
                }
            }
            RepositoryAction::RequestCatalogReview(request) => {
                #[cfg(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                ))]
                {
                    let scope = crate::poc::repository_environment::NativeToolScope {
                        state: path,
                        director,
                        approved,
                        execution,
                    };
                    if scope.record_catalog_need(&request)? {
                        RepositoryToolResult::CatalogReviewRecorded
                    } else {
                        RepositoryToolResult::Denied
                    }
                }
                #[cfg(not(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                )))]
                {
                    let _ = request;
                    return Err("Native catalog review is not available on this host".into());
                }
            }
            RepositoryAction::ChecksumWithTool {
                path: input,
                revision,
            } => {
                #[cfg(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                ))]
                {
                    let token = active_tool
                        .as_ref()
                        .ok_or("the worker did not activate its tool")?;
                    let checksum = token.checksum(path, guest, &input, revision)?;
                    println!(
                        "Execution {execution} used the reviewed environment tool on a staged revision"
                    );
                    RepositoryToolResult::ToolChecksum(checksum)
                }
                #[cfg(not(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                )))]
                {
                    let _ = (input, revision);
                    return Err("Native OCI tool execution is not supported here".into());
                }
            }
            RepositoryAction::ChecksumOpaque => {
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                {
                    let token = active_tool
                        .as_ref()
                        .ok_or("opaque inspection tool was not activated")?;
                    RepositoryToolResult::OpaqueChecksum(token.checksum_opaque(path, guest)?)
                }
                #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
                return Err("opaque OCI inspection is not supported on this host".into());
            }
            RepositoryAction::AnalyzeOpaqueElf => {
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                {
                    let token = active_tool
                        .as_ref()
                        .ok_or("the ELF analyzer was not activated")?;
                    RepositoryToolResult::OpaqueElfAnalysis(token.analyze_opaque_elf(path, guest)?)
                }
                #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
                return Err("opaque ELF analysis is not supported on this host".into());
            }
            RepositoryAction::ObserveOpaque => {
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                {
                    let token = active_tool
                        .as_ref()
                        .ok_or("opaque inspection tool was not activated")?;
                    RepositoryToolResult::OpaqueObservation(token.observe_opaque(path, guest)?)
                }
                #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
                return Err("opaque byte observation is not supported on this host".into());
            }
            RepositoryAction::CompileWithTool {
                path: input,
                revision,
            } => {
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                {
                    let token = active_tool
                        .as_ref()
                        .ok_or("the worker did not activate its build tool")?;
                    let object = token.compile(path, guest, &input, revision)?;
                    println!(
                        "Execution {execution} compiled a staged input into a bounded ELF object"
                    );
                    RepositoryToolResult::ToolObject {
                        digest: sha2::Sha256::digest(&object).into(),
                        bytes: object.len(),
                    }
                }
                #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
                {
                    let _ = (input, revision);
                    return Err("Native OCI build tool execution is not supported here".into());
                }
            }
            RepositoryAction::RequestBudget {
                total_tokens,
                justification,
            } => {
                let (request, mut outcome) =
                    provider.request_budget(total_tokens, &justification)?;
                if outcome == BudgetDecision::Waiting {
                    println!(
                        "Execution {execution} paused for token request {request}. Use area51 auth repository-budget-list STATE and repository-budget-approve STATE {request} TOTAL within {MANUAL_WAIT_SECONDS} seconds."
                    );
                    let deadline = worker_deadline
                        .min(Instant::now() + Duration::from_secs(MANUAL_WAIT_SECONDS));
                    while outcome == BudgetDecision::Waiting && Instant::now() < deadline {
                        thread::sleep(MANUAL_POLL);
                        outcome = provider.budget_decision(request)?;
                    }
                    if matches!(outcome, BudgetDecision::Waiting | BudgetDecision::Expired) {
                        return Err("token extension approval window expired; no additional provider request made".into());
                    }
                }
                if let BudgetDecision::Approved(total) = outcome {
                    println!(
                        "Execution {execution} token request {request} approved for {total} total confirmed tokens."
                    );
                }
                RepositoryToolResult::Budget(outcome)
            }
            RepositoryAction::StageEnvironment { note, no_work } => {
                #[cfg(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                ))]
                {
                    let seal = cutover
                        .as_mut()
                        .ok_or("no approved base transition")?
                        .stage(guest, &note, no_work)?;
                    RepositoryToolResult::CutoverStaged(seal)
                }
                #[cfg(not(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                )))]
                {
                    let _ = (note, no_work);
                    return Err("Native OCI base transition is not supported here".into());
                }
            }
            RepositoryAction::ApplyEnvironment { seal } => {
                #[cfg(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                ))]
                {
                    if cutover
                        .as_ref()
                        .ok_or("no approved base transition")?
                        .trigger(guest, seal)?
                    {
                        return Ok(());
                    }
                    RepositoryToolResult::CutoverNeedsRestage
                }
                #[cfg(not(any(
                    all(target_os = "linux", target_arch = "x86_64"),
                    all(target_os = "macos", target_arch = "aarch64")
                )))]
                {
                    let _ = seal;
                    return Err("Native OCI base transition is not supported here".into());
                }
            }
            RepositoryAction::Complete if Instant::now() < worker_deadline => {
                return Ok(());
            }
            RepositoryAction::Complete => {
                return Err("repository worker wall deadline elapsed before completion".into());
            }
        };
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        if matches!(
            &result,
            RepositoryToolResult::OpaqueElfAnalysis(_) | RepositoryToolResult::ToolChecksum(_)
        ) {
            let receipt = active_tool
                .as_ref()
                .ok_or("missing exact tool result activation")?
                .receipt_id();
            provider.record_result_with_activation(result, Some(receipt))?;
            continue;
        }
        provider.record_result(result)?;
    }
    Err("repository inference request limit reached before verified completion".into())
}

pub(crate) fn queue_command(mode: &OsStr, args: &[OsString]) -> Result<()> {
    let (state, selected, automatic) = match (mode.to_str(), args) {
        (Some("repository-queue-list" | "repository-queue-resume"), [state]) => {
            (state, None, false)
        }
        (Some("repository-queue-enqueue"), [state, id, consent]) if consent == ACCEPT_USAGE => {
            (state, Some(super::execution_id(id)?), true)
        }
        (Some("repository-queue-enqueue" | "repository-queue-cancel"), [state, id]) => {
            (state, Some(super::execution_id(id)?), false)
        }
        _ => {
            return Err(
                "repository queue requires an exact state and, for changes, a record ID".into(),
            );
        }
    };
    // Queue writes do not change an active Assignment's authority. Use the
    // shared identity lease so another job's send cannot block submission.
    with_verified_state(Path::new(state), false, |state, director| {
        let ledger = if selected.is_some() {
            Ledger::open_for_launch(state)?
        } else {
            Ledger::open_director_read_only(state)?
        };
        match (mode.to_str(), selected) {
            (Some("repository-queue-enqueue"), Some(approval)) => {
                let job =
                    ledger.enqueue_repository_inference_mode(director, approval, automatic)?;
                println!("Queued repository inference job {job} for reviewed approval {approval}.");
                if automatic {
                    start_queue_dispatch(state, director)?;
                }
            }
            (Some("repository-queue-resume"), None) => {
                start_queue_dispatch(state, director)?;
                println!("Resumed previously approved automatic repository dispatch.");
            }
            (Some("repository-queue-cancel"), Some(job)) => {
                ledger.cancel_queued_repository_inference(director, job)?;
                println!("Cancelled queued repository inference job {job} before dispatch.");
            }
            _ => {
                for job in ledger.repository_inference_queue(director)? {
                    println!(
                        "Repository inference job {} | Assignment {} | {}",
                        job.job, job.assignment, job.state
                    );
                }
            }
        }
        Ok(())
    })
}

pub(crate) fn budget_command(mode: &OsStr, args: &[OsString]) -> Result<()> {
    let request_id = |value: &OsStr| -> Result<i64> {
        let value: i64 = value.to_str().ok_or("invalid budget request ID")?.parse()?;
        if value <= 0 {
            return Err("invalid budget request ID".into());
        }
        Ok(value)
    };
    let (state, decision) = match (mode.to_str(), args) {
        (Some("repository-budget-list"), [state]) => (state, None),
        (Some("repository-budget-approve"), [state, request, total]) => {
            let total: u64 = total.to_str().ok_or("invalid approved total")?.parse()?;
            (state, Some((request_id(request)?, Some(total))))
        }
        (Some("repository-budget-deny"), [state, request]) => {
            (state, Some((request_id(request)?, None)))
        }
        _ => return Err("invalid repository budget command; see area51 --help".into()),
    };
    with_verified_state(Path::new(state), decision.is_some(), |path, _| {
        if let Some((request, total)) = decision {
            Ledger::open_for_launch(path)?.decide_budget_request(request, total)?;
            println!("Recorded Director decision for token request {request}.");
        } else {
            Ledger::open_director_read_only(path)?.review_budget_requests()?;
        }
        Ok(())
    })
}
