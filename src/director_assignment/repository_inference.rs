//! Exact Director recipient review for synthetic repository Native execution.

use std::{
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::Path,
};

use crate::{
    Result, conformance,
    ledger::{Ledger, source_bundle_entries},
    poc::repository_native,
    responses::{
        RepositoryInferenceReview, SubscriptionApproval,
        repository::{RepositoryAction, RepositoryResponsesProvider, RepositoryToolResult},
    },
    signin,
};

use super::{
    assignment_id, read_file, repository::require_installation_review, with_verified_state,
};

const MAX_REVIEW_BYTES: usize = 128 * 1024;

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
    let (run, reviewed) = match (mode.to_str(), remaining) {
        (Some("repository-inference-preview"), []) => (false, None),
        (Some("repository-inference-approve"), [review]) => (false, Some(Path::new(review))),
        (Some("repository-inference-run"), [consent]) if consent == "--accept-provider-usage-without-hard-cap" => (true, None),
        _ => return Err("repository inference approval requires exact reviewed bytes and execution requires explicit usage consent".into()),
    };
    let state = Path::new(state);
    let assignment = assignment_id(assignment)?;
    let requests: u32 = requests.to_str().ok_or("invalid request limit")?.parse()?;
    let tokens: u64 = tokens
        .to_str()
        .ok_or("invalid confirmed token threshold")?
        .parse()?;
    let model = model.to_str().ok_or("invalid model name")?;
    let installation = conformance::installed_native()?;
    signin::with_inference_recipient(
        Path::new(profiles),
        profile.to_str().ok_or("invalid account profile name")?,
        run,
        |account, credential| {
            let route = signin::host_inference_route(None);
            let (path, director, approved, approval) =
                with_verified_state(state, reviewed.is_some(), |path, director| {
                    let ledger = if reviewed.is_some() {
                        Ledger::open_for_launch(path)?
                    } else {
                        Ledger::open_director_read_only(path)?
                    };
                    let approved = ledger.approved_repository_assignment(director, assignment)?;
                    require_installation_review(director, &approved, &installation)?;
                    let approval = SubscriptionApproval::new_repository(
                        &approved.capsule,
                        account,
                        model,
                        &route,
                        requests,
                        tokens,
                        RepositoryInferenceReview {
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
                    if let Some(reviewed) = reviewed {
                        let id = ledger.approve_repository_inference(
                            director,
                            &approved,
                            &approval,
                            &read_file(reviewed, MAX_REVIEW_BYTES)?,
                            &installation,
                        )?;
                        println!("Saved repository inference recipient approval {id}.");
                    } else if !run {
                        io::stdout()
                            .lock()
                            .write_all(approval.review()?.as_bytes())?;
                    } else {
                        ledger.require_unused_repository_inference(&approval)?;
                    }
                    Ok((path.to_path_buf(), director, approved, approval))
                })?;
            if !run {
                return Ok(());
            }
            let credential =
                credential.ok_or("repository inference credential store unavailable")?;
            repository_native::execute(
                &path,
                director,
                &approved,
                &installation,
                |scratch| {
                    let lease =
                        scratch.reserve_inference(&approved.scope.program, false, &approval)?;
                    let credential = credential()?;
                    Ok((lease, credential))
                },
                |execution, ledger, guest, credential| {
                    let entries = source_bundle_entries(&approved.sources);
                    let journal = Ledger::open_for_launch(&path)?.bind_repository_inference(
                        execution,
                        approval.clone(),
                        &installation,
                    )?;
                    let mut provider = RepositoryResponsesProvider::subscription(
                        route,
                        journal,
                        credential,
                        &approved.capsule,
                        &entries,
                    )?
                    .with_stop_watch(&path, execution)?;
                    for _ in 0..requests {
                        ledger.require_active_execution(execution)?;
                        let action =
                            provider.turn(&mut |_| ledger.require_active_execution(execution))?;
                        ledger.require_active_execution(execution)?;
                        let read;
                        let result = match action {
                            RepositoryAction::Read { path, revision } => {
                                read = guest.read(&path, revision)?;
                                read.as_deref().map_or(
                                    RepositoryToolResult::Denied,
                                    RepositoryToolResult::Read,
                                )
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
                            RepositoryAction::Complete => return Ok(()),
                        };
                        provider.record_result(result)?;
                    }
                    Err(
                        "repository inference request limit reached before verified completion"
                            .into(),
                    )
                },
            )?;
            Ok(())
        },
    )
}
