//! Director-approved inference for the installed synthetic qualification profile.

use sha2::{Digest, Sha256};
use std::{
    ffi::{OsStr, OsString},
    io::{self, BufRead, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

use crate::{
    Result,
    conformance::{self, VerifiedNativeInstallation},
    ledger::{DirectorExecutionOutcome, Ledger, ReviewedAssignment, Scope},
    poc::{self, CLAMP_SOURCE, component_fixture_sources, managed_inference::ManagedInferenceRun},
    responses::{ManagedInferenceReview, SubscriptionApproval, Usage},
    signin::{self, SubscriptionFixtureMode},
};

use super::{MAX_INPUT_BYTES, assignment_id, checked_assignment, read_file, with_verified_state};

fn checked_inference_assignment(
    ledger: &Ledger,
    assignment: u32,
    director: [u8; 16],
    installation: &VerifiedNativeInstallation,
) -> Result<(ReviewedAssignment, ManagedInferenceReview)> {
    ledger.require_director_root(assignment)?;
    let (approved, archive) = checked_assignment(ledger, assignment, director, installation)?;
    if approved.source_input.is_some() {
        return Err(
            "single source input Assignments require an independent managed native launch".into(),
        );
    }
    if ledger.director_commission(assignment)?.is_some() {
        return Err(
            "managed Responses qualification requires an Assignment without Commission grants"
                .into(),
        );
    }
    let review = ManagedInferenceReview {
        director,
        assignment_review: approved.review_digest,
        package_manifest: installation.manifest_digest,
        policy: conformance::POLICY,
        replace_output: false,
        component_check: approved.component_check,
        archive,
        named_sources: Vec::new(),
        search_named_source: false,
    };
    Ok((approved, review))
}

pub(crate) fn draft() -> Result<()> {
    let (capsule, scope) = poc::live_subscription_capsule()?;
    let grant = capsule.grant();
    println!(
        "{}",
        serde_json::json!({
            "assignment": capsule.assignment(), "program": scope.program, "cell": scope.cell,
            "file": grant.file.filename(), "revision": grant.revision, "brief": capsule.brief(),
        })
    );
    Ok(())
}

pub(crate) fn usage(state: &Path) -> Result<()> {
    with_verified_state(state, false, |path, _| {
        Ledger::open_read_only(path)?.show_inference_usage()
    })
}

pub(crate) fn protected_recipient(mode: &OsStr, args: &[OsString]) -> Result<()> {
    let [
        state,
        assignment,
        profiles,
        profile,
        model,
        requests,
        tokens,
        publisher,
        release,
        tail @ ..,
    ] = args
    else {
        return Err("protected recipient review requires the Assignment, selected profile, model, limits and publisher review".into());
    };
    let reviewed = match (mode.to_str(), tail) {
        (Some("protected-inference-preview"), []) => None,
        (Some("protected-inference-approve"), [file]) => {
            Some(read_file(Path::new(file), MAX_INPUT_BYTES)?)
        }
        _ => return Err("protected recipient approval requires the exact reviewed preview".into()),
    };
    let issuance = if let Some(reviewed) = &reviewed {
        SubscriptionApproval::reviewed_protected_issuance(reviewed)?
    } else {
        let mut issuance = [0; 16];
        getrandom::fill(&mut issuance)
            .map_err(|_| "protected inference issuance entropy unavailable")?;
        issuance
    };
    let assignment = assignment_id(assignment)?;
    let requests: u32 = requests.to_str().ok_or("invalid request limit")?.parse()?;
    let tokens: u64 = tokens
        .to_str()
        .ok_or("invalid confirmed token threshold")?
        .parse()?;
    let profile = profile.to_str().ok_or("invalid profile name")?;
    let model = model.to_str().ok_or("invalid model")?;
    let installation = conformance::installed_protected_native(
        Path::new(publisher),
        release.to_str().unwrap_or_default(),
    )?;
    let route = signin::host_inference_route(None);
    signin::with_inference_recipient(Path::new(profiles), profile, false, |account, _| {
        with_verified_state(Path::new(state), reviewed.is_some(), |state, director| {
            let ledger = Ledger::open_director_read_only(state)?;
            ledger.require_assignment_current(assignment)?;
            let (approved, managed) =
                checked_protected_inference(&ledger, assignment, director, &installation)?;
            let approval = SubscriptionApproval::new(
                &approved.capsule,
                account,
                model,
                route.endpoint(),
                requests,
                tokens,
            )?
            .with_protected_native_review(managed)
            .with_protected_issuance(issuance);
            if let Some(reviewed) = &reviewed {
                installation.generation.require_current()?;
                let id = Ledger::open_for_launch(state)?.approve_inference(
                    &approved.capsule,
                    &approval,
                    reviewed,
                )?;
                println!("Saved protected Native inference approval {id}.");
            } else {
                io::stdout()
                    .lock()
                    .write_all(approval.review()?.as_bytes())?;
            }
            Ok(())
        })
    })
}

fn checked_protected_inference(
    ledger: &Ledger,
    assignment: u32,
    director: [u8; 16],
    installation: &VerifiedNativeInstallation,
) -> Result<(ReviewedAssignment, ManagedInferenceReview)> {
    let (approved, mut managed) =
        checked_inference_assignment(ledger, assignment, director, installation)?;
    managed.replace_output = approved.replace_output;
    managed.named_sources = approved.source_bundle.clone();
    Ok((approved, managed))
}

pub(crate) fn protected_run(args: &[OsString]) -> Result<()> {
    use crate::conformance::deployment::run::{ProtectedRun, ReviewFiles};

    let [
        state,
        assignment,
        approval_id,
        profiles,
        profile,
        model,
        requests,
        tokens,
        publisher,
        reviewer,
        review,
        signature,
        qualification,
        descriptor_flag,
        descriptor,
        consent,
    ] = args
    else {
        return Err("protected commissioning requires exact Assignment, account and deployment reviews, an inherited authority channel and explicit provider usage consent".into());
    };
    if descriptor_flag != "--authority-fd" || consent != "--accept-provider-usage-without-hard-cap"
    {
        return Err("protected commissioning requires an inherited authority channel and explicit provider usage consent".into());
    }
    let descriptor: i32 = descriptor
        .to_str()
        .ok_or("invalid authority descriptor")?
        .parse()?;
    let requests: u32 = requests.to_str().ok_or("invalid request limit")?.parse()?;
    let tokens: u64 = tokens
        .to_str()
        .ok_or("invalid confirmed token threshold")?
        .parse()?;
    let profile = profile.to_str().ok_or("invalid profile name")?;
    let model = model.to_str().ok_or("invalid model")?;
    let state = Path::new(state);
    let assignment = assignment_id(assignment)?;
    let approval_id = super::execution_id(approval_id)?;
    let gate = ProtectedRun::open(
        state,
        assignment,
        approval_id,
        ReviewFiles {
            publisher: Path::new(publisher),
            reviewer: Path::new(reviewer),
            review: Path::new(review),
            signature: Path::new(signature),
            qualification: Path::new(qualification),
        },
        descriptor,
    )?;
    let route = signin::host_inference_route(None);
    signin::with_inference_recipient(Path::new(profiles), profile, true, |account, load| {
        let (state, approved, approval) = with_verified_state(state, false, |state, director| {
            let ledger = Ledger::open_director_read_only(state)?;
            let (approved, managed) =
                checked_protected_inference(&ledger, assignment, director, &gate.installation)?;
            let stored =
                ledger.protected_native_recipient_review(approval_id, &approved.capsule, None)?;
            let issuance = SubscriptionApproval::reviewed_protected_issuance(&stored)?;
            let approval = SubscriptionApproval::new(
                &approved.capsule,
                account,
                model,
                route.endpoint(),
                requests,
                tokens,
            )?
            .with_protected_native_review(managed)
            .with_protected_issuance(issuance);
            Ok((state.to_owned(), approved, approval))
        })?;
        ManagedInferenceRun {
            state: &state,
            installation: &gate.installation,
            capsule: &approved.capsule,
            source_bundle: &approved.source_bundle,
            scope: Scope {
                program: &approved.scope.program,
                cell: &approved.scope.cell,
            },
        }
        .run_protected(
            route,
            approval,
            load.ok_or("protected account store is unavailable")?,
            &gate,
        )?;
        Ok(())
    })
}

pub(crate) fn live(mode: &OsStr, args: &[OsString]) -> Result<()> {
    let [
        state,
        profile_directory,
        profile,
        model,
        requests,
        tokens,
        tail @ ..,
    ] = args
    else {
        return Err("managed inference requires state, profile directory, profile, model, request limit and token threshold".into());
    };
    let (tail, capture_checkpoint) = match tail.split_last() {
        Some((option, rest)) if option == "--capture-checkpoint" => (rest, true),
        _ => (tail, false),
    };
    let review_file = match (mode.to_str(), tail) {
        (Some("managed-inference-preview"), []) => None,
        (Some("managed-inference-approve"), [file]) => Some(Path::new(file)),
        (Some("managed-inference-run"), [flag]) if flag == "--accept-provider-usage-without-hard-cap" => None,
        _ => return Err("managed inference approval requires an exact review file and execution requires explicit usage consent".into()),
    };
    let run = mode == "managed-inference-run";
    let requests: u32 = requests.to_str().ok_or("invalid request limit")?.parse()?;
    if !(2..=3).contains(&requests) {
        return Err(
            "synthetic live qualification requires a reviewed limit of two or three requests"
                .into(),
        );
    }
    let tokens = tokens
        .to_str()
        .ok_or("invalid confirmed token threshold")?
        .parse()?;
    let model = model.to_str().ok_or("invalid model")?;
    let state = Path::new(state);
    let installation = conformance::installed_native()?;
    let (expected, expected_scope) = poc::live_subscription_capsule()?;
    signin::with_inference_recipient(
        Path::new(profile_directory),
        profile.to_str().ok_or("invalid profile name")?,
        run,
        |account, load| {
            let route = signin::host_inference_route(None);
            let (path, approved, approval) = with_verified_state(
                state,
                review_file.is_some(),
                |path, director| {
                    let ledger = if review_file.is_some() {
                        Ledger::open_for_launch(path)?
                    } else {
                        Ledger::open_read_only(path)?
                    };
                    let (approved, managed) = checked_inference_assignment(
                        &ledger,
                        expected.assignment(),
                        director,
                        &installation,
                    )?;
                    if managed.archive.is_some()
                        || approved.replace_output
                        || approved.component_check.is_some()
                        || !approved.source_bundle.is_empty()
                        || approved.capsule != expected
                        || approved.scope.program != expected_scope.program
                        || approved.scope.cell != expected_scope.cell
                    {
                        return Err("live managed inference requires the exact built-in synthetic qualification Assignment".into());
                    }
                    let approval = SubscriptionApproval::new(
                        &approved.capsule,
                        account,
                        model,
                        route.endpoint(),
                        requests,
                        tokens,
                    )?
                    .with_managed_review(managed);
                    let approval = if capture_checkpoint {
                        approval.with_checkpoint_capture()?
                    } else {
                        approval
                    };
                    if let Some(file) = review_file {
                        let id = ledger.approve_inference(
                            &approved.capsule,
                            &approval,
                            &read_file(file, MAX_INPUT_BYTES)?,
                        )?;
                        println!("Saved managed Director inference approval {id}.");
                    }
                    Ok((path.to_path_buf(), approved, approval))
                },
            )?;
            if let Some(load) = load {
                ManagedInferenceRun {
                    state: &path,
                    installation: &installation,
                    capsule: &approved.capsule,
                    source_bundle: &approved.source_bundle,
                    scope: Scope {
                        program: &approved.scope.program,
                        cell: &approved.scope.cell,
                    },
                }
                .run(route, approval, load, false)?;
            } else if review_file.is_none() {
                io::stdout()
                    .lock()
                    .write_all(approval.review()?.as_bytes())?;
            }
            Ok(())
        },
    )
}

fn fixture_assignment(
    state: &Path,
    assignment: &OsStr,
    installation: &VerifiedNativeInstallation,
) -> Result<(PathBuf, ReviewedAssignment, ManagedInferenceReview)> {
    let assignment = assignment_id(assignment)?;
    with_verified_state(state, false, |path, director| {
        let ledger = Ledger::open_read_only(path)?;
        let (approved, managed) =
            checked_inference_assignment(&ledger, assignment, director, installation)?;
        Ok((path.to_path_buf(), approved, managed))
    })
}

pub(crate) fn local(
    state: &Path,
    assignment: &OsStr,
    output: &Path,
    capture_checkpoint: bool,
) -> Result<()> {
    let output = String::from_utf8(read_file(output, area51::agent::MAX_ARTIFACT_BYTES)?)?;
    if output.is_empty() {
        return Err("local fixture output is empty".into());
    }
    let installation = conformance::installed_native()?;
    let (state, approved, managed) = fixture_assignment(state, assignment, &installation)?;
    if approved.replace_output || !approved.source_bundle.is_empty() {
        return Err(
            "local fixture requires a plain Native Assignment without source inputs".into(),
        );
    }
    let output_digest = Sha256::digest(output.as_bytes()).into();
    let (route, fixture) = signin::prepare_local_native_responses(&approved.capsule, output)?;
    let approval =
        SubscriptionApproval::local_fixture(&approved.capsule, &route, output_digest, managed)?;
    let approval = if capture_checkpoint {
        approval.with_checkpoint_capture()?
    } else {
        approval
    };
    let review = approval.review()?;
    confirm_local_review(review.as_bytes(), io::stdin().lock(), io::stdout().lock())?;

    with_verified_state(&state, true, |path, director| {
        let ledger = Ledger::open_for_launch(path)?;
        let (current, _) = checked_inference_assignment(
            &ledger,
            approved.capsule.assignment(),
            director,
            &installation,
        )?;
        if current.review_digest != approved.review_digest {
            return Err("Director or Assignment changed during local inference review".into());
        }
        ledger.require_assignment_current(approved.capsule.assignment())?;
        ledger.approve_inference(&approved.capsule, &approval, review.as_bytes())?;
        Ok(())
    })?;
    let (credential, server) = fixture.start()?;
    let result = ManagedInferenceRun {
        state: &state,
        installation: &installation,
        capsule: &approved.capsule,
        source_bundle: &[],
        scope: Scope {
            program: &approved.scope.program,
            cell: &approved.scope.cell,
        },
    }
    .run(route, approval, || Ok(credential), false);
    let transcript = server.join().map_err(|_| "local Native fixture panicked")?;
    result?;
    transcript?;
    Ok(())
}

fn confirm_local_review(review: &[u8], input: impl BufRead, mut output: impl Write) -> Result<()> {
    let digest = crate::package_release::digest_hex(&Sha256::digest(review));
    writeln!(
        output,
        "Synthetic loopback fixture. Review the exact recipient and output digest."
    )?;
    output.write_all(review)?;
    writeln!(output, "Enter approve {digest} to continue.")?;
    output.flush()?;
    let expected = format!("approve {digest}\n");
    let mut answer = String::new();
    input.take(expected.len() as u64).read_line(&mut answer)?;
    if answer != expected {
        return Err("local Native inference review was not confirmed".into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn local_confirmation_requires_the_exact_rendered_review() -> Result<()> {
    let review = b"synthetic recipient, assignment and output\n";
    let digest = crate::package_release::digest_hex(&Sha256::digest(review));
    let exact = format!("approve {digest}\n");
    let mut displayed = Vec::new();
    assert!(confirm_local_review(review, exact.as_bytes(), &mut displayed).is_ok());
    assert!(String::from_utf8(displayed)?.contains(&digest));
    for crossed in [
        b"approve\n".as_slice(),
        exact.trim_end().as_bytes(),
        b"approve 0000000000000000000000000000000000000000000000000000000000000000\n",
    ] {
        assert!(confirm_local_review(review, crossed, io::sink()).is_err());
    }
    assert!(confirm_local_review(b"changed recipient\n", exact.as_bytes(), io::sink()).is_err());
    Ok(())
}

pub(crate) fn fixture(state: &Path, assignment: &OsStr) -> Result<()> {
    let installation = conformance::installed_native()?;
    let (state, approved, managed) = fixture_assignment(state, assignment, &installation)?;
    let grant = approved.capsule.grant();
    if approved.component_check == Some(area51::agent::ComponentCheck::RustcTypecheck) {
        if grant.file.filename() != "invert.rs" || grant.revision != 54 {
            return Err(
                "managed Responses typecheck fixture requires invert.rs at revision 54".into(),
            );
        }
    } else if grant.file.filename() != "clamp.rs" || grant.revision != 4 {
        return Err("managed Responses fixture requires clamp.rs at revision 4".into());
    }
    let run = ManagedInferenceRun {
        state: &state,
        installation: &installation,
        capsule: &approved.capsule,
        source_bundle: &approved.source_bundle,
        scope: Scope {
            program: &approved.scope.program,
            cell: &approved.scope.cell,
        },
    };
    use SubscriptionFixtureMode::{
        Archive, Cancel, Complete, EditOutput, NamedSource, RepairChecked, SilentStop, StaleCheck,
    };
    let modes: &[_] = if approved.component_check.is_some() {
        if !approved.replace_output {
            return Err(
                "the component correction fixture requires reviewed output replacement".into(),
            );
        }
        &[RepairChecked, StaleCheck]
    } else if approved.replace_output {
        &[Complete, EditOutput]
    } else if !approved.source_bundle.is_empty() {
        if managed.archive.is_some() || approved.source_bundle.len() != 2 {
            return Err("managed Responses named source fixture requires two bundle files and no Archive grant".into());
        }
        &[Complete, NamedSource]
    } else if managed.archive.is_some() {
        &[Complete, Archive]
    } else {
        &[Complete, Cancel, SilentStop]
    };
    for &mode in modes {
        signin::with_inference_fixture(|account, credential| {
            let mut recipient = managed.clone();
            recipient.replace_output = matches!(mode, EditOutput | RepairChecked | StaleCheck);
            let source = approved
                .component_check
                .map_or(CLAMP_SOURCE, |check| component_fixture_sources(check).1);
            if mode != Archive {
                recipient.archive = None;
            }
            let selected_sources = (mode == NamedSource)
                .then(|| (&approved.source_bundle[0], &approved.source_bundle[1]));
            if let Some((allowed, _)) = selected_sources {
                recipient.named_sources.push(allowed.clone());
                recipient.search_named_source = true;
            }
            let (provide_approval, receive_approval) = mpsc::channel();
            let (record_stop, observe_stop) = mpsc::channel();
            let fixture_state = state.clone();
            let stop_silent_request = (mode == SilentStop).then(|| {
                Box::new(move || -> Result<()> {
                    let approval = receive_approval.recv_timeout(Duration::from_secs(1))?;
                    let ledger = Ledger::open_read_only(&fixture_state)?;
                    let execution = ledger.pending_inference_execution(approval)?;
                    super::stop(&fixture_state, OsStr::new(&execution.to_string()))?;
                    record_stop.send(Instant::now())?;
                    Ok(())
                }) as Box<dyn FnOnce() -> Result<()> + Send>
            });
            let (route, approval, server) = signin::synthetic_responses(
                account,
                run.capsule,
                source,
                mode,
                recipient.archive.as_ref(),
                selected_sources,
                stop_silent_request,
            )?;
            let approval = approval.with_managed_review(recipient.clone());
            let denied_loader =
                || Err("denied managed inference reached credential loading".into());
            require_denied(run.run(route.clone(), approval.clone(), denied_loader, false))?;
            let review = approval.review()?;
            let saved = with_verified_state(&state, true, |path, _| {
                let ledger = Ledger::open_for_launch(path)?;
                let changed = format!("{review}altered\n");
                if ledger
                    .approve_inference(run.capsule, &approval, changed.as_bytes())
                    .is_ok()
                {
                    return Err("altered managed inference review was approved".into());
                }
                if mode == NamedSource {
                    let omitted: String = review
                        .split_inclusive('\n')
                        .filter(|line| {
                            !line.starts_with("Tool workspace.list_workspace ")
                                && !line.starts_with("Tool workspace.search_named_source ")
                        })
                        .collect();
                    if omitted == review
                        || ledger
                            .approve_inference(run.capsule, &approval, omitted.as_bytes())
                            .is_ok()
                    {
                        return Err(
                            "workspace listing and named source search were not bound to their exact inference review".into(),
                        );
                    }
                }
                if mode == EditOutput {
                    let omitted: String = review
                        .split_inclusive('\n')
                        .filter(|line| !line.starts_with("Tool workspace.patch_output "))
                        .collect();
                    if omitted == review
                        || ledger
                            .approve_inference(run.capsule, &approval, omitted.as_bytes())
                            .is_ok()
                    {
                        return Err(
                            "output patch was not bound to its exact inference review".into()
                        );
                    }
                }
                let mut changed_recipient = recipient.clone();
                if let Some(archive) = &mut changed_recipient.archive {
                    archive.markdown.push_str("Unreviewed bytes.");
                    let changed = approval
                        .clone()
                        .with_managed_review(changed_recipient.clone());
                    if ledger.approve_inference(run.capsule, &changed, changed.review()?.as_bytes())
                        .err().is_none_or(|error| error.to_string() != "inference approval does not bind the exact managed Archive revision") {
                        return Err("altered Archive bytes did not fail the inference recipient check".into());
                    }
                }
                if let Some(source) = changed_recipient.named_sources.first_mut() {
                    source.body.push_str("Unreviewed bytes.");
                    let changed = approval
                        .clone()
                        .with_managed_review(changed_recipient.clone());
                    if ledger.approve_inference(run.capsule, &changed, changed.review()?.as_bytes())
                        .err().is_none_or(|error| error.to_string() != "inference approval does not bind the exact managed named source revision") {
                        return Err("altered source bytes did not fail the inference recipient check".into());
                    }
                }
                if !approved.replace_output && mode == Complete {
                    let mut expanded = recipient.clone();
                    expanded.replace_output = true;
                    let changed = approval.clone().with_managed_review(expanded);
                    if ledger.approve_inference(run.capsule, &changed, changed.review()?.as_bytes())
                        .err().is_none_or(|error| error.to_string() != "inference replacement requires an exact Director Assignment grant") {
                        return Err("ungranted output replacement was approved".into());
                    }
                }
                if mode == RepairChecked {
                    let other = match recipient.component_check {
                        Some(area51::agent::ComponentCheck::RustcTypecheck) => {
                            area51::agent::ComponentCheck::ClampConst
                        }
                        _ => area51::agent::ComponentCheck::RustcTypecheck,
                    };
                    for case in [None, Some(other)] {
                        let mut altered = recipient.clone();
                        altered.component_check = case;
                        let changed = approval.clone().with_managed_review(altered);
                        if ledger
                            .approve_inference(run.capsule, &changed, changed.review()?.as_bytes())
                            .err()
                            .is_none_or(|error| {
                                error.to_string()
                                    != "inference review differs from the Assignment component check"
                            })
                        {
                            return Err("recipient omitted or changed the mandatory component check".into());
                        }
                    }
                }
                ledger.approve_inference(run.capsule, &approval, review.as_bytes())
            })?;
            if mode == SilentStop {
                provide_approval.send(saved)?;
            }
            let unreviewed = SubscriptionApproval::new(
                run.capsule,
                "unreviewed-fixture-account",
                signin::SUBSCRIPTION_FIXTURE_MODEL,
                route.endpoint(),
                3,
                42,
            )?
            .with_managed_review(recipient);
            require_denied(run.run(route.clone(), unreviewed, denied_loader, false))?;
            let outcome = run.run(
                route.clone(),
                approval.clone(),
                || Ok(credential),
                mode == Cancel,
            );
            let worker_finished = Instant::now();
            server
                .join()
                .map_err(|_| "managed Responses fixture panicked")??;
            require_denied(run.run(route, approval, denied_loader, false))?;
            let ledger = Ledger::open_read_only(&state)?;
            if mode == StaleCheck {
                if !outcome.is_err_and(|error| {
                    error.to_string() == "current output has no passing component check"
                }) {
                    return Err("stale component pass did not deny completion".into());
                }
                let execution = ledger.inference_execution(saved)?;
                if ledger.director_execution(execution)?.outcome.as_deref() != Some("failed")
                    || ledger.artifact(execution).is_ok()
                    || ledger.component_pass(execution)?.is_some()
                    || ledger.inference_usage(execution)?.completed_requests != 4
                {
                    return Err("stale check left unexpected publication evidence".into());
                }
                println!(
                    "Denied stale component pass for managed Responses execution {execution}."
                );
                return Ok(());
            }
            let (execution, terminal, checked_usage) = outcome?;
            let expected = if matches!(mode, Cancel | SilentStop) {
                if terminal != DirectorExecutionOutcome::Stopped
                    || ledger.artifact(execution).is_ok()
                {
                    return Err("stopped managed Responses execution published an artifact".into());
                }
                Usage {
                    unconfirmed_requests: 1,
                    ..Usage::default()
                }
            } else {
                if terminal != DirectorExecutionOutcome::Completed
                    || ledger.artifact(execution)?.contents != source
                {
                    return Err(
                        "managed Responses execution did not publish the exact artifact".into(),
                    );
                }
                let turns = match mode {
                    Archive => 4,
                    NamedSource => 8,
                    EditOutput => 8,
                    RepairChecked => 5,
                    _ => 3,
                };
                Usage {
                    input: 10 * u64::from(turns),
                    output: 4 * u64::from(turns),
                    completed_requests: turns,
                    unconfirmed_requests: 0,
                }
            };
            if checked_usage != expected || ledger.inference_usage(execution)? != expected {
                return Err("unexpected durable managed Responses usage".into());
            }
            if mode == SilentStop {
                let stopped = observe_stop.recv_timeout(Duration::from_secs(1))?;
                let elapsed = worker_finished.saturating_duration_since(stopped);
                if elapsed >= Duration::from_secs(2) {
                    return Err(
                        format!("silent Responses stop exceeded two seconds: {elapsed:?}").into(),
                    );
                }
                println!(
                    "Director stopped silent HTTPS inference and reaped the guest in {elapsed:?}."
                );
            }
            if mode == EditOutput {
                println!("Verified replacement for managed Responses execution {execution}.");
                println!("Verified the exact current output read before finishing.");
                println!(
                    "Verified the exact base digest and unique-match output patch before publishing."
                );
            }
            if mode == RepairChecked {
                if ledger.component_pass(execution)? != Some(Sha256::digest(source).into()) {
                    return Err("missing exact component pass for published output".into());
                }
                println!("Verified component check for managed Responses execution {execution}.");
            }
            Ok(())
        })?;
    }
    if approved.component_check.is_some() {
        println!("Managed Responses corrected a failed component check and denied a stale pass.");
    } else if approved.replace_output {
        println!(
            "Managed Responses passed reviewed replacement, crossed and stale denial, and final byte checks."
        );
    } else if !approved.source_bundle.is_empty() {
        println!(
            "Managed Responses passed exact named source recipient review, denied reads and tool omission checks."
        );
        println!(
            "Managed Responses verified the recipient-only workspace inventory and confirmed output metadata."
        );
        println!(
            "Managed Responses searched one exact reviewed source and returned only matching line numbers."
        );
    } else if managed.archive.is_some() {
        println!(
            "Managed Responses passed exact Archive recipient review, denied read and tool omission checks."
        );
    } else {
        reservation_outage_fixture(&run, managed)?;
        println!(
            "Managed Responses passed exact review, isolated completion, cancellation and durable usage checks."
        );
    }
    Ok(())
}

fn reservation_outage_fixture(
    run: &ManagedInferenceRun<'_>,
    managed: ManagedInferenceReview,
) -> Result<()> {
    let director = managed.director;
    let program = run.scope.program;
    let writer = Ledger::open_for_launch(run.state)?;
    let before = ProgramBudgetSnapshot::read(&writer, program, ProgramBudgetKind::Requests)?;
    signin::with_inference_fixture(|account, credential| {
        let (route, listener) = signin::no_dispatch_responses()?;
        let approval = SubscriptionApproval::new(
            run.capsule,
            account,
            signin::SUBSCRIPTION_FIXTURE_MODEL,
            route.endpoint(),
            3,
            42,
        )?
        .with_managed_review(managed);
        let id = with_verified_state(run.state, true, |path, _| {
            Ledger::open_for_launch(path)?.approve_inference(
                run.capsule,
                &approval,
                approval.review()?.as_bytes(),
            )
        })?;
        let outcome = run.run_with_reservation_outage(route, approval, credential, &writer);
        match listener.accept() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Ok(_) => return Err("inference journal outage reached the provider listener".into()),
            Err(error) => return Err(error.into()),
        }
        if !outcome.is_err_and(|error| error.to_string() == "database is locked") {
            return Err("managed Responses did not report the exact reservation outage".into());
        }
        let ledger = Ledger::open_read_only(run.state)?;
        let execution = ledger.inference_execution(id)?;
        let finished = ledger.director_execution(execution)?;
        let scratch = crate::scratch::ScratchRoot::open_checked(run.state, Some(director))?;
        if !finished.acknowledged
            || finished.outcome.as_deref() != Some("failed")
            || ledger.inference_usage(execution)? != Usage::default()
            || ProgramBudgetSnapshot::read(&ledger, program, before.kind)? != before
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
                "inference journal outage left unexpected accounting, artifact, or scratch".into(),
            );
        }
        println!(
            "Managed Responses execution {execution} denied an unavailable journal before provider dispatch."
        );
        Ok(())
    })
}

pub(crate) fn request_limit_fixture(
    state: &Path,
    native_assignment: &OsStr,
    contractor_assignment: &OsStr,
    kind: ProgramBudgetKind,
) -> Result<()> {
    let installation = conformance::installed_native()?;
    let (state, approved, managed) = fixture_assignment(state, native_assignment, &installation)?;
    let program = &approved.scope.program;
    let run = ManagedInferenceRun {
        state: &state,
        installation: &installation,
        capsule: &approved.capsule,
        source_bundle: &approved.source_bundle,
        scope: Scope {
            program,
            cell: &approved.scope.cell,
        },
    };
    signin::with_inference_fixture(|account, credential| {
        let before = ProgramBudgetSnapshot::exhausted(&state, program, kind)?;
        let (route, listener) = signin::no_dispatch_responses()?;
        let approval = SubscriptionApproval::new(
            run.capsule,
            account,
            signin::SUBSCRIPTION_FIXTURE_MODEL,
            route.endpoint(),
            3,
            kind.fixture_allowance(),
        )?
        .with_managed_review(managed);
        let id = with_verified_state(&state, true, |path, _| {
            Ledger::open_for_launch(path)?.approve_inference(
                run.capsule,
                &approval,
                approval.review()?.as_bytes(),
            )
        })?;
        let outcome = run.run(route, approval, || Ok(credential), false);
        verify_program_request_denial(&state, program, id, before, listener, outcome)?;
        println!(
            "Managed native Responses denied the exhausted Program {} before provider dispatch.",
            kind.label()
        );
        Ok(())
    })?;
    super::contractor::inference_request_limit_fixture(&state, contractor_assignment, kind)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgramBudgetKind {
    Requests,
    TokenAdmission,
}

impl ProgramBudgetKind {
    pub(super) fn fixture_allowance(self) -> u64 {
        match self {
            Self::Requests => 41,
            Self::TokenAdmission => 40,
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Requests => "request budget",
            Self::TokenAdmission => "token admission budget",
        }
    }

    fn denial(self) -> &'static str {
        match self {
            Self::Requests => crate::ledger::PROGRAM_REQUEST_BUDGET_EXHAUSTED,
            Self::TokenAdmission => crate::ledger::TOKEN_ADMISSION_EXHAUSTED,
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct ProgramBudgetSnapshot {
    kind: ProgramBudgetKind,
    requests: (Option<u32>, u64),
    tokens: crate::ledger::ProgramInferenceTokenUsage,
}

impl ProgramBudgetSnapshot {
    pub(super) fn read(ledger: &Ledger, program: &str, kind: ProgramBudgetKind) -> Result<Self> {
        Ok(Self {
            kind,
            requests: ledger.program_inference_request_budget(program)?,
            tokens: ledger.program_inference_token_usage(program)?,
        })
    }

    pub(super) fn exhausted(state: &Path, program: &str, kind: ProgramBudgetKind) -> Result<Self> {
        let ledger = Ledger::open_read_only(state)?;
        let snapshot = Self::read(&ledger, program, kind)?;
        let (request_limit, reserved) = snapshot.requests;
        let request_exhausted = request_limit.is_some_and(|limit| reserved >= u64::from(limit));
        let tokens = &snapshot.tokens;
        let token_exhausted = tokens.unpriced_requests == 0
            && tokens.limit == Some(tokens.confirmed.saturating_add(tokens.held));
        if match kind {
            ProgramBudgetKind::Requests => !request_exhausted,
            ProgramBudgetKind::TokenAdmission => request_exhausted || !token_exhausted,
        } {
            return Err(format!(
                "limit fixture requires an exhausted Program {} with no earlier budget denial",
                kind.label()
            )
            .into());
        }
        Ok(snapshot)
    }
}

pub(super) fn verify_program_request_denial<T>(
    state: &Path,
    program: &str,
    approval: i64,
    before: ProgramBudgetSnapshot,
    listener: TcpListener,
    outcome: Result<T>,
) -> Result<()> {
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        Ok(_) => return Err("request-limit fixture observed a provider socket connection".into()),
        Err(error) => return Err(error.into()),
    }
    if !outcome.is_err_and(|error| error.to_string() == before.kind.denial()) {
        return Err(
            "managed provider did not return the exact Program inference budget denial".into(),
        );
    }
    let ledger = Ledger::open_read_only(state)?;
    let execution = ledger.inference_execution(approval)?;
    if ledger.director_execution(execution)?.outcome.as_deref() != Some("failed")
        || ledger.inference_usage(execution)? != Usage::default()
        || ProgramBudgetSnapshot::read(&ledger, program, before.kind)? != before
        || ledger
            .artifacts()?
            .iter()
            .any(|artifact| artifact.execution == execution)
    {
        return Err("denied request changed Program usage or published an artifact".into());
    }
    Ok(())
}

fn require_denied(outcome: Result<(i64, DirectorExecutionOutcome, Usage)>) -> Result<()> {
    match outcome {
        Err(error) if error.to_string() == "exact inference approval is absent or already used" => {
            Ok(())
        }
        Err(error) => Err(error),
        Ok(_) => Err("managed Responses dispatched without unused approval".into()),
    }
}
