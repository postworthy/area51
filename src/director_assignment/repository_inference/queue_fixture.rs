//! Three reviewed synthetic jobs through one pinned, private Responses recipient.

use std::{
    io::Read,
    sync::mpsc::{self, Receiver},
};

use serde::Deserialize;

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    assignment: u32,
    fixture: PatchFixture,
}

fn expect(input: &Receiver<u8>, byte: u8) -> Result<()> {
    if input.recv_timeout(Duration::from_secs(35))? != byte {
        return Err("unexpected repository queue fixture synchronization byte".into());
    }
    Ok(())
}

pub(crate) fn qualify(state: &Path, scenario: &Path) -> Result<()> {
    let [first, cancelled, last]: [Scenario; 3] =
        serde_json::from_slice(&read_file(scenario, super::super::MAX_INPUT_BYTES)?)?;
    if first.assignment == cancelled.assignment
        || first.assignment == last.assignment
        || cancelled.assignment == last.assignment
    {
        return Err("queue fixture requires three distinct synthetic Assignments".into());
    }
    for action in [&first, &cancelled, &last] {
        action.fixture.validate()?;
        if !action.fixture.finish {
            return Err("queue fixture requires three complete patch scenarios".into());
        }
    }
    let installation = conformance::installed_native()?;
    let endpoint = signin::PreparedRepositoryFixture::bind()?;
    let route = endpoint.route().clone();
    let (path, director, [a, b, c]) = with_verified_state(state, true, |path, director| {
        let ledger = Ledger::open_for_launch(path)?;
        let approve = |id| -> Result<_> {
            let approved = ledger.approved_repository_assignment(director, id)?;
            require_installation_review(director, &approved, &installation)?;
            if approved.capsule.patch_grant().is_none() {
                return Err("queue fixture requires three reviewed v5 Assignments".into());
            }
            let approval = SubscriptionApproval::repository_fixture(
                &approved.capsule,
                &route,
                3,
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
            let recipient = ledger.approve_repository_inference(
                director,
                &approved,
                &approval,
                approval.review()?.as_bytes(),
                &installation,
            )?;
            Ok((approved, approval, recipient))
        };
        Ok((
            path.to_owned(),
            director,
            [
                approve(first.assignment)?,
                approve(cancelled.assignment)?,
                approve(last.assignment)?,
            ],
        ))
    })?;

    let (send, input) = mpsc::sync_channel(2);
    thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        for _ in 0..2 {
            let mut byte = [0];
            if stdin.read_exact(&mut byte).is_err() || send.send(byte[0]).is_err() {
                return;
            }
        }
    });
    println!("Repository queue fixture approvals {} {} {}", a.2, b.2, c.2);
    io::stdout().lock().flush()?;
    expect(&input, b's')?;

    let ledger = Ledger::open_for_launch(&path)?;
    let entries = ledger.repository_inference_queue(director)?;
    let queued = [first.assignment, cancelled.assignment, last.assignment].map(|id| {
        entries
            .iter()
            .find(|job| job.assignment == id && job.state == "queued")
            .map(|job| job.job)
    });
    let [Some(first_job), Some(cancel_job), Some(last_job)] = queued else {
        return Err("queue fixture requires all three manual submissions".into());
    };
    if !(first_job < cancel_job && cancel_job < last_job) {
        return Err("queue fixture jobs were not submitted in reviewed order".into());
    }
    if ledger
        .claim_repository_inference(director, &c.1, Some(last_job))
        .is_ok()
    {
        return Err("late repository queue fixture job bypassed FIFO".into());
    }

    let callback_path = path.clone();
    let busy = c.1.clone();
    let [brief_a, brief_c] = [
        a.0.capsule.brief().to_owned(),
        c.0.capsule.brief().to_owned(),
    ];
    if brief_a == brief_c || brief_a == b.0.capsule.brief() || brief_c == b.0.capsule.brief() {
        return Err("queue fixture requires distinguishable initial request bodies".into());
    }
    let mut observed = 0;
    let (credential, server) = endpoint.start(6, move |body| {
        let (scenario, brief) = if observed < 3 {
            (&first, &brief_a)
        } else {
            (&last, &brief_c)
        };
        let turn = observed % 3 + 1;
        observed += 1;
        if turn == 1 {
            let request: serde_json::Value = serde_json::from_str(body)?;
            let initial: serde_json::Value = serde_json::from_str(
                request["input"][0]["content"]
                    .as_str()
                    .ok_or("missing queue fixture initial context")?,
            )?;
            if initial["brief"].as_str() != Some(brief.as_str()) {
                return Err("provider observed the wrong Assignment or dispatch order".into());
            }
            if observed == 1 {
                let ledger = Ledger::open_for_launch(&callback_path)?;
                if ledger
                    .claim_repository_inference(director, &busy, Some(last_job))
                    .is_ok()
                {
                    return Err("simultaneous same-account dispatch escaped queue control".into());
                }
                println!("Repository queue fixture first provider request is active.");
                io::stdout().lock().flush()?;
                expect(&input, b'c')?;
                let state = ledger.repository_inference_queue(director)?;
                if !state
                    .iter()
                    .any(|job| job.job == cancel_job && job.state == "cancelled")
                {
                    return Err(
                        "queue fixture did not cancel the pending job while first was active"
                            .into(),
                    );
                }
            }
        }
        println!(
            "Repository queue fixture provider Assignment {} turn {turn}.",
            scenario.assignment
        );
        scenario.fixture.response(turn, body)
    })?;

    for ((approved, approval, _), job) in [(&a, first_job), (&c, last_job)] {
        let claim = ledger
            .claim_repository_inference(director, approval, Some(job))?
            .ok_or("missing exact synthetic queue claim")?;
        let outcome = ReviewedInference {
            path: &path,
            director,
            approved,
            installation: &installation,
            approval,
            claim: Some(&claim),
        }
        .run(route.clone(), || Ok(credential()));
        ledger.finish_repository_inference_claim(&claim, outcome.is_ok())?;
        let usage = ledger.inference_usage(outcome?)?;
        if usage.completed_requests != 3 || usage.unconfirmed_requests != 0 {
            return Err(
                "queue fixture inference journal did not record exactly three confirmed requests"
                    .into(),
            );
        }
    }
    server
        .join()
        .map_err(|_| "queue fixture server panicked")??;
    for ((_, approval, _), job) in [(&a, first_job), (&b, cancel_job), (&c, last_job)] {
        if ledger
            .claim_repository_inference(director, approval, Some(job))
            .is_ok()
        {
            return Err("queue fixture replayed a terminal ticket".into());
        }
    }
    println!("Repository queue fixture verified six provider requests and no cancellation replay.");
    Ok(())
}
