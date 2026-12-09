//! Synthetic repository Clearance delivery without inference or publication.

use std::{io::Write, path::Path};

use area51::{repository_clearance_receipt as wire, repository_native::HostRepository};

use crate::{
    Result,
    conformance::VerifiedNativeInstallation,
    director::VerifiedStateLease,
    director_assignment::repository::require_installation_review,
    ledger::{
        ApprovedRepositoryAssignment, DirectorExecutionOutcome, Ledger, source_bundle_entries,
    },
};

use super::{
    ECHO, ManagedPayload, REPLY, ReviewedWorkerLaunch, Runtime, ScratchRoot, launch_managed, p,
    with_broker_stop_watch,
};

const LABEL: &str = "Repository Clearance check worker";

pub(crate) fn run(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
    approval: i64,
) -> Result<()> {
    require_installation_review(director, approved, installation)?;
    if approved.initial_oci.is_some() {
        return Err("the repository Clearance check does not support OCI selection".into());
    }
    let mut ledger = Ledger::open_for_launch(state)?;
    let assignment = approved.capsule.assignment();
    ledger.preflight_repository_clearance(director, approval, assignment)?;
    let scratch = ScratchRoot::open_checked(state, Some(director))?;
    let directory = scratch.create_for_program(&approved.scope.program, false)?;
    let (runtime, worker) = Runtime::managed(installation)?;

    // Finish the scratch reservation before taking the exclusive Director
    // lease. Serialize the fresh-target check and registration across launches.
    let launch = lease(state, director, true)?;
    ledger.preflight_repository_clearance(director, approval, assignment)?;
    let mut guest = launch_managed(
        &runtime,
        &worker,
        ManagedPayload::Plain,
        LABEL,
        Some(ReviewedWorkerLaunch {
            ledger: &ledger,
            assignment,
            parent: None,
            qualification: None,
        }),
        || Ok(directory),
    )?;
    guest.directory.preserve_for_recovery();
    let execution = ledger.begin_repository_execution(
        director,
        approved,
        guest.process.id(),
        &guest.directory,
    )?;
    drop(launch);
    println!(
        "Started repository Clearance check execution {execution} for synthetic Assignment {assignment}."
    );

    let exchange = (|| -> Result<()> {
        let entries = source_bundle_entries(&approved.sources);
        let broker = guest
            .broker
            .as_mut()
            .ok_or("repository Clearance guest has no broker")?;
        with_broker_stop_watch(state, execution, broker, |broker| {
            let staging = lease(state, director, false)?;
            ledger.require_active_execution(execution)?;
            broker.write_all(&[wire::RUN_REPOSITORY_CLEARANCE])?;
            let mut session = HostRepository::stage_read_only(broker, &approved.capsule, &entries)?;
            ledger.acknowledge_repository_staging(director, execution, approved)?;
            drop(staging);
            for input in approved.capsule.inputs() {
                ledger.require_active_execution(execution)?;
                if session
                    .read(input.path(), input.source().revision())?
                    .is_none()
                {
                    return Err(
                        "repository Clearance check could not read its exact staged input".into(),
                    );
                }
            }
            ledger.require_active_execution(execution)?;
            session.finish_check()?;

            let delivery = lease(state, director, false)?;
            let attempt = ledger.reserve_repository_clearance(director, approval, execution)?;
            ledger.require_repository_clearance_current(director, &attempt)?;
            delivery.require_current()?;
            let receipt = wire::exchange(
                broker,
                attempt.encoding,
                approval,
                execution,
                attempt.payload(),
            )?;
            delivery.require_current()?;
            ledger.acknowledge_repository_clearance(director, &attempt, &receipt)?;
            drop(delivery);

            let mut challenge = [0];
            getrandom::fill(&mut challenge)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            broker.write_all(&[ECHO, challenge[0]])?;
            p::expect(broker, REPLY)?;
            p::expect(broker, challenge[0])?;
            Ok(())
        })
    })();
    let reaped = guest.reap(LABEL)?;
    let current = lease(state, director, false);
    let outcome = ledger.settle_repository_clearance_check(
        director,
        approval,
        execution,
        approved,
        exchange.is_ok() && current.is_ok() && reaped.allows_publication(),
    )?;
    guest.directory.close()?;
    exchange?;
    current?;
    if outcome != DirectorExecutionOutcome::Completed {
        return Err(format!(
            "repository Clearance check execution {execution} ended {}",
            outcome.name()
        )
        .into());
    }
    println!(
        "Repository Clearance {approval} acknowledged by execution {execution} after exact guest echo and worker reap. No artifact was published."
    );
    Ok(())
}

fn lease(state: &Path, director: [u8; 16], exclusive: bool) -> Result<VerifiedStateLease> {
    let current = VerifiedStateLease::acquire(state, exclusive)?;
    if current.identity != director {
        return Err("repository Clearance check crossed Director state".into());
    }
    Ok(current)
}
