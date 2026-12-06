//! Managed Linux-guest execution for a reviewed synthetic repository Assignment.

use std::{io::Write, os::unix::net::UnixStream, path::Path};

use area51::{repository_capsule::RepositoryPath, repository_native::HostRepository};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::VerifiedNativeInstallation,
    director::VerifiedStateLease,
    director_assignment::repository::require_installation_review,
    ledger::{
        ApprovedRepositoryAssignment, ChildReservation, DirectorExecutionOutcome, Ledger,
        source_bundle_entries,
    },
    package_release::digest_hex,
    scratch::RunDirectory,
};

use super::{
    ECHO, ManagedPayload, REPLY, ReviewedWorkerLaunch, Runtime, ScratchRoot, launch_managed, p,
    with_broker_stop_watch,
};

const LABEL: &str = "Repository Native worker";

pub(crate) fn rehearse(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
    expected: &[u8],
    child: Option<&ApprovedRepositoryAssignment>,
) -> Result<()> {
    if expected.is_empty() || std::str::from_utf8(expected).is_err() || expected.contains(&0) {
        return Err("repository rehearsal requires a nonempty UTF-8 replacement".into());
    }
    let output = approved.capsule.output();
    execute(
        state,
        director,
        approved,
        installation,
        |scratch| {
            Ok((
                scratch.create_for_program(&approved.scope.program, false)?,
                (),
            ))
        },
        |execution, ledger, session, ()| {
            if let Some(child) = child {
                run_check_child(state, director, execution, child, installation)?;
            }
            for input in approved.capsule.inputs() {
                ledger.require_active_execution(execution)?;
                let contents = session
                    .read(input.path(), input.source().revision())?
                    .ok_or("repository rehearsal did not receive its exact approved source")?;
                if &<[u8; 32]>::from(Sha256::digest(contents)) != input.sha256() {
                    return Err("repository rehearsal read different approved bytes".into());
                }
            }
            let denied = RepositoryPath::new("director-vault.md")?;
            if session.read(&denied, 0)?.is_some()
                || session.replace(output.path(), output.revision(), &[0; 32], expected)?
            {
                return Err(
                    "repository rehearsal accepted an ungranted read or changed base".into(),
                );
            }
            ledger.require_active_execution(execution)?;
            if !session.replace(
                output.path(),
                output.revision(),
                output.base_sha256(),
                expected,
            )? {
                return Err("repository rehearsal replacement was denied".into());
            }
            Ok(())
        },
    )?;
    Ok(())
}

/// The callback runs only after exact input acknowledgement. It can exercise
/// the bounded broker operations but cannot publish an artifact itself.
pub(crate) fn execute<T>(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
    reserve: impl FnOnce(&ScratchRoot) -> Result<(RunDirectory, T)>,
    dispatch: impl FnOnce(i64, &Ledger, &mut HostRepository<'_, UnixStream>, T) -> Result<()>,
) -> Result<i64> {
    require_installation_review(director, approved, installation)?;
    let mut ledger = Ledger::open_for_launch(state)?;
    let id = approved.capsule.assignment();
    ledger.require_repository_publication_root(id)?;
    let scratch = ScratchRoot::open_checked(state, Some(director))?;
    let (runtime, worker) = Runtime::managed(installation)?;
    // Reservation takes the exclusive Director lock. Finish it before holding
    // a shared authority guard across launch and execution registration.
    let (directory, context) = reserve(&scratch)?;
    let launch_authority = require_director_state(state, director)?;
    let mut guest = launch_managed(
        &runtime,
        &worker,
        ManagedPayload::Plain,
        LABEL,
        Some(ReviewedWorkerLaunch {
            ledger: &ledger,
            assignment: id,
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
    drop(launch_authority);
    println!("Started repository execution {execution} for synthetic Assignment {id}.");
    let wire = (|| -> Result<Vec<u8>> {
        let entries = source_bundle_entries(&approved.sources);
        let broker = guest
            .broker
            .as_mut()
            .ok_or("repository guest has no broker")?;
        with_broker_stop_watch(state, execution, broker, |broker| {
            let staging_authority = require_director_state(state, director)?;
            ledger.require_active_execution(execution)?;
            let mut session = HostRepository::stage(broker, &approved.capsule, &entries)?;
            ledger.acknowledge_repository_staging(director, execution, approved)?;
            drop(staging_authority);
            if let Err(error) = dispatch(execution, &ledger, &mut session, context) {
                let _ = session.abort();
                return Err(error);
            }
            ledger.require_active_execution(execution)?;
            let output = session.complete()?;
            require_final_echo(broker)?;
            Ok(output)
        })
    })();
    let reaped = guest.reap(LABEL)?;
    let current = require_director_state(state, director);
    let bytes = wire
        .as_deref()
        .ok()
        .filter(|_| current.is_ok() && reaped.allows_publication());
    let terminal =
        ledger.settle_repository_execution(execution, &approved.capsule, bytes, || {
            current.is_ok() && reaped.allows_publication()
        })?;
    guest.directory.close()?;
    if terminal != DirectorExecutionOutcome::Completed {
        wire?;
        current?;
        return Err(format!("repository execution {execution} ended {}", terminal.name()).into());
    }
    let artifact = ledger.repository_artifact(execution)?;
    println!(
        "Repository execution {execution} published {}@{} | SHA-256 {}",
        artifact.capsule.output().path(),
        artifact.capsule.output().revision(),
        digest_hex(&artifact.digest)
    );
    Ok(execution)
}

fn run_check_child(
    state: &Path,
    director: [u8; 16],
    parent: i64,
    child: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
) -> Result<()> {
    require_installation_review(director, child, installation)?;
    let mut ledger = Ledger::open_for_launch(state)?;
    match ledger.reserve_repository_child(director, parent, child)? {
        ChildReservation::Reserved => {}
        ChildReservation::Denied => return Err("repository child launch was denied".into()),
        ChildReservation::Exhausted => {
            return Err("repository child launch budget exhausted".into());
        }
    }
    let scratch = ScratchRoot::open_checked(state, Some(director))?;
    let directory = scratch.create_for_program(&child.scope.program, false)?;
    let authority = require_director_state(state, director)?;
    let (runtime, worker) = Runtime::managed(installation)?;
    let label = "Repository Commission check worker";
    let mut guest = launch_managed(
        &runtime,
        &worker,
        ManagedPayload::Plain,
        label,
        Some(ReviewedWorkerLaunch {
            ledger: &ledger,
            assignment: child.capsule.assignment(),
            parent: Some(parent),
            qualification: None,
        }),
        || Ok(directory),
    )?;
    guest.directory.preserve_for_recovery();
    let execution = ledger.begin_repository_child_execution(
        director,
        child,
        guest.process.id(),
        &guest.directory,
        parent,
    )?;
    drop(authority);
    let wire = (|| -> Result<()> {
        let entries = source_bundle_entries(&child.sources);
        let broker = guest
            .broker
            .as_mut()
            .ok_or("repository child has no broker")?;
        with_broker_stop_watch(state, execution, broker, |broker| {
            let authority = require_director_state(state, director)?;
            ledger.require_active_execution(execution)?;
            let mut session = HostRepository::stage_read_only(broker, &child.capsule, &entries)?;
            ledger.acknowledge_repository_staging(director, execution, child)?;
            drop(authority);
            for input in child.capsule.inputs() {
                ledger.require_active_execution(execution)?;
                let body = session
                    .read(input.path(), input.source().revision())?
                    .ok_or("approved child source was not readable")?;
                if &<[u8; 32]>::from(Sha256::digest(body)) != input.sha256() {
                    return Err("child source receipt differed from its approved digest".into());
                }
            }
            ledger.require_active_execution(execution)?;
            session.finish_check()?;
            require_final_echo(broker)
        })
    })();
    let reaped = guest.reap(label)?;
    let current = require_director_state(state, director);
    let terminal = ledger.settle_repository_child_check(director, execution, child, || {
        wire.is_ok() && current.is_ok() && reaped.allows_publication()
    })?;
    guest.directory.close()?;
    wire?;
    current?;
    if terminal != DirectorExecutionOutcome::Completed {
        return Err(format!(
            "repository child execution {execution} ended {}",
            terminal.name()
        )
        .into());
    }
    println!(
        "Repository check execution {execution} completed for parent execution {parent} without an artifact."
    );
    Ok(())
}

fn require_final_echo(broker: &mut UnixStream) -> Result<()> {
    let mut challenge = [0];
    getrandom::fill(&mut challenge).map_err(|error| std::io::Error::other(error.to_string()))?;
    broker.write_all(&[ECHO, challenge[0]])?;
    p::expect(broker, REPLY)?;
    p::expect(broker, challenge[0])?;
    Ok(())
}

fn require_director_state(state: &Path, director: [u8; 16]) -> Result<VerifiedStateLease> {
    let current = VerifiedStateLease::acquire(state, false)?;
    if current.identity != director {
        return Err("repository execution crossed Director state".into());
    }
    current.require_current()?;
    Ok(current)
}
