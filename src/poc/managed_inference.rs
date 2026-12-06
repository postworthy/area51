//! Runs reviewed Responses inference through the installed managed guest.

use std::{
    cell::RefCell,
    io,
    ops::ControlFlow,
    path::Path,
    time::{Duration, Instant},
};

use area51::{
    agent::{self, AgentMode, AgentOutcome, BrokerTools, KnowledgeRequest},
    capsule::TaskCapsule,
    protocol::ArchiveRef,
};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::{VerifiedNativeInstallation, verify_installed_assembly_compiler},
    ledger::{DirectorExecutionOutcome, Ledger, ReviewedNamedSource, Scope, source_bundle_entries},
    package_release::ReleasePurpose,
    responses::{
        ResponsesProvider, SubscriptionApproval, SubscriptionCredential, SubscriptionRoute, Usage,
    },
    scratch::ScratchRoot,
};

use super::{
    CLAMP_SOURCE, ManagedPayload, ReviewedWorkerLaunch, Runtime, Worker, component_fixture_sources,
    launch_managed, register_managed_execution, with_broker_stop_watch,
};

pub(crate) trait ManagedRunGate {
    fn is_rehearsal(&self) -> bool {
        false
    }

    fn authorize_launch(
        &self,
        installation: &VerifiedNativeInstallation,
        capsule: &TaskCapsule,
        approval: &SubscriptionApproval,
    ) -> Result<()>;

    fn launch_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
        Err("protected Native launch has no current local authority lease".into())
    }

    fn authorize_disclosure(&self, execution: i64, request: &[u8]) -> Result<()>;

    fn disclosure_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
        Err("protected Native inference has no current local authority lease".into())
    }

    fn knowledge_lease(&self, _execution: i64) -> Result<Box<dyn PublicationLease + '_>> {
        Err("protected Native Archive access has no current local authority lease".into())
    }

    fn authorize_publication(&self, execution: i64, artifact_sha256: [u8; 32]) -> Result<()>;

    /// Acquire and revalidate a local approval lease after authorization. Do not
    /// consult an external authority while holding the lease.
    fn publication_lease(&self) -> Result<Box<dyn PublicationLease + '_>>;
}

/// Pins local publication authority until settlement commits or rolls back.
pub(crate) trait PublicationLease {
    fn require_guest_staging(&self, _execution: i64) -> Result<()> {
        Err("protected Native launch lease cannot authorize guest staging".into())
    }

    fn require_inference_dispatch(&self) -> Result<()> {
        if !self.require_current() {
            return Err("protected Native inference authority expired before dispatch".into());
        }
        Ok(())
    }

    /// Called inside the SQLite writer transaction. Must not block or perform I/O.
    fn require_current(&self) -> bool;
}

pub(crate) struct ManagedInferenceRun<'a> {
    pub(crate) state: &'a Path,
    pub(crate) installation: &'a VerifiedNativeInstallation,
    pub(crate) capsule: &'a TaskCapsule,
    pub(crate) scope: Scope<&'a str>,
    pub(crate) source_bundle: &'a [ReviewedNamedSource],
}

impl ManagedInferenceRun<'_> {
    pub(crate) fn run(
        &self,
        route: SubscriptionRoute,
        approval: SubscriptionApproval,
        load_credential: impl FnOnce() -> Result<SubscriptionCredential>,
        stop_on_delta: bool,
    ) -> Result<(i64, DirectorExecutionOutcome, Usage)> {
        self.run_inner(route, approval, load_credential, stop_on_delta, None, None)
    }

    pub(crate) fn run_protected(
        &self,
        route: SubscriptionRoute,
        approval: SubscriptionApproval,
        load_credential: impl FnOnce() -> Result<SubscriptionCredential>,
        gate: &dyn ManagedRunGate,
    ) -> Result<(i64, DirectorExecutionOutcome, Usage)> {
        self.run_inner(route, approval, load_credential, false, None, Some(gate))
    }

    pub(crate) fn run_with_reservation_outage(
        &self,
        route: SubscriptionRoute,
        approval: SubscriptionApproval,
        credential: SubscriptionCredential,
        writer: &Ledger,
    ) -> Result<(i64, DirectorExecutionOutcome, Usage)> {
        self.run_inner(
            route,
            approval,
            || Ok(credential),
            false,
            Some(writer),
            None,
        )
    }

    fn run_inner(
        &self,
        route: SubscriptionRoute,
        approval: SubscriptionApproval,
        load_credential: impl FnOnce() -> Result<SubscriptionCredential>,
        stop_on_delta: bool,
        outage_writer: Option<&Ledger>,
        gate: Option<&dyn ManagedRunGate>,
    ) -> Result<(i64, DirectorExecutionOutcome, Usage)> {
        if gate.is_some() != (self.installation.purpose == ReleasePurpose::Protected) {
            return Err(
                "protected Responses requires a protected installation and an admission gate"
                    .into(),
            );
        }
        if gate.is_some() != approval.is_protected_native() {
            return Err(
                "protected Responses requires an explicitly protected Native review".into(),
            );
        }
        approval.validate_checkpoint_capture()?;
        let capture_checkpoint = approval.capture_checkpoint();
        if capture_checkpoint && !self.source_bundle.is_empty() {
            return Err("checkpoint capture cannot deliver a source bundle".into());
        }
        if let Some(gate) = gate {
            if approval.is_protected_rehearsal() != gate.is_rehearsal()
                || approval.local_fixture_output().is_some() != gate.is_rehearsal()
                || approval.contractor().is_some()
                || route.endpoint() != approval.cost_rate_recipient().2
            {
                return Err(
                    "protected Responses requires an exact reviewed Native recipient".into(),
                );
            }
            if approval.component_check().is_some() {
                return Err(
                    "protected Native compiler profile requires separate qualification".into(),
                );
            }
            gate.authorize_launch(self.installation, self.capsule, &approval)?;
        }
        let mut ledger = Ledger::open_for_launch(self.state)?;
        ledger.require_assignment_current(self.capsule.assignment())?;
        ledger.require_unused_inference(&approval)?;
        let local_fixture_output = approval.local_fixture_output();
        let archive = approval.archive().map(|archive| archive.reference);
        let replace_output = approval.replace_output();
        let component_check = approval.component_check();
        if ledger
            .director_assignment(self.capsule.assignment())?
            .component_check
            != component_check
        {
            return Err("inference review differs from the Assignment component check".into());
        }
        let compiler = component_check
            .is_some()
            .then(|| verify_installed_assembly_compiler(self.installation))
            .transpose()?;
        let (mut runtime, worker) = Runtime::managed(self.installation)?;
        runtime.managed_compiler_digest = compiler.as_ref().map(|compiler| compiler.overlay_digest);
        let director = approval
            .managed_review()
            .ok_or("managed Responses launch requires a reviewed Director")?
            .director;
        let scratch = ScratchRoot::open_checked(self.state, Some(director))?;
        let directory =
            scratch.reserve_inference(self.scope.program, compiler.is_some(), &approval)?;
        let credential = load_credential()?;
        ledger.require_assignment_current(self.capsule.assignment())?;
        let payload = compiler.as_ref().map_or(ManagedPayload::Plain, |payload| {
            ManagedPayload::Compiler(&payload.path)
        });
        let launch_lease = gate.map(ManagedRunGate::launch_lease).transpose()?;
        if launch_lease
            .as_ref()
            .is_some_and(|lease| !lease.require_current())
        {
            return Err("protected Native launch authority expired before worker start".into());
        }
        let mut guest = launch_managed(
            &runtime,
            &worker,
            payload,
            "Managed Responses worker",
            Some(ReviewedWorkerLaunch {
                ledger: &ledger,
                assignment: self.capsule.assignment(),
                parent: None,
                qualification: None,
            }),
            || Ok(directory),
        )?;
        let execution =
            register_managed_execution(&mut guest, &mut ledger, self.capsule, self.scope, None)?;
        let staging_lease = RefCell::new(launch_lease);
        let scope_label = match gate {
            Some(gate) if gate.is_rehearsal() => "synthetic protected rehearsal",
            Some(_) => "protected",
            None => "synthetic",
        };
        println!(
            "Started managed Responses execution {execution} for {scope_label} Assignment {}.",
            self.capsule.assignment()
        );
        let mut stop_requested = false;
        let outcome = (|| -> Result<(AgentOutcome, Usage)> {
            let entries = source_bundle_entries(self.source_bundle);
            let searchable = approval
                .named_sources()
                .iter()
                .filter(|_| approval.search_named_source())
                .map(|source| source.target.clone())
                .collect::<Vec<_>>();
            let mode = if capture_checkpoint {
                Some(AgentMode::Capture)
            } else if entries.is_empty() {
                None
            } else {
                ledger.reserve_source_bundle(execution, self.source_bundle)?;
                Some(AgentMode::WithSearchableBundle(&entries, &searchable))
            };
            let journal =
                Ledger::open_for_launch(self.state)?.bind_inference(execution, approval)?;
            if let Some(lease) = staging_lease.borrow().as_ref() {
                lease.require_guest_staging(execution)?;
            }
            let mut provider = match gate {
                Some(gate) => ResponsesProvider::protected_subscription(
                    route, journal, credential, execution, gate,
                )?,
                None => ResponsesProvider::subscription(route, journal, credential)?,
            }
            .with_stop_watch(self.state, execution)?;
            let mut stop = stop_on_delta
                .then(|| Ledger::open_for_launch(self.state))
                .transpose()?;
            let mut stop_result = Ok(());
            let mut reserved_writer = None;
            let deadline = Instant::now() + Duration::from_secs(90);
            let broker = guest
                .broker
                .as_mut()
                .ok_or("missing managed Responses broker session")?;
            let outcome = with_broker_stop_watch(self.state, execution, broker, |broker| {
                Ok(agent::serve_with_tools(
                    broker,
                    (self.capsule, mode),
                    &mut provider,
                    || {
                        ledger.require_active_execution(execution)?;
                        require_staging_current(&staging_lease)?;
                        if Instant::now() >= deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "managed Responses deadline exceeded",
                            ));
                        }
                        Ok(())
                    },
                    || {
                        // The agent invokes this callback after exact capsule and source receipts.
                        acknowledge_guest_staging(&staging_lease, || {
                            ledger.acknowledge(execution)?;
                            if !entries.is_empty() {
                                ledger
                                    .acknowledge_source_bundle(execution, entries.len())
                                    .map_err(|error| io::Error::other(error.to_string()))?;
                            }
                            Ok(())
                        })?;
                        if let Some(writer) = outage_writer {
                            // Only the synthetic outage fixture holds a competing writer after acknowledgement.
                            reserved_writer = Some(
                                writer.lock_synthetic_inference_writer().map_err(|error| {
                                    io::Error::other(format!(
                                        "could not start synthetic journal outage: {error}"
                                    ))
                                })?,
                            );
                        }
                        Ok(())
                    },
                    |delta| {
                        println!("Managed Responses: {}", delta.escape_debug());
                        if let Some(stop) = &mut stop {
                            stop_result = stop.request_director_stop(execution);
                            stop_requested = stop_result.is_ok();
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        }
                    },
                    BrokerTools {
                        replace_output,
                        component_check,
                        commission: |_, _| Ok(false),
                        knowledge: |broker: &mut std::os::unix::net::UnixStream, request| {
                            let KnowledgeRequest::Archive(reference) = request else {
                                return Ok(None);
                            };
                            if Some(reference) != archive {
                                return Ok(None);
                            }
                            let disclosure = match gate {
                                Some(gate) => protected_archive_read(
                                    gate, broker, &ledger, execution, reference,
                                ),
                                None => {
                                    Worker::mediate_knowledge(broker, &ledger, execution, request)
                                }
                            };
                            disclosure.map_err(|error| io::Error::other(error.to_string()))
                        },
                        archive_proposal: |_| Ok(false),
                        information_request: |_| Ok(false),
                    },
                )?)
            });
            // Restore writes before the ordinary teardown and terminal ledger transaction.
            drop(reserved_writer);
            stop_result?;
            Ok((outcome?, provider.usage))
        })();
        drop(staging_lease);
        let reaped = guest.reap("Managed Responses worker")?;
        if capture_checkpoint
            && reaped.allows_publication()
            && let Ok((checkpoint, _)) = &outcome
            && let Some(bytes) = reviewed_checkpoint_bytes(checkpoint, local_fixture_output)
        {
            let (sealed, terminal) =
                ledger.seal_director_checkpoint(execution, self.capsule, bytes, || {
                    reaped.allows_publication()
                })?;
            guest.directory.close()?;
            match terminal {
                DirectorExecutionOutcome::Stopped if sealed => {
                    println!("Sealed managed checkpoint {execution} after source VM teardown.");
                }
                DirectorExecutionOutcome::Stopped => {
                    println!("Stopped managed Responses execution {execution}.");
                }
                DirectorExecutionOutcome::Expired => {
                    return Err(crate::ledger::ASSIGNMENT_EXPIRED.into());
                }
                _ => {
                    return Err(
                        "managed Responses checkpoint publication authority was lost".into(),
                    );
                }
            }
            return outcome.map(|(_, usage)| (execution, terminal, usage));
        }
        let output = match &outcome {
            Ok((AgentOutcome::Completed(bytes), _))
                if !capture_checkpoint
                    && reaped.allows_publication()
                    && (gate.is_some() || expected_plain_output(bytes, local_fixture_output)) =>
            {
                Some((bytes.as_slice(), None))
            }
            Ok((AgentOutcome::ComponentChecked(check, bytes), _))
                if !capture_checkpoint
                    && component_check == Some(*check)
                    && reaped.allows_publication()
                    && (gate.is_some() || bytes == component_fixture_sources(*check).1) =>
            {
                Some((bytes.as_slice(), Some(*check)))
            }
            _ => None,
        };
        let mut publication_denial = None;
        let mut publication_lease = None;
        let (contents, checked) = if let Some((bytes, check)) = output {
            let checked = check.map(|check| (check, Sha256::digest(bytes).into()));
            if let Some(gate) = gate {
                let digest =
                    checked.map_or_else(|| Sha256::digest(bytes).into(), |(_, digest)| digest);
                let lease = gate
                    .authorize_publication(execution, digest)
                    .and_then(|()| gate.publication_lease());
                match lease {
                    Ok(lease) => {
                        publication_lease = Some(lease);
                        (Some(bytes), checked)
                    }
                    Err(error) => {
                        publication_denial = Some(error);
                        (None, None)
                    }
                }
            } else {
                (Some(bytes), checked)
            }
        } else {
            (None, None)
        };
        let (terminal, _) = ledger.settle_director_execution(
            execution,
            self.capsule,
            contents,
            None,
            checked,
            || {
                reaped.allows_publication()
                    && (gate.is_none()
                        || publication_lease
                            .as_ref()
                            .is_some_and(|lease| lease.require_current()))
            },
        )?;
        drop(publication_lease);
        guest.directory.close()?;
        match terminal {
            DirectorExecutionOutcome::Completed if gate.is_some() => println!(
                "Managed Responses execution {execution} published the authorized artifact."
            ),
            DirectorExecutionOutcome::Completed => println!(
                "Managed Responses execution {execution} published the verified synthetic artifact."
            ),
            DirectorExecutionOutcome::Stopped => {
                println!("Stopped managed Responses execution {execution}.")
            }
            DirectorExecutionOutcome::Expired => {
                return Err(crate::ledger::ASSIGNMENT_EXPIRED.into());
            }
            DirectorExecutionOutcome::Failed => {
                if let Some(denial) = publication_denial {
                    return Err(denial);
                }
                outcome?;
                if gate.is_some() {
                    return Err(
                        "protected Responses did not complete with an authorized artifact".into(),
                    );
                }
                let message = if capture_checkpoint {
                    "managed Responses did not capture the exact synthetic checkpoint"
                } else {
                    "managed Responses did not complete with the exact synthetic artifact"
                };
                return Err(message.into());
            }
        }
        match outcome {
            Ok((_, usage)) => Ok((execution, terminal, usage)),
            Err(_)
                if (!stop_on_delta || stop_requested)
                    && terminal == DirectorExecutionOutcome::Stopped =>
            {
                Ok((execution, terminal, ledger.inference_usage(execution)?))
            }
            Err(error) => Err(error),
        }
    }
}

fn require_staging_current(
    lease: &RefCell<Option<Box<dyn PublicationLease + '_>>>,
) -> io::Result<()> {
    if lease
        .borrow()
        .as_ref()
        .is_some_and(|lease| !lease.require_current())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected Native launch authority expired during guest staging",
        ));
    }
    Ok(())
}

fn acknowledge_guest_staging(
    lease: &RefCell<Option<Box<dyn PublicationLease + '_>>>,
    acknowledge: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    require_staging_current(lease)?;
    acknowledge()?;
    lease.borrow_mut().take();
    Ok(())
}

fn protected_archive_read(
    gate: &dyn ManagedRunGate,
    broker: &mut std::os::unix::net::UnixStream,
    ledger: &Ledger,
    execution: i64,
    reference: ArchiveRef,
) -> Result<Option<Vec<u8>>> {
    let lease = gate.knowledge_lease(execution)?;
    let Some(disclosure) =
        ledger.issue_archive_read(execution, reference.page, reference.revision)?
    else {
        return Ok(None);
    };
    if !lease.require_current() {
        return Err("protected Native Archive authority expired before delivery".into());
    }
    Worker::send_archive(broker, ledger, execution, &disclosure)?;
    println!(
        "Acknowledged Archive revision {}@{} in execution {execution}.",
        reference.page, reference.revision
    );
    Ok(Some(disclosure.payload))
}

fn reviewed_checkpoint_bytes(
    outcome: &AgentOutcome,
    local_fixture_output: Option<[u8; 32]>,
) -> Option<&[u8]> {
    match outcome {
        AgentOutcome::Checkpointed(bytes) if expected_plain_output(bytes, local_fixture_output) => {
            Some(bytes)
        }
        _ => None,
    }
}

fn expected_plain_output(bytes: &[u8], local_fixture_output: Option<[u8; 32]>) -> bool {
    match local_fixture_output {
        Some(expected) => <[u8; 32]>::from(Sha256::digest(bytes)) == expected,
        None => bytes == CLAMP_SOURCE,
    }
}

#[cfg(test)]
#[test]
fn protected_staging_keeps_lease_through_ack_and_denies_expiry() -> Result<()> {
    use std::cell::Cell;

    struct StagingLease<'a> {
        current: &'a Cell<bool>,
        released: &'a Cell<bool>,
    }

    impl PublicationLease for StagingLease<'_> {
        fn require_current(&self) -> bool {
            self.current.get()
        }
    }

    impl Drop for StagingLease<'_> {
        fn drop(&mut self) {
            self.released.set(true);
        }
    }

    let current = Cell::new(false);
    let released = Cell::new(false);
    let lease = RefCell::new(Some(Box::new(StagingLease {
        current: &current,
        released: &released,
    }) as Box<dyn PublicationLease>));
    let error =
        acknowledge_guest_staging(&lease, || unreachable!("expired staging was acknowledged"))
            .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!released.get());

    current.set(true);
    assert!(acknowledge_guest_staging(&lease, || Err(io::Error::other("failed receipt"))).is_err());
    assert!(!released.get());
    acknowledge_guest_staging(&lease, || {
        assert!(!released.get());
        Ok(())
    })?;
    assert!(released.get());
    assert!(lease.borrow().is_none());
    Ok(())
}

#[cfg(test)]
#[test]
fn protected_responses_purpose_and_launch_denial_precede_credentials_and_provisioning() -> Result<()>
{
    use crate::{package_release::InstalledGeneration, responses::ManagedInferenceReview};
    use std::{cell::Cell, sync::Arc};

    struct DenyLaunch(Cell<u32>);
    impl ManagedRunGate for DenyLaunch {
        fn authorize_launch(
            &self,
            installation: &VerifiedNativeInstallation,
            capsule: &TaskCapsule,
            approval: &SubscriptionApproval,
        ) -> Result<()> {
            assert!(installation.purpose == ReleasePurpose::Protected);
            assert_eq!(capsule, &super::native_qualification_capsule()?);
            assert!(approval.is_protected_native());
            self.0.set(self.0.get() + 1);
            Err("synthetic launch authority denied".into())
        }

        fn authorize_disclosure(&self, _: i64, _: &[u8]) -> Result<()> {
            unreachable!("denied launch disclosed inference")
        }

        fn authorize_publication(&self, _: i64, _: [u8; 32]) -> Result<()> {
            unreachable!("denied launch tried to publish")
        }

        fn publication_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
            unreachable!("denied launch tried to publish")
        }
    }

    let temp = tempfile::tempdir()?;
    let prefix = temp.path().join("install");
    std::fs::create_dir(&prefix)?;
    let generation = Arc::new(InstalledGeneration::acquire(&prefix)?);
    let state = temp.path().join("never-created");
    let capsule = super::native_qualification_capsule()?;
    let scope = Scope {
        program: "Gate fixture",
        cell: "Native",
    };
    let route = SubscriptionRoute::new(
        "http://127.0.0.1:1/v1/responses".into(),
        ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .build(),
    );
    let managed = ManagedInferenceReview {
        director: [1; 16],
        assignment_review: [2; 32],
        package_manifest: [3; 32],
        policy: crate::conformance::POLICY,
        replace_output: false,
        component_check: None,
        archive: None,
        named_sources: Vec::new(),
        search_named_source: false,
    };
    let ordinary =
        SubscriptionApproval::new(&capsule, "fixture", "fixture", route.endpoint(), 1, 20)?
            .with_managed_review(managed.clone());
    let protected = ordinary
        .clone()
        .with_protected_native_review(managed.clone());
    let compiled = ordinary
        .clone()
        .with_protected_native_review(ManagedInferenceReview {
            component_check: Some(area51::agent::ComponentCheck::ClampConst),
            ..managed.clone()
        });
    assert!(
        SubscriptionApproval::protected_rehearsal(&capsule, &route, [4; 32], managed.clone())
            .is_err()
    );
    let fixture_route = SubscriptionRoute::new(
        "https://127.0.0.1:1/v1/responses".into(),
        ureq::Agent::config_builder().proxy(None).build(),
    )
    .with_local_fixture_certificate(b"unreachable synthetic certificate");
    let rehearsal =
        SubscriptionApproval::protected_rehearsal(&capsule, &fixture_route, [4; 32], managed)?;
    let gate = DenyLaunch(Cell::new(0));
    for (purpose, guarded, protected_intent) in [
        (ReleasePurpose::Synthetic, true, true),
        (ReleasePurpose::Protected, false, true),
        (ReleasePurpose::Synthetic, false, true),
        (ReleasePurpose::Protected, true, false),
        (ReleasePurpose::Protected, true, true),
    ] {
        let installation = VerifiedNativeInstallation {
            generation: Arc::clone(&generation),
            path: prefix.clone(),
            manifest_digest: [3; 32],
            profile: "fixture".into(),
            purpose,
        };
        let run = ManagedInferenceRun {
            state: &state,
            installation: &installation,
            capsule: &capsule,
            scope,
            source_bundle: &[],
        };
        let approval = if protected_intent {
            protected.clone()
        } else {
            ordinary.clone()
        };
        let load = || unreachable!("a denied launch attempted credential loading");
        let outcome = if guarded {
            run.run_protected(route.clone(), approval, load, &gate)
        } else {
            run.run(route.clone(), approval, load, false)
        };
        let error = outcome.err().ok_or("unqualified launch passed")?;
        assert!(
            if purpose == ReleasePurpose::Protected && guarded && protected_intent {
                error.to_string() == "synthetic launch authority denied"
            } else {
                error
                    .to_string()
                    .starts_with("protected Responses requires")
            },
            "{error}"
        );
    }
    let installation = VerifiedNativeInstallation {
        generation,
        path: prefix,
        manifest_digest: [3; 32],
        profile: "fixture".into(),
        purpose: ReleasePurpose::Protected,
    };
    let run = ManagedInferenceRun {
        state: &state,
        installation: &installation,
        capsule: &capsule,
        scope,
        source_bundle: &[],
    };
    let denied = run.run_protected(
        route,
        compiled,
        || unreachable!("denied compiler loaded credentials"),
        &gate,
    );
    assert_eq!(
        denied
            .err()
            .ok_or("unqualified compiler launch passed")?
            .to_string(),
        "protected Native compiler profile requires separate qualification"
    );
    let denied = run.run_protected(
        fixture_route,
        rehearsal,
        || unreachable!("deployed protected gate accepted rehearsal credentials"),
        &gate,
    );
    assert_eq!(
        denied
            .err()
            .ok_or("deployed gate accepted rehearsal")?
            .to_string(),
        "protected Responses requires an exact reviewed Native recipient"
    );
    assert_eq!(gate.0.get(), 1);
    assert!(!state.exists());
    Ok(())
}

#[cfg(test)]
#[test]
fn local_native_fixture_binds_custom_selector_usage_and_publication() -> Result<()> {
    check_local_native_fixture(false)
}

#[cfg(test)]
#[test]
fn local_native_checkpoint_capture_requires_exact_recipient_and_recovery_reviews() -> Result<()> {
    check_local_native_fixture(true)
}

#[cfg(test)]
fn check_local_native_fixture(capture_checkpoint: bool) -> Result<()> {
    use crate::responses::ManagedInferenceReview;
    use area51::capsule::{SourceFile, SourceRevision};
    use std::{os::unix::net::UnixStream, thread};

    const OUTPUT: &str = "pub fn synthetic_marker() -> u32 { 73 }\n";
    let destination = tempfile::tempdir()?;
    let state = destination.path().canonicalize()?.join("state");
    let mut ledger = Ledger::create_or_open(&state)?;
    let scope = Scope {
        program: "Synthetic local model",
        cell: "Example",
    };
    let grant = SourceRevision {
        file: SourceFile::Severity,
        revision: 73,
    };
    let capsule = TaskCapsule::new(301, grant, "Write the reviewed synthetic marker function")?;
    ledger.create_program(scope.program)?;
    ledger.create_cell(scope.program, scope.cell)?;
    let assignment_review = [1; 32];
    ledger.approve_director_assignment(&capsule, scope, &assignment_review, Default::default())?;
    let managed = ManagedInferenceReview {
        director: [2; 16],
        assignment_review,
        package_manifest: [3; 32],
        policy: crate::conformance::POLICY,
        replace_output: false,
        component_check: None,
        archive: None,
        named_sources: Vec::new(),
        search_named_source: false,
    };
    let (route, fixture) =
        crate::signin::prepare_local_native_responses(&capsule, OUTPUT.to_owned())?;
    let output_digest = <[u8; 32]>::from(Sha256::digest(OUTPUT.as_bytes()));
    assert!(
        SubscriptionApproval::local_fixture(
            &capsule,
            &crate::signin::host_inference_route(None),
            output_digest,
            managed.clone(),
        )
        .is_err()
    );
    let plain =
        SubscriptionApproval::local_fixture(&capsule, &route, output_digest, managed.clone())?;
    let capture = plain.clone().with_checkpoint_capture()?;
    assert!(
        capture
            .clone()
            .with_protected_native_review(managed.clone())
            .review()
            .is_err()
    );
    assert!(capture.review()?.contains("No artifact is published."));
    assert!(!plain.review()?.contains("No artifact is published."));
    let (approval, crossed_disposition) = if capture_checkpoint {
        (capture, plain)
    } else {
        (plain, capture)
    };
    let crossed = SubscriptionApproval::local_fixture(&capsule, &route, [4; 32], managed)?;
    assert!(
        ledger
            .approve_inference(
                &capsule,
                &approval,
                crossed_disposition.review()?.as_bytes()
            )
            .is_err()
    );
    assert!(
        ledger
            .approve_inference(&capsule, &approval, crossed.review()?.as_bytes())
            .is_err()
    );
    assert!(ledger.require_unused_inference(&approval).is_err());
    ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
    assert!(ledger.require_unused_inference(&crossed).is_err());
    assert!(
        ledger
            .require_unused_inference(&crossed_disposition)
            .is_err()
    );

    let execution = ledger.begin_director_execution(&capsule, scope, 100, "a51-local073", None)?;
    let (credential, server) = fixture.start()?;
    let journal = Ledger::open_for_launch(&state)?.bind_inference(execution, approval.clone())?;
    let mut provider = ResponsesProvider::subscription(route, journal, credential)?;
    let (mut broker, mut guest) = UnixStream::pair()?;
    broker.set_read_timeout(Some(Duration::from_secs(2)))?;
    guest.set_read_timeout(Some(Duration::from_secs(2)))?;
    let peer = thread::spawn(move || -> io::Result<_> {
        area51::protocol::expect(&mut guest, agent::RUN_AGENT)?;
        let mut writes = 0;
        let result = agent::run_guest(
            &mut guest,
            false,
            None,
            &[],
            agent::GuestTools {
                replace_output: false,
                component_check: None,
                write_source: |file, prior: Option<&[u8]>, bytes: &[u8]| {
                    assert_eq!((file, prior, bytes), (grant.file, None, OUTPUT.as_bytes()));
                    writes += 1;
                    Ok(bytes.to_vec())
                },
                read_output: |_| panic!("unexpected read"),
                source_exists: |_| Ok(false),
                check_component: |_, _: &[u8]| panic!("unexpected check"),
            },
        )?;
        Ok((writes, result))
    });
    let outcome = agent::serve_with_tools(
        &mut broker,
        (
            &capsule,
            approval.capture_checkpoint().then_some(AgentMode::Capture),
        ),
        &mut provider,
        || ledger.require_active_execution(execution),
        || ledger.acknowledge(execution),
        |_| ControlFlow::Continue(()),
        BrokerTools {
            replace_output: false,
            component_check: None,
            commission: |_, _| Ok(false),
            knowledge: |_: &mut UnixStream, _| Ok(None),
            archive_proposal: |_| Ok(false),
            information_request: |_| Ok(false),
        },
    );
    drop(broker);
    let (writes, peer_outcome) = peer.join().expect("local fixture guest")?;
    server.join().expect("local fixture server")?;
    assert_eq!(writes, 1);
    let outcome = outcome?;
    assert_eq!(peer_outcome, outcome);
    if capture_checkpoint {
        let bytes = reviewed_checkpoint_bytes(&outcome, approval.local_fixture_output())
            .ok_or("expected the exact verified checkpoint")?;
        assert!(
            reviewed_checkpoint_bytes(
                &AgentOutcome::Checkpointed(CLAMP_SOURCE.to_vec()),
                approval.local_fixture_output(),
            )
            .is_none()
        );
        assert!(
            reviewed_checkpoint_bytes(
                &AgentOutcome::Completed(bytes.to_vec()),
                approval.local_fixture_output(),
            )
            .is_none()
        );
        assert_eq!(bytes, OUTPUT.as_bytes());
        // The synthetic guest peer is joined before publishing the checkpoint.
        let (sealed, terminal) =
            ledger.seal_director_checkpoint(execution, &capsule, bytes, || true)?;
        assert!(sealed && terminal == DirectorExecutionOutcome::Stopped);
        assert!(ledger.artifact(execution).is_err());
        let checkpoint = ledger.director_checkpoint(execution)?;
        assert_eq!(checkpoint.contents, OUTPUT.as_bytes());
        assert_eq!(checkpoint.digest, output_digest);
        assert_eq!(checkpoint.capsule, capsule);

        let replacement =
            ledger.begin_director_execution(&capsule, scope, 100, "a51-local074", None)?;
        let review = [5; 32];
        assert!(
            ledger
                .begin_bound_checkpoint_resume(
                    execution,
                    replacement,
                    &checkpoint.digest,
                    Some(&review)
                )
                .is_err()
        );
        ledger.approve_director_checkpoint(execution, &checkpoint.digest, &review, || Ok(()))?;
        assert!(
            ledger
                .begin_bound_checkpoint_resume(
                    execution,
                    replacement,
                    &checkpoint.digest,
                    Some(&[6; 32])
                )
                .is_err()
        );
        ledger.begin_bound_checkpoint_resume(
            execution,
            replacement,
            &checkpoint.digest,
            Some(&review),
        )?;
        ledger.acknowledge_checkpoint_resume(replacement)?;
        assert!(
            ledger
                .require_checkpoint_approval(execution, &checkpoint.digest)
                .is_err()
        );
    } else {
        let AgentOutcome::Completed(bytes) = outcome else {
            panic!("expected complete output")
        };
        assert_eq!(bytes, OUTPUT.as_bytes());
        assert!(expected_plain_output(
            &bytes,
            approval.local_fixture_output()
        ));
        assert!(!expected_plain_output(
            CLAMP_SOURCE,
            approval.local_fixture_output()
        ));
        assert!(!expected_plain_output(&bytes, None));
        let (terminal, _) = ledger.settle_director_execution(
            execution,
            &capsule,
            Some(&bytes),
            None,
            None,
            || true,
        )?;
        assert!(terminal == DirectorExecutionOutcome::Completed);
        assert_eq!(ledger.artifact(execution)?.contents, OUTPUT.as_bytes());
        assert!(ledger.director_checkpoint(execution).is_err());
    }
    let ledger = Ledger::open_read_only(&state)?;
    assert_eq!(
        ledger.inference_usage(execution)?,
        Usage {
            input: 30,
            output: 12,
            completed_requests: 3,
            unconfirmed_requests: 0,
        }
    );
    assert!(ledger.require_unused_inference(&approval).is_err());
    Ok(())
}
