//! Pinned credential-free Codex adapter under the managed worker lifecycle.

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod environment;
mod wire;

use std::{io, os::unix::net::UnixStream, path::Path};

use area51::{
    agent_runtime::AgentRuntime,
    capsule::{SourceFile, TaskCapsule},
};

use crate::{
    Result,
    conformance::{self, VerifiedAssemblyCompiler, VerifiedNativeInstallation},
    ledger::{DirectorExecutionOutcome, Ledger, Scope},
    responses::{ContractorReply, ContractorResponses},
    scratch::{RunDirectory, ScratchRoot},
    signin::{self, CredentialCanary},
};

use super::{
    CONTRACTOR_SOURCE, ManagedPayload, ReviewedWorkerLaunch, Runtime, Worker,
    contractor_submission, launch_managed, launch_managed_with_oci, qualify_managed_rss_cutoff,
    register_managed_execution, verify_native_companion, wait_for_commission_gate,
    with_broker_stop_watch,
};
use wire::{CodexRuntime, CodexWire};

pub(crate) const CROSSED_ARTIFACT_DENIAL: &str = "managed Codex denied a crossed-file artifact";

pub(crate) enum Scenario<'a> {
    Complete,
    CrossedFileFixture,
    CrossedFileOverlapFixture,
    CrossedFileAssemblyOverlapFixture,
    StopFixture(&'a Path),
    Responses {
        delivery: &'a ContractorResponses,
        synthetic_outage_writer: Option<&'a Ledger>,
        reservation: Option<RunDirectory>,
    },
}

enum CodexDelivery {
    Fixture,
    Responses(String),
}

pub(crate) struct Launch<'a> {
    pub(crate) state: &'a Path,
    pub(crate) director: [u8; 16],
    pub(crate) installation: &'a VerifiedNativeInstallation,
    pub(crate) capsule: &'a TaskCapsule,
    pub(crate) scope: Scope<&'a str>,
    pub(crate) codex: &'a crate::contractor_import::CodexSource,
    pub(crate) review: &'a [u8; 32],
    pub(crate) oci_review: Option<[u8; 32]>,
}

impl Launch<'_> {
    pub(crate) fn run(&self, ledger: Ledger, scenario: Scenario<'_>) -> Result<()> {
        self.run_inner(ledger, scenario, None)
    }

    pub(crate) fn qualify_credential_boundary(&self, ledger: Ledger) -> Result<()> {
        signin::with_credential_canary(|canary| {
            self.run_inner(ledger, Scenario::Complete, Some(canary))
        })?;
        let scratch = ScratchRoot::open_checked(self.state, Some(self.director))?;
        let (runtime, worker) = Runtime::managed(self.installation)?;
        qualify_managed_rss_cutoff(
            &runtime,
            &worker,
            ManagedPayload::Codex(self.codex),
            &scratch,
            "Managed Codex contractor",
        )
    }

    fn run_inner(
        &self,
        mut ledger: Ledger,
        mut scenario: Scenario<'_>,
        credential: Option<CredentialCanary>,
    ) -> Result<()> {
        ledger.require_assignment_current(self.capsule.assignment())?;
        let scratch = ScratchRoot::open_checked(self.state, Some(self.director))?;
        let assembly = matches!(scenario, Scenario::CrossedFileAssemblyOverlapFixture)
            .then(|| conformance::verify_installed_assembly_compiler(self.installation))
            .transpose()?;
        let (mut runtime, worker) = Runtime::managed(self.installation)?;
        let checksum = match &scenario {
            Scenario::Responses {
                delivery,
                synthetic_outage_writer: None,
                ..
            } => delivery.approval.contractor_checksum(),
            _ => None,
        };
        if checksum.is_some_and(|policy| Some(policy.catalog_review) != self.oci_review) {
            return Err("Contractor tool inference requires its exact reviewed OCI backing".into());
        }
        if self.oci_review.is_some()
            && (!cfg!(any(
                all(target_os = "linux", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64")
            )) || (!matches!(scenario, Scenario::Complete) && checksum.is_none())
                || credential.is_some())
        {
            return Err("OCI Codex launch requires an exact reviewed synthetic route".into());
        }
        let mut reviewed_scratch = self
            .oci_review
            .filter(|_| checksum.is_none())
            .map(|_| scratch.create_for_program(self.scope.program, true))
            .transpose()?;
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        let authority = self
            .oci_review
            .map(|_| crate::director::VerifiedStateLease::acquire(self.state, false))
            .transpose()?;
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        let image = self
            .oci_review
            .zip(authority.as_ref())
            .map(|(review, authority)| -> Result<_> {
                if authority.identity != self.director {
                    return Err("Codex OCI review crossed Director state".into());
                }
                ledger.require_contractor_oci(self.capsule.assignment(), self.review, review)?;
                crate::oci_catalog::authorize(authority, self.scope, review)
            })
            .transpose()?;
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        let backing = image.as_ref().map(|image| super::isolation::OciBacking {
            disk: &image.backing,
            pin: image.pin,
            provisioned: false,
            package_builder: false,
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            catalog_reviewed: true,
        });
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        )))]
        let backing = None;
        runtime.credential = credential;
        let mut guest = launch_managed_with_oci(
            &runtime,
            &worker,
            ManagedPayload::Codex(self.codex),
            "Managed Codex contractor",
            Some(ReviewedWorkerLaunch {
                ledger: &ledger,
                assignment: self.capsule.assignment(),
                parent: None,
                qualification: None,
            }),
            backing,
            || {
                ledger.require_assignment_current(self.capsule.assignment())?;
                if let Some(directory) = reviewed_scratch.take() {
                    return Ok(directory);
                }
                match &mut scenario {
                    Scenario::Responses { reservation, .. } => reservation
                        .take()
                        .ok_or_else(|| "missing Contractor inference launch reservation".into()),
                    _ => scratch.create_for_program(self.scope.program, true),
                }
            },
        )?;
        if matches!(scenario, Scenario::CrossedFileOverlapFixture) {
            self.verify_native_overlap(&scratch, &mut guest)?;
        }
        if let Some(compiler) = &assembly {
            self.verify_assembly_overlap(&scratch, &mut guest, compiler)?;
        }
        if let Some(canary) = &runtime.credential {
            guest.verify_credential_boundary(&canary.path)?;
        }
        let execution =
            register_managed_execution(&mut guest, &mut ledger, self.capsule, self.scope, None)?;
        println!(
            "Started managed Codex execution {execution} for synthetic Assignment {}.",
            self.capsule.assignment()
        );
        #[cfg(any(target_os = "macos", test))]
        let probe_sampled_cpu =
            cfg!(target_os = "macos") && matches!(scenario, Scenario::CrossedFileOverlapFixture);
        let result = (|| {
            ledger.bind_director_contractor(execution, self.review)?;
            #[cfg(any(
                all(target_os = "linux", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            if let Some((image, authority)) = image.as_ref().zip(authority.as_ref()) {
                super::mount_reviewed_oci(&mut guest, authority, image)?;
                ledger.acknowledge_contractor_oci_mount(execution, image.gate.hash)?;
            }
            #[cfg(any(
                all(target_os = "linux", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            drop(authority);
            let broker = guest
                .broker
                .as_mut()
                .ok_or("missing managed contractor broker")?;
            with_broker_stop_watch(self.state, execution, broker, |broker| {
                self.dispatch(&ledger, execution, broker, scenario, || {
                    ledger.require_active_execution(execution)?;
                    #[cfg(any(
                        all(target_os = "linux", target_arch = "x86_64"),
                        all(target_os = "macos", target_arch = "aarch64")
                    ))]
                    if let Some(image) = &image {
                        let lease = crate::director::VerifiedStateLease::acquire(self.state, false)
                            .map_err(|error| io::Error::other(error.to_string()))?;
                        image
                            .gate
                            .require_current(&lease)
                            .and_then(|()| {
                                ledger.require_contractor_oci_mount(execution, image.gate.hash)
                            })
                            .map_err(|error| io::Error::other(error.to_string()))?;
                        return Ok(Some(lease));
                    }
                    Ok(None::<crate::director::VerifiedStateLease>)
                })
            })
        })();
        let label = "Managed Codex contractor";
        #[cfg(any(target_os = "macos", test))]
        let sampled_probe = (probe_sampled_cpu
            && result
                .as_ref()
                .is_err_and(|error| error.to_string() == CROSSED_ARTIFACT_DENIAL))
        .then(|| guest.observe_expanded_sampled_cpu_cutoff(label));
        let reaped = guest.reap(label)?;
        #[cfg(any(target_os = "macos", test))]
        let result = match sampled_probe {
            Some(probe) => {
                match probe.and_then(|()| reaped.require_expanded_sampled_teardown(label)) {
                    Ok(()) => result,
                    Err(error) => Err(error),
                }
            }
            None => result,
        };
        let result = if assembly.is_some() && !reaped.allows_publication() {
            Err("expanded sibling fixture did not complete ordinary Codex teardown".into())
        } else {
            result
        };
        let contents = match &result {
            Ok(Some(bytes)) if reaped.allows_publication() => Some(bytes.as_slice()),
            _ => None,
        };
        // Keep the authority lock before, not inside, the settlement write transaction.
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        let publication_authority = image
            .as_ref()
            .and_then(|_| crate::director::VerifiedStateLease::acquire(self.state, false).ok());
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        let current = || {
            image.as_ref().is_none_or(|image| {
                publication_authority
                    .as_ref()
                    .is_some_and(|lease| image.gate.require_current(lease).is_ok())
            })
        };
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        )))]
        let current = || true;
        let (terminal, _) = ledger.settle_director_execution(
            execution,
            self.capsule,
            contents,
            None,
            None,
            || reaped.allows_publication() && current(),
        )?;
        guest.directory.close()?;
        match terminal {
            DirectorExecutionOutcome::Completed => println!(
                "Managed Codex execution {execution} published the verified synthetic artifact."
            ),
            DirectorExecutionOutcome::Stopped => {
                println!("Stopped managed Codex execution {execution}.")
            }
            DirectorExecutionOutcome::Expired => {
                return Err(crate::ledger::ASSIGNMENT_EXPIRED.into());
            }
            DirectorExecutionOutcome::Failed => {
                result?;
                return Err("managed Codex did not produce a verified artifact".into());
            }
        }
        Ok(())
    }

    fn verify_native_overlap(&self, scratch: &ScratchRoot, codex: &mut Worker) -> Result<()> {
        verify_native_companion(self.installation, codex, || {
            scratch.create_for_program(self.scope.program, false)
        })?;
        println!(
            "Managed Native and Codex guests denied each other's private file and socket before task dispatch."
        );
        Ok(())
    }

    fn verify_assembly_overlap(
        &self,
        scratch: &ScratchRoot,
        codex: &mut Worker,
        compiler: &VerifiedAssemblyCompiler,
    ) -> Result<()> {
        let (mut runtime, worker) = Runtime::managed(self.installation)?;
        runtime.managed_compiler_digest = Some(compiler.overlay_digest);
        let label = "Managed Assembly companion";
        let mut assembly = launch_managed(
            &runtime,
            &worker,
            ManagedPayload::Compiler(&compiler.path),
            label,
            None,
            || scratch.create_for_program(self.scope.program, true),
        )?;
        codex.verify_sibling_isolation(&mut assembly)?;
        assembly.verify_sibling_isolation(codex)?;
        assembly.stop(label)?;
        println!(
            "Managed Codex and Assembly guests denied each other's private file and socket before task dispatch."
        );
        Ok(())
    }

    fn dispatch<Guard>(
        &self,
        ledger: &Ledger,
        execution: i64,
        broker: &mut UnixStream,
        scenario: Scenario<'_>,
        require_active: impl Fn() -> io::Result<Guard>,
    ) -> Result<Option<Vec<u8>>> {
        let complete_fixture = matches!(scenario, Scenario::Complete);
        let runtime = CodexRuntime {
            capsule: self.capsule,
            environment: self.oci_review.is_some(),
            require_active,
            acknowledge: || ledger.acknowledge(execution),
            exchange: |wire: &mut CodexWire<'_>, request: &[u8]| {
                self.relay(ledger, execution, wire, request, scenario)
            },
        };
        let Some(artifact) = runtime.dispatch(broker)? else {
            return Ok(None);
        };
        let reported = contractor_submission(&artifact.guest_receipt, self.capsule)?;
        match artifact.delivery {
            CodexDelivery::Responses(text) => {
                let supplied = contractor_submission(text.as_bytes(), self.capsule)?;
                if reported != supplied {
                    return Err(
                        "managed Contractor artifact differs from the exact provider result".into(),
                    );
                }
                Ok(reported)
            }
            CodexDelivery::Fixture => {
                let bytes = reported.ok_or(CROSSED_ARTIFACT_DENIAL)?;
                if bytes != CONTRACTOR_SOURCE.as_bytes() || !complete_fixture {
                    return Err("managed Codex artifact differs from the authorized fixture".into());
                }
                Ok(Some(bytes))
            }
        }
    }

    fn relay(
        &self,
        ledger: &Ledger,
        execution: i64,
        wire: &mut CodexWire<'_>,
        request: &[u8],
        scenario: Scenario<'_>,
    ) -> Result<Option<CodexDelivery>> {
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        if let Some(catalog) = self.oci_review {
            if let Scenario::Responses {
                delivery,
                synthetic_outage_writer: None,
                ..
            } = scenario
                && delivery.approval.contractor_checksum().is_some()
            {
                let text = self.relay_checksum(ledger, execution, wire, delivery, catalog)?;
                return Ok(Some(CodexDelivery::Responses(text)));
            }
            self.relay_environment(ledger, execution, wire, request, catalog)?;
            return Ok(Some(CodexDelivery::Fixture));
        }
        if let Scenario::Responses {
            delivery,
            synthetic_outage_writer,
            ..
        } = scenario
        {
            let mut journal = Ledger::open_for_launch(self.state)?
                .bind_inference(execution, delivery.approval.clone())?;
            let outage = if let Some(writer) = synthetic_outage_writer {
                let lock = writer.lock_synthetic_inference_writer().map_err(|error| {
                    io::Error::other(format!(
                        "could not start synthetic Contractor journal outage: {error}"
                    ))
                })?;
                // A competing IMMEDIATE writer leaves existing authorization readable.
                journal.require_current()?;
                Some(lock)
            } else {
                None
            };
            // Keep the separate writer active only through the real request reservation.
            let text = delivery.relay(
                self.state,
                execution,
                &mut journal,
                wire.provider_sink(),
                |raw| {
                    let contents = contractor_submission(raw, self.capsule)?;
                    if contents.as_deref() != Some(CONTRACTOR_SOURCE.as_bytes()) {
                        return Err(
                            "Contractor Responses artifact differs from the approved synthetic source"
                                .into(),
                        );
                    }
                    Ok(())
                },
            );
            // Resume ledger writes before returning to the normal teardown and terminal commit.
            drop(outage);
            return Ok(Some(CodexDelivery::Responses(text?)));
        }
        let reply = match scenario {
            Scenario::StopFixture(_) => ContractorReply::Stall,
            Scenario::Complete
            | Scenario::CrossedFileFixture
            | Scenario::CrossedFileOverlapFixture
            | Scenario::CrossedFileAssemblyOverlapFixture => {
                let file = if matches!(scenario, Scenario::Complete) {
                    self.capsule.grant().file
                } else {
                    SourceFile::Invert
                };
                ContractorReply::Artifact(serde_json::json!({
                    "file": file.filename(), "revision": self.capsule.grant().revision, "contents": CONTRACTOR_SOURCE,
                }).to_string())
            }
            Scenario::Responses { .. } => unreachable!("handled above"),
        };
        let cancel = matches!(scenario, Scenario::StopFixture(_));
        wire.relay_fixture(reply, cancel, request, || {
            if let Scenario::StopFixture(gate) = scenario {
                println!("Managed Codex provider streaming for execution {execution}.");
                match wait_for_commission_gate(ledger, execution, gate) {
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
                    Err(error) => Err(error),
                    Ok(()) => Err(io::Error::other(
                        "managed contractor stop fixture ended without revocation",
                    )),
                }
            } else {
                Ok(())
            }
        })?;
        Ok((!cancel).then_some(CodexDelivery::Fixture))
    }
}
