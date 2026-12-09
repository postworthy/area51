//! Signed-out Claude Code on the same reviewed Hangar and environment ledger.
//! No account, callback socket, writable account volume, or provider is opened.

use std::{io::Write as _, path::Path, time::Duration};

use area51::{
    capsule::TaskCapsule,
    hangar_environment::{Requester, Scope as ToolScope},
    protocol::{self as p, *},
};

use crate::{
    Result,
    conformance::VerifiedNativeInstallation,
    contractor_import::ClaudeSource,
    director::VerifiedStateLease,
    ledger::{DirectorExecutionOutcome, Ledger, Scope},
    oci_catalog,
    scratch::ScratchRoot,
};

use super::{
    ManagedPayload, ReviewedWorkerLaunch, Runtime, contractor_environment, isolation::OciBacking,
    launch_managed_with_oci, mount_reviewed_oci, register_managed_execution,
    repository_environment::ToolActivation, with_broker_stop_watch,
};

pub(crate) struct Launch<'a> {
    pub(crate) state: &'a Path,
    pub(crate) director: [u8; 16],
    pub(crate) installation: &'a VerifiedNativeInstallation,
    pub(crate) source: &'a ClaudeSource,
    pub(crate) scope: Scope<&'a str>,
    pub(crate) capsule: &'a TaskCapsule,
    pub(crate) review: [u8; 32],
    pub(crate) catalog: [u8; 32],
}

impl Launch<'_> {
    pub(crate) fn run(self, mut ledger: Ledger) -> Result<()> {
        let assignment = self.capsule.assignment();
        let label = "Signed-out Claude OCI Contractor";
        let scratch = ScratchRoot::open_checked(self.state, Some(self.director))?;
        let directory = scratch.create_for_program(self.scope.program, true)?;
        let (runtime, worker) = Runtime::managed(self.installation)?;
        let authority = VerifiedStateLease::acquire(self.state, false)?;
        if authority.identity != self.director {
            return Err("Claude OCI approval crossed Director state".into());
        }
        ledger.require_contractor_oci(assignment, &self.review, self.catalog)?;
        let image = oci_catalog::authorize(&authority, self.scope, self.catalog)?;
        let mut guest = launch_managed_with_oci(
            &runtime,
            &worker,
            ManagedPayload::ClaudeOciFixture(self.source),
            label,
            Some(ReviewedWorkerLaunch {
                ledger: &ledger,
                assignment,
                parent: None,
                qualification: None,
            }),
            Some(OciBacking {
                disk: &image.backing,
                pin: image.pin,
                provisioned: false,
                package_builder: false,
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                catalog_reviewed: true,
            }),
            || Ok(directory),
        )?;
        let execution =
            register_managed_execution(&mut guest, &mut ledger, self.capsule, self.scope, None)?;
        println!(
            "Started signed-out Claude OCI execution {execution} for synthetic Assignment {assignment}."
        );
        let result = (|| {
            ledger.bind_director_contractor(execution, &self.review)?;
            mount_reviewed_oci(&mut guest, &authority, &image)?;
            ledger.acknowledge_contractor_oci_mount(execution, self.catalog)?;
            drop(authority);
            let broker = guest.broker.as_mut().ok_or("missing Claude OCI broker")?;
            with_broker_stop_watch(self.state, execution, broker, |broker| {
                broker.set_read_timeout(Some(Duration::from_secs(20)))?;
                broker.write_all(&[CLAUDE_OCI_FIXTURE])?;
                p::expect(broker, REPLY)?;
                {
                    let authority = VerifiedStateLease::acquire(self.state, false)?;
                    image.gate.require_current(&authority)?;
                    ledger.require_contractor_oci_mount(execution, self.catalog)?;
                    self.capsule.write(broker)?;
                    p::expect(broker, REPLY)?;
                    ledger.acknowledge(execution)?;
                }
                let opcode = p::read::<1>(broker)?[0];
                if opcode == CONTRACTOR_FAILED {
                    return Err(fixture_error(p::read::<1>(broker)?[0]));
                }
                if opcode != CONTRACTOR_ENVIRONMENT_REQUEST {
                    return Err("Claude did not request the reviewed OCI tool".into());
                }
                let request = contractor_environment::read_request_body(broker)?;
                if request.reason() != CONTRACTOR_ENVIRONMENT_REASON {
                    return Err(
                        "Claude OCI tool request differs from the fixed reviewed request".into(),
                    );
                }
                let authority = VerifiedStateLease::acquire(self.state, false)?;
                image.gate.require_current(&authority)?;
                ledger.require_contractor_oci_mount(execution, self.catalog)?;
                let result = contractor_environment::activate(
                    broker,
                    &authority,
                    &image,
                    ToolActivation {
                        scope: ToolScope {
                            assignment,
                            director: self.director,
                            execution: execution.try_into()?,
                            requester: Requester::Worker,
                        },
                        policy: self.review,
                        expires_at: None,
                    },
                    &request,
                )?;
                ledger.require_contractor_oci_mount(execution, self.catalog)?;
                let tool = result.release_to_fixture(&authority, broker)?;
                drop(authority);
                broker.set_read_timeout(Some(Duration::from_secs(10)))?;
                match p::read::<1>(broker)?[0] {
                    REPLY => (),
                    CONTRACTOR_FAILED => return Err(fixture_error(p::read::<1>(broker)?[0])),
                    _ => return Err("unexpected Claude OCI continuation".into()),
                }
                let bytes = p::read_bounded_bytes(broker)?;
                if bytes != area51::claude_live_smoke::EXPECTED.as_bytes() {
                    return Err("Claude OCI proposal did not match the exact inert fixture".into());
                }
                let gate = tool.authorize_use(self.state)?;
                ledger.require_contractor_oci_mount(execution, self.catalog)?;
                drop(gate);
                println!(
                    "Execution {execution} requested and used the reviewed checksum in the same Claude turn."
                );
                Ok(bytes)
            })
        })();
        let reaped = guest.reap(label)?;
        let publication = VerifiedStateLease::acquire(self.state, false).ok();
        let (outcome, _) = ledger.settle_director_execution(
            execution,
            self.capsule,
            result.as_deref().ok(),
            None,
            None,
            || {
                reaped.allows_publication()
                    && publication
                        .as_ref()
                        .is_some_and(|authority| image.gate.require_current(authority).is_ok())
            },
        )?;
        guest.directory.close()?;
        match outcome {
            DirectorExecutionOutcome::Completed => {
                println!(
                    "Signed-out Claude OCI execution {execution} published the verified synthetic artifact."
                );
                Ok(())
            }
            DirectorExecutionOutcome::Stopped => {
                println!("Stopped signed-out Claude OCI execution {execution}.");
                Ok(())
            }
            DirectorExecutionOutcome::Expired => Err(crate::ledger::ASSIGNMENT_EXPIRED.into()),
            DirectorExecutionOutcome::Failed => {
                result?;
                Err("signed-out Claude OCI fixture did not produce a verified artifact".into())
            }
        }
    }
}

fn fixture_error(stage: u8) -> Box<dyn std::error::Error> {
    format!("signed-out Claude OCI fixture failed at stage {stage}").into()
}
