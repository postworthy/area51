use std::{
    io::{self, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

use area51::{
    agent_runtime::AgentRuntime,
    capsule::TaskCapsule,
    protocol::{self, CONTRACTOR_ARTIFACT_RUN, CONTRACTOR_COMPLETED, CONTRACTOR_ENVIRONMENT_RUN},
};

use crate::{
    Result,
    responses::{ContractorReply, contractor_request_matches},
};

use super::super::dispatch_contractor_with_stop;

pub(super) struct CodexRuntime<'a, Gate, Acknowledge, Exchange> {
    pub(super) capsule: &'a TaskCapsule,
    pub(super) environment: bool,
    pub(super) require_active: Gate,
    pub(super) acknowledge: Acknowledge,
    pub(super) exchange: Exchange,
}

pub(super) struct CodexArtifact<Delivery> {
    pub(super) guest_receipt: Vec<u8>,
    pub(super) delivery: Delivery,
}

impl<Gate, Acknowledge, Exchange, Delivery, Guard> AgentRuntime<UnixStream>
    for CodexRuntime<'_, Gate, Acknowledge, Exchange>
where
    Gate: Fn() -> io::Result<Guard>,
    Acknowledge: FnOnce() -> io::Result<()>,
    Exchange: FnOnce(&mut CodexWire<'_>, &[u8]) -> Result<Option<Delivery>>,
{
    type Output = Option<CodexArtifact<Delivery>>;
    type Error = Box<dyn std::error::Error>;

    fn dispatch(self, broker: &mut UnixStream) -> Result<Self::Output> {
        let guard = (self.require_active)()?;
        let mut wire = CodexWire::send_capsule(broker, self.capsule, self.environment)?;
        drop(guard);
        wire.require_capsule(self.capsule)?;
        (self.acknowledge)()?;
        let request = protocol::contractor_request(Some(self.capsule));
        wire.require_request(&request)?;
        drop((self.require_active)()?);
        let Some(delivery) = (self.exchange)(&mut wire, &request)? else {
            return Ok(None);
        };
        Ok(Some(CodexArtifact {
            guest_receipt: wire.receive_artifact()?,
            delivery,
        }))
    }
}

/// Codex messages carried on a broker stream established by the isolation backend.
pub(super) struct CodexWire<'a>(&'a mut UnixStream);

impl<'a> CodexWire<'a> {
    fn send_capsule(
        stream: &'a mut UnixStream,
        capsule: &TaskCapsule,
        environment: bool,
    ) -> Result<Self> {
        stream.set_read_timeout(Some(Duration::from_secs(25)))?;
        stream.write_all(&[if environment {
            CONTRACTOR_ENVIRONMENT_RUN
        } else {
            CONTRACTOR_ARTIFACT_RUN
        }])?;
        capsule.write(stream)?;
        Ok(Self(stream))
    }

    fn require_capsule(&mut self, capsule: &TaskCapsule) -> Result<()> {
        if TaskCapsule::read(self.0)? != *capsule {
            return Err("managed Codex did not acknowledge the exact capsule".into());
        }
        Ok(())
    }

    fn require_request(&mut self, expected: &[u8]) -> Result<()> {
        if !contractor_request_matches(self.0, expected)? {
            return Err("managed Codex inference differs from the reviewed request".into());
        }
        Ok(())
    }

    pub(super) fn provider_sink(&mut self) -> &mut impl Write {
        self.0
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    pub(super) fn environment_channel(&mut self) -> &mut UnixStream {
        self.0
    }

    pub(super) fn relay_fixture(
        &mut self,
        reply: ContractorReply,
        cancel: bool,
        request: &[u8],
        on_cancel: impl FnOnce() -> io::Result<()>,
    ) -> Result<()> {
        dispatch_contractor_with_stop(self.0, reply, cancel, request, on_cancel)
    }

    fn receive_artifact(self) -> io::Result<Vec<u8>> {
        protocol::expect(self.0, CONTRACTOR_COMPLETED)?;
        protocol::read_bounded_bytes(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ledger::Ledger,
        poc::{contractor_capsule, with_broker_stop_watch},
    };
    use area51::{agent::MAX_ARTIFACT_BYTES, protocol::CONTRACTOR_INFER};
    use std::{
        cell::{Cell, RefCell},
        io::Read,
        net::Shutdown,
        path::Path,
        thread,
    };

    fn managed_execution(state: &Path, capsule: &TaskCapsule) -> Result<(Ledger, i64)> {
        use crate::ledger::{AssignmentGrants, Scope};

        let mut ledger = Ledger::create_or_open(state)?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Contractor",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.approve_director_assignment(
            capsule,
            scope,
            &[1; 32],
            AssignmentGrants::default(),
        )?;
        let execution =
            ledger.begin_director_execution(capsule, scope, 100, "a51-stopwire", None)?;
        Ok((ledger, execution))
    }

    #[test]
    fn director_stop_interrupts_a_partial_capsule_receipt() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = fixture.path().join("state");
        let capsule = contractor_capsule()?;
        let (mut ledger, execution) = managed_execution(&state, &capsule)?;
        let mut director = Ledger::open_for_launch(&state)?;
        let (mut broker, mut guest) = UnixStream::pair()?;
        guest.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut receipt = Vec::new();
        capsule.write(&mut receipt)?;
        thread::scope(|scope| -> Result<()> {
            let sent_capsule = &capsule;
            let guest = thread::Builder::new().spawn_scoped(scope, move || -> io::Result<()> {
                protocol::expect(&mut guest, CONTRACTOR_ARTIFACT_RUN)?;
                assert_eq!(TaskCapsule::read(&mut guest)?, *sent_capsule);
                guest.write_all(&receipt[..1])?;
                director
                    .request_director_stop(execution)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                // Keep the partial sender open. Only shutdown of the broker should return EOF.
                assert_eq!(guest.read(&mut [0])?, 0);
                Ok(())
            })?;
            let result = with_broker_stop_watch(&state, execution, &mut broker, |broker| {
                CodexRuntime {
                    capsule: &capsule,
                    environment: false,
                    require_active: || ledger.require_active_execution(execution),
                    acknowledge: || panic!("partial receipt must not be acknowledged"),
                    exchange: |_: &mut CodexWire<'_>, _: &[u8]| -> Result<Option<()>> {
                        panic!("partial receipt must not reach inference")
                    },
                }
                .dispatch(broker)
            });
            guest
                .join()
                .map_err(|_| "synthetic Contractor peer panicked")??;
            let error = result
                .err()
                .ok_or("revoked wire unexpectedly returned a receipt")?;
            let error = error
                .downcast_ref::<io::Error>()
                .ok_or("expected authorization error")?;
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "execution authority is inactive");
            Ok(())
        })?;
        assert!(!ledger.director_execution(execution)?.acknowledged);
        let (outcome, _) = ledger.finish_director_execution(execution, &capsule, None, None)?;
        assert!(outcome == crate::ledger::DirectorExecutionOutcome::Stopped);
        assert!(ledger.artifacts()?.is_empty());
        Ok(())
    }

    #[test]
    fn broker_watch_preserves_an_outage_error_and_leaves_completed_wire_open() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let state = fixture.path().join("state");
        let capsule = contractor_capsule()?;
        let (ledger, execution) = managed_execution(&state, &capsule)?;
        let (mut broker, mut guest) = UnixStream::pair()?;
        guest.set_read_timeout(Some(Duration::from_secs(2)))?;
        let request = protocol::contractor_request(Some(&capsule));
        capsule.write(&mut guest)?;
        guest.write_all(&[CONTRACTOR_INFER])?;
        protocol::write_bounded_bytes(&mut guest, &request)?;
        guest.write_all(&[CONTRACTOR_COMPLETED])?;
        protocol::write_bounded_bytes(&mut guest, b"exact artifact")?;

        let contender = rusqlite::Connection::open(state.join("disclosures.sqlite3"))?;
        contender.busy_timeout(Duration::ZERO)?;
        let lock = ledger.lock_synthetic_inference_writer()?;
        let outage = with_broker_stop_watch(&state, execution, &mut broker, |_| -> Result<()> {
            contender.execute_batch("BEGIN IMMEDIATE")?;
            Err("reservation unexpectedly found an available writer".into())
        });
        let error = outage.err().ok_or("expected a reservation outage")?;
        assert_eq!(
            error
                .downcast_ref::<rusqlite::Error>()
                .and_then(|error| error.sqlite_error_code()),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        drop(lock);

        let artifact = with_broker_stop_watch(&state, execution, &mut broker, |broker| {
            CodexRuntime {
                capsule: &capsule,
                environment: false,
                require_active: || ledger.require_active_execution(execution),
                acknowledge: || ledger.acknowledge(execution),
                exchange: |_: &mut CodexWire<'_>, _: &[u8]| Ok(Some(())),
            }
            .dispatch(broker)
        })?
        .ok_or("missing completed receipt")?;
        assert_eq!(artifact.guest_receipt, b"exact artifact");
        protocol::expect(&mut guest, CONTRACTOR_ARTIFACT_RUN)?;
        assert_eq!(TaskCapsule::read(&mut guest)?, capsule);
        broker.write_all(&[42])?;
        assert_eq!(protocol::read::<1>(&mut guest)?, [42]);
        assert!(ledger.director_execution(execution)?.acknowledged);
        Ok(())
    }

    #[test]
    fn requires_exact_capsule_and_provider_request() -> Result<()> {
        let capsule = contractor_capsule()?;
        let changed = TaskCapsule::new(capsule.assignment(), capsule.grant(), "Other brief")?;
        let (mut broker, mut worker) = UnixStream::pair()?;
        changed.write(&mut worker)?;
        let acknowledged = Cell::new(false);
        let dispatch = |broker: &mut UnixStream| {
            CodexRuntime {
                capsule: &capsule,
                environment: false,
                require_active: || Ok(()),
                acknowledge: || {
                    acknowledged.set(true);
                    Ok(())
                },
                exchange: |_: &mut CodexWire<'_>, _: &[u8]| -> Result<Option<()>> {
                    panic!("unverified Codex request reached inference")
                },
            }
            .dispatch(broker)
        };
        let error = dispatch(&mut broker).err().unwrap();
        assert!(!acknowledged.get());
        assert_eq!(
            error.to_string(),
            "managed Codex did not acknowledge the exact capsule"
        );

        let (mut broker, mut worker) = UnixStream::pair()?;
        capsule.write(&mut worker)?;
        worker.write_all(&[CONTRACTOR_INFER])?;
        protocol::write_bounded_bytes(&mut worker, &protocol::contractor_request(Some(&changed)))?;
        let error = dispatch(&mut broker).err().unwrap();
        protocol::expect(&mut worker, CONTRACTOR_ARTIFACT_RUN)?;
        assert_eq!(TaskCapsule::read(&mut worker)?, capsule);
        assert!(acknowledged.get());
        assert_eq!(
            error.to_string(),
            "managed Codex inference differs from the reviewed request"
        );
        Ok(())
    }

    #[test]
    fn dispatch_preserves_the_verified_receipt_and_checks_revocation_before_provider() -> Result<()>
    {
        let capsule = contractor_capsule()?;
        let request = protocol::contractor_request(Some(&capsule));
        for (revoked, cancelled) in [(false, false), (false, true), (true, false)] {
            let (mut broker, mut worker) = UnixStream::pair()?;
            capsule.write(&mut worker)?;
            worker.write_all(&[CONTRACTOR_INFER])?;
            protocol::write_bounded_bytes(&mut worker, &request)?;
            if !revoked && !cancelled {
                worker.write_all(&[CONTRACTOR_COMPLETED])?;
                protocol::write_bounded_bytes(&mut worker, b"guest receipt")?;
            }
            worker.shutdown(Shutdown::Write)?;
            let events = RefCell::new(Vec::new());
            let runtime = CodexRuntime {
                capsule: &capsule,
                environment: false,
                require_active: || {
                    let mut observed = events.borrow_mut();
                    if observed.is_empty() {
                        observed.push("before capsule");
                        return Ok(());
                    }
                    assert_eq!(*observed, ["before capsule", "acknowledged"]);
                    observed.push("after request");
                    if revoked {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    Ok(())
                },
                acknowledge: || {
                    assert_eq!(*events.borrow(), ["before capsule"]);
                    events.borrow_mut().push("acknowledged");
                    Ok(())
                },
                exchange: |_: &mut CodexWire<'_>, selected: &[u8]| {
                    assert!(!revoked);
                    assert_eq!(selected, request);
                    events.borrow_mut().push("provider");
                    Ok((!cancelled).then_some(73_u32))
                },
            };
            let outcome = runtime.dispatch(&mut broker);
            if revoked {
                assert_eq!(
                    outcome
                        .err()
                        .unwrap()
                        .downcast_ref::<io::Error>()
                        .unwrap()
                        .kind(),
                    io::ErrorKind::PermissionDenied,
                );
                assert_eq!(
                    *events.borrow(),
                    ["before capsule", "acknowledged", "after request"]
                );
            } else {
                assert_eq!(
                    *events.borrow(),
                    [
                        "before capsule",
                        "acknowledged",
                        "after request",
                        "provider"
                    ]
                );
                if cancelled {
                    assert!(outcome?.is_none());
                } else {
                    let artifact = outcome?.ok_or("missing receipt")?;
                    assert_eq!(artifact.guest_receipt, b"guest receipt");
                    assert_eq!(artifact.delivery, 73_u32);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn accepts_exact_artifact_bytes_and_rejects_an_oversized_header() -> Result<()> {
        let capsule = contractor_capsule()?;
        let request = protocol::contractor_request(Some(&capsule));
        let (mut broker, mut worker) = UnixStream::pair()?;
        capsule.write(&mut worker)?;
        worker.write_all(&[CONTRACTOR_INFER])?;
        protocol::write_bounded_bytes(&mut worker, &request)?;
        worker.write_all(&[CONTRACTOR_COMPLETED])?;
        protocol::write_bounded_bytes(&mut worker, b"exact artifact")?;
        let mut wire = CodexWire::send_capsule(&mut broker, &capsule, false)?;
        wire.require_capsule(&capsule)?;
        wire.require_request(&request)?;
        assert_eq!(wire.receive_artifact()?, b"exact artifact");

        let (mut broker, mut worker) = UnixStream::pair()?;
        capsule.write(&mut worker)?;
        worker.write_all(&[CONTRACTOR_COMPLETED])?;
        let size = u16::try_from(MAX_ARTIFACT_BYTES + 1)?;
        worker.write_all(&size.to_be_bytes())?;
        worker.shutdown(Shutdown::Write)?;
        let mut wire = CodexWire::send_capsule(&mut broker, &capsule, false)?;
        wire.require_capsule(&capsule)?;
        assert_eq!(
            wire.receive_artifact().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        Ok(())
    }
}
