//! Host transport for the reviewed synthetic repository compiler guest.
//!
//! This module supplies no approval authority or public entry point. The
//! Director ledger must implement the one-use launch and publication checks.

use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use area51::{
    protocol as p,
    repository_assembly::{
        MAX_CARGO_LOCK_BYTES, REPOSITORY_ASSEMBLY_CARGO_LOCK, REPOSITORY_ASSEMBLY_FAILED,
        REPOSITORY_ASSEMBLY_OBSERVED, REPOSITORY_ASSEMBLY_PASSED, REPOSITORY_ASSEMBLY_STAGED,
        RUN_REPOSITORY_ASSEMBLY, RepositoryAssembly, STAGE_REPOSITORY_ASSEMBLY,
    },
    repository_oracle::OracleObservation,
};
use sha2::{Digest, Sha256};

use super::{IO_TIMEOUT, ManagedPayload, Runtime, launch_managed};
use crate::{
    Result,
    conformance::{self, VerifiedNativeInstallation},
    director::VerifiedStateLease,
    package_release::ReleasePurpose,
    scratch::{AssemblyLeaseBinding, RunDirectory, ScratchRoot},
};

const LABEL: &str = "Managed Repository Assembly";
// Match the existing Assembly broker waiting period. The guest shares a
// 30-second compile/test deadline and the VMM retains its independent wall cap.
const TERMINAL_TIMEOUT: Duration = Duration::from_secs(45);
const TERMINAL_CHALLENGE: u8 = 52;

pub(crate) struct RepositoryAssemblyReview<'a> {
    pub(crate) state: &'a Path,
    pub(crate) director: [u8; 16],
    pub(crate) program: &'a str,
    pub(crate) plan: &'a RepositoryAssembly,
    pub(crate) plan_sha256: [u8; 32],
    pub(crate) package_manifest: [u8; 32],
    pub(crate) compiler_overlay: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SendBoundary {
    Stage,
    Run(VerifiedStagingReceipt),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedStagingReceipt {
    plan_sha256: [u8; 32],
}

impl VerifiedStagingReceipt {
    pub(crate) fn plan_sha256(self) -> [u8; 32] {
        self.plan_sha256
    }

    #[cfg(test)]
    pub(crate) fn synthetic_for_test(plan_sha256: [u8; 32]) -> Self {
        Self { plan_sha256 }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum RepositoryAssemblyOutcome {
    /// A guest-controlled ordinary test result, not an independent oracle.
    ReportedPass,
    ReportedFailure(Vec<u8>),
    OraclePass(OracleEvidence),
    OracleMismatch(OracleEvidence),
    OfflineCargoPass(Vec<u8>),
    Aborted,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct OracleEvidence {
    pub(crate) stdout_sha256: [u8; 32],
    pub(crate) stdout_len: u16,
    pub(crate) exit_code: Option<u8>,
    pub(crate) stderr_empty: bool,
}

pub(crate) trait RepositoryAssemblyAuthority {
    /// Atomically consume the exact durable review and record this scratch
    /// binding before returning a run. A retry must use a new approval.
    fn consume_and_reserve(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        scratch: &AssemblyLeaseBinding<'_>,
    ) -> Result<i64>;

    /// Call write under the current exact authorization transaction so a
    /// revocation or conflicting review cannot race disclosure or dispatch.
    fn send_current(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        run: i64,
        scratch: &AssemblyLeaseBinding<'_>,
        boundary: SendBoundary,
        write: impl FnOnce() -> Result<()>,
    ) -> Result<()>;

    /// Record a terminal outcome under the exact run and scratch binding. A
    /// guest result may be published only if current succeeds at commit time.
    fn settle(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        run: i64,
        scratch: &AssemblyLeaseBinding<'_>,
        outcome: &RepositoryAssemblyOutcome,
        current: impl FnOnce() -> bool,
    ) -> Result<bool>;
}

pub(crate) fn execute_reviewed(
    state: &Path,
    director: [u8; 16],
    program: &str,
    installation: &VerifiedNativeInstallation,
    plan: &RepositoryAssembly,
    authority: &mut impl RepositoryAssemblyAuthority,
) -> Result<i64> {
    if installation.purpose != ReleasePurpose::Synthetic {
        return Err("Repository Assembly requires a verified synthetic installation".into());
    }
    let state_path = {
        let current = VerifiedStateLease::acquire(state, false)?;
        if current.identity != director {
            return Err("Director identity changed before Repository Assembly review".into());
        }
        current.path
    };
    let compiler = conformance::verify_installed_assembly_compiler(installation)?;
    if plan.is_python_check() {
        require_python_overlay(&compiler.path)?;
    }
    let (mut runtime, worker) = Runtime::managed(installation)?;
    runtime.managed_compiler_digest = Some(compiler.overlay_digest);
    let review = RepositoryAssemblyReview {
        state: &state_path,
        director,
        program,
        plan,
        plan_sha256: Sha256::digest(plan.encode()?).into(),
        package_manifest: installation.manifest_digest,
        compiler_overlay: compiler.overlay_digest,
    };
    let scratch = ScratchRoot::open_checked(review.state, Some(director))?;
    let mut directory = scratch.create_for_program(program, true)?;
    let run = {
        let state = current_state(&review, installation, true)?;
        // Preserve the lease if a commit result is ambiguous or launch fails.
        directory.preserve_for_recovery();
        let scratch = current_binding(&directory, &review)?;
        state.require_current()?;
        authority.consume_and_reserve(&review, &scratch)?
    };
    if run <= 0 {
        return Err("Repository Assembly approval did not issue a valid run".into());
    }
    let mut guest = launch_managed(
        &runtime,
        &worker,
        ManagedPayload::Compiler(&compiler.path),
        LABEL,
        None,
        || Ok(directory),
    )?;
    let mut broker = guest.broker.take();
    let exchange = (|| {
        let broker = broker
            .as_mut()
            .ok_or("missing managed Repository Assembly broker")?;
        exchange_plan(broker, plan, |boundary, send| {
            let state = current_state(&review, installation, false)?;
            let scratch = current_binding(&guest.directory, &review)?;
            authority.send_current(&review, run, &scratch, boundary, || {
                state.require_current()?;
                installation.generation.require_current()?;
                current_binding(&guest.directory, &review)?;
                send()
            })
        })
    })();
    let reaped = guest.reap(LABEL)?;
    if let Some(broker) = broker {
        // Release the connection after ordinary host-initiated teardown.
        let _ = broker.shutdown(Shutdown::Both);
    }
    let exchange = exchange.and_then(|outcome| {
        reaped.require_ordinary_stop(LABEL)?;
        Ok(outcome)
    });
    let outcome = exchange
        .as_ref()
        .unwrap_or(&RepositoryAssemblyOutcome::Aborted);
    let released = {
        let state = current_state(&review, installation, true)?;
        let scratch = current_binding(&guest.directory, &review)?;
        let mut currency_checked = false;
        let released = authority.settle(&review, run, &scratch, outcome, || {
            currency_checked = reaped.allows_publication()
                && state.require_current().is_ok()
                && installation.generation.require_current().is_ok()
                && current_binding(&guest.directory, &review).is_ok();
            currency_checked
        })?;
        if released && !currency_checked {
            return Err(
                "Repository Assembly settlement lacked current publication authority".into(),
            );
        }
        released
    };
    guest.directory.close()?;
    let outcome = exchange?;
    if !released {
        return Err("Repository Assembly result lacks current publication authority".into());
    }
    match outcome {
        RepositoryAssemblyOutcome::ReportedPass
        | RepositoryAssemblyOutcome::OraclePass(_)
        | RepositoryAssemblyOutcome::OfflineCargoPass(_) => Ok(run),
        RepositoryAssemblyOutcome::OracleMismatch(_) => Err(format!(
            "Repository Assembly run {run} did not match the reviewed Oracle transcript"
        )
        .into()),
        RepositoryAssemblyOutcome::ReportedFailure(diagnostic) => {
            // This execution is Director-only. Never print or release raw guest
            // diagnostics from the broker or to an Assignment's model.
            Err(format!(
                "Repository Assembly run {run} guest failure: {:?}",
                String::from_utf8_lossy(&diagnostic)
            )
            .into())
        }
        RepositoryAssemblyOutcome::Aborted => {
            Err("Repository Assembly did not report a result".into())
        }
    }
}

pub(crate) fn require_python_overlay(compiler: &Path) -> Result<()> {
    let python = compiler.join("compiler/python");
    if !python.join("bin/python3.13").is_file() || !python.join("lib/python313.zip").is_file() {
        return Err(
            "the verified synthetic compiler package does not include Assembly Python".into(),
        );
    }
    Ok(())
}

fn current_state(
    review: &RepositoryAssemblyReview<'_>,
    installation: &VerifiedNativeInstallation,
    exclusive: bool,
) -> Result<VerifiedStateLease> {
    let current = VerifiedStateLease::acquire(review.state, exclusive)?;
    if current.identity != review.director || current.path != review.state {
        return Err("Director state changed before Repository Assembly operation".into());
    }
    installation.generation.require_current()?;
    Ok(current)
}

fn current_binding<'a>(
    directory: &'a RunDirectory,
    review: &RepositoryAssemblyReview<'_>,
) -> Result<AssemblyLeaseBinding<'a>> {
    directory.require_program_lease(review.state, review.director, review.program)?;
    directory.assembly_binding()
}

fn exchange_plan(
    broker: &mut UnixStream,
    plan: &RepositoryAssembly,
    mut authorize: impl FnMut(SendBoundary, &mut dyn FnMut() -> Result<()>) -> Result<()>,
) -> Result<RepositoryAssemblyOutcome> {
    broker.set_read_timeout(Some(IO_TIMEOUT))?;
    broker.set_write_timeout(Some(IO_TIMEOUT))?;
    send_approved(&mut authorize, SendBoundary::Stage, || {
        broker.write_all(&[STAGE_REPOSITORY_ASSEMBLY])?;
        plan.write(broker)?;
        Ok(())
    })?;
    p::expect(broker, REPOSITORY_ASSEMBLY_STAGED)?;
    plan.verify_receipt(broker)?;

    let receipt = VerifiedStagingReceipt {
        plan_sha256: Sha256::digest(plan.encode()?).into(),
    };
    send_approved(&mut authorize, SendBoundary::Run(receipt), || {
        broker.write_all(&[RUN_REPOSITORY_ASSEMBLY])?;
        Ok(())
    })?;
    broker.set_read_timeout(Some(TERMINAL_TIMEOUT))?;
    let outcome = match p::read(broker)? {
        [REPOSITORY_ASSEMBLY_PASSED]
            if plan.oracle_case().is_none() && plan.offline_cargo_pins().is_none() =>
        {
            RepositoryAssemblyOutcome::ReportedPass
        }
        [REPOSITORY_ASSEMBLY_CARGO_LOCK] => {
            let pins = plan.offline_cargo_pins().ok_or_else(invalid_terminal)?;
            let len = u32::from_be_bytes(p::read(broker)?) as usize;
            if !(1..=MAX_CARGO_LOCK_BYTES).contains(&len) {
                return Err(invalid_terminal().into());
            }
            let mut lock = vec![0; len];
            broker.read_exact(&mut lock)?;
            if <[u8; 32]>::from(Sha256::digest(&lock)) != pins.expected_lock_sha256 {
                return Err(invalid_terminal().into());
            }
            RepositoryAssemblyOutcome::OfflineCargoPass(lock)
        }
        [REPOSITORY_ASSEMBLY_OBSERVED] => {
            let Some(case) = plan.oracle_case() else {
                return Err(invalid_terminal().into());
            };
            let observed = OracleObservation::read(broker)?;
            let evidence = OracleEvidence {
                stdout_sha256: Sha256::digest(observed.stdout()).into(),
                stdout_len: observed.stdout().len().try_into()?,
                exit_code: observed.exit_code(),
                stderr_empty: observed.stderr_empty(),
            };
            if case.verify_observation(&observed).is_ok() {
                RepositoryAssemblyOutcome::OraclePass(evidence)
            } else {
                RepositoryAssemblyOutcome::OracleMismatch(evidence)
            }
        }
        [REPOSITORY_ASSEMBLY_FAILED] => {
            RepositoryAssemblyOutcome::ReportedFailure(p::read_bounded_bytes(broker)?)
        }
        _ => return Err(invalid_terminal().into()),
    };
    broker.set_read_timeout(Some(IO_TIMEOUT))?;
    p::echo(broker, TERMINAL_CHALLENGE)?;
    Ok(outcome)
}

fn invalid_terminal() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected Repository Assembly terminal frame for reviewed recipe",
    )
}

fn send_approved(
    authorize: &mut impl FnMut(SendBoundary, &mut dyn FnMut() -> Result<()>) -> Result<()>,
    boundary: SendBoundary,
    send: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut send = Some(send);
    let mut completed = false;
    authorize(boundary, &mut || {
        send.take()
            .ok_or("Repository Assembly send already attempted")?()?;
        completed = true;
        Ok(())
    })?;
    if !completed {
        return Err("Repository Assembly authority did not complete the approved send".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::repository_capsule::RepositoryPath;
    use std::{io::Read, thread};

    fn plan(source: &[u8]) -> io::Result<RepositoryAssembly> {
        let path = RepositoryPath::new("src/main.rs")?;
        RepositoryAssembly::new(path.clone(), vec![(path, source.to_vec())])
    }

    #[test]
    fn repository_assembly_host_requires_exact_receipt_and_current_run_authority() -> Result<()> {
        for cross in [false, true] {
            let approved = plan(b"fn main() {}")?;
            let (mut host, mut guest) = UnixStream::pair()?;
            let peer = thread::spawn(move || -> io::Result<()> {
                p::expect(&mut guest, STAGE_REPOSITORY_ASSEMBLY)?;
                let received = RepositoryAssembly::read(&mut guest)?;
                guest.write_all(&[REPOSITORY_ASSEMBLY_STAGED])?;
                if cross {
                    // Queue the tiny, complete forged frame before the host
                    // rejects its first differing field and closes the stream.
                    guest.write_all(&plan(b"fn main() { }")?.encode()?)?;
                } else {
                    received.write(&mut guest)?;
                }
                assert_eq!(guest.read(&mut [0])?, 0);
                Ok(())
            });
            let mut attempts = Vec::new();
            let result = exchange_plan(&mut host, &approved, |boundary, send| {
                attempts.push(boundary);
                if matches!(boundary, SendBoundary::Run(_)) {
                    return Err("run approval revoked after staging".into());
                }
                send()
            });
            assert!(result.is_err());
            if cross {
                assert_eq!(attempts, [SendBoundary::Stage]);
            } else {
                let digest: [u8; 32] = Sha256::digest(approved.encode()?).into();
                assert_eq!(
                    attempts,
                    [
                        SendBoundary::Stage,
                        SendBoundary::Run(VerifiedStagingReceipt {
                            plan_sha256: digest,
                        })
                    ],
                );
            }
            host.shutdown(Shutdown::Both)?;
            peer.join().unwrap()?;
        }
        Ok(())
    }

    #[test]
    fn repository_assembly_host_accepts_only_bounded_confirmed_terminal_frames() -> Result<()> {
        const INVALID: u8 = u8::MAX;
        for (code, malformed) in [
            (REPOSITORY_ASSEMBLY_PASSED, false),
            (REPOSITORY_ASSEMBLY_FAILED, false),
            (INVALID, false),
            (REPOSITORY_ASSEMBLY_FAILED, true),
            (REPOSITORY_ASSEMBLY_PASSED, true),
        ] {
            let approved = plan(b"fn main() {}")?;
            let (mut host, mut guest) = UnixStream::pair()?;
            let peer = thread::spawn(move || -> io::Result<()> {
                p::expect(&mut guest, STAGE_REPOSITORY_ASSEMBLY)?;
                let received = RepositoryAssembly::read(&mut guest)?;
                guest.write_all(&[REPOSITORY_ASSEMBLY_STAGED])?;
                received.write(&mut guest)?;
                p::expect(&mut guest, RUN_REPOSITORY_ASSEMBLY)?;
                guest.write_all(&[code])?;
                if code == REPOSITORY_ASSEMBLY_FAILED {
                    if malformed {
                        guest.write_all(&[0, 2, b'x'])?;
                        return Ok(());
                    }
                    p::write_bounded_bytes(&mut guest, b"synthetic test diagnostic")?;
                }
                if code != INVALID {
                    p::expect(&mut guest, p::ECHO)?;
                    let [nonce] = p::read(&mut guest)?;
                    guest.write_all(&[p::REPLY, nonce.wrapping_add(u8::from(malformed))])?;
                }
                Ok(())
            });
            let result = exchange_plan(&mut host, &approved, |_, send| send());
            if malformed {
                assert!(result.is_err());
                peer.join().unwrap()?;
                continue;
            }
            match code {
                REPOSITORY_ASSEMBLY_PASSED => {
                    assert_eq!(result?, RepositoryAssemblyOutcome::ReportedPass)
                }
                REPOSITORY_ASSEMBLY_FAILED => assert_eq!(
                    result?,
                    RepositoryAssemblyOutcome::ReportedFailure(
                        b"synthetic test diagnostic".to_vec()
                    ),
                ),
                _ => assert!(result.is_err()),
            }
            peer.join().unwrap()?;
        }
        Ok(())
    }

    #[test]
    fn repository_assembly_host_only_verifies_exact_oracle_observations() -> Result<()> {
        use area51::repository_oracle::OracleCase;

        let path = RepositoryPath::new("src/main.rs")?;
        let stdout = b"synthetic expected\n";
        let digest: [u8; 32] = Sha256::digest(stdout).into();
        let case = OracleCase::new(vec![], b"reviewed input".to_vec(), stdout.len(), digest, 7)?;
        let approved = RepositoryAssembly::new_oracle(
            path.clone(),
            vec![(path, b"fn main() {}".to_vec())],
            case,
        )?;
        for observation in [
            Some(OracleObservation::new(Some(7), stdout.to_vec(), true)?),
            Some(OracleObservation::new(Some(8), stdout.to_vec(), true)?),
            Some(OracleObservation::new(None, stdout.to_vec(), true)?),
            Some(OracleObservation::new(Some(7), stdout.to_vec(), false)?),
            Some(OracleObservation::new(
                Some(7),
                b"synthetic observed\n".to_vec(),
                true,
            )?),
            Some(OracleObservation::new(Some(7), vec![], true)?),
            None,
        ] {
            let expected = observation.as_ref().map(|observed| {
                let evidence = OracleEvidence {
                    stdout_sha256: Sha256::digest(observed.stdout()).into(),
                    stdout_len: observed.stdout().len() as u16,
                    exit_code: observed.exit_code(),
                    stderr_empty: observed.stderr_empty(),
                };
                if observed.exit_code() == Some(7)
                    && observed.stderr_empty()
                    && observed.stdout() == stdout
                {
                    RepositoryAssemblyOutcome::OraclePass(evidence)
                } else {
                    RepositoryAssemblyOutcome::OracleMismatch(evidence)
                }
            });
            let (mut host, mut guest) = UnixStream::pair()?;
            let guest = thread::spawn(move || -> io::Result<()> {
                p::expect(&mut guest, STAGE_REPOSITORY_ASSEMBLY)?;
                let receipt = RepositoryAssembly::read(&mut guest)?;
                guest.write_all(&[REPOSITORY_ASSEMBLY_STAGED])?;
                receipt.write(&mut guest)?;
                p::expect(&mut guest, RUN_REPOSITORY_ASSEMBLY)?;
                if let Some(observation) = observation {
                    guest.write_all(&[REPOSITORY_ASSEMBLY_OBSERVED])?;
                    observation.write(&mut guest)?;
                    p::expect(&mut guest, p::ECHO)?;
                    let [challenge] = p::read(&mut guest)?;
                    guest.write_all(&[p::REPLY, challenge])?;
                } else {
                    // A passing checkout-controlled test suite is not an Oracle observation.
                    guest.write_all(&[REPOSITORY_ASSEMBLY_PASSED])?;
                }
                Ok(())
            });
            let actual = exchange_plan(&mut host, &approved, |_, send| send());
            if let Some(expected) = expected {
                assert_eq!(actual?, expected);
            } else {
                assert!(actual.is_err());
            }
            guest.join().unwrap()?;
        }
        Ok(())
    }

    #[test]
    fn repository_assembly_host_does_not_stage_without_an_authorized_write() -> Result<()> {
        let approved = plan(b"fn main() {}")?;
        let (mut host, mut guest) = UnixStream::pair()?;
        let result = exchange_plan(&mut host, &approved, |boundary, _| {
            assert_eq!(boundary, SendBoundary::Stage);
            Ok(())
        });
        assert!(result.is_err());
        host.shutdown(Shutdown::Both)?;
        assert_eq!(guest.read(&mut [0])?, 0);
        Ok(())
    }
}
