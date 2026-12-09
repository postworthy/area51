//! Managed worker startup and authentication for the installed libkrun backend.

use std::{
    net::{Ipv4Addr, TcpListener, UdpSocket},
    path::Path,
};

use super::{Runtime, Worker, WorkerFiles, WorkerTiming};
use crate::{Result, scratch::RunDirectory};

pub(super) enum ManagedPayload<'a> {
    Plain,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    OciAppleFixture(&'a std::fs::File),
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    OciAppleProvisioner(&'a std::fs::File),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    OciProbe(
        &'a std::fs::File,
        crate::krun::OciDiskPin,
        Option<super::OciLaunchGate<'a>>,
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    OciPackageBuilder(
        &'a std::fs::File,
        crate::krun::OciDiskPin,
        crate::oci_catalog::LaunchGate<'a>,
    ),
    ReviewedRepository(u32),
    Compiler(&'a Path),
    Codex(&'a crate::contractor_import::CodexSource),
    ImportedClaude(&'a crate::contractor_import::ClaudeSource),
    ClaudeOciFixture(&'a crate::contractor_import::ClaudeSource),
    ImportedClaudeLoginFixture(
        &'a crate::contractor_import::ClaudeSource,
        Option<&'a std::fs::File>,
    ),
    AttendedClaudeLogin(
        &'a crate::contractor_import::ClaudeSource,
        &'a std::fs::File,
        &'a std::os::unix::net::UnixStream,
        Option<&'a std::fs::File>,
        &'a str,
    ),
    #[cfg(target_os = "linux")]
    ClaudeRelay(crate::krun::ClaudePreflightFiles<'a>),
    #[cfg(target_os = "linux")]
    ClaudeLoginHelp(crate::krun::ClaudePreflightFiles<'a>),
    #[cfg(target_os = "linux")]
    ClaudeLoginOpener(crate::krun::ClaudePreflightFiles<'a>),
    #[cfg(target_os = "linux")]
    ClaudeTerminal,
}

/// An ordinary guest disk is read-only. The disposable package builder
/// can carry a distinct verified writable copy, never a workload backing.
#[derive(Clone, Copy)]
pub(super) struct OciBacking<'a> {
    pub(super) disk: &'a std::fs::File,
    pub(super) pin: crate::krun::OciDiskPin,
    pub(super) provisioned: bool,
    pub(super) package_builder: bool,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(super) catalog_reviewed: bool,
}

pub(super) struct LaunchCanaries {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl LaunchCanaries {
    pub(super) fn bind() -> Result<Self> {
        Ok(Self {
            tcp: TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?,
            udp: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        })
    }
}

pub(super) struct PreparedLaunch<'a> {
    pub(super) payload: ManagedPayload<'a>,
    pub(super) label: &'a str,
    pub(super) directory: RunDirectory,
    pub(super) reviewed_cutoff: Option<i64>,
    pub(super) canaries: LaunchCanaries,
}

pub(super) trait IsolationBackend {
    type Session;

    fn start(&self, launch: PreparedLaunch<'_>) -> Result<Self::Session>;
}

pub(super) struct LibkrunIsolation<'a> {
    runtime: &'a Runtime,
    worker: &'a Path,
    oci: Option<OciBacking<'a>>,
}

impl<'a> LibkrunIsolation<'a> {
    pub(super) fn verified(runtime: &'a Runtime, worker: &'a Path) -> Result<Self> {
        if runtime.managed_helper.is_none() {
            return Err("managed worker launch requires a verified helper".into());
        }
        if runtime.generation.is_none() {
            return Err("managed runtime has no verified installation generation".into());
        }
        Ok(Self {
            runtime,
            worker,
            oci: None,
        })
    }

    pub(super) fn with_oci(mut self, backing: OciBacking<'a>) -> Self {
        self.oci = Some(backing);
        self
    }
}

impl IsolationBackend for LibkrunIsolation<'_> {
    type Session = Worker;

    fn start(&self, launch: PreparedLaunch<'_>) -> Result<Worker> {
        let oci = match &launch.payload {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            ManagedPayload::OciAppleFixture(disk) if self.oci.is_none() => Some(OciBacking {
                disk,
                pin: crate::krun::OciDiskPin::apple_fixture()?,
                provisioned: false,
                package_builder: false,
                catalog_reviewed: false,
            }),
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            ManagedPayload::OciAppleProvisioner(disk) if self.oci.is_none() => Some(OciBacking {
                disk,
                pin: crate::krun::OciDiskPin::apple_provisioner()?,
                provisioned: true,
                package_builder: false,
                catalog_reviewed: false,
            }),
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            ManagedPayload::OciAppleFixture(_) | ManagedPayload::OciAppleProvisioner(_) => {
                return Err("the Apple OCI fixture cannot attach an additional disk".into());
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            ManagedPayload::OciProbe(disk, pin, gate) if self.oci.is_none() => Some(OciBacking {
                disk,
                pin: *pin,
                provisioned: matches!(
                    gate,
                    Some(super::OciLaunchGate::Research {
                        provisioned: true,
                        ..
                    })
                ),
                package_builder: false,
            }),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            ManagedPayload::OciPackageBuilder(disk, pin, _) if self.oci.is_none() => {
                Some(OciBacking {
                    disk,
                    pin: *pin,
                    provisioned: true,
                    package_builder: true,
                })
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            ManagedPayload::OciProbe(..) | ManagedPayload::OciPackageBuilder(..) => {
                return Err("the OCI fixture cannot attach an additional backing disk".into());
            }
            _ => self.oci,
        };
        let repository_alarm = match launch.payload {
            ManagedPayload::ReviewedRepository(seconds) => Some(seconds),
            _ => None,
        };
        let (compiler, contractor) = match launch.payload {
            ManagedPayload::Plain | ManagedPayload::ReviewedRepository(_) => (None, None),
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            ManagedPayload::OciAppleFixture(_) | ManagedPayload::OciAppleProvisioner(_) => {
                (None, None)
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            ManagedPayload::OciProbe(..) | ManagedPayload::OciPackageBuilder(..) => (None, None),
            ManagedPayload::Compiler(path) => (Some(path), None),
            ManagedPayload::Codex(source) => (
                None,
                Some(match source {
                    crate::contractor_import::CodexSource::Packaged(path) => {
                        super::ContractorPayload::Codex(path)
                    }
                    crate::contractor_import::CodexSource::Imported(file) => {
                        super::ContractorPayload::ImportedCodex(file)
                    }
                }),
            ),
            ManagedPayload::ImportedClaude(source) => (
                None,
                Some(super::ContractorPayload::ImportedClaude(
                    source, false, None,
                )),
            ),
            ManagedPayload::ClaudeOciFixture(source) => (
                None,
                Some(super::ContractorPayload::ClaudeOciFixture(source)),
            ),
            ManagedPayload::ImportedClaudeLoginFixture(source, terminal) => (
                None,
                Some(super::ContractorPayload::ImportedClaude(
                    source, true, terminal,
                )),
            ),
            ManagedPayload::AttendedClaudeLogin(source, terminal, callback, disk, org) => (
                None,
                Some(super::ContractorPayload::AttendedClaudeLogin(
                    source, terminal, callback, disk, org,
                )),
            ),
            #[cfg(target_os = "linux")]
            ManagedPayload::ClaudeRelay(files) => {
                (None, Some(super::ContractorPayload::ClaudeRelay(files)))
            }
            #[cfg(target_os = "linux")]
            ManagedPayload::ClaudeLoginHelp(files) => {
                (None, Some(super::ContractorPayload::ClaudeLoginHelp(files)))
            }
            #[cfg(target_os = "linux")]
            ManagedPayload::ClaudeLoginOpener(files) => (
                None,
                Some(super::ContractorPayload::ClaudeLoginOpener(files)),
            ),
            #[cfg(target_os = "linux")]
            ManagedPayload::ClaudeTerminal => {
                (None, Some(super::ContractorPayload::ClaudeTerminal))
            }
        };
        let mut guest = Worker::launch_in(
            self.runtime,
            self.worker,
            launch.directory,
            WorkerFiles {
                compiler,
                contractor,
                oci,
            },
            WorkerTiming {
                live_qualification: false,
                reviewed_cutoff: launch.reviewed_cutoff,
                repository_alarm,
            },
            None,
        )?;
        guest.probe(
            launch.label,
            launch.canaries.tcp.local_addr()?.port(),
            launch.canaries.udp.local_addr()?.port(),
        )?;
        Ok(guest)
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io::ErrorKind, path::PathBuf};

    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    use super::*;
    use crate::{
        ledger::{AssignmentGrants, Ledger, Scope},
        poc::{ReviewedWorkerLaunch, launch_managed, start_managed_with_backend},
        scratch::ScratchRoot,
    };

    struct ObserveLaunch<'a> {
        admission_runs: &'a Cell<u8>,
        backend_runs: &'a Cell<u8>,
        expected_cutoff: i64,
    }

    impl IsolationBackend for ObserveLaunch<'_> {
        type Session = PathBuf;

        fn start(&self, launch: PreparedLaunch<'_>) -> Result<PathBuf> {
            assert_eq!(self.admission_runs.get(), 3);
            self.backend_runs.set(self.backend_runs.get() + 1);
            assert!(matches!(launch.payload, ManagedPayload::Plain));
            assert_eq!(launch.label, "reviewed launch fixture");
            assert_eq!(launch.reviewed_cutoff, Some(self.expected_cutoff));
            assert!(launch.directory.path().is_dir());
            assert_eq!(
                TcpListener::bind(launch.canaries.tcp.local_addr()?)
                    .unwrap_err()
                    .kind(),
                ErrorKind::AddrInUse,
            );
            assert_eq!(
                UdpSocket::bind(launch.canaries.udp.local_addr()?)
                    .unwrap_err()
                    .kind(),
                ErrorKind::AddrInUse,
            );
            Ok(launch.directory.path().to_owned())
        }
    }

    #[test]
    fn managed_launch_prepares_scratch_and_current_review_before_backend_start() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Isolation",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "Verify startup order",
        )?;
        let now: i64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        let cutoff = now + 120;
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &[1; 32],
            AssignmentGrants {
                expires_at: Some(cutoff),
                ..Default::default()
            },
        )?;
        let scratch = ScratchRoot::open(&state)?;
        let admission_runs = Cell::new(0);
        let backend_runs = Cell::new(0);
        let backend = ObserveLaunch {
            admission_runs: &admission_runs,
            backend_runs: &backend_runs,
            expected_cutoff: cutoff,
        };
        let review = |assignment| {
            Some(ReviewedWorkerLaunch {
                ledger: &ledger,
                assignment,
                parent: None,
                qualification: None,
            })
        };
        let reserve = || {
            admission_runs.set(admission_runs.get() + 1);
            scratch.create_for_program(scope.program, false)
        };

        let denied = start_managed_with_backend(
            &backend,
            ManagedPayload::Plain,
            "reviewed launch fixture",
            review(1),
            || {
                admission_runs.set(admission_runs.get() + 1);
                Err("synthetic admission denial".into())
            },
        );
        assert_eq!(
            denied.unwrap_err().to_string(),
            "synthetic admission denial"
        );
        assert!(
            start_managed_with_backend(
                &backend,
                ManagedPayload::Plain,
                "reviewed launch fixture",
                review(999),
                reserve,
            )
            .is_err()
        );
        assert_eq!(admission_runs.get(), 2);
        assert_eq!(backend_runs.get(), 0);

        let path = start_managed_with_backend(
            &backend,
            ManagedPayload::Plain,
            "reviewed launch fixture",
            review(1),
            reserve,
        )?;
        assert_eq!(backend_runs.get(), 1);
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn a_runtime_without_a_verified_managed_helper_never_reserves_scratch() {
        let runtime = Runtime {
            library: "unverified-libkrun".into(),
            firmware: "unverified-firmware".into(),
            managed_helper: None,
            generation: None,
            credential: None,
            shared_memory_canary: None,
            system_v_canary: None,
            managed_compiler_digest: None,
            fixture_gate: false,
        };
        let failure = launch_managed(
            &runtime,
            Path::new("unverified-worker"),
            ManagedPayload::Plain,
            "unverified fixture",
            None,
            || panic!("unverified backend attempted scratch admission"),
        )
        .err()
        .expect("unverified backend must fail closed");
        assert_eq!(
            failure.to_string(),
            "managed worker launch requires a verified helper"
        );
    }
}
