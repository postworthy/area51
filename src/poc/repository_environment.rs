//! Bounded additive activation for an active, reviewed Native guest.

use std::{
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};

use area51::{
    hangar_environment::{
        Activation, BundledTool, Hash, Object, Request, Requester, Scope, Selection,
    },
    repository_capsule::RepositoryPath,
    repository_native::HostRepository,
};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    director::VerifiedStateLease,
    ledger::{ApprovedRepositoryAssignment, Ledger, hangar_environment::Approval},
    oci_catalog::{self, AuthorizedDisk, LaunchGate},
};

pub(crate) struct AppliedTool<'a> {
    scope: Scope,
    id: [u8; 16],
    exact: Hash,
    policy: Hash,
    gate: LaunchGate<'a>,
}

pub(crate) struct NativeToolScope<'a> {
    pub(crate) state: &'a Path,
    pub(crate) director: [u8; 16],
    pub(crate) approved: &'a ApprovedRepositoryAssignment,
    pub(crate) execution: i64,
}

impl<'a> NativeToolScope<'a> {
    pub(crate) fn record_catalog_need(&self, request: &Request) -> Result<bool> {
        let initial = self
            .approved
            .initial_oci
            .ok_or("catalog suggestions require reviewed OCI backing")?;
        let authority = VerifiedStateLease::acquire(self.state, false)?;
        if authority.identity != self.director {
            return Err("catalog suggestion crossed Director state".into());
        }
        let backing = oci_catalog::authorize_native(
            &authority,
            crate::ledger::Scope {
                program: &self.approved.scope.program,
                cell: &self.approved.scope.cell,
            },
            initial.catalog_review,
        )?;
        backing.gate.require_current(&authority)?;
        Ledger::open_for_launch(&authority.path)?.record_catalog_need(
            Scope {
                director: self.director,
                assignment: self.approved.capsule.assignment(),
                execution: self.execution.try_into()?,
                requester: Requester::Worker,
            },
            request,
        )
    }

    pub(crate) fn activate(
        &self,
        guest: &mut HostRepository<'_, UnixStream>,
        requester: Requester,
        request: &Request,
    ) -> Result<AppliedTool<'a>> {
        self.activate_inner(guest, requester, request, None)
    }

    pub(crate) fn activate_with_director_review(
        &self,
        guest: &mut HostRepository<'_, UnixStream>,
        request: &Request,
        deadline: Instant,
    ) -> Result<AppliedTool<'a>> {
        self.activate_inner(guest, Requester::Worker, request, Some(deadline))
    }

    fn activate_inner(
        &self,
        guest: &mut HostRepository<'_, UnixStream>,
        requester: Requester,
        request: &Request,
        manual_deadline: Option<Instant>,
    ) -> Result<AppliedTool<'a>> {
        let initial = self
            .approved
            .initial_oci
            .ok_or("Assignment did not select an OCI backing")?;
        let tool = BundledTool::from_key(request.catalog_key())?;
        let late_checksum = manual_deadline.is_some()
            && initial.preapproved_tool.is_none()
            && tool == BundledTool::Sha256
            && initial.bundle.is_none()
            && self.approved.capsule.opaque_input().is_none();
        if initial.preapproved_tool != Some(tool) && !late_checksum {
            return Err("the requested bundled tool is outside the exact Assignment review".into());
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if tool != BundledTool::Sha256
            || initial.bundle.is_some()
            || self.approved.capsule.opaque_input().is_some()
        {
            return Err(
                "Apple OCI activation supports only checksums over reviewed source revisions"
                    .into(),
            );
        }
        let lease = VerifiedStateLease::acquire(self.state, false)?;
        if lease.identity != self.director {
            return Err("bundled tool request crossed Director state".into());
        }
        let artifact = oci_catalog::authorize_native(
            &lease,
            crate::ledger::Scope {
                program: &self.approved.scope.program,
                cell: &self.approved.scope.cell,
            },
            initial.catalog_review,
        )?;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let bundle = initial
            .bundle
            .map(|digest| {
                crate::tool_bundle::read_from(&lease.path, digest).map(|bytes| (digest, bytes))
            })
            .transpose()?;
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let bundle = None::<(Hash, Vec<u8>)>;
        if (tool == BundledTool::CObject) != bundle.is_some() {
            return Err("reviewed environment tool does not match its bundle".into());
        }
        let binding = ToolActivation {
            scope: Scope {
                director: self.director,
                assignment: self.approved.capsule.assignment(),
                execution: u64::try_from(self.execution)?,
                requester,
            },
            policy: self.approved.review_digest,
            expires_at: self.approved.expires_at,
        };
        let activate = || {
            guest.enable_bundled_tool(
                tool,
                bundle
                    .as_ref()
                    .map(|(digest, bytes)| (*digest, bytes.as_slice())),
            )?;
            Ok(())
        };
        if let Some(deadline) = manual_deadline {
            binding.apply_with_director(
                lease,
                &artifact,
                request,
                bundle.as_ref(),
                deadline,
                activate,
            )
        } else {
            binding.apply(&lease, &artifact, request, bundle.as_ref(), activate)
        }
    }
}

/// Common approval and settlement path. Runtime-specific code supplies only
/// the bounded same-guest activation exchange after the ledger reservation.
pub(super) struct ToolActivation {
    pub(super) scope: Scope,
    pub(super) policy: Hash,
    pub(super) expires_at: Option<i64>,
}

struct PendingToolApproval {
    scope: Scope,
    id: [u8; 16],
    exact: Hash,
    selection: Selection,
}

impl ToolActivation {
    pub(super) fn apply_with_director<'a>(
        self,
        lease: VerifiedStateLease,
        artifact: &AuthorizedDisk<'a>,
        request: &Request,
        bundle: Option<&(Hash, Vec<u8>)>,
        deadline: Instant,
        activate: impl FnOnce() -> Result<()>,
    ) -> Result<AppliedTool<'a>> {
        let pending = self.prepare(&lease, artifact, request, bundle)?;
        let state = lease.path.clone();
        drop(lease);
        let id = crate::package_release::digest_hex(&pending.id);
        let execution = pending.scope.execution;
        println!(
            "Execution {execution} waits for tool request {id}. Review with area51 image tool-grant-preview STATE {execution} {id}."
        );
        let deadline = deadline.min(Instant::now() + Duration::from_secs(60));
        loop {
            if Instant::now() >= deadline {
                return Err("tool approval wait expired before activation".into());
            }
            if Ledger::open_director_read_only(&state)?.worker_environment_approved(
                pending.scope,
                pending.id,
                pending.exact,
                pending.selection.policy,
            )? {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let lease = VerifiedStateLease::acquire(&state, false)?;
        pending.spend(&lease, artifact, activate)
    }

    pub(super) fn apply<'a>(
        self,
        lease: &VerifiedStateLease,
        artifact: &AuthorizedDisk<'a>,
        request: &Request,
        bundle: Option<&(Hash, Vec<u8>)>,
        activate: impl FnOnce() -> Result<()>,
    ) -> Result<AppliedTool<'a>> {
        let pending = self.prepare(lease, artifact, request, bundle)?;
        Ledger::open_for_launch(&lease.path)?.approve_environment(
            pending.scope,
            pending.id,
            pending.exact,
            Some(pending.selection.policy),
            Approval::Policy,
        )?;
        pending.spend(lease, artifact, activate)
    }

    fn prepare(
        self,
        lease: &VerifiedStateLease,
        artifact: &AuthorizedDisk<'_>,
        request: &Request,
        bundle: Option<&(Hash, Vec<u8>)>,
    ) -> Result<PendingToolApproval> {
        let tool = BundledTool::from_key(request.catalog_key())?;
        let base = artifact.base_identity()?;
        let Self {
            scope,
            policy,
            expires_at,
        } = self;
        let mut objects = vec![Object {
            digest: artifact.pin.sha256,
            bytes: artifact.pin.bytes,
        }];
        if let Some((digest, bytes)) = bundle {
            objects.push(Object {
                digest: *digest,
                bytes: bytes.len() as u64,
            });
        }
        let selection = Selection {
            platform: artifact.platform,
            activation: Activation::Additive,
            base,
            profile: Sha256::digest(tool.key()).into(),
            configuration: match tool {
                BundledTool::Sha256 => {
                    Sha256::digest("area51-oci-builtin-sha256-v2:stdin+digest;uid1001;readonly;2s")
                        .into()
                }
                BundledTool::CObject => {
                    Sha256::digest("area51-c-object-v1:stdin+elf;readonly;private-scratch;2s")
                        .into()
                }
                BundledTool::ByteWindow => {
                    Sha256::digest("area51-oci-od-window-v1:exact-slice+hex;readonly;2s").into()
                }
                BundledTool::ElfMain | BundledTool::ElfMetadata | BundledTool::ElfImports => {
                    area51::hangar_environment::elf_analyzer_proof(
                        tool.elf_query().expect("ELF tool"),
                    )
                }
            },
            policy,
            max_bytes: objects.iter().map(|object| object.bytes).sum(),
            objects,
            max_seconds: if tool.elf_query().is_some() {
                area51::hangar_environment::ELF_ANALYSIS_SECONDS
            } else {
                2
            },
        };
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(std::io::Error::other)?;
        let expires = artifact.gate.expires_at.min(expires_at.unwrap_or(i64::MAX));
        let mut ledger = Ledger::open_for_launch(&lease.path)?;
        let exact =
            ledger.propose_environment(scope, id, request, &selection, expires.try_into()?)?;
        Ok(PendingToolApproval {
            scope,
            id,
            exact,
            selection,
        })
    }
}

impl PendingToolApproval {
    fn spend<'a>(
        self,
        lease: &VerifiedStateLease,
        artifact: &AuthorizedDisk<'a>,
        activate: impl FnOnce() -> Result<()>,
    ) -> Result<AppliedTool<'a>> {
        let Self {
            scope,
            id,
            exact,
            selection,
        } = self;
        let policy = selection.policy;
        artifact.gate.require_current(lease)?;
        let mut ledger = Ledger::open_for_launch(&lease.path)?;
        ledger.reserve_environment(scope, id, exact, Some(policy))?;
        let apply = (|| -> Result<()> {
            artifact.gate.require_current(lease)?;
            if ledger.require_reserved_environment(scope, id, exact, Some(policy))? != selection {
                return Err("reserved bundled tool selection changed".into());
            }
            activate()?;
            artifact.gate.require_current(lease)?;
            ledger.apply_environment(scope, id, exact, Some(policy))
        })();
        if let Err(error) = apply {
            ledger.fail_environment(scope, id, exact)?;
            return Err(error);
        }
        Ok(AppliedTool {
            scope,
            id,
            exact,
            policy,
            gate: artifact.gate,
        })
    }
}

impl AppliedTool<'_> {
    pub(crate) fn receipt_id(&self) -> [u8; 16] {
        self.id
    }

    pub(crate) fn observe_opaque(
        &self,
        state: &Path,
        guest: &mut HostRepository<'_, UnixStream>,
    ) -> Result<Vec<u8>> {
        let _lease = self.authorize_use(state)?;
        Ok(guest.observe_opaque_window()?)
    }
    pub(crate) fn analyze_opaque_elf(
        &self,
        state: &Path,
        guest: &mut HostRepository<'_, UnixStream>,
    ) -> Result<Vec<u8>> {
        let _lease = self.authorize_use(state)?;
        Ok(guest.analyze_opaque_elf()?)
    }

    pub(crate) fn checksum_opaque(
        &self,
        state: &Path,
        guest: &mut HostRepository<'_, UnixStream>,
    ) -> Result<Hash> {
        let _lease = self.authorize_use(state)?;
        Ok(guest.checksum_opaque_with_tool()?)
    }

    pub(crate) fn checksum(
        &self,
        state: &Path,
        guest: &mut HostRepository<'_, UnixStream>,
        path: &RepositoryPath,
        revision: u32,
    ) -> Result<Hash> {
        let _lease = self.authorize_use(state)?;
        Ok(guest.checksum_with_tool(path, revision)?)
    }

    pub(crate) fn compile(
        &self,
        state: &Path,
        guest: &mut HostRepository<'_, UnixStream>,
        path: &RepositoryPath,
        revision: u32,
    ) -> Result<Vec<u8>> {
        let _lease = self.authorize_use(state)?;
        Ok(guest.compile_with_tool(path, revision)?)
    }

    pub(super) fn authorize_use(&self, state: &Path) -> Result<VerifiedStateLease> {
        let lease = VerifiedStateLease::acquire(state, false)?;
        self.require_use(&lease)?;
        Ok(lease)
    }

    pub(super) fn require_use(&self, lease: &VerifiedStateLease) -> Result<()> {
        self.gate.require_current(lease)?;
        Ledger::open_director_read_only(&lease.path)?.require_applied_environment(
            self.scope,
            self.id,
            self.exact,
            Some(self.policy),
        )
    }
}
