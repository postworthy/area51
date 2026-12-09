//! Managed Linux-guest execution for a reviewed synthetic repository Assignment.

use std::{cell::Cell, io::Write, os::unix::net::UnixStream, path::Path, time::Instant};

use area51::{
    hangar_environment::{Activation, Hash, Object, Request, Requester, Scope, Selection},
    repository_capsule::RepositoryPath,
    repository_native::{ConfirmedPatch, HostRepository},
};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::VerifiedNativeInstallation,
    director::VerifiedStateLease,
    director_assignment::repository::require_installation_review,
    ledger::{
        ApprovedRepositoryAssignment, ChildReservation, DirectorExecutionOutcome, Ledger,
        hangar_environment::{Approval, CutoverFailure, CutoverReview, CutoverSuccessor},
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
        None,
        |scratch| {
            Ok((
                scratch.create_for_program(&approved.scope.program, false)?,
                (),
            ))
        },
        |execution, ledger, session, ()| {
            #[cfg(any(
                all(target_os = "linux", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            if let Some(tool) = approved
                .initial_oci
                .and_then(|selection| selection.preapproved_tool)
            {
                use area51::hangar_environment::{Request, Requester};
                let input = approved
                    .capsule
                    .inputs()
                    .first()
                    .ok_or("missing reviewed tool input")?;
                if session
                    .checksum_with_tool(input.path(), input.source().revision())
                    .is_ok()
                    || session.checksum_opaque_with_tool().is_ok()
                {
                    return Err("bundled tool was usable before approval".into());
                }
                let bound = super::repository_environment::NativeToolScope {
                    state,
                    director,
                    approved,
                    execution,
                };
                let request = Request::new(
                    tool.key(),
                    "Verify the reviewed input in this conformance run",
                )?;
                let activated = bound.activate(session, Requester::Director, &request)?;
                let digest = match tool {
                    area51::hangar_environment::BundledTool::Sha256
                        if approved.capsule.opaque_input().is_some() =>
                    {
                        let opaque = approved.capsule.opaque_input().expect("checked");
                        if session.read(opaque.name(), 1)?.is_some()
                            || session.read_range(opaque.name(), 1, 0, 1)?.is_some()
                        {
                            return Err(
                                "opaque bytes unexpectedly appeared in the normal read surface"
                                    .into(),
                            );
                        }
                        activated.checksum_opaque(state, session)?
                    }
                    area51::hangar_environment::BundledTool::Sha256 => activated.checksum(
                        state,
                        session,
                        input.path(),
                        input.source().revision(),
                    )?,
                    area51::hangar_environment::BundledTool::CObject => {
                        Sha256::digest(activated.compile(
                            state,
                            session,
                            input.path(),
                            input.source().revision(),
                        )?)
                        .into()
                    }
                    area51::hangar_environment::BundledTool::ElfMain
                    | area51::hangar_environment::BundledTool::ElfMetadata
                    | area51::hangar_environment::BundledTool::ElfImports => {
                        Sha256::digest(activated.analyze_opaque_elf(state, session)?).into()
                    }
                    area51::hangar_environment::BundledTool::ByteWindow => {
                        Sha256::digest(activated.observe_opaque(state, session)?).into()
                    }
                };
                println!(
                    "Execution {execution} used bundled tool {} | verified digest {}",
                    tool.key(),
                    digest_hex(&digest)
                );
            }
            if let Some(child) = child {
                run_check_child(state, director, execution, child, installation)?;
            }
            for input in approved.capsule.inputs() {
                ledger.require_active_execution(execution)?;
                if let Some(budget) = approved.capsule.model_disclosure_bytes() {
                    let source = approved
                        .sources
                        .iter()
                        .find(|source| &source.target == input.source())
                        .ok_or("repository rehearsal did not find its exact approved revision")?;
                    let mut length = source
                        .body
                        .len()
                        .min(budget)
                        .min(area51::repository_capsule::MAX_MODEL_PAGE_BYTES);
                    while !source.body.is_char_boundary(length) {
                        length -= 1;
                    }
                    if length == 0
                        || session
                            .read_range(input.path(), input.source().revision(), 0, length)?
                            .as_deref()
                            != Some(&source.body.as_bytes()[..length])
                        || session
                            .read_range(
                                input.path(),
                                input.source().revision(),
                                source.body.len(),
                                1,
                            )?
                            .is_some()
                    {
                        return Err(
                            "repository rehearsal range does not match its exact approved source"
                                .into(),
                        );
                    }
                    println!(
                        "Verified repository page: {length} bytes from a {}-byte staged revision.",
                        source.body.len()
                    );
                } else {
                    let contents = session
                        .read(input.path(), input.source().revision())?
                        .ok_or("repository rehearsal did not receive its exact approved source")?;
                    if &<[u8; 32]>::from(Sha256::digest(contents)) != input.sha256() {
                        return Err("repository rehearsal read different approved bytes".into());
                    }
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
            let captured = session.capture_cutover_workspace()?;
            let frozen = session.freeze_cutover_workspace()?;
            if captured != frozen
                || !matches!(frozen.files(), [file] if &file.path == output.path() && file.bytes == expected)
            {
                return Err("repository rehearsal could not verify the frozen pending edit".into());
            }
            session.thaw_cutover_workspace()?;
            println!("Verified Native cutover capture, freeze and thaw for one uncommitted edit.");
            Ok(())
        },
    )?;
    Ok(())
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn cutover_selection(
    destination: &crate::oci_catalog::AuthorizedDisk<'_>,
    installation: &VerifiedNativeInstallation,
    approved: &ApprovedRepositoryAssignment,
    seconds: u32,
) -> Result<Selection> {
    Ok(Selection {
        platform: destination.platform,
        activation: Activation::BaseCutover,
        base: destination.base_identity()?,
        profile: installation.manifest_digest,
        configuration: destination.gate.hash,
        policy: approved.review_digest,
        objects: vec![Object {
            digest: destination.pin.sha256,
            bytes: destination.pin.bytes,
        }],
        max_bytes: destination.pin.bytes,
        max_seconds: seconds,
    })
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
fn reviewed_cutover_offer(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
    target: Hash,
    budget: u32,
    remaining: u32,
) -> Result<CutoverOffer> {
    let before = approved
        .initial_oci
        .ok_or("cutover fixture requires a reviewed original OCI backing")?;
    if before.preapproved_tool.is_some() || before.bundle.is_some() {
        return Err("cutover fixture does not migrate any active tool or package grant".into());
    }
    let lease = require_director_state(state, director)?;
    let scope = crate::ledger::Scope {
        program: approved.scope.program.as_str(),
        cell: approved.scope.cell.as_str(),
    };
    let from = crate::oci_catalog::authorize_native(&lease, scope, before.catalog_review)?;
    let to = crate::oci_catalog::authorize_native(&lease, scope, target)?;
    if from.base_identity()? == to.base_identity()? || from.pin.sha256 == to.pin.sha256 {
        return Err("a base cutover requires a different reviewed image and disk".into());
    }
    let expires = to
        .gate
        .expires_at
        .min(from.gate.expires_at)
        .min(approved.expires_at.unwrap_or(i64::MAX))
        .min(crate::research_reference::current_seconds()? + i64::from(remaining));
    Ok(CutoverOffer {
        selection: cutover_selection(&to, installation, approved, budget)?,
        expires_at: expires.try_into()?,
    })
}

/// Director-scripted installed qualification. This deliberately never opens
/// an inference route. Both executions spend one window and the same
/// Assignment grant.
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn rehearse_base_cutover(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
    target: Hash,
    expected: &[u8],
    note: &str,
) -> Result<()> {
    approved.capsule.require_single_output()?;
    let budget = crate::budget_policy::RepositoryTiming::default().worker_seconds;
    let deadline = Instant::now() + std::time::Duration::from_secs(budget.into());
    let remaining = || -> Result<u32> {
        let seconds = u32::try_from(deadline.saturating_duration_since(Instant::now()).as_secs())?;
        if seconds == 0 {
            return Err("the Native cutover's shared worker window elapsed".into());
        }
        Ok(seconds)
    };
    let offer = reviewed_cutover_offer(
        state,
        director,
        approved,
        installation,
        target,
        budget,
        remaining()?,
    )?;
    let completed = Cell::new(None);
    let out = approved.capsule.output();
    let reserve = |scratch: &ScratchRoot| -> Result<_> {
        Ok((
            scratch.create_for_program(&approved.scope.program, false)?,
            (),
        ))
    };
    let origin = run(
        NativeLaunch {
            state,
            director,
            approved,
            installation,
            worker_seconds: Some(remaining()?),
            implementation: None,
            cutover: Some(CutoverLeg::Origin {
                offer: &offer,
                note,
                completed: &completed,
            }),
        },
        Mode::Replacement,
        reserve,
        |_, _, session, ()| {
            if !session.replace(out.path(), out.revision(), out.base_sha256(), expected)? {
                return Err("the origin could not prepare its reviewed pending edit".into());
            }
            Ok(())
        },
    )?;
    let review = completed
        .get()
        .ok_or("no durable predecessor reap for cutover")?;
    let mut ledger = Ledger::open_for_launch(state)?;
    let claim = {
        let _authority = require_director_state(state, director)?;
        ledger.claim_cutover_successor(review)
    };
    let result = claim.and_then(|successor| {
        if successor.checkpoint().note() != note {
            return Err("the sealed continuation note differs from the reviewed fixture".into());
        }
        run(
            NativeLaunch {
                state,
                director,
                approved,
                installation,
                worker_seconds: Some(remaining()?),
                cutover: Some(CutoverLeg::Successor(&successor)),
                implementation: None,
            },
            Mode::Replacement,
            reserve,
            |_, _, session, ()| {
                if session.read(out.path(), out.revision())?.as_deref() != Some(expected) {
                    return Err("the successor cannot read the exact uncommitted edit".into());
                }
                Ok(())
            },
        )
    });
    match result {
        Ok(successor) => {
            if origin == successor {
                return Err("cutover retained the old execution identity".into());
            }
            println!(
                "Native Assignment {} resumed on execution {successor} after reaping {origin}, under the original worker window.",
                approved.capsule.assignment()
            );
            Ok(())
        }
        Err(error) => {
            // Preserve the primary error. Once restoration was completed,
            // subsequent ordinary task failure is not a failed cutover.
            let _ = ledger.fail_cutover(review, CutoverFailure::Restore);
            Err(error)
        }
    }
}

/// The callback runs only after exact input acknowledgement. It can exercise
/// the bounded broker operations but cannot publish an artifact itself.
pub(crate) fn execute<T>(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
    worker_seconds: Option<u32>,
    reserve: impl FnOnce(&ScratchRoot) -> Result<(RunDirectory, T)>,
    dispatch: impl FnOnce(i64, &Ledger, &mut HostRepository<'_, UnixStream>, T) -> Result<()>,
) -> Result<i64> {
    run(
        NativeLaunch {
            state,
            director,
            approved,
            installation,
            worker_seconds,
            cutover: None,
            implementation: None,
        },
        Mode::Replacement,
        reserve,
        dispatch,
    )
}

pub(crate) fn execute_patch<T>(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
    worker_seconds: Option<u32>,
    reserve: impl FnOnce(&ScratchRoot) -> Result<(RunDirectory, T)>,
    dispatch: impl FnOnce(i64, &Ledger, &mut HostRepository<'_, UnixStream>, T) -> Result<()>,
) -> Result<i64> {
    run(
        NativeLaunch {
            state,
            director,
            approved,
            installation,
            worker_seconds,
            cutover: None,
            implementation: None,
        },
        Mode::Patch,
        reserve,
        dispatch,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the launch inputs and scoped callbacks are explicit"
)]
pub(crate) fn execute_inference<T>(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
    worker_seconds: u32,
    implementation: Option<&crate::ledger::repository_implementation::ImplementationSpec>,
    reserve: impl FnOnce(&ScratchRoot) -> Result<(RunDirectory, T)>,
    dispatch: impl FnOnce(i64, &Ledger, &mut HostRepository<'_, UnixStream>, T) -> Result<()>,
) -> Result<i64> {
    let launch = NativeLaunch {
        state,
        director,
        approved,
        installation,
        worker_seconds: Some(worker_seconds),
        cutover: None,
        implementation,
    };
    let mode = if approved.capsule.patch_grant().is_some() {
        Mode::Patch
    } else {
        Mode::Replacement
    };
    run(launch, mode, reserve, dispatch)
}

#[derive(Clone, Copy)]
struct NativeLaunch<'a> {
    state: &'a Path,
    director: [u8; 16],
    approved: &'a ApprovedRepositoryAssignment,
    installation: &'a VerifiedNativeInstallation,
    worker_seconds: Option<u32>,
    cutover: Option<CutoverLeg<'a>>,
    implementation: Option<&'a crate::ledger::repository_implementation::ImplementationSpec>,
}

#[derive(Clone, Copy)]
enum CutoverLeg<'a> {
    Origin {
        offer: &'a CutoverOffer,
        note: &'a str,
        completed: &'a Cell<Option<CutoverReview>>,
    },
    Successor(&'a CutoverSuccessor),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    Model {
        triggered: &'a Cell<Option<CutoverReview>>,
        completed: &'a Cell<Option<CutoverReview>>,
    },
}

struct CutoverOffer {
    selection: Selection,
    expires_at: u64,
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) enum ModelNativePhase<'a> {
    Origin(ModelCutoverControl<'a>),
    Successor(&'a CutoverSuccessor),
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) struct ModelCutoverControl<'a> {
    launch: &'a ModelCutoverLaunch<'a>,
    offer: &'a CutoverOffer,
    triggered: &'a Cell<Option<CutoverReview>>,
    review: &'a Cell<Option<CutoverReview>>,
    execution: i64,
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) struct ModelCutoverLaunch<'a> {
    pub(crate) state: &'a Path,
    pub(crate) director: [u8; 16],
    pub(crate) approved: &'a ApprovedRepositoryAssignment,
    pub(crate) installation: &'a VerifiedNativeInstallation,
    pub(crate) target: Hash,
    pub(crate) seconds: u32,
    pub(crate) deadline: Instant,
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
impl ModelCutoverControl<'_> {
    fn require_offer(&self, authority: &VerifiedStateLease) -> Result<()> {
        let launch = self.launch;
        let scope = crate::ledger::Scope {
            program: launch.approved.scope.program.as_str(),
            cell: launch.approved.scope.cell.as_str(),
        };
        let destination = crate::oci_catalog::authorize_native(authority, scope, launch.target)?;
        let pinned = cutover_selection(
            &destination,
            launch.installation,
            launch.approved,
            launch.seconds,
        )?;
        if pinned != self.offer.selection || Instant::now() >= launch.deadline {
            return Err("the reviewed model cutover destination or worker window changed".into());
        }
        Ok(())
    }

    pub(crate) fn stage(
        &mut self,
        guest: &mut HostRepository<'_, UnixStream>,
        note: &str,
        no_work: bool,
    ) -> Result<Hash> {
        let launch = self.launch;
        let authority = require_director_state(launch.state, launch.director)?;
        self.require_offer(&authority)?;
        let mut ledger = Ledger::open_for_launch(launch.state)?;
        let review = if let Some(review) = self.review.get() {
            review
        } else {
            let scope = Scope {
                director: launch.director,
                assignment: launch.approved.capsule.assignment(),
                execution: self.execution.try_into()?,
                requester: Requester::Worker,
            };
            let mut request = [0; 16];
            getrandom::fill(&mut request).map_err(std::io::Error::other)?;
            let proposal = Request::new(
                "base.cutover",
                "Stage current work for the Director-reviewed OCI image",
            )?;
            let exact = ledger.propose_environment(
                scope,
                request,
                &proposal,
                &self.offer.selection,
                self.offer.expires_at,
            )?;
            let policy = Some(self.offer.selection.policy);
            ledger.approve_environment(scope, request, exact, policy, Approval::Director)?;
            ledger.reserve_environment(scope, request, exact, policy)?;
            let review = CutoverReview {
                scope,
                request,
                exact,
                policy,
            };
            self.review.set(Some(review));
            review
        };
        Ok(ledger
            .stage_native_cutover(review, guest, note, no_work)?
            .seal)
    }

    pub(crate) fn trigger(
        &self,
        guest: &mut HostRepository<'_, UnixStream>,
        seal: Hash,
    ) -> Result<bool> {
        let launch = self.launch;
        let authority = require_director_state(launch.state, launch.director)?;
        self.require_offer(&authority)?;
        let review = self
            .review
            .get()
            .ok_or("base cutover requires immutable staged work")?;
        match Ledger::open_for_launch(launch.state)?
            .freeze_and_begin_native_cutover(review, guest, seal)
        {
            Ok(_) => {}
            Err(error) if error.is::<crate::ledger::hangar_environment::StaleCutover>() => {
                // The ledger returns this typed outcome only if the guest thawed.
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        self.triggered.set(Some(review));
        Ok(true)
    }
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
impl ModelCutoverLaunch<'_> {
    pub(crate) fn execute<T>(
        &self,
        reserve: impl FnOnce(&ScratchRoot) -> Result<(RunDirectory, T)>,
        before_admission: impl FnOnce() -> Result<()>,
        mut dispatch: impl FnMut(
            i64,
            &Ledger,
            &mut HostRepository<'_, UnixStream>,
            Option<T>,
            ModelNativePhase<'_>,
        ) -> Result<()>,
    ) -> Result<i64> {
        let remaining = || -> Result<u32> {
            let seconds = u32::try_from(
                self.deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs(),
            )?;
            if seconds == 0 {
                return Err("the Native cutover's shared worker window elapsed".into());
            }
            Ok(seconds)
        };
        let offer = reviewed_cutover_offer(
            self.state,
            self.director,
            self.approved,
            self.installation,
            self.target,
            self.seconds,
            remaining()?,
        )?;
        let triggered = Cell::new(None);
        let completed = Cell::new(None);
        let reservation = Cell::new(None);
        let launch = NativeLaunch {
            state: self.state,
            director: self.director,
            approved: self.approved,
            installation: self.installation,
            worker_seconds: Some(remaining()?),
            implementation: None,
            cutover: Some(CutoverLeg::Model {
                triggered: &triggered,
                completed: &completed,
            }),
        };
        let result = run(
            launch,
            Mode::Replacement,
            reserve,
            |execution, ledger, guest, context| {
                dispatch(
                    execution,
                    ledger,
                    guest,
                    Some(context),
                    ModelNativePhase::Origin(ModelCutoverControl {
                        launch: self,
                        offer: &offer,
                        triggered: &triggered,
                        review: &reservation,
                        execution,
                    }),
                )?;
                if triggered.get().is_none() {
                    return Err("model did not explicitly trigger the reviewed OCI cutover".into());
                }
                Ok(())
            },
        );
        if let Err(error) = result {
            if let Some(review) = reservation.get() {
                let mut ledger = Ledger::open_for_launch(self.state)?;
                let settlement = if triggered.get().is_some() {
                    ledger.settle_interrupted_origin(review)
                } else {
                    ledger.fail_environment(review.scope, review.request, review.exact)
                };
                settlement.map_err(|settle| {
                    format!("{error}; could not settle failed origin cutover: {settle}")
                })?;
            }
            return Err(error);
        }
        let review = completed
            .get()
            .ok_or("model cutover did not reap the predecessor")?;
        let mut ledger = Ledger::open_for_launch(self.state)?;
        let result = (|| {
            before_admission()?;
            let successor = {
                let _authority = require_director_state(self.state, self.director)?;
                ledger.claim_cutover_successor(review)?
            };
            run(
                NativeLaunch {
                    worker_seconds: Some(remaining()?),
                    cutover: Some(CutoverLeg::Successor(&successor)),
                    ..launch
                },
                Mode::Replacement,
                |scratch| {
                    Ok((
                        scratch.create_for_program(&self.approved.scope.program, false)?,
                        (),
                    ))
                },
                |execution, ledger, guest, ()| {
                    dispatch(
                        execution,
                        ledger,
                        guest,
                        None,
                        ModelNativePhase::Successor(&successor),
                    )
                },
            )
        })();
        if let Err(error) = &result {
            ledger.settle_unrestored_cutover(review).map_err(|settle| {
                format!("{error}; could not settle interrupted cutover: {settle}")
            })?;
        }
        result
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Replacement,
    Patch,
    Invocation,
}

enum Receipt {
    Replacement(Vec<u8>),
    Patch(ConfirmedPatch),
    Invocation(area51::research_observation::ProbeOutcome),
    Retire(CutoverReview),
}

pub(crate) fn execute_invocation(
    state: &Path,
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
) -> Result<i64> {
    let launch = NativeLaunch {
        state,
        director,
        approved,
        installation,
        worker_seconds: Some(crate::budget_policy::RepositoryTiming::default().worker_seconds),
        cutover: None,
        implementation: None,
    };
    run(
        launch,
        Mode::Invocation,
        |scratch| {
            Ok((
                scratch.create_for_program(&approved.scope.program, false)?,
                (),
            ))
        },
        |_, _, _, ()| Err("opaque invocation cannot enter ordinary model dispatch".into()),
    )
}

fn run<T>(
    launch: NativeLaunch<'_>,
    mode: Mode,
    reserve: impl FnOnce(&ScratchRoot) -> Result<(RunDirectory, T)>,
    dispatch: impl FnOnce(i64, &Ledger, &mut HostRepository<'_, UnixStream>, T) -> Result<()>,
) -> Result<i64> {
    let NativeLaunch {
        state,
        director,
        approved,
        installation,
        worker_seconds,
        cutover,
        implementation,
    } = launch;
    match mode {
        Mode::Replacement | Mode::Invocation => approved.capsule.require_single_output()?,
        Mode::Patch if approved.capsule.patch_grant().is_none() => {
            return Err("repository patch worker requires an exact v5 approval".into());
        }
        Mode::Patch => {}
    }
    require_installation_review(director, approved, installation)?;
    // A verified install does not imply this Director process can reach
    // its hypervisor. Fail before reserving work or launching a helper.
    crate::host::probe()?;
    let mut ledger = Ledger::open_for_launch(state)?;
    let id = approved.capsule.assignment();
    ledger.require_repository_publication_root(id)?;
    ledger.preflight_repository_implementation(director, approved, implementation)?;
    let scratch = ScratchRoot::open_checked(state, Some(director))?;
    let (runtime, worker) = Runtime::managed(installation)?;
    // Reservation takes the exclusive Director lock. Finish it before holding
    // a shared authority guard across launch and execution registration.
    let (directory, context) = reserve(&scratch)?;
    let launch_authority = if matches!(cutover, Some(CutoverLeg::Successor(_))) {
        let lease = VerifiedStateLease::acquire(state, true)?;
        if lease.identity != director {
            return Err("Native cutover crossed Director state".into());
        }
        lease
    } else {
        require_director_state(state, director)?
    };
    let successor = match cutover {
        Some(CutoverLeg::Successor(successor)) => Some(successor),
        _ => None,
    };
    if successor.is_none() {
        ledger.preflight_repository_without_cutover(director, id)?;
    }
    if cutover.is_some() && !matches!(mode, Mode::Replacement) {
        return Err("Native cutover currently requires a reviewed replacement Assignment".into());
    }
    let invocation = matches!(mode, Mode::Invocation);
    if invocation
        != approved
            .capsule
            .opaque_input()
            .is_some_and(|input| input.invocation().is_some())
    {
        return Err("Native launch route differs from its exact invocation approval".into());
    }
    if invocation
        && (!cfg!(all(target_os = "linux", target_arch = "x86_64"))
            || cutover.is_some()
            || implementation.is_some()
            || !approved
                .initial_oci
                .is_some_and(|oci| oci.preapproved_tool.is_none() && oci.bundle.is_none()))
    {
        return Err("invocation requires the exact reviewed Linux OCI backing".into());
    }
    if invocation {
        ledger.preflight_repository_invocation(id)?;
    }
    if !invocation
        && let Some(input) = approved.capsule.opaque_input()
        && (cutover.is_some()
            || !selected_tool(approved).is_some_and(|tool| input.permits_tool(tool)))
    {
        return Err("opaque inputs require their reviewed OCI inspection environment".into());
    }
    let selected_catalog = successor
        .map(|token| token.selection().configuration)
        .or_else(|| {
            approved
                .initial_oci
                .map(|environment| environment.catalog_review)
        });
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    let oci = selected_catalog
        .map(|hash| {
            crate::oci_catalog::authorize_native(
                &launch_authority,
                crate::ledger::Scope {
                    program: &approved.scope.program,
                    cell: &approved.scope.cell,
                },
                hash,
            )
        })
        .transpose()?;
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    let backing = oci.as_ref().map(|selection| super::isolation::OciBacking {
        disk: &selection.backing,
        pin: selection.pin,
        provisioned: false,
        package_builder: false,
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        catalog_reviewed: true,
    });
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    )))]
    let backing = {
        if selected_catalog.is_some() {
            return Err("Native OCI backing is unavailable on this host".into());
        }
        None
    };
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    if let Some(token) = successor {
        ledger.preflight_cutover_successor(token)?;
        let destination = oci.as_ref().ok_or("cutover has no reviewed destination")?;
        let pinned = cutover_selection(
            destination,
            installation,
            approved,
            token.selection().max_seconds,
        )?;
        if &pinned != token.selection() {
            return Err("successor OCI disk no longer matches its exact base transition".into());
        }
    }
    let mut guest = super::launch_managed_with_oci(
        &runtime,
        &worker,
        worker_seconds.map_or(ManagedPayload::Plain, ManagedPayload::ReviewedRepository),
        LABEL,
        Some(ReviewedWorkerLaunch {
            ledger: &ledger,
            assignment: id,
            parent: None,
            qualification: None,
        }),
        backing,
        || Ok(directory),
    )?;
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    if let Some(selection) = &oci {
        super::mount_reviewed_oci(&mut guest, &launch_authority, selection)?;
    }
    guest.directory.preserve_for_recovery();
    let begin = match mode {
        Mode::Replacement => Ledger::begin_repository_execution,
        Mode::Patch => Ledger::begin_repository_patch_execution,
        Mode::Invocation => Ledger::begin_repository_invocation,
    };
    let execution = if let Some(successor) = successor {
        ledger.begin_repository_cutover_successor(
            director,
            approved,
            guest.process.id(),
            &guest.directory,
            successor,
        )?
    } else if let Some(spec) = implementation {
        ledger.begin_repository_implementation(
            director,
            approved,
            guest.process.id(),
            &guest.directory,
            spec,
        )?
    } else {
        begin(
            &ledger,
            director,
            approved,
            guest.process.id(),
            &guest.directory,
        )?
    };
    drop(launch_authority);
    println!("Started repository execution {execution} for synthetic Assignment {id}.");
    let wire = (|| -> Result<Receipt> {
        let entries = source_bundle_entries(&approved.sources);
        let broker = guest
            .broker
            .as_mut()
            .ok_or("repository guest has no broker")?;
        with_broker_stop_watch(state, execution, broker, |broker| {
            let staging_authority = require_director_state(state, director)?;
            ledger.require_active_execution(execution)?;
            installation.generation.require_current()?;
            #[cfg(any(
                all(target_os = "linux", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            if let Some(selection) = &oci {
                selection.gate.require_current(&staging_authority)?;
            }
            let opaque = ledger.repository_opaque_for_execution(director, execution, approved)?;
            let mut session = match mode {
                Mode::Replacement | Mode::Invocation if opaque.is_some() => {
                    HostRepository::stage_opaque(
                        broker,
                        &approved.capsule,
                        &entries,
                        opaque.as_deref().expect("checked"),
                    )?
                }
                Mode::Replacement => HostRepository::stage(broker, &approved.capsule, &entries)?,
                Mode::Patch => HostRepository::stage_patch(broker, &approved.capsule, &entries)?,
                Mode::Invocation => return Err("the exact invocation input was unavailable".into()),
            };
            ledger.acknowledge_repository_staging(director, execution, approved)?;
            if invocation {
                ledger.require_active_execution(execution)?;
                drop(staging_authority);
                let observed = session.invoke_opaque()?;
                session.abort()?;
                require_final_echo(broker)?;
                return Ok(Receipt::Invocation(observed));
            }
            if let Some(successor) = successor {
                session.restore_cutover(successor.checkpoint())?;
                Ledger::open_for_launch(state)?.complete_cutover_restore(successor, execution)?;
                println!("Restored the sealed Native checkpoint on execution {execution}.");
            }
            drop(staging_authority);
            if let Err(error) = dispatch(execution, &ledger, &mut session, context) {
                let _ = session.abort();
                return Err(error);
            }
            ledger.require_active_execution(execution)?;
            #[cfg(any(
                all(target_os = "linux", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            if let Some(CutoverLeg::Model { triggered, .. }) = cutover {
                let review = triggered
                    .get()
                    .ok_or("model cutover has no approved trigger")?;
                let retired = session
                    .abort()
                    .map_err(Into::into)
                    .and_then(|()| require_final_echo(broker));
                if let Err(error) = retired {
                    Ledger::open_for_launch(state)?
                        .fail_cutover(review, CutoverFailure::Interrupted)?;
                    return Err(error);
                }
                return Ok(Receipt::Retire(review));
            }
            if let Some(CutoverLeg::Origin { offer, note, .. }) = cutover {
                let mut journal = Ledger::open_for_launch(state)?;
                let scope = Scope {
                    director,
                    assignment: id,
                    execution: execution.try_into()?,
                    requester: Requester::Director,
                };
                let mut request_id = [0; 16];
                getrandom::fill(&mut request_id).map_err(std::io::Error::other)?;
                let request =
                    Request::new("base.cutover", "Apply the separately reviewed OCI base")?;
                let _lease = require_director_state(state, director)?;
                let exact = journal.propose_environment(
                    scope,
                    request_id,
                    &request,
                    &offer.selection,
                    offer.expires_at,
                )?;
                let policy = Some(offer.selection.policy);
                let review = CutoverReview {
                    scope,
                    request: request_id,
                    exact,
                    policy,
                };
                journal.approve_environment(
                    scope,
                    request_id,
                    exact,
                    policy,
                    Approval::Director,
                )?;
                journal.reserve_environment(scope, request_id, exact, policy)?;
                let staged = journal.stage_native_cutover(review, &mut session, note, false);
                let begun = staged.and_then(|staged| {
                    journal.freeze_and_begin_native_cutover(review, &mut session, staged.seal)
                });
                if let Err(error) = begun {
                    journal.fail_environment(scope, request_id, exact)?;
                    return Err(error);
                }
                let retired = match session.abort() {
                    Ok(()) => require_final_echo(broker),
                    Err(error) => Err(error.into()),
                };
                if let Err(error) = retired {
                    journal.fail_cutover(review, CutoverFailure::Interrupted)?;
                    return Err(error);
                }
                return Ok(Receipt::Retire(review));
            }
            let output = match mode {
                Mode::Replacement => Receipt::Replacement(session.complete()?),
                Mode::Patch => Receipt::Patch(session.complete_patch()?),
                Mode::Invocation => {
                    return Err("invocation reached the ordinary artifact route".into());
                }
            };
            require_final_echo(broker)?;
            Ok(output)
        })
    })();
    let reaped = guest.reap(LABEL)?;
    let current = require_director_state(state, director);
    if let Ok(Receipt::Retire(review)) = wire {
        let completed = match cutover {
            Some(CutoverLeg::Origin { completed, .. }) => completed,
            #[cfg(any(
                all(target_os = "linux", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            Some(CutoverLeg::Model { completed, .. }) => completed,
            _ => return Err("unexpected Native cutover retirement".into()),
        };
        if let Err(error) = current
            .as_ref()
            .map_err(|_| "Director authority lost during cutover")
            .map_err(Into::into)
            .and_then(|_| ledger.record_cutover_reap(review, &reaped))
        {
            ledger.fail_cutover(review, CutoverFailure::Interrupted)?;
            ledger.settle_repository_execution(execution, &approved.capsule, None, || false)?;
            guest.directory.close()?;
            return Err(error);
        }
        guest.directory.close()?;
        completed.set(Some(review));
        println!("Retired predecessor execution {execution} before successor admission.");
        return Ok(execution);
    }
    let currency = || {
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        if let Some(selection) = &oci
            && !current
                .as_ref()
                .is_ok_and(|lease| selection.gate.require_current(lease).is_ok())
        {
            return false;
        }
        current
            .as_ref()
            .is_ok_and(|lease| lease.require_current().is_ok())
            && reaped.allows_publication()
            && installation.generation.require_current().is_ok()
    };
    if invocation {
        let result = match &wire {
            Ok(Receipt::Invocation(result)) => Some(result),
            _ => None,
        };
        let terminal = ledger.settle_repository_invocation(
            director,
            execution,
            &approved.capsule,
            result,
            currency,
        )?;
        guest.directory.close()?;
        if terminal != DirectorExecutionOutcome::Completed {
            wire?;
            current?;
            return Err(format!(
                "repository invocation {execution} ended {}",
                terminal.name()
            )
            .into());
        }
        println!(
            "Repository invocation {execution} recorded a Director-only result. No artifact published."
        );
        return Ok(execution);
    }
    if matches!(mode, Mode::Patch) {
        let staged = match wire {
            Ok(Receipt::Patch(ref patch)) if currency() => {
                ledger.stage_repository_patch_candidate(director, execution, patch, currency)
            }
            Ok(_) => Err("patch producer lacks a current reaped receipt".into()),
            Err(error) => Err(error),
        };
        match staged {
            Ok(manifest) => {
                guest.directory.close()?;
                println!(
                    "Repository patch execution {execution} quarantined candidate {}. No files published.",
                    digest_hex(&manifest)
                );
                return Ok(execution);
            }
            Err(error) => {
                let terminal = ledger.settle_failed_repository_patch_producer(
                    director,
                    execution,
                    &approved.capsule,
                )?;
                guest.directory.close()?;
                return Err(format!(
                    "repository patch execution {execution} ended {}: {error}",
                    terminal.name()
                )
                .into());
            }
        }
    }
    let bytes = match &wire {
        Ok(Receipt::Replacement(bytes)) if currency() => Some(bytes.as_slice()),
        _ => None,
    };
    let terminal =
        ledger.settle_repository_execution(execution, &approved.capsule, bytes, currency)?;
    guest.directory.close()?;
    if terminal != DirectorExecutionOutcome::Completed {
        wire?;
        current?;
        return Err(format!("repository execution {execution} ended {}", terminal.name()).into());
    }
    let artifact = ledger.repository_artifact(execution)?;
    let output = artifact.capsule.output();
    let allocated = output.allocation_for(artifact.contents.len())?;
    if allocated > output.initial_bytes() {
        println!(
            "Repository output budget grew from {} to {allocated} bytes for {} exact bytes (approved ceiling {}).",
            output.initial_bytes(),
            artifact.contents.len(),
            output.max_bytes()
        );
    }
    println!(
        "Repository execution {execution} published {}@{} | SHA-256 {}",
        artifact.capsule.output().path(),
        artifact.capsule.output().revision(),
        digest_hex(&artifact.digest)
    );
    Ok(execution)
}

fn selected_tool(
    approved: &ApprovedRepositoryAssignment,
) -> Option<area51::hangar_environment::BundledTool> {
    approved
        .initial_oci
        .and_then(|selection| selection.preapproved_tool)
}

fn run_check_child(
    state: &Path,
    director: [u8; 16],
    parent: i64,
    child: &ApprovedRepositoryAssignment,
    installation: &VerifiedNativeInstallation,
) -> Result<()> {
    require_installation_review(director, child, installation)?;
    if child.initial_oci.is_some() {
        return Err("the repository Commission check does not support OCI selection".into());
    }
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
