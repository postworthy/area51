//! Operator-authored assignments for the installed synthetic native runtime.

pub(crate) mod checkout;
pub(crate) mod checkpoint;
pub(crate) mod claude;
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) mod claude_oci;
pub(crate) mod contractor;
pub(crate) mod inference;
pub(crate) mod repository;
pub(crate) mod repository_clearance;
pub(crate) mod repository_inference;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod repository_local;

use std::{
    ffi::OsStr,
    fmt::Write as _,
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use area51::{
    capsule::{SourceFile, SourceRevision, TaskCapsule},
    protocol::ArchiveRef,
    source_bundle::NamedSourceRevision,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::{self, VerifiedNativeInstallation},
    director::{organization_name, with_verified_state},
    krun,
    ledger::{
        ArchiveRevision, AssignmentGrants, Ledger, ReviewedArchive, ReviewedAssignment, Scope,
        earliest_deadline, verify_attenuation,
    },
    package_release::ReleasePurpose,
    poc,
    scratch::ScratchRoot,
};

pub(crate) const MAX_INPUT_BYTES: usize = 32 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    assignment: u32,
    program: String,
    cell: String,
    file: String,
    revision: u32,
    brief: String,
    archive: Option<ArchiveDraftRef>,
    source_input: Option<SourceSelector>,
    source_bundle: Option<Vec<SourceSelector>>,
    expires_at: Option<i64>,
    #[serde(default)]
    archive_proposal: bool,
    #[serde(default)]
    replace_output: bool,
    component_check: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceSelector {
    file: String,
    revision: u32,
}

fn source_selector(file: &str, revision: u32) -> Result<SourceRevision> {
    let file = SourceFile::from_filename(file)
        .ok_or("source file is unavailable in the synthetic native profile")?;
    Ok(SourceRevision { file, revision })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceDraft {
    program: String,
    cell: String,
    file: String,
    revision: u32,
    contents: String,
}

pub(crate) fn publish_source(state: &Path, draft: &Path, named: bool) -> Result<()> {
    let draft: SourceDraft = serde_json::from_slice(&read_file(draft, MAX_INPUT_BYTES)?)
        .map_err(|_| "invalid synthetic source input draft")?;
    let scope = Scope {
        program: organization_name(OsStr::new(&draft.program))?,
        cell: organization_name(OsStr::new(&draft.cell))?,
    };
    if named {
        let target = NamedSourceRevision::new(&draft.file, draft.revision)?;
        with_verified_state(state, true, |path, _| {
            Ledger::open_for_launch(path)?.publish_named_source(scope, &target, &draft.contents)
        })?;
        println!(
            "Published named source {}@{}.",
            target.name(),
            target.revision()
        );
        return Ok(());
    }
    let target = source_selector(&draft.file, draft.revision)?;
    with_verified_state(state, true, |path, _| {
        Ledger::open_for_launch(path)?.publish_source(scope, target, &draft.contents)
    })?;
    println!(
        "Published source input {}@{}.",
        target.file.filename(),
        target.revision
    );
    Ok(())
}

pub(crate) fn source_disclosure(state: &Path, execution: &OsStr) -> Result<()> {
    let execution = execution_id(execution)?;
    with_verified_state(state, false, |path, _| {
        let ledger = Ledger::open_read_only(path)?;
        ledger.director_execution(execution)?;
        if let Some((source, acknowledged)) = ledger.source_disclosure(execution)? {
            let status = if acknowledged {
                "acknowledged"
            } else {
                "unconfirmed"
            };
            println!(
                "Source input {}@{} | execution {execution} | {status}",
                source.target.file.filename(),
                source.target.revision
            );
            println!(
                "  SHA-256 {}\n  Exact source {:?}",
                hex(&source.digest),
                source.body
            );
        }
        for (source, acknowledged) in ledger.source_bundle_disclosures(execution)? {
            let status = if acknowledged {
                "acknowledged"
            } else {
                "unconfirmed"
            };
            println!(
                "Source bundle file {}@{} | execution {execution} | {status}\n  SHA-256 {}\n  Exact source {:?}",
                source.target.name(),
                source.target.revision(),
                hex(&source.digest),
                source.body,
            );
            if let Some(origin) = source.checkpoint_origin {
                println!("  Origin checkpoint execution {origin}");
            }
        }
        Ok(())
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveDraftRef {
    page: u32,
    revision: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveDraft {
    page: u32,
    revision: u32,
    program: String,
    cell: String,
    director_only: bool,
    title: String,
    markdown: String,
}

pub(crate) fn publish_archive(state: &Path, draft: &Path) -> Result<()> {
    let draft: ArchiveDraft = serde_json::from_slice(&read_file(draft, MAX_INPUT_BYTES)?)
        .map_err(|_| "invalid synthetic Archive draft")?;
    let scope = Scope {
        program: organization_name(OsStr::new(&draft.program))?,
        cell: organization_name(OsStr::new(&draft.cell))?,
    };
    if draft.page == 0
        || draft.revision == 0
        || draft.title.trim().is_empty()
        || draft.markdown.trim().is_empty()
    {
        return Err(
            "synthetic Archive revision needs a positive page and revision, title and Markdown"
                .into(),
        );
    }
    with_verified_state(state, true, |path, _| {
        let ledger = Ledger::open_for_launch(path)?;
        ledger.require_cell(scope)?;
        ledger.publish_archive(&ArchiveRevision {
            page: draft.page,
            revision: draft.revision,
            scope,
            director_only: draft.director_only,
            title: &draft.title,
            body: &draft.markdown,
        })
    })?;
    println!(
        "Published synthetic Archive revision {}@{}.",
        draft.page, draft.revision
    );
    Ok(())
}

pub(crate) fn review_archive_proposal(
    state: &Path,
    proposal: &OsStr,
    reviewed: Option<&Path>,
) -> Result<()> {
    let proposal = proposal
        .to_str()
        .and_then(|id| id.parse::<i64>().ok())
        .filter(|id| *id > 0)
        .ok_or("invalid Archive proposal ID")?;
    with_verified_state(state, reviewed.is_some(), |path, _| {
        if let Some(reviewed) = reviewed {
            let bytes = read_file(reviewed, MAX_INPUT_BYTES)?;
            let revision =
                Ledger::open_for_launch(path)?.accept_archive_proposal(proposal, &bytes)?;
            println!("Accepted Archive proposal {proposal} as revision {revision}.");
        } else {
            let preview = Ledger::open_read_only(path)?.archive_proposal_preview(proposal)?;
            io::stdout().lock().write_all(preview.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn review(state: &Path, draft: &Path, reviewed: Option<&Path>) -> Result<()> {
    let action = reviewed.map_or(ReviewAction::Preview, ReviewAction::ApproveFile);
    let result = review_draft(state, draft, action)?;
    if reviewed.is_some() {
        println!("Approved synthetic Assignment {}.", result.assignment);
    } else {
        io::stdout().lock().write_all(result.rendered.as_bytes())?;
    }
    Ok(())
}

pub(crate) fn review_protected(
    state: &Path,
    draft: &Path,
    reviewed: Option<&Path>,
    installation: &VerifiedNativeInstallation,
) -> Result<()> {
    if installation.purpose != ReleasePurpose::Protected {
        return Err("protected Assignment review requires a protected installation".into());
    }
    let action = reviewed.map_or(ReviewAction::Preview, ReviewAction::ApproveFile);
    let result = review_draft_for(state, draft, action, Some(installation))?;
    if reviewed.is_some() {
        println!(
            "Approved protected Native Assignment review {}.",
            result.assignment
        );
    } else {
        io::stdout().lock().write_all(result.rendered.as_bytes())?;
    }
    Ok(())
}

pub(crate) struct AssignmentPreview {
    pub(crate) assignment: u32,
    pub(crate) rendered: String,
    draft_digest: [u8; 32],
}

impl AssignmentPreview {
    pub(crate) fn review_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.rendered).into()
    }
}

pub(crate) enum ReviewAction<'a> {
    Preview,
    ApproveFile(&'a Path),
    ConsolePreview([u8; 16]),
    ConsoleApprove([u8; 16], &'a AssignmentPreview),
}

pub(crate) fn review_draft(
    state: &Path,
    draft: &Path,
    action: ReviewAction<'_>,
) -> Result<AssignmentPreview> {
    review_draft_for(state, draft, action, None)
}

fn review_draft_for(
    state: &Path,
    draft: &Path,
    action: ReviewAction<'_>,
    installation: Option<&VerifiedNativeInstallation>,
) -> Result<AssignmentPreview> {
    let bytes = read_file(draft, MAX_INPUT_BYTES)?;
    let draft_digest: [u8; 32] = Sha256::digest(&bytes).into();
    if let ReviewAction::ConsoleApprove(_, pending) = action
        && draft_digest != pending.draft_digest
    {
        return Err("Assignment draft changed. Review it again.".into());
    }
    let draft: Draft =
        serde_json::from_slice(&bytes).map_err(|_| "invalid synthetic Assignment draft")?;
    let scope = Scope {
        program: organization_name(OsStr::new(&draft.program))?,
        cell: organization_name(OsStr::new(&draft.cell))?,
    };
    if draft.brief.trim().is_empty() {
        return Err("synthetic Assignment brief is empty".into());
    }
    let capsule = TaskCapsule::new(
        draft.assignment,
        source_selector(&draft.file, draft.revision)?,
        &draft.brief,
    )?;
    let synthetic_installation;
    let installation = match installation {
        Some(installation) => installation,
        None => {
            synthetic_installation = conformance::installed_native()?;
            &synthetic_installation
        }
    };
    let protected = installation.purpose == ReleasePurpose::Protected;
    let approve = matches!(
        action,
        ReviewAction::ApproveFile(_) | ReviewAction::ConsoleApprove(..)
    );
    with_verified_state(state, approve, |state, director| {
        if let ReviewAction::ConsolePreview(expected) | ReviewAction::ConsoleApprove(expected, _) =
            action
            && director != expected
        {
            return Err("Director identity changed. Reopen the console.".into());
        }
        let ledger = if protected {
            installation.generation.require_current()?;
            Ledger::open_director_read_only(state)?
        } else {
            Ledger::open_read_only(state)?
        };
        ledger.require_cell(scope)?;
        let archive = draft
            .archive
            .map(|entry| {
                ledger.reviewable_archive(
                    scope,
                    ArchiveRef {
                        page: entry.page,
                        revision: entry.revision,
                    },
                )
            })
            .transpose()?;
        if draft.archive_proposal && archive.is_none() {
            return Err(
                "Archive proposal authority requires an exact reviewed Archive revision".into(),
            );
        }
        let source = draft
            .source_input
            .map(|selector| {
                ledger.reviewable_source(scope, source_selector(&selector.file, selector.revision)?)
            })
            .transpose()?;
        let source_bundle = if let Some(selectors) = draft.source_bundle {
            if source.is_some() || archive.is_some() {
                return Err(
                    "source bundles require an independent managed native Assignment".into(),
                );
            }
            let mut targets = selectors
                .iter()
                .map(|selector| NamedSourceRevision::new(&selector.file, selector.revision))
                .collect::<io::Result<Vec<_>>>()?;
            targets.sort();
            ledger.reviewable_source_bundle(scope, &targets)?
        } else {
            Vec::new()
        };
        if source.is_some() && archive.is_some() {
            return Err(
                "the synthetic source input profile requires an Assignment without Archive grants"
                    .into(),
            );
        }
        use area51::agent::ComponentCheck::{ClampConst, RustcTypecheck};
        let component_check = if let Some(name) = &draft.component_check {
            Some(
                [ClampConst, RustcTypecheck]
                    .into_iter()
                    .find(|check| {
                        check.name() == name
                            && check.file() == capsule.grant().file
                            && !draft.archive_proposal
                    })
                    .ok_or("unavailable component check for the reviewed output")?,
            )
        } else {
            None
        };
        let grants = AssignmentGrants {
            archive: archive.as_ref(),
            archive_proposal: draft.archive_proposal,
            source_input: source.as_ref(),
            source_bundle: &source_bundle,
            expires_at: draft.expires_at,
            replace_output: draft.replace_output,
            component_check,
        };
        let preview = AssignmentPreview {
            assignment: capsule.assignment(),
            rendered: render(&capsule, scope, director, installation, &grants),
            draft_digest,
        };
        drop(ledger);
        let matches_preview = match action {
            ReviewAction::ApproveFile(path) => {
                read_file(path, MAX_INPUT_BYTES)? == preview.rendered.as_bytes()
            }
            ReviewAction::ConsoleApprove(_, pending) => pending.rendered == preview.rendered,
            ReviewAction::Preview | ReviewAction::ConsolePreview(_) => true,
        };
        if !matches_preview {
            return Err(if protected {
                "reviewed protected Assignment differs from the current preview"
            } else {
                "reviewed synthetic Assignment differs from the current preview"
            }
            .into());
        }
        if approve {
            let mut writer = if protected {
                installation.generation.require_current()?;
                Ledger::open_for_launch(state)?
            } else {
                Ledger::create_or_open(state)?
            };
            writer.approve_director_assignment(
                &capsule,
                scope,
                &preview.review_digest(),
                grants,
            )?;
        }
        Ok(preview)
    })
}

pub(crate) enum LaunchMode<'a> {
    Standard,
    Console {
        director: [u8; 16],
        review_digest: [u8; 32],
        started: &'a dyn Fn(i64),
    },
    FixtureGate(&'a Path),
    FixtureChildGate(&'a Path),
    FixtureArchiveGate(&'a Path),
    Clearance(i64),
    AssemblyFeedback(i64),
    InformationRequestFixture,
    ArchiveSearchFixture,
    ToolInjectionFixture,
    ArtifactHardlinkFixture,
    NativePartialReceiptFixture,
    Checkpoint(Option<i64>),
}

pub(crate) fn native_qualification_rehearsal(
    installation: &VerifiedNativeInstallation,
    gate: &crate::handoff::NativeQualificationGate<'_>,
) -> Result<()> {
    gate.with_current(|| Ok(()))?;
    let fixture = tempfile::Builder::new()
        .prefix("a51q-")
        .tempdir_in("/tmp")?;
    let state = fixture.path().join("state");
    crate::director::report(Some(&state), true)?;
    let scope = Scope {
        program: "Qualification",
        cell: "Native",
    };
    let capsule = poc::native_qualification_capsule()?;
    let director = with_verified_state(&state, true, |state, director| {
        let mut ledger = Ledger::create_or_open(state)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let grants = AssignmentGrants {
            archive: None,
            archive_proposal: false,
            source_input: None,
            source_bundle: &[],
            expires_at: None,
            replace_output: false,
            component_check: None,
        };
        let review = Sha256::digest(render(&capsule, scope, director, installation, &grants));
        ledger.approve_director_assignment(&capsule, scope, &review.into(), grants)?;
        Ok(director)
    })?;
    let mut ledger = Ledger::open_for_launch(&state)?;
    let (approved, _) = checked_assignment(&ledger, capsule.assignment(), director, installation)?;
    poc::commission_director_assignment(
        &state,
        installation,
        &mut ledger,
        &approved.capsule,
        scope,
        poc::CommissionOptions {
            director: Some(director),
            qualification: Some(gate),
            ..Default::default()
        },
    )?;
    let artifacts = ledger.artifacts()?;
    if artifacts.len() != 1 || artifacts[0].contents != poc::CLAMP_SOURCE {
        return Err("Native qualification did not produce the exact fixed artifact".into());
    }
    if crate::scratch::ScratchRoot::open(&state)?.recover()? != crate::scratch::Recovery::default()
    {
        return Err("Native qualification left a managed scratch lease or directory".into());
    }
    drop(ledger);
    fixture.close()?;
    Ok(())
}

pub(crate) fn commission(state: &Path, assignment: &OsStr, mode: LaunchMode<'_>) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let installation = conformance::installed_native()?;
    let (mut ledger, approved, archive, child, director) =
        with_verified_state(state, false, |path, director| {
            if let LaunchMode::Console {
                director: session, ..
            } = mode
                && session != director
            {
                return Err("Director identity changed. Reopen the console.".into());
            }
            let ledger = Ledger::open_for_launch(path)?;
            ledger.require_director_root(assignment)?;
            let (approved, archive) =
                checked_assignment(&ledger, assignment, director, &installation)?;
            if let LaunchMode::Console { review_digest, .. } = mode {
                require_console_review(&approved, review_digest)?;
            }
            let child = ledger
                .director_commission(assignment)?
                .map(|(child, digest, budget)| -> Result<_> {
                    let (child, _) = checked_assignment(&ledger, child, director, &installation)?;
                    let review = render_commission(&approved, &child, director, budget)?;
                    if <[u8; 32]>::from(Sha256::digest(review)) != digest {
                        return Err(
                            "stored Commission differs from the current reviewed pair".into()
                        );
                    }
                    Ok(child)
                })
                .transpose()?;
            Ok((ledger, approved, archive, child, director))
        })?;
    let scope = Scope {
        program: approved.scope.program.as_str(),
        cell: approved.scope.cell.as_str(),
    };
    if approved.component_check.is_some()
        && !matches!(
            mode,
            LaunchMode::Standard | LaunchMode::Console { .. } | LaunchMode::Checkpoint(None)
        )
    {
        return Err("component-checked Assignments require ordinary native commissioning".into());
    }
    let mut options = poc::CommissionOptions {
        archive: archive.as_ref(),
        child: child.as_ref(),
        source_input: approved.source_input.as_ref(),
        source_bundle: &approved.source_bundle,
        replace_output: approved.replace_output,
        component_check: approved.component_check,
        director: Some(director),
        ..Default::default()
    };
    if approved.has_source_inputs()
        && !matches!(mode, LaunchMode::Standard | LaunchMode::Console { .. })
    {
        return Err("source input Assignments require the ordinary managed native launch".into());
    }
    match mode {
        LaunchMode::Standard => {}
        LaunchMode::Console { started, .. } => options.started = Some(started),
        LaunchMode::FixtureGate(path) => options.synthetic_gate = Some(path),
        LaunchMode::FixtureChildGate(path) => options.synthetic_child_gate = Some(path),
        LaunchMode::FixtureArchiveGate(path) => {
            if archive.is_none() {
                return Err("Archive outage fixture requires a reviewed Archive grant".into());
            }
            options.synthetic_archive_gate = Some(path);
        }
        LaunchMode::Clearance(source) => options.clearance_source = Some(source),
        LaunchMode::AssemblyFeedback(run) => options.assembly_feedback_run = Some(run),
        LaunchMode::InformationRequestFixture => options.information_request = true,
        LaunchMode::ArchiveSearchFixture => options.archive_search_fixture = true,
        LaunchMode::ToolInjectionFixture => options.tool_injection_fixture = true,
        LaunchMode::ArtifactHardlinkFixture => {
            if approved.capsule.grant().file != SourceFile::Invert
                || archive.is_some()
                || child.is_some()
                || approved.replace_output
            {
                return Err("synthetic artifact probe requires a plain Invert Assignment".into());
            }
            options.artifact_hardlink_fixture = true;
        }
        LaunchMode::NativePartialReceiptFixture => {
            if archive.is_some()
                || child.is_some()
                || approved.replace_output
                || approved.component_check.is_some()
            {
                return Err("synthetic receipt probe requires a plain Native Assignment".into());
            }
            options.native_partial_receipt_fixture = true;
        }
        LaunchMode::Checkpoint(source) => {
            options.capture_checkpoint = true;
            options.clearance_source = source;
        }
    }
    poc::commission_director_assignment(
        state,
        &installation,
        &mut ledger,
        &approved.capsule,
        scope,
        options,
    )
}

pub(crate) fn verify_console_launch(
    state: &Path,
    assignment: u32,
    identity: [u8; 16],
    review_digest: [u8; 32],
) -> Result<()> {
    let installation = conformance::installed_native()?;
    with_verified_state(state, false, |path, director| {
        if director != identity {
            return Err("Director identity changed. Reopen the console.".into());
        }
        let ledger = Ledger::open_read_only(path)?;
        ledger.require_director_root(assignment)?;
        let (approved, _) = checked_assignment(&ledger, assignment, director, &installation)?;
        require_console_review(&approved, review_digest)
    })
}

fn require_console_review(approved: &ReviewedAssignment, review_digest: [u8; 32]) -> Result<()> {
    if approved.review_digest != review_digest {
        return Err("Assignment differs from the console's approved review".into());
    }
    Ok(())
}

pub(crate) fn commission_review(
    state: &Path,
    parent: &OsStr,
    child: &OsStr,
    reviewed: Option<&Path>,
    budget: u8,
) -> Result<()> {
    let (parent_id, child_id) = (assignment_id(parent)?, assignment_id(child)?);
    let installation = conformance::installed_native()?;
    with_verified_state(state, reviewed.is_some(), |path, director| {
        let mut ledger = if reviewed.is_some() {
            Ledger::open_for_launch(path)?
        } else {
            Ledger::open_read_only(path)?
        };
        let (parent, _) = checked_assignment(&ledger, parent_id, director, &installation)?;
        let (child, _) = checked_assignment(&ledger, child_id, director, &installation)?;
        let preview = render_commission(&parent, &child, director, budget)?;
        if let Some(path) = reviewed {
            if read_file(path, MAX_INPUT_BYTES)? != preview.as_bytes() {
                return Err(
                    "reviewed synthetic Commission differs from the current preview".into(),
                );
            }
            ledger.approve_director_commission(
                &parent,
                &child,
                &Sha256::digest(&preview).into(),
                budget,
            )?;
            println!("Approved synthetic Commission {parent_id} to {child_id}.");
        } else {
            io::stdout().lock().write_all(preview.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn child_budget(value: &OsStr) -> Result<u8> {
    value
        .to_str()
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|budget| (1..=crate::ledger::MAX_CHILD_BUDGET).contains(budget))
        .ok_or_else(|| "Commission child budget must be between 1 and 8".into())
}

pub(crate) fn assignment_id(assignment: &OsStr) -> Result<u32> {
    assignment
        .to_str()
        .and_then(|id| id.parse().ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| "invalid synthetic Assignment ID".into())
}

pub(crate) fn checked_assignment(
    ledger: &Ledger,
    assignment: u32,
    director: [u8; 16],
    installation: &VerifiedNativeInstallation,
) -> Result<(ReviewedAssignment, Option<ReviewedArchive>)> {
    let protected = installation.purpose == ReleasePurpose::Protected;
    if protected {
        installation.generation.require_current()?;
    }
    let approved = ledger.director_assignment(assignment)?;
    let scope = Scope {
        program: approved.scope.program.as_str(),
        cell: approved.scope.cell.as_str(),
    };
    let archive = approved
        .archive
        .map(|reference| ledger.reviewable_archive(scope, reference))
        .transpose()?;
    let current: [u8; 32] = Sha256::digest(render(
        &approved.capsule,
        scope,
        director,
        installation,
        &AssignmentGrants {
            archive: archive.as_ref(),
            archive_proposal: approved.archive_proposal,
            source_input: approved.source_input.as_ref(),
            source_bundle: &approved.source_bundle,
            expires_at: approved.expires_at,
            replace_output: approved.replace_output,
            component_check: approved.component_check,
        },
    ))
    .into();
    if current != approved.review_digest {
        if protected {
            return Err(
                "protected Assignment review differs from the current execution or inference scope"
                    .into(),
            );
        }
        return Err("synthetic Assignment review differs from the current execution or inference destination".into());
    }
    Ok((approved, archive))
}

fn render_commission(
    parent: &ReviewedAssignment,
    child: &ReviewedAssignment,
    director: [u8; 16],
    budget: u8,
) -> Result<String> {
    verify_attenuation(parent, child)?;
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let mut review = format!(
        "AREA51 synthetic Commission review v2\nDirector {}\nPolicy {} | one separately isolated child per active parent execution\nLineage child launch budget {budget} across concurrent parents and retries\nFailed and stopped launches consume their reservations\nProgram {} | Cell {}\nParent {}\nParent review SHA-256 {}\nChild {}\nChild review SHA-256 {}\nChild Archive, Clearance and further delegation denied\nChild result stays with the Director\n",
        hex(&director),
        conformance::POLICY,
        parent.scope.program,
        parent.scope.cell,
        parent.capsule,
        hex(&parent.review_digest),
        child.capsule,
        hex(&child.review_digest),
    );
    if let Some(deadline) = earliest_deadline(parent.expires_at, child.expires_at) {
        writeln!(
            review,
            "Child effective expiry (UTC Unix seconds) {deadline}"
        )
        .expect("writing to a String");
    }
    Ok(review)
}

pub(crate) fn status(state: &Path, execution: &OsStr) -> Result<()> {
    let id = execution_id(execution)?;
    with_verified_state(state, false, |path, director| {
        write_execution_status(path, director, id, &mut io::stdout().lock())
    })
}

pub(crate) fn write_execution_status(
    path: &Path,
    director: [u8; 16],
    id: i64,
    output: &mut impl Write,
) -> Result<()> {
    let ledger = Ledger::open_read_only(path)?;
    write_execution_status_from_ledger(&ledger, path, director, id, output)
}

pub(crate) fn write_execution_status_from_ledger(
    ledger: &Ledger,
    path: &Path,
    director: [u8; 16],
    id: i64,
    output: &mut impl Write,
) -> Result<()> {
    let run = ledger.director_execution(id)?;
    let phase = if let Some(outcome) = &run.outcome {
        outcome.as_str()
    } else if !ScratchRoot::lease_held(path, director, &run.scratch)? {
        "teardown unconfirmed"
    } else if run.stop_requested {
        "stop requested"
    } else if run.acknowledged {
        "running"
    } else {
        "awaiting capsule acknowledgement"
    };
    writeln!(
        output,
        "Execution {id} | Assignment {} | {phase}",
        run.assignment
    )?;
    if let Some(deadline) = run.effective_expires_at {
        writeln!(output, "Effective expiry (UTC Unix seconds) {deadline}")?;
    }
    Ok(())
}

pub(crate) fn stop(state: &Path, execution: &OsStr) -> Result<()> {
    let id = execution_id(execution)?;
    stop_verified(state, id, None)?;
    println!("Stop requested for managed execution {id}.");
    Ok(())
}

pub(crate) fn stop_verified(
    state: &Path,
    execution: i64,
    identity: Option<[u8; 16]>,
) -> Result<()> {
    with_verified_state(state, true, |path, director| {
        if identity.is_some_and(|identity| identity != director) {
            return Err("Director identity changed. Reopen the console.".into());
        }
        Ledger::open_for_launch(path)?.request_director_stop(execution)
    })
}

pub(crate) fn archive_disclosures(state: &Path, execution: &OsStr) -> Result<()> {
    let id = execution_id(execution)?;
    with_verified_state(state, false, |path, _| {
        let ledger = Ledger::open_read_only(path)?;
        ledger.director_execution(id)?;
        ledger.write_archive_disclosures(Some(id), &mut io::stdout().lock())
    })
}

pub(crate) fn execution_id(value: &OsStr) -> Result<i64> {
    value
        .to_str()
        .and_then(|id| id.parse().ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| "invalid managed execution ID".into())
}

fn render(
    capsule: &TaskCapsule,
    scope: Scope<&str>,
    director: [u8; 16],
    installation: &VerifiedNativeInstallation,
    grants: &AssignmentGrants<'_>,
) -> String {
    let (heading, task, inference) = match installation.purpose {
        ReleasePurpose::Synthetic => (
            "AREA51 synthetic Assignment review v3",
            capsule.to_string(),
            "Inference destination in-process deterministic synthetic provider | network disallowed",
        ),
        ReleasePurpose::Protected => (
            "AREA51 protected Native Assignment review v1",
            format!(
                "Assignment {} | write {} at revision {}\n  Model brief {:?}",
                capsule.assignment(),
                capsule.grant().file.filename(),
                capsule.grant().revision,
                capsule.brief(),
            ),
            "Worker network disallowed\nInference recipient requires separate exact Director approval\nExecution requires separate protected activation",
        ),
    };
    let mut preview = format!(
        "{heading}\nDirector {}\nProgram {} | Cell {}\n{task}\nExecution destination {} / {} | {} | {} vCPU | {} MiB | {}\nPackage manifest SHA-256 {}\n{inference}\nDelegation denied\n",
        hex(&director),
        scope.program,
        scope.cell,
        std::env::consts::OS,
        std::env::consts::ARCH,
        installation.profile,
        krun::CPUS,
        if grants.component_check.is_some() {
            krun::COMPILER_MEMORY_MIB
        } else {
            krun::MEMORY_MIB
        },
        if grants.component_check.is_some() {
            poc::large_guest_time_limit()
        } else {
            poc::native_time_limit()
        },
        hex(&installation.manifest_digest),
    );
    if installation.purpose == ReleasePurpose::Protected {
        writeln!(preview, "Policy {}", conformance::POLICY).expect("writing to a String");
    }
    if let Some(deadline) = grants.expires_at {
        writeln!(preview, "Assignment expiry (UTC Unix seconds) {deadline}")
            .expect("writing to a String");
    }
    if let Some(archive) = grants.archive {
        writeln!(
            preview,
            "Archive retrieval {}@{} | title {:?}\n  Exact Markdown {:?}",
            archive.reference.page, archive.reference.revision, archive.title, archive.markdown,
        )
        .expect("writing to a String");
        preview.push_str("Archive metadata search limited to the reviewed revision\n");
    } else {
        preview.push_str("Archive retrieval denied\nArchive metadata search denied\n");
    }
    if grants.archive_proposal {
        preview.push_str(
            "Archive proposal allowed for the exact reviewed base after a verified source write\n",
        );
    } else {
        preview.push_str("Archive proposal denied\n");
    }
    if let Some(source) = grants.source_input {
        writeln!(
            preview,
            "Read-only source input {}@{} | SHA-256 {}\n  Exact source {:?}",
            source.target.file.filename(),
            source.target.revision,
            hex(&source.digest),
            source.body
        )
        .expect("writing to a String");
    }
    for source in grants.source_bundle {
        writeln!(
            preview,
            "Read-only source bundle file {}@{} | SHA-256 {}\n  Exact source {:?}",
            source.target.name(),
            source.target.revision(),
            hex(&source.digest),
            source.body,
        )
        .expect("writing to a String");
        if let Some(origin) = source.checkpoint_origin {
            writeln!(preview, "  Origin checkpoint execution {origin}")
                .expect("writing to a String");
        }
    }
    if grants.replace_output {
        let target = capsule.grant();
        writeln!(
            preview,
            "Replace output {}@{} | exact current bytes | maximum {} bytes",
            target.file.filename(),
            target.revision,
            area51::agent::MAX_ARTIFACT_BYTES
        )
        .expect("writing to a String");
    }
    if let Some(check) = grants.component_check {
        writeln!(
            preview,
            "Require component check {} for the final output | verified compiler overlay | {}",
            check.name(),
            poc::large_guest_time_limit()
        )
        .expect("writing to a String");
    }
    preview
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.nlink() != 1 {
        return Err(
            "synthetic draft and review inputs require a singly linked regular file".into(),
        );
    }
    if before.len() > limit as u64 {
        return Err("synthetic draft or review exceeds its byte limit".into());
    }
    let mut bytes = Vec::new();
    (&file)
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("synthetic draft or review exceeds its byte limit".into());
    }
    let after = file.metadata()?;
    if after.nlink() != 1
        || after.len() != before.len()
        || after.len() != bytes.len() as u64
        || (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) != (
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        )
    {
        return Err("synthetic draft or review changed during its read".into());
    }
    Ok(bytes)
}

#[cfg(test)]
#[test]
fn protected_assignment_review_is_exact_and_cannot_authorize_synthetic_launch() -> Result<()> {
    use std::{fs, os::unix::fs::DirBuilderExt, sync::Arc};

    let temporary = tempfile::tempdir()?;
    let root = temporary.path().canonicalize()?;
    let state = root.join("director");
    crate::director::report(Some(&state), true)?;
    crate::director::create_program(&state, OsStr::new("Synthetic review fixture"))?;
    crate::director::create_cell(
        &state,
        OsStr::new("Synthetic review fixture"),
        OsStr::new("Cell"),
    )?;
    let package = root.join("package");
    fs::DirBuilder::new().mode(0o700).create(&package)?;
    let generation = Arc::new(crate::package_release::InstalledGeneration::acquire(
        &package,
    )?);
    let synthetic = VerifiedNativeInstallation {
        generation: Arc::clone(&generation),
        path: package.clone(),
        manifest_digest: [31; 32],
        profile: "review fixture".into(),
        purpose: ReleasePurpose::Synthetic,
    };
    let mut protected = VerifiedNativeInstallation {
        generation,
        path: package,
        manifest_digest: synthetic.manifest_digest,
        profile: synthetic.profile.clone(),
        purpose: ReleasePurpose::Protected,
    };
    let draft = root.join("assignment.json");
    fs::write(
        &draft,
        r#"{"assignment":31,"program":"Synthetic review fixture","cell":"Cell","file":"severity.rs","revision":73,"brief":"Return the fixed fixture value."}"#,
    )?;
    let director = with_verified_state(&state, false, |_, id| Ok(id))?;
    let legacy = review_draft_for(&state, &draft, ReviewAction::Preview, Some(&synthetic))?;
    let native = review_draft_for(&state, &draft, ReviewAction::Preview, Some(&protected))?;
    let capsule = TaskCapsule::new(
        31,
        source_selector("severity.rs", 73)?,
        "Return the fixed fixture value.",
    )?;
    assert_eq!(
        legacy.rendered,
        format!(
            "AREA51 synthetic Assignment review v3\nDirector {}\nProgram Synthetic review fixture | Cell Cell\n{capsule}\nExecution destination {} / {} | review fixture | {} vCPU | {} MiB | {}\nPackage manifest SHA-256 {}\nInference destination in-process deterministic synthetic provider | network disallowed\nDelegation denied\nArchive retrieval denied\nArchive metadata search denied\nArchive proposal denied\n",
            hex(&director),
            std::env::consts::OS,
            std::env::consts::ARCH,
            krun::CPUS,
            krun::MEMORY_MIB,
            poc::native_time_limit(),
            hex(&synthetic.manifest_digest),
        )
    );
    assert!(
        native
            .rendered
            .starts_with("AREA51 protected Native Assignment review v1\n")
    );
    assert!(native.rendered.contains(&format!(
        "Package manifest SHA-256 {}\n",
        hex(&protected.manifest_digest)
    )));
    assert!(
        native
            .rendered
            .contains("Inference recipient requires separate exact Director approval\n")
    );
    assert!(!native.rendered.contains("synthetic provider"));
    assert_ne!(native.review_digest(), legacy.review_digest());

    let review = root.join("review");
    fs::write(&review, &legacy.rendered)?;
    assert!(review_protected(&state, &draft, Some(&review), &synthetic).is_err());
    assert!(review_protected(&state, &draft, Some(&review), &protected).is_err());
    let ledger = Ledger::open_director_read_only(&state)?;
    assert!(ledger.director_assignment(31).is_err());

    fs::write(&review, &native.rendered)?;
    review_protected(&state, &draft, Some(&review), &protected)?;
    let (approved, _) = checked_assignment(&ledger, 31, director, &protected)?;
    assert_eq!(approved.review_digest, native.review_digest());
    assert!(checked_assignment(&ledger, 31, director, &synthetic).is_err());
    protected.manifest_digest = [32; 32];
    assert!(checked_assignment(&ledger, 31, director, &protected).is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn source_publication_rejects_aliased_special_and_oversized_drafts_without_writes() -> Result<()> {
    use std::{ffi::CString, fs, os::unix::fs::symlink};

    let temporary = tempfile::tempdir()?;
    let state = temporary.path().join("director");
    crate::director::report(Some(&state), true)?;
    crate::director::create_program(&state, OsStr::new("Synthetic"))?;
    crate::director::create_cell(&state, OsStr::new("Synthetic"), OsStr::new("Cell"))?;
    let database = state.join("disclosures.sqlite3");
    let before = fs::read(&database)?;

    let contents = "x".repeat(area51::agent::MAX_ARTIFACT_BYTES);
    let draft_bytes = serde_json::to_vec(&serde_json::json!({
        "program":"Synthetic","cell":"Cell","file":"invert.rs","revision":7,"contents":contents,
    }))?;
    let regular = temporary.path().join("source.json");
    fs::write(&regular, &draft_bytes)?;
    let symbolic = temporary.path().join("symbolic.json");
    symlink(&regular, &symbolic)?;
    let alias = temporary.path().join("alias.json");
    fs::hard_link(&regular, &alias)?;
    let pipe = temporary.path().join("pipe.json");
    let pipe_name = CString::new(pipe.as_os_str().as_encoded_bytes())?;
    // SAFETY: the path is NUL-terminated and points into the temporary fixture.
    if unsafe { libc::mkfifo(pipe_name.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let oversized = temporary.path().join("oversized.json");
    let mut oversized_bytes = draft_bytes;
    oversized_bytes.resize(MAX_INPUT_BYTES + 1, b' ');
    fs::write(&oversized, oversized_bytes)?;

    for named in [false, true] {
        let error = publish_source(&state, &symbolic, named).unwrap_err();
        let error = error
            .downcast_ref::<io::Error>()
            .ok_or("symbolic input did not fail on open")?;
        assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
        for rejected in [&regular, &alias, &pipe, temporary.path()] {
            assert_eq!(
                publish_source(&state, rejected, named)
                    .unwrap_err()
                    .to_string(),
                "synthetic draft and review inputs require a singly linked regular file"
            );
        }
        assert_eq!(
            publish_source(&state, &oversized, named)
                .unwrap_err()
                .to_string(),
            "synthetic draft or review exceeds its byte limit"
        );
        assert_eq!(fs::read(&database)?, before);
    }

    fs::remove_file(alias)?;
    publish_source(&state, &regular, false)?;
    publish_source(&state, &regular, true)?;
    let ledger = Ledger::open_read_only(&state)?;
    let scope = Scope {
        program: "Synthetic",
        cell: "Cell",
    };
    let fixed = ledger.reviewable_source(
        scope,
        SourceRevision {
            file: SourceFile::Invert,
            revision: 7,
        },
    )?;
    let named =
        ledger.reviewable_source_bundle(scope, &[NamedSourceRevision::new("invert.rs", 7)?])?;
    let digest: [u8; 32] = Sha256::digest(contents.as_bytes()).into();
    assert_eq!(fixed.body, contents);
    assert_eq!(fixed.digest, digest);
    assert_eq!(named[0].body, contents);
    assert_eq!(named[0].digest, digest);
    Ok(())
}
