//! Managed checkpoint preview, approval and fresh-VM recovery.

use std::{
    fmt::Write as _,
    io::{self, Write},
    path::Path,
};

use area51::agent::ComponentCheck;
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::{self, VerifiedNativeInstallation},
    ledger::{Checkpoint, Ledger, Scope},
    poc,
};

use super::{MAX_INPUT_BYTES, checked_assignment, read_file, with_verified_state};

struct RecoveryReview {
    checkpoint: Checkpoint,
    scope: Scope<String>,
    component_check: Option<ComponentCheck>,
    rendered: String,
}

fn review_exact(
    ledger: &Ledger,
    source: i64,
    director: [u8; 16],
    installation: &VerifiedNativeInstallation,
) -> Result<RecoveryReview> {
    let checkpoint = ledger.director_checkpoint(source)?;
    let (approved, _) = checked_assignment(
        ledger,
        checkpoint.capsule.assignment(),
        director,
        installation,
    )?;
    if approved.has_source_inputs() {
        return Err("source input Assignments require an independent managed native launch".into());
    }
    if approved.capsule != checkpoint.capsule {
        return Err("checkpoint differs from the reviewed Assignment capsule".into());
    }
    ledger.require_director_root(checkpoint.capsule.assignment())?;
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let grant = checkpoint.capsule.grant();
    let component_check = approved.component_check;
    let scope = approved.scope;
    let mut review = format!(
        "AREA51 managed checkpoint review v1\nSource execution {source} | Assignment {}\nProgram {:?} | Cell {:?} | {} revision {}\nDirector {}\nPolicy {}\nPackage manifest SHA-256 {}\nAssignment review SHA-256 {}\nCheckpoint SHA-256 {}\nRestore once into a fresh managed worker\n",
        checkpoint.capsule.assignment(),
        scope.program,
        scope.cell,
        grant.file.filename(),
        grant.revision,
        hex(&director),
        conformance::POLICY,
        hex(&installation.manifest_digest),
        hex(&approved.review_digest),
        hex(&checkpoint.digest),
    );
    if let Some(check) = component_check {
        writeln!(review, "Required fresh component check {}", check.name())?;
    }
    for restriction in ledger.director_checkpoint_restrictions(source)? {
        writeln!(
            review,
            "Requires Program {:?} | Cell {:?}",
            restriction.program, restriction.cell
        )?;
    }
    writeln!(
        review,
        "Exact source bytes {:?}",
        std::str::from_utf8(&checkpoint.contents)?
    )?;
    Ok(RecoveryReview {
        checkpoint,
        scope,
        component_check,
        rendered: review,
    })
}

pub(crate) fn review(state: &Path, source: i64, file: Option<&Path>) -> Result<()> {
    let installation = conformance::installed_native()?;
    with_verified_state(state, file.is_some(), |path, director| {
        if let Some(file) = file {
            let bytes = read_file(file, MAX_INPUT_BYTES)?;
            let mut ledger = Ledger::open_for_launch(path)?;
            let exact = review_exact(&ledger, source, director, &installation)?;
            approve_exact(&mut ledger, source, &exact, &bytes, || Ok(()))?;
            println!("Approved managed checkpoint {source}.");
        } else {
            let ledger = Ledger::open_read_only(path)?;
            let exact = review_exact(&ledger, source, director, &installation)?;
            io::stdout().lock().write_all(exact.rendered.as_bytes())?;
        }
        Ok(())
    })
}

fn approve_exact(
    ledger: &mut Ledger,
    source: i64,
    exact: &RecoveryReview,
    reviewed: &[u8],
    check_session: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if reviewed != exact.rendered.as_bytes() {
        return Err("reviewed managed checkpoint differs from the exact stored checkpoint".into());
    }
    ledger.approve_director_checkpoint(
        source,
        &exact.checkpoint.digest,
        &Sha256::digest(reviewed).into(),
        check_session,
    )
}

pub(crate) fn browser_review(
    state: &Path,
    identity: [u8; 16],
    program: &str,
    source: i64,
    approved: Option<&str>,
    check_session: impl FnOnce() -> Result<()>,
) -> Result<String> {
    with_verified_state(state, approved.is_some(), |path, director| {
        if director != identity {
            return Err("Director identity changed. Reopen the checkpoint review.".into());
        }
        let mut ledger = if approved.is_some() {
            Ledger::open_for_launch(path)?
        } else {
            Ledger::open_read_only(path)?
        };
        ledger.require_checkpoint_program(source, program)?;
        let installation = conformance::installed_native()?;
        let exact = review_exact(&ledger, source, director, &installation)?;
        if exact.scope.program != program {
            return Err("checkpoint differs from the selected Program".into());
        }
        if let Some(reviewed) = approved {
            approve_exact(
                &mut ledger,
                source,
                &exact,
                reviewed.as_bytes(),
                check_session,
            )?;
        }
        Ok(exact.rendered)
    })
}

pub(crate) fn handoff(state: &Path, source: i64) -> Result<()> {
    with_verified_state(state, true, |path, _| {
        let (scope, revision) = Ledger::open_for_launch(path)?.stage_checkpoint_handoff(source)?;
        println!(
            "Prepared selectable named source {}@{} in Program {:?} | Cell {:?}\n  Origin checkpoint execution {source}\n  SHA-256 {}\n  Select this revision in a fresh Assignment review.",
            revision.target.name(),
            revision.target.revision(),
            scope.program,
            scope.cell,
            super::hex(&revision.digest)
        );
        Ok(())
    })
}

pub(crate) fn restore(state: &Path, source: i64, gate: Option<&Path>) -> Result<()> {
    let installation = conformance::installed_native()?;
    let (mut ledger, exact, review, director) =
        with_verified_state(state, false, |path, director| {
            let ledger = Ledger::open_for_launch(path)?;
            let exact = review_exact(&ledger, source, director, &installation)?;
            let review = Sha256::digest(exact.rendered.as_bytes()).into();
            ledger.require_director_checkpoint_review(source, &exact.checkpoint.digest, &review)?;
            Ok((ledger, exact, review, director))
        })?;
    poc::commission_director_assignment(
        state,
        &installation,
        &mut ledger,
        &exact.checkpoint.capsule,
        Scope {
            program: exact.scope.program.as_str(),
            cell: exact.scope.cell.as_str(),
        },
        poc::CommissionOptions {
            director: Some(director),
            component_check: exact.component_check,
            synthetic_gate: gate,
            restore: Some(poc::CheckpointRestore {
                source,
                checkpoint: &exact.checkpoint,
                review,
            }),
            ..Default::default()
        },
    )
}
