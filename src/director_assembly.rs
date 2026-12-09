//! Director-approved compilation of three managed synthetic component artifacts.

pub(crate) mod patch_verifier;
pub(crate) mod repository;

use std::{
    ffi::OsString,
    fmt::Write as _,
    io::{self, Write},
    path::Path,
};

use crate::{
    Result, conformance,
    director::with_verified_state,
    director_assignment::{execution_id, read_file},
    ledger::{Artifact, Ledger, ManagedAssemblyStart},
    poc,
    scratch::ScratchRoot,
};

pub(crate) enum Action<'a> {
    Preview,
    Approve(&'a Path),
    Run,
    ConsoleRun {
        director: [u8; 16],
        reviewed: &'a str,
        recorded: &'a mut dyn FnMut(i64),
    },
    CrashBeforeStaging(&'a Path),
}

pub(crate) struct Selection([i64; 3]);

impl Selection {
    pub(crate) fn parse(executions: &[OsString]) -> Result<Self> {
        let [clamp, invert, severity] = executions else {
            return Err("select exactly three managed Assembly executions".into());
        };
        Ok(Self([
            execution_id(clamp)?,
            execution_id(invert)?,
            execution_id(severity)?,
        ]))
    }
}

struct Manifest {
    rendered: String,
    artifacts: Vec<Artifact>,
    program: String,
}

fn render(
    ledger: &Ledger,
    selection: &Selection,
    director: [u8; 16],
    installation: &conformance::VerifiedNativeInstallation,
    compiler: &conformance::VerifiedAssemblyCompiler,
) -> Result<Manifest> {
    let program = ledger.require_managed_assembly_program(&selection.0)?;
    let executions = selection.0.map(|id| OsString::from(id.to_string()));
    let (selected, artifacts) = poc::assembly_manifest(ledger, &executions, true)?;
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let rendered = format!(
        "AREA51 Director Assembly review v2\nDirector {}\nProgram {:?}\nPackage manifest SHA-256 {}\nCompiler overlay SHA-256 {}\nPolicy {} | synthetic compiler in a separate microVM with managed confinement\n{selected}",
        hex(&director),
        program,
        hex(&installation.manifest_digest),
        hex(&compiler.overlay_digest),
        conformance::POLICY,
    );
    Ok(Manifest {
        rendered,
        artifacts,
        program,
    })
}

fn approve_exact(
    ledger: &Ledger,
    reviewed: &[u8],
    current_manifest: &str,
    check_session: impl FnOnce() -> Result<()>,
) -> Result<()> {
    require_exact_manifest(reviewed, current_manifest)?;
    ledger.approve_assembly_checked(reviewed, check_session)
}

fn require_exact_manifest(reviewed: &[u8], current_manifest: &str) -> Result<()> {
    if reviewed != current_manifest.as_bytes() {
        return Err(
            "reviewed Director Assembly manifest differs from the selected artifacts".into(),
        );
    }
    Ok(())
}

fn require_console_director(current: [u8; 16], expected: [u8; 16]) -> Result<()> {
    if current != expected {
        return Err("Director identity changed. Reopen the console.".into());
    }
    Ok(())
}

pub(crate) fn preview_for_director(
    state: &Path,
    selection: &Selection,
    identity: [u8; 16],
) -> Result<String> {
    let installation = conformance::installed_native()?;
    let compiler = conformance::verify_installed_assembly_compiler(&installation)?;
    with_verified_state(state, false, |path, director| {
        if director != identity {
            return Err("Director identity changed. Reopen the review session.".into());
        }
        let ledger = Ledger::open_read_only(path)?;
        Ok(render(&ledger, selection, director, &installation, &compiler)?.rendered)
    })
}

pub(crate) fn approve_for_director(
    state: &Path,
    selection: &Selection,
    identity: [u8; 16],
    reviewed: &str,
    check_session: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let installation = conformance::installed_native()?;
    let compiler = conformance::verify_installed_assembly_compiler(&installation)?;
    with_verified_state(state, true, |path, director| {
        if director != identity {
            return Err("Director identity changed. Reopen the review session.".into());
        }
        let ledger = Ledger::open_for_launch(path)?;
        let current = render(&ledger, selection, director, &installation, &compiler)?;
        approve_exact(
            &ledger,
            reviewed.as_bytes(),
            &current.rendered,
            check_session,
        )
    })
}

pub(crate) fn integrate(state: &Path, executions: &[OsString], action: Action<'_>) -> Result<()> {
    let selection = Selection::parse(executions)?;
    integrate_selected(state, &selection, action)
}

pub(crate) fn run_for_director(
    state: &Path,
    selection: &Selection,
    director: [u8; 16],
    reviewed: &str,
    recorded: &mut dyn FnMut(i64),
) -> Result<()> {
    integrate_selected(
        state,
        selection,
        Action::ConsoleRun {
            director,
            reviewed,
            recorded,
        },
    )
}

fn integrate_selected(state: &Path, selection: &Selection, mut action: Action<'_>) -> Result<()> {
    let installation = conformance::installed_native()?;
    let compiler = conformance::verify_installed_assembly_compiler(&installation)?;
    let pending = with_verified_state(
        state,
        !matches!(action, Action::Preview),
        |path, director| {
            if let Action::ConsoleRun {
                director: session, ..
            } = &action
            {
                require_console_director(director, *session)?;
            }
            let ledger = if matches!(action, Action::Preview) {
                Ledger::open_read_only(path)?
            } else {
                Ledger::open_for_launch(path)?
            };
            let manifest = render(&ledger, selection, director, &installation, &compiler)?;
            let rendered = &manifest.rendered;
            match &action {
                Action::Preview => io::stdout().lock().write_all(rendered.as_bytes())?,
                Action::Approve(reviewed) => {
                    let input = read_file(reviewed, 32 * 1024)?;
                    approve_exact(&ledger, &input, rendered, || Ok(()))?;
                    println!("Approved the exact Director Assembly manifest.");
                }
                Action::Run | Action::CrashBeforeStaging(_) | Action::ConsoleRun { .. } => {
                    if let Action::ConsoleRun { reviewed, .. } = &action {
                        require_exact_manifest(reviewed.as_bytes(), rendered)?;
                    }
                    ledger.require_approved_assembly(rendered.as_bytes())?;
                    return Ok(Some((path.to_path_buf(), manifest, director)));
                }
            }
            Ok(None)
        },
    )?;
    if let Some((path, manifest, director)) = pending {
        let mut reservation = ScratchRoot::open_checked(&path, Some(director))
            .and_then(|scratch| scratch.create_for_program(&manifest.program, true));
        let (ledger, run) = with_verified_state(&path, true, |path, identity| {
            if identity != director {
                return Err("Director identity changed before Assembly launch".into());
            }
            let ledger = Ledger::open_for_launch(path)?;
            let start = match &mut reservation {
                Ok(directory) => {
                    // A crash or ambiguous commit must leave the reservation for recovery.
                    directory.preserve_for_recovery();
                    ManagedAssemblyStart::Reserved(directory.assembly_binding()?)
                }
                Err(_) => ManagedAssemblyStart::Rejected,
            };
            let run = ledger.begin_managed_assembly(
                manifest.rendered.as_bytes(),
                &manifest.program,
                &manifest.artifacts,
                start,
            )?;
            Ok((ledger, run))
        })?;
        if let Action::ConsoleRun { recorded, .. } = &mut action {
            recorded(run);
        }
        let directory =
            reservation.map_err(|error| format!("Director Assembly run {run} failed: {error}"))?;
        poc::execute_managed_assembly(
            &path,
            &installation,
            &compiler,
            &manifest.artifacts,
            poc::ReviewedAssemblyLaunch {
                reservation: (directory, &ledger, run),
                crash_observer: match action {
                    Action::CrashBeforeStaging(root) => Some(root),
                    _ => None,
                },
            },
            director,
        )
        .map_err(|error| format!("Director Assembly run {run} failed: {error}"))?;
        println!("Completed Director Assembly run {run}.");
    }
    Ok(())
}

pub(crate) fn observe_crash_fixture_scratch(
    state: &Path,
    selections: &[OsString],
    run: i64,
) -> Result<String> {
    let selection = Selection::parse(selections)?;
    with_verified_state(state, false, |path, _| {
        Ledger::open_read_only(path)?.pending_assembly_fixture_scratch(run, selection.0)
    })
}

#[cfg(test)]
#[test]
fn assembly_approval_requires_exact_manifest_and_live_session() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let ledger = Ledger::create_or_open(&directory.path().join("ledger"))?;
    let manifest = "synthetic Director manifest";
    assert!(approve_exact(&ledger, b"changed", manifest, || Ok(())).is_err());
    assert!(ledger.begin_assembly(manifest.as_bytes(), true).is_err());
    assert!(
        approve_exact(&ledger, manifest.as_bytes(), manifest, || {
            Err("test session expired before commit".into())
        })
        .is_err()
    );
    assert!(ledger.begin_assembly(manifest.as_bytes(), true).is_err());
    approve_exact(&ledger, manifest.as_bytes(), manifest, || Ok(()))?;
    ledger.begin_assembly(manifest.as_bytes(), true)?;
    Ok(())
}

#[cfg(test)]
#[test]
fn console_assembly_launch_requires_current_director_and_exact_review() -> Result<()> {
    let session = [11; 16];
    require_console_director(session, session)?;
    assert!(require_console_director([12; 16], session).is_err());
    let exact = "fixed reviewed Assembly manifest\n";
    require_exact_manifest(exact.as_bytes(), exact)?;
    assert!(require_exact_manifest(exact.trim_end().as_bytes(), exact).is_err());
    assert!(require_exact_manifest(exact.as_bytes(), "replacement package or input\n").is_err());
    Ok(())
}

// Preserve line breaks and escape the remaining nonprintable bytes for both displays.
pub(crate) fn display_guest_diagnostic(bytes: &[u8]) -> String {
    let mut text = String::new();
    for &byte in bytes {
        match byte {
            b'\n' => text.push('\n'),
            b'\\' => text.push_str("\\\\"),
            0x20..=0x7e => text.push(char::from(byte)),
            _ => write!(text, "\\x{byte:02x}").expect("writing to a String cannot fail"),
        }
    }
    text
}
