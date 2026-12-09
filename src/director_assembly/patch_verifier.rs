//! Director-only review and run of a quarantined repository patch verifier.

use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    path::Path,
};

use area51::repository_capsule::{MAX_PATCH_INPUTS, RepositoryPath};
use sha2::{Digest, Sha256};

use crate::{
    Result, conformance,
    director::with_verified_state,
    director_assignment::{execution_id, read_file},
    ledger::{Ledger, repository_patch::PatchVerifierReview},
    package_release::digest_hex,
};

pub(crate) enum Action<'a> {
    Preview,
    Approve(&'a Path),
    Run,
}

pub(crate) fn command(
    state: &Path,
    execution: &OsStr,
    entry: &OsStr,
    sources: &[OsString],
    action: Action<'_>,
) -> Result<()> {
    let execution = execution_id(execution)?;
    if !(1..=MAX_PATCH_INPUTS).contains(&sources.len()) {
        return Err("patch verifier requires bounded explicit Rust paths".into());
    }
    let parse = |value: &OsStr| -> Result<RepositoryPath> {
        Ok(RepositoryPath::new(
            value
                .to_str()
                .ok_or("patch verifier requires UTF-8 paths")?,
        )?)
    };
    let entry = parse(entry)?;
    let paths = sources
        .iter()
        .map(|s| parse(s))
        .collect::<Result<Vec<_>>>()?;
    let exact = match action {
        Action::Approve(path) => Some(read_file(path, 64 * 1024)?),
        _ => None,
    };
    let installation = conformance::installed_native()?;
    let package = installation.manifest_digest;
    let compiler = conformance::verify_installed_assembly_compiler(&installation)?.overlay_digest;
    let (state, ledger, review) = with_verified_state(
        state,
        matches!(action, Action::Approve(_)),
        |path, director| {
            let ledger = match action {
                Action::Preview => Ledger::open_director_read_only(path)?,
                _ => Ledger::open_for_launch(path)?,
            };
            let review = ledger.preview_repository_patch_verifier(
                director, execution, &entry, &paths, package, compiler,
            )?;
            if let Some(saved) = exact {
                let current = render(execution, package, compiler, &review)?;
                if saved != current.as_bytes() {
                    return Err(
                        "patch verifier approval differs from the saved exact review".into(),
                    );
                }
                ledger.approve_exact_repository_patch_verifier(&review, review.digest())?;
            }
            Ok((path.to_owned(), ledger, review))
        },
    )?;
    match action {
        Action::Preview => print!("{}", render(execution, package, compiler, &review)?),
        Action::Approve(_) => println!("Approved patch verification for execution {execution}."),
        Action::Run => {
            ledger.execute_patch_verifier(&state, &installation, &review)?;
            println!(
                "Patch execution {execution}: isolated Rust tests reported pass. Batch published."
            );
        }
    }
    Ok(())
}

fn render(
    execution: i64,
    package: [u8; 32],
    compiler: [u8; 32],
    review: &PatchVerifierReview,
) -> Result<String> {
    let mut out = String::new();
    writeln!(out, "AREA51 patch verifier review v1")?;
    writeln!(out, "Execution: {execution}")?;
    writeln!(
        out,
        "Candidate manifest: {}",
        digest_hex(&review.manifest())
    )?;
    writeln!(out, "Runtime package: {}", digest_hex(&package))?;
    writeln!(out, "Compiler overlay: {}", digest_hex(&compiler))?;
    writeln!(
        out,
        "Recipe: isolated Rust 2024 tests, no arbitrary command or provider call"
    )?;
    writeln!(out, "Entry: {}", review.plan().entry())?;
    for (path, body) in review.plan().files() {
        writeln!(
            out,
            "  {path} | {} bytes | SHA-256 {}",
            body.len(),
            digest_hex(&Sha256::digest(body))
        )?;
    }
    writeln!(out, "Review binding: {}", digest_hex(&review.digest()))?;
    Ok(out)
}
