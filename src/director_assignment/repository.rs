//! Director review for a bounded repository assignment.

use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use area51::{
    repository_capsule::{RepositoryCapsule, RepositoryInput, RepositoryOutput, RepositoryPath},
    source_bundle::NamedSourceRevision,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Result, director_checkout::escape_json_for_terminal};

use super::{
    Ledger, MAX_INPUT_BYTES, Scope, conformance, hex, organization_name, read_file,
    with_verified_state,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    assignment: u32,
    program: String,
    cell: String,
    output: String,
    output_revision: u32,
    inputs: Vec<Input>,
    brief: String,
    expires_at: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    path: String,
    name: String,
    revision: u32,
}

pub(crate) fn review(state: &Path, draft: &Path, approved: Option<&Path>) -> Result<()> {
    let installation = conformance::installed_native()?;
    review_with_manifest(
        state,
        draft,
        approved,
        &installation.manifest_digest,
        &mut io::stdout().lock(),
    )
}

fn review_with_manifest(
    state: &Path,
    draft: &Path,
    approved: Option<&Path>,
    manifest_digest: &[u8; 32],
    terminal: &mut impl Write,
) -> Result<()> {
    let draft: Draft = serde_json::from_slice(&read_file(draft, MAX_INPUT_BYTES)?)
        .map_err(|_| "invalid repository Assignment draft")?;
    let scope = Scope {
        program: organization_name(OsStr::new(&draft.program))?,
        cell: organization_name(OsStr::new(&draft.cell))?,
    };
    with_verified_state(state, approved.is_some(), |state, director| {
        let ledger = if approved.is_some() {
            Ledger::open_for_launch(state)?
        } else {
            Ledger::open_read_only(state)?
        };
        ledger.require_cell(scope)?;
        let mut selected = draft
            .inputs
            .iter()
            .map(|input| {
                Ok((
                    NamedSourceRevision::new(&input.name, input.revision)?,
                    RepositoryPath::new(&input.path)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        selected.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let names: Vec<_> = selected.iter().map(|(name, _)| name.clone()).collect();
        let sources = ledger.reviewable_source_bundle(scope, &names)?;
        let output_path = RepositoryPath::new(&draft.output)?;
        let mut inputs = selected
            .iter()
            .zip(&sources)
            .map(|((target, path), source)| {
                RepositoryInput::new(path.clone(), target.clone(), source.digest)
            })
            .collect::<Vec<_>>();
        let base = *inputs
            .iter()
            .find(|input| input.path() == &output_path)
            .ok_or("the path to replace must have an explicitly reviewed base revision")?
            .sha256();
        inputs.sort_unstable_by(|left, right| left.path().cmp(right.path()));
        let capsule = RepositoryCapsule::new(
            draft.assignment,
            RepositoryOutput::new(output_path, draft.output_revision, base)?,
            inputs,
            &draft.brief,
        )?;
        let encoded = render_review(
            director,
            scope,
            &capsule,
            &sources,
            draft.expires_at,
            manifest_digest,
        )?;
        if let Some(approved) = approved {
            if read_file(approved, 96 * 1024)? != encoded.as_bytes() {
                return Err("repository Assignment differs from the exact review".into());
            }
            let digest = Sha256::digest(encoded).into();
            ledger.approve_repository_assignment(
                director,
                scope,
                &capsule,
                &digest,
                draft.expires_at,
            )?;
            let receipt = ledger.approved_repository_assignment(director, capsule.assignment())?;
            writeln!(
                terminal,
                "Approved repository Assignment {} for {}/{} | {} inputs | review SHA-256 {} | expiry {}",
                receipt.capsule.assignment(),
                receipt.scope.program,
                receipt.scope.cell,
                receipt.sources.len(),
                hex(&receipt.review_digest),
                receipt
                    .expires_at
                    .map_or_else(|| "none".into(), |expiry| expiry.to_string())
            )?;
        } else {
            terminal.write_all(encoded.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn require_installation_review(
    director: [u8; 16],
    approved: &crate::ledger::ApprovedRepositoryAssignment,
    installation: &conformance::VerifiedNativeInstallation,
) -> Result<()> {
    if installation.purpose != crate::package_release::ReleasePurpose::Synthetic {
        return Err("synthetic repository runtime requires a synthetic installation".into());
    }
    let review = render_review(
        director,
        Scope {
            program: &approved.scope.program,
            cell: &approved.scope.cell,
        },
        &approved.capsule,
        &approved.sources,
        approved.expires_at,
        &installation.manifest_digest,
    )?;
    if <[u8; 32]>::from(Sha256::digest(review)) != approved.review_digest {
        return Err(
            "repository Assignment approval does not match this installation and policy".into(),
        );
    }
    Ok(())
}

pub(crate) fn render_review(
    director: [u8; 16],
    scope: Scope<&str>,
    capsule: &RepositoryCapsule,
    sources: &[crate::ledger::ReviewedNamedSource],
    expires_at: Option<i64>,
    manifest_digest: &[u8; 32],
) -> Result<String> {
    let files = capsule
        .inputs()
        .iter()
        .map(|input| {
            let source = sources
                .iter()
                .find(|source| &source.target == input.source() && &source.digest == input.sha256())
                .ok_or("repository input has no exact reviewable source")?;
            Ok(serde_json::json!({
                "path": input.path().as_str(),
                "name": input.source().name(),
                "revision": input.source().revision(),
                "sha256": hex(input.sha256()),
                "contents": source.body,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let encoded = serde_json::to_string_pretty(&serde_json::json!({
        "format": "area51-synthetic-repository-assignment-review-v1",
        "director": hex(&director),
        "assignment": capsule.assignment(),
        "program": scope.program,
        "cell": scope.cell,
        "installed_manifest": hex(manifest_digest),
        "policy": conformance::POLICY,
        "expires_at": expires_at,
        "capsule_sha256": hex(&Sha256::digest(capsule.encode()?)),
        "brief": capsule.brief(),
        "inputs": files,
        "output": {
            "path": capsule.output().path().as_str(),
            "revision": capsule.output().revision(),
            "base_sha256": hex(capsule.output().base_sha256()),
        },
    }))?;
    let mut encoded = escape_json_for_terminal(&encoded);
    encoded.push('\n');
    Ok(encoded)
}

pub(crate) fn rehearse(
    state: &Path,
    assignment: &OsStr,
    replacement: &Path,
    child: Option<&OsStr>,
) -> Result<()> {
    let assignment = super::assignment_id(assignment)?;
    let child = child.map(super::assignment_id).transpose()?;
    let installation = conformance::installed_native()?;
    let (state, director, approved, child) =
        with_verified_state(state, false, |state, director| {
            let ledger = Ledger::open_director_read_only(state)?;
            let child = child
                .map(|id| ledger.approved_repository_assignment(director, id))
                .transpose()?;
            Ok((
                state.to_owned(),
                director,
                ledger.approved_repository_assignment(director, assignment)?,
                child,
            ))
        })?;
    let exact = read_file(replacement, area51::agent::MAX_ARTIFACT_BYTES)?;
    crate::poc::repository_native::rehearse(
        &state,
        director,
        &approved,
        &installation,
        &exact,
        child.as_ref(),
    )
}

pub(crate) fn review_commission(
    state: &Path,
    parent: &OsStr,
    child: &OsStr,
    approved: Option<&Path>,
) -> Result<()> {
    let parent = super::assignment_id(parent)?;
    let child = super::assignment_id(child)?;
    let installation = conformance::installed_native()?;
    with_verified_state(state, approved.is_some(), |path, director| {
        let mut ledger = if approved.is_some() {
            Ledger::open_for_launch(path)?
        } else {
            Ledger::open_director_read_only(path)?
        };
        let parent = ledger.approved_repository_assignment(director, parent)?;
        let child = ledger.approved_repository_assignment(director, child)?;
        require_installation_review(director, &parent, &installation)?;
        require_installation_review(director, &child, &installation)?;
        if !crate::ledger::repository_commission::attenuates(&parent, &child) {
            return Err(
                "repository Commission requires a same-Cell child with an exact input subset"
                    .into(),
            );
        }
        let encoded = serde_json::to_string_pretty(&serde_json::json!({
            "format": "area51-synthetic-repository-commission-v1",
            "director": hex(&director),
            "program": parent.scope.program,
            "cell": parent.scope.cell,
            "parent": parent.capsule.assignment(),
            "parent_review_sha256": hex(&parent.review_digest),
            "child": child.capsule.assignment(),
            "child_review_sha256": hex(&child.review_digest),
            "installed_manifest": hex(&installation.manifest_digest),
            "policy": conformance::POLICY,
            "limit": 1,
            "child_operations": ["exact source reads", "check receipt"],
        }))?;
        let mut review = escape_json_for_terminal(&encoded);
        review.push('\n');
        if let Some(approved) = approved {
            if read_file(approved, MAX_INPUT_BYTES)? != review.as_bytes() {
                return Err("repository Commission differs from the exact review".into());
            }
            ledger.approve_repository_commission(
                director,
                &parent,
                &child,
                &Sha256::digest(review).into(),
            )?;
            println!(
                "Approved repository Commission for Assignment {} and check child {}.",
                parent.capsule.assignment(),
                child.capsule.assignment()
            );
        } else {
            io::stdout().lock().write_all(review.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn patch_preview(state: &Path, checkout: &Path, execution: &OsStr) -> Result<()> {
    let execution = super::execution_id(execution)?;
    with_verified_state(state, false, |state, _| {
        let artifact = Ledger::open_director_read_only(state)?.repository_artifact(execution)?;
        if artifact.execution != execution || artifact.restrictions.is_empty() {
            return Err("repository artifact has no exact execution provenance".into());
        }
        let checkout = crate::director_checkout::Checkout::open(checkout)?;
        let preview = crate::director_checkout_patch::preview(
            &checkout,
            artifact.capsule.output(),
            &artifact.contents,
            &artifact.digest,
        )?;
        io::stdout().lock().write_all(&preview)?;
        Ok(())
    })
}

#[cfg(test)]
#[test]
fn repository_review_matches_exact_installation_revision_and_cell() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};

    let temp = tempfile::tempdir()?;
    let state = temp.path().join("state");
    crate::director::report(Some(&state), true)?;
    let program = OsStr::new("ThreeLocks");
    crate::director::create_program(&state, program)?;
    crate::director::create_cell(&state, program, OsStr::new("Rules"))?;
    crate::director::create_cell(&state, program, OsStr::new("Puzzles"))?;
    let ledger = Ledger::open_for_launch(&state)?;
    ledger.publish_named_source(
        Scope {
            program: "ThreeLocks",
            cell: "Rules",
        },
        &NamedSourceRevision::new("rules.rs", 1)?,
        "// exact base\n",
    )?;
    ledger.publish_named_source(
        Scope {
            program: "ThreeLocks",
            cell: "Puzzles",
        },
        &NamedSourceRevision::new("puzzles.rs", 1)?,
        "// separate input\n",
    )?;
    let draft = temp.path().join("draft.json");
    let original = r#"{"assignment":700,"program":"ThreeLocks","cell":"Rules",
        "brief":"Update scoring.","output":"src/rules.rs","output_revision":2,
        "inputs":[{"path":"src/rules.rs","name":"rules.rs","revision":1}]}"#;
    fs::write(&draft, original)?;
    fs::set_permissions(&draft, fs::Permissions::from_mode(0o600))?;
    let mut preview = Vec::new();
    review_with_manifest(&state, &draft, None, &[1; 32], &mut preview)?;
    let view: serde_json::Value = serde_json::from_slice(&preview)?;
    assert_eq!(view["inputs"][0]["contents"], "// exact base\n");
    let reviewed = temp.path().join("review.json");
    fs::write(&reviewed, preview)?;
    fs::set_permissions(&reviewed, fs::Permissions::from_mode(0o600))?;
    assert!(
        review_with_manifest(&state, &draft, Some(&reviewed), &[2; 32], &mut io::sink()).is_err()
    );
    fs::write(
        &draft,
        original.replace("rules.rs\",\"revision", "puzzles.rs\",\"revision"),
    )?;
    assert!(review_with_manifest(&state, &draft, None, &[1; 32], &mut io::sink()).is_err());
    fs::write(&draft, original)?;
    review_with_manifest(&state, &draft, Some(&reviewed), &[1; 32], &mut io::sink())?;
    let mut catalog = Vec::new();
    ledger.write_organization(&mut catalog)?;
    assert!(std::str::from_utf8(&catalog)?.contains("    Repository Assignment 700"));
    Ok(())
}
