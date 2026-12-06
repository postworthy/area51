//! Review and stage individually selected checkout files as immutable named revisions.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use area51::{
    agent::MAX_ARTIFACT_BYTES,
    source_bundle::{self, NamedSourceRevision},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    director_checkout::{Checkout, escape_json_for_terminal},
};

use super::{
    Ledger, MAX_INPUT_BYTES, Scope, hex, organization_name, read_file, with_verified_state,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    program: String,
    cell: String,
    files: Vec<Selector>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selector {
    path: String,
    name: String,
    revision: u32,
}

#[derive(Serialize)]
struct CheckoutReview<'a> {
    format: &'static str,
    director: String,
    program: &'a str,
    cell: &'a str,
    files: Vec<FileReview<'a>>,
}

#[derive(Serialize)]
struct FileReview<'a> {
    path: &'a str,
    name: &'a str,
    revision: u32,
    sha256: String,
    contents: &'a str,
}

pub(crate) fn review(
    state: &Path,
    root: &Path,
    selection: &Path,
    approved: Option<&Path>,
) -> Result<()> {
    let selection: Selection = serde_json::from_slice(&read_file(selection, MAX_INPUT_BYTES)?)
        .map_err(|_| "invalid checkout selection")?;
    let scope = Scope {
        program: organization_name(OsStr::new(&selection.program))?,
        cell: organization_name(OsStr::new(&selection.cell))?,
    };
    with_verified_state(state, approved.is_some(), |state, director| {
        let ledger = if approved.is_some() {
            Ledger::open_for_launch(state)?
        } else {
            Ledger::open_read_only(state)?
        };
        ledger.require_cell(scope)?;
        let (encoded, inputs) = prepare(root, director, scope, &selection.files)?;
        if let Some(approval) = approved {
            // The review quotes exact text as JSON. Escaping may expand the staged byte count.
            if read_file(approval, 64 * 1024)? != encoded {
                return Err("checkout files or selection differ from the exact review".into());
            }
            let entries = inputs
                .iter()
                .map(|(target, body)| (target, body.as_slice()))
                .collect::<Vec<_>>();
            ledger.publish_named_sources(scope, &entries)?;
            println!(
                "Staged {} reviewed checkout files for {}/{}.",
                entries.len(),
                scope.program,
                scope.cell
            );
        } else {
            io::stdout().lock().write_all(&encoded)?;
        }
        Ok(())
    })
}

type CheckoutInputs = Vec<(NamedSourceRevision, Vec<u8>)>;

fn prepare(
    root: &Path,
    director: [u8; 16],
    scope: Scope<&str>,
    selectors: &[Selector],
) -> Result<(Vec<u8>, CheckoutInputs)> {
    if !(1..=source_bundle::MAX_BUNDLE_FILES).contains(&selectors.len()) {
        return Err("checkout selection must contain one to four files".into());
    }
    let mut paths = BTreeSet::new();
    let mut selectors = selectors
        .iter()
        .map(|selector| {
            if !paths.insert(selector.path.to_ascii_lowercase()) {
                return Err(
                    "checkout paths must be unique even on case-insensitive filesystems".into(),
                );
            }
            Ok((
                NamedSourceRevision::new(&selector.name, selector.revision)?,
                selector,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    selectors.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    if selectors
        .windows(2)
        .any(|pair| pair[0].0.name() == pair[1].0.name())
    {
        return Err("checkout source names must be unique".into());
    }
    let checkout = Checkout::open(root)?;
    let inputs = selectors
        .iter()
        .map(|(target, selection)| {
            Ok((
                target.clone(),
                checkout.read(&selection.path, MAX_ARTIFACT_BYTES)?,
            ))
        })
        .collect::<Result<CheckoutInputs>>()?;
    let sources = inputs
        .iter()
        .map(|(target, body)| (target, body.as_slice()))
        .collect::<Vec<_>>();
    source_bundle::validate(&sources)?;
    let files = selectors
        .iter()
        .zip(&sources)
        .map(|((_, selector), (target, body))| {
            Ok(FileReview {
                path: &selector.path,
                name: target.name(),
                revision: target.revision(),
                sha256: hex(&Sha256::digest(body)),
                contents: std::str::from_utf8(body)?,
            })
        })
        .collect::<Result<_>>()?;
    let encoded = serde_json::to_string_pretty(&CheckoutReview {
        format: "area51-checkout-review-v1",
        director: hex(&director),
        program: scope.program,
        cell: scope.cell,
        files,
    })?;
    let mut encoded = escape_json_for_terminal(&encoded);
    encoded.push('\n');
    Ok((encoded.into_bytes(), inputs))
}

#[cfg(test)]
#[test]
fn checkout_approval_is_exact_and_import_is_atomic() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};

    let temp = tempfile::tempdir()?;
    let state = temp.path().join("state");
    let program = OsStr::new("Synthetic");
    let cell = OsStr::new("Rules");
    crate::director::report(Some(&state), true)?;
    crate::director::create_program(&state, program)?;
    crate::director::create_cell(&state, program, cell)?;
    let scope = Scope {
        program: "Synthetic",
        cell: "Rules",
    };

    let root = temp.path().join("checkout");
    fs::create_dir_all(root.join("src"))?;
    fs::write(root.join("src/alpha.rs"), "const ALPHA: u8 = 1;\r\n")?;
    fs::write(root.join("src/zulu.rs"), "const ZULU: u8 = 2;\n")?;
    let selection = temp.path().join("selection.json");
    fs::write(
        &selection,
        br#"{
        "program":"Synthetic","cell":"Rules","files":[
        {"path":"src/zulu.rs","name":"zulu.rs","revision":4},
        {"path":"src/alpha.rs","name":"alpha.rs","revision":3}]
    }"#,
    )?;
    fs::set_permissions(&selection, fs::Permissions::from_mode(0o600))?;
    let draft: Selection = serde_json::from_slice(&fs::read(&selection)?)?;
    let (encoded, _) = with_verified_state(&state, false, |_, director| {
        prepare(&root, director, scope, &draft.files)
    })?;
    let approval = temp.path().join("review.json");
    fs::write(&approval, encoded)?;
    fs::set_permissions(&approval, fs::Permissions::from_mode(0o600))?;

    let alpha = NamedSourceRevision::new("alpha.rs", 3)?;
    let zulu = NamedSourceRevision::new("zulu.rs", 4)?;
    fs::write(root.join("src/zulu.rs"), "changed\n")?;
    assert!(review(&state, &root, &selection, Some(&approval)).is_err());
    let ledger = Ledger::open_for_launch(&state)?;
    assert!(
        ledger
            .reviewable_source_bundle(scope, std::slice::from_ref(&alpha))
            .is_err()
    );
    ledger.publish_named_source(scope, &zulu, "different existing revision\n")?;
    fs::write(root.join("src/zulu.rs"), "const ZULU: u8 = 2;\n")?;
    assert!(review(&state, &root, &selection, Some(&approval)).is_err());
    assert!(
        ledger
            .reviewable_source_bundle(scope, std::slice::from_ref(&alpha))
            .is_err()
    );

    let selection_bytes =
        fs::read_to_string(&selection)?.replace("\"revision\":4", "\"revision\":5");
    fs::write(&selection, selection_bytes)?;
    let draft: Selection = serde_json::from_slice(&fs::read(&selection)?)?;
    let (encoded, _) = with_verified_state(&state, false, |_, director| {
        prepare(&root, director, scope, &draft.files)
    })?;
    fs::write(&approval, encoded)?;
    review(&state, &root, &selection, Some(&approval))?;
    let reviews = ledger
        .reviewable_source_bundle(scope, &[alpha, NamedSourceRevision::new("zulu.rs", 5)?])?;
    assert_eq!(reviews[0].body, "const ALPHA: u8 = 1;\r\n");
    assert_eq!(reviews[1].body, "const ZULU: u8 = 2;\n");
    Ok(())
}
