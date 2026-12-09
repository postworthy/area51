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

const DEFAULT_CHECKOUT_FILE_BYTES: usize = 20 * 1024 * 1024;
const MAX_CHECKOUT_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHECKOUT_SCAN_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHECKOUT_REVIEW_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    program: String,
    cell: String,
    files: Vec<Selector>,
    limits: Option<CheckoutLimits>,
    auto_grow_to: Option<CheckoutGrowth>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selector {
    path: String,
    name: String,
    revision: u32,
    range: Option<ByteRange>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ByteRange {
    offset: usize,
    length: usize,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct CheckoutLimits {
    files: usize,
    checkout_file_bytes: usize,
    checkout_scan_bytes: usize,
    staged_file_bytes: usize,
    staged_bundle_bytes: usize,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckoutGrowth {
    files: Option<usize>,
    checkout_file_bytes: Option<usize>,
    checkout_scan_bytes: Option<usize>,
    staged_file_bytes: Option<usize>,
    staged_bundle_bytes: Option<usize>,
}

impl CheckoutGrowth {
    fn over(self, defaults: CheckoutLimits) -> CheckoutLimits {
        CheckoutLimits {
            files: self.files.unwrap_or(defaults.files),
            checkout_file_bytes: self
                .checkout_file_bytes
                .unwrap_or(defaults.checkout_file_bytes),
            checkout_scan_bytes: self
                .checkout_scan_bytes
                .unwrap_or(defaults.checkout_scan_bytes),
            staged_file_bytes: self.staged_file_bytes.unwrap_or(defaults.staged_file_bytes),
            staged_bundle_bytes: self
                .staged_bundle_bytes
                .unwrap_or(defaults.staged_bundle_bytes),
        }
    }
}

impl Default for CheckoutLimits {
    fn default() -> Self {
        Self {
            files: source_bundle::MAX_BUNDLE_FILES,
            checkout_file_bytes: DEFAULT_CHECKOUT_FILE_BYTES,
            checkout_scan_bytes: DEFAULT_CHECKOUT_FILE_BYTES,
            staged_file_bytes: MAX_ARTIFACT_BYTES,
            staged_bundle_bytes: source_bundle::MAX_BUNDLE_BYTES,
        }
    }
}

impl CheckoutLimits {
    fn validate(self) -> Result<Self> {
        for (name, requested, ceiling) in [
            ("files", self.files, source_bundle::MAX_CHECKOUT_FILES),
            (
                "checkout_file_bytes",
                self.checkout_file_bytes,
                MAX_CHECKOUT_FILE_BYTES,
            ),
            (
                "checkout_scan_bytes",
                self.checkout_scan_bytes,
                MAX_CHECKOUT_SCAN_BYTES,
            ),
            (
                "staged_file_bytes",
                self.staged_file_bytes,
                source_bundle::MAX_REPOSITORY_SOURCE_BYTES,
            ),
            (
                "staged_bundle_bytes",
                self.staged_bundle_bytes,
                source_bundle::MAX_CHECKOUT_STAGED_BYTES,
            ),
        ] {
            if !(1..=ceiling).contains(&requested) {
                return Err(
                    format!("checkout limit {name} must be between 1 and {ceiling}").into(),
                );
            }
        }
        Ok(self)
    }
}

#[derive(Serialize)]
struct CheckoutReview<'a> {
    format: &'static str,
    director: String,
    program: &'a str,
    cell: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    limits: Option<CheckoutLimits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_grow_to: Option<CheckoutLimits>,
    files: Vec<FileReview<'a>>,
}

#[derive(Serialize)]
struct FileReview<'a> {
    path: &'a str,
    name: &'a str,
    revision: u32,
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkout_range: Option<CheckoutRangeReview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    contents: Option<&'a str>,
}

#[derive(Serialize)]
struct CheckoutRangeReview {
    whole_file_bytes: usize,
    whole_file_sha256: String,
    offset: usize,
    length: usize,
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
        let (encoded, inputs) = prepare(root, director, scope, &selection)?;
        if let Some(approval) = approved {
            // The review quotes exact text as JSON. Escaping may expand the staged byte count.
            if read_file(approval, MAX_CHECKOUT_REVIEW_BYTES)? != encoded {
                return Err("checkout files or selection differ from the exact review".into());
            }
            let entries = inputs
                .iter()
                .map(|(target, body)| (target, body.as_slice()))
                .collect::<Vec<_>>();
            ledger.publish_checkout_sources(scope, &entries)?;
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
    selection: &Selection,
) -> Result<(Vec<u8>, CheckoutInputs)> {
    let automatic = selection.limits.is_none();
    let baseline = selection
        .limits
        .unwrap_or(CheckoutLimits {
            files: 16,
            checkout_file_bytes: 256 * 1024,
            checkout_scan_bytes: 8 * 1024 * 1024,
            staged_file_bytes: 256 * 1024,
            staged_bundle_bytes: source_bundle::MAX_CHECKOUT_STAGED_BYTES,
        })
        .validate()?;
    let defaults = if automatic {
        CheckoutLimits {
            files: source_bundle::MAX_CHECKOUT_FILES,
            checkout_file_bytes: DEFAULT_CHECKOUT_FILE_BYTES,
            checkout_scan_bytes: MAX_CHECKOUT_SCAN_BYTES,
            staged_file_bytes: source_bundle::MAX_REPOSITORY_SOURCE_BYTES,
            staged_bundle_bytes: source_bundle::MAX_CHECKOUT_STAGED_BYTES,
        }
    } else {
        baseline
    };
    let ceilings = selection
        .auto_grow_to
        .map_or(defaults, |value| value.over(defaults))
        .validate()?;
    let reserve = |base, ceiling, need| -> Result<usize> {
        Ok(area51::elastic_budget::ElasticBudget::new(base, ceiling, ceiling)?.reserve(need)?)
    };
    // Validate the full envelope before reading even a selected path.
    let mut limits = CheckoutLimits {
        files: reserve(baseline.files, ceilings.files, selection.files.len())?,
        checkout_file_bytes: reserve(
            baseline.checkout_file_bytes,
            ceilings.checkout_file_bytes,
            0,
        )?,
        checkout_scan_bytes: reserve(
            baseline.checkout_scan_bytes,
            ceilings.checkout_scan_bytes,
            0,
        )?,
        staged_file_bytes: reserve(baseline.staged_file_bytes, ceilings.staged_file_bytes, 0)?,
        staged_bundle_bytes: reserve(
            baseline.staged_bundle_bytes,
            ceilings.staged_bundle_bytes,
            0,
        )?,
    };
    if selection.files.is_empty() {
        return Err(format!(
            "checkout selection must contain one to {} files",
            limits.files
        )
        .into());
    }
    let mut paths = BTreeSet::new();
    let mut selectors = selection
        .files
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
    let mut scan_remaining = ceilings.checkout_scan_bytes;
    let mut staged_remaining = ceilings.staged_bundle_bytes;
    let mut inputs = Vec::with_capacity(selectors.len());
    let mut ranges = Vec::with_capacity(selectors.len());
    for (target, selector) in &selectors {
        let scan = scan_remaining.min(ceilings.checkout_file_bytes);
        let staged = staged_remaining.min(ceilings.staged_file_bytes);
        let (body, range_review) = if let Some(range) = selector.range {
            if !(1..=staged).contains(&range.length) {
                return Err("checkout range exceeds the staged byte budget".into());
            }
            let end = range
                .offset
                .checked_add(range.length)
                .ok_or("invalid checkout range")?;
            if end > scan {
                return Err("checkout range exceeds the file scan budget".into());
            }
            let whole = checkout.read(&selector.path, scan)?;
            scan_remaining -= whole.len();
            limits.checkout_file_bytes = reserve(
                limits.checkout_file_bytes,
                ceilings.checkout_file_bytes,
                whole.len(),
            )?;
            let excerpt = whole
                .get(range.offset..end)
                .ok_or("checkout range exceeds file length")?;
            std::str::from_utf8(excerpt).map_err(|_| "checkout range splits a UTF-8 character")?;
            (
                excerpt.to_vec(),
                Some(CheckoutRangeReview {
                    whole_file_bytes: whole.len(),
                    whole_file_sha256: hex(&Sha256::digest(&whole)),
                    offset: range.offset,
                    length: range.length,
                }),
            )
        } else {
            let body = checkout.read(&selector.path, scan.min(staged))?;
            scan_remaining -= body.len();
            limits.checkout_file_bytes = reserve(
                limits.checkout_file_bytes,
                ceilings.checkout_file_bytes,
                body.len(),
            )?;
            (body, None)
        };
        staged_remaining -= body.len();
        limits.checkout_scan_bytes = reserve(
            limits.checkout_scan_bytes,
            ceilings.checkout_scan_bytes,
            ceilings.checkout_scan_bytes - scan_remaining,
        )?;
        limits.staged_file_bytes = reserve(
            limits.staged_file_bytes,
            ceilings.staged_file_bytes,
            body.len(),
        )?;
        limits.staged_bundle_bytes = reserve(
            limits.staged_bundle_bytes,
            ceilings.staged_bundle_bytes,
            ceilings.staged_bundle_bytes - staged_remaining,
        )?;
        inputs.push((target.clone(), body));
        ranges.push(range_review);
    }
    let sources = inputs
        .iter()
        .map(|(target, body)| (target, body.as_slice()))
        .collect::<Vec<_>>();
    source_bundle::validate_checkout(&sources)?;
    let files = selectors
        .iter()
        .zip(&sources)
        .zip(ranges)
        .map(|(((_, selector), (target, body)), checkout_range)| {
            Ok(FileReview {
                path: &selector.path,
                name: target.name(),
                revision: target.revision(),
                sha256: hex(&Sha256::digest(body)),
                checkout_range,
                bytes: (body.len() > MAX_ARTIFACT_BYTES).then_some(body.len()),
                contents: if body.len() <= MAX_ARTIFACT_BYTES {
                    Some(std::str::from_utf8(body)?)
                } else {
                    None
                },
            })
        })
        .collect::<Result<_>>()?;
    let growth = (selection.auto_grow_to.is_some() || limits != baseline).then_some(ceilings);
    let revised_review = selection.limits.is_some()
        || growth.is_some()
        || sources
            .iter()
            .any(|(_, body)| body.len() > MAX_ARTIFACT_BYTES)
        || selectors.iter().any(|(_, file)| file.range.is_some());
    let encoded = serde_json::to_string_pretty(&CheckoutReview {
        format: if revised_review {
            "area51-checkout-review-v2"
        } else {
            "area51-checkout-review-v1"
        },
        director: hex(&director),
        program: scope.program,
        cell: scope.cell,
        limits: revised_review.then_some(limits),
        auto_grow_to: growth,
        files,
    })?;
    let mut encoded = escape_json_for_terminal(&encoded);
    encoded.push('\n');
    if encoded.len() > MAX_CHECKOUT_REVIEW_BYTES {
        return Err("checkout review exceeds its encoded byte limit".into());
    }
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
        prepare(&root, director, scope, &draft)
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
        prepare(&root, director, scope, &draft)
    })?;
    fs::write(&approval, encoded)?;
    review(&state, &root, &selection, Some(&approval))?;
    let reviews = ledger
        .reviewable_source_bundle(scope, &[alpha, NamedSourceRevision::new("zulu.rs", 5)?])?;
    assert_eq!(reviews[0].body, "const ALPHA: u8 = 1;\r\n");
    assert_eq!(reviews[1].body, "const ZULU: u8 = 2;\n");
    Ok(())
}

#[cfg(test)]
#[test]
fn large_checkout_range_stages_only_exact_approved_bytes() -> Result<()> {
    use std::{
        fs,
        io::{Seek, SeekFrom},
        os::unix::fs::PermissionsExt,
    };

    let temp = tempfile::tempdir()?;
    let state = temp.path().join("state");
    crate::director::report(Some(&state), true)?;
    crate::director::create_program(&state, OsStr::new("Synthetic"))?;
    crate::director::create_cell(&state, OsStr::new("Synthetic"), OsStr::new("Range"))?;
    let scope = Scope {
        program: "Synthetic",
        cell: "Range",
    };
    let root = temp.path().join("checkout");
    fs::create_dir(&root)?;
    let source = root.join("input.txt");
    let marker = b"only approved text\n";
    let offset = DEFAULT_CHECKOUT_FILE_BYTES - marker.len();
    let mut input = vec![b'x'; DEFAULT_CHECKOUT_FILE_BYTES];
    input[..10].copy_from_slice(b"not staged");
    input[offset..].copy_from_slice(marker);
    fs::write(&source, &input)?;
    let selection = temp.path().join("selection.json");
    let approval = temp.path().join("review.json");
    let catalog = serde_json::json!({
        "program":"Synthetic", "cell":"Range", "limits":{"files":1,"staged_file_bytes":32},
        "files":[{"path":"input.txt","name":"excerpt.txt","revision":1,
                  "range":{"offset":offset,"length":marker.len()}}],
    });
    fs::write(&selection, serde_json::to_vec(&catalog)?)?;
    let draft: Selection = serde_json::from_value(catalog.clone())?;
    let (encoded, inputs) = with_verified_state(&state, false, |_, director| {
        prepare(&root, director, scope, &draft)
    })?;
    let preview: serde_json::Value = serde_json::from_slice(&encoded)?;
    assert_eq!(preview["format"], "area51-checkout-review-v2");
    assert_eq!(
        preview["files"][0]["checkout_range"]["whole_file_bytes"],
        input.len()
    );
    assert_eq!(
        preview["files"][0]["checkout_range"]["whole_file_sha256"],
        hex(&Sha256::digest(&input))
    );
    assert!(!encoded.windows(10).any(|bytes| bytes == b"not staged"));
    assert_eq!(inputs[0].1, marker);
    fs::write(&approval, encoded)?;
    fs::set_permissions(&approval, fs::Permissions::from_mode(0o600))?;
    let mut opened = fs::OpenOptions::new().write(true).open(&source)?;
    opened.write_all(b"X")?;
    assert!(review(&state, &root, &selection, Some(&approval)).is_err());
    opened.seek(SeekFrom::Start(0))?;
    opened.write_all(b"n")?;
    review(&state, &root, &selection, Some(&approval))?;
    let ledger = Ledger::open_for_launch(&state)?;
    let stored =
        ledger.reviewable_source_bundle(scope, &[NamedSourceRevision::new("excerpt.txt", 1)?])?;
    assert_eq!(stored[0].body.as_bytes(), marker);

    opened.seek(SeekFrom::End(0))?;
    opened.write_all(b"x")?;
    assert!(prepare(&root, [0; 16], scope, &draft).is_err());
    let mut raised = catalog.clone();
    raised["limits"]["checkout_file_bytes"] = serde_json::json!(input.len() + 1);
    assert!(
        prepare(
            &root,
            [0; 16],
            scope,
            &serde_json::from_value(raised.clone())?
        )
        .is_err()
    );
    raised["limits"]["checkout_scan_bytes"] = serde_json::json!(input.len() + 1);
    let (_, raised_inputs) = prepare(&root, [0; 16], scope, &serde_json::from_value(raised)?)?;
    assert_eq!(raised_inputs[0].1, marker);
    let mut lowered = catalog.clone();
    lowered["limits"]["checkout_file_bytes"] = serde_json::json!(offset);
    assert!(prepare(&root, [0; 16], scope, &serde_json::from_value(lowered)?).is_err());
    let mut too_high = catalog;
    too_high["limits"]["checkout_file_bytes"] = serde_json::json!(MAX_CHECKOUT_FILE_BYTES + 1);
    assert!(prepare(&root, [0; 16], scope, &serde_json::from_value(too_high)?).is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn checkout_can_prepare_more_files_without_widening_worker_authority() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};

    let temp = tempfile::tempdir()?;
    let state = temp.path().join("state");
    crate::director::report(Some(&state), true)?;
    crate::director::create_program(&state, OsStr::new("Synthetic"))?;
    crate::director::create_cell(&state, OsStr::new("Synthetic"), OsStr::new("Intake"))?;
    let scope = Scope {
        program: "Synthetic",
        cell: "Intake",
    };
    let root = temp.path().join("checkout");
    fs::create_dir(&root)?;
    let mut files = Vec::new();
    let mut names = Vec::new();
    for index in 0..5 {
        let name = format!("source-{index}.txt");
        fs::write(root.join(&name), "a".repeat(2048))?;
        names.push(NamedSourceRevision::new(&name, 1)?);
        files.push(serde_json::json!({"path":name,"name":name,"revision":1}));
    }
    let selection = temp.path().join("selection.json");
    let approval = temp.path().join("review.json");
    let mut draft = serde_json::json!({"program":"Synthetic","cell":"Intake","files":files});
    let baseline = serde_json::from_value(draft.clone())?;
    assert!(prepare(&root, [0; 16], scope, &baseline).is_ok());
    draft["limits"] = serde_json::json!({"files":5, "staged_bundle_bytes":9000});
    assert!(
        prepare(
            &root,
            [0; 16],
            scope,
            &serde_json::from_value(draft.clone())?
        )
        .is_err()
    );
    draft["limits"]["staged_bundle_bytes"] = serde_json::json!(10240);
    fs::write(&selection, serde_json::to_vec(&draft)?)?;
    let parsed = serde_json::from_value(draft)?;
    let (encoded, _) = with_verified_state(&state, false, |_, director| {
        prepare(&root, director, scope, &parsed)
    })?;
    fs::write(&approval, encoded)?;
    fs::set_permissions(&approval, fs::Permissions::from_mode(0o600))?;
    review(&state, &root, &selection, Some(&approval))?;
    let ledger = Ledger::open_for_launch(&state)?;
    assert!(ledger.reviewable_source_bundle(scope, &names).is_err());
    assert_eq!(
        ledger.reviewable_source_bundle(scope, &names[..4])?.len(),
        4
    );
    assert_eq!(
        ledger.reviewable_source_bundle(scope, &names[4..])?.len(),
        1
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn checkout_grows_for_a_selected_megabyte_without_reading_siblings() -> Result<()> {
    use std::fs;
    let root = tempfile::tempdir()?;
    let body = "x".repeat(1024 * 1024);
    fs::write(root.path().join("large.rs"), &body)?;
    fs::write(root.path().join("private.rs"), "unselected canary")?;
    let mut draft = serde_json::json!({
        "program":"Synthetic", "cell":"Only",
        "files":[{"path":"large.rs","name":"large.rs","revision":1}]
    });
    let scope = Scope {
        program: "Synthetic",
        cell: "Only",
    };
    let (review, inputs) = prepare(
        root.path(),
        [0; 16],
        scope,
        &serde_json::from_value(draft.clone())?,
    )?;
    let json: serde_json::Value = serde_json::from_slice(&review)?;
    assert_eq!(inputs[0].1, body.as_bytes());
    assert_eq!(json["files"].as_array().unwrap().len(), 1);
    assert_eq!(json["files"][0]["bytes"], body.len());
    assert_eq!(json["limits"]["staged_file_bytes"], 1280 * 1024);
    assert!(json["files"][0].get("contents").is_none());
    assert_eq!(json["files"][0]["sha256"], hex(&Sha256::digest(&body)));
    draft["limits"] = serde_json::json!({"staged_file_bytes": 4096});
    assert!(prepare(root.path(), [0; 16], scope, &serde_json::from_value(draft)?).is_err());
    Ok(())
}
