//! Exact repository Clearance review and the synthetic guest-only check.

use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use crate::{Result, ledger::repository_clearance::RepositoryClearanceDraft};
use sha2::Digest;

use super::{
    Ledger, MAX_INPUT_BYTES, assignment_id, conformance, execution_id, read_file,
    with_verified_state,
};

// Debug-escaped text can be larger than the decoded projection. This
// bound is for the review file only and never changes a payload budget.
const MAX_CLEARANCE_REVIEW_BYTES: usize =
    8 * area51::repository_clearance_receipt::MAX_SCALABLE_PAYLOAD_BYTES + MAX_INPUT_BYTES;

pub(crate) fn encode_proposed_draft(value: &serde_json::Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_INPUT_BYTES {
        return Err("proposed Clearance draft exceeds its byte bound".into());
    }
    let draft: RepositoryClearanceDraft =
        serde_json::from_slice(&bytes).map_err(|_| "invalid repository Clearance draft")?;
    draft.validate_selector(crate::research_reference::current_seconds()?)?;
    Ok(bytes)
}

pub(crate) fn review(state: &Path, draft: &Path, reviewed: Option<&Path>) -> Result<()> {
    let draft: RepositoryClearanceDraft =
        serde_json::from_slice(&read_file(draft, MAX_INPUT_BYTES)?)
            .map_err(|_| "invalid repository Clearance draft")?;
    let reviewed = reviewed
        .map(|path| read_file(path, MAX_CLEARANCE_REVIEW_BYTES))
        .transpose()?;
    with_verified_state(state, reviewed.is_some(), |path, director| {
        if let Some(reviewed) = reviewed {
            let id = Ledger::open_for_launch(path)?
                .approve_repository_clearance(director, &draft, &reviewed)?;
            println!("Approved repository Clearance {id} for one synthetic guest-only delivery.");
        } else {
            let preview =
                Ledger::open_read_only(path)?.preview_repository_clearance(director, &draft)?;
            io::stdout().lock().write_all(preview.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn check(state: &Path, assignment: &OsStr, approval: &OsStr) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let approval = execution_id(approval)?;
    let installation = conformance::installed_native()?;
    let (path, director, approved) = with_verified_state(state, false, |path, director| {
        let ledger = Ledger::open_read_only(path)?;
        ledger.preflight_repository_clearance(director, approval, assignment)?;
        let approved = ledger.approved_repository_assignment(director, assignment)?;
        Ok((path.to_owned(), director, approved))
    })?;
    crate::poc::repository_clearance::run(&path, director, &approved, &installation, approval)
}

pub(crate) fn implementation_review(
    state: &Path,
    clearance: &OsStr,
    assignment: &OsStr,
    hosted: bool,
    exact: Option<&Path>,
) -> Result<()> {
    let clearance = execution_id(clearance)?;
    let assignment = assignment_id(assignment)?;
    let reviewed = exact
        .map(|path| read_file(path, MAX_CLEARANCE_REVIEW_BYTES))
        .transpose()?;
    with_verified_state(state, reviewed.is_some(), |path, director| {
        let ledger = if reviewed.is_some() {
            Ledger::open_for_launch(path)?
        } else {
            Ledger::open_read_only(path)?
        };
        let preview = ledger.review_implementation_spec_for_recipient(
            director,
            clearance,
            assignment,
            hosted,
            reviewed.as_deref(),
        )?;
        if reviewed.is_some() {
            println!(
                "Approved a separate one-shot implementation spec release for Assignment {assignment}. Review SHA-256 {}.",
                crate::package_release::digest_hex(&sha2::Sha256::digest(preview.as_bytes()))
            );
        } else {
            io::stdout().lock().write_all(preview.as_bytes())?;
        }
        Ok(())
    })
}
