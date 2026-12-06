//! Exact repository Clearance review and the synthetic guest-only check.

use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use crate::{Result, ledger::repository_clearance::RepositoryClearanceDraft};

use super::{
    Ledger, MAX_INPUT_BYTES, assignment_id, conformance, execution_id, read_file,
    with_verified_state,
};

pub(crate) fn review(state: &Path, draft: &Path, reviewed: Option<&Path>) -> Result<()> {
    let draft: RepositoryClearanceDraft =
        serde_json::from_slice(&read_file(draft, MAX_INPUT_BYTES)?)
            .map_err(|_| "invalid repository Clearance draft")?;
    let reviewed = reviewed
        .map(|path| read_file(path, MAX_INPUT_BYTES))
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
