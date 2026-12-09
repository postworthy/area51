//! Exact approval for the fixed, credential-free Claude OCI rehearsal.

use std::{
    ffi::OsStr,
    io::{self, Write as _},
    path::Path,
};

use area51::{capsule::SourceFile, protocol};
use sha2::{Digest, Sha256};

use crate::{
    Result, conformance, contractor_import,
    director::VerifiedStateLease,
    krun,
    ledger::{Ledger, Scope},
    oci_catalog,
    package_release::digest_hex,
    poc::claude_oci::Launch,
};

use super::{MAX_INPUT_BYTES, assignment_id, checked_assignment, read_file};

pub(crate) fn dispatch(
    state: &Path,
    assignment: &OsStr,
    catalog: &OsStr,
    mode: &str,
    file: Option<&Path>,
) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let catalog = oci_catalog::hash_arg(catalog.to_str().ok_or("invalid OCI review digest")?)?;
    let installation = conformance::installed_native()?;
    let source = contractor_import::installed_claude(&installation)?;
    let authority = VerifiedStateLease::acquire(state, mode == "approve")?;
    let ledger = if mode == "preview" {
        Ledger::open_director_read_only(&authority.path)?
    } else {
        Ledger::open_for_launch(&authority.path)?
    };
    ledger.require_director_root(assignment)?;
    let (approved, archive) =
        checked_assignment(&ledger, assignment, authority.identity, &installation)?;
    if approved.component_check.is_some()
        || approved.has_source_inputs()
        || archive.is_some()
        || ledger.director_commission(assignment)?.is_some()
        || approved.capsule.grant().file != SourceFile::Clamp
        || approved.capsule.brief() != protocol::CLAUDE_OCI_BRIEF
    {
        return Err("Claude OCI requires the fixed synthetic rehearsal capsule with no source inputs, Archive or Commission grants".into());
    }
    let scope = Scope {
        program: &*approved.scope.program,
        cell: &*approved.scope.cell,
    };
    let backing = oci_catalog::authorize(&authority, scope, catalog)?;
    let [(_, binary), (_, loader)] = krun::claude_preflight_pins();
    let exact = format!(
        "AREA51 signed-out Claude OCI review v1\nDirector {}\nProgram {:?} | Cell {:?}\n{}\nAssignment review SHA-256 {}\nPackage manifest SHA-256 {}\nPolicy {}\nClaude Code {} | binary SHA-256 {} | loader SHA-256 {}\nCatalog review SHA-256 {}\nImage manifest {}\nBacking SHA-256 {} | bytes {} | expires {}\nLoopback Messages and one scoped MCP call only. No account, external provider, package installer or additional grants.\nTool checksum.sha256 | fixed input SHA-256 {}\nExact expected inert artifact {}\n",
        digest_hex(&authority.identity),
        scope.program,
        scope.cell,
        approved.capsule,
        digest_hex(&approved.review_digest),
        digest_hex(&installation.manifest_digest),
        conformance::POLICY,
        protocol::CLAUDE_PREFLIGHT_VERSION,
        binary,
        loader,
        digest_hex(&catalog),
        backing.manifest,
        digest_hex(&backing.pin.sha256),
        backing.pin.bytes,
        backing.gate.expires_at,
        digest_hex(&Sha256::digest(protocol::CONTRACTOR_ENVIRONMENT_INPUT)),
        area51::claude_live_smoke::EXPECTED,
    );
    let review = Sha256::digest(exact.as_bytes()).into();
    match (mode, file) {
        ("preview", None) => Ok(io::stdout().lock().write_all(exact.as_bytes())?),
        ("approve", Some(file)) => {
            if read_file(file, MAX_INPUT_BYTES)? != exact.as_bytes() {
                return Err("Claude OCI approval differs from the exact current review".into());
            }
            ledger.approve_contractor_oci(assignment, &review, catalog, authority.identity)?;
            println!("Approved signed-out Claude OCI Assignment {assignment}.");
            Ok(())
        }
        ("run", None) => {
            ledger.require_contractor_oci(assignment, &review, catalog)?;
            let director = authority.identity;
            let state = authority.path.clone();
            drop(authority);
            Launch {
                state: &state,
                director,
                installation: &installation,
                source: &source,
                scope,
                capsule: &approved.capsule,
                review,
                catalog,
            }
            .run(ledger)
        }
        _ => Err("unsupported Claude OCI operation".into()),
    }
}
