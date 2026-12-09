//! Director review and launch for the installed synthetic Codex route.

mod recipient;
pub(crate) use recipient::{
    draft as live_draft, fixture as inference_fixture, live,
    request_limit_fixture as inference_request_limit_fixture,
};
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) use recipient::{tool_assignment, tool_draft, tool_recipient};

pub(crate) fn revoke_tool_recipient(
    state: &std::path::Path,
    id: &std::ffi::OsStr,
) -> crate::Result<()> {
    let id = super::execution_id(id)?;
    super::with_verified_state(state, true, |path, director| {
        crate::ledger::Ledger::open_for_launch(path)?
            .revoke_contractor_checksum_recipient(director, id)
    })?;
    println!("Revoked Contractor result recipient {id}. Prior disclosures are retained.");
    Ok(())
}

use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use area51::{capsule::SourceFile, protocol};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::{self, VerifiedNativeInstallation},
    krun,
    ledger::{Ledger, ReviewedAssignment, Scope},
    poc::managed_contractor::{CROSSED_ARTIFACT_DENIAL, Launch, Scenario},
};

use super::{MAX_INPUT_BYTES, assignment_id, checked_assignment, read_file, with_verified_state};

fn checked_review(
    ledger: &Ledger,
    assignment: u32,
    director: [u8; 16],
    installation: &VerifiedNativeInstallation,
    payload: [u8; 32],
) -> Result<(ReviewedAssignment, String)> {
    ledger.require_director_root(assignment)?;
    let (approved, archive) = checked_assignment(ledger, assignment, director, installation)?;
    if approved.component_check.is_some() {
        return Err("Codex commissioning is unavailable for component-checked Assignments".into());
    }
    if approved.has_source_inputs() {
        return Err("source input Assignments require an independent managed native launch".into());
    }
    if approved.capsule.grant().file != SourceFile::Clamp
        || archive.is_some()
        || ledger.director_commission(assignment)?.is_some()
    {
        return Err("managed synthetic Codex requires a Clamp Assignment without Archive or Commission grants".into());
    }
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let context = String::from_utf8(protocol::contractor_request(Some(&approved.capsule)))?;
    let review = format!(
        "AREA51 managed synthetic Codex review v1\nCodex app-server {}\nDirector {}\nProgram {:?} | Cell {:?}\n{}\nAssignment review SHA-256 {}\nPackage manifest SHA-256 {}\nCodex payload SHA-256 {}\nPolicy {}\nFixed host loopback fixture | one request per execution | structured artifact only\nExact inference request {}\n",
        krun::CODEX_VERSION,
        hex(&director),
        approved.scope.program,
        approved.scope.cell,
        approved.capsule,
        hex(&approved.review_digest),
        hex(&installation.manifest_digest),
        hex(&payload),
        conformance::POLICY,
        context,
    );
    Ok((approved, review))
}

pub(crate) fn review(state: &Path, assignment: &OsStr, file: Option<&Path>) -> Result<()> {
    let installation = conformance::installed_native()?;
    let (_, payload) = conformance::installed_contractor(&installation)?;
    let assignment = assignment_id(assignment)?;
    with_verified_state(state, file.is_some(), |path, director| {
        let ledger = if file.is_some() {
            Ledger::open_for_launch(path)?
        } else {
            Ledger::open_read_only(path)?
        };
        let (_, exact) = checked_review(&ledger, assignment, director, &installation, payload)?;
        if let Some(file) = file {
            if read_file(file, MAX_INPUT_BYTES)? != exact.as_bytes() {
                return Err("reviewed managed contractor differs from the exact stored Assignment and runtime".into());
            }
            ledger.approve_director_contractor(
                assignment,
                &Sha256::digest(exact.as_bytes()).into(),
            )?;
            println!("Approved managed Codex Assignment {assignment}.");
        } else {
            io::stdout().lock().write_all(exact.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn run(state: &Path, assignment: &OsStr, scenario: Scenario<'_>) -> Result<()> {
    with_launch(state, assignment, |launch, ledger| {
        launch.run(ledger, scenario)
    })
}

fn with_launch(
    state: &Path,
    assignment: &OsStr,
    run: impl FnOnce(Launch<'_>, Ledger) -> Result<()>,
) -> Result<()> {
    let installation = conformance::installed_native()?;
    let (codex, payload) = conformance::installed_contractor(&installation)?;
    let assignment = assignment_id(assignment)?;
    let (state, ledger, approved, review, director) =
        with_verified_state(state, false, |path, director| {
            let ledger = Ledger::open_for_launch(path)?;
            let (approved, exact) =
                checked_review(&ledger, assignment, director, &installation, payload)?;
            let review = Sha256::digest(exact.as_bytes()).into();
            ledger.require_director_contractor(assignment, &review)?;
            Ok((path.to_path_buf(), ledger, approved, review, director))
        })?;
    run(
        Launch {
            state: &state,
            director,
            installation: &installation,
            capsule: &approved.capsule,
            scope: Scope {
                program: &approved.scope.program,
                cell: &approved.scope.cell,
            },
            codex: &codex,
            review: &review,
            oci_review: None,
        },
        ledger,
    )
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn oci(
    state: &Path,
    assignment: &OsStr,
    catalog: &OsStr,
    mode: &str,
    file: Option<&Path>,
) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let catalog =
        crate::oci_catalog::hash_arg(catalog.to_str().ok_or("invalid OCI review digest")?)?;
    let installation = conformance::installed_native()?;
    let (codex, payload) = conformance::installed_contractor(&installation)?;
    let authority = crate::director::VerifiedStateLease::acquire(state, mode == "approve")?;
    let director = authority.identity;
    let ledger = if mode == "preview" {
        Ledger::open_director_read_only(&authority.path)?
    } else {
        Ledger::open_for_launch(&authority.path)?
    };
    let (approved, mut exact) =
        checked_review(&ledger, assignment, director, &installation, payload)?;
    exact = exact.replacen(
        "Fixed host loopback fixture | one request per execution | structured artifact only",
        "Fixed host loopback fixture | reviewed seed and one checksum continuation | structured artifact only",
        1,
    );
    let scope = Scope {
        program: approved.scope.program.as_str(),
        cell: approved.scope.cell.as_str(),
    };
    let backing = crate::oci_catalog::authorize(&authority, scope, catalog)?;
    use std::fmt::Write as _;
    writeln!(
        exact,
        "Read-only shared OCI environment | synthetic Codex fixture only\nCatalog review SHA-256 {}\nImage manifest {}\nBacking SHA-256 {} | bytes {} | expires {}\nBounded tool checksum.sha256 | one activation on the current execution | fixed input SHA-256 {}\nTwo fixed loopback fixture requests. No host credentials, external model recipient, OCI installer, or live tool bridge.",
        crate::package_release::digest_hex(&catalog),
        backing.manifest,
        crate::package_release::digest_hex(&backing.pin.sha256),
        backing.pin.bytes,
        backing.gate.expires_at,
        crate::package_release::digest_hex(&Sha256::digest(protocol::CONTRACTOR_ENVIRONMENT_INPUT)),
    )?;
    let review = Sha256::digest(exact.as_bytes()).into();
    match (mode, file) {
        ("preview", None) => {
            io::stdout().lock().write_all(exact.as_bytes())?;
            Ok(())
        }
        ("approve", Some(file)) => {
            if read_file(file, MAX_INPUT_BYTES)? != exact.as_bytes() {
                return Err("Codex OCI approval differs from the exact current review".into());
            }
            ledger.approve_contractor_oci(assignment, &review, catalog, director)?;
            println!("Approved managed Codex OCI Assignment {assignment}.");
            Ok(())
        }
        ("run", None) => {
            ledger.require_contractor_oci(assignment, &review, catalog)?;
            let state = authority.path.clone();
            drop(authority);
            Launch {
                state: &state,
                director,
                installation: &installation,
                capsule: &approved.capsule,
                scope,
                codex: &codex,
                review: &review,
                oci_review: Some(catalog),
            }
            .run(ledger, Scenario::Complete)
        }
        _ => Err("unsupported Codex OCI operation".into()),
    }
}

pub(crate) fn conformance_probe(
    state: &Path,
    installation: &VerifiedNativeInstallation,
) -> Result<()> {
    use area51::capsule::{SourceRevision, TaskCapsule};

    let (_, payload) = conformance::installed_contractor(installation)?;
    let capsule = TaskCapsule::new(
        809,
        SourceRevision {
            file: SourceFile::Clamp,
            revision: 5,
        },
        "Write the synthetic clamp_percent function and submit the source as structured output.",
    )?;
    let scope = Scope {
        program: "Synthetic profile conformance",
        cell: "Clamp",
    };
    with_verified_state(state, true, |path, director| {
        let mut ledger = Ledger::create_or_open(path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let assignment = super::render(
            &capsule,
            scope,
            director,
            installation,
            &crate::ledger::AssignmentGrants::default(),
        );
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &Sha256::digest(assignment.as_bytes()).into(),
            crate::ledger::AssignmentGrants::default(),
        )?;
        let (_, exact) = checked_review(
            &ledger,
            capsule.assignment(),
            director,
            installation,
            payload,
        )?;
        ledger.approve_director_contractor(
            capsule.assignment(),
            &Sha256::digest(exact.as_bytes()).into(),
        )
    })?;
    let id = capsule.assignment().to_string();
    match run(state, OsStr::new(&id), Scenario::CrossedFileOverlapFixture) {
        Err(error) if error.to_string() == CROSSED_ARTIFACT_DENIAL => {}
        Err(error) => return Err(error),
        Ok(()) => return Err("contractor conformance accepted a crossed-file artifact".into()),
    }
    with_launch(state, OsStr::new(&id), |launch, ledger| {
        launch.qualify_credential_boundary(ledger)
    })?;
    let artifacts = Ledger::open_read_only(state)?.artifacts()?;
    if artifacts.len() != 1 || artifacts[0].capsule != capsule {
        return Err("contractor conformance missing the exact persisted artifact".into());
    }
    Ok(())
}
