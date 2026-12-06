//! Director approval for one exact retained-work-organization Claude route.
//! The ordinary Assignment ledger owns the capsule, source grant and result.
//! Account material stays on the exclusively leased CLI-owned guest disk.

use std::{
    ffi::OsStr,
    fs::{self, File, Metadata},
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use area51::{
    claude_assignment::{ClaudeAssignment, MAX_CLAUDE_ASSIGNMENT_OUTPUT_BYTES},
    protocol,
};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    Result,
    claude_account_volume::VolumeLease,
    conformance::{self, VerifiedNativeInstallation},
    contractor_import, krun,
    ledger::{Ledger, ReviewedAssignment, ReviewedSource, Scope},
    package_release::{ReleasePurpose, digest_hex},
    poc::{self, ApprovedClaudeLaunch},
};

use super::{assignment_id, checked_assignment, read_file, with_verified_state};

const REVIEW_SCHEMA: &str = "area51-claude-retained-assignment-recipient-v1";
const MAX_REVIEW_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq, Serialize)]
struct FileIdentity {
    device: u64,
    inode: u64,
    created_unix_seconds: u64,
    created_unix_nanoseconds: u32,
}

impl FileIdentity {
    fn new(metadata: &Metadata) -> Result<Self> {
        // Birth time stays stable while the CLI updates its own disk. Unlike
        // inode alone, this also detects ordinary delete/recreate and reuse.
        let created = metadata.created()?.duration_since(UNIX_EPOCH)?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            created_unix_seconds: created.as_secs(),
            created_unix_nanoseconds: created.subsec_nanos(),
        })
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct ProfileIdentity {
    directory: FileIdentity,
    disk: FileIdentity,
}

impl ProfileIdentity {
    fn inspect(state: &Path, org: &str) -> Result<Self> {
        let directory = profile_directory(state, org)?;
        match fs::symlink_metadata(directory.join("recovery-required")) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(_) => return Err("retained Claude profile requires recovery before review".into()),
        }
        Self::current(&directory)
    }

    fn current(directory: &Path) -> Result<Self> {
        let container = fs::symlink_metadata(directory)?;
        // SAFETY: geteuid queries this process's identity and takes no arguments.
        let uid = unsafe { libc::geteuid() };
        if !container.is_dir() || container.uid() != uid || container.mode() & 0o7777 != 0o700 {
            return Err("retained Claude profile directory is not private and owned".into());
        }
        let disk = fs::symlink_metadata(directory.join("profile.raw"))?;
        if !disk.is_file()
            || disk.uid() != uid
            || disk.nlink() != 1
            || disk.len() != krun::CLAUDE_DISK_BYTES
            || disk.mode() & 0o7777 != 0o600
        {
            return Err("retained Claude profile disk is not private and owned".into());
        }
        Ok(Self {
            directory: FileIdentity::new(&container)?,
            disk: FileIdentity::new(&disk)?,
        })
    }

    fn require_open(&self, state: &Path, org: &str, disk: &File) -> Result<()> {
        krun::check_claude_disk(disk)?;
        let directory = profile_directory(state, org)?;
        if self != &Self::current(&directory)? || self.disk != FileIdentity::new(&disk.metadata()?)?
        {
            return Err("retained Claude profile changed after Director review".into());
        }
        Ok(())
    }
}

fn profile_directory(state: &Path, org: &str) -> Result<PathBuf> {
    poc::claude_login_settings(org)?;
    if org == protocol::CLAUDE_TERMINAL_ORG {
        return Err(
            "reserved synthetic organization cannot commission a retained Claude Assignment".into(),
        );
    }
    Ok(state.join(format!("claude-profile-{org}")))
}

fn source_grant(approved: &ReviewedAssignment) -> Result<&ReviewedSource> {
    if approved.archive.is_some()
        || approved.archive_proposal
        || !approved.source_bundle.is_empty()
        || approved.replace_output
        || approved.component_check.is_some()
    {
        return Err("retained Claude permits only one exact legacy source grant and no additional authority".into());
    }
    let source = approved
        .source_input
        .as_ref()
        .ok_or("retained Claude requires the Assignment's approved source revision")?;
    if source.target != approved.capsule.grant()
        || source.digest != <[u8; 32]>::from(Sha256::digest(source.body.as_bytes()))
    {
        return Err("Claude input differs from the exact approved file, revision or digest".into());
    }
    Ok(source)
}

struct Prepared {
    approved: ReviewedAssignment,
    task: ClaudeAssignment,
    profile: ProfileIdentity,
    exact: Vec<u8>,
}

impl Prepared {
    fn new(
        state: &Path,
        director: [u8; 16],
        ledger: &Ledger,
        assignment: u32,
        org: &str,
        installation: &VerifiedNativeInstallation,
    ) -> Result<Self> {
        if installation.purpose != ReleasePurpose::Synthetic {
            return Err("retained Claude Assignments cannot use protected operation".into());
        }
        installation.generation.require_current()?;
        ledger.require_director_root(assignment)?;
        ledger.require_assignment_current(assignment)?;
        if ledger.director_commission(assignment)?.is_some() {
            return Err("retained Claude Assignment cannot delegate".into());
        }
        let (approved, archive) = checked_assignment(ledger, assignment, director, installation)?;
        if archive.is_some() {
            return Err("retained Claude Assignment cannot receive Archive material".into());
        }
        let source = source_grant(&approved)?;
        let task = ClaudeAssignment::new(&approved.capsule, &source.body)?;
        let profile = ProfileIdentity::inspect(state, org)?;
        let exact = render_review(
            state,
            director,
            org,
            installation,
            &approved,
            source,
            &task,
            &profile,
        )?;
        Ok(Self {
            approved,
            task,
            profile,
            exact,
        })
    }

    fn digest(&self) -> [u8; 32] {
        approval_digest(&self.exact)
    }
}

#[allow(clippy::too_many_arguments)]
fn render_review(
    state: &Path,
    director: [u8; 16],
    org: &str,
    installation: &VerifiedNativeInstallation,
    approved: &ReviewedAssignment,
    source: &ReviewedSource,
    task: &ClaudeAssignment,
    profile: &ProfileIdentity,
) -> Result<Vec<u8>> {
    let mut capsule = Vec::new();
    approved.capsule.write(&mut capsule)?;
    let [(cli_size, cli_sha256), (loader_size, loader_sha256)] = krun::claude_preflight_pins();
    let body = json!({
        "schema": REVIEW_SCHEMA,
        "authority": "synthetic deployment only",
        "director_state": state.to_str().ok_or("Director state path must be UTF-8")?,
        "director_identity": digest_hex(&director),
        "program": &approved.scope.program,
        "cell": &approved.scope.cell,
        "assignment": approved.capsule.assignment(),
        "assignment_review_sha256": digest_hex(&approved.review_digest),
        "capsule_sha256": digest_hex(&Sha256::digest(&capsule)),
        "expires_utc_unix_seconds": approved.expires_at,
        "source": {
            "file": source.target.file.filename(),
            "revision": source.target.revision,
            "sha256": digest_hex(&source.digest),
        },
        "recipient": {
            "provider": "Anthropic Claude Code",
            "work_organization": org,
            "model": "organization-configured default",
            "inference_authority": "api.anthropic.com:443",
            "profile_selection": "this organization only; no browser, personal account or fallback",
            "retained_profile": profile,
            "local_managed_settings_sha256": digest_hex(&Sha256::digest(poc::claude_login_settings(org)?)),
        },
        "runtime": {
            "host_os": std::env::consts::OS,
            "host_architecture": std::env::consts::ARCH,
            "worker_os": "linux",
            "isolation_profile": &installation.profile,
            "manifest_sha256": digest_hex(&installation.manifest_digest),
            "policy": conformance::POLICY,
            "claude_code_version": protocol::CLAUDE_PREFLIGHT_VERSION,
            "claude_code_sha256": cli_sha256,
            "claude_code_bytes": cli_size,
            "musl_loader_sha256": loader_sha256,
            "musl_loader_bytes": loader_size,
        },
        "request": {
            "exact_model_visible_prompt": task.prompt(),
            "task_wire_sha256": digest_hex(&task.digest()),
            "max_turns": 1,
            "max_task_seconds": 40,
            "max_connections_per_task_phase": protocol::CLAUDE_ATTENDED_POLICY_CONNECTIONS,
            "max_bytes_per_relay": protocol::CLAUDE_RELAY_TOTAL_LIMIT,
            "max_steps_per_relay": protocol::CLAUDE_RELAY_STEP_LIMIT,
            "cli_budget_usd": area51::claude_live_smoke::BUDGET_USD,
            "cli_budget_is_provider_hard_cap": false,
            "tools": [],
        },
        "publication": {
            "only_file": source.target.file.filename(),
            "only_revision": source.target.revision,
            "max_artifact_bytes": MAX_CLAUDE_ASSIGNMENT_OUTPUT_BYTES,
            "executes_generated_code": false,
            "requires_normal_managed_settlement": true,
        },
    });
    let mut bytes = serde_json::to_vec_pretty(&body)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_REVIEW_BYTES {
        return Err("retained Claude recipient review exceeds its limit".into());
    }
    Ok(bytes)
}

fn approval_digest(exact: &[u8]) -> [u8; 32] {
    // The canonical body has an explicit version and recipient discriminator.
    // Hash exactly those reviewed bytes so a Director can use sha256sum.
    Sha256::digest(exact).into()
}

fn verify_reviewed_bytes(stored: &[u8], reviewed: &[u8]) -> Result<()> {
    if stored != reviewed {
        return Err("reviewed retained Claude recipient differs from exact current Assignment, profile or runtime".into());
    }
    Ok(())
}

pub(crate) fn preview(
    state: &Path,
    assignment: &OsStr,
    org: &str,
    output: &mut impl Write,
) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let installation = conformance::installed_native()?;
    with_verified_state(state, false, |state, director| {
        let ledger = Ledger::open_read_only(state)?;
        let prepared = Prepared::new(state, director, &ledger, assignment, org, &installation)?;
        contractor_import::installed_claude(&installation)?;
        output.write_all(&prepared.exact)?;
        Ok(())
    })
}

pub(crate) fn approve(state: &Path, assignment: &OsStr, org: &str, reviewed: &Path) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let installation = conformance::installed_native()?;
    let reviewed = read_file(reviewed, MAX_REVIEW_BYTES)?;
    with_verified_state(state, true, |state, director| {
        let ledger = Ledger::open_for_launch(state)?;
        let prepared = Prepared::new(state, director, &ledger, assignment, org, &installation)?;
        verify_reviewed_bytes(&prepared.exact, &reviewed)?;
        contractor_import::installed_claude(&installation)?;
        ledger.approve_director_contractor(assignment, &prepared.digest())?;
        println!("Approved exact retained Claude recipient for Assignment {assignment}.");
        Ok(())
    })
}

fn verify_expected_digest(actual: &[u8; 32], expected: &str) -> Result<()> {
    if digest_hex(actual) != expected {
        return Err(
            "retained Claude run needs the exact lowercase SHA-256 of the reviewed preview".into(),
        );
    }
    Ok(())
}

pub(crate) fn run(
    state: &Path,
    assignment: &OsStr,
    org: &str,
    expected_review: &str,
) -> Result<()> {
    let assignment = assignment_id(assignment)?;
    let installation = conformance::installed_native()?;
    let (state, director, prepared, mut ledger, source, claim, volume) =
        with_verified_state(state, false, |state, director| {
            let ledger = Ledger::open_for_launch(state)?;
            let prepared = Prepared::new(state, director, &ledger, assignment, org, &installation)?;
            let review = prepared.digest();
            verify_expected_digest(&review, expected_review)?;
            ledger.require_director_contractor(assignment, &review)?;
            let source = contractor_import::installed_claude(&installation)?;
            // A failed or interrupted launch still consumes this recipient
            // approval. No profile lease or VM exists before durable claim.
            let claim = ledger.consume_director_claude_recipient(
                director,
                assignment,
                &prepared.approved.review_digest,
                &review,
            )?;
            let volume = VolumeLease::open(state, org, false)?;
            prepared.profile.require_open(state, org, &volume.disk)?;
            Ok((
                state.to_owned(),
                director,
                prepared,
                ledger,
                source,
                claim,
                volume,
            ))
        })?;
    let source_grant = source_grant(&prepared.approved)?;
    let review = prepared.digest();
    let receipt = poc::run_approved_assignment(ApprovedClaudeLaunch {
        state: &state,
        director,
        ledger: &mut ledger,
        scope: Scope {
            program: &prepared.approved.scope.program,
            cell: &prepared.approved.scope.cell,
        },
        capsule: &prepared.approved.capsule,
        review: &review,
        installation: &installation,
        source: &source,
        assignment: &prepared.task,
        source_grant,
        org,
        claim,
        volume,
    })?;
    with_verified_state(&state, false, |state, current| {
        if current != director {
            return Err("Director state changed before retained Claude receipt validation".into());
        }
        let ledger = Ledger::open_read_only(state)?;
        let execution = ledger.director_execution(receipt.execution)?;
        let artifact = ledger.artifact(receipt.execution)?;
        if execution.assignment != assignment
            || !execution.acknowledged
            || execution.outcome.as_deref() != Some("completed")
            || artifact.capsule != prepared.approved.capsule
            || artifact.digest != receipt.artifact_digest
            || artifact.digest != <[u8; 32]>::from(Sha256::digest(&artifact.contents))
            || !ledger
                .source_disclosure(receipt.execution)?
                .is_some_and(|(disclosed, ack)| ack && &disclosed == source_grant)
        {
            return Err(
                "retained Claude receipt does not match the committed Assignment artifact".into(),
            );
        }
        let mut output = io::stdout().lock();
        serde_json::to_writer(
            &mut output,
            &json!({
                "schema": "area51-retained-claude-assignment-receipt-v1",
                "assignment_id": assignment,
                "execution_id": receipt.execution,
                "artifact_sha256": digest_hex(&artifact.digest),
                "review_sha256": digest_hex(&review),
                "terminal_state": "completed",
            }),
        )?;
        writeln!(output)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink};

    const ORG: &str = "11111111-2222-4333-8444-555555555556";
    const SOURCE: &str = "pub fn score() -> u16 { 1729 }\n";

    fn fixture_assignment() -> Result<ReviewedAssignment> {
        let target = SourceRevision {
            file: SourceFile::Clamp,
            revision: 1,
        };
        Ok(ReviewedAssignment {
            capsule: TaskCapsule::new(1, target, "Increment the synthetic score by one.")?,
            scope: Scope {
                program: "Synthetic rotation".into(),
                cell: "Clamp".into(),
            },
            review_digest: [1; 32],
            archive: None,
            archive_proposal: false,
            source_input: Some(ReviewedSource {
                target,
                body: SOURCE.into(),
                digest: Sha256::digest(SOURCE).into(),
            }),
            source_bundle: Vec::new(),
            expires_at: None,
            replace_output: false,
            component_check: None,
        })
    }

    #[test]
    fn claude_recipient_rejects_source_crossing_and_extra_authority() -> Result<()> {
        let mut approved = fixture_assignment()?;
        assert_eq!(source_grant(&approved)?.body, SOURCE);
        approved.archive_proposal = true;
        assert!(source_grant(&approved).is_err());
        approved.archive_proposal = false;
        approved.replace_output = true;
        assert!(source_grant(&approved).is_err());
        approved.replace_output = false;
        let mut source = approved
            .source_input
            .take()
            .ok_or("missing fixture grant")?;
        assert!(source_grant(&approved).is_err());
        source.target.revision += 1;
        approved.source_input = Some(source);
        assert!(source_grant(&approved).is_err());
        let mut source = approved
            .source_input
            .take()
            .ok_or("missing fixture grant")?;
        source.target.revision -= 1;
        source.body.push_str("// crossed bytes");
        approved.source_input = Some(source);
        assert!(source_grant(&approved).is_err());
        Ok(())
    }

    #[test]
    fn claude_recipient_requires_exact_preview_bytes_and_explicit_digest() -> Result<()> {
        let exact = b"{\"schema\":\"area51-claude-retained-assignment-recipient-v1\"}\n";
        let altered = &exact[..exact.len() - 1];
        verify_reviewed_bytes(exact, exact)?;
        assert!(verify_reviewed_bytes(exact, altered).is_err());
        let digest = approval_digest(exact);
        verify_expected_digest(&digest, &digest_hex(&digest))?;
        assert!(verify_expected_digest(&digest, &digest_hex(&digest).to_uppercase()).is_err());
        assert!(verify_expected_digest(&digest, &digest_hex(&approval_digest(altered))).is_err());
        Ok(())
    }

    fn new_profile_disk(path: &Path) -> Result<File> {
        let disk = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        disk.set_len(krun::CLAUDE_DISK_BYTES)?;
        Ok(disk)
    }

    #[test]
    fn claude_recipient_pins_exact_profile_descriptor_and_refuses_dirty_or_links() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let state = temp.path();
        assert!(profile_directory(state, "bad-org/escape").is_err());
        assert!(profile_directory(state, protocol::CLAUDE_TERMINAL_ORG).is_err());
        let folder = profile_directory(state, ORG)?;
        fs::DirBuilder::new().mode(0o700).create(&folder)?;
        let disk_path = folder.join("profile.raw");
        let first = new_profile_disk(&disk_path)?;
        let review = ProfileIdentity::inspect(state, ORG)?;
        review.require_open(state, ORG, &first)?;

        let dirty = folder.join("recovery-required");
        File::create_new(&dirty)?;
        assert!(ProfileIdentity::inspect(state, ORG).is_err());
        fs::remove_file(dirty)?;

        let other = folder.join("different-file.raw");
        let second = new_profile_disk(&other)?;
        assert!(review.require_open(state, ORG, &second).is_err());
        fs::rename(&other, &disk_path)?;
        assert!(review.require_open(state, ORG, &first).is_err());
        assert_ne!(review, ProfileIdentity::inspect(state, ORG)?);

        fs::rename(&disk_path, &other)?;
        symlink(&other, &disk_path)?;
        assert!(ProfileIdentity::inspect(state, ORG).is_err());
        Ok(())
    }
}
