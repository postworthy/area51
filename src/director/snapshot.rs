//! Read-only snapshot review and inert recovery for synthetic Director data.

mod sealed;
mod volatile_review;
mod witness;

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use super::{
    RECORD, lock_state, mission_revision, open_record, organization_name, state_path,
    with_verified_state,
};
use crate::{
    Result,
    director_assignment::execution_id,
    ledger::{Artifact, Ledger, RecoveryProposal},
    package_release,
};
use package_release::digest_hex as hex;

const DATABASE: &str = "snapshot.sqlite3";
const MANIFEST: &str = "snapshot.json";
const VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: u64 = 4096;
const SNAPSHOT_SIGNING_CONTEXT: &[u8] = b"AREA51 synthetic snapshot manifest receipt v1\0";
const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;
const COPY_TIMEOUT: Duration = Duration::from_secs(30);
const RECOVERY_VERSION: u32 = 1;
const MAX_RECOVERY_DESCRIPTOR_BYTES: usize = 64 * 1024;
const RECOVERY_ARTIFACT: &str = "artifact.bin";
const RECOVERY_DESCRIPTOR: &str = "recovery.json";
const RECOVERY_MISSION: &str = "mission.md";
const RECOVERY_ARCHIVE: &str = "archive.md";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    source_director: [u8; 16],
    database_bytes: u64,
    database_sha256: String,
}

pub(crate) fn create(state: &Path, requested: &Path) -> Result<()> {
    with_verified_state(state, false, |source, director| {
        let ledger = Ledger::open_read_only(source)?;
        let destination = state_path(requested)?;
        if destination.starts_with(source) || source.starts_with(&destination) {
            return Err("snapshot destination must be separate from Director state".into());
        }
        if has_entry(&destination)? {
            return Err("snapshot destination already exists".into());
        }
        let parent = destination
            .parent()
            .ok_or("snapshot has no parent directory")?;
        let parent_directory = File::open(parent)?;
        let staged = tempfile::Builder::new()
            .prefix(".a51-snapshot-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        let path = staged.path();
        let database = NamedTempFile::new_in(path)?;
        ledger.write_snapshot(database.path())?;
        let limit = database.as_file().metadata()?.len();
        database_len(limit)?;
        Ledger::open_snapshot(database.path())?.verify_recorded_snapshot_origin(director)?;
        database.as_file().sync_all()?;
        let (database_bytes, database_sha256) = fingerprint(
            database.reopen()?,
            io::sink(),
            (limit, Instant::now() + COPY_TIMEOUT),
        )?;
        if database_bytes != limit {
            return Err("snapshot database changed size during capture".into());
        }
        let manifest = Manifest {
            version: VERSION,
            source_director: director,
            database_bytes,
            database_sha256,
        };
        let mut prepared = NamedTempFile::new_in(path)?;
        serde_json::to_writer(&mut prepared, &manifest)?;
        prepared.write_all(b"\n")?;
        prepared.as_file().sync_all()?;
        database.persist_noclobber(path.join(DATABASE))?;
        prepared.persist_noclobber(path.join(MANIFEST))?;
        File::open(path)?.sync_all()?;
        match package_release::publish_new_directory(path, &destination) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err("snapshot destination already exists".into());
            }
            Err(error) => return Err(error.into()),
        }
        let _ = staged.keep();
        parent_directory.sync_all()?;
        println!(
            "Created synthetic Director snapshot at {}",
            destination.display()
        );
        Ok(())
    })
}

pub(crate) fn review(arguments: &[OsString]) -> Result<()> {
    match arguments {
        [command, arguments @ ..]
            if command == "review-volatile-synthetic"
                || command == "capture-volatile-synthetic" =>
        {
            volatile_review::command(command, arguments)
        }
        [command, directory, private, receipt] if command == "sign-synthetic" => {
            sign_snapshot(Path::new(directory), Path::new(private), Path::new(receipt))
        }
        [command, directory, public, receipt, key, bundle] if command == "seal-synthetic" => {
            sealed::seal(
                Path::new(directory),
                Path::new(public),
                Path::new(receipt),
                Path::new(key),
                Path::new(bundle),
            )
        }
        [command, bundle, public, key, digest, rest @ ..] if command == "verify-sealed" => {
            let (command, arguments) = review_selection(rest);
            sealed::review(
                Path::new(bundle),
                Path::new(public),
                Path::new(key),
                digest,
                command,
                arguments,
            )
        }
        [command, directory, public, receipt, rest @ ..] if command == "verify-signed" => {
            let (command, arguments) = review_selection(rest);
            review_snapshot(
                Path::new(directory),
                command,
                arguments,
                Some((Path::new(public), Path::new(receipt))),
            )
        }
        [command, witness, private, public, signature] if command == "sign-recovery-witness" => {
            witness::sign(
                Path::new(witness),
                Path::new(private),
                Path::new(public),
                Path::new(signature),
            )
        }
        [
            command,
            backup,
            digest,
            execution,
            reviewer,
            attestor,
            witness,
            signature,
        ] if command == "verify-recovery-witness" => witness::verify(
            Path::new(backup),
            digest,
            execution_id(execution)?,
            Path::new(reviewer),
            Path::new(attestor),
            Path::new(witness),
            Path::new(signature),
        ),
        [command, directory, rest @ ..]
            if command != "sign-synthetic"
                && command != "verify-signed"
                && command != "seal-synthetic"
                && command != "verify-sealed"
                && command != "sign-recovery-witness"
                && command != "verify-recovery-witness" =>
        {
            review_snapshot(Path::new(directory), command, rest, None)
        }
        _ => Err("invalid snapshot command or arguments".into()),
    }
}

fn review_selection(args: &[OsString]) -> (&OsStr, &[OsString]) {
    args.split_first()
        .map_or((OsStr::new("verify"), &[][..]), |(command, arguments)| {
            (command.as_os_str(), arguments)
        })
}

fn sign_snapshot(directory: &Path, private: &Path, receipt: &Path) -> Result<()> {
    let (path, _lock) = lock_state(directory, false, false)?;
    let parent = receipt
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    if parent.starts_with(&path) {
        return Err("snapshot signature receipt must remain outside the snapshot directory".into());
    }
    let receipt = parent.join(
        receipt
            .file_name()
            .ok_or("snapshot receipt requires a filename")?,
    );
    let bytes = read_manifest(&path)?;
    let manifest = parse_manifest(&bytes)?;
    let _checked = verify_database(&path, &manifest)?;
    package_release::sign_detached(private, &signature_payload(&bytes), &receipt)?;
    File::open(parent)?.sync_all()?;
    println!("Signed exact synthetic Director snapshot manifest.");
    Ok(())
}

fn review_snapshot(
    directory: &Path,
    command: &OsStr,
    arguments: &[OsString],
    trust: Option<(&Path, &Path)>,
) -> Result<()> {
    if trust.is_none() {
        if command == "recover-artifact" {
            return Err("artifact recovery requires a signed snapshot receipt".into());
        }
        if command == "recover-repository-artifact" {
            return Err("repository artifact recovery requires a signed snapshot receipt".into());
        }
        if command == "recover-knowledge" {
            return Err("knowledge recovery requires a signed snapshot receipt".into());
        }
    }
    let (path, _lock) = lock_state(directory, false, false)?;
    let bytes = read_manifest(&path)?;
    let reviewer = if let Some((public, receipt)) = trust {
        let public = package_release::trusted_public(public)?;
        let signature = package_release::read_signature(receipt).map_err(|error| {
            format!("cannot read synthetic snapshot signature receipt: {error}")
        })?;
        Some(verify_reviewer(&public, &bytes, &signature)?)
    } else {
        None
    };
    let manifest = parse_manifest(&bytes)?;
    let ledger = verify_database(&path, &manifest)?;
    review_verified_snapshot(
        &path,
        command,
        arguments,
        &ledger,
        &manifest,
        &bytes,
        reviewer.as_deref(),
    )
}

fn review_verified_snapshot(
    path: &Path,
    command: &OsStr,
    arguments: &[OsString],
    ledger: &Ledger,
    manifest: &Manifest,
    manifest_bytes: &[u8],
    reviewer: Option<&str>,
) -> Result<()> {
    let mut output = io::stdout().lock();
    match (command.to_str(), arguments) {
        (Some("verify"), []) => {
            let director = hex(&manifest.source_director);
            if let Some(reviewer) = reviewer {
                writeln!(
                    output,
                    "Verified signed read-only synthetic Director snapshot | source {director} | {} bytes | SHA-256 {} | reviewer SHA-256 {reviewer}",
                    manifest.database_bytes, manifest.database_sha256
                )?;
            } else {
                writeln!(
                    output,
                    "Verified read-only synthetic Director snapshot | source {director} | {} bytes | SHA-256 {}",
                    manifest.database_bytes, manifest.database_sha256
                )?;
            }
        }
        (Some("programs"), []) => ledger.write_organization(&mut output)?,
        (Some("mission"), [program]) => {
            output.write_all(
                ledger
                    .read_mission(organization_name(program)?, None)?
                    .as_bytes(),
            )?;
        }
        (Some("mission"), [program, revision]) => {
            output.write_all(
                ledger
                    .read_mission(
                        organization_name(program)?,
                        Some(mission_revision(revision)?),
                    )?
                    .as_bytes(),
            )?;
        }
        (Some("archive"), [page, revision]) => {
            let page = mission_revision(page)?;
            let revision = mission_revision(revision)?;
            let (_, markdown) = ledger
                .archive_revision((page, revision))?
                .ok_or("snapshot Archive revision is unavailable")?;
            output.write_all(markdown.as_bytes())?;
        }
        (Some("artifact"), [execution]) => {
            output.write_all(&ledger.artifact(execution_id(execution)?)?.contents)?
        }
        (Some("recover-artifact"), [execution, destination]) => {
            let reviewer =
                reviewer.ok_or("artifact recovery requires a signed snapshot receipt")?;
            let artifact = ledger.artifact(execution_id(execution)?)?;
            let destination = recover_artifact(
                path,
                Path::new(destination),
                manifest,
                manifest_bytes,
                reviewer,
                &artifact,
            )?;
            writeln!(
                output,
                "Recovered one inert synthetic artifact at {}",
                destination.display().to_string().escape_debug()
            )?;
        }
        (Some("recover-repository-artifact"), [execution, destination]) => {
            let reviewer = reviewer
                .ok_or("repository artifact recovery requires a signed snapshot receipt")?;
            let destination = recover_repository_artifact(
                path,
                Path::new(destination),
                manifest,
                manifest_bytes,
                reviewer,
                ledger,
                execution_id(execution)?,
            )?;
            writeln!(
                output,
                "Recovered one inert synthetic repository artifact at {}",
                destination.display().to_string().escape_debug()
            )?;
        }
        (Some("recover-knowledge"), [program, mission, page, revision, destination]) => {
            let reviewer =
                reviewer.ok_or("knowledge recovery requires a signed snapshot receipt")?;
            let selection = KnowledgeSelection {
                program: organization_name(program)?,
                mission: mission_revision(mission)?,
                archive: (mission_revision(page)?, mission_revision(revision)?),
            };
            let destination = recover_knowledge(
                path,
                Path::new(destination),
                manifest,
                manifest_bytes,
                reviewer,
                ledger,
                selection,
            )?;
            writeln!(
                output,
                "Recovered signed snapshot knowledge at {}",
                destination.display().to_string().escape_debug()
            )?;
        }
        (Some("log"), []) => ledger.write_operations_log(None, &mut output)?,
        (Some("log"), [execution]) => {
            ledger.write_operations_log(Some(execution_id(execution)?), &mut output)?
        }
        _ => return Err("invalid read-only snapshot review command".into()),
    }
    Ok(())
}

#[derive(Serialize)]
struct RecoveryDescriptor<'a> {
    version: u32,
    source_director: String,
    source_snapshot_sha256: &'a str,
    source_manifest_sha256: String,
    reviewer_sha256: &'a str,
    execution: i64,
    assignment: u32,
    file: &'a str,
    revision: u32,
    artifact_sha256: String,
    artifact_bytes: usize,
    restrictions: Vec<RecoveryRestriction<'a>>,
}

#[derive(Serialize)]
struct RepositoryRecoveryDescriptor<'a> {
    format: &'static str,
    #[serde(flatten)]
    artifact: RecoveryDescriptor<'a>,
    base_sha256: String,
    capsule_sha256: String,
}

#[derive(Serialize)]
struct RecoveryRestriction<'a> {
    program: &'a str,
    cell: &'a str,
}

fn recover_artifact(
    snapshot: &Path,
    requested: &Path,
    manifest: &Manifest,
    manifest_bytes: &[u8],
    reviewer: &str,
    artifact: &Artifact,
) -> Result<PathBuf> {
    let destination = recovery_destination(snapshot, requested, "artifact")?;
    let grant = artifact.capsule.grant();
    let descriptor = RecoveryDescriptor {
        version: RECOVERY_VERSION,
        source_director: hex(&manifest.source_director),
        source_snapshot_sha256: &manifest.database_sha256,
        source_manifest_sha256: hex(&Sha256::digest(manifest_bytes)),
        reviewer_sha256: reviewer,
        execution: artifact.execution,
        assignment: artifact.capsule.assignment(),
        file: grant.file.filename(),
        revision: grant.revision,
        artifact_sha256: hex(&artifact.digest),
        artifact_bytes: artifact.contents.len(),
        restrictions: artifact
            .restrictions
            .iter()
            .map(|scope| RecoveryRestriction {
                program: &scope.program,
                cell: &scope.cell,
            })
            .collect(),
    };
    publish_artifact_recovery(&destination, "artifact", &descriptor, &artifact.contents)?;
    Ok(destination)
}

fn recover_repository_artifact(
    snapshot: &Path,
    requested: &Path,
    manifest: &Manifest,
    manifest_bytes: &[u8],
    reviewer: &str,
    ledger: &Ledger,
    execution: i64,
) -> Result<PathBuf> {
    let destination = recovery_destination(snapshot, requested, "repository artifact")?;
    let rendered =
        render_repository_recovery(manifest, manifest_bytes, reviewer, ledger, execution)?;
    publish_recovery(
        &destination,
        "repository artifact",
        &[
            (RECOVERY_ARTIFACT, &rendered.contents),
            (RECOVERY_DESCRIPTOR, &rendered.descriptor),
        ],
    )?;
    Ok(destination)
}

struct RenderedRepositoryRecovery {
    contents: Vec<u8>,
    descriptor: Vec<u8>,
}

fn render_repository_recovery(
    manifest: &Manifest,
    manifest_bytes: &[u8],
    reviewer: &str,
    ledger: &Ledger,
    execution: i64,
) -> Result<RenderedRepositoryRecovery> {
    let artifact =
        ledger.signed_snapshot_repository_artifact(execution, manifest.source_director)?;
    let grant = artifact.capsule.output();
    let descriptor = RepositoryRecoveryDescriptor {
        format: "area51-repository-artifact-recovery-v1",
        artifact: RecoveryDescriptor {
            version: RECOVERY_VERSION,
            source_director: hex(&manifest.source_director),
            source_snapshot_sha256: &manifest.database_sha256,
            source_manifest_sha256: hex(&Sha256::digest(manifest_bytes)),
            reviewer_sha256: reviewer,
            execution: artifact.execution,
            assignment: artifact.capsule.assignment(),
            file: grant.path().as_str(),
            revision: grant.revision(),
            artifact_sha256: hex(&artifact.digest),
            artifact_bytes: artifact.contents.len(),
            restrictions: artifact
                .restrictions
                .iter()
                .map(|scope| RecoveryRestriction {
                    program: &scope.program,
                    cell: &scope.cell,
                })
                .collect(),
        },
        base_sha256: hex(grant.base_sha256()),
        capsule_sha256: hex(&Sha256::digest(artifact.capsule.encode()?)),
    };
    Ok(RenderedRepositoryRecovery {
        descriptor: artifact_recovery_descriptor_bytes(&descriptor)?,
        contents: artifact.contents,
    })
}

fn publish_artifact_recovery(
    destination: &Path,
    kind: &str,
    descriptor: &impl Serialize,
    contents: &[u8],
) -> Result<()> {
    let bytes = artifact_recovery_descriptor_bytes(descriptor)?;
    publish_recovery(
        destination,
        kind,
        &[(RECOVERY_ARTIFACT, contents), (RECOVERY_DESCRIPTOR, &bytes)],
    )
}

fn artifact_recovery_descriptor_bytes(descriptor: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(descriptor)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_RECOVERY_DESCRIPTOR_BYTES {
        return Err("artifact recovery descriptor exceeds its size limit".into());
    }
    Ok(bytes)
}

fn recovery_destination(snapshot: &Path, requested: &Path, kind: &str) -> Result<PathBuf> {
    let destination = state_path(requested)?;
    if destination.starts_with(snapshot) || snapshot.starts_with(&destination) {
        return Err(
            format!("{kind} recovery destination must be separate from snapshot state").into(),
        );
    }
    if has_entry(&destination)? {
        return Err(format!("{kind} recovery destination already exists").into());
    }
    let parent = destination
        .parent()
        .ok_or("snapshot recovery needs a destination parent")?;
    for ancestor in parent.ancestors() {
        if has_entry(&ancestor.join(RECORD))?
            || Ledger::director_catalog_exists(ancestor)?
            || has_entry(&ancestor.join(MANIFEST))?
        {
            return Err(format!(
                "{kind} recovery destination must be outside Director and snapshot state"
            )
            .into());
        }
    }
    Ok(destination)
}

struct KnowledgeSelection<'a> {
    program: &'a str,
    mission: u32,
    archive: (u32, u32),
}

#[derive(Serialize)]
struct KnowledgeRecoveryDescriptor<'a> {
    version: u32,
    source_director: String,
    source_snapshot_sha256: &'a str,
    source_manifest_sha256: String,
    reviewer_sha256: &'a str,
    director_only: bool,
    program: &'a str,
    mission: MissionRecoveryDescriptor,
    archive: ArchiveRecoveryDescriptor<'a>,
}

#[derive(Serialize)]
struct MissionRecoveryDescriptor {
    revision: u32,
    bytes: usize,
    sha256: String,
}

#[derive(Serialize)]
struct ArchiveRecoveryDescriptor<'a> {
    page: u32,
    revision: u32,
    cell: &'a str,
    title: &'a str,
    director_only: bool,
    bytes: usize,
    sha256: String,
    restrictions: Vec<RecoveryRestriction<'a>>,
    accepted_proposal: Option<RecoveryProposal>,
}

fn recover_knowledge(
    snapshot: &Path,
    requested: &Path,
    manifest: &Manifest,
    manifest_bytes: &[u8],
    reviewer: &str,
    ledger: &Ledger,
    selection: KnowledgeSelection<'_>,
) -> Result<PathBuf> {
    let destination = recovery_destination(snapshot, requested, "knowledge")?;
    let program = selection.program;
    let (page, revision) = selection.archive;
    let mission = ledger.read_mission(program, Some(selection.mission))?;
    let archive = ledger.snapshot_archive_recovery(program, page, revision)?;
    let descriptor = KnowledgeRecoveryDescriptor {
        version: RECOVERY_VERSION,
        source_director: hex(&manifest.source_director),
        source_snapshot_sha256: &manifest.database_sha256,
        source_manifest_sha256: hex(&Sha256::digest(manifest_bytes)),
        reviewer_sha256: reviewer,
        director_only: true,
        program,
        mission: MissionRecoveryDescriptor {
            revision: selection.mission,
            bytes: mission.len(),
            sha256: hex(&Sha256::digest(mission.as_bytes())),
        },
        archive: ArchiveRecoveryDescriptor {
            page,
            revision,
            cell: &archive.cell,
            title: &archive.title,
            director_only: archive.director_only,
            bytes: archive.body.len(),
            sha256: hex(&Sha256::digest(archive.body.as_bytes())),
            restrictions: archive
                .restrictions
                .iter()
                .map(|scope| RecoveryRestriction {
                    program: &scope.program,
                    cell: &scope.cell,
                })
                .collect(),
            accepted_proposal: archive.accepted_proposal,
        },
    };
    let mut bytes = serde_json::to_vec_pretty(&descriptor)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_RECOVERY_DESCRIPTOR_BYTES {
        return Err("knowledge recovery descriptor exceeds its size limit".into());
    }
    publish_recovery(
        &destination,
        "knowledge",
        &[
            (RECOVERY_MISSION, mission.as_bytes()),
            (RECOVERY_ARCHIVE, archive.body.as_bytes()),
            (RECOVERY_DESCRIPTOR, &bytes),
        ],
    )?;
    Ok(destination)
}

fn has_entry(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn publish_recovery(destination: &Path, kind: &str, files: &[(&str, &[u8])]) -> Result<()> {
    let parent = destination
        .parent()
        .ok_or("snapshot recovery needs a destination parent")?;
    let parent_directory = File::open(parent)?;
    let staged = tempfile::Builder::new()
        .prefix(&format!(".a51-{kind}-recovery-"))
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    for (name, bytes) in files {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(staged.path().join(name))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    File::open(staged.path())?.sync_all()?;
    package_release::publish_new_directory(staged.path(), destination).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            format!("{kind} recovery destination already exists")
        } else {
            format!("could not publish recovered {kind}: {error}")
        }
    })?;
    let _ = staged.keep();
    parent_directory.sync_all()?;
    Ok(())
}

fn read_manifest(path: &Path) -> Result<Vec<u8>> {
    for entry in fs::read_dir(path)? {
        let name = entry?.file_name();
        if name != OsStr::new(DATABASE) && name != OsStr::new(MANIFEST) {
            return Err("snapshot directory contains an unexpected entry".into());
        }
    }
    let mut bytes = Vec::new();
    open_record(&path.join(MANIFEST))?
        .ok_or("snapshot manifest is missing")?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("snapshot manifest exceeds its size limit".into());
    }
    Ok(bytes)
}

fn verify_reviewer(public: &[u8], manifest: &[u8], signature: &[u8]) -> Result<String> {
    package_release::verify_detached(public, &signature_payload(manifest), signature)
        .map_err(|_| "invalid synthetic snapshot reviewer signature")?;
    Ok(hex(&Sha256::digest(public)))
}

fn signature_payload(manifest_bytes: &[u8]) -> Vec<u8> {
    [SNAPSHOT_SIGNING_CONTEXT, manifest_bytes].concat()
}

fn parse_manifest(bytes: &[u8]) -> Result<Manifest> {
    let manifest: Manifest =
        serde_json::from_slice(bytes).map_err(|_| "malformed snapshot manifest")?;
    if manifest.version != VERSION {
        return Err("unsupported snapshot manifest version".into());
    }
    Ok(manifest)
}

fn database_len(bytes: u64) -> Result<usize> {
    if !(1..=MAX_DATABASE_BYTES).contains(&bytes) {
        return Err("snapshot database exceeds the supported size or is empty".into());
    }
    Ok(usize::try_from(bytes)?)
}

fn verify_database(path: &Path, manifest: &Manifest) -> Result<Ledger> {
    let limit = manifest.database_bytes;
    let len = database_len(limit)?;
    let source = open_record(&path.join(DATABASE))?.ok_or("snapshot database is missing")?;
    if source.metadata()?.len() != limit {
        return Err("snapshot database differs from its manifest".into());
    }
    let deadline = Instant::now() + COPY_TIMEOUT;
    let ledger = Ledger::open_snapshot_image(len, |image| {
        let (size, digest) = fingerprint(source, image, (limit, deadline))?;
        check_database_fingerprint(manifest, size, &digest)
    })?;
    ledger.verify_recorded_snapshot_origin(manifest.source_director)?;
    Ok(ledger)
}

fn check_database_fingerprint(manifest: &Manifest, size: u64, digest: &str) -> Result<()> {
    if size != manifest.database_bytes || digest != manifest.database_sha256 {
        return Err("snapshot database differs from its manifest".into());
    }
    Ok(())
}

fn fingerprint(
    mut source: impl Read,
    mut copy: impl Write,
    (limit, deadline): (u64, Instant),
) -> Result<(u64, String)> {
    let mut digest = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = [0; 64 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err("snapshot verification copy exceeded its time limit".into());
        }
        let read = source.read(&mut buffer)?;
        bytes += read as u64;
        if bytes > limit {
            return Err("snapshot database differs from its manifest".into());
        }
        if Instant::now() >= deadline {
            return Err("snapshot verification copy exceeded its time limit".into());
        }
        if read == 0 {
            return Ok((bytes, hex(&digest.finalize())));
        }
        copy.write_all(&buffer[..read])?;
        digest.update(&buffer[..read]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_artifact_recovery_requires_signature_and_exports_exact_sealed_bytes() -> Result<()>
    {
        use crate::{ledger::Scope, scratch::ScratchRoot};
        use area51::{
            repository_capsule::{
                RepositoryCapsule, RepositoryInput, RepositoryOutput, RepositoryPath,
            },
            source_bundle::NamedSourceRevision,
        };

        let temporary = tempfile::tempdir()?;
        let parent = temporary.path().canonicalize()?;
        let state = parent.join("state");
        super::super::report(Some(&state), true)?;
        let director = with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut live = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Rules",
        };
        let source = NamedSourceRevision::new("rules.rs", 3)?;
        let path = RepositoryPath::new("src/rules.rs")?;
        let base = "fn rules() {}\n";
        let replacement = b"pub fn rules() {}\n";
        let base_digest: [u8; 32] = Sha256::digest(base).into();
        let capsule = RepositoryCapsule::new(
            19,
            RepositoryOutput::new(path.clone(), 4, base_digest)?,
            vec![RepositoryInput::new(path, source.clone(), base_digest)],
            "Recover one exact inert repository artifact.",
        )?;
        live.create_program(scope.program)?;
        live.create_cell(scope.program, scope.cell)?;
        live.publish_named_source(scope, &source, base)?;
        live.approve_repository_assignment(director, scope, &capsule, &[1; 32], None)?;
        let approved = live.approved_repository_assignment(director, capsule.assignment())?;
        let scratch = ScratchRoot::open(&state)?;
        let directory = scratch.create_for_program(scope.program, false)?;
        let execution = live.begin_repository_execution(director, &approved, 123, &directory)?;
        live.acknowledge_repository_staging(director, execution, &approved)?;
        live.settle_repository_execution(execution, &capsule, Some(replacement), || true)?;
        assert!(
            live.signed_snapshot_repository_artifact(execution, director)
                .is_err()
        );

        let snapshot = parent.join("snapshot");
        create(&state, &snapshot)?;
        let manifest = read_manifest(&snapshot)?;
        let checked = verify_database(&snapshot, &parse_manifest(&manifest)?)?;
        assert!(checked.repository_artifact(execution).is_err());
        let mut wrong_director = director;
        wrong_director[0] ^= 1;
        assert!(
            checked
                .signed_snapshot_repository_artifact(execution, wrong_director)
                .is_err()
        );

        let recovered = parent.join("recovered");
        let execution_arg: OsString = execution.to_string().into();
        let selector = OsStr::new("recover-repository-artifact");
        let unsigned = review_snapshot(
            &snapshot,
            selector,
            &[execution_arg.clone(), recovered.as_os_str().into()],
            None,
        );
        assert_eq!(
            unsigned.unwrap_err().to_string(),
            "repository artifact recovery requires a signed snapshot receipt"
        );
        assert!(!recovered.exists());

        let private = parent.join("reviewer.key");
        let public = parent.join("reviewer.pub");
        let receipt = parent.join("snapshot.receipt");
        package_release::command(&[
            "keygen-synthetic".into(),
            private.as_os_str().into(),
            public.as_os_str().into(),
        ])?;
        sign_snapshot(&snapshot, &private, &receipt)?;
        let signed = parent.join("signed");
        assert!(
            review_snapshot(
                &snapshot,
                OsStr::new("recover-artifact"),
                &[execution_arg.clone(), signed.as_os_str().into()],
                Some((&public, &receipt))
            )
            .is_err()
        );
        assert!(!signed.exists());
        review_snapshot(
            &snapshot,
            selector,
            &[execution_arg.clone(), signed.as_os_str().into()],
            Some((&public, &receipt)),
        )?;

        let keys = parent.join("keys");
        let backups = parent.join("backups");
        fs::create_dir(&keys)?;
        fs::create_dir(&backups)?;
        let key = keys.join("recovery");
        let backup = backups.join("encrypted");
        sealed::seal(&snapshot, &public, &receipt, &key, &backup)?;
        let pin = hex(&Sha256::digest(fs::read(&backup)?));
        let sealed = |pin: &str| {
            review(&[
                "verify-sealed".into(),
                backup.as_os_str().into(),
                public.as_os_str().into(),
                key.as_os_str().into(),
                pin.into(),
                selector.into(),
                execution_arg.clone(),
                recovered.as_os_str().into(),
            ])
        };
        assert!(sealed(&"0".repeat(64)).is_err());
        assert!(!recovered.exists());
        sealed(&pin)?;
        assert_eq!(fs::read_dir(&recovered)?.count(), 2);
        assert_eq!(fs::read(recovered.join(RECOVERY_ARTIFACT))?, replacement);
        let bytes = fs::read(recovered.join(RECOVERY_DESCRIPTOR))?;
        assert_eq!(fs::read(signed.join(RECOVERY_DESCRIPTOR))?, bytes);
        assert_eq!(fs::read(signed.join(RECOVERY_ARTIFACT))?, replacement);
        let record: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(record["format"], "area51-repository-artifact-recovery-v1");
        assert_eq!(record["source_director"], hex(&director));
        assert_eq!(
            record["source_manifest_sha256"],
            hex(&Sha256::digest(manifest))
        );
        assert_eq!(record["assignment"], 19);
        assert_eq!(record["execution"], execution);
        assert_eq!(record["file"], "src/rules.rs");
        assert_eq!(record["revision"], 4);
        assert_eq!(record["artifact_sha256"], hex(&Sha256::digest(replacement)));
        assert_eq!(record["artifact_bytes"], replacement.len());
        assert_eq!(record["base_sha256"], hex(&base_digest));
        assert_eq!(
            record["capsule_sha256"],
            hex(&Sha256::digest(capsule.encode()?))
        );
        assert_eq!(
            record["restrictions"],
            serde_json::json!([{"program":"Synthetic", "cell":"Rules"}])
        );
        assert!(sealed(&pin).is_err());
        assert!(super::super::report(Some(&recovered), true).is_err());
        assert!(Ledger::open_for_launch(&recovered).is_err());

        let witness = parent.join("recovery-witness.json");
        let create_witness = |key: &Path, execution: i64, destination: &Path| {
            review(&[
                "verify-sealed".into(),
                backup.as_os_str().into(),
                public.as_os_str().into(),
                key.as_os_str().into(),
                pin.as_str().into(),
                "witness-repository-artifact".into(),
                execution.to_string().into(),
                destination.as_os_str().into(),
            ])
        };
        assert!(create_witness(&parent.join("missing"), execution, &witness).is_err());
        assert!(create_witness(&key, execution + 1, &witness).is_err());
        assert!(create_witness(&key, execution, &state.join("witness")).is_err());
        assert!(!witness.exists());
        assert!(!state.join("witness").exists());
        assert!(
            review_snapshot(
                &snapshot,
                OsStr::new("witness-repository-artifact"),
                &[execution_arg, witness.as_os_str().into()],
                Some((&public, &receipt)),
            )
            .is_err()
        );
        assert!(!witness.exists());
        create_witness(&key, execution, &witness)?;
        assert!(create_witness(&key, execution, &witness).is_err());
        assert_eq!(fs::metadata(&witness)?.permissions().mode() & 0o777, 0o600);
        let witness_bytes = fs::read(&witness)?;
        let observed: serde_json::Value = serde_json::from_slice(&witness_bytes)?;
        assert_eq!(
            observed,
            serde_json::json!({
                "format":"area51-sealed-repository-recovery-witness-v1",
                "backup_sha256":pin,
                "snapshot_reviewer_sha256":hex(&Sha256::digest(fs::read(&public)?)),
                "source_manifest_sha256":record["source_manifest_sha256"],
                "execution":execution,
                "artifact_sha256":hex(&Sha256::digest(replacement)),
                "recovery_descriptor_sha256":hex(&Sha256::digest(bytes)),
            })
        );

        let attestor = parent.join("attestor.key");
        let attestor_public = parent.join("attestor.pub");
        let signature = parent.join("recovery-witness.sig");
        package_release::command(&[
            "keygen-synthetic".into(),
            attestor.as_os_str().into(),
            attestor_public.as_os_str().into(),
        ])?;
        let sign = |secret: &Path, claimed: &Path| {
            review(&[
                "sign-recovery-witness".into(),
                witness.as_os_str().into(),
                secret.as_os_str().into(),
                claimed.as_os_str().into(),
                signature.as_os_str().into(),
            ])
        };
        assert!(sign(&private, &public).is_err());
        assert!(sign(&private, &attestor_public).is_err());
        assert!(!signature.exists());
        sign(&attestor, &attestor_public)?;
        assert!(sign(&attestor, &attestor_public).is_err());
        assert_eq!(
            fs::metadata(&signature)?.permissions().mode() & 0o777,
            0o600
        );

        let verify = |ciphertext: &Path,
                      digest: &str,
                      selected: i64,
                      reviewer: &Path,
                      attestor: &Path,
                      detached: &Path| {
            review(&[
                "verify-recovery-witness".into(),
                ciphertext.as_os_str().into(),
                digest.into(),
                selected.to_string().into(),
                reviewer.as_os_str().into(),
                attestor.as_os_str().into(),
                witness.as_os_str().into(),
                detached.as_os_str().into(),
            ])
        };
        fs::remove_file(&key)?;
        fs::remove_file(&attestor)?;
        fs::remove_file(&private)?;
        verify(
            &backup,
            &pin,
            execution,
            &public,
            &attestor_public,
            &signature,
        )?;
        for invalid in [
            verify(
                &backup,
                &"0".repeat(64),
                execution,
                &public,
                &attestor_public,
                &signature,
            ),
            verify(
                &backup,
                &pin,
                execution + 1,
                &public,
                &attestor_public,
                &signature,
            ),
            verify(
                &backup,
                &pin,
                execution,
                &attestor_public,
                &public,
                &signature,
            ),
            verify(&backup, &pin, execution, &public, &public, &signature),
            verify(
                &backup,
                &pin,
                execution,
                &public,
                &attestor_public,
                &receipt,
            ),
        ] {
            assert!(invalid.is_err());
        }

        let mut tampered = fs::read(&backup)?;
        *tampered.last_mut().ok_or("missing fixture tag")? ^= 1;
        let other_backup = backups.join("tampered");
        sealed::persist(&other_backup, &[&tampered])?;
        assert!(
            verify(
                &other_backup,
                &pin,
                execution,
                &public,
                &attestor_public,
                &signature
            )
            .is_err()
        );
        let witness_string = std::str::from_utf8(&witness_bytes)?;
        let altered_hash = witness_string.replace(
            record["artifact_sha256"]
                .as_str()
                .ok_or("missing fixture hash")?,
            &"7".repeat(64),
        );
        fs::write(&witness, altered_hash)?;
        assert_eq!(
            verify(
                &backup,
                &pin,
                execution,
                &public,
                &attestor_public,
                &signature
            )
            .unwrap_err()
            .to_string(),
            "invalid synthetic recovery witness custody signature"
        );
        fs::write(&witness, [b" ".as_slice(), &witness_bytes].concat())?;
        assert_eq!(
            verify(
                &backup,
                &pin,
                execution,
                &public,
                &attestor_public,
                &signature
            )
            .unwrap_err()
            .to_string(),
            "invalid canonical synthetic recovery witness"
        );
        fs::write(&witness, &witness_bytes)?;
        fs::set_permissions(&witness, fs::Permissions::from_mode(0o644))?;
        assert!(
            verify(
                &backup,
                &pin,
                execution,
                &public,
                &attestor_public,
                &signature
            )
            .is_err()
        );
        assert!(Ledger::open_for_launch(&witness).is_err());
        Ok(())
    }

    #[test]
    fn snapshot_creation_only_publishes_valid_complete_directories() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let path = parent.path().canonicalize()?;
        let state = path.join("state");
        let destination = path.join("snapshot");
        super::super::report(Some(&state), true)?;
        drop(Ledger::create_or_open(&state)?);
        let writer = rusqlite::Connection::open(state.join("disclosures.sqlite3"))?;
        writer.pragma_update(None, "foreign_keys", false)?;
        writer.execute(
            "INSERT INTO cells VALUES ('Missing Program', 'Synthetic Cell')",
            [],
        )?;
        assert_eq!(
            create(&state, &destination).unwrap_err().to_string(),
            "snapshot database failed SQLite integrity checks"
        );
        assert!(!has_entry(&destination)?);
        assert_eq!(fs::read_dir(&path)?.count(), 1);

        writer.execute("DELETE FROM cells WHERE program = 'Missing Program'", [])?;
        create(&state, &destination)?;
        let manifest = read_manifest(&destination)?;
        let parsed = parse_manifest(&manifest)?;
        let verified = verify_database(&destination, &parsed)?;
        assert_eq!(fs::read_dir(&destination)?.count(), 2);
        assert_eq!(fs::read_dir(&path)?.count(), 2);
        assert_eq!(
            create(&state, &destination).unwrap_err().to_string(),
            "snapshot destination already exists"
        );
        assert_eq!(read_manifest(&destination)?, manifest);

        // A reviewed handle keeps the same exact bytes even if the loose
        // snapshot file subsequently changes on disk.
        let snapshot_writer = rusqlite::Connection::open(destination.join(DATABASE))?;
        snapshot_writer.execute("INSERT INTO programs VALUES ('Later')", [])?;
        drop(snapshot_writer);
        let mut recovered = Vec::new();
        verified.write_organization(&mut recovered)?;
        assert!(recovered.is_empty());
        assert_eq!(
            verify_database(&destination, &parsed)
                .err()
                .unwrap()
                .to_string(),
            "snapshot database differs from its manifest"
        );
        Ok(())
    }

    #[test]
    fn signed_knowledge_recovery_is_exact_inert_and_preserves_proposal_origin() -> Result<()> {
        use crate::ledger::{ArchiveRevision, Scope};
        use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

        let fixture = tempfile::tempdir()?;
        let path = fixture.path().canonicalize()?;
        let state = path.join("state");
        let snapshot = path.join("snapshot");
        let key = path.join("reviewer.key");
        let public = path.join("reviewer.pub");
        let receipt = path.join("snapshot.receipt");
        let destination = path.join("evidence");
        super::super::report(Some(&state), true)?;
        let mut ledger = Ledger::create_or_open(&state)?;
        for program in ["Primary", "Other"] {
            ledger.create_program(program)?;
            ledger.create_cell(program, "Cell")?;
            ledger.record_mission(program, 0, "private synthetic mission\n")?;
        }
        let scope = Scope {
            program: "Primary",
            cell: "Cell",
        };
        ledger.publish_archive(&ArchiveRevision {
            page: 14,
            revision: 1,
            scope,
            director_only: false,
            title: "Exact title",
            body: "original Archive page\n",
        })?;
        let capsule = TaskCapsule::new(
            12,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "synthetic proposal",
        )?;
        ledger.approve_all(&[(&capsule, scope)], None)?;
        ledger.grant_archive(12, 14, 1)?;
        let execution = ledger.begin_disclosure(&capsule, scope, 100, None)?;
        ledger.acknowledge(execution)?;
        ledger.record_completed_artifact(execution, &capsule, b"synthetic artifact")?;
        let proposal = ledger
            .propose_archive(execution, 14, 1, "accepted exact Archive page\n")?
            .ok_or("synthetic proposal missing")?;
        let draft = ledger.archive_proposal_preview(proposal)?;
        assert_eq!(
            ledger.accept_archive_proposal(proposal, draft.as_bytes())?,
            2
        );
        drop(ledger);
        create(&state, &snapshot)?;
        Ledger::open_for_launch(&state)?.record_mission("Primary", 1, "later live revision\n")?;
        package_release::command(&[
            "keygen-synthetic".into(),
            key.as_os_str().to_owned(),
            public.as_os_str().to_owned(),
        ])?;
        sign_snapshot(&snapshot, &key, &receipt)?;
        let database = fs::read(snapshot.join(DATABASE))?;
        let before = fs::read(state.join("disclosures.sqlite3"))?;
        let recover = |trust, program: &str, mission: &str| {
            review_snapshot(
                &snapshot,
                OsStr::new("recover-knowledge"),
                &[
                    program.into(),
                    mission.into(),
                    "14".into(),
                    "2".into(),
                    destination.as_os_str().to_owned(),
                ],
                trust,
            )
        };
        assert!(recover(None, "Primary", "1").is_err());
        let trust = Some((public.as_path(), receipt.as_path()));
        assert!(recover(trust, "Other", "1").is_err());
        assert!(recover(trust, "Primary", "2").is_err());
        assert!(!destination.exists());
        recover(trust, "Primary", "1")?;
        let descriptor_bytes = fs::read(destination.join(RECOVERY_DESCRIPTOR))?;
        let descriptor: serde_json::Value = serde_json::from_slice(&descriptor_bytes)?;
        assert_eq!(descriptor["archive"]["accepted_proposal"]["id"], proposal);
        assert_eq!(
            descriptor["archive"]["accepted_proposal"]["producing_execution"],
            execution
        );
        assert_eq!(
            descriptor["archive"]["accepted_proposal"]["base_revision"],
            1
        );
        assert_eq!(descriptor["archive"]["director_only"], false);
        assert_eq!(descriptor["director_only"], true);
        assert!(recover(trust, "Primary", "1").is_err());
        assert_eq!(
            fs::read(destination.join(RECOVERY_DESCRIPTOR))?,
            descriptor_bytes
        );
        assert!(super::super::report(Some(&destination), true).is_err());
        assert!(Ledger::open_for_launch(&destination).is_err());
        assert_eq!(fs::read(state.join("disclosures.sqlite3"))?, before);
        assert_eq!(fs::read(snapshot.join(DATABASE))?, database);
        fs::rename(&snapshot, path.join("source-unavailable"))?;
        assert_eq!(
            fs::read(destination.join(RECOVERY_MISSION))?,
            b"private synthetic mission\n"
        );
        assert_eq!(
            fs::read(destination.join(RECOVERY_ARCHIVE))?,
            b"accepted exact Archive page\n"
        );
        Ok(())
    }

    #[test]
    fn signed_artifact_recovery_is_exact_private_and_carries_no_live_authority() -> Result<()> {
        use crate::ledger::Scope;
        use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

        let workspace = tempfile::tempdir()?;
        let path = workspace.path().canonicalize()?;
        let state = path.join("state");
        let snapshot = path.join("snapshot");
        super::super::report(Some(&state), true)?;
        let scope = Scope {
            program: "Synthetic Program",
            cell: "Cell",
        };
        let capsule = TaskCapsule::new(
            12,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "synthetic artifact recovery review",
        )?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.approve_all(&[(&capsule, scope)], None)?;
        let execution = ledger.begin_disclosure(&capsule, scope, 100, None)?;
        ledger.acknowledge(execution)?;
        let payload = b"synthetic artifact\0\xff";
        let digest = ledger.record_completed_artifact(execution, &capsule, payload)?;
        drop(ledger);

        create(&state, &snapshot)?;
        let reviewer = path.join("reviewer.pub");
        let other = path.join("other.pub");
        let private = path.join("reviewer.key");
        let receipt = path.join("snapshot.receipt");
        for (key, public) in [(&private, &reviewer), (&path.join("other.key"), &other)] {
            package_release::command(&[
                "keygen-synthetic".into(),
                key.as_os_str().to_owned(),
                public.as_os_str().to_owned(),
            ])?;
        }
        sign_snapshot(&snapshot, &private, &receipt)?;
        let manifest_bytes = fs::read(snapshot.join(MANIFEST))?;
        let manifest = parse_manifest(&manifest_bytes)?;
        let snapshot_bytes = fs::read(snapshot.join(DATABASE))?;
        assert_eq!(fs::read_dir(&snapshot)?.count(), 2);
        let verified_image = verify_database(&snapshot, &manifest)?;
        assert_eq!(fs::read_dir(&snapshot)?.count(), 2);
        for invalid_size in [0, MAX_DATABASE_BYTES + 1] {
            let invalid = Manifest {
                database_bytes: invalid_size,
                database_sha256: manifest.database_sha256.clone(),
                ..manifest
            };
            assert_eq!(
                verify_database(&snapshot, &invalid)
                    .err()
                    .unwrap()
                    .to_string(),
                "snapshot database exceeds the supported size or is empty"
            );
        }
        let before = fs::read(state.join("disclosures.sqlite3"))?;
        let identity = fs::read(state.join(RECORD))?;
        let execution_arg: OsString = execution.to_string().into();
        let recover = |key: Option<&Path>, id: &OsStr, destination: &Path| {
            review_snapshot(
                &snapshot,
                OsStr::new("recover-artifact"),
                &[id.to_owned(), destination.as_os_str().to_owned()],
                key.map(|key| (key, receipt.as_path())),
            )
        };
        let destination = path.join("recovered");
        assert!(recover(None, &execution_arg, &destination).is_err());
        assert!(recover(Some(&other), &execution_arg, &destination).is_err());
        assert!(recover(Some(&reviewer), OsStr::new("184467"), &destination).is_err());
        assert!(!destination.exists());

        let mut forged = snapshot_bytes.clone();
        *forged.last_mut().unwrap() ^= 1;
        fs::write(snapshot.join(DATABASE), forged)?;
        assert!(recover(Some(&reviewer), &execution_arg, &destination).is_err());
        assert_eq!(verified_image.artifact(execution)?.contents, payload);
        assert!(!destination.exists());
        fs::write(
            snapshot.join(DATABASE),
            &snapshot_bytes[..snapshot_bytes.len() - 1],
        )?;
        assert!(recover(Some(&reviewer), &execution_arg, &destination).is_err());
        assert_eq!(verified_image.artifact(execution)?.digest, digest);
        fs::write(snapshot.join(DATABASE), &snapshot_bytes)?;

        for unsafe_path in [state.join("recovery"), snapshot.join("recovery")] {
            assert!(recover(Some(&reviewer), &execution_arg, &unsafe_path).is_err());
            assert!(!unsafe_path.exists());
        }
        std::os::unix::fs::symlink(&state, &destination)?;
        assert!(recover(Some(&reviewer), &execution_arg, &destination).is_err());
        assert_eq!(fs::read_link(&destination)?, state);
        fs::remove_file(&destination)?;

        recover(Some(&reviewer), &execution_arg, &destination)?;
        assert_eq!(
            fs::metadata(&destination)?.permissions().mode() & 0o777,
            0o700
        );
        let mut entries = fs::read_dir(&destination)?
            .map(|entry| Ok(entry?.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        entries.sort();
        assert_eq!(
            entries,
            [
                OsString::from(RECOVERY_ARTIFACT),
                OsString::from(RECOVERY_DESCRIPTOR)
            ]
        );
        for entry in entries {
            assert_eq!(
                fs::metadata(destination.join(entry))?.permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(fs::read(destination.join(RECOVERY_ARTIFACT))?, payload);
        let descriptor_bytes = fs::read(destination.join(RECOVERY_DESCRIPTOR))?;
        let descriptor: serde_json::Value = serde_json::from_slice(&descriptor_bytes)?;
        assert_eq!(
            descriptor,
            serde_json::json!({
                "version":1,
                "source_director":hex(&manifest.source_director),
                "source_snapshot_sha256":manifest.database_sha256,
                "source_manifest_sha256":hex(&Sha256::digest(&manifest_bytes)),
                "reviewer_sha256":hex(&Sha256::digest(package_release::trusted_public(&reviewer)?)),
                "execution":execution,
                "assignment":12,
                "file":"clamp.rs",
                "revision":4,
                "artifact_sha256":hex(&digest),
                "artifact_bytes":payload.len(),
                "restrictions":[{"program":scope.program,"cell":scope.cell}],
            })
        );
        assert!(recover(Some(&reviewer), &execution_arg, &destination).is_err());
        assert_eq!(
            fs::read(destination.join(RECOVERY_DESCRIPTOR))?,
            descriptor_bytes
        );
        assert!(super::super::report(Some(&destination), true).is_err());
        assert!(Ledger::open_for_launch(&destination).is_err());
        assert!(!destination.join(RECORD).exists());
        assert_eq!(fs::read(state.join(RECORD))?, identity);
        assert_eq!(fs::read(state.join("disclosures.sqlite3"))?, before);
        assert_eq!(fs::read(snapshot.join(MANIFEST))?, manifest_bytes);
        assert_eq!(fs::read(snapshot.join(DATABASE))?, snapshot_bytes);
        Ok(())
    }

    #[test]
    fn failed_recovery_publication_preserves_the_destination_and_drops_staging() -> Result<()> {
        let parent = tempfile::tempdir()?;
        let destination = parent.path().join("existing");
        fs::create_dir(&destination)?;
        fs::write(destination.join("unrelated"), b"existing")?;
        assert!(
            publish_recovery(
                &destination,
                "artifact",
                &[
                    (RECOVERY_ARTIFACT, b"payload"),
                    (RECOVERY_DESCRIPTOR, b"descriptor"),
                ]
            )
            .is_err()
        );
        assert_eq!(fs::read(destination.join("unrelated"))?, b"existing");
        assert!(!destination.join(RECOVERY_ARTIFACT).exists());
        assert!(!destination.join(RECOVERY_DESCRIPTOR).exists());
        assert_eq!(fs::read_dir(parent.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn snapshot_copy_rejects_too_many_bytes_and_expired_deadlines() -> Result<()> {
        let mut copied = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (size, digest) = fingerprint(b"test".as_slice(), &mut copied, (4, deadline))?;
        assert_eq!(size, 4);
        assert_eq!(digest, hex(&Sha256::digest(b"test")));
        assert_eq!(copied, b"test");
        copied.clear();

        for (bound, expected) in [
            ((3, deadline), "snapshot database differs from its manifest"),
            (
                (4, Instant::now()),
                "snapshot verification copy exceeded its time limit",
            ),
        ] {
            assert_eq!(
                fingerprint(b"test".as_slice(), &mut copied, bound)
                    .unwrap_err()
                    .to_string(),
                expected
            );
            assert!(copied.is_empty());
        }
        Ok(())
    }
}
