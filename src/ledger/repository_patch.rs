//! Private prepared batches are distinct from public-to-the-Director artifacts.
//! Publication requires a separate single-use verification and one transaction.
#![allow(
    dead_code,
    reason = "operator dispatch for v5 patches is not yet wired"
)]

use area51::{
    elastic_budget::ElasticBudget,
    repository_assembly::RepositoryAssembly,
    repository_capsule::{RepositoryCapsule, RepositoryPath},
    repository_native::ConfirmedPatch,
    repository_patch::PreparedPatch,
    source_bundle::{MAX_CHECKOUT_STAGED_BYTES, MAX_REPOSITORY_SOURCE_BYTES},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::{
    DIRECTOR_APPLICATION_ID, Ledger,
    assignment::{
        Outcome, deadline_passed, load_execution, record_expiration, record_publication,
        require_deadline,
    },
    repository::{ApprovedRepositoryAssignment, load_approved, repository_publication_allowed},
    repository_artifact::{exact_source_receipts, finish_run, repository_run_binding},
    require_catalog_origin,
};
use crate::Result;

mod handoff;
mod verifier;
pub(super) use handoff::HANDOFF_SCHEMA;
pub(super) use handoff::read_published_batch;

pub(super) const VERIFIER_LEASE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_patch_verifier_leases (
    execution INTEGER PRIMARY KEY REFERENCES repository_patch_verifications(execution),
    program TEXT NOT NULL REFERENCES programs(name),
    scratch TEXT NOT NULL UNIQUE,
    directory_identity BLOB NOT NULL CHECK(length(directory_identity) = 16),
    file_identity BLOB NOT NULL CHECK(length(file_identity) = 16),
    phase INTEGER NOT NULL DEFAULT 0 CHECK(phase BETWEEN 0 AND 2),
    finished INTEGER NOT NULL DEFAULT 0 CHECK(finished IN (0, 1))
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_patch_verifier_lease_fixed
    BEFORE UPDATE OF execution, program, scratch, directory_identity, file_identity
    ON repository_patch_verifier_leases
    BEGIN SELECT RAISE(ABORT, 'patch verifier lease identity is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_verifier_lease_ordered
    BEFORE UPDATE ON repository_patch_verifier_leases
    WHEN OLD.finished=1 OR
      NOT ((NEW.phase=OLD.phase+1 AND NEW.finished=0)
           OR (NEW.phase=OLD.phase AND NEW.finished=1))
    BEGIN SELECT RAISE(ABORT, 'patch verifier lease phase is monotonic'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_verifier_lease_retained
    BEFORE DELETE ON repository_patch_verifier_leases
    BEGIN SELECT RAISE(ABORT, 'patch verifier lease is retained'); END;
";

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_patch_candidates (
    execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    manifest BLOB NOT NULL CHECK(length(manifest)=32),
    edit_bytes INTEGER NOT NULL CHECK(edit_bytes BETWEEN 1 AND 524288),
    file_count INTEGER NOT NULL CHECK(file_count BETWEEN 1 AND 32),
    UNIQUE(execution, manifest)
) STRICT;
CREATE TABLE IF NOT EXISTS repository_patch_candidate_files (
    execution INTEGER NOT NULL REFERENCES repository_patch_candidates(execution),
    path TEXT NOT NULL CHECK(length(CAST(path AS BLOB)) BETWEEN 1 AND 1024),
    revision INTEGER NOT NULL CHECK(revision > 0),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    contents BLOB NOT NULL CHECK(length(contents) <= 2097152),
    PRIMARY KEY(execution, path)
) STRICT;
CREATE TABLE IF NOT EXISTS repository_patch_verifier_approvals (
    execution INTEGER PRIMARY KEY,
    manifest BLOB NOT NULL,
    plan BLOB NOT NULL CHECK(length(plan)=32),
    UNIQUE(execution, manifest, plan),
    FOREIGN KEY(execution, manifest) REFERENCES repository_patch_candidates(execution, manifest)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_patch_verifier_approval_no_update BEFORE UPDATE ON repository_patch_verifier_approvals
    BEGIN SELECT RAISE(ABORT, 'patch verifier approval is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_verifier_approval_no_delete BEFORE DELETE ON repository_patch_verifier_approvals
    BEGIN SELECT RAISE(ABORT, 'patch verifier approval is retained'); END;
CREATE TABLE IF NOT EXISTS repository_patch_verifications (
    execution INTEGER PRIMARY KEY,
    manifest BLOB NOT NULL,
    plan BLOB NOT NULL CHECK(length(plan)=32),
    nonce BLOB NOT NULL UNIQUE CHECK(length(nonce)=16),
    outcome TEXT CHECK(outcome IN ('passed','failed')),
    evidence BLOB CHECK(length(evidence)=32),
    CHECK((outcome IS NULL) = (evidence IS NULL)),
    FOREIGN KEY(execution, manifest, plan) REFERENCES repository_patch_verifier_approvals(execution, manifest, plan)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_patch_verification_retained
    BEFORE DELETE ON repository_patch_verifications
    BEGIN SELECT RAISE(ABORT, 'patch verification is single-use'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_verification_monotonic
    BEFORE UPDATE ON repository_patch_verifications
    WHEN OLD.outcome IS NOT NULL OR NEW.outcome IS NULL
      OR OLD.execution != NEW.execution OR OLD.manifest != NEW.manifest
      OR OLD.plan != NEW.plan OR OLD.nonce != NEW.nonce
    BEGIN SELECT RAISE(ABORT, 'patch verification identity and terminal result are immutable'); END;
CREATE TABLE IF NOT EXISTS repository_patch_publications (
    execution INTEGER PRIMARY KEY,
    manifest BLOB NOT NULL,
    FOREIGN KEY(execution, manifest) REFERENCES repository_patch_candidates(execution, manifest)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_patch_publication_requires_verification
    BEFORE INSERT ON repository_patch_publications
    WHEN NOT EXISTS(SELECT 1 FROM repository_patch_verifications
       WHERE execution=NEW.execution AND manifest=NEW.manifest AND outcome='passed')
    BEGIN SELECT RAISE(ABORT, 'patch publication requires exact verification'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_candidate_file_no_update BEFORE UPDATE ON repository_patch_candidate_files
    BEGIN SELECT RAISE(ABORT, 'patch candidate bytes are immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_candidate_file_no_delete BEFORE DELETE ON repository_patch_candidate_files
    BEGIN SELECT RAISE(ABORT, 'patch candidate bytes are retained'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_candidate_no_update BEFORE UPDATE ON repository_patch_candidates
    BEGIN SELECT RAISE(ABORT, 'patch manifest is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_candidate_no_delete BEFORE DELETE ON repository_patch_candidates
    BEGIN SELECT RAISE(ABORT, 'patch manifest is retained'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_publication_no_update BEFORE UPDATE ON repository_patch_publications
    BEGIN SELECT RAISE(ABORT, 'patch publication is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_publication_no_delete BEFORE DELETE ON repository_patch_publications
    BEGIN SELECT RAISE(ABORT, 'patch publication is retained'); END;
";

#[derive(Debug)]
pub(crate) struct CandidateFile {
    pub(crate) path: RepositoryPath,
    pub(crate) revision: u32,
    pub(crate) digest: [u8; 32],
    pub(crate) contents: Vec<u8>,
}
pub(crate) struct PatchVerification {
    execution: i64,
    director: [u8; 16],
    manifest: [u8; 32],
    plan: [u8; 32],
    nonce: [u8; 16],
}

pub(crate) struct PatchVerifierReview {
    director: [u8; 16],
    execution: i64,
    program: String,
    manifest: [u8; 32],
    plan: RepositoryAssembly,
    review_digest: [u8; 32],
}

impl PatchVerifierReview {
    pub(crate) fn plan(&self) -> &RepositoryAssembly {
        &self.plan
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.review_digest
    }

    pub(crate) fn manifest(&self) -> [u8; 32] {
        self.manifest
    }
}

impl Ledger {
    /// Compile only the exact Rust files the Director selected for the
    /// independent check. Changed Rust files cannot be quietly omitted.
    /// Non-Rust edits remain bound by the whole candidate manifest but are
    /// not sent to this fixed Rust recipe.
    pub(crate) fn preview_repository_patch_verifier(
        &self,
        director: [u8; 16],
        execution: i64,
        entry: &RepositoryPath,
        paths: &[RepositoryPath],
        package: [u8; 32],
        compiler: [u8; 32],
    ) -> Result<PatchVerifierReview> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let approved = active_patch(&tx, director, execution)?;
        let (manifest, candidates) = candidate(&tx, execution, &approved)?;
        if paths.is_empty()
            || paths.len() > approved.capsule.inputs().len()
            || paths.windows(2).any(|pair| pair[0] >= pair[1])
            || !candidates
                .iter()
                .any(|file| file.path.as_str().ends_with(".rs"))
            || candidates.iter().any(|file| {
                file.path.as_str().ends_with(".rs") && paths.binary_search(&file.path).is_err()
            })
            || package == [0; 32]
            || compiler == [0; 32]
        {
            return Err(
                "patch verifier requires exact ordered Rust paths and runtime identities".into(),
            );
        }
        let mut files = Vec::with_capacity(paths.len());
        for path in paths {
            let input = approved
                .capsule
                .inputs()
                .iter()
                .find(|input| input.path() == path)
                .ok_or("patch verifier path is not an exact reviewed input")?;
            let bytes = if let Some(file) = candidates.iter().find(|file| &file.path == path) {
                file.contents.clone()
            } else {
                let base = approved
                    .sources
                    .iter()
                    .find(|base| &base.target == input.source() && &base.digest == input.sha256())
                    .ok_or("patch verifier input is missing its reviewed revision")?;
                base.body.as_bytes().to_vec()
            };
            files.push((path.clone(), bytes));
        }
        let plan = RepositoryAssembly::new_patch_test(entry.clone(), files)?;
        let review_digest = verifier_review_digest(
            manifest,
            Sha256::digest(plan.encode()?).into(),
            package,
            compiler,
        );
        tx.commit()?;
        Ok(PatchVerifierReview {
            director,
            execution,
            program: approved.scope.program,
            manifest,
            plan,
            review_digest,
        })
    }

    /// The native supervisor calls this only after a clean guest reap.
    pub(crate) fn stage_repository_patch_candidate(
        &self,
        director: [u8; 16],
        execution: i64,
        confirmed: &ConfirmedPatch,
        current: impl FnOnce() -> bool,
    ) -> Result<[u8; 32]> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let approved = active_patch(&tx, director, execution)?;
        let encoded = approved.capsule.encode()?;
        if <[u8; 32]>::from(Sha256::digest(&encoded)) != *confirmed.capsule_digest() {
            return Err("patch receipt does not bind the active capsule".into());
        }
        let patch = confirmed.candidate();
        let files = materialize(&approved.capsule, patch)?;
        let manifest = manifest_for(execution, approved.review_digest, patch.edit_bytes, &files);
        tx.execute(
            "INSERT INTO repository_patch_candidates VALUES (?1,?2,?3,?4)",
            params![
                execution,
                manifest,
                patch.edit_bytes as i64,
                files.len() as i64
            ],
        )?;
        for file in files {
            tx.execute(
                "INSERT INTO repository_patch_candidate_files VALUES (?1,?2,?3,?4,?5)",
                params![
                    execution,
                    file.path.as_str(),
                    file.revision,
                    file.digest,
                    file.contents
                ],
            )?;
        }
        require_deadline(&tx, approved.expires_at)?;
        if !current() {
            return Err("reaped patch worker lost current runtime authority".into());
        }
        tx.commit()?;
        Ok(manifest)
    }

    /// The candidate itself is the success record for the producer. Only
    /// failed producers with no candidate become terminal before verification.
    pub(crate) fn settle_failed_repository_patch_producer(
        &self,
        director: [u8; 16],
        execution: i64,
        expected: &RepositoryCapsule,
    ) -> Result<Outcome> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        if super::pragma(&tx, "application_id")? != DIRECTOR_APPLICATION_ID {
            return Err("patch settlement requires a Director-owned ledger".into());
        }
        require_catalog_origin(&tx, DIRECTOR_APPLICATION_ID, Some(director))?;
        let run = load_execution(&tx, execution)?;
        let (capsule, _) = repository_run_binding(&tx, execution, run.assignment)?;
        let candidate_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_patch_candidates WHERE execution=?1)",
            [execution],
            |row| row.get(0),
        )?;
        if &capsule != expected
            || capsule.patch_grant().is_none()
            || run.outcome.is_some()
            || candidate_exists
        {
            return Err("only an exact pending producer without a candidate can be failed".into());
        }
        let outcome = if run.stop_requested {
            Outcome::Stopped
        } else if deadline_passed(&tx, run.effective_expires_at)? {
            Outcome::Expired
        } else {
            Outcome::Failed
        };
        if outcome == Outcome::Expired {
            record_expiration(&tx, execution)?;
        } else if !finish_run(&tx, execution, outcome)? {
            return Err("patch producer could not record a terminal outcome".into());
        }
        tx.commit()?;
        Ok(outcome)
    }

    /// Store a separate trusted approval only when confirmation matches the
    /// freshly compiled exact private review. No guest or model owns this step.
    pub(crate) fn approve_exact_repository_patch_verifier(
        &self,
        review: &PatchVerifierReview,
        confirmed_digest: [u8; 32],
    ) -> Result<()> {
        if confirmed_digest != review.review_digest {
            return Err("patch verifier confirmation differs from the exact current review".into());
        }
        self.approve_repository_patch_verifier(
            review.director,
            review.execution,
            review.manifest,
            review.review_digest,
        )
    }

    fn approve_repository_patch_verifier(
        &self,
        director: [u8; 16],
        execution: i64,
        manifest: [u8; 32],
        plan: [u8; 32],
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let approved = active_patch(&tx, director, execution)?;
        let (exact, _) = candidate(&tx, execution, &approved)?;
        if exact != manifest || plan == [0; 32] {
            return Err(
                "repository patch verifier approval does not match the staged batch".into(),
            );
        }
        tx.execute(
            "INSERT INTO repository_patch_verifier_approvals VALUES(?1,?2,?3)",
            params![execution, manifest, plan],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The verifier supervisor supplies a digest of the exact Director-reviewed
    /// verifier plan (including the isolation profile and immutable inputs).
    /// No CLI input can manufacture a terminal receipt.
    #[cfg(test)]
    fn begin_repository_patch_verification(
        &self,
        director: [u8; 16],
        execution: i64,
        manifest: [u8; 32],
        reviewed_plan: [u8; 32],
    ) -> Result<(PatchVerification, Vec<CandidateFile>)> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let approved = active_patch(&tx, director, execution)?;
        let (actual, files) = candidate(&tx, execution, &approved)?;
        if actual != manifest || reviewed_plan == [0; 32] {
            return Err("patch verification plan or candidate does not match its review".into());
        }
        let proof = insert_attempt(&tx, director, execution, manifest, reviewed_plan)?;
        tx.commit()?;
        Ok((proof, files))
    }

    /// The trusted supervisor calls this after observing the independent
    /// verifier's terminal receipt. On success the manifest and terminal
    /// execution state become visible together, never one path at a time.
    #[cfg(test)]
    fn settle_repository_patch_verification(
        &self,
        proof: &PatchVerification,
        echoed_plan: [u8; 32],
        echoed_manifest: [u8; 32],
        evidence: [u8; 32],
        passed: bool,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        if proof.manifest != echoed_manifest || proof.plan != echoed_plan {
            return Err("patch verifier receipt does not match the reviewed batch".into());
        }
        record_verdict(&tx, proof, evidence, passed)?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn published_repository_patch(
        &self,
        director: [u8; 16],
        execution: i64,
    ) -> Result<Vec<CandidateFile>> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let files = handoff::read_published_batch(&tx, director, execution)?.files;
        tx.commit()?;
        Ok(files)
    }
}

fn insert_attempt(
    tx: &Transaction<'_>,
    director: [u8; 16],
    execution: i64,
    manifest: [u8; 32],
    plan: [u8; 32],
) -> Result<PatchVerification> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce)?;
    tx.execute(
        "INSERT INTO repository_patch_verifications (execution, manifest, plan, nonce)
         VALUES (?1, ?2, ?3, ?4)",
        params![execution, manifest, plan, nonce],
    )?;
    Ok(PatchVerification {
        execution,
        director,
        manifest,
        plan,
        nonce,
    })
}

fn record_verdict(
    tx: &Transaction<'_>,
    proof: &PatchVerification,
    evidence: [u8; 32],
    passed: bool,
) -> Result<()> {
    let approved = active_patch(tx, proof.director, proof.execution)?;
    let (manifest, _) = candidate(tx, proof.execution, &approved)?;
    if manifest != proof.manifest || evidence == [0; 32] {
        return Err("patch verifier receipt does not match the reviewed batch".into());
    }
    if tx.execute(
        "UPDATE repository_patch_verifications SET outcome=?5,evidence=?6
             WHERE execution=?1 AND manifest=?2 AND plan=?3 AND nonce=?4 AND outcome IS NULL",
        params![
            proof.execution,
            manifest,
            proof.plan,
            proof.nonce,
            if passed { "passed" } else { "failed" },
            evidence
        ],
    )? != 1
    {
        return Err("patch verification was not active or was already settled".into());
    }
    if passed {
        tx.execute(
            "INSERT INTO repository_patch_publications VALUES (?1,?2)",
            params![proof.execution, manifest],
        )?;
    }
    if !record_publication(
        tx,
        proof.execution,
        if passed {
            Outcome::Completed
        } else {
            Outcome::Failed
        },
    )? {
        return Err("patch execution lost authority during verification settlement".into());
    }
    Ok(())
}

fn verifier_review_digest(
    manifest: [u8; 32],
    plan: [u8; 32],
    package: [u8; 32],
    compiler: [u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"AREA51 independent patch verifier review v1\0");
    hash.update(manifest);
    hash.update(plan);
    hash.update(package);
    hash.update(compiler);
    hash.finalize().into()
}

fn active_patch(
    conn: &Connection,
    director: [u8; 16],
    execution: i64,
) -> Result<ApprovedRepositoryAssignment> {
    require_catalog_origin(conn, DIRECTOR_APPLICATION_ID, Some(director))?;
    let run = load_execution(conn, execution)?;
    let approved = load_approved(conn, director, run.assignment)?;
    let placed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM execution_cells
         WHERE execution=?1 AND program=?2 AND cell=?3)",
        params![execution, approved.scope.program, approved.scope.cell],
        |row| row.get(0),
    )?;
    if run.outcome.is_some()
        || run.stop_requested
        || !run.acknowledged
        || !placed
        || approved.capsule.patch_grant().is_none()
        || run.effective_expires_at != approved.expires_at
        || !repository_publication_allowed(conn, run.assignment)?
        || !exact_source_receipts(conn, execution, &approved.capsule, &approved.scope)?
    {
        return Err("patch execution lacks current exact authority".into());
    }
    require_deadline(conn, approved.expires_at)?;
    Ok(approved)
}

fn materialize(capsule: &RepositoryCapsule, patch: &PreparedPatch) -> Result<Vec<CandidateFile>> {
    let grant = capsule.patch_grant().ok_or("missing patch grant")?;
    let mut budget = ElasticBudget::new(
        grant.initial_edit_bytes(),
        grant.max_edit_bytes(),
        area51::repository_patch::MAX_PATCH_EDIT_BYTES,
    )?;
    budget.reserve(patch.edit_bytes)?;
    if patch.files.is_empty()
        || patch.files.len() > grant.writes().len()
        || patch.edit_bytes == 0
        || patch.allocated_edit_bytes < patch.edit_bytes
        || patch.allocated_edit_bytes > grant.max_edit_bytes()
        || patch.files.iter().map(|f| f.bytes.len()).sum::<usize>() > MAX_CHECKOUT_STAGED_BYTES
    {
        return Err("invalid confirmed patch limits".into());
    }
    let mut files = Vec::new();
    for file in &patch.files {
        let write = grant
            .writes()
            .iter()
            .find(|w| w.path() == &file.path)
            .ok_or("patch candidate is outside its write grant")?;
        let digest: [u8; 32] = Sha256::digest(&file.bytes).into();
        if file.bytes.len() > MAX_REPOSITORY_SOURCE_BYTES
            || file.bytes.contains(&0)
            || std::str::from_utf8(&file.bytes).is_err()
            || &digest == write.base_sha256()
        {
            return Err("patch candidate is not a valid change to its reviewed base".into());
        }
        files.push(CandidateFile {
            path: file.path.clone(),
            revision: write.output_revision(),
            digest,
            contents: file.bytes.clone(),
        });
    }
    files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    if files.windows(2).any(|p| p[0].path == p[1].path) {
        return Err("patch candidate contains duplicate paths".into());
    }
    Ok(files)
}

fn manifest_for(
    execution: i64,
    review_digest: [u8; 32],
    edit_bytes: usize,
    files: &[CandidateFile],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"AREA51 patch candidate v1\0");
    hash.update(execution.to_be_bytes());
    hash.update(review_digest);
    hash.update((edit_bytes as u64).to_be_bytes());
    hash.update((files.len() as u32).to_be_bytes());
    for file in files {
        hash.update((file.path.as_str().len() as u32).to_be_bytes());
        hash.update(file.path.as_str());
        hash.update(file.revision.to_be_bytes());
        hash.update((file.contents.len() as u64).to_be_bytes());
        hash.update(file.digest);
    }
    hash.finalize().into()
}

fn candidate(
    conn: &Connection,
    execution: i64,
    approved: &ApprovedRepositoryAssignment,
) -> Result<([u8; 32], Vec<CandidateFile>)> {
    recorded_candidate(conn, execution, &approved.capsule, approved.review_digest)
}

fn recorded_candidate(
    conn: &Connection,
    execution: i64,
    capsule: &RepositoryCapsule,
    review_digest: [u8; 32],
) -> Result<([u8; 32], Vec<CandidateFile>)> {
    let (manifest, edits, count): ([u8;32], u32, u32) = conn.query_row(
        "SELECT manifest,edit_bytes,file_count FROM repository_patch_candidates WHERE execution=?1",
        [execution], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).optional()?.ok_or("patch candidate was not staged")?;
    let mut stmt = conn.prepare("SELECT path,revision,digest,contents FROM repository_patch_candidate_files WHERE execution=?1 ORDER BY path")?;
    let mut rows = stmt.query([execution])?;
    let mut files = Vec::new();
    let mut total = 0usize;
    let grant = capsule.patch_grant().ok_or("missing exact patch grant")?;
    while let Some(row) = rows.next()? {
        let path = RepositoryPath::new(row.get_ref(0)?.as_str()?)?;
        let revision = row.get(1)?;
        let digest = row.get(2)?;
        let bytes = row.get_ref(3)?.as_blob()?;
        total = total
            .checked_add(bytes.len())
            .ok_or("patch size overflow")?;
        if files.len() >= count as usize
            || total > MAX_CHECKOUT_STAGED_BYTES
            || bytes.len() > MAX_REPOSITORY_SOURCE_BYTES
            || <[u8; 32]>::from(Sha256::digest(bytes)) != digest
            || !grant.writes().iter().any(|w| {
                w.path() == &path && w.output_revision() == revision && w.base_sha256() != &digest
            })
        {
            return Err("stored patch candidate failed exact integrity verification".into());
        }
        files.push(CandidateFile {
            path,
            revision,
            digest,
            contents: bytes.to_vec(),
        });
    }
    if files.len() != count as usize
        || manifest_for(execution, review_digest, edits as usize, &files) != manifest
    {
        return Err("stored patch candidate differs from its immutable manifest".into());
    }
    Ok((manifest, files))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::{AssemblyLeaseBinding, ScratchRoot};
    use area51::{
        protocol,
        repository_capsule::{RepositoryInput, RepositoryPatchGrant, RepositoryWrite},
        repository_native::{HostRepository, RUN_REPOSITORY_PATCH, run_guest_patch},
        repository_patch::{FilePatch, PatchHunk},
        source_bundle::NamedSourceRevision,
    };
    use std::{os::unix::net::UnixStream, time::Duration};

    struct Fixture {
        _temp: tempfile::TempDir,
        state: std::path::PathBuf,
        ledger: Ledger,
        director: [u8; 16],
        approved: ApprovedRepositoryAssignment,
    }

    fn fixture() -> Result<Fixture> {
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let director = crate::director::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = super::super::Scope {
            program: "Patch ledger fixture",
            cell: "Match",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let mut inputs = Vec::new();
        let mut writes = Vec::new();
        for (name, body, writable) in [
            ("a.rs", "old A", true),
            ("b.rs", "old B", true),
            ("z.rs", "approved dependency", false),
            ("zz.rs", "not selected for verification", false),
        ] {
            let path = RepositoryPath::new(name)?;
            let revision = NamedSourceRevision::new(name, 4)?;
            ledger.publish_named_source(scope, &revision, body)?;
            let digest = Sha256::digest(body).into();
            if writable {
                writes.push(RepositoryWrite::new(path.clone(), 4, digest, 5)?);
            }
            inputs.push(RepositoryInput::new(path, revision, digest));
        }
        let capsule = RepositoryCapsule::new_patch(
            71,
            RepositoryPatchGrant::new(writes, 8, 64)?,
            inputs,
            "Edit the two approved outputs together.",
            4096,
        )?;
        ledger.approve_repository_assignment(director, scope, &capsule, &[8; 32], None)?;
        let approved = ledger.approved_repository_assignment(director, 71)?;
        Ok(Fixture {
            _temp: temp,
            state,
            ledger,
            director,
            approved,
        })
    }

    fn start(f: &Fixture) -> Result<(i64, crate::scratch::RunDirectory, [u8; 32])> {
        let (execution, scratch, receipt) = producer_receipt(f)?;
        let manifest =
            f.ledger
                .stage_repository_patch_candidate(f.director, execution, &receipt, || true)?;
        Ok((execution, scratch, manifest))
    }

    fn producer_receipt(
        f: &Fixture,
    ) -> Result<(i64, crate::scratch::RunDirectory, ConfirmedPatch)> {
        let scratch = ScratchRoot::open_checked(&f.state, Some(f.director))?
            .create_for_program(&f.approved.scope.program, false)?;
        assert!(
            f.ledger
                .begin_repository_execution(f.director, &f.approved, 123, &scratch)
                .is_err()
        );
        let execution =
            f.ledger
                .begin_repository_patch_execution(f.director, &f.approved, 123, &scratch)?;
        let (mut host, mut guest) = UnixStream::pair()?;
        host.set_read_timeout(Some(Duration::from_secs(2)))?;
        let worker = std::thread::spawn(move || {
            protocol::expect(&mut guest, RUN_REPOSITORY_PATCH)?;
            run_guest_patch(&mut guest)
        });
        let entries = super::super::source_bundle_entries(&f.approved.sources);
        let mut session = HostRepository::stage_patch(&mut host, &f.approved.capsule, &entries)?;
        f.ledger
            .acknowledge_repository_staging(f.director, execution, &f.approved)?;
        let inputs = f.approved.capsule.inputs();
        let edits = [PatchHunk {
            offset: 0,
            expected: "old",
            replacement: "new",
        }];
        let patches = |second_revision| {
            [
                FilePatch {
                    path: inputs[0].path(),
                    base_revision: 4,
                    base_digest: *inputs[0].sha256(),
                    hunks: &edits,
                },
                FilePatch {
                    path: inputs[1].path(),
                    base_revision: second_revision,
                    base_digest: *inputs[1].sha256(),
                    hunks: &edits,
                },
            ]
        };
        assert!(session.prepare_patch(&patches(3)).is_err());
        session.prepare_patch(&patches(4))?;
        let receipt = session.complete_patch()?;
        worker.join().map_err(|_| "test patch worker panicked")??;
        Ok((execution, scratch, receipt))
    }

    #[test]
    fn patch_producer_does_not_keep_candidates_after_failed_currency_or_stop() -> Result<()> {
        for stop in [false, true] {
            let f = fixture()?;
            let (execution, _scratch, receipt) = producer_receipt(&f)?;
            if stop {
                Ledger::open_for_launch(&f.state)?.request_director_stop(execution)?;
            }
            assert!(
                f.ledger
                    .stage_repository_patch_candidate(f.director, execution, &receipt, || stop)
                    .is_err()
            );
            assert!(
                f.ledger
                    .settle_failed_repository_patch_producer(
                        [0; 16],
                        execution,
                        &f.approved.capsule
                    )
                    .is_err()
            );
            let terminal = f.ledger.settle_failed_repository_patch_producer(
                f.director,
                execution,
                &f.approved.capsule,
            )?;
            assert_eq!(terminal.name(), if stop { "stopped" } else { "failed" });
            assert_eq!(
                f.ledger.0.query_row(
                    "SELECT count(*) FROM repository_patch_candidates WHERE execution=?1",
                    [execution],
                    |row| row.get::<_, u32>(0),
                )?,
                0
            );
        }
        Ok(())
    }

    #[test]
    fn v58_patch_ledger_migration_preserves_existing_assignment() -> Result<()> {
        let f = fixture()?;
        // A genuine pre-59 catalog has none of these five tables. Remove
        // them in dependency order (SQLite removes the owning triggers).
        f.ledger.0.execute_batch(
            "DROP TABLE repository_patch_handoffs;
             DROP TABLE repository_patch_verifier_leases;
             DROP TABLE repository_patch_publications;
             DROP TABLE repository_patch_verifications;
             DROP TABLE repository_patch_verifier_approvals;
             DROP TABLE repository_patch_candidate_files;
             DROP TABLE repository_patch_candidates;
             PRAGMA user_version=58;",
        )?;
        let migrated = Ledger::create_or_open(&f.state)?;
        assert_eq!(
            super::super::pragma(&migrated.0, "user_version")?,
            super::super::SCHEMA_VERSION
        );
        let approved = migrated.approved_repository_assignment(f.director, 71)?;
        assert!(approved == f.approved);
        assert_eq!(
            migrated.0.query_row(
                "SELECT count(*) FROM repository_patch_candidates",
                [],
                |row| row.get::<_, u32>(0),
            )?,
            0
        );
        Ok(())
    }

    #[test]
    fn managed_patch_verifier_orders_sends_and_binds_the_scratch() -> Result<()> {
        use crate::poc::repository_assembly::{
            RepositoryAssemblyAuthority, RepositoryAssemblyOutcome, RepositoryAssemblyReview,
            SendBoundary, VerifiedStagingReceipt,
        };
        use verifier::PatchVerifierAuthority;

        for failure in [
            "none",
            "stop",
            "late-stop",
            "abandon",
            "bad-test",
            "bad-reap",
        ] {
            let f = fixture()?;
            let (execution, _patch, _) = start(&f)?;
            let paths = ["a.rs", "b.rs"].map(|p| RepositoryPath::new(p).unwrap());
            let expected = f.ledger.preview_repository_patch_verifier(
                f.director, execution, &paths[0], &paths, [7; 32], [8; 32],
            )?;
            let mut review = RepositoryAssemblyReview {
                state: &f.state,
                director: f.director,
                program: &f.approved.scope.program,
                plan: expected.plan(),
                plan_sha256: Sha256::digest(expected.plan().encode()?).into(),
                package_manifest: [7; 32],
                compiler_overlay: [8; 32],
            };
            let root = ScratchRoot::open_checked(&f.state, Some(f.director))?;
            let verifier = root.create_for_program(review.program, true)?;
            let other = root.create_for_program(review.program, true)?;
            let binding = verifier.assembly_binding()?;
            let crossed = other.assembly_binding()?;
            let mut authority = PatchVerifierAuthority::new(&f.ledger, &expected);
            assert!(authority.consume_and_reserve(&review, &binding).is_err());
            f.ledger
                .approve_exact_repository_patch_verifier(&expected, expected.digest())?;
            review.package_manifest = [9; 32];
            assert!(authority.consume_and_reserve(&review, &binding).is_err());
            review.package_manifest = [7; 32];
            assert_eq!(authority.consume_and_reserve(&review, &binding)?, execution);
            assert!(
                PatchVerifierAuthority::new(&f.ledger, &expected)
                    .consume_and_reserve(&review, &crossed)
                    .is_err()
            );
            let run = SendBoundary::Run(VerifiedStagingReceipt::synthetic_for_test(
                review.plan_sha256,
            ));
            assert!(
                authority
                    .send_current(&review, execution, &binding, run, || panic!())
                    .is_err()
            );
            assert!(
                authority
                    .send_current(
                        &review,
                        execution,
                        &crossed,
                        SendBoundary::Stage,
                        || panic!()
                    )
                    .is_err()
            );
            authority.send_current(&review, execution, &binding, SendBoundary::Stage, || Ok(()))?;
            assert!(
                authority
                    .send_current(
                        &review,
                        execution,
                        &binding,
                        SendBoundary::Stage,
                        || panic!()
                    )
                    .is_err()
            );
            let wrong = SendBoundary::Run(VerifiedStagingReceipt::synthetic_for_test([0; 32]));
            assert!(
                authority
                    .send_current(&review, execution, &binding, wrong, || panic!())
                    .is_err()
            );
            if failure == "stop" {
                Ledger::open_for_launch(&f.state)?.request_director_stop(execution)?;
                assert!(
                    authority
                        .send_current(&review, execution, &binding, run, || panic!())
                        .is_err()
                );
            } else {
                authority.send_current(&review, execution, &binding, run, || Ok(()))?;
            }
            if failure == "late-stop" {
                Ledger::open_for_launch(&f.state)?.request_director_stop(execution)?;
            }
            if failure == "abandon" {
                let changed = AssemblyLeaseBinding {
                    file_identity: [0; 16],
                    ..binding
                };
                assert!(
                    f.ledger
                        .reconcile_abandoned_patch_verifier(&changed, Some(review.program))
                        .is_err()
                );
                assert_eq!(
                    f.ledger
                        .reconcile_abandoned_patch_verifier(&binding, Some(review.program))?,
                    Some(execution)
                );
                assert!(
                    authority
                        .settle(
                            &review,
                            execution,
                            &binding,
                            &RepositoryAssemblyOutcome::ReportedPass,
                            || panic!()
                        )
                        .is_err()
                );
            } else {
                let outcome = if failure == "bad-test" {
                    RepositoryAssemblyOutcome::ReportedFailure(b"test failed".to_vec())
                } else {
                    RepositoryAssemblyOutcome::ReportedPass
                };
                assert_eq!(
                    authority.settle(&review, execution, &binding, &outcome, || failure
                        != "bad-reap")?,
                    matches!(failure, "none" | "bad-test"),
                );
            }
            assert!(
                f.ledger.is_terminal_patch_verifier_scratch(
                    binding.scratch,
                    binding.directory_identity
                )?
            );
            assert_eq!(
                f.ledger
                    .published_repository_patch(f.director, execution)
                    .is_ok(),
                failure == "none"
            );
            assert_eq!(
                f.ledger.director_execution(execution)?.outcome.as_deref(),
                Some(match failure {
                    "none" => "completed",
                    "stop" | "late-stop" => "stopped",
                    _ => "failed",
                })
            );
            if failure == "none" {
                check_exact_handoff(&f, execution)?;
            } else {
                let path = RepositoryPath::new("a.rs")?;
                assert!(
                    f.ledger
                        .repository_patch_handoff(f.director, execution, &path, "new-base", None)
                        .is_err()
                );
            }
        }
        Ok(())
    }

    fn check_exact_handoff(f: &Fixture, execution: i64) -> Result<()> {
        let selected = RepositoryPath::new("a.rs")?;
        let crossed = RepositoryPath::new("b.rs")?;
        let unrelated = RepositoryPath::new("z.rs")?;
        let mut ledger = Ledger::open_for_launch(&f.state)?;
        let scope = crate::ledger::Scope {
            program: f.approved.scope.program.as_str(),
            cell: f.approved.scope.cell.as_str(),
        };
        let visible =
            ledger.repository_patch_handoff(f.director, execution, &selected, "new-base", None)?;
        assert!(!visible.contains("new A"));
        assert!(
            ledger
                .repository_patch_handoff([0; 16], execution, &selected, "new-base", None)
                .is_err()
        );
        assert!(
            ledger
                .repository_patch_handoff(f.director, execution, &unrelated, "new-base", None)
                .is_err()
        );
        for (path, name) in [(&crossed, "new-base"), (&selected, "changed-target")] {
            assert!(
                ledger
                    .repository_patch_handoff(
                        f.director,
                        execution,
                        path,
                        name,
                        Some(visible.as_bytes())
                    )
                    .is_err()
            );
        }
        let target = NamedSourceRevision::new("new-base", 5)?;
        assert!(
            ledger
                .reviewable_repository_sources_for(scope, std::slice::from_ref(&target), true)
                .is_err()
        );
        ledger.publish_named_source(
            scope,
            &NamedSourceRevision::new("preexisting", 5)?,
            "new A",
        )?;
        let already = ledger.repository_patch_handoff(
            f.director,
            execution,
            &selected,
            "preexisting",
            None,
        )?;
        assert!(
            ledger
                .repository_patch_handoff(
                    f.director,
                    execution,
                    &selected,
                    "preexisting",
                    Some(already.as_bytes())
                )
                .is_err()
        );
        ledger.repository_patch_handoff(
            f.director,
            execution,
            &selected,
            "new-base",
            Some(visible.as_bytes()),
        )?;
        assert!(
            ledger
                .repository_patch_handoff(
                    f.director,
                    execution,
                    &selected,
                    "new-base",
                    Some(visible.as_bytes())
                )
                .is_err()
        );
        assert_eq!(ledger.0.query_row(
            "SELECT source_digest FROM repository_patch_handoffs WHERE execution=?1 AND revision=5",
            [execution],
            |row| row.get::<_, [u8; 32]>(0),
        )?, <[u8; 32]>::from(Sha256::digest(b"new A")));
        let fresh_assignment = RepositoryCapsule::new_patch(
            72,
            RepositoryPatchGrant::new(
                vec![RepositoryWrite::new(
                    selected.clone(),
                    5,
                    Sha256::digest(b"new A").into(),
                    6,
                )?],
                8,
                64,
            )?,
            vec![RepositoryInput::new(
                selected,
                target,
                Sha256::digest(b"new A").into(),
            )],
            "Edit only the reviewed artifact.",
            4,
        )?;
        assert!(
            ledger
                .approved_repository_assignment(f.director, 72)
                .is_err()
        );
        ledger.create_cell(scope.program, "Sibling")?;
        assert!(
            ledger
                .approve_repository_assignment(
                    f.director,
                    crate::ledger::Scope {
                        program: scope.program,
                        cell: "Sibling"
                    },
                    &fresh_assignment,
                    &[7; 32],
                    None,
                )
                .is_err()
        );
        ledger.approve_repository_assignment(
            f.director,
            scope,
            &fresh_assignment,
            &[7; 32],
            None,
        )?;
        assert_eq!(
            ledger
                .approved_repository_assignment(f.director, 72)?
                .sources[0]
                .body,
            "new A"
        );
        Ok(())
    }

    #[test]
    fn patch_verifier_review_binds_exact_overlay_and_selected_sources() -> Result<()> {
        let f = fixture()?;
        let (execution, _lease, manifest) = start(&f)?;
        let [a, b, dependency] = ["a.rs", "b.rs", "z.rs"].map(|p| RepositoryPath::new(p).unwrap());
        let preview = |paths: &[RepositoryPath], package, compiler| {
            f.ledger.preview_repository_patch_verifier(
                f.director, execution, &a, paths, package, compiler,
            )
        };
        let paths = [a.clone(), b.clone(), dependency.clone()];
        let review = preview(&paths, [7; 32], [8; 32])?;
        assert_eq!(review.manifest, manifest);
        assert_eq!(
            review.plan().files(),
            &[
                (a.clone(), b"new A".to_vec()),
                (b.clone(), b"new B".to_vec()),
                (dependency.clone(), b"approved dependency".to_vec()),
            ],
        );
        assert!(preview(&[a.clone(), dependency], [7; 32], [8; 32]).is_err());
        assert!(
            preview(
                &[a.clone(), b.clone(), RepositoryPath::new("zzz.rs")?],
                [7; 32],
                [8; 32],
            )
            .is_err()
        );
        for changed in [
            preview(&[a.clone(), b.clone()], [7; 32], [8; 32])?,
            preview(&paths, [6; 32], [8; 32])?,
            preview(&paths, [7; 32], [6; 32])?,
        ] {
            assert_ne!(changed.digest(), review.digest());
            assert!(
                f.ledger
                    .approve_exact_repository_patch_verifier(&changed, review.digest())
                    .is_err()
            );
        }
        f.ledger
            .approve_exact_repository_patch_verifier(&review, review.digest())?;
        Ok(())
    }

    #[test]
    fn patch_publication_requires_exact_independent_verification_and_is_transactional() -> Result<()>
    {
        let f = fixture()?;
        let (execution, _lease, manifest) = start(&f)?;
        assert!(f.ledger.repository_artifact(execution).is_err());
        assert!(
            f.ledger
                .published_repository_patch(f.director, execution)
                .is_err()
        );
        let plan = [9; 32];
        assert!(
            f.ledger
                .begin_repository_patch_verification(f.director, execution, manifest, plan)
                .is_err()
        );
        f.ledger
            .approve_repository_patch_verifier(f.director, execution, manifest, plan)?;
        assert!(
            f.ledger
                .begin_repository_patch_verification(f.director, execution, manifest, [3; 32])
                .is_err()
        );
        let (proof, candidates) = f
            .ledger
            .begin_repository_patch_verification(f.director, execution, manifest, plan)?;
        assert_eq!(candidates.len(), 2);
        assert!(
            f.ledger
                .settle_repository_patch_verification(&proof, plan, [0; 32], [4; 32], true)
                .is_err()
        );
        f.ledger.0.execute_batch(
            "CREATE TEMP TRIGGER fixture_failure BEFORE INSERT ON repository_patch_publications
            BEGIN SELECT RAISE(ABORT,'fixture injected commit failure'); END;",
        )?;
        assert!(
            f.ledger
                .settle_repository_patch_verification(&proof, plan, manifest, [4; 32], true)
                .is_err()
        );
        assert!(
            f.ledger
                .published_repository_patch(f.director, execution)
                .is_err()
        );
        assert_eq!(
            f.ledger.0.query_row(
                "SELECT outcome FROM repository_patch_verifications WHERE execution=?1",
                [execution],
                |r| r.get::<_, Option<String>>(0)
            )?,
            None
        );
        f.ledger.0.execute_batch("DROP TRIGGER fixture_failure")?;
        f.ledger
            .settle_repository_patch_verification(&proof, plan, manifest, [4; 32], true)?;
        let files = f.ledger.published_repository_patch(f.director, execution)?;
        assert_eq!(
            files
                .iter()
                .map(|f| f.contents.as_slice())
                .collect::<Vec<_>>(),
            [b"new A", b"new B"]
        );
        assert!(
            f.ledger
                .settle_repository_patch_verification(&proof, plan, manifest, [4; 32], true)
                .is_err()
        );
        assert!(
            f.ledger
                .published_repository_patch([0; 16], execution)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn patch_verifier_failure_revocation_and_tampering_publish_nothing() -> Result<()> {
        let mut f = fixture()?;
        let plan = [9; 32];
        for reject in 0..3 {
            let (execution, _lease, manifest) = start(&f)?;
            f.ledger
                .approve_repository_patch_verifier(f.director, execution, manifest, plan)?;
            let (proof, _) = f
                .ledger
                .begin_repository_patch_verification(f.director, execution, manifest, plan)?;
            match reject {
                0 => f
                    .ledger
                    .settle_repository_patch_verification(&proof, plan, manifest, [4; 32], false)?,
                1 => {
                    f.ledger.request_director_stop(execution)?;
                    assert!(
                        f.ledger
                            .settle_repository_patch_verification(
                                &proof, plan, manifest, [4; 32], true
                            )
                            .is_err()
                    );
                }
                _ => {
                    f.ledger
                        .0
                        .execute_batch("DROP TRIGGER repository_patch_candidate_file_no_update")?;
                    f.ledger.0.execute(
                        "UPDATE repository_patch_candidate_files SET contents=x'666f72676564'
                         WHERE execution=?1 AND path='b.rs'",
                        [execution],
                    )?;
                    assert!(
                        f.ledger
                            .settle_repository_patch_verification(
                                &proof, plan, manifest, [4; 32], true
                            )
                            .is_err()
                    );
                }
            }
            assert!(
                f.ledger
                    .published_repository_patch(f.director, execution)
                    .is_err()
            );
        }
        assert_eq!(
            f.ledger.0.query_row(
                "SELECT count(*) FROM repository_patch_publications",
                [],
                |r| r.get::<_, u32>(0)
            )?,
            0
        );
        Ok(())
    }
}
