//! A Director-reviewed same-Cell handoff from a verified batch.

use area51::{repository_capsule::RepositoryPath, source_bundle::NamedSourceRevision};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    CandidateFile, DIRECTOR_APPLICATION_ID, Ledger, exact_source_receipts, load_execution,
    recorded_candidate, repository_run_binding, require_catalog_origin,
};
use crate::{
    Result, director_checkout::escape_json_for_terminal, ledger::Scope, package_release::digest_hex,
};

pub(in crate::ledger) const HANDOFF_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_patch_handoffs (
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    name TEXT NOT NULL,
    revision INTEGER NOT NULL,
    execution INTEGER NOT NULL REFERENCES repository_patch_publications(execution),
    manifest BLOB NOT NULL CHECK(length(manifest)=32),
    path TEXT NOT NULL,
    source_digest BLOB NOT NULL CHECK(length(source_digest)=32),
    review_digest BLOB NOT NULL CHECK(length(review_digest)=32),
    PRIMARY KEY(program, cell, name, revision),
    FOREIGN KEY(program, cell, name, revision) REFERENCES named_source_revisions(program, cell, name, revision),
    FOREIGN KEY(execution, manifest) REFERENCES repository_patch_candidates(execution, manifest),
    FOREIGN KEY(execution, path) REFERENCES repository_patch_candidate_files(execution, path)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_patch_handoff_fixed
    BEFORE UPDATE ON repository_patch_handoffs
    BEGIN SELECT RAISE(ABORT, 'patch handoff provenance is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_patch_handoff_retained
    BEFORE DELETE ON repository_patch_handoffs
    BEGIN SELECT RAISE(ABORT, 'patch handoff provenance is retained'); END;
";

pub(in crate::ledger) struct PublishedBatch {
    pub(in crate::ledger) assignment: u32,
    pub(in crate::ledger) scope: Scope<String>,
    pub(in crate::ledger) manifest: [u8; 32],
    verification_plan: [u8; 32],
    evidence: [u8; 32],
    pub(in crate::ledger) files: Vec<CandidateFile>,
}

pub(in crate::ledger) fn read_published_batch(
    connection: &Connection,
    director: [u8; 16],
    execution: i64,
) -> Result<PublishedBatch> {
    if crate::ledger::pragma(connection, "application_id")? != DIRECTOR_APPLICATION_ID {
        return Err("patch handoff requires a Director-owned ledger".into());
    }
    require_catalog_origin(connection, DIRECTOR_APPLICATION_ID, Some(director))?;
    let run = load_execution(connection, execution)?;
    if run.outcome.as_deref() != Some("completed") || run.stop_requested {
        return Err("verified repository patch is unavailable".into());
    }
    let (capsule, scope) = repository_run_binding(connection, execution, run.assignment)?;
    let (public, plan, evidence, campaign_review): ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) =
        connection
            .query_row(
                "SELECT p.manifest, v.plan, v.evidence, a.review_digest
             FROM repository_patch_publications p
             JOIN repository_patch_verifications v USING(execution, manifest)
             JOIN repository_assignment_approvals a ON a.assignment=?2
             WHERE p.execution=?1 AND v.outcome='passed' AND a.director=?3",
                params![execution, run.assignment, director],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
            .ok_or("verified repository patch is unavailable")?;
    let (actual, files) = recorded_candidate(connection, execution, &capsule, campaign_review)?;
    if actual != public || !exact_source_receipts(connection, execution, &capsule, &scope)? {
        return Err(
            "patch handoff differs from the published manifest or its reviewed sources".into(),
        );
    }
    Ok(PublishedBatch {
        assignment: run.assignment,
        scope,
        manifest: public,
        verification_plan: plan,
        evidence,
        files,
    })
}

impl Ledger {
    pub(crate) fn repository_patch_handoff(
        &self,
        director: [u8; 16],
        execution: i64,
        path: &RepositoryPath,
        name: &str,
        reviewed: Option<&[u8]>,
    ) -> Result<String> {
        let mode = if reviewed.is_some() {
            TransactionBehavior::Immediate
        } else {
            TransactionBehavior::Deferred
        };
        let tx = Transaction::new_unchecked(&self.0, mode)?;
        let batch = read_published_batch(&tx, director, execution)?;
        let reaped_check: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_patch_verifier_leases
             WHERE execution=?1 AND phase=2 AND finished=1 AND program=?2)",
            params![execution, batch.scope.program],
            |row| row.get(0),
        )?;
        if !reaped_check {
            return Err("patch handoff requires the completed independent verifier lease".into());
        }
        let file = batch
            .files
            .iter()
            .find(|file| &file.path == path)
            .ok_or("requested path is not in the published patch")?;
        let target = NamedSourceRevision::new(name, file.revision)?;
        let layout = json!({
            "format":"area51-verified-patch-handoff-v1",
            "director":digest_hex(&director),
            "source":{
                "assignment":batch.assignment, "execution":execution,
                "manifest":digest_hex(&batch.manifest), "verifier_plan":digest_hex(&batch.verification_plan),
                "verifier_evidence":digest_hex(&batch.evidence), "path":path.as_str(),
                "revision":file.revision, "sha256":digest_hex(&file.digest), "bytes":file.contents.len()
            },
            "target":{
                "program":batch.scope.program, "cell":batch.scope.cell,
                "name":target.name(), "revision":target.revision()
            },
            "effect":"Publish only these bytes as a same-Cell named revision. No Assignment grant or session inheritance."
        });
        let mut current = escape_json_for_terminal(&serde_json::to_string_pretty(&layout)?);
        current.push('\n');
        if let Some(reviewed) = reviewed {
            if reviewed != current.as_bytes() {
                return Err("patch handoff differs from the exact saved review".into());
            }
            let body = std::str::from_utf8(&file.contents)?;
            // Do not bless a preexisting named revision, even if its bytes
            // happen to match. This insert and the provenance commit together.
            if tx.execute(
                "INSERT INTO named_source_revisions (program, cell, name, revision, body, digest)
                 VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
                params![
                    batch.scope.program,
                    batch.scope.cell,
                    target.name(),
                    target.revision(),
                    body,
                    file.digest
                ],
            )? != 1
            {
                return Err("patch handoff target already exists".into());
            }
            tx.execute(
                "INSERT INTO repository_patch_handoffs VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    batch.scope.program,
                    batch.scope.cell,
                    target.name(),
                    target.revision(),
                    execution,
                    batch.manifest,
                    path.as_str(),
                    file.digest,
                    Sha256::digest(reviewed).as_slice()
                ],
            )?;
        }
        tx.commit()?;
        Ok(current)
    }
}
