//! Exact, one-use Director authorization for synthetic Repository Assembly.

use std::path::Path;

use area51::{
    agent::MAX_ARTIFACT_BYTES,
    repository_assembly::{MAX_CARGO_LOCK_BYTES, OfflineCargoPins, RepositoryAssembly},
    repository_capsule::RepositoryPath,
    repository_oracle::{MAX_ORACLE_STDOUT_BYTES, OracleCase},
    source_bundle::NamedSourceRevision,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    DIRECTOR_APPLICATION_ID, Ledger, Scope, assignment::require_deadline, pragma,
    repository_artifact::read_repository_artifact, repository_patch::read_published_batch,
    require_catalog_origin, source_bundle::load_revision,
};
use crate::{
    Result,
    conformance::POLICY,
    package_release::digest_hex,
    poc::repository_assembly::{
        OracleEvidence, RepositoryAssemblyAuthority, RepositoryAssemblyOutcome,
        RepositoryAssemblyReview, SendBoundary,
    },
    scratch::AssemblyLeaseBinding,
};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_assembly_approvals (
    id INTEGER PRIMARY KEY,
    director BLOB NOT NULL CHECK(length(director) = 16),
    program TEXT NOT NULL REFERENCES programs(name),
    nonce BLOB NOT NULL CHECK(length(nonce) = 16),
    expires_at INTEGER NOT NULL CHECK(expires_at > 0),
    review BLOB NOT NULL CHECK(length(review) BETWEEN 1 AND 65536),
    plan_digest BLOB NOT NULL CHECK(length(plan_digest) = 32),
    approved_at INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE(director, nonce)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_assembly_approval_immutable
    BEFORE UPDATE ON repository_assembly_approvals
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly approval is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_assembly_approval_retained
    BEFORE DELETE ON repository_assembly_approvals
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly approval is immutable'); END;
CREATE TABLE IF NOT EXISTS repository_assembly_runs (
    id INTEGER PRIMARY KEY,
    approval INTEGER NOT NULL UNIQUE REFERENCES repository_assembly_approvals(id),
    scratch TEXT NOT NULL UNIQUE,
    directory_identity BLOB NOT NULL CHECK(length(directory_identity) = 16),
    file_identity BLOB NOT NULL CHECK(length(file_identity) = 16),
    started_at INTEGER NOT NULL DEFAULT (unixepoch()),
    phase INTEGER NOT NULL DEFAULT 0 CHECK(phase BETWEEN 0 AND 2),
    receipt_digest BLOB CHECK(length(receipt_digest) = 32),
    finished_at INTEGER,
    outcome TEXT CHECK(outcome IN ('reported-pass', 'reported-failure', 'aborted')),
    diagnostic BLOB CHECK(length(diagnostic) BETWEEN 1 AND 4096),
    CHECK((finished_at IS NULL) = (outcome IS NULL)),
    CHECK(outcome IS NULL OR outcome = 'aborted' OR phase = 2),
    CHECK((phase = 2) = (receipt_digest IS NOT NULL)),
    CHECK(CASE WHEN outcome = 'reported-failure' THEN diagnostic IS NOT NULL
               ELSE diagnostic IS NULL END)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_assembly_run_identity_immutable
    BEFORE UPDATE OF approval, scratch, directory_identity, file_identity, started_at
    ON repository_assembly_runs
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly run identity is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_assembly_run_retained
    BEFORE DELETE ON repository_assembly_runs
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly attempts cannot be reused'); END;
CREATE TRIGGER IF NOT EXISTS repository_assembly_run_phase_monotonic
    BEFORE UPDATE OF phase, receipt_digest ON repository_assembly_runs
    WHEN OLD.finished_at IS NOT NULL OR NEW.phase != OLD.phase + 1
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly phase must advance once'); END;
CREATE TRIGGER IF NOT EXISTS repository_assembly_run_terminal_immutable
    BEFORE UPDATE ON repository_assembly_runs WHEN OLD.finished_at IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly terminal result is immutable'); END;
";

const MAX_REVIEW: usize = 65536;

pub(super) const OFFLINE_CARGO_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_assembly_cargo_results (
    run INTEGER PRIMARY KEY REFERENCES repository_assembly_runs(id),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    contents BLOB NOT NULL CHECK(length(contents) BETWEEN 1 AND 65536)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_assembly_cargo_requires_terminal
    BEFORE INSERT ON repository_assembly_cargo_results
    WHEN NOT EXISTS (
      SELECT 1 FROM repository_assembly_runs AS r
      JOIN repository_assembly_approvals AS a ON a.id = r.approval
      WHERE r.id = NEW.run AND r.outcome = 'aborted'
        AND r.finished_at IS NOT NULL AND r.phase = 2 AND r.receipt_digest = a.plan_digest)
    BEGIN SELECT RAISE(ABORT, 'offline Cargo requires a confirmed terminal run'); END;
CREATE TRIGGER IF NOT EXISTS repository_assembly_cargo_fixed
    BEFORE UPDATE ON repository_assembly_cargo_results
    BEGIN SELECT RAISE(ABORT, 'offline Cargo receipt is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_assembly_cargo_retained
    BEFORE DELETE ON repository_assembly_cargo_results
    BEGIN SELECT RAISE(ABORT, 'offline Cargo receipt is retained'); END;
";

// Keep the v49 run checks unchanged. An independent result is authoritative
// only in this immutable sidecar, written atomically with base-run termination.
// The base's aborted marker alone can never be read as a passing test.
pub(super) const ORACLE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_assembly_oracle_results (
    run INTEGER PRIMARY KEY REFERENCES repository_assembly_runs(id),
    outcome TEXT NOT NULL CHECK(outcome IN ('oracle-pass', 'oracle-mismatch')),
    stdout_sha256 BLOB NOT NULL CHECK(length(stdout_sha256) = 32),
    stdout_len INTEGER NOT NULL CHECK(stdout_len BETWEEN 0 AND 4096),
    exit_code INTEGER CHECK(exit_code BETWEEN 0 AND 255),
    stderr_empty INTEGER NOT NULL CHECK(stderr_empty IN (0, 1)),
    CHECK(outcome != 'oracle-pass' OR (exit_code IS NOT NULL AND stderr_empty = 1))
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_assembly_oracle_requires_terminal_receipt
    BEFORE INSERT ON repository_assembly_oracle_results
    WHEN NOT EXISTS (
      SELECT 1 FROM repository_assembly_runs AS r
      JOIN repository_assembly_approvals AS a ON a.id = r.approval
      WHERE r.id = NEW.run AND r.finished_at IS NOT NULL AND r.outcome = 'aborted'
        AND r.phase = 2 AND r.receipt_digest = a.plan_digest)
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly Oracle requires a confirmed terminal run'); END;
CREATE TRIGGER IF NOT EXISTS repository_assembly_oracle_no_update
    BEFORE UPDATE ON repository_assembly_oracle_results
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly Oracle result is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_assembly_oracle_no_delete
    BEFORE DELETE ON repository_assembly_oracle_results
    BEGIN SELECT RAISE(ABORT, 'Repository Assembly Oracle result is immutable'); END;
";

pub(crate) struct RepositoryAssemblyIntent {
    pub(crate) director: [u8; 16],
    pub(crate) program: String,
    pub(crate) nonce: [u8; 16],
    pub(crate) expires_at: i64,
    pub(crate) package_manifest: [u8; 32],
    pub(crate) compiler_overlay: [u8; 32],
    pub(crate) entry: RepositoryPath,
    pub(crate) inputs: Vec<RepositoryAssemblyInput>,
    pub(crate) oracle: Option<OracleCase>,
    pub(crate) python_check: bool,
    pub(crate) offline_cargo: Option<OfflineCargoPins>,
}

pub(crate) struct RepositoryAssemblyInput {
    pub(crate) path: RepositoryPath,
    pub(crate) origin: RepositoryAssemblyOrigin,
}

pub(crate) enum RepositoryAssemblyOrigin {
    Source {
        cell: String,
        target: NamedSourceRevision,
    },
    Artifact {
        execution: i64,
    },
    PatchArtifact {
        execution: i64,
    },
}

pub(crate) struct RepositoryAssemblyCandidate {
    pub(crate) plan: RepositoryAssembly,
    pub(crate) review: Vec<u8>,
    plan_digest: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RepositoryAssemblyResult {
    Pending,
    Finished(RepositoryAssemblyOutcome),
}

impl Ledger {
    pub(crate) fn preview_repository_assembly(
        &self,
        intent: &RepositoryAssemblyIntent,
    ) -> Result<RepositoryAssemblyCandidate> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let candidate = candidate(&tx, intent)?;
        tx.commit()?;
        Ok(candidate)
    }

    pub(crate) fn preview_approved_repository_assembly(
        &self,
        intent: &RepositoryAssemblyIntent,
        approval: i64,
    ) -> Result<RepositoryAssemblyCandidate> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let candidate = candidate(&tx, intent)?;
        require_exact_approval(&tx, intent, approval, &candidate)?;
        let consumed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_assembly_runs WHERE approval = ?1)",
            [approval],
            |row| row.get(0),
        )?;
        if consumed {
            return Err("Repository Assembly approval is already consumed".into());
        }
        tx.commit()?;
        Ok(candidate)
    }

    pub(crate) fn approve_repository_assembly(
        &self,
        intent: &RepositoryAssemblyIntent,
        exact_review: &[u8],
    ) -> Result<i64> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let candidate = candidate(&tx, intent)?;
        if candidate.review != exact_review {
            return Err("Repository Assembly approval differs from current exact review".into());
        }
        tx.execute(
            "INSERT INTO repository_assembly_approvals
                 (director, program, nonce, expires_at, review, plan_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (director, nonce) DO NOTHING",
            params![
                intent.director,
                intent.program,
                intent.nonce,
                intent.expires_at,
                exact_review,
                candidate.plan_digest
            ],
        )?;
        let approval = tx
            .query_row(
                "SELECT id FROM repository_assembly_approvals
                 WHERE director = ?1 AND nonce = ?2 AND review = ?3 AND plan_digest = ?4",
                params![
                    intent.director,
                    intent.nonce,
                    exact_review,
                    candidate.plan_digest
                ],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(
                "Repository Assembly approval nonce was previously used for a different review",
            )?;
        tx.commit()?;
        Ok(approval)
    }

    pub(crate) fn repository_assembly_run(
        &self,
        director: [u8; 16],
        run: i64,
    ) -> Result<Option<RepositoryAssemblyResult>> {
        require_director(&self.0, director)?;
        type RunRow = (
            Option<String>,
            Option<Vec<u8>>,
            Option<(String, OracleEvidence)>,
            Option<([u8; 32], Vec<u8>)>,
        );
        let row: Option<RunRow> = self
            .0
            .query_row(
                "SELECT run.outcome, run.diagnostic, oracle.outcome, oracle.stdout_sha256,
                        oracle.stdout_len, oracle.exit_code, oracle.stderr_empty,
                        cargo.digest, cargo.contents
                 FROM repository_assembly_runs AS run
             JOIN repository_assembly_approvals AS review ON review.id = run.approval
             LEFT JOIN repository_assembly_oracle_results AS oracle ON oracle.run = run.id
             LEFT JOIN repository_assembly_cargo_results AS cargo ON cargo.run = run.id
             WHERE run.id = ?1 AND review.director = ?2
               AND (run.diagnostic IS NULL OR length(run.diagnostic) BETWEEN 1 AND ?3)
               AND (cargo.contents IS NULL OR length(cargo.contents) BETWEEN 1 AND ?4)",
                params![
                    run,
                    director,
                    MAX_ARTIFACT_BYTES as i64,
                    MAX_CARGO_LOCK_BYTES as i64
                ],
                |row| {
                    let outcome: Option<String> = row.get(2)?;
                    let oracle = if let Some(outcome) = outcome {
                        Some((
                            outcome,
                            OracleEvidence {
                                stdout_sha256: row.get(3)?,
                                stdout_len: row.get(4)?,
                                exit_code: row.get(5)?,
                                stderr_empty: row.get(6)?,
                            },
                        ))
                    } else {
                        None
                    };
                    let cargo = match row.get::<_, Option<[u8; 32]>>(7)? {
                        Some(digest) => Some((digest, row.get(8)?)),
                        None => None,
                    };
                    Ok((row.get(0)?, row.get(1)?, oracle, cargo))
                },
            )
            .optional()?;
        row.map(|(outcome, diagnostic, oracle, cargo)| {
            if let Some((digest, lock)) = cargo {
                if outcome.as_deref() != Some("aborted")
                    || diagnostic.is_some()
                    || oracle.is_some()
                    || <[u8; 32]>::from(Sha256::digest(&lock)) != digest
                {
                    return Err("invalid recorded offline Cargo result".into());
                }
                return Ok(RepositoryAssemblyResult::Finished(
                    RepositoryAssemblyOutcome::OfflineCargoPass(lock),
                ));
            }
            let result = match (outcome.as_deref(), diagnostic, oracle) {
                (None, None, None) => RepositoryAssemblyResult::Pending,
                (Some("reported-pass"), None, None) => {
                    RepositoryAssemblyResult::Finished(RepositoryAssemblyOutcome::ReportedPass)
                }
                (Some("reported-failure"), Some(bytes), None) => {
                    RepositoryAssemblyResult::Finished(RepositoryAssemblyOutcome::ReportedFailure(
                        bytes,
                    ))
                }
                (Some("aborted"), None, None) => {
                    RepositoryAssemblyResult::Finished(RepositoryAssemblyOutcome::Aborted)
                }
                (Some("aborted"), None, Some((kind, evidence))) if kind == "oracle-pass" => {
                    RepositoryAssemblyResult::Finished(RepositoryAssemblyOutcome::OraclePass(
                        evidence,
                    ))
                }
                (Some("aborted"), None, Some((kind, evidence))) if kind == "oracle-mismatch" => {
                    RepositoryAssemblyResult::Finished(RepositoryAssemblyOutcome::OracleMismatch(
                        evidence,
                    ))
                }
                _ => return Err("invalid recorded Repository Assembly outcome".into()),
            };
            Ok(result)
        })
        .transpose()
    }

    /// Scratch recovery calls this while holding the exact released lease and
    /// the scratch-root lock. Orphaned or completed runs do not create authority.
    pub(crate) fn reconcile_abandoned_repository_assembly(
        &self,
        scratch: &AssemblyLeaseBinding<'_>,
        program: Option<&str>,
    ) -> Result<Option<i64>> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        type StoredLease = (i64, [u8; 16], [u8; 16], String, bool);
        let stored: Option<StoredLease> = tx.query_row(
            "SELECT r.id, r.directory_identity, r.file_identity, a.program, r.finished_at IS NOT NULL
             FROM repository_assembly_runs AS r JOIN repository_assembly_approvals AS a ON a.id = r.approval
             WHERE r.scratch = ?1",
            [scratch.scratch],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        ).optional()?;
        let Some((run, directory, file, selected, terminal)) = stored else {
            return Ok(None);
        };
        if directory != scratch.directory_identity
            || file != scratch.file_identity
            || program != Some(selected.as_str())
        {
            return Err(
                "abandoned Repository Assembly scratch differs from its recorded lease".into(),
            );
        }
        if terminal {
            return Ok(None);
        }
        abort(&tx, run)?;
        tx.commit()?;
        Ok(Some(run))
    }

    pub(crate) fn is_terminal_repository_assembly_scratch(
        &self,
        scratch: &str,
        directory_identity: [u8; 16],
    ) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_assembly_runs
              WHERE scratch = ?1 AND directory_identity = ?2 AND finished_at IS NOT NULL)",
            params![scratch, directory_identity],
            |row| row.get(0),
        )?)
    }
}

pub(crate) struct LedgerRepositoryAssemblyAuthority<'a> {
    ledger: &'a Ledger,
    intent: &'a RepositoryAssemblyIntent,
    approval: i64,
}

impl<'a> LedgerRepositoryAssemblyAuthority<'a> {
    pub(crate) fn new(
        ledger: &'a Ledger,
        intent: &'a RepositoryAssemblyIntent,
        approval: i64,
    ) -> Self {
        Self {
            ledger,
            intent,
            approval,
        }
    }

    fn require_current(
        &self,
        connection: &Connection,
        review: &RepositoryAssemblyReview<'_>,
    ) -> Result<()> {
        if review.director != self.intent.director
            || review.program != self.intent.program
            || review.package_manifest != self.intent.package_manifest
            || review.compiler_overlay != self.intent.compiler_overlay
            || connection.path().and_then(|path| Path::new(path).parent()) != Some(review.state)
        {
            return Err("Repository Assembly runtime differs from exact approval context".into());
        }
        let candidate = candidate(connection, self.intent)?;
        if &candidate.plan != review.plan || candidate.plan_digest != review.plan_sha256 {
            return Err("Repository Assembly stage differs from exact approved plan".into());
        }
        require_exact_approval(connection, self.intent, self.approval, &candidate)
    }

    fn phase(
        &self,
        connection: &Connection,
        run: i64,
        scratch: &AssemblyLeaseBinding<'_>,
    ) -> Result<u8> {
        require_director(connection, self.intent.director)?;
        connection
            .query_row(
                "SELECT r.phase FROM repository_assembly_runs AS r
             JOIN repository_assembly_approvals AS a ON a.id = r.approval
             WHERE r.id = ?1 AND r.approval = ?2 AND r.scratch = ?3
               AND r.directory_identity = ?4 AND r.file_identity = ?5
               AND a.director = ?6 AND a.program = ?7 AND r.finished_at IS NULL
               AND (r.receipt_digest IS NULL OR r.receipt_digest = a.plan_digest)",
                params![
                    run,
                    self.approval,
                    scratch.scratch,
                    scratch.directory_identity,
                    scratch.file_identity,
                    self.intent.director,
                    self.intent.program
                ],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| "exact pending Repository Assembly run or scratch is unavailable".into())
    }
}

impl RepositoryAssemblyAuthority for LedgerRepositoryAssemblyAuthority<'_> {
    fn consume_and_reserve(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        scratch: &AssemblyLeaseBinding<'_>,
    ) -> Result<i64> {
        let tx = Transaction::new_unchecked(&self.ledger.0, TransactionBehavior::Immediate)?;
        self.require_current(&tx, review)?;
        let changed = tx.execute(
            "INSERT INTO repository_assembly_runs
                 (approval, scratch, directory_identity, file_identity)
             SELECT ?1, ?2, ?3, ?4 FROM repository_assembly_approvals
             WHERE id = ?1 AND expires_at > unixepoch()
             ON CONFLICT (approval) DO NOTHING",
            params![
                self.approval,
                scratch.scratch,
                scratch.directory_identity,
                scratch.file_identity
            ],
        )?;
        if changed != 1 {
            return Err("Repository Assembly approval is expired or already consumed".into());
        }
        let run = tx.last_insert_rowid();
        tx.commit()?;
        Ok(run)
    }

    fn send_current(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        run: i64,
        scratch: &AssemblyLeaseBinding<'_>,
        boundary: SendBoundary,
        write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.ledger.0, TransactionBehavior::Immediate)?;
        let (expected, receipt) = match boundary {
            SendBoundary::Stage => (0, None),
            SendBoundary::Run(receipt) => {
                let digest = receipt.plan_sha256();
                if digest != review.plan_sha256 {
                    return Err(
                        "Repository Assembly staging receipt differs from the approved plan".into(),
                    );
                }
                (1, Some(digest))
            }
        };
        if self.phase(&tx, run, scratch)? != expected {
            return Err("Repository Assembly send phase lacks the exact predecessor".into());
        }
        self.require_current(&tx, review)?;
        let changed = tx.execute(
            "UPDATE repository_assembly_runs SET phase = phase + 1, receipt_digest = ?3
             WHERE id = ?1 AND phase = ?2 AND finished_at IS NULL
               AND EXISTS(SELECT 1 FROM repository_assembly_approvals
                          WHERE id = approval AND expires_at > unixepoch())",
            params![run, expected, receipt],
        )?;
        if changed != 1 {
            return Err("Repository Assembly approval expired before send".into());
        }
        // Only the bounded host write belongs inside the transaction. It
        // excludes a concurrent revocation until the send completes.
        write()?;
        tx.commit()?;
        Ok(())
    }

    fn settle(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        run: i64,
        scratch: &AssemblyLeaseBinding<'_>,
        outcome: &RepositoryAssemblyOutcome,
        current: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let tx = Transaction::new_unchecked(&self.ledger.0, TransactionBehavior::Immediate)?;
        let phase = self.phase(&tx, run, scratch)?;
        let oracle = match (self.intent.oracle.as_ref(), outcome) {
            (Some(case), RepositoryAssemblyOutcome::OraclePass(evidence))
                if oracle_matches(case, evidence) =>
            {
                Some(("oracle-pass", evidence))
            }
            (Some(case), RepositoryAssemblyOutcome::OracleMismatch(evidence))
                if usize::from(evidence.stdout_len) <= MAX_ORACLE_STDOUT_BYTES
                    && !oracle_matches(case, evidence) =>
            {
                Some(("oracle-mismatch", evidence))
            }
            _ => None,
        };
        let cargo = match (self.intent.offline_cargo, outcome) {
            (Some(pins), RepositoryAssemblyOutcome::OfflineCargoPass(lock))
                if (1..=MAX_CARGO_LOCK_BYTES).contains(&lock.len())
                    && <[u8; 32]>::from(Sha256::digest(lock)) == pins.expected_lock_sha256 =>
            {
                Some((pins.expected_lock_sha256, lock))
            }
            _ => None,
        };
        let report = match outcome {
            RepositoryAssemblyOutcome::ReportedPass
                if self.intent.oracle.is_none() && self.intent.offline_cargo.is_none() =>
            {
                Some(("reported-pass", None))
            }
            RepositoryAssemblyOutcome::ReportedFailure(bytes)
                if (1..=MAX_ARTIFACT_BYTES).contains(&bytes.len()) =>
            {
                Some(("reported-failure", Some(bytes.as_slice())))
            }
            _ if oracle.is_some() || cargo.is_some() => Some(("aborted", None)),
            _ => None,
        };
        let mut released = false;
        if let Some((status, diagnostic)) = report
            && phase == 2
            && self.require_current(&tx, review).is_ok()
            && current()
        {
            // Decide expiry in the same statement that records the guest verdict.
            released = tx.execute(
                "UPDATE repository_assembly_runs SET outcome = ?2, diagnostic = ?3, finished_at = unixepoch()
                 WHERE id = ?1 AND finished_at IS NULL
                   AND EXISTS(SELECT 1 FROM repository_assembly_approvals
                              WHERE id = approval AND expires_at > unixepoch())",
                params![run, status, diagnostic],
            )? == 1;
            if released && let Some((oracle_status, evidence)) = oracle {
                tx.execute(
                    "INSERT INTO repository_assembly_oracle_results
                         (run, outcome, stdout_sha256, stdout_len, exit_code, stderr_empty)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        run,
                        oracle_status,
                        evidence.stdout_sha256,
                        evidence.stdout_len,
                        evidence.exit_code,
                        evidence.stderr_empty
                    ],
                )?;
            }
            if released && let Some((digest, lock)) = cargo {
                tx.execute(
                    "INSERT INTO repository_assembly_cargo_results (run, digest, contents) VALUES (?1,?2,?3)",
                    params![run, digest, lock],
                )?;
            }
        }
        if !released {
            abort(&tx, run)?;
        }
        tx.commit()?;
        Ok(released)
    }
}

fn oracle_matches(case: &OracleCase, evidence: &OracleEvidence) -> bool {
    usize::from(evidence.stdout_len) == case.stdout_len()
        && &evidence.stdout_sha256 == case.stdout_sha256()
        && evidence.exit_code == Some(case.exit_code())
        && evidence.stderr_empty
}

fn require_exact_approval(
    connection: &Connection,
    intent: &RepositoryAssemblyIntent,
    approval: i64,
    candidate: &RepositoryAssemblyCandidate,
) -> Result<()> {
    let exact: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM repository_assembly_approvals
            WHERE id = ?1 AND director = ?2 AND program = ?3 AND nonce = ?4
              AND expires_at = ?5 AND review = ?6 AND plan_digest = ?7
              AND expires_at > unixepoch())",
        params![
            approval,
            intent.director,
            intent.program,
            intent.nonce,
            intent.expires_at,
            candidate.review,
            candidate.plan_digest,
        ],
        |row| row.get(0),
    )?;
    if !exact {
        return Err("exact live Repository Assembly approval is unavailable".into());
    }
    Ok(())
}

fn abort(connection: &Connection, run: i64) -> Result<()> {
    let changed = connection.execute(
        "UPDATE repository_assembly_runs SET outcome = 'aborted', finished_at = unixepoch()
         WHERE id = ?1 AND finished_at IS NULL",
        [run],
    )?;
    if changed != 1 {
        return Err("Repository Assembly terminal transition was unavailable".into());
    }
    Ok(())
}

fn require_director(connection: &Connection, director: [u8; 16]) -> Result<()> {
    if pragma(connection, "application_id")? != DIRECTOR_APPLICATION_ID {
        return Err("Repository Assembly requires a Director-owned ledger".into());
    }
    require_catalog_origin(connection, DIRECTOR_APPLICATION_ID, Some(director))
}

fn candidate(
    connection: &Connection,
    intent: &RepositoryAssemblyIntent,
) -> Result<RepositoryAssemblyCandidate> {
    require_director(connection, intent.director)?;
    require_deadline(connection, Some(intent.expires_at))?;
    let maximum = if intent.offline_cargo.is_some() || intent.python_check {
        area51::repository_capsule::MAX_PATCH_INPUTS
    } else {
        8
    };
    if intent.nonce == [0; 16] || !(1..=maximum).contains(&intent.inputs.len()) {
        return Err("Repository Assembly requires a fresh review nonce and bounded inputs".into());
    }
    if intent.offline_cargo.is_some() {
        if intent.oracle.is_some() || intent.python_check || intent.entry.as_str() != "Cargo.toml" {
            return Err("offline Cargo requires an exclusive Cargo.toml recipe".into());
        }
        let mut selected = None;
        for input in &intent.inputs {
            let RepositoryAssemblyOrigin::Source { cell, .. } = &input.origin else {
                return Err("offline Cargo requires vetted immutable source revisions".into());
            };
            if selected.is_some_and(|scope| scope != cell) {
                return Err("offline Cargo inputs must be reviewed from the same Cell".into());
            }
            selected = Some(cell);
        }
    }
    let mut materials = Vec::with_capacity(intent.inputs.len());
    let mut evidence = Vec::with_capacity(intent.inputs.len());
    let mut accepted = false;
    for input in &intent.inputs {
        let (bytes, origin) = material(connection, intent, input)?;
        accepted |= matches!(
            input.origin,
            RepositoryAssemblyOrigin::Artifact { .. }
                | RepositoryAssemblyOrigin::PatchArtifact { .. }
        );
        evidence.push(json!({ "path": input.path.as_str(), "origin": origin }));
        materials.push((input.path.clone(), bytes));
    }
    if !accepted && intent.offline_cargo.is_none() {
        return Err("Repository Assembly requires an accepted repository artifact".into());
    }
    let plan = if let Some(pins) = intent.offline_cargo {
        RepositoryAssembly::new_offline_cargo(materials, pins)?
    } else if intent.python_check {
        RepositoryAssembly::new_python_check(
            intent.entry.clone(),
            materials,
            intent
                .oracle
                .clone()
                .ok_or("missing reviewed Python observation")?,
        )?
    } else {
        match &intent.oracle {
            Some(case) => {
                RepositoryAssembly::new_oracle(intent.entry.clone(), materials, case.clone())?
            }
            None => RepositoryAssembly::new(intent.entry.clone(), materials)?,
        }
    };
    let plan_digest: [u8; 32] = Sha256::digest(plan.encode()?).into();
    let mut rendered = json!({
        "kind": "area51-repository-assembly-review-v1",
        "recipe": "rustc --edition=2024 --test in a synthetic compiler VM",
        "director": digest_hex(&intent.director),
        "program": intent.program,
        "review_nonce": digest_hex(&intent.nonce),
        "expires_at": intent.expires_at,
        "policy": POLICY,
        "package_manifest_sha256": digest_hex(&intent.package_manifest),
        "compiler_overlay_sha256": digest_hex(&intent.compiler_overlay),
        "plan_sha256": digest_hex(&plan_digest),
        "entry": intent.entry.as_str(),
        "inputs": evidence
    });
    if let Some(case) = plan.oracle_case() {
        rendered["recipe"] = if plan.is_python_check() {
            rendered["publication"] =
                json!("Existing artifact publication is unchanged by this independent check.");
            json!("CPython 3.13.18 -I -S -B and one reviewed check in a synthetic compiler VM")
        } else {
            json!(
                "rustc --edition=2024 static binary and one reviewed Oracle case in a synthetic compiler VM"
            )
        };
        rendered["oracle"] = json!({
            "argv_escaped": case.argv().iter().map(|arg| arg.chars().flat_map(char::escape_default).collect::<String>()).collect::<Vec<_>>(),
            "stdin_base64": STANDARD.encode(case.stdin()),
            "stdin_bytes": case.stdin().len(),
            "stdin_sha256": digest_hex(&Sha256::digest(case.stdin())),
            "expected_stdout_sha256": digest_hex(case.stdout_sha256()),
            "expected_stdout_bytes": case.stdout_len(),
            "expected_exit": case.exit_code(),
            "expected_stderr": "empty"
        });
    }
    if let Some(pins) = plan.offline_cargo_pins() {
        rendered["recipe"] = json!(
            "cargo generate-lockfile --offline followed by cargo test --frozen --lib in a synthetic compiler VM"
        );
        rendered["offline_cargo"] = json!({
            "vendor_sha256": digest_hex(&pins.vendor_sha256),
            "expected_lock_sha256": digest_hex(&pins.expected_lock_sha256),
            "network": "denied",
            "cargo_home": "fresh"
        });
    }
    let mut review = serde_json::to_vec_pretty(&rendered)?;
    review.push(b'\n');
    if review.len() > MAX_REVIEW {
        return Err("Repository Assembly review exceeds its byte bound".into());
    }
    Ok(RepositoryAssemblyCandidate {
        plan,
        review,
        plan_digest,
    })
}

fn material(
    connection: &Connection,
    intent: &RepositoryAssemblyIntent,
    input: &RepositoryAssemblyInput,
) -> Result<(Vec<u8>, Value)> {
    let program = intent.program.as_str();
    match &input.origin {
        RepositoryAssemblyOrigin::Source { cell, target } => {
            let selected = load_revision(
                connection,
                Scope {
                    program,
                    cell: cell.as_str(),
                },
                target,
            )?;
            if selected.checkpoint_origin.is_some() {
                return Err(
                    "Repository Assembly requires directly published immutable source inputs"
                        .into(),
                );
            }
            Ok((
                selected.body.into_bytes(),
                json!({
                    "kind": "immutable-source", "program": program, "cell": cell,
                    "name": target.name(), "revision": target.revision(),
                    "sha256": digest_hex(&selected.digest)
                }),
            ))
        }
        RepositoryAssemblyOrigin::Artifact { execution } => {
            let artifact = read_repository_artifact(connection, *execution)?;
            let (producer_program, producer_cell): (String, String) = connection.query_row(
                "SELECT program, cell FROM execution_cells WHERE execution = ?1",
                [execution],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let output = artifact.capsule.output();
            if output.path() != &input.path
                || producer_program != program
                || artifact
                    .restrictions
                    .iter()
                    .any(|scope| scope.program != program)
            {
                return Err(
                    "Repository Assembly artifact differs from its exact Program or output path"
                        .into(),
                );
            }
            let restrictions: Vec<_> = artifact
                .restrictions
                .iter()
                .map(|scope| json!({"program": scope.program, "cell": scope.cell}))
                .collect();
            Ok((
                artifact.contents,
                json!({
                    "kind": "accepted-artifact", "execution": artifact.execution,
                    "assignment": artifact.capsule.assignment(), "program": producer_program,
                    "cell": producer_cell, "revision": output.revision(),
                    "base_sha256": digest_hex(output.base_sha256()), "sha256": digest_hex(&artifact.digest),
                    "restrictions": restrictions
                }),
            ))
        }
        RepositoryAssemblyOrigin::PatchArtifact { execution } => {
            if !intent.python_check {
                return Err("this Assembly recipe does not accept a patch artifact".into());
            }
            let batch = read_published_batch(connection, intent.director, *execution)?;
            if batch.scope.program != program {
                return Err("published patch is outside the exact Assembly Program".into());
            }
            let file = batch
                .files
                .into_iter()
                .find(|file| file.path == input.path)
                .ok_or("published patch does not have the exact reviewed path")?;
            Ok((
                file.contents,
                json!({
                    "kind":"published-patch-artifact", "execution":execution, "assignment":batch.assignment,
                    "program":program, "cell":batch.scope.cell, "manifest_sha256":digest_hex(&batch.manifest),
                    "revision":file.revision, "sha256":digest_hex(&file.digest)
                }),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{director, poc::repository_assembly::VerifiedStagingReceipt, scratch::ScratchRoot};
    use area51::repository_capsule::{RepositoryCapsule, RepositoryInput, RepositoryOutput};

    const SCOPE: Scope = Scope {
        program: "Synthetic checkout",
        cell: "Rules",
    };

    fn fixture() -> Result<(tempfile::TempDir, Ledger, RepositoryAssemblyIntent, i64)> {
        // Match the canonical Director state supplied by production launch.
        // macOS can report TMPDIR through the /var alias for /private/var.
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let state = root.path().join("state");
        director::report(Some(&state), true)?;
        let director = director::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program(SCOPE.program)?;
        ledger.create_cell(SCOPE.program, SCOPE.cell)?;
        let target = NamedSourceRevision::new("rules.rs", 1)?;
        let base = "fn rules() {}";
        let base_digest: [u8; 32] = Sha256::digest(base).into();
        ledger.publish_named_source(SCOPE, &target, base)?;
        let path = RepositoryPath::new("src/rules.rs")?;
        let capsule = RepositoryCapsule::new(
            7,
            RepositoryOutput::new(path.clone(), 2, base_digest)?,
            vec![RepositoryInput::new(path.clone(), target, base_digest)],
            "Review one synthetic Rules component.",
        )?;
        ledger.approve_repository_assignment(director, SCOPE, &capsule, &[1; 32], None)?;
        let approved = ledger.approved_repository_assignment(director, 7)?;
        let scratch = ScratchRoot::open(&state)?;
        let directory = scratch.create_for_program(SCOPE.program, false)?;
        let execution = ledger.begin_repository_execution(director, &approved, 123, &directory)?;
        ledger.acknowledge_repository_staging(director, execution, &approved)?;
        assert!(
            ledger.settle_repository_execution(
                execution,
                &capsule,
                Some(b"pub fn rules() {}"),
                || true
            )? == super::super::DirectorExecutionOutcome::Completed
        );
        directory.close()?;
        let entry = RepositoryPath::new("src/main.rs")?;
        let target = NamedSourceRevision::new("main.rs", 1)?;
        ledger.publish_named_source(SCOPE, &target, "mod rules;")?;
        let expiry = ledger
            .0
            .query_row("SELECT unixepoch() + 300", [], |row| row.get(0))?;
        let intent = RepositoryAssemblyIntent {
            director,
            program: SCOPE.program.into(),
            nonce: [2; 16],
            expires_at: expiry,
            package_manifest: [3; 32],
            compiler_overlay: [4; 32],
            entry: entry.clone(),
            oracle: None,
            python_check: false,
            offline_cargo: None,
            inputs: vec![
                RepositoryAssemblyInput {
                    path: entry,
                    origin: RepositoryAssemblyOrigin::Source {
                        cell: SCOPE.cell.into(),
                        target,
                    },
                },
                RepositoryAssemblyInput {
                    path,
                    origin: RepositoryAssemblyOrigin::Artifact { execution },
                },
            ],
        };
        Ok((root, ledger, intent, execution))
    }

    fn view<'a>(
        state: &'a Path,
        intent: &'a RepositoryAssemblyIntent,
        candidate: &'a RepositoryAssemblyCandidate,
    ) -> RepositoryAssemblyReview<'a> {
        RepositoryAssemblyReview {
            state,
            director: intent.director,
            program: &intent.program,
            plan: &candidate.plan,
            plan_sha256: candidate.plan_digest,
            package_manifest: intent.package_manifest,
            compiler_overlay: intent.compiler_overlay,
        }
    }

    #[test]
    fn repository_assembly_approval_and_receipt_are_exact_and_one_use() -> Result<()> {
        let (root, ledger, mut intent, _) = fixture()?;
        let state = root.path().join("state");
        let candidate = ledger.preview_repository_assembly(&intent)?;
        assert!(
            ledger
                .approve_repository_assembly(&intent, b"changed")
                .is_err()
        );
        let approval = ledger.approve_repository_assembly(&intent, &candidate.review)?;
        assert_eq!(
            ledger.approve_repository_assembly(&intent, &candidate.review)?,
            approval
        );
        assert!(
            ledger
                .preview_approved_repository_assembly(&intent, approval + 1)
                .is_err()
        );
        assert_eq!(
            ledger
                .preview_approved_repository_assembly(&intent, approval)?
                .review,
            candidate.review
        );
        intent.compiler_overlay = [5; 32];
        let crossed = ledger.preview_repository_assembly(&intent)?;
        assert!(
            ledger
                .approve_repository_assembly(&intent, &crossed.review)
                .is_err()
        );
        intent.compiler_overlay = [4; 32];
        let scratch = ScratchRoot::open(&state)?;
        let first = scratch.create_for_program(SCOPE.program, true)?;
        let second = scratch.create_for_program(SCOPE.program, true)?;
        let lease = first.assembly_binding()?;
        let review = view(&state, &intent, &candidate);
        let mut authority = LedgerRepositoryAssemblyAuthority::new(&ledger, &intent, approval);
        let run = authority.consume_and_reserve(&review, &lease)?;
        assert!(
            ledger
                .preview_approved_repository_assembly(&intent, approval)
                .is_err()
        );
        assert!(
            authority
                .consume_and_reserve(&review, &second.assembly_binding()?)
                .is_err()
        );
        let run_boundary = SendBoundary::Run(VerifiedStagingReceipt::synthetic_for_test(
            candidate.plan_digest,
        ));
        assert!(
            authority
                .send_current(&review, run, &lease, run_boundary, || panic!(
                    "run without stage"
                ))
                .is_err()
        );
        assert!(
            authority
                .send_current(&review, run, &lease, SendBoundary::Stage, || Err(
                    "write interrupted".into()
                ))
                .is_err()
        );
        authority.send_current(&review, run, &lease, SendBoundary::Stage, || Ok(()))?;
        let wrong_receipt = SendBoundary::Run(VerifiedStagingReceipt::synthetic_for_test([0; 32]));
        assert!(
            authority
                .send_current(&review, run, &lease, wrong_receipt, || panic!(
                    "crossed receipt"
                ))
                .is_err()
        );
        authority.send_current(&review, run, &lease, run_boundary, || Ok(()))?;
        assert!(
            authority
                .send_current(&review, run, &lease, run_boundary, || panic!(
                    "replayed run"
                ))
                .is_err()
        );
        let failure = RepositoryAssemblyOutcome::ReportedFailure(b"synthetic diagnostic".to_vec());
        assert!(authority.settle(&review, run, &lease, &failure, || true)?);
        assert!(
            authority
                .settle(&review, run, &lease, &failure, || true)
                .is_err()
        );
        assert_eq!(
            ledger.repository_assembly_run(intent.director, run)?,
            Some(RepositoryAssemblyResult::Finished(failure))
        );
        assert!(ledger.repository_assembly_run([0xaa; 16], run).is_err());
        Ok(())
    }

    #[test]
    fn repository_assembly_oracle_requires_exact_evidence_and_live_authority() -> Result<()> {
        let (root, ledger, mut intent, _) = fixture()?;
        let state = root.path().join("state");
        let scratch = ScratchRoot::open(&state)?;
        let sha256 = Sha256::digest(b"exact\n").into();
        let evidence = |stderr_empty| OracleEvidence {
            stdout_sha256: sha256,
            stdout_len: 6,
            exit_code: Some(0),
            stderr_empty,
        };
        let ordinary = ledger.preview_repository_assembly(&intent)?;
        intent.oracle = Some(OracleCase::new(
            vec!["--test\n\u{202e}".into()],
            b"input\0\n".to_vec(),
            6,
            sha256,
            0,
        )?);
        let preview = ledger.preview_repository_assembly(&intent)?;
        assert_ne!(ordinary.plan_digest, preview.plan_digest);
        let rendered: Value = serde_json::from_slice(&preview.review)?;
        assert_eq!(rendered["oracle"]["argv_escaped"][0], "--test\\n\\u{202e}");
        assert_eq!(rendered["oracle"]["stdin_base64"], "aW5wdXQACg==");
        assert!(
            ledger
                .approve_repository_assembly(&intent, &ordinary.review)
                .is_err()
        );

        for (nonce, outcome, current, released) in [
            (
                1,
                RepositoryAssemblyOutcome::OraclePass(evidence(true)),
                true,
                true,
            ),
            (
                2,
                RepositoryAssemblyOutcome::OracleMismatch(evidence(false)),
                true,
                true,
            ),
            (
                3,
                RepositoryAssemblyOutcome::OraclePass(evidence(false)),
                true,
                false,
            ),
            (
                4,
                RepositoryAssemblyOutcome::OracleMismatch(evidence(true)),
                true,
                false,
            ),
            (5, RepositoryAssemblyOutcome::ReportedPass, true, false),
            (
                6,
                RepositoryAssemblyOutcome::OraclePass(evidence(true)),
                false,
                false,
            ),
        ] {
            intent.nonce = [nonce; 16];
            let candidate = ledger.preview_repository_assembly(&intent)?;
            let approval = ledger.approve_repository_assembly(&intent, &candidate.review)?;
            let directory = scratch.create_for_program(SCOPE.program, true)?;
            let lease = directory.assembly_binding()?;
            let review = view(&state, &intent, &candidate);
            let mut authority = LedgerRepositoryAssemblyAuthority::new(&ledger, &intent, approval);
            let run = authority.consume_and_reserve(&review, &lease)?;
            authority.send_current(&review, run, &lease, SendBoundary::Stage, || Ok(()))?;
            let receipt = SendBoundary::Run(VerifiedStagingReceipt::synthetic_for_test(
                candidate.plan_digest,
            ));
            authority.send_current(&review, run, &lease, receipt, || Ok(()))?;
            assert_eq!(
                authority.settle(&review, run, &lease, &outcome, || current)?,
                released
            );
            let sidecar = ledger.0.query_row(
                "SELECT COUNT(*) FROM repository_assembly_oracle_results WHERE run = ?1",
                [run],
                |row| row.get::<_, i64>(0),
            )?;
            assert_eq!(sidecar, i64::from(released));
            assert_eq!(
                ledger.repository_assembly_run(intent.director, run)?,
                Some(RepositoryAssemblyResult::Finished(if released {
                    outcome
                } else {
                    RepositoryAssemblyOutcome::Aborted
                }))
            );
            assert!(ledger.repository_assembly_run([0xaa; 16], run).is_err());
        }
        Ok(())
    }

    #[test]
    fn repository_assembly_revoked_input_never_releases_a_diagnostic() -> Result<()> {
        let (root, ledger, intent, execution) = fixture()?;
        let state = root.path().join("state");
        let candidate = ledger.preview_repository_assembly(&intent)?;
        let approval = ledger.approve_repository_assembly(&intent, &candidate.review)?;
        let scratch = ScratchRoot::open(&state)?;
        let directory = scratch.create_for_program(SCOPE.program, true)?;
        let lease = directory.assembly_binding()?;
        let review = view(&state, &intent, &candidate);
        let mut authority = LedgerRepositoryAssemblyAuthority::new(&ledger, &intent, approval);
        let run = authority.consume_and_reserve(&review, &lease)?;
        authority.send_current(&review, run, &lease, SendBoundary::Stage, || Ok(()))?;
        let mut writer = Ledger::open_for_launch(&state)?;
        writer.revoke_execution_tree(execution)?;
        let receipt = SendBoundary::Run(VerifiedStagingReceipt::synthetic_for_test(
            candidate.plan_digest,
        ));
        assert!(
            authority
                .send_current(&review, run, &lease, receipt, || panic!("revoked source"))
                .is_err()
        );
        assert!(!authority.settle(
            &review,
            run,
            &lease,
            &RepositoryAssemblyOutcome::ReportedFailure(b"would be unauthorized".to_vec()),
            || true
        )?);
        assert_eq!(
            ledger.repository_assembly_run(intent.director, run)?,
            Some(RepositoryAssemblyResult::Finished(
                RepositoryAssemblyOutcome::Aborted
            ))
        );
        Ok(())
    }

    #[test]
    fn repository_assembly_recovery_aborts_only_the_exact_bound_run() -> Result<()> {
        let (root, ledger, intent, _) = fixture()?;
        let state = root.path().join("state");
        let candidate = ledger.preview_repository_assembly(&intent)?;
        let approval = ledger.approve_repository_assembly(&intent, &candidate.review)?;
        let scratch = ScratchRoot::open(&state)?;
        let mut directory = scratch.create_for_program(SCOPE.program, true)?;
        directory.preserve_for_recovery();
        let binding = directory.assembly_binding()?;
        let name = binding.scratch.to_owned();
        let lease = AssemblyLeaseBinding {
            scratch: &name,
            directory_identity: binding.directory_identity,
            file_identity: binding.file_identity,
        };
        let review = view(&state, &intent, &candidate);
        let mut authority = LedgerRepositoryAssemblyAuthority::new(&ledger, &intent, approval);
        let run = authority.consume_and_reserve(&review, &lease)?;
        assert_eq!(scratch.recover()?.active, 1);
        assert!(
            ledger
                .reconcile_abandoned_repository_assembly(&lease, Some("Other Program"))
                .is_err()
        );
        assert_eq!(
            ledger.repository_assembly_run(intent.director, run)?,
            Some(RepositoryAssemblyResult::Pending)
        );
        drop(directory);
        assert_eq!(scratch.recover()?.removed, 1);
        assert!(ledger.is_terminal_repository_assembly_scratch(&name, lease.directory_identity)?);
        assert!(
            ledger
                .reconcile_abandoned_repository_assembly(&lease, Some(SCOPE.program))?
                .is_none()
        );
        assert!(
            ledger
                .preview_approved_repository_assembly(&intent, approval)
                .is_err()
        );
        assert_eq!(
            ledger.repository_assembly_run(intent.director, run)?,
            Some(RepositoryAssemblyResult::Finished(
                RepositoryAssemblyOutcome::Aborted
            ))
        );
        Ok(())
    }
}
