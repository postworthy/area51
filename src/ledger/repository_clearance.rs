//! Exact, one-attempt repository artifact disclosures to a fresh recipient.

use std::fmt::Write;

use area51::repository_clearance_receipt::{
    DEFAULT_SCALABLE_PAYLOAD_BYTES, Encoding, MAX_PAYLOAD_BYTES, MAX_SCALABLE_PAYLOAD_BYTES,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{
    Ledger, RELEASE_TTL_SECONDS, Scope,
    assignment::{Outcome, deadline_passed, load_execution, record_expiration, require_deadline},
    clearance::set_lineage_limit,
    lineage::{Incoming, projected},
    repository::{ApprovedRepositoryAssignment, load_approved},
    repository_artifact::{exact_source_receipts, read_repository_artifact},
};
use crate::{Result, conformance::POLICY, package_release::digest_hex};

const MAX_CELLS: u32 = 2;
const MAX_LINES: u32 = 32;
const MAX_PURPOSE_BYTES: usize = 160;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_clearance_reviews (
    id INTEGER PRIMARY KEY,
    source_execution INTEGER NOT NULL REFERENCES completed_artifacts(execution),
    source_digest BLOB NOT NULL CHECK(length(source_digest) = 32),
    recipient_assignment INTEGER NOT NULL UNIQUE REFERENCES repository_assignment_approvals(assignment),
    director BLOB NOT NULL CHECK(length(director) = 16),
    policy INTEGER NOT NULL CHECK(policy > 0),
    first_line INTEGER NOT NULL CHECK(first_line > 0),
    line_count INTEGER NOT NULL CHECK(line_count BETWEEN 1 AND 32),
    purpose TEXT NOT NULL CHECK(length(CAST(purpose AS BLOB)) BETWEEN 1 AND 160),
    expires_at INTEGER NOT NULL CHECK(expires_at > 0),
    review_digest BLOB NOT NULL UNIQUE CHECK(length(review_digest) = 32),
    approved_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_clearance_review_no_update BEFORE UPDATE ON repository_clearance_reviews
    BEGIN SELECT RAISE(ABORT, 'repository Clearance review is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_clearance_review_no_delete BEFORE DELETE ON repository_clearance_reviews
    BEGIN SELECT RAISE(ABORT, 'repository Clearance review is immutable'); END;
CREATE TABLE IF NOT EXISTS repository_clearance_attempts (
    approval INTEGER PRIMARY KEY REFERENCES repository_clearance_reviews(id),
    recipient_execution INTEGER NOT NULL UNIQUE REFERENCES director_execution_runs(execution),
    payload_digest BLOB NOT NULL CHECK(length(payload_digest) = 32),
    attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    acknowledged_at INTEGER CHECK(acknowledged_at >= attempted_at)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_clearance_attempt_no_delete BEFORE DELETE ON repository_clearance_attempts
    BEGIN SELECT RAISE(ABORT, 'repository Clearance attempt is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_clearance_attempt_ack_once BEFORE UPDATE ON repository_clearance_attempts
    WHEN NEW.approval != OLD.approval OR NEW.recipient_execution != OLD.recipient_execution
        OR NEW.payload_digest != OLD.payload_digest OR NEW.attempted_at != OLD.attempted_at
        OR OLD.acknowledged_at IS NOT NULL OR NEW.acknowledged_at IS NULL
    BEGIN SELECT RAISE(ABORT, 'repository Clearance attempt only allows its first receipt'); END;
DROP VIEW execution_cell_restrictions;
CREATE VIEW execution_cell_restrictions AS
    SELECT execution, program, cell FROM execution_cells
    UNION
    SELECT d.execution, r.program, r.cell
    FROM archive_disclosures AS d JOIN archive_disclosed_revisions AS source ON source.disclosure = d.id
    JOIN archive_revision_restrictions AS r USING(page, revision)
    UNION
    SELECT request.recipient_execution, source.program, source.cell
    FROM release_requests AS request JOIN artifact_cell_restrictions AS source ON source.execution = request.source_execution
    WHERE request.attempted_at IS NOT NULL
    UNION
    SELECT request.recipient_execution, source.program, source.cell
    FROM release_requests AS request JOIN execution_cells AS source ON source.execution = request.source_execution
    WHERE request.attempted_at IS NOT NULL
    UNION
    SELECT send.execution, scope.program, scope.cell
    FROM director_assembly_feedback_sends AS send JOIN director_assembly_feedback AS approval ON approval.id = send.approval
    JOIN director_assembly_inputs AS input ON input.run = approval.run
    JOIN artifact_cell_restrictions AS scope ON scope.execution = input.execution
    UNION
    SELECT attempt.recipient_execution, scope.program, scope.cell
    FROM repository_clearance_attempts AS attempt JOIN repository_clearance_reviews AS review ON review.id = attempt.approval
    JOIN artifact_cell_restrictions AS scope ON scope.execution = review.source_execution;
";

/// A NULL ceiling is the historical v1 format, not a configurable default.
pub(super) fn migrate_scalable(transaction: &Transaction<'_>) -> Result<()> {
    let exists: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('repository_clearance_reviews')
            WHERE name = 'scalable_max_bytes')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        transaction.execute_batch(&format!(
            "ALTER TABLE repository_clearance_reviews ADD COLUMN scalable_max_bytes INTEGER
             CHECK(scalable_max_bytes BETWEEN 1 AND {MAX_SCALABLE_PAYLOAD_BYTES});"
        ))?;
    }
    Ok(())
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct ScalableBudget {
    max_bytes: usize,
}

impl Default for ScalableBudget {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_SCALABLE_PAYLOAD_BYTES,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepositoryClearanceDraft {
    pub(crate) source_execution: i64,
    pub(crate) recipient_assignment: u32,
    pub(crate) first_line: u32,
    pub(crate) line_count: u32,
    pub(crate) purpose: String,
    pub(crate) expires_at: i64,
    pub(crate) budget: Option<ScalableBudget>,
}

impl RepositoryClearanceDraft {
    pub(crate) fn validate_selector(&self, now: i64) -> Result<()> {
        if self.source_execution <= 0 || self.recipient_assignment == 0 {
            return Err("repository Clearance requires an exact source and recipient".into());
        }
        if self.expires_at <= now || self.expires_at > now + i64::from(RELEASE_TTL_SECONDS) {
            return Err(format!(
                "repository Clearance expiry must be in the next {RELEASE_TTL_SECONDS} seconds"
            )
            .into());
        }
        if self.purpose.trim().is_empty()
            || self.purpose.len() > MAX_PURPOSE_BYTES
            || self.purpose.chars().any(char::is_control)
        {
            return Err("invalid repository Clearance purpose".into());
        }
        self.byte_ceiling()?;
        validate_line_range(self.first_line, self.line_count)
    }

    fn byte_ceiling(&self) -> Result<usize> {
        self.budget.map_or(Ok(MAX_PAYLOAD_BYTES), |budget| {
            if (1..=MAX_SCALABLE_PAYLOAD_BYTES).contains(&budget.max_bytes) {
                Ok(budget.max_bytes)
            } else {
                Err(format!(
                    "scalable repository Clearance budget must be between 1 and {MAX_SCALABLE_PAYLOAD_BYTES} bytes"
                ).into())
            }
        })
    }
}

pub(crate) struct RepositoryClearanceAttempt {
    approval: i64,
    recipient_execution: i64,
    payload: Vec<u8>,
    pub(crate) encoding: Encoding,
}

impl RepositoryClearanceAttempt {
    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }
}

struct Prepared {
    encoding: Encoding,
    review: String,
    source_digest: [u8; 32],
    payload: Vec<u8>,
}

impl Prepared {
    fn review_digest(&self) -> [u8; 32] {
        Sha256::digest(self.review.as_bytes()).into()
    }
}

struct Stored {
    draft: RepositoryClearanceDraft,
    source_digest: [u8; 32],
    review_digest: [u8; 32],
}

impl Ledger {
    /// Refuse a crossed, stale or already used review before provisioning.
    pub(crate) fn preflight_repository_clearance(
        &self,
        director: [u8; 16],
        approval: i64,
        recipient_assignment: u32,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let stored = load_review(&tx, director, approval)?;
        if stored.draft.recipient_assignment != recipient_assignment {
            return Err("repository Clearance selects a different recipient Assignment".into());
        }
        verify_prepared(&tx, director, &stored, None)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn preview_repository_clearance(
        &self,
        director: [u8; 16],
        draft: &RepositoryClearanceDraft,
    ) -> Result<String> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let prepared = prepare(&tx, director, draft, None)?;
        tx.commit()?;
        Ok(prepared.review)
    }

    pub(crate) fn approve_repository_clearance(
        &mut self,
        director: [u8; 16],
        draft: &RepositoryClearanceDraft,
        reviewed: &[u8],
    ) -> Result<i64> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prepared = prepare(&tx, director, draft, None)?;
        if prepared.review.as_bytes() != reviewed {
            return Err("repository Clearance differs from its exact current preview".into());
        }
        let digest = prepared.review_digest();
        set_lineage_limit(&tx, draft.recipient_assignment, MAX_CELLS)?;
        tx.execute(
            "INSERT INTO repository_clearance_reviews (
                 source_execution, source_digest, recipient_assignment, director, policy,
                 first_line, line_count, purpose, expires_at, review_digest, scalable_max_bytes)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
             FROM repository_assignment_approvals AS recipient
             WHERE recipient.assignment = ?3 AND ?9 > unixepoch()
                 AND (recipient.expires_at IS NULL OR recipient.expires_at > unixepoch())
             ON CONFLICT(recipient_assignment) DO NOTHING",
            params![
                draft.source_execution,
                prepared.source_digest,
                draft.recipient_assignment,
                director,
                POLICY,
                draft.first_line,
                draft.line_count,
                draft.purpose,
                draft.expires_at,
                digest,
                draft.budget.map(|budget| budget.max_bytes as u32),
            ],
        )?;
        let id = tx.query_row(
            "SELECT review.id FROM repository_clearance_reviews AS review
             JOIN repository_assignment_approvals AS recipient ON recipient.assignment = review.recipient_assignment
             WHERE review.recipient_assignment = ?1 AND review.director = ?2 AND review.policy = ?3
               AND review.review_digest = ?4 AND review.expires_at > unixepoch()
               AND (recipient.expires_at IS NULL OR recipient.expires_at > unixepoch())",
            params![draft.recipient_assignment, director, POLICY, digest], |row| row.get(0),
        ).optional()?.ok_or("recipient already has a different Clearance or the review expired")?;
        tx.commit()?;
        Ok(id)
    }

    /// Commit a permanent attempt and its inherited restrictions before making bytes available.
    pub(crate) fn reserve_repository_clearance(
        &mut self,
        director: [u8; 16],
        approval: i64,
        recipient_execution: i64,
    ) -> Result<RepositoryClearanceAttempt> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prepared = prepare_reviewed(&tx, director, approval, recipient_execution)?;
        let digest: [u8; 32] = Sha256::digest(&prepared.payload).into();
        let inserted = tx.execute(
            "INSERT INTO repository_clearance_attempts (approval, recipient_execution, payload_digest)
             SELECT review.id, run.execution, ?3 FROM repository_clearance_reviews AS review
             JOIN executions AS recipient ON recipient.assignment = review.recipient_assignment
             JOIN director_execution_runs AS run ON run.execution = recipient.id
             WHERE review.id = ?1 AND run.execution = ?2 AND review.expires_at > unixepoch()
               AND run.outcome IS NULL AND (run.effective_expires_at IS NULL OR run.effective_expires_at > unixepoch())
               AND NOT EXISTS(SELECT 1 FROM execution_revocations
                              WHERE execution IN (run.execution, review.source_execution))
             ON CONFLICT DO NOTHING",
            params![approval, recipient_execution, digest],
        )?;
        if inserted != 1 {
            return Err("repository Clearance attempt was already consumed or expired".into());
        }
        tx.commit()?;
        Ok(RepositoryClearanceAttempt {
            approval,
            recipient_execution,
            payload: prepared.payload,
            encoding: prepared.encoding,
        })
    }

    pub(crate) fn require_repository_clearance_current(
        &self,
        director: [u8; 16],
        attempt: &RepositoryClearanceAttempt,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let _ = pending_attempt(&tx, director, attempt)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn acknowledge_repository_clearance(
        &mut self,
        director: [u8; 16],
        attempt: &RepositoryClearanceAttempt,
        echoed: &[u8],
    ) -> Result<()> {
        if echoed != attempt.payload {
            return Err("repository Clearance receipt differs from the attempted bytes".into());
        }
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let digest = pending_attempt(&tx, director, attempt)?;
        let changed = tx.execute(
            "UPDATE repository_clearance_attempts SET acknowledged_at = unixepoch()
             WHERE approval = ?1 AND recipient_execution = ?2 AND payload_digest = ?3
               AND acknowledged_at IS NULL
               AND EXISTS(SELECT 1 FROM repository_clearance_reviews AS review
                    WHERE review.id = ?1 AND review.expires_at > unixepoch())
               AND EXISTS(SELECT 1 FROM director_execution_runs AS run WHERE run.execution = ?2
                    AND run.outcome IS NULL AND (run.effective_expires_at IS NULL OR run.effective_expires_at > unixepoch()))",
            params![attempt.approval, attempt.recipient_execution, digest],
        )?;
        if changed != 1 {
            return Err("repository Clearance acknowledgement was denied".into());
        }
        tx.commit()?;
        Ok(())
    }

    /// Close the separate read-only check without publishing an artifact.
    pub(crate) fn settle_repository_clearance_check(
        &mut self,
        director: [u8; 16],
        approval: i64,
        execution: i64,
        approved: &ApprovedRepositoryAssignment,
        checked_and_reaped: bool,
    ) -> Result<Outcome> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let run = load_execution(&tx, execution)?;
        if run.assignment != approved.capsule.assignment() || run.outcome.is_some() {
            return Err("repository Clearance check requires its exact unsettled run".into());
        }
        let has_artifact = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM completed_artifacts WHERE execution = ?1)",
            [execution],
            |row| row.get::<_, bool>(0),
        )?;
        if has_artifact {
            return Err("repository Clearance check must have no artifact".into());
        }
        let mut outcome = if run.stop_requested {
            Outcome::Stopped
        } else {
            Outcome::Failed
        };
        if !run.stop_requested
            && checked_and_reaped
            && run.effective_expires_at == approved.expires_at
            && load_approved(&tx, director, run.assignment)
                .is_ok_and(|current| current == *approved)
            && exact_source_receipts(&tx, execution, &approved.capsule, &approved.scope)?
            && let Ok(prepared) = prepare_reviewed(&tx, director, approval, execution)
        {
            let digest: [u8; 32] = Sha256::digest(&prepared.payload).into();
            let completed = tx.execute(
                "UPDATE director_execution_runs SET outcome = 'completed', finished_at = unixepoch()
                 WHERE execution = ?2 AND outcome IS NULL
                   AND (effective_expires_at IS NULL OR effective_expires_at > unixepoch())
                   AND EXISTS(SELECT 1 FROM repository_clearance_attempts AS attempt
                          JOIN repository_clearance_reviews AS review ON review.id = attempt.approval
                       WHERE attempt.approval = ?1 AND attempt.recipient_execution = ?2
                         AND attempt.payload_digest = ?3 AND attempt.acknowledged_at IS NOT NULL
                         AND review.expires_at > unixepoch())",
                params![approval, execution, digest],
            )?;
            if completed == 1 {
                tx.commit()?;
                return Ok(Outcome::Completed);
            }
        }
        if !run.stop_requested && deadline_passed(&tx, run.effective_expires_at)? {
            record_expiration(&tx, execution)?;
            outcome = Outcome::Expired;
        } else if tx.execute(
            "UPDATE director_execution_runs SET outcome = ?2, finished_at = unixepoch()
             WHERE execution = ?1 AND outcome IS NULL",
            params![execution, outcome.name()],
        )? != 1
        {
            return Err("repository Clearance check could not record its terminal outcome".into());
        }
        tx.commit()?;
        Ok(outcome)
    }
}

fn prepare(
    connection: &Connection,
    director: [u8; 16],
    draft: &RepositoryClearanceDraft,
    recipient_execution: Option<i64>,
) -> Result<Prepared> {
    let now: i64 = connection.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
    draft.validate_selector(now)?;
    let recipient = load_approved(connection, director, draft.recipient_assignment)?;
    recipient.capsule.require_single_output()?;
    let prior: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM executions WHERE assignment = ?1 AND id IS NOT ?2)
            OR EXISTS(SELECT 1 FROM commission_grants WHERE child_assignment = ?1)
            OR EXISTS(SELECT 1 FROM release_approvals WHERE recipient_assignment = ?1)
            OR EXISTS(SELECT 1 FROM inference_approvals AS inference JOIN approvals AS recipient
                      ON recipient.capsule = inference.capsule WHERE recipient.assignment = ?1)",
        params![draft.recipient_assignment, recipient_execution],
        |row| row.get(0),
    )?;
    if prior {
        return Err(
            "repository Clearance requires a fresh recipient without alternate grants".into(),
        );
    }

    let revoked: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)",
        [draft.source_execution],
        |row| row.get(0),
    )?;
    if revoked {
        return Err("repository Clearance source execution was revoked".into());
    }
    let source = read_repository_artifact(connection, draft.source_execution)?;
    let scope: Scope<String> = connection.query_row(
        "SELECT program, cell FROM execution_cells WHERE execution = ?1",
        [source.execution],
        |row| {
            Ok(Scope {
                program: row.get(0)?,
                cell: row.get(1)?,
            })
        },
    )?;
    if scope.program != recipient.scope.program || scope.cell == recipient.scope.cell {
        return Err("repository Clearance requires distinct Cells in the same Program".into());
    }
    let mut restrictions = source.restrictions.iter().collect::<Vec<_>>();
    restrictions.push(&recipient.scope);
    restrictions.sort();
    restrictions.dedup();
    if restrictions.len() > MAX_CELLS as usize
        || restrictions
            .iter()
            .any(|restriction| restriction.program != scope.program)
    {
        return Err("repository Clearance would exceed the reviewed Cell exposure limit".into());
    }
    let limit = draft.byte_ceiling()?;
    let payload = select_lines(&source.contents, draft.first_line, draft.line_count, limit)?;
    let (version, budget_line, encoding) = if draft.budget.is_some() {
        (
            2,
            format!(
                "Payload bytes {} | approved byte ceiling {limit}\n",
                payload.len()
            ),
            Encoding::Scalable,
        )
    } else {
        (1, String::new(), Encoding::Legacy)
    };
    let capsule_digest = Sha256::digest(recipient.capsule.encode()?);
    let output = source.capsule.output();
    let mut review = format!(
        "AREA51 repository Clearance review v{version}\nDirector {}\nPolicy {POLICY} | one attempt | {MAX_CELLS} distinct Cells per lineage\nProgram {:?}\nSource execution {} | Assignment {} | Cell {:?} | {} revision {}\nSource SHA-256 {}\nRecipient Assignment {} | Cell {:?}\nRecipient review SHA-256 {}\nRecipient capsule SHA-256 {}\nPurpose {:?}\nExpires at Unix time {}\nLines {} + {}\n{budget_line}Payload SHA-256 {}\nExact payload {:?}\nGrant: one delivery to the reviewed repository guest only. No inference recipient authority.\n",
        digest_hex(&director),
        scope.program,
        source.execution,
        source.capsule.assignment(),
        scope.cell,
        output.path(),
        output.revision(),
        digest_hex(&source.digest),
        draft.recipient_assignment,
        recipient.scope.cell,
        digest_hex(&recipient.review_digest),
        digest_hex(&capsule_digest),
        draft.purpose,
        draft.expires_at,
        draft.first_line,
        draft.line_count,
        digest_hex(&Sha256::digest(payload.as_bytes())),
        payload,
    );
    for restriction in &source.restrictions {
        writeln!(
            review,
            "Source restriction Program {:?} | Cell {:?}",
            restriction.program, restriction.cell
        )?;
    }
    for restriction in restrictions {
        writeln!(
            review,
            "Output restriction Program {:?} | Cell {:?}",
            restriction.program, restriction.cell
        )?;
    }
    Ok(Prepared {
        encoding,
        review,
        source_digest: source.digest,
        payload: payload.as_bytes().to_vec(),
    })
}

fn validate_line_range(first: u32, count: u32) -> Result<()> {
    if first == 0 || !(1..=MAX_LINES).contains(&count) {
        return Err("invalid repository Clearance line projection".into());
    }
    Ok(())
}

fn select_lines(bytes: &[u8], first: u32, count: u32, limit: usize) -> Result<&str> {
    validate_line_range(first, count)?;
    let contents = std::str::from_utf8(bytes)?;
    let mut offset = 0;
    let mut lines = contents.split_inclusive('\n');
    for _ in 0..first - 1 {
        offset += lines
            .next()
            .ok_or("repository Clearance starts after the artifact")?
            .len();
    }
    let mut end = offset;
    for _ in 0..count {
        end += lines
            .next()
            .ok_or("repository Clearance ends after the artifact")?
            .len();
    }
    let payload = &contents[offset..end];
    if payload.contains('\0') {
        return Err("repository Clearance projection contains NUL".into());
    }
    if !(1..=limit).contains(&payload.len()) {
        return Err(format!(
            "repository Clearance projection is {} bytes and exceeds its {limit}-byte budget",
            payload.len()
        )
        .into());
    }
    Ok(payload)
}

fn load_review(connection: &Connection, director: [u8; 16], approval: i64) -> Result<Stored> {
    connection
        .query_row(
            "SELECT source_execution, source_digest, recipient_assignment, first_line, line_count,
                purpose, expires_at, review_digest, scalable_max_bytes FROM repository_clearance_reviews
         WHERE id = ?1 AND director = ?2 AND policy = ?3 AND expires_at > unixepoch()",
            params![approval, director, POLICY],
            |row| {
                Ok(Stored {
                    draft: RepositoryClearanceDraft {
                        source_execution: row.get(0)?,
                        recipient_assignment: row.get(2)?,
                        first_line: row.get(3)?,
                        line_count: row.get(4)?,
                        purpose: row.get(5)?,
                        expires_at: row.get(6)?,
                        budget: row.get::<_, Option<u32>>(8)?.map(|max_bytes| ScalableBudget { max_bytes: max_bytes as usize }),
                    },
                    source_digest: row.get(1)?,
                    review_digest: row.get(7)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| "current repository Clearance approval is unavailable".into())
}

fn verify_prepared(
    connection: &Connection,
    director: [u8; 16],
    stored: &Stored,
    execution: Option<i64>,
) -> Result<Prepared> {
    let prepared = prepare(connection, director, &stored.draft, execution)?;
    if prepared.source_digest != stored.source_digest
        || prepared.review_digest() != stored.review_digest
    {
        return Err("repository Clearance scope differs from the saved exact approval".into());
    }
    Ok(prepared)
}

/// The guest-only delivery does not itself authorize a provider. This
/// reopens its exact acknowledged projection for a separate Director review.
pub(super) fn completed_projection(
    connection: &Connection,
    director: [u8; 16],
    approval: i64,
) -> Result<(i64, u32, i64, Vec<u8>)> {
    let stored = load_review(connection, director, approval)?;
    let (execution, digest): (i64, [u8; 32]) = connection.query_row(
        "SELECT attempt.recipient_execution,attempt.payload_digest FROM repository_clearance_attempts attempt
         JOIN director_execution_runs run ON run.execution=attempt.recipient_execution
         WHERE attempt.approval=?1 AND attempt.acknowledged_at IS NOT NULL AND run.outcome='completed'
           AND NOT EXISTS(SELECT 1 FROM execution_revocations v WHERE v.execution=run.execution)",
        [approval],
        |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional()?.ok_or("implementation review requires a completed spec-only Clearance delivery")?;
    let projection = verify_prepared(connection, director, &stored, Some(execution))?;
    if <[u8; 32]>::from(Sha256::digest(&projection.payload)) != digest {
        return Err("completed Clearance receipt differs from its exact projection".into());
    }
    Ok((
        stored.draft.source_execution,
        stored.draft.recipient_assignment,
        stored.draft.expires_at,
        projection.payload,
    ))
}

fn prepare_reviewed(
    tx: &Transaction<'_>,
    director: [u8; 16],
    approval: i64,
    execution: i64,
) -> Result<Prepared> {
    let stored = load_review(tx, director, approval)?;
    let run = load_execution(tx, execution)?;
    if run.assignment != stored.draft.recipient_assignment
        || !run.acknowledged
        || run.stop_requested
        || run.outcome.is_some()
    {
        return Err("repository Clearance requires its exact active recipient execution".into());
    }
    require_deadline(tx, run.effective_expires_at)?;
    let placed: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM execution_cells AS run JOIN assignment_cells AS approved
             ON (approved.program, approved.cell) = (run.program, run.cell)
          WHERE run.execution = ?1 AND approved.assignment = ?2)",
        params![execution, run.assignment],
        |row| row.get(0),
    )?;
    if !placed {
        return Err("repository Clearance recipient placement differs from its approval".into());
    }
    let prepared = verify_prepared(tx, director, &stored, Some(execution))?;
    let exposure = projected(
        tx,
        execution,
        Incoming::Artifact(stored.draft.source_execution),
    )?;
    if exposure.lineage != run.assignment
        || exposure.prohibited
        || exposure.maximum != Some(MAX_CELLS)
        || exposure.cells > MAX_CELLS
    {
        return Err("repository Clearance denied by cumulative lineage or Cell policy".into());
    }
    Ok(prepared)
}

fn pending_attempt(
    tx: &Transaction<'_>,
    director: [u8; 16],
    attempt: &RepositoryClearanceAttempt,
) -> Result<[u8; 32]> {
    let prepared = prepare_reviewed(tx, director, attempt.approval, attempt.recipient_execution)?;
    let digest: [u8; 32] = Sha256::digest(&prepared.payload).into();
    let pending: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM repository_clearance_attempts AS attempt
             JOIN repository_clearance_reviews AS review ON review.id = attempt.approval
             JOIN director_execution_runs AS run ON run.execution = attempt.recipient_execution
         WHERE attempt.approval = ?1 AND attempt.recipient_execution = ?2 AND attempt.payload_digest = ?3
           AND attempt.acknowledged_at IS NULL AND review.expires_at > unixepoch() AND run.outcome IS NULL
           AND (run.effective_expires_at IS NULL OR run.effective_expires_at > unixepoch()))",
        params![attempt.approval, attempt.recipient_execution, digest], |row| row.get(0),
    )?;
    if !pending || prepared.payload != attempt.payload || prepared.encoding != attempt.encoding {
        return Err("repository Clearance has no exact pending receipt".into());
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::DirBuilderExt, path::PathBuf, sync::Arc};

    use area51::{
        repository_capsule::{
            RepositoryCapsule, RepositoryInput, RepositoryOutput, RepositoryPath,
        },
        source_bundle::NamedSourceRevision,
    };

    use super::*;
    use crate::{
        conformance::VerifiedNativeInstallation,
        director_assignment::repository::render_review,
        package_release::{InstalledGeneration, ReleasePurpose},
        responses::{
            OPENAI_RESPONSES_ENDPOINT, RepositoryInferenceReview, SubscriptionApproval,
            SubscriptionRoute,
        },
        scratch::ScratchRoot,
    };

    const PROGRAM: &str = "Clearance review";
    const INSTALLATION_MANIFEST: [u8; 32] = [0x51; 32];
    const BASE: &str = "fn main() {}\n";

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn offline_evidence_is_exact_same_cell_and_sealed_before_publication() -> Result<()> {
        use super::super::repository_evidence::{LocalEvidence, Selector};
        let mut f = Fixture::new()?;
        let source = f.complete_source()?;
        let selectors = [Selector::TextArtifact { execution: source }];
        let scope = Scope {
            program: PROGRAM,
            cell: "Rules",
        };
        let recipient = f.approve(9, scope)?;
        let approved = f.ledger.approved_repository_assignment(f.director, 9)?;
        let result =
            f.ledger
                .project_repository_evidence(f.director, &approved.scope, &selectors)?;
        assert_eq!(result.evidence[0]["text"], std::str::from_utf8(SOURCE)?);
        assert!(
            f.ledger
                .project_repository_evidence(
                    f.director,
                    &Scope {
                        program: PROGRAM.into(),
                        cell: "Puzzles".into()
                    },
                    &selectors
                )
                .is_err()
        );
        assert!(
            f.ledger
                .project_repository_evidence(
                    f.director,
                    &approved.scope,
                    &[selectors[0].clone(), selectors[0].clone()]
                )
                .is_err()
        );
        let expires_at = crate::research_reference::current_seconds()? + 300;
        let director = f.director;
        let local = || LocalEvidence {
            director,
            selectors: &selectors,
            projection: result.digest,
            expires_at,
        };
        let execution = f.start(9, false)?;
        f.ledger
            .acknowledge_repository_staging(f.director, execution, &approved)?;
        let reviewer = [6; 32];
        f.ledger
            .reserve_local_evidence(&approved, execution, &reviewer, &[9; 32], local())?;
        assert!(
            f.ledger
                .preflight_local_repository_review(&reviewer)
                .is_err()
        );
        assert!(
            f.ledger
                .seal_local_evidence(
                    &approved,
                    execution,
                    &reviewer,
                    local(),
                    &Sha256::digest(CLUE).into()
                )
                .is_err()
        );
        f.ledger
            .confirm_local_repository_disclosure(execution, &reviewer, 1, 50, 30)?;
        f.ledger.seal_local_evidence(
            &approved,
            execution,
            &reviewer,
            local(),
            &Sha256::digest(CLUE).into(),
        )?;
        assert_eq!(
            f.ledger
                .settle_repository_execution(execution, &recipient, Some(CLUE), || true)?
                .name(),
            Outcome::Completed.name()
        );
        let replay = f.start(9, false)?;
        f.ledger
            .acknowledge_repository_staging(f.director, replay, &approved)?;
        assert!(
            f.ledger
                .reserve_local_evidence(&approved, replay, &reviewer, &[9; 32], local())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn implementation_release_is_separate_from_guest_clearance_and_one_shot() -> Result<()> {
        implementation_release_fixture(false, false)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn local_implementation_is_one_shot_and_publishes_only_its_sealed_result() -> Result<()> {
        implementation_release_fixture(true, false)
    }

    #[test]
    fn hosted_implementation_release_cannot_reuse_a_loopback_review() -> Result<()> {
        implementation_release_fixture(false, true)
    }

    fn implementation_release_fixture(local: bool, hosted: bool) -> Result<()> {
        let mut fixture = Fixture::new()?;
        let source = fixture.complete_source()?;
        let scope = Scope {
            program: PROGRAM,
            cell: "Puzzles",
        };
        fixture.approve(2, scope)?;
        let implementation = fixture.approve(3, scope)?;
        let draft = fixture.draft(source, 2)?;
        let review = fixture
            .ledger
            .preview_repository_clearance(fixture.director, &draft)?;
        let clearance = fixture.ledger.approve_repository_clearance(
            fixture.director,
            &draft,
            review.as_bytes(),
        )?;
        assert!(
            fixture
                .ledger
                .review_implementation_spec(fixture.director, clearance, 3, None)
                .is_err()
        );
        let delivery = fixture.start(2, true)?;
        let attempt =
            fixture
                .ledger
                .reserve_repository_clearance(fixture.director, clearance, delivery)?;
        fixture
            .ledger
            .acknowledge_repository_clearance(fixture.director, &attempt, CLUE)?;
        assert!(
            fixture
                .ledger
                .review_implementation_spec(fixture.director, clearance, 3, None)
                .is_err()
        );
        let recipient = fixture
            .ledger
            .approved_repository_assignment(fixture.director, 2)?;
        assert_eq!(
            fixture
                .ledger
                .settle_repository_clearance_check(
                    fixture.director,
                    clearance,
                    delivery,
                    &recipient,
                    true
                )?
                .name(),
            Outcome::Completed.name()
        );
        assert!(
            fixture
                .ledger
                .review_implementation_spec(fixture.director, clearance, 2, None)
                .is_err()
        );
        let release = fixture.ledger.review_implementation_spec_for_recipient(
            fixture.director,
            clearance,
            3,
            hosted,
            None,
        )?;
        assert!(
            fixture
                .ledger
                .review_implementation_spec_for_recipient(
                    fixture.director,
                    clearance,
                    3,
                    !hosted,
                    Some(release.as_bytes()),
                )
                .is_err()
        );
        assert!(
            fixture
                .ledger
                .review_implementation_spec(fixture.director, clearance, 3, Some(review.as_bytes()))
                .is_err()
        );
        fixture.ledger.review_implementation_spec_for_recipient(
            fixture.director,
            clearance,
            3,
            hosted,
            Some(release.as_bytes()),
        )?;
        assert!(fixture.start(3, false).is_err());
        let recipient = fixture
            .ledger
            .approved_repository_assignment(fixture.director, 3)?;
        let spec = fixture
            .ledger
            .implementation_spec(fixture.director, &recipient)?
            .unwrap();
        assert_eq!(spec.text.as_bytes(), CLUE);
        assert_eq!(spec.hosted, hosted);
        let directory = ScratchRoot::open(&fixture.state)?.create_for_program(PROGRAM, false)?;
        let execution = fixture.ledger.begin_repository_implementation(
            fixture.director,
            &recipient,
            124,
            &directory,
            &spec,
        )?;
        fixture
            .ledger
            .acknowledge_repository_staging(fixture.director, execution, &recipient)?;
        assert!(
            fixture
                .ledger
                .begin_repository_implementation(
                    fixture.director,
                    &recipient,
                    124,
                    &directory,
                    &spec
                )
                .is_err()
        );
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if local {
            use super::super::{
                repository_implementation::publication_allowed,
                repository_local::LocalImplementation,
            };
            let director = fixture.director;
            let binding = || LocalImplementation {
                director,
                spec: &spec,
                expires_at: spec.expires_at,
            };
            let review = [9u8; 32];
            let prompt = [8u8; 32];
            let result = Sha256::digest(CLUE).into();
            assert!(!publication_allowed(&fixture.ledger.0, 3, execution, CLUE)?);
            assert!(
                fixture
                    .ledger
                    .reserve_local_implementation(&recipient, delivery, &review, &prompt, binding())
                    .is_err()
            );
            fixture.ledger.reserve_local_implementation(
                &recipient,
                execution,
                &review,
                &prompt,
                binding(),
            )?;
            assert!(
                fixture
                    .ledger
                    .seal_local_implementation(&recipient, execution, &review, binding(), &result)
                    .is_err()
            );
            fixture
                .ledger
                .confirm_local_repository_disclosure(execution, &review, 1, 21, 9)?;
            assert!(!publication_allowed(&fixture.ledger.0, 3, execution, CLUE)?);
            fixture.ledger.seal_local_implementation(
                &recipient,
                execution,
                &review,
                binding(),
                &result,
            )?;
            assert!(
                fixture
                    .ledger
                    .seal_local_implementation(&recipient, execution, &review, binding(), &[7; 32])
                    .is_err()
            );
            assert!(!publication_allowed(
                &fixture.ledger.0,
                3,
                execution,
                SOURCE
            )?);
            assert!(publication_allowed(&fixture.ledger.0, 3, execution, CLUE)?);
            assert_eq!(
                fixture
                    .ledger
                    .settle_repository_execution(execution, &implementation, Some(CLUE), || true)?
                    .name(),
                Outcome::Completed.name()
            );
            return Ok(());
        }
        let _ = local;
        assert_eq!(
            fixture
                .ledger
                .settle_repository_execution(execution, &implementation, Some(SOURCE), || true)?
                .name(),
            Outcome::Failed.name()
        );
        assert!(fixture.ledger.repository_artifact(execution).is_err());
        Ok(())
    }
    const SOURCE: &[u8] = b"// Private foreword\nconst CLUE: u32 = 51;\n// Private afterword\n";
    const CLUE: &[u8] = b"const CLUE: u32 = 51;\n";

    struct Fixture {
        _root: tempfile::TempDir,
        ledger: Ledger,
        state: PathBuf,
        director: [u8; 16],
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let root = tempfile::tempdir()?;
            let state = root.path().join("state");
            crate::director::report(Some(&state), true)?;
            let director = crate::director::with_verified_state(&state, false, |_, id| Ok(id))?;
            let mut ledger = Ledger::create_or_open(&state)?;
            ledger.create_program(PROGRAM)?;
            for cell in ["Rules", "Puzzles", "Terminal"] {
                ledger.create_cell(PROGRAM, cell)?;
            }
            ledger.create_program("Other Program")?;
            ledger.create_cell("Other Program", "Recipient")?;
            Ok(Self {
                _root: root,
                ledger,
                state,
                director,
            })
        }

        fn approve(&mut self, assignment: u32, scope: Scope) -> Result<RepositoryCapsule> {
            let selector = NamedSourceRevision::new("main.rs", 1)?;
            self.ledger.publish_named_source(scope, &selector, BASE)?;
            let path = RepositoryPath::new("src/main.rs")?;
            let digest: [u8; 32] = Sha256::digest(BASE).into();
            let capsule = RepositoryCapsule::new(
                assignment,
                RepositoryOutput::new(path.clone(), 2, digest)?,
                vec![RepositoryInput::new(path, selector.clone(), digest)],
                "Safely replace the exact reviewed source.",
            )?;
            let sources = self.ledger.reviewable_source_bundle(scope, &[selector])?;
            let review = Sha256::digest(render_review(
                self.director,
                scope,
                &capsule,
                &sources,
                None,
                &INSTALLATION_MANIFEST,
            )?)
            .into();
            self.ledger.approve_repository_assignment(
                self.director,
                scope,
                &capsule,
                &review,
                None,
            )?;
            Ok(capsule)
        }

        fn start(&mut self, assignment: u32, ack: bool) -> Result<i64> {
            let approved = self
                .ledger
                .approved_repository_assignment(self.director, assignment)?;
            let scratch = ScratchRoot::open(&self.state)?;
            let directory = scratch.create_for_program(&approved.scope.program, false)?;
            let execution = self.ledger.begin_repository_execution(
                self.director,
                &approved,
                123,
                &directory,
            )?;
            if ack {
                self.ledger
                    .acknowledge_repository_staging(self.director, execution, &approved)?;
            }
            Ok(execution)
        }

        fn complete_source(&mut self) -> Result<i64> {
            self.complete_with(SOURCE)
        }

        fn complete_with(&mut self, contents: &[u8]) -> Result<i64> {
            let source = self.approve(
                1,
                Scope {
                    program: PROGRAM,
                    cell: "Rules",
                },
            )?;
            let execution = self.start(1, true)?;
            let outcome = self.ledger.settle_repository_execution(
                execution,
                &source,
                Some(contents),
                || true,
            )?;
            assert!(outcome == super::super::assignment::Outcome::Completed);
            Ok(execution)
        }

        fn draft(
            &self,
            source_execution: i64,
            recipient_assignment: u32,
        ) -> Result<RepositoryClearanceDraft> {
            let expires_at = self
                .ledger
                .0
                .query_row("SELECT unixepoch() + 120", [], |row| row.get(0))?;
            Ok(RepositoryClearanceDraft {
                source_execution,
                recipient_assignment,
                first_line: 2,
                line_count: 1,
                purpose: "Release the exact clue to the selected recipient".into(),
                expires_at,
                budget: None,
            })
        }
    }

    #[test]
    fn scalable_repository_clearance_binds_budget_and_preserves_exact_bytes() -> Result<()> {
        let mut f = Fixture::new()?;
        let body = "exact text Ω ".repeat(260) + "\n";
        let source = f.complete_with(body.as_bytes())?;
        let target = Scope {
            program: PROGRAM,
            cell: "Puzzles",
        };
        f.approve(2, target)?;
        let mut draft = f.draft(source, 2)?;
        draft.first_line = 1;
        assert!(
            f.ledger
                .preview_repository_clearance(f.director, &draft)
                .is_err()
        );
        draft.budget = Some(ScalableBudget::default());
        let review = f.ledger.preview_repository_clearance(f.director, &draft)?;
        assert!(review.starts_with("AREA51 repository Clearance review v2\n"));
        assert!(review.contains(&format!(
            "Payload bytes {} | approved byte ceiling 32768",
            body.len()
        )));
        draft.budget = Some(ScalableBudget { max_bytes: 4096 });
        assert!(
            f.ledger
                .approve_repository_clearance(f.director, &draft, review.as_bytes())
                .is_err()
        );
        draft.budget = Some(ScalableBudget {
            max_bytes: body.len() - 1,
        });
        assert!(
            f.ledger
                .preview_repository_clearance(f.director, &draft)
                .is_err()
        );
        draft.budget = Some(ScalableBudget {
            max_bytes: MAX_SCALABLE_PAYLOAD_BYTES + 1,
        });
        assert!(
            f.ledger
                .preview_repository_clearance(f.director, &draft)
                .is_err()
        );
        draft.budget = Some(ScalableBudget::default());
        let approval =
            f.ledger
                .approve_repository_clearance(f.director, &draft, review.as_bytes())?;
        // Reload from the catalog instead of relying on the original draft.
        let execution = f.start(2, true)?;
        let attempt = f
            .ledger
            .reserve_repository_clearance(f.director, approval, execution)?;
        assert_eq!(attempt.encoding, Encoding::Scalable);
        assert_eq!(attempt.payload(), body.as_bytes());
        assert!(
            f.ledger
                .acknowledge_repository_clearance(f.director, &attempt, &body.as_bytes()[..1024])
                .is_err()
        );
        f.ledger
            .acknowledge_repository_clearance(f.director, &attempt, body.as_bytes())?;
        assert!(
            f.ledger
                .reserve_repository_clearance(f.director, approval, execution)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn scalable_migration_keeps_a_legacy_approval_byte_exact() -> Result<()> {
        let mut f = Fixture::new()?;
        let source = f.complete_source()?;
        f.approve(
            2,
            Scope {
                program: PROGRAM,
                cell: "Puzzles",
            },
        )?;
        let draft = f.draft(source, 2)?;
        let review = f.ledger.preview_repository_clearance(f.director, &draft)?;
        let approval =
            f.ledger
                .approve_repository_clearance(f.director, &draft, review.as_bytes())?;
        f.ledger.0.execute_batch(
            "ALTER TABLE repository_clearance_reviews DROP COLUMN scalable_max_bytes;
             PRAGMA user_version = 94;",
        )?;
        f.ledger = Ledger::create_or_open(&f.state)?;
        assert_eq!(
            f.ledger.preview_repository_clearance(f.director, &draft)?,
            review
        );
        f.ledger
            .preflight_repository_clearance(f.director, approval, 2)?;
        let recipient = f.start(2, true)?;
        let attempt = f
            .ledger
            .reserve_repository_clearance(f.director, approval, recipient)?;
        assert_eq!(attempt.encoding, Encoding::Legacy);
        assert_eq!(attempt.payload(), CLUE);
        Ok(())
    }

    #[test]
    fn scalable_repository_clearance_denies_expiry_and_revoked_source() -> Result<()> {
        let mut f = Fixture::new()?;
        let body = "scoped ".repeat(310) + "\n";
        let source = f.complete_with(body.as_bytes())?;
        f.approve(
            2,
            Scope {
                program: PROGRAM,
                cell: "Puzzles",
            },
        )?;
        let mut draft = f.draft(source, 2)?;
        draft.first_line = 1;
        draft.budget = Some(ScalableBudget::default());
        let expires = draft.expires_at;
        draft.expires_at = 1;
        assert!(
            f.ledger
                .preview_repository_clearance(f.director, &draft)
                .is_err()
        );
        draft.expires_at = expires;
        let review = f.ledger.preview_repository_clearance(f.director, &draft)?;
        let approved =
            f.ledger
                .approve_repository_clearance(f.director, &draft, review.as_bytes())?;
        f.ledger.revoke_execution_tree(source)?;
        assert!(
            f.ledger
                .preflight_repository_clearance(f.director, approved, 2)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn repository_clearance_projects_exact_text_and_commits_one_attempt_with_inherited_scope()
    -> Result<()> {
        let mut f = Fixture::new()?;
        let source = f.complete_source()?;
        f.approve(
            2,
            Scope {
                program: PROGRAM,
                cell: "Puzzles",
            },
        )?;
        f.approve(
            3,
            Scope {
                program: PROGRAM,
                cell: "Terminal",
            },
        )?;
        let draft = f.draft(source, 2)?;
        let review = f.ledger.preview_repository_clearance(f.director, &draft)?;
        for line in ["Private foreword", "Private afterword"] {
            assert!(!review.contains(line));
        }
        assert!(review.contains("const CLUE: u32 = 51;\\n"));
        assert!(review.contains("No inference recipient authority."));
        assert!(
            f.ledger
                .approve_repository_clearance(f.director, &draft, b"changed review")
                .is_err()
        );
        assert!(
            f.ledger
                .approve_repository_clearance([0; 16], &draft, review.as_bytes())
                .is_err()
        );
        let approval =
            f.ledger
                .approve_repository_clearance(f.director, &draft, review.as_bytes())?;

        let wrong = f.start(3, true)?;
        assert!(
            f.ledger
                .reserve_repository_clearance(f.director, approval, wrong)
                .is_err()
        );
        let execution = f.start(2, false)?;
        assert!(
            f.ledger
                .reserve_repository_clearance(f.director, approval, execution)
                .is_err()
        );
        assert!(
            f.ledger
                .preview_repository_clearance(f.director, &draft)
                .is_err()
        );
        let approved = f.ledger.approved_repository_assignment(f.director, 2)?;
        f.ledger
            .acknowledge_repository_staging(f.director, execution, &approved)?;
        let attempt = f
            .ledger
            .reserve_repository_clearance(f.director, approval, execution)?;
        assert_eq!(attempt.payload(), CLUE);
        assert!(
            f.ledger
                .reserve_repository_clearance(f.director, approval, execution)
                .is_err()
        );
        f.ledger
            .require_repository_clearance_current(f.director, &attempt)?;
        assert!(
            f.ledger
                .acknowledge_repository_clearance(f.director, &attempt, b"wrong echo")
                .is_err()
        );
        f.ledger
            .acknowledge_repository_clearance(f.director, &attempt, CLUE)?;
        assert!(
            f.ledger
                .acknowledge_repository_clearance(f.director, &attempt, CLUE)
                .is_err()
        );
        assert!(
            f.ledger
                .require_repository_clearance_current(f.director, &attempt)
                .is_err()
        );

        assert!(!super::super::repository::repository_publication_allowed(
            &f.ledger.0,
            approved.capsule.assignment(),
        )?);
        let outcome = f
            .ledger
            .settle_repository_clearance_check(f.director, approval, execution, &approved, true)?;
        assert!(outcome == super::super::assignment::Outcome::Completed);
        assert!(f.ledger.repository_artifact(execution).is_err());
        let mut cells = f.ledger.0.prepare(
            "SELECT cell FROM execution_cell_restrictions WHERE execution = ?1 ORDER BY cell",
        )?;
        let restrictions = cells
            .query_map([execution], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(restrictions, ["Puzzles", "Rules"]);
        drop(cells);
        f.approve(
            4,
            Scope {
                program: PROGRAM,
                cell: "Terminal",
            },
        )?;
        assert!(
            f.ledger
                .preview_repository_clearance(f.director, &f.draft(execution, 4)?)
                .is_err()
        );
        let legacy: i64 =
            f.ledger
                .0
                .query_row("SELECT count(*) FROM release_approvals", [], |row| {
                    row.get(0)
                })?;
        let inference: i64 =
            f.ledger
                .0
                .query_row("SELECT count(*) FROM inference_approvals", [], |row| {
                    row.get(0)
                })?;
        assert_eq!((legacy, inference), (0, 0));
        Ok(())
    }

    #[test]
    fn clearance_and_inference_stale_previews_cannot_create_alternate_recipient_grants()
    -> Result<()> {
        let mut f = Fixture::new()?;
        let source = f.complete_source()?;
        let installation_dir = f._root.path().join("installation");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&installation_dir)?;
        let installation = VerifiedNativeInstallation {
            generation: Arc::new(InstalledGeneration::acquire(&installation_dir)?),
            path: installation_dir,
            manifest_digest: INSTALLATION_MANIFEST,
            profile: "synthetic repository fixture".into(),
            purpose: ReleasePurpose::Synthetic,
        };
        let route = SubscriptionRoute::new(
            OPENAI_RESPONSES_ENDPOINT.into(),
            ureq::Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .build(),
        );

        for (assignment, clearance_first) in [(2, true), (3, false)] {
            let scope = Scope {
                program: PROGRAM,
                cell: "Puzzles",
            };
            let capsule = f.approve(assignment, scope)?;
            let approved = f
                .ledger
                .approved_repository_assignment(f.director, assignment)?;
            let draft = f.draft(source, assignment)?;
            let clearance = f.ledger.preview_repository_clearance(f.director, &draft)?;
            let inference = SubscriptionApproval::new_repository(
                &capsule,
                "synthetic-recipient",
                "synthetic-model",
                &route,
                2,
                crate::budget_policy::MIN_MODEL_TOKEN_ALLOWANCE,
                RepositoryInferenceReview {
                    oci_tool: None,
                    director: f.director,
                    assignment_review: approved.review_digest,
                    package_manifest: installation.manifest_digest,
                    program: scope.program.into(),
                    cell: scope.cell.into(),
                    sources: approved.sources.clone(),
                    expires_at: approved.expires_at,
                    policy: POLICY,
                },
            )?;
            let reviewed_inference = inference.review()?;
            let approve_inference = |ledger: &Ledger| {
                ledger.approve_repository_inference(
                    f.director,
                    &approved,
                    &inference,
                    reviewed_inference.as_bytes(),
                    &installation,
                )
            };
            if clearance_first {
                let id = f.ledger.approve_repository_clearance(
                    f.director,
                    &draft,
                    clearance.as_bytes(),
                )?;
                f.ledger = Ledger::open_for_launch(&f.state)?;
                f.ledger
                    .preflight_repository_clearance(f.director, id, assignment)?;
                assert_eq!(
                    approve_inference(&f.ledger).unwrap_err().to_string(),
                    "repository guest-only Assignment cannot authorize provider disclosure"
                );
                assert!(
                    f.ledger
                        .require_unused_repository_inference(&inference)
                        .is_err()
                );
            } else {
                approve_inference(&f.ledger)?;
                f.ledger = Ledger::open_for_launch(&f.state)?;
                f.ledger.require_unused_repository_inference(&inference)?;
                assert_eq!(
                    f.ledger
                        .approve_repository_clearance(f.director, &draft, clearance.as_bytes())
                        .unwrap_err()
                        .to_string(),
                    "repository Clearance requires a fresh recipient without alternate grants"
                );
            }
            let grants: (bool, bool) = f.ledger.0.query_row(
                "SELECT EXISTS (SELECT 1 FROM repository_clearance_reviews WHERE recipient_assignment = ?1),
                        EXISTS (SELECT 1 FROM inference_approvals AS recipient
                             JOIN approvals ON recipient.capsule = approvals.capsule
                             WHERE approvals.assignment = ?1)",
                [assignment],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            assert_eq!(grants, (clearance_first, !clearance_first));
        }
        let activity: (i64, i64, i64) = f.ledger.0.query_row(
            "SELECT (SELECT count(*) FROM repository_clearance_attempts),
                    (SELECT count(*) FROM inference_bindings),
                    (SELECT count(*) FROM inference_requests)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(activity, (0, 0, 0));
        Ok(())
    }

    #[test]
    fn repository_clearance_denies_scope_invalid_projection_and_new_prohibition() -> Result<()> {
        let mut f = Fixture::new()?;
        let source = f.complete_source()?;
        f.approve(
            2,
            Scope {
                program: PROGRAM,
                cell: "Rules",
            },
        )?;
        f.approve(
            3,
            Scope {
                program: "Other Program",
                cell: "Recipient",
            },
        )?;
        f.approve(
            4,
            Scope {
                program: PROGRAM,
                cell: "Puzzles",
            },
        )?;
        for target in [2, 3] {
            assert!(
                f.ledger
                    .preview_repository_clearance(f.director, &f.draft(source, target)?)
                    .is_err()
            );
        }
        let draft = f.draft(source, 4)?;
        for (first, count) in [(0, 1), (2, 0), (2, 33), (4, 1), (3, 2)] {
            assert!(select_lines(SOURCE, first, count, MAX_PAYLOAD_BYTES).is_err());
        }
        assert!(select_lines(&vec![b'a'; MAX_PAYLOAD_BYTES + 1], 1, 1, MAX_PAYLOAD_BYTES).is_err());
        let review = f.ledger.preview_repository_clearance(f.director, &draft)?;
        let approval =
            f.ledger
                .approve_repository_clearance(f.director, &draft, review.as_bytes())?;
        let execution = f.start(4, true)?;
        super::super::lineage::approve_fixture(&f.ledger, PROGRAM, "Rules", "Puzzles")?;
        assert!(
            f.ledger
                .reserve_repository_clearance(f.director, approval, execution)
                .is_err()
        );
        let attempts: i64 = f.ledger.0.query_row(
            "SELECT count(*) FROM repository_clearance_attempts",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(attempts, 0);
        Ok(())
    }

    #[test]
    fn repository_clearance_check_completes_only_with_exact_receipt_and_reap() -> Result<()> {
        let mut f = Fixture::new()?;
        let source = f.complete_source()?;
        for (assignment, echoed, reaped, expected) in [
            (2, true, true, Outcome::Completed),
            (3, true, false, Outcome::Failed),
            (4, false, true, Outcome::Failed),
        ] {
            f.approve(
                assignment,
                Scope {
                    program: PROGRAM,
                    cell: "Puzzles",
                },
            )?;
            let draft = f.draft(source, assignment)?;
            let review = f.ledger.preview_repository_clearance(f.director, &draft)?;
            let approval =
                f.ledger
                    .approve_repository_clearance(f.director, &draft, review.as_bytes())?;
            assert!(
                f.ledger
                    .preflight_repository_clearance(f.director, approval, assignment + 1)
                    .is_err()
            );
            f.ledger
                .preflight_repository_clearance(f.director, approval, assignment)?;
            let execution = f.start(assignment, true)?;
            let attempt = f
                .ledger
                .reserve_repository_clearance(f.director, approval, execution)?;
            if echoed {
                f.ledger
                    .acknowledge_repository_clearance(f.director, &attempt, CLUE)?;
            }
            let approved = f
                .ledger
                .approved_repository_assignment(f.director, assignment)?;
            let actual = f.ledger.settle_repository_clearance_check(
                f.director, approval, execution, &approved, reaped,
            )?;
            assert_eq!(actual.name(), expected.name());
            assert!(f.ledger.repository_artifact(execution).is_err());
            assert!(
                f.ledger
                    .preflight_repository_clearance(f.director, approval, assignment)
                    .is_err()
            );
            let acknowledged: bool = f.ledger.0.query_row(
                "SELECT acknowledged_at IS NOT NULL FROM repository_clearance_attempts
                 WHERE approval = ?1 AND recipient_execution = ?2",
                params![approval, execution],
                |row| row.get(0),
            )?;
            assert_eq!(acknowledged, echoed);
        }
        Ok(())
    }

    #[test]
    fn repository_clearance_unacknowledged_attempt_survives_revocation_and_reopen() -> Result<()> {
        let mut f = Fixture::new()?;
        let source = f.complete_source()?;
        f.approve(
            2,
            Scope {
                program: PROGRAM,
                cell: "Puzzles",
            },
        )?;
        let draft = f.draft(source, 2)?;
        let review = f.ledger.preview_repository_clearance(f.director, &draft)?;
        let approval =
            f.ledger
                .approve_repository_clearance(f.director, &draft, review.as_bytes())?;
        let execution = f.start(2, true)?;
        let attempt = f
            .ledger
            .reserve_repository_clearance(f.director, approval, execution)?;
        f.ledger.request_director_stop(execution)?;
        assert!(
            f.ledger
                .require_repository_clearance_current(f.director, &attempt)
                .is_err()
        );
        assert!(
            f.ledger
                .acknowledge_repository_clearance(f.director, &attempt, CLUE)
                .is_err()
        );
        drop(f.ledger);
        let mut ledger = Ledger::create_or_open(&f.state)?;
        assert!(
            ledger
                .reserve_repository_clearance(f.director, approval, execution)
                .is_err()
        );
        let (attempted, acknowledged, scope): (bool, bool, i64) = ledger.0.query_row(
            "SELECT attempted_at IS NOT NULL, acknowledged_at IS NOT NULL,
                    (SELECT count(*) FROM execution_cell_restrictions WHERE execution = ?1)
             FROM repository_clearance_attempts WHERE approval = ?2 AND recipient_execution = ?1",
            params![execution, approval],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!((attempted, acknowledged, scope), (true, false, 2));
        Ok(())
    }
}
