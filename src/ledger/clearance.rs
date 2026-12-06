//! Exact Director reviews for the managed cross-Cell release broker.

use std::{
    ffi::OsStr,
    fmt::Write as _,
    io::{self, Write},
    path::Path,
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Result, conformance::POLICY, director::with_verified_state, director_assignment};

use super::{Ledger, RELEASE_TTL_SECONDS, Scope};

const MAX_CELLS: u32 = 2;

pub(super) const SCHEMA: &str = "
CREATE TABLE director_release_reviews (
    approval INTEGER PRIMARY KEY REFERENCES release_approvals(id),
    source_execution INTEGER NOT NULL REFERENCES completed_artifacts(execution),
    purpose TEXT NOT NULL CHECK(length(CAST(purpose AS BLOB)) BETWEEN 1 AND 160),
    policy INTEGER NOT NULL CHECK(policy > 0),
    review_digest BLOB NOT NULL UNIQUE CHECK(length(review_digest) = 32)
) STRICT;
CREATE TRIGGER director_release_reviews_no_update BEFORE UPDATE ON director_release_reviews
    BEGIN SELECT RAISE(ABORT, 'Director Clearance review is immutable'); END;
CREATE TRIGGER director_release_reviews_no_delete BEFORE DELETE ON director_release_reviews
    BEGIN SELECT RAISE(ABORT, 'Director Clearance review is immutable'); END;
CREATE TRIGGER director_release_no_update BEFORE UPDATE ON release_approvals
    WHEN EXISTS (SELECT 1 FROM director_release_reviews WHERE approval = OLD.id)
    BEGIN SELECT RAISE(ABORT, 'Director Clearance approval is immutable'); END;
CREATE TRIGGER director_release_no_delete BEFORE DELETE ON release_approvals
    WHEN EXISTS (SELECT 1 FROM director_release_reviews WHERE approval = OLD.id)
    BEGIN SELECT RAISE(ABORT, 'Director Clearance approval is immutable'); END;
CREATE TABLE director_release_denials (
    id INTEGER PRIMARY KEY,
    recipient INTEGER NOT NULL REFERENCES director_execution_runs(execution),
    requested_source INTEGER NOT NULL,
    denied_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
";

pub(super) const INFORMATION_SCHEMA: &str = "
CREATE TABLE director_information_requests (
    id INTEGER PRIMARY KEY,
    assignment INTEGER NOT NULL UNIQUE REFERENCES director_assignment_reviews(assignment),
    execution INTEGER NOT NULL UNIQUE REFERENCES director_execution_runs(execution),
    review_digest BLOB NOT NULL CHECK(length(review_digest) = 32),
    policy INTEGER NOT NULL CHECK(policy > 0),
    necessity TEXT NOT NULL CHECK(length(CAST(necessity AS BLOB)) BETWEEN 1 AND 512),
    minimum_answer TEXT NOT NULL CHECK(length(CAST(minimum_answer AS BLOB)) BETWEEN 1 AND 512),
    recorded_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER director_information_requests_no_update BEFORE UPDATE ON director_information_requests
    BEGIN SELECT RAISE(ABORT, 'Director information request is immutable'); END;
CREATE TRIGGER director_information_requests_no_delete BEFORE DELETE ON director_information_requests
    BEGIN SELECT RAISE(ABORT, 'Director information request is immutable'); END;
CREATE TABLE director_information_clearances (
    request INTEGER PRIMARY KEY REFERENCES director_information_requests(id),
    approval INTEGER NOT NULL UNIQUE REFERENCES director_release_reviews(approval)
) STRICT;
CREATE TRIGGER director_information_clearances_no_update BEFORE UPDATE ON director_information_clearances
    BEGIN SELECT RAISE(ABORT, 'Director information Clearance is immutable'); END;
CREATE TRIGGER director_information_clearances_no_delete BEFORE DELETE ON director_information_clearances
    BEGIN SELECT RAISE(ABORT, 'Director information Clearance is immutable'); END;
";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    source_execution: i64,
    recipient_assignment: u32,
    payload: String,
    purpose: String,
    expires_at: i64,
    information_request: Option<i64>,
}

pub(crate) fn show_request(state: &Path, request: &OsStr) -> Result<()> {
    write_request(state, request, None, &mut io::stdout().lock())
}

pub(crate) fn write_request(
    state: &Path,
    request: &OsStr,
    identity: Option<[u8; 16]>,
    output: &mut impl Write,
) -> Result<()> {
    let id = request
        .to_str()
        .and_then(|id| id.parse::<i64>().ok())
        .filter(|id| *id > 0)
        .ok_or("invalid information request ID")?;
    with_verified_state(state, false, |path, current| {
        if identity.is_some_and(|identity| identity != current) {
            return Err("Director identity changed. Reopen the console.".into());
        }
        let ledger = Ledger::open_read_only(path)?;
        let mut rendered = String::new();
        let info = information_for(&ledger.0, id)?.ok_or("information request is unavailable")?;
        write_information(&mut rendered, id, &info)?;
        output.write_all(rendered.as_bytes())?;
        Ok(())
    })
}

struct RequestedInformation {
    execution: i64,
    assignment: u32,
    scope: Scope<String>,
    review: [u8; 32],
    policy: u32,
    eligible: bool,
    necessity: String,
    minimum_answer: String,
}

fn information_for(connection: &Connection, request: i64) -> Result<Option<RequestedInformation>> {
    Ok(connection
        .query_row(
            "SELECT info.execution, info.assignment, cells.program, cells.cell, info.review_digest,
                info.policy, run.outcome IS 'completed' AND NOT EXISTS (
                    SELECT 1 FROM execution_revocations WHERE execution = info.execution
                ), info.necessity, info.minimum_answer
         FROM director_information_requests info
         JOIN director_execution_runs run ON run.execution = info.execution
         JOIN execution_cells cells ON cells.execution = info.execution
         WHERE info.id = ?1",
            [request],
            |row| {
                Ok(RequestedInformation {
                    execution: row.get(0)?,
                    assignment: row.get(1)?,
                    scope: Scope {
                        program: row.get(2)?,
                        cell: row.get(3)?,
                    },
                    review: row.get(4)?,
                    policy: row.get(5)?,
                    eligible: row.get(6)?,
                    necessity: row.get(7)?,
                    minimum_answer: row.get(8)?,
                })
            },
        )
        .optional()?)
}

fn write_information(output: &mut String, id: i64, info: &RequestedInformation) -> Result<()> {
    writeln!(
        output,
        "Information request {id} | execution {} | Assignment {}",
        info.execution, info.assignment
    )?;
    writeln!(
        output,
        "Program {:?} | Cell {:?} | Policy {}",
        info.scope.program, info.scope.cell, info.policy
    )?;
    writeln!(
        output,
        "Technical necessity {:?}\nMinimum useful answer {:?}",
        info.necessity, info.minimum_answer
    )?;
    Ok(())
}

fn parse_draft(input: &[u8]) -> Result<Draft> {
    let draft: Draft =
        serde_json::from_slice(input).map_err(|_| "invalid synthetic Clearance draft")?;
    if draft.source_execution <= 0
        || draft.recipient_assignment == 0
        || draft.payload.trim().is_empty()
        || draft.payload.len() > 4096
        || draft.purpose.trim().is_empty()
        || draft.purpose.len() > 160
    {
        return Err("synthetic Clearance requires a positive source and recipient, bounded purpose and payload".into());
    }
    Ok(draft)
}

pub(crate) struct ClearancePreview {
    pub(crate) rendered: String,
    draft_digest: [u8; 32],
}

pub(crate) fn preview_for_director(
    state: &Path,
    draft: &Path,
    identity: [u8; 16],
) -> Result<ClearancePreview> {
    with_verified_state(state, false, |state, current| {
        if current != identity {
            return Err("Director identity changed. Reopen the console.".into());
        }
        let input = director_assignment::read_file(draft, director_assignment::MAX_INPUT_BYTES)?;
        let ledger = Ledger::open_read_only(state)?;
        let (rendered, _, _) = render(&ledger.0, &parse_draft(&input)?, current)?;
        Ok(ClearancePreview {
            rendered,
            draft_digest: Sha256::digest(&input).into(),
        })
    })
}

pub(crate) fn approve_for_director(
    state: &Path,
    draft: &Path,
    identity: [u8; 16],
    reviewed: &ClearancePreview,
    check_session: impl Fn() -> Result<()>,
) -> Result<i64> {
    with_verified_state(state, true, |state, current| {
        if current != identity {
            return Err("Director identity changed. Reopen the console.".into());
        }
        let input = director_assignment::read_file(draft, director_assignment::MAX_INPUT_BYTES)?;
        let draft_digest: [u8; 32] = Sha256::digest(&input).into();
        if reviewed.draft_digest != draft_digest {
            return Err("Clearance draft changed. Review it again.".into());
        }
        let draft = parse_draft(&input)?;
        let mut ledger = Ledger::open_for_launch(state)?;
        ledger.approve_director_clearance_checked(
            &draft,
            current,
            reviewed.rendered.as_bytes(),
            check_session,
        )
    })
}

pub(crate) fn review(state: &Path, draft: &Path, reviewed: Option<&Path>) -> Result<()> {
    let input = director_assignment::read_file(draft, director_assignment::MAX_INPUT_BYTES)?;
    let draft = parse_draft(&input)?;
    with_verified_state(state, reviewed.is_some(), |state, director| {
        if let Some(path) = reviewed {
            let review =
                director_assignment::read_file(path, director_assignment::MAX_INPUT_BYTES)?;
            let mut ledger = Ledger::open_for_launch(state)?;
            let approval = ledger.approve_director_clearance(&draft, director, &review)?;
            println!("Approved synthetic Clearance {approval}.");
        } else {
            let ledger = Ledger::open_read_only(state)?;
            let (preview, _, _) = render(&ledger.0, &draft, director)?;
            io::stdout().lock().write_all(preview.as_bytes())?;
        }
        Ok(())
    })
}

fn render(
    connection: &Connection,
    draft: &Draft,
    director: [u8; 16],
) -> Result<(String, u32, [u8; 32])> {
    let now: i64 = connection.query_row("SELECT unixepoch()", [], |row| row.get(0))?;
    if draft.expires_at <= now || draft.expires_at > now + i64::from(RELEASE_TTL_SECONDS) {
        return Err("Clearance expiry must be in the next 600 seconds".into());
    }
    let (source, target, review): (Scope<String>, Scope<String>, [u8; 32]) = connection.query_row(
        "SELECT s.program, s.cell, t.program, t.cell, a.review_digest
         FROM director_execution_runs r
         JOIN execution_cells s ON s.execution = r.execution
         JOIN director_assignment_reviews a ON a.assignment = ?2
         JOIN assignment_cells t ON t.assignment = a.assignment
         WHERE r.execution = ?1 AND r.outcome = 'completed'
           AND s.program = t.program AND s.cell != t.cell
           AND NOT EXISTS (SELECT 1 FROM commission_grants WHERE child_assignment = t.assignment)
           AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = r.execution)",
         params![draft.source_execution, draft.recipient_assignment],
         |row| Ok((
             Scope { program: row.get(0)?, cell: row.get(1)? },
             Scope { program: row.get(2)?, cell: row.get(3)? },
             row.get(4)?,
         )),
    ).optional()?.ok_or("Clearance requires a completed managed source and a reviewed recipient in another Cell of the same Program")?;
    let artifact = Ledger::read_artifacts(connection, Some(draft.source_execution))?
        .pop()
        .ok_or("Clearance source artifact is unavailable")?;
    let (file, revision) = (
        artifact.capsule.grant().file.filename(),
        artifact.capsule.grant().revision,
    );
    let mut cells = std::collections::BTreeSet::from([target.clone()]);
    cells.extend(artifact.restrictions.iter().cloned());
    if artifact.restrictions.is_empty() || cells.len() > MAX_CELLS as usize {
        return Err("Clearance would exceed the reviewed Cell exposure limit".into());
    }
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let mut preview = format!(
        "AREA51 synthetic Clearance review v1\nDirector {}\nProgram {:?}\nSource execution {} | Assignment {} | Cell {:?} | {} revision {}\nSource SHA-256 {}\nRecipient Assignment {} | Cell {:?}\nRecipient review SHA-256 {}\nPurpose {:?}\nExpires at Unix time {}\nPolicy {} | one send attempt | {} distinct Cells per lineage\nExact payload {:?}\n",
        hex(&director),
        source.program,
        draft.source_execution,
        artifact.capsule.assignment(),
        source.cell,
        file,
        revision,
        hex(&artifact.digest),
        draft.recipient_assignment,
        target.cell,
        hex(&review),
        draft.purpose,
        draft.expires_at,
        POLICY,
        MAX_CELLS,
        draft.payload,
    );
    if let Some(id) = draft.information_request {
        let info = information_for(connection, id)?
            .filter(|info| info.assignment == draft.recipient_assignment && info.review == review
                && info.scope == target && info.policy == POLICY && info.eligible)
            .ok_or("Clearance requires an eligible information request from the reviewed recipient Assignment")?;
        write_information(&mut preview, id, &info)?;
    } else if connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM director_information_requests WHERE assignment = ?1)",
        [draft.recipient_assignment],
        |row| row.get::<_, bool>(0),
    )? {
        return Err("Clearance must bind the recipient's information request".into());
    }
    for scope in artifact.restrictions {
        writeln!(
            preview,
            "Output restriction Program {:?} | Cell {:?}",
            scope.program, scope.cell
        )?;
    }
    Ok((preview, artifact.capsule.assignment(), artifact.digest))
}

impl Ledger {
    pub(crate) fn record_information_request(
        &self,
        execution: i64,
        request: &area51::agent::InformationRequest,
    ) -> Result<Option<i64>> {
        if !request.is_valid() {
            return Ok(None);
        }
        Ok(self.0.query_row(
            "INSERT INTO director_information_requests (assignment, execution, review_digest, policy, necessity, minimum_answer)
             SELECT e.assignment, e.id, review.review_digest, ?2, ?3, ?4
             FROM executions e
             JOIN director_execution_runs r ON r.execution = e.id
             JOIN director_assignment_reviews review ON review.assignment = e.assignment
             JOIN disclosures d ON d.execution = e.id AND d.event = 'acknowledged'
             WHERE e.id = ?1 AND r.outcome IS NULL
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = e.id)
               AND NOT EXISTS (SELECT 1 FROM commissions WHERE child_execution = e.id)
             ON CONFLICT(assignment) DO NOTHING RETURNING id",
            params![execution, POLICY, request.necessity, request.minimum_answer], |row| row.get(0),
        ).optional()?)
    }

    fn approve_director_clearance(
        &mut self,
        draft: &Draft,
        director: [u8; 16],
        reviewed: &[u8],
    ) -> Result<i64> {
        self.approve_director_clearance_checked(draft, director, reviewed, || Ok(()))
    }

    fn approve_director_clearance_checked(
        &mut self,
        draft: &Draft,
        director: [u8; 16],
        reviewed: &[u8],
        check_session: impl Fn() -> Result<()>,
    ) -> Result<i64> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_session()?;
        let (preview, source_assignment, digest) = render(&tx, draft, director)?;
        if reviewed != preview.as_bytes() {
            return Err("reviewed synthetic Clearance differs from the current preview".into());
        }
        let review_digest = Sha256::digest(reviewed);
        let existing = tx
            .query_row(
                "SELECT approval FROM director_release_reviews WHERE review_digest = ?1",
                [review_digest.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            check_session()?;
            return Ok(id);
        }
        if let Some(request) = draft.information_request
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM director_information_clearances WHERE request = ?1)",
                [request],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err("information request already has an exact Clearance approval".into());
        }
        set_lineage_limit(&tx, draft.recipient_assignment, MAX_CELLS)?;
        tx.execute(
            "INSERT INTO release_approvals (source_assignment, source_digest, recipient_assignment, payload, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![source_assignment, digest, draft.recipient_assignment, draft.payload.as_bytes(), draft.expires_at],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO director_release_reviews VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                id,
                draft.source_execution,
                draft.purpose,
                POLICY,
                review_digest.as_slice()
            ],
        )?;
        if let Some(request) = draft.information_request {
            tx.execute(
                "INSERT INTO director_information_clearances VALUES (?1, ?2)",
                params![request, id],
            )?;
        }
        check_session()?;
        tx.commit()?;
        Ok(id)
    }

    pub(crate) fn issue_director_clearance(
        &self,
        source: i64,
        recipient: i64,
    ) -> Result<Option<(i64, Vec<u8>)>> {
        self.require_active_execution(recipient)?;
        self.director_execution(recipient)?;
        let existing: Option<(i64, i64)> = self
            .0
            .query_row(
                "SELECT id, source_execution FROM release_requests WHERE recipient_execution = ?1",
                [recipient],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let request = match existing {
            Some((id, existing_source)) if existing_source == source => Some(id),
            Some(_) => None,
            None => self.stage_release_request(source, recipient)?,
        };
        if let Some(request) = request
            && let Some(payload) = self.take_release(request, recipient)?
        {
            return Ok(Some((request, payload)));
        }
        self.0.execute(
            "INSERT INTO director_release_denials (recipient, requested_source) VALUES (?1, ?2)",
            params![recipient, source],
        )?;
        Ok(None)
    }

    pub(crate) fn require_release_attempt_current(
        &self,
        request: i64,
        recipient: i64,
        payload: &[u8],
    ) -> Result<()> {
        let active: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM release_requests AS request
             JOIN release_approvals AS review ON review.id = request.approval
             WHERE request.id = ?1 AND request.recipient_execution = ?2
               AND review.payload = ?3 AND request.attempted_at IS NOT NULL
               AND request.acknowledged_at IS NULL AND review.expires_at > unixepoch()
               AND NOT EXISTS(SELECT 1 FROM director_execution_runs WHERE execution = ?2
                   AND (outcome IS NOT NULL OR effective_expires_at <= unixepoch()))
               AND NOT EXISTS(SELECT 1 FROM execution_revocations
                   WHERE execution IN (request.source_execution, ?2)))",
            params![request, recipient, payload],
            |row| row.get(0),
        )?;
        if !active {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "reserved Clearance is no longer available to send",
            )
            .into());
        }
        Ok(())
    }
}

// Recheck both clocks at reservation, after verifying artifact bytes and
// computing the cumulative Cell exposure in the same writer transaction.
pub(super) fn reserve_attempt(
    tx: &rusqlite::Transaction<'_>,
    request: i64,
    approval: i64,
) -> Result<bool> {
    Ok(tx.execute(
        "UPDATE release_requests SET approval = ?2, attempted_at = unixepoch()
         WHERE id = ?1 AND attempted_at IS NULL
           AND EXISTS(SELECT 1 FROM release_approvals WHERE id = ?2 AND expires_at > unixepoch())
           AND NOT EXISTS(SELECT 1 FROM director_execution_runs
               WHERE execution = release_requests.recipient_execution
                 AND (outcome IS NOT NULL OR effective_expires_at <= unixepoch()))",
        params![request, approval],
    )? == 1)
}

pub(super) fn set_lineage_limit(
    connection: &Connection,
    assignment: u32,
    max_cells: u32,
) -> Result<()> {
    connection.execute(
        "INSERT INTO lineage_limits VALUES (?1, ?2) ON CONFLICT DO NOTHING",
        params![assignment, max_cells],
    )?;
    let exact: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM lineage_limits WHERE assignment = ?1 AND max_cells = ?2)",
        params![assignment, max_cells],
        |row| row.get(0),
    )?;
    if !exact {
        return Err("stored lineage limit differs from the reviewed limit".into());
    }
    Ok(())
}

pub(crate) fn source_id(value: &OsStr) -> Result<i64> {
    value
        .to_str()
        .and_then(|id| id.parse().ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| "invalid Clearance source execution ID".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    const SOURCE: Scope<&str> = Scope {
        program: "Synthetic",
        cell: "Source",
    };
    const TARGET: Scope<&str> = Scope {
        program: "Synthetic",
        cell: "Target",
    };

    fn clearance_fixture(directory: &Path) -> Result<(Ledger, TaskCapsule, TaskCapsule)> {
        let mut ledger = Ledger::create_or_open(directory)?;
        ledger.create_program(SOURCE.program)?;
        ledger.create_cell(SOURCE.program, SOURCE.cell)?;
        ledger.create_cell(TARGET.program, TARGET.cell)?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 3,
        };
        let produce = TaskCapsule::new(700, grant, "produce")?;
        let receive = TaskCapsule::new(701, grant, "receive")?;
        ledger.approve_director_assignment(
            &produce,
            SOURCE,
            &[1; 32],
            crate::ledger::AssignmentGrants::default(),
        )?;
        ledger.approve_director_assignment(
            &receive,
            TARGET,
            &[2; 32],
            crate::ledger::AssignmentGrants::default(),
        )?;
        Ok((ledger, produce, receive))
    }

    #[test]
    fn clearance_reservation_rechecks_expiry_after_projection() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (mut ledger, produce, receive) = clearance_fixture(directory.path())?;
        let source =
            ledger.begin_director_execution(&produce, SOURCE, 100, "a51-clock001", None)?;
        ledger.acknowledge(source)?;
        ledger.finish_director_execution(source, &produce, Some(b"synthetic artifact"), None)?;
        let recipient =
            ledger.begin_director_execution(&receive, TARGET, 101, "a51-clock002", None)?;
        ledger.acknowledge(recipient)?;
        let request = ledger.request_release(source, recipient)?;
        let draft = Draft {
            source_execution: source,
            recipient_assignment: receive.assignment(),
            payload: "exact synthetic release".into(),
            purpose: "synthetic reservation clock".into(),
            expires_at: ledger
                .0
                .query_row("SELECT unixepoch() + 120", [], |row| row.get(0))?,
            information_request: None,
        };
        let director = [1; 16];
        let (preview, _, _) = render(&ledger.0, &draft, director)?;
        let approval = ledger.approve_director_clearance(&draft, director, preview.as_bytes())?;
        let tx = ledger
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let projected = super::super::lineage::projected(
            &tx,
            recipient,
            super::super::lineage::Incoming::Artifact(source),
        )?;
        assert_eq!(projected.cells, 2);
        assert_eq!(projected.maximum, Some(2));

        // Simulate each independent cutoff at the final reservation without
        // sleeping or changing the system clock. Roll back the fixture edits.
        tx.execute_batch(
            "SAVEPOINT expired_review;
             DROP TRIGGER director_release_no_update;
             UPDATE release_approvals SET expires_at = unixepoch();",
        )?;
        assert!(!reserve_attempt(&tx, request, approval)?);
        tx.execute_batch(
            "ROLLBACK TO expired_review; RELEASE expired_review;
             SAVEPOINT expired_worker;
             DROP TRIGGER director_execution_expiry_no_update;",
        )?;
        tx.execute(
            "UPDATE director_execution_runs SET effective_expires_at = unixepoch()
             WHERE execution = ?1",
            [recipient],
        )?;
        assert!(!reserve_attempt(&tx, request, approval)?);
        tx.execute_batch("ROLLBACK TO expired_worker; RELEASE expired_worker;")?;
        assert!(!tx.query_row(
            "SELECT attempted_at IS NOT NULL FROM release_requests WHERE id = ?1",
            [request],
            |row| row.get::<_, bool>(0),
        )?);
        let cells: u32 = tx.query_row(
            "SELECT count(*) FROM lineage_cell_exposure WHERE lineage = ?1",
            [receive.assignment()],
            |row| row.get(0),
        )?;
        assert_eq!(cells, 1);
        tx.commit()?;

        let payload = draft.payload.into_bytes();
        assert_eq!(
            ledger.issue_director_clearance(source, recipient)?,
            Some((request, payload.clone()))
        );
        ledger.require_release_attempt_current(request, recipient, &payload)?;
        assert!(
            ledger
                .require_release_attempt_current(request, recipient, b"crossed")
                .is_err()
        );
        ledger.0.execute_batch(
            "SAVEPOINT expired_after_reservation;
             DROP TRIGGER director_release_no_update;
             UPDATE release_approvals SET expires_at = unixepoch();",
        )?;
        let unavailable = ledger.require_release_attempt_current(request, recipient, &payload);
        ledger.0.execute_batch(
            "ROLLBACK TO expired_after_reservation; RELEASE expired_after_reservation;",
        )?;
        assert!(unavailable.is_err_and(
            |error| error.to_string() == "reserved Clearance is no longer available to send"
        ));
        assert!(ledger.0.query_row(
            "SELECT attempted_at IS NOT NULL AND acknowledged_at IS NULL
             FROM release_requests WHERE id = ?1",
            [request],
            |row| row.get::<_, bool>(0),
        )?);
        assert!(
            ledger
                .issue_director_clearance(source, recipient)?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn prohibited_pair_denies_an_exact_preapproved_managed_clearance() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("ledger");
        let (mut ledger, produce, receive) = clearance_fixture(&directory)?;
        let source =
            ledger.begin_director_execution(&produce, SOURCE, 100, "a51-pair-src", None)?;
        ledger.acknowledge(source)?;
        ledger.finish_director_execution(source, &produce, Some(b"synthetic artifact"), None)?;
        let draft = Draft {
            source_execution: source,
            recipient_assignment: receive.assignment(),
            payload: "exact synthetic release".into(),
            purpose: "synthetic pair policy".into(),
            expires_at: ledger
                .0
                .query_row("SELECT unixepoch() + 120", [], |row| row.get(0))?,
            information_request: None,
        };
        let director = [1; 16];
        let (preview, _, _) = render(&ledger.0, &draft, director)?;
        ledger.approve_director_clearance(&draft, director, preview.as_bytes())?;
        let recipient =
            ledger.begin_director_execution(&receive, TARGET, 101, "a51-pair-dst", None)?;
        ledger.acknowledge(recipient)?;
        super::super::lineage::approve_fixture(&ledger, SOURCE.program, SOURCE.cell, TARGET.cell)?;
        assert!(
            ledger
                .issue_director_clearance(source, recipient)?
                .is_none()
        );
        assert_eq!(
            ledger.0.query_row(
                "SELECT (SELECT count(*) FROM release_approvals),
                        (SELECT count(*) FROM release_requests WHERE attempted_at IS NOT NULL),
                        (SELECT count(*) FROM director_release_denials)",
                [],
                |row| Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, u32>(2)?
                ))
            )?,
            (1, 0, 1)
        );
        Ok(())
    }

    #[test]
    fn clearance_binds_execution_policy_expiry_and_single_send() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("ledger");
        let (mut ledger, produce, receive) = clearance_fixture(&directory)?;
        let (source, target) = (SOURCE, TARGET);

        let first = ledger.begin_director_execution(&produce, source, 100, "a51-src00001", None)?;
        let duplicate =
            ledger.begin_director_execution(&produce, source, 101, "a51-src00002", None)?;
        for execution in [first, duplicate] {
            ledger.acknowledge(execution)?;
            ledger.finish_director_execution(
                execution,
                &produce,
                Some(b"same artifact bytes"),
                None,
            )?;
        }
        let now: i64 = ledger
            .0
            .query_row("SELECT unixepoch()", [], |row| row.get(0))?;
        let mut draft = Draft {
            source_execution: first,
            recipient_assignment: receive.assignment(),
            payload: "explicit payload".into(),
            purpose: "synthetic contract review".into(),
            expires_at: now + 60,
            information_request: None,
        };
        let director = [1; 16];
        let (preview, _, _) = render(&ledger.0, &draft, director)?;
        let session_checks = std::cell::Cell::new(0);
        let expired =
            ledger.approve_director_clearance_checked(&draft, director, preview.as_bytes(), || {
                session_checks.set(session_checks.get() + 1);
                if session_checks.get() == 1 {
                    Ok(())
                } else {
                    Err("synthetic Director session expired".into())
                }
            });
        assert!(
            expired.is_err_and(|error| error.to_string() == "synthetic Director session expired")
        );
        assert_eq!(
            ledger.0.query_row(
                "SELECT (SELECT count(*) FROM release_approvals) + (SELECT count(*) FROM lineage_limits)",
                [], |row| row.get::<_, i64>(0),
            )?,
            0
        );
        let approval = ledger.approve_director_clearance(&draft, director, preview.as_bytes())?;
        let wrong_source =
            ledger.begin_director_execution(&receive, target, 102, "a51-dst00001", None)?;
        ledger.acknowledge(wrong_source)?;
        assert!(
            ledger
                .issue_director_clearance(duplicate, wrong_source)?
                .is_none()
        );
        let receiver =
            ledger.begin_director_execution(&receive, target, 103, "a51-dst00002", None)?;
        ledger.acknowledge(receiver)?;
        let request = ledger.request_release(first, receiver)?;
        assert!(
            ledger
                .take_release_with_policy(request, receiver, POLICY + 1)?
                .is_none()
        );
        let (_, payload) = ledger.issue_director_clearance(first, receiver)?.unwrap();
        assert_eq!(payload, b"explicit payload");
        ledger.acknowledge_release(request, receiver)?;
        assert_eq!(
            ledger.approve_director_clearance(&draft, director, preview.as_bytes())?,
            approval
        );
        let replay =
            ledger.begin_director_execution(&receive, target, 104, "a51-dst00003", None)?;
        ledger.acknowledge(replay)?;
        assert!(ledger.issue_director_clearance(first, replay)?.is_none());

        draft.expires_at = now - 1;
        assert!(render(&ledger.0, &draft, director).is_err());
        let digest = ledger.artifact(first)?.digest;
        ledger.0.execute(
            "INSERT INTO release_approvals (source_assignment, source_digest, recipient_assignment, payload, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![produce.assignment(), digest, receive.assignment(), b"expired", now - 1],
        )?;
        let expired = ledger.0.last_insert_rowid();
        ledger.0.execute(
            "INSERT INTO director_release_reviews VALUES (?1, ?2, 'expired', ?3, ?4)",
            params![expired, first, POLICY, [3_u8; 32]],
        )?;
        assert!(ledger.issue_director_clearance(first, replay)?.is_none());
        assert!(
            ledger
                .0
                .execute(
                    "UPDATE release_approvals SET expires_at = unixepoch() + 60 WHERE id = ?1",
                    [expired]
                )
                .is_err()
        );

        draft.source_execution = duplicate;
        draft.expires_at = now + 60;
        let (previous, _, _) = render(&ledger.0, &draft, director)?;
        ledger.approve_director_clearance(&draft, director, previous.as_bytes())?;
        let origin =
            ledger.begin_director_execution(&receive, target, 105, "a51-dst00004", None)?;
        let intent = area51::agent::InformationRequest {
            necessity: "Clarify the protocol range".into(),
            minimum_answer: "Minimum and maximum".into(),
        };
        assert!(
            ledger
                .record_information_request(origin, &intent)?
                .is_none()
        );
        ledger.acknowledge(origin)?;
        let info = ledger.record_information_request(origin, &intent)?.unwrap();
        assert!(
            ledger
                .record_information_request(origin, &intent)?
                .is_none()
        );
        draft.information_request = Some(info);
        assert!(render(&ledger.0, &draft, director).is_err());
        ledger.finish_director_execution(origin, &receive, Some(b"partial fixture"), None)?;
        assert!(
            ledger
                .record_information_request(origin, &intent)?
                .is_none()
        );
        let target_run =
            ledger.begin_director_execution(&receive, target, 106, "a51-dst00005", None)?;
        ledger.acknowledge(target_run)?;
        assert!(
            ledger
                .issue_director_clearance(duplicate, target_run)?
                .is_none()
        );
        let (bound, _, _) = render(&ledger.0, &draft, director)?;
        assert!(
            ledger
                .approve_director_clearance(&draft, director, previous.as_bytes())
                .is_err()
        );
        ledger.approve_director_clearance(&draft, director, bound.as_bytes())?;
        assert_eq!(
            ledger
                .issue_director_clearance(duplicate, target_run)?
                .unwrap()
                .1,
            b"explicit payload"
        );
        Ok(())
    }

    #[test]
    fn expired_clearance_receipt_preserves_the_attempt_and_prevents_replay() -> Result<()> {
        use std::time::{Duration, Instant};

        let temporary = tempfile::tempdir()?;
        let (mut ledger, produce, receive) = clearance_fixture(&temporary.path().join("ledger"))?;
        let source =
            ledger.begin_director_execution(&produce, SOURCE, 100, "a51-acksrc01", None)?;
        ledger.acknowledge(source)?;
        ledger.finish_director_execution(source, &produce, Some(b"synthetic artifact"), None)?;
        let recipient =
            ledger.begin_director_execution(&receive, TARGET, 101, "a51-ackdst01", None)?;
        ledger.acknowledge(recipient)?;
        let draft = Draft {
            source_execution: source,
            recipient_assignment: receive.assignment(),
            payload: "exact synthetic release".into(),
            purpose: "synthetic receipt expiry".into(),
            expires_at: ledger
                .0
                .query_row("SELECT unixepoch() + 3", [], |row| row.get(0))?,
            information_request: None,
        };
        let director = [1; 16];
        let (preview, _, _) = render(&ledger.0, &draft, director)?;
        let approval = ledger.approve_director_clearance(&draft, director, preview.as_bytes())?;
        let (request, payload) = ledger.issue_director_clearance(source, recipient)?.unwrap();
        assert_eq!(payload, draft.payload.as_bytes());

        let start = Instant::now();
        while !super::super::assignment::deadline_passed(&ledger.0, Some(draft.expires_at))? {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(ledger.acknowledge_release(request, recipient).is_err());
        assert_eq!(
            ledger.0.query_row(
                "SELECT approval, attempted_at IS NOT NULL, acknowledged_at IS NULL
                 FROM release_requests WHERE id = ?1",
                [request],
                |row| Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, bool>(2)?
                ))
            )?,
            (approval, true, true)
        );
        assert!(ledger.take_release(request, recipient)?.is_none());
        let terminal =
            ledger.begin_director_execution(&receive, TARGET, 102, "a51-ackend01", None)?;
        ledger.acknowledge(terminal)?;
        ledger.finish_director_execution(terminal, &receive, None, None)?;
        assert!(ledger.request_release(source, terminal).is_err());
        Ok(())
    }

    #[test]
    fn reserved_clearance_cannot_be_replayed_after_reopening_without_acknowledgement() -> Result<()>
    {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("ledger");
        let (mut ledger, produce, receive) = clearance_fixture(&directory)?;
        let control = TaskCapsule::new(702, receive.grant(), "independent positive control")?;
        ledger.approve_director_assignment(
            &control,
            TARGET,
            &[3; 32],
            crate::ledger::AssignmentGrants::default(),
        )?;
        let source =
            ledger.begin_director_execution(&produce, SOURCE, 100, "a51-src00001", None)?;
        ledger.acknowledge(source)?;
        ledger.finish_director_execution(source, &produce, Some(b"published evidence"), None)?;

        let now: i64 = ledger
            .0
            .query_row("SELECT unixepoch()", [], |row| row.get(0))?;
        let mut approve = |capsule: &TaskCapsule, payload: &str| -> Result<i64> {
            let draft = Draft {
                source_execution: source,
                recipient_assignment: capsule.assignment(),
                payload: payload.into(),
                purpose: "reviewed synthetic contract".into(),
                expires_at: now + 300,
                information_request: None,
            };
            let (preview, _, _) = render(&ledger.0, &draft, [1; 16])?;
            ledger.approve_director_clearance(&draft, [1; 16], preview.as_bytes())
        };
        let approval = approve(&receive, "unacknowledged payload")?;
        let control_approval = approve(&control, "independent payload")?;
        let receiver =
            ledger.begin_director_execution(&receive, TARGET, 101, "a51-dst00001", None)?;
        ledger.acknowledge(receiver)?;
        let (request, payload) = ledger.issue_director_clearance(source, receiver)?.unwrap();
        assert_eq!(payload, b"unacknowledged payload");

        let receipt = |ledger: &Ledger, execution| -> Result<ReleaseReceipt> {
            Ok(ledger.0.query_row(
                "SELECT id, source_execution, approval, attempted_at, acknowledged_at
                 FROM release_requests WHERE recipient_execution = ?1",
                [execution],
                |row| {
                    Ok(ReleaseReceipt {
                        request: row.get(0)?,
                        source: row.get(1)?,
                        approval: row.get(2)?,
                        attempted: row.get(3)?,
                        acknowledged: row.get(4)?,
                    })
                },
            )?)
        };
        let original = receipt(&ledger, receiver)?;
        assert_eq!(
            (original.request, original.source, original.approval),
            (request, source, Some(approval))
        );
        assert!(original.attempted.is_some());
        assert_eq!(original.acknowledged, None);
        drop(ledger);

        let mut ledger = Ledger::open_for_launch(&directory)?;
        assert_eq!(receipt(&ledger, receiver)?, original);
        assert!(ledger.take_release(request, receiver)?.is_none());
        let fresh = ledger.begin_director_execution(&receive, TARGET, 102, "a51-dst00002", None)?;
        ledger.acknowledge(fresh)?;
        assert!(ledger.issue_director_clearance(source, fresh)?.is_none());
        assert!(ledger.acknowledge_release(request, fresh).is_err());
        let rejected = receipt(&ledger, fresh)?;
        assert_eq!(
            (
                rejected.source,
                rejected.approval,
                rejected.attempted,
                rejected.acknowledged
            ),
            (source, None, None, None)
        );
        assert!(ledger.acknowledge_release(rejected.request, fresh).is_err());

        let positive =
            ledger.begin_director_execution(&control, TARGET, 103, "a51-dst00003", None)?;
        ledger.acknowledge(positive)?;
        let (control_request, payload) =
            ledger.issue_director_clearance(source, positive)?.unwrap();
        assert_eq!(payload, b"independent payload");
        ledger.acknowledge_release(control_request, positive)?;
        let confirmed = receipt(&ledger, positive)?;
        assert_eq!(
            (confirmed.request, confirmed.source, confirmed.approval),
            (control_request, source, Some(control_approval))
        );
        assert!(confirmed.attempted.is_some() && confirmed.acknowledged.is_some());
        ledger.revoke_execution_tree(source)?;
        assert!(ledger.acknowledge_release(request, receiver).is_err());
        assert_eq!(receipt(&ledger, receiver)?, original);
        drop(ledger);

        let ledger = Ledger::open_read_only(&directory)?;
        assert_eq!(receipt(&ledger, receiver)?, original);
        assert_eq!(receipt(&ledger, fresh)?, rejected);
        assert_eq!(receipt(&ledger, positive)?, confirmed);
        assert_eq!(ledger.0.query_row(
            "SELECT count(*), count(attempted_at), count(acknowledged_at) FROM release_requests",
            [], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
        )?, (3, 2, 1));
        assert_eq!(
            ledger
                .0
                .query_row("SELECT count(*) FROM director_release_denials", [], |row| {
                    row.get::<_, i64>(0)
                },)?,
            1
        );
        assert_eq!(
            ledger.0.query_row(
                "SELECT recipient, requested_source FROM director_release_denials",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )?,
            (fresh, source)
        );
        Ok(())
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ReleaseReceipt {
        request: i64,
        source: i64,
        approval: Option<i64>,
        attempted: Option<i64>,
        acknowledged: Option<i64>,
    }
}
