//! Director-owned scheduling for one-use reviewed repository inference.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    Ledger, RepositoryCapsule, SubscriptionApproval, require_assignment,
    unused_inference_approval_id,
};
use crate::{
    Result,
    ledger::{DIRECTOR_APPLICATION_ID, pragma, require_catalog_origin},
};

pub(in crate::ledger) const QUEUE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_inference_queue_recipients (
    approval INTEGER PRIMARY KEY REFERENCES inference_approvals(id),
    director BLOB NOT NULL CHECK(length(director)=16),
    assignment INTEGER NOT NULL REFERENCES approvals(assignment),
    account_key BLOB NOT NULL CHECK(length(account_key)=32)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_inference_queue_recipient_fixed
    BEFORE UPDATE ON repository_inference_queue_recipients
    BEGIN SELECT RAISE(ABORT,'queue recipient is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_inference_queue_recipient_retained
    BEFORE DELETE ON repository_inference_queue_recipients
    BEGIN SELECT RAISE(ABORT,'queue recipient is retained'); END;
CREATE TABLE IF NOT EXISTS repository_inference_queue (
    id INTEGER PRIMARY KEY,
    approval INTEGER NOT NULL UNIQUE REFERENCES inference_approvals(id),
    director BLOB NOT NULL CHECK(length(director)=16),
    assignment INTEGER NOT NULL REFERENCES approvals(assignment),
    account_key BLOB NOT NULL CHECK(length(account_key)=32),
    state TEXT NOT NULL DEFAULT 'queued'
        CHECK(state IN ('queued','dispatched','cancelled','expired','completed','failed')),
    nonce BLOB UNIQUE CHECK(length(nonce)=16),
    submitted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    dispatched_at INTEGER,
    finished_at INTEGER,
    CHECK((state IN ('queued','cancelled','expired')) = (nonce IS NULL)),
    CHECK((nonce IS NULL) = (dispatched_at IS NULL)),
    CHECK((state IN ('cancelled','expired','completed','failed')) = (finished_at IS NOT NULL))
) STRICT;
CREATE INDEX IF NOT EXISTS repository_inference_queue_order
    ON repository_inference_queue(account_key,id) WHERE state='queued';
CREATE UNIQUE INDEX IF NOT EXISTS repository_inference_queue_one_dispatch
    ON repository_inference_queue(account_key) WHERE state='dispatched';
CREATE TRIGGER IF NOT EXISTS repository_inference_queue_fixed
    BEFORE UPDATE OF approval, director, assignment, account_key, submitted_at
    ON repository_inference_queue
    BEGIN SELECT RAISE(ABORT,'queue identity is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_inference_queue_ordered
    BEFORE UPDATE ON repository_inference_queue
    WHEN NOT ((OLD.state='queued' AND NEW.state IN ('dispatched','cancelled','expired'))
      OR (OLD.state='dispatched' AND NEW.state IN ('completed','failed')
           AND NEW.nonce=OLD.nonce AND NEW.dispatched_at=OLD.dispatched_at))
    BEGIN SELECT RAISE(ABORT,'queue transition is terminal or out of order'); END;
CREATE TRIGGER IF NOT EXISTS repository_inference_queue_retained
    BEFORE DELETE ON repository_inference_queue
    BEGIN SELECT RAISE(ABORT,'queue approvals are single-use'); END;
";

pub(in crate::ledger) const AUTO_QUEUE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_inference_launch_descriptors (
    approval INTEGER PRIMARY KEY REFERENCES repository_inference_queue_recipients(approval),
    descriptor BLOB NOT NULL CHECK(length(descriptor) BETWEEN 1 AND 8192)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_inference_launch_fixed
    BEFORE UPDATE ON repository_inference_launch_descriptors
    BEGIN SELECT RAISE(ABORT,'queue launch is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_inference_launch_retained
    BEFORE DELETE ON repository_inference_launch_descriptors
    BEGIN SELECT RAISE(ABORT,'queue launch is retained'); END;
CREATE TABLE IF NOT EXISTS repository_inference_auto_jobs (
    job INTEGER PRIMARY KEY REFERENCES repository_inference_queue(id)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_inference_auto_fixed
    BEFORE UPDATE ON repository_inference_auto_jobs
    BEGIN SELECT RAISE(ABORT,'automatic dispatch consent is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_inference_auto_retained
    BEFORE DELETE ON repository_inference_auto_jobs
    BEGIN SELECT RAISE(ABORT,'automatic dispatch consent is retained'); END;
";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepositoryQueueLaunch {
    pub(crate) profiles: std::path::PathBuf,
    pub(crate) profile: String,
    pub(crate) model: String,
    pub(crate) requests: u32,
    pub(crate) tokens: u64,
    pub(crate) policy: Option<crate::budget_policy::BudgetPolicy>,
    pub(crate) timing: crate::budget_policy::RepositoryTiming,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) catalog_review: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tool_result: Option<crate::responses::RepositoryToolResultPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) implementation_release: Option<[u8; 32]>,
}

pub(crate) struct RepositoryAutomaticJob {
    pub(crate) job: i64,
    pub(crate) approval: i64,
    pub(crate) assignment: u32,
    pub(crate) launch: RepositoryQueueLaunch,
}

#[derive(Clone)]
pub(crate) struct RepositoryQueueClaim {
    job: i64,
    approval: i64,
    nonce: [u8; 16],
}

pub(crate) struct RepositoryQueueEntry {
    pub(crate) job: i64,
    pub(crate) assignment: u32,
    pub(crate) state: String,
}

fn exact_director(connection: &Connection, director: [u8; 16]) -> Result<()> {
    if pragma(connection, "application_id")? != DIRECTOR_APPLICATION_ID {
        return Err("repository queue requires Director-owned state".into());
    }
    require_catalog_origin(connection, DIRECTOR_APPLICATION_ID, Some(director))
}

impl Ledger {
    pub(crate) fn enqueue_repository_inference(
        &self,
        director: [u8; 16],
        approval: i64,
    ) -> Result<i64> {
        self.enqueue_repository_inference_mode(director, approval, false)
    }

    pub(crate) fn enqueue_repository_inference_mode(
        &self,
        director: [u8; 16],
        approval: i64,
        automatic: bool,
    ) -> Result<i64> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        exact_director(&tx, director)?;
        super::require_unrevoked_recipient(&tx, approval)?;
        let mut rows = tx.prepare(
            "INSERT INTO repository_inference_queue (approval,director,assignment,account_key)
             SELECT recipient.approval, recipient.director, recipient.assignment, recipient.account_key
             FROM repository_inference_queue_recipients recipient
             JOIN repository_assignment_approvals assignment ON assignment.assignment=recipient.assignment
             WHERE recipient.approval=?1 AND recipient.director=?2 AND assignment.director=?2
               AND (assignment.expires_at IS NULL OR assignment.expires_at>unixepoch())
               AND NOT EXISTS(SELECT 1 FROM inference_bindings WHERE approval=?1)
             ON CONFLICT(approval) DO NOTHING RETURNING id"
        )?;
        let job: Option<i64> = rows
            .query_row(params![approval, director], |row| row.get(0))
            .optional()?;
        drop(rows);
        let job =
            job.ok_or("repository recipient approval is absent, expired, already queued or used")?;
        if automatic
            && tx.execute(
                "INSERT INTO repository_inference_auto_jobs(job) SELECT ?1
                 WHERE EXISTS(SELECT 1 FROM repository_inference_launch_descriptors WHERE approval=?2)",
                params![job, approval],
            )? != 1
        {
            return Err("automatic launch requires a recipient approval with a saved launch descriptor".into());
        }
        tx.commit()?;
        Ok(job)
    }

    pub(crate) fn next_automatic_repository_job(
        &self,
        director: [u8; 16],
    ) -> Result<Option<RepositoryAutomaticJob>> {
        exact_director(&self.0, director)?;
        let next = self.0.query_row(
            "SELECT q.id,q.approval,q.assignment,launch.descriptor
             FROM repository_inference_queue q
             JOIN repository_inference_auto_jobs automatic ON automatic.job=q.id
             JOIN repository_inference_launch_descriptors launch ON launch.approval=q.approval
             JOIN repository_assignment_approvals assignment ON assignment.assignment=q.assignment
             WHERE q.director=?1 AND q.state='queued'
               AND (assignment.expires_at IS NULL OR assignment.expires_at>unixepoch())
               AND NOT EXISTS(
                 SELECT 1 FROM repository_inference_queue earlier
                 JOIN repository_assignment_approvals older ON older.assignment=earlier.assignment
                 WHERE earlier.account_key=q.account_key AND earlier.state='queued' AND earlier.id<q.id
                   AND (older.expires_at IS NULL OR older.expires_at>unixepoch()))
             ORDER BY q.id LIMIT 1",
            [director],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get::<_,Vec<u8>>(3)?)),
        ).optional()?;
        next.map(|(job, approval, assignment, bytes)| {
            Ok(RepositoryAutomaticJob {
                job,
                approval,
                assignment,
                launch: serde_json::from_slice(&bytes)?,
            })
        })
        .transpose()
    }

    /// The caller must hold the same global process lock as every managed
    /// account send. Never retry a claimed approval after loss of its runner.
    pub(crate) fn fail_abandoned_automatic_repository_claims(
        &self,
        director: [u8; 16],
    ) -> Result<()> {
        exact_director(&self.0, director)?;
        self.0.execute(
            "UPDATE repository_inference_queue SET state='failed',finished_at=unixepoch()
             WHERE director=?1 AND state='dispatched'
               AND id IN (SELECT job FROM repository_inference_auto_jobs)",
            [director],
        )?;
        Ok(())
    }

    pub(crate) fn automatic_repository_claim_pending(&self, director: [u8; 16]) -> Result<bool> {
        exact_director(&self.0, director)?;
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_inference_queue q
             JOIN repository_inference_auto_jobs automatic ON automatic.job=q.id
             WHERE q.director=?1 AND q.state='dispatched')",
            [director],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn repository_inference_queue(
        &self,
        director: [u8; 16],
    ) -> Result<Vec<RepositoryQueueEntry>> {
        exact_director(&self.0, director)?;
        let mut rows = self.0.prepare(
            "SELECT id,assignment,state FROM repository_inference_queue
             WHERE director=?1 ORDER BY id DESC LIMIT 100",
        )?;
        Ok(rows
            .query_map([director], |row| {
                Ok(RepositoryQueueEntry {
                    job: row.get(0)?,
                    assignment: row.get(1)?,
                    state: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn cancel_queued_repository_inference(
        &self,
        director: [u8; 16],
        job: i64,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        exact_director(&tx, director)?;
        if tx.execute(
            "UPDATE repository_inference_queue SET state='cancelled',finished_at=unixepoch()
             WHERE id=?1 AND director=?2 AND state='queued'",
            params![job, director],
        )? != 1
        {
            return Err("only an exact pending repository queue entry can be cancelled".into());
        }
        tx.commit()?;
        Ok(())
    }

    /// Call only while holding the credential-store dispatch lock. Claim is
    /// durable before loading a credential and is never recycled on restart.
    pub(crate) fn claim_repository_inference(
        &self,
        director: [u8; 16],
        approval: &SubscriptionApproval,
        expected_job: Option<i64>,
    ) -> Result<Option<RepositoryQueueClaim>> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        exact_director(&tx, director)?;
        let capsule = RepositoryCapsule::from_bytes(approval.capsule_bytes())?;
        require_assignment(&tx, approval, &capsule)?;
        let id = unused_inference_approval_id(&tx, approval)?;
        super::require_unrevoked_recipient(&tx, id)?;
        let key = approval.repository_queue_account_key();
        tx.execute(
            "UPDATE repository_inference_queue SET state='expired',finished_at=unixepoch()
             WHERE state='queued' AND account_key=?1
               AND EXISTS(SELECT 1 FROM repository_assignment_approvals AS assignment
                          WHERE assignment.assignment=repository_inference_queue.assignment
                            AND assignment.expires_at<=unixepoch())",
            [key],
        )?;
        let record: Option<(i64, String)> = tx
            .query_row(
                "SELECT id,state FROM repository_inference_queue
             WHERE approval=?1 AND director=?2 AND account_key=?3",
                params![id, director, key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((job, state)) = record else {
            if expected_job.is_some() {
                return Err("automatic dispatch lost the exact queued approval".into());
            }
            let busy: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM repository_inference_queue
                 WHERE account_key=?1 AND state IN ('queued','dispatched'))",
                [key],
                |row| row.get(0),
            )?;
            tx.commit()?;
            return if busy {
                Err("an earlier queued job has priority for this account".into())
            } else {
                Ok(None)
            };
        };
        if expected_job.is_some_and(|expected| expected != job) {
            return Err("automatic dispatch resolved a different queue entry".into());
        }
        if state != "queued" {
            tx.commit()?;
            return Err("repository queue approval is already dispatched or terminal".into());
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)?;
        if tx.execute(
            "UPDATE repository_inference_queue SET state='dispatched',nonce=?3,dispatched_at=unixepoch()
             WHERE id=?1 AND state='queued' AND account_key=?2
              AND id=(SELECT min(id) FROM repository_inference_queue WHERE account_key=?2 AND state='queued')
              AND NOT EXISTS(SELECT 1 FROM repository_inference_queue WHERE account_key=?2 AND state='dispatched')",
            params![job,key,nonce],
        )? != 1 {
            tx.commit()?;
            return Err("repository inference remains queued behind the earlier account job".into());
        }
        tx.commit()?;
        Ok(Some(RepositoryQueueClaim {
            job,
            approval: id,
            nonce,
        }))
    }

    pub(crate) fn finish_repository_inference_claim(
        &self,
        claim: &RepositoryQueueClaim,
        completed: bool,
    ) -> Result<()> {
        if self.0.execute(
            "UPDATE repository_inference_queue SET state=?4,finished_at=unixepoch()
             WHERE id=?1 AND approval=?2 AND nonce=?3 AND state='dispatched'",
            params![
                claim.job,
                claim.approval,
                claim.nonce,
                if completed { "completed" } else { "failed" }
            ],
        )? != 1
        {
            return Err("repository inference claim is no longer active".into());
        }
        Ok(())
    }
}

pub(super) fn require_dispatch(
    connection: &Connection,
    approval: i64,
    claim: Option<&RepositoryQueueClaim>,
) -> Result<()> {
    let row: Option<(i64, String, Option<[u8; 16]>)> = connection
        .query_row(
            "SELECT id,state,nonce FROM repository_inference_queue WHERE approval=?1",
            [approval],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    match (row, claim) {
        (None, None) => Ok(()),
        (Some((job, state, Some(nonce))), Some(claim))
            if state == "dispatched"
                && (job, approval, nonce) == (claim.job, claim.approval, claim.nonce) =>
        {
            Ok(())
        }
        _ => Err("repository inference binding requires the exact active queue claim".into()),
    }
}
