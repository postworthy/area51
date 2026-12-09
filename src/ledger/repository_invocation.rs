//! Director-only evidence, separate from repository artifacts and Clearance.
use area51::{
    repository_capsule::RepositoryCapsule,
    research_observation::{ProbeOutcome, decode_invocation_outcome, encode_invocation_outcome},
};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::{
    Ledger,
    assignment::{Outcome, deadline_passed, load_execution, record_expiration, record_publication},
    repository::require_director,
    repository_artifact::{exact_source_receipts, finish_run, repository_run_binding},
};
use crate::Result;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_invocation_results (
    execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    probe_digest BLOB NOT NULL CHECK(length(probe_digest)=32),
    body_digest BLOB NOT NULL CHECK(length(body_digest)=32),
    body BLOB NOT NULL CHECK(length(body) BETWEEN 2 AND 8198)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repo_invocation_fixed BEFORE UPDATE ON repository_invocation_results
BEGIN SELECT RAISE(ABORT,'invocation evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repo_invocation_retained BEFORE DELETE ON repository_invocation_results
BEGIN SELECT RAISE(ABORT,'invocation evidence is retained'); END;";

impl Ledger {
    pub(crate) fn settle_repository_invocation(
        &mut self,
        director: [u8; 16],
        execution: i64,
        approved: &RepositoryCapsule,
        result: Option<&ProbeOutcome>,
        currency: impl Fn() -> bool,
    ) -> Result<Outcome> {
        let mut tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_director(&tx, director)?;
        let run = load_execution(&tx, execution)?;
        let (capsule, scope) = repository_run_binding(&tx, execution, run.assignment)?;
        let input = capsule.opaque_input().ok_or("no invocation input")?;
        let probe = input.invocation().ok_or("no exact invocation grant")?;
        if &capsule != approved || run.outcome.is_some() {
            return Err("invocation does not match the pending execution".into());
        }
        let opaque_ack: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_opaque_disclosures
               WHERE execution=?1 AND (program,cell,name,digest,bytes)=(?2,?3,?4,?5,?6)
               AND acknowledged_at IS NOT NULL)",
            params![
                execution,
                scope.program,
                scope.cell,
                input.name().as_str(),
                input.sha256(),
                input.bytes() as i64
            ],
            |row| row.get(0),
        )?;
        let terminal = if run.stop_requested {
            Outcome::Stopped
        } else if deadline_passed(&tx, run.effective_expires_at)? {
            Outcome::Expired
        } else if let Some(result) = result
            && opaque_ack
            && run.acknowledged
            && exact_source_receipts(&tx, execution, &capsule, &scope)?
            && currency()
        {
            let body = encode_invocation_outcome(result)?;
            let digest: [u8; 32] = Sha256::digest(&body).into();
            let write = tx.savepoint()?;
            write.execute(
                "INSERT INTO repository_invocation_results VALUES(?1,?2,?3,?4)",
                params![execution, probe.invocation_digest()?, digest, body],
            )?;
            if !currency() {
                write.finish()?;
                Outcome::Failed
            } else if record_publication(&write, execution, Outcome::Completed)? {
                write.commit()?;
                Outcome::Completed
            } else if deadline_passed(&write, run.effective_expires_at)? {
                write.finish()?;
                Outcome::Expired
            } else {
                return Err("invocation could not record exact terminal state".into());
            }
        } else {
            Outcome::Failed
        };
        if terminal == Outcome::Expired {
            record_expiration(&tx, execution)?;
        } else if terminal != Outcome::Completed && !finish_run(&tx, execution, terminal)? {
            return Err("invocation could not record its terminal outcome".into());
        }
        tx.commit()?;
        Ok(terminal)
    }

    pub(crate) fn repository_invocation_result(
        &self,
        director: [u8; 16],
        execution: i64,
    ) -> Result<ProbeOutcome> {
        Ok(read_invocation(&self.0, director, execution)?.0)
    }
}

pub(super) fn read_invocation(
    connection: &rusqlite::Connection,
    director: [u8; 16],
    execution: i64,
) -> Result<(ProbeOutcome, [u8; 32])> {
    require_director(connection, director)?;
    let run = load_execution(connection, execution)?;
    let (capsule, scope) = repository_run_binding(connection, execution, run.assignment)?;
    let probe = capsule
        .opaque_input()
        .and_then(|input| input.invocation())
        .ok_or("execution is not a reviewed invocation")?;
    let (probe_digest, digest, body): ([u8; 32], [u8; 32], Vec<u8>) = connection
        .query_row(
            "SELECT probe_digest,body_digest,body FROM repository_invocation_results
                   WHERE execution=?1 AND length(body) BETWEEN 2 AND 8198",
            [execution],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or("no committed Director-only invocation result")?;
    if run.outcome.as_deref() != Some("completed")
        || run.stop_requested
        || !run.acknowledged
        || !exact_source_receipts(connection, execution, &capsule, &scope)?
        || probe.invocation_digest()? != probe_digest
        || <[u8; 32]>::from(Sha256::digest(&body)) != digest
    {
        return Err("invocation result does not match its completed grant".into());
    }
    Ok((decode_invocation_outcome(&body)?, digest))
}
