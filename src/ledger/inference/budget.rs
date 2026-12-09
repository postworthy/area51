//! Append-only token extension requests and decisions, bound to inference receipts.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::{InferenceJournal, Ledger, usage};
use crate::{
    Result,
    budget_policy::{BudgetMode, MANUAL_WAIT_SECONDS, MAX_EXTENSION_TOKENS, valid_justification},
    responses::SubscriptionApproval,
};

pub(in crate::ledger) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_budget_requests (
    id INTEGER PRIMARY KEY REFERENCES inference_completions(request),
    execution INTEGER NOT NULL REFERENCES inference_bindings(execution),
    previous_tokens INTEGER NOT NULL CHECK(previous_tokens > 0),
    requested_tokens INTEGER NOT NULL CHECK(requested_tokens > previous_tokens),
    mode TEXT NOT NULL CHECK(mode IN ('manual','auto-double','auto-range')),
    justification TEXT NOT NULL CHECK(length(CAST(justification AS BLOB)) BETWEEN 1 AND 512),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS repository_budget_execution ON repository_budget_requests(execution);
CREATE TABLE IF NOT EXISTS repository_budget_decisions (
    request INTEGER PRIMARY KEY REFERENCES repository_budget_requests(id),
    approved_tokens INTEGER CHECK(approved_tokens > 0),
    decided_at INTEGER NOT NULL DEFAULT(unixepoch())
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_budget_request_no_update BEFORE UPDATE ON repository_budget_requests
    BEGIN SELECT RAISE(ABORT,'immutable budget request'); END;
CREATE TRIGGER IF NOT EXISTS repository_budget_request_no_delete BEFORE DELETE ON repository_budget_requests
    BEGIN SELECT RAISE(ABORT,'immutable budget request'); END;
CREATE TRIGGER IF NOT EXISTS repository_budget_decision_no_update BEFORE UPDATE ON repository_budget_decisions
    BEGIN SELECT RAISE(ABORT,'immutable budget decision'); END;
CREATE TRIGGER IF NOT EXISTS repository_budget_decision_no_delete BEFORE DELETE ON repository_budget_decisions
    BEGIN SELECT RAISE(ABORT,'immutable budget decision'); END;
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BudgetDecision {
    Approved(u64),
    Denied,
    Waiting,
    Expired,
}

pub(super) fn effective(
    connection: &Connection,
    execution: i64,
    approval: &SubscriptionApproval,
) -> Result<u64> {
    let (_, initial) = approval.limits();
    let Some(policy) = approval.repository_budget() else {
        return Ok(initial);
    };
    let granted: Option<u32> = connection.query_row(
        "SELECT MAX(d.approved_tokens) FROM repository_budget_requests r
         JOIN repository_budget_decisions d ON d.request=r.id WHERE r.execution=?1",
        [execution],
        |row| row.get(0),
    )?;
    let effective = granted.map_or(initial, u64::from);
    if !(initial..=policy.max_total_tokens).contains(&effective) {
        return Err("token extension differs from the exact reviewed policy".into());
    }
    Ok(effective)
}

impl InferenceJournal {
    pub(crate) fn effective_token_limit(&self) -> Result<u64> {
        effective(&self.ledger.0, self.execution, &self.approval)
    }

    pub(crate) fn request_budget(
        &self,
        receipt: i64,
        proposed: u64,
        reason: &str,
    ) -> Result<BudgetDecision> {
        let bound = self
            .repository
            .as_ref()
            .ok_or("token extensions require repository inference")?;
        let policy = self
            .approval
            .repository_budget()
            .ok_or("token extensions were not approved for this Assignment")?;
        if !valid_justification(reason) || proposed > MAX_EXTENSION_TOKENS {
            return Err("invalid token extension request".into());
        }
        let lease = bound.authority_lease(&self.approval)?;
        let tx = Transaction::new_unchecked(&self.ledger.0, TransactionBehavior::Immediate)?;
        bound.require_current(&tx, self.execution, &self.approval)?;
        let (latest, count): (Option<i64>, u32) = tx.query_row(
            "SELECT (SELECT q.id FROM inference_requests q JOIN inference_completions c ON c.request=q.id
             LEFT JOIN repository_inference_cutover_dispatches dispatch ON dispatch.receipt=q.id
             WHERE q.execution=?1 AND COALESCE(dispatch.execution,q.execution)=?2
             AND NOT EXISTS(SELECT 1 FROM inference_requests newer WHERE newer.execution=q.execution AND newer.id>q.id)),
             (SELECT COUNT(*) FROM repository_budget_requests WHERE execution=?1)",
            params![self.execution,self.dispatch_execution()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let used = usage(&tx, self.execution)?;
        let current = effective(&tx, self.execution, &self.approval)?;
        if latest != Some(receipt)
            || used.unconfirmed_requests != 0
            || used.input.saturating_add(used.output) > current
        {
            return Err("token extension requires the latest confirmed, in-budget request".into());
        }
        if count >= policy.max_requests
            || proposed <= current
            || used.completed_requests >= self.approval.limits().0
        {
            return Ok(BudgetDecision::Denied);
        }
        let inserted = tx.execute(
            "INSERT INTO repository_budget_requests VALUES(?1,?2,?3,?4,?5,?6,unixepoch()+?7) ON CONFLICT DO NOTHING",
            params![receipt,self.execution,i64::try_from(current)?,i64::try_from(proposed)?,policy.mode.label(),reason,i64::try_from(MANUAL_WAIT_SECONDS)?],
        )?;
        if inserted != 1 {
            return Err("token extension request was already recorded".into());
        }
        let decision = if proposed > policy.ceiling_for(current) {
            insert_decision(&tx, receipt, None)?;
            BudgetDecision::Denied
        } else if policy.mode == BudgetMode::Manual {
            BudgetDecision::Waiting
        } else {
            insert_decision(&tx, receipt, Some(proposed))?;
            BudgetDecision::Approved(proposed)
        };
        lease.require_current()?;
        tx.commit()?;
        Ok(decision)
    }

    pub(crate) fn budget_decision(&self, receipt: i64) -> Result<BudgetDecision> {
        self.require_current()?;
        let row = self.ledger.0.query_row(
            "SELECT d.request,d.approved_tokens,r.expires_at > unixepoch()
             FROM repository_budget_requests r LEFT JOIN repository_budget_decisions d ON d.request=r.id
             LEFT JOIN repository_inference_cutover_dispatches dispatch ON dispatch.receipt=r.id
             WHERE r.id=?1 AND r.execution=?2 AND COALESCE(dispatch.execution,r.execution)=?3",
            params![receipt,self.execution,self.dispatch_execution()],
            |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<u32>>(1)?, row.get::<_, bool>(2)?)),
        )?;
        Ok(match row {
            (Some(_), Some(tokens), _) => BudgetDecision::Approved(u64::from(tokens)),
            (Some(_), None, _) => BudgetDecision::Denied,
            (None, _, false) => BudgetDecision::Expired,
            _ => BudgetDecision::Waiting,
        })
    }
}

fn insert_decision(tx: &Transaction<'_>, request: i64, tokens: Option<u64>) -> Result<()> {
    let inserted = tx.execute(
        "INSERT INTO repository_budget_decisions(request,approved_tokens) VALUES(?1,?2) ON CONFLICT DO NOTHING",
        params![request,tokens.map(i64::try_from).transpose()?],
    )?;
    if inserted != 1 {
        return Err("token extension decision already exists".into());
    }
    Ok(())
}

impl Ledger {
    pub(crate) fn review_budget_requests(&self) -> Result<()> {
        let mut query = self.0.prepare(
            "SELECT r.id,run.execution,r.previous_tokens,r.requested_tokens,r.mode,r.justification,
                    CASE WHEN d.approved_tokens IS NOT NULL THEN 'approved' WHEN d.request IS NOT NULL THEN 'denied'
                         WHEN r.expires_at <= unixepoch() OR run.outcome IS NOT NULL THEN 'expired' ELSE 'pending' END,
                    d.approved_tokens
             FROM repository_budget_requests r
             LEFT JOIN repository_inference_cutover_dispatches dispatch ON dispatch.receipt=r.id
             JOIN director_execution_runs run ON run.execution=COALESCE(dispatch.execution,r.execution)
             LEFT JOIN repository_budget_decisions d ON d.request=r.id ORDER BY r.id"
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let report = serde_json::json!({
                "request":row.get::<_,i64>(0)?,"execution":row.get::<_,i64>(1)?,
                "previous_total":row.get::<_,u32>(2)?,"requested_total":row.get::<_,u32>(3)?,
                "mode":row.get::<_,String>(4)?,"justification":row.get::<_,String>(5)?,
                "status":row.get::<_,String>(6)?,"approved_total":row.get::<_,Option<u32>>(7)?
            });
            println!(
                "{}",
                crate::director_checkout::escape_json_for_terminal(&report.to_string())
            );
        }
        Ok(())
    }

    pub(crate) fn decide_budget_request(&self, request: i64, tokens: Option<u64>) -> Result<()> {
        self.decide_budget_for(None, request, tokens)
    }

    pub(crate) fn decide_operator_budget_request(
        &self,
        execution: i64,
        assignment: u32,
        request: i64,
        total: u64,
    ) -> Result<()> {
        self.decide_budget_for(Some((execution, assignment)), request, Some(total))
    }

    pub(crate) fn operator_pending_budget(
        &self,
        execution: i64,
        assignment: u32,
    ) -> Result<Option<serde_json::Value>> {
        Ok(self.0.query_row(
            "SELECT r.id,r.previous_tokens,r.requested_tokens,r.justification,r.expires_at
             FROM repository_budget_requests r
             LEFT JOIN repository_inference_cutover_dispatches dispatch ON dispatch.receipt=r.id
             JOIN director_execution_runs run ON run.execution=COALESCE(dispatch.execution,r.execution)
             JOIN executions e ON e.id=run.execution
             WHERE run.execution=?1 AND e.assignment=?2 AND r.mode='manual' AND r.expires_at>unixepoch()
               AND run.outcome IS NULL AND NOT EXISTS(SELECT 1 FROM execution_revocations v WHERE v.execution IN (r.execution,run.execution))
               AND NOT EXISTS(SELECT 1 FROM repository_budget_decisions d WHERE d.request=r.id)
             ORDER BY r.id DESC LIMIT 1", params![execution,assignment],
            |row| Ok(serde_json::json!({"request":row.get::<_,i64>(0)?,"previous_total":row.get::<_,u32>(1)?,
                "requested_total":row.get::<_,u32>(2)?,"justification":row.get::<_,String>(3)?,
                "expires_at":row.get::<_,i64>(4)?})),
        ).optional()?)
    }

    fn decide_budget_for(
        &self,
        scope: Option<(i64, u32)>,
        request: i64,
        tokens: Option<u64>,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let (scope_execution, scope_assignment) = scope.unzip();
        let (execution, dispatch, previous, requested) = tx.query_row(
            "SELECT r.execution,run.execution,r.previous_tokens,r.requested_tokens
             FROM repository_budget_requests r
             LEFT JOIN repository_inference_cutover_dispatches dispatch ON dispatch.receipt=r.id
             JOIN director_execution_runs run ON run.execution=COALESCE(dispatch.execution,r.execution)
             JOIN executions e ON e.id=run.execution
             WHERE r.id=?1 AND r.mode='manual' AND r.expires_at > unixepoch() AND run.outcome IS NULL
               AND (?2 IS NULL OR (run.execution=?2 AND e.assignment=?3))
               AND NOT EXISTS(SELECT 1 FROM inference_requests newer WHERE newer.execution=r.execution AND newer.id>r.id)
               AND NOT EXISTS(SELECT 1 FROM execution_revocations v WHERE v.execution IN (r.execution,run.execution))
               AND NOT EXISTS(SELECT 1 FROM repository_budget_decisions d WHERE d.request=r.id)", params![request,scope_execution,scope_assignment],
            |row| Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?,row.get::<_,u32>(2)?,row.get::<_,u32>(3)?)),
        ).optional()?.ok_or("no current pending manual token extension with that request ID")?;
        if super::repository::cutover_inference_origin(&tx, dispatch)?.unwrap_or(dispatch)
            != execution
        {
            return Err("token extension no longer belongs to its original budget".into());
        }
        crate::ledger::assignment::require_execution_deadline(&tx, dispatch)?;
        if tokens.is_some_and(|total| total <= u64::from(previous) || total > u64::from(requested))
        {
            return Err("approved token total must exceed the prior total and not exceed the requested total".into());
        }
        insert_decision(&tx, request, tokens)?;
        tx.commit()?;
        Ok(())
    }
}
