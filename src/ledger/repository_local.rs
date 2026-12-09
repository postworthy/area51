//! Exact local model disclosure receipts for shared Native repository runs.
use rusqlite::{TransactionBehavior, params};

use super::{
    ApprovedRepositoryAssignment, Ledger,
    assignment::{deadline_passed, load_execution},
    repository_artifact::{exact_source_receipts, repository_run_binding},
    repository_evidence::LocalEvidence,
    repository_implementation::{self, ImplementationSpec},
};
use crate::Result;

pub(crate) struct LocalImplementation<'a> {
    pub(crate) director: [u8; 16],
    pub(crate) spec: &'a ImplementationSpec,
    pub(crate) expires_at: i64,
}

enum LocalInput<'a> {
    Observation,
    Implementation(LocalImplementation<'a>),
    Evidence(LocalEvidence<'a>),
}

impl Ledger {
    pub(crate) fn preflight_local_repository_review(&self, review: &[u8; 32]) -> Result<()> {
        if self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_local_disclosures WHERE review_digest=?1)",
            [review],
            |row| row.get::<_, bool>(0),
        )? {
            return Err("local repository inference review was already used".into());
        }
        Ok(())
    }

    pub(crate) fn reserve_local_repository_disclosure(
        &mut self,
        approved: &ApprovedRepositoryAssignment,
        execution: i64,
        review: &[u8; 32],
        phase: u8,
        prompt: &[u8; 32],
    ) -> Result<()> {
        self.reserve_local_disclosure(
            approved,
            execution,
            review,
            phase,
            prompt,
            LocalInput::Observation,
        )
    }

    pub(crate) fn reserve_local_implementation(
        &mut self,
        approved: &ApprovedRepositoryAssignment,
        execution: i64,
        review: &[u8; 32],
        prompt: &[u8; 32],
        implementation: LocalImplementation<'_>,
    ) -> Result<()> {
        self.reserve_local_disclosure(
            approved,
            execution,
            review,
            1,
            prompt,
            LocalInput::Implementation(implementation),
        )
    }

    pub(crate) fn reserve_local_evidence(
        &mut self,
        approved: &ApprovedRepositoryAssignment,
        execution: i64,
        review: &[u8; 32],
        prompt: &[u8; 32],
        evidence: LocalEvidence<'_>,
    ) -> Result<()> {
        self.reserve_local_disclosure(
            approved,
            execution,
            review,
            1,
            prompt,
            LocalInput::Evidence(evidence),
        )
    }

    fn reserve_local_disclosure(
        &mut self,
        approved: &ApprovedRepositoryAssignment,
        execution: i64,
        review: &[u8; 32],
        phase: u8,
        prompt: &[u8; 32],
        input: LocalInput<'_>,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let run = load_execution(&tx, execution)?;
        let (capsule, scope) = repository_run_binding(&tx, execution, run.assignment)?;
        let exact_review: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_assignment_approvals
                           WHERE assignment=?1 AND review_digest=?2)",
            params![run.assignment, approved.review_digest],
            |row| row.get(0),
        )?;
        if capsule != approved.capsule
            || scope != approved.scope
            || !exact_review
            || !run.acknowledged
            || run.stop_requested
            || run.outcome.is_some()
            || deadline_passed(&tx, run.effective_expires_at)?
            || !exact_source_receipts(&tx, execution, &capsule, &scope)?
        {
            return Err(
                "local repository disclosure requires the exact active acknowledged run".into(),
            );
        }
        match input {
            LocalInput::Implementation(local) => {
                if capsule.opaque_input().is_some()
                    || approved.initial_oci.is_some()
                    || local.expires_at > local.spec.expires_at
                    || run
                        .effective_expires_at
                        .is_some_and(|expiry| local.expires_at > expiry)
                    || deadline_passed(&tx, Some(local.expires_at))?
                    || implementation_repository_current(&tx, local.director, approved, local.spec)
                        .is_err()
                {
                    return Err(
                        "local Implementation requires its exact current spec-only release".into(),
                    );
                }
                repository_implementation::require_execution(&tx, local.spec, execution)?;
                tx.execute(
                    "INSERT INTO repository_local_implementation
                (execution,recipient_review,release_review,expires_at) VALUES(?1,?2,?3,?4)",
                    params![execution, review, local.spec.review, local.expires_at],
                )?;
            }
            LocalInput::Evidence(local) => {
                if capsule.opaque_input().is_some()
                    || capsule.patch_grant().is_some()
                    || run
                        .effective_expires_at
                        .is_some_and(|expiry| local.expires_at > expiry)
                    || repository_implementation::current(&tx, local.director, approved)?.is_some()
                {
                    return Err(
                        "local evidence requires an ordinary same-Cell replacement Assignment"
                            .into(),
                    );
                }
                local.require_current(&tx, &scope)?;
                tx.execute(
                    "INSERT INTO repository_evidence_runs
                (execution,recipient_review,selectors,projection_digest,expires_at)
                VALUES(?1,?2,?3,?4,?5)",
                    params![
                        execution,
                        review,
                        serde_json::to_vec(local.selectors)?,
                        local.projection,
                        local.expires_at
                    ],
                )?;
            }
            LocalInput::Observation => {
                let input = capsule
                    .opaque_input()
                    .ok_or("local analysis requires opaque input")?;
                let opaque: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM repository_opaque_disclosures WHERE execution=?1
                    AND (program,cell,name,digest,bytes)=(?2,?3,?4,?5,?6)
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
                if !opaque {
                    return Err("local analysis requires exact opaque input acknowledgement".into());
                }
            }
        }
        if phase == 2
            && !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM repository_local_disclosures
                 WHERE review_digest=?1 AND phase=1 AND execution=?2 AND input_tokens IS NOT NULL)",
                params![review, execution],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err("local repository disclosure has no completed first turn".into());
        }
        tx.execute(
            "INSERT INTO repository_local_disclosures
                   (review_digest,phase,execution,prompt_digest) VALUES(?1,?2,?3,?4)",
            params![review, phase, execution, prompt],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn seal_local_evidence(
        &mut self,
        approved: &ApprovedRepositoryAssignment,
        execution: i64,
        review: &[u8; 32],
        local: LocalEvidence<'_>,
        result: &[u8; 32],
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let run = load_execution(&tx, execution)?;
        local.require_current(&tx, &approved.scope)?;
        if run.assignment != approved.capsule.assignment() || run.stop_requested || run.outcome.is_some()
            || deadline_passed(&tx,run.effective_expires_at)?
            || tx.execute("UPDATE repository_evidence_runs SET output_digest=?5
                WHERE execution=?1 AND recipient_review=?2 AND projection_digest=?3
                  AND expires_at=?4 AND expires_at>unixepoch() AND output_digest IS NULL
                  AND EXISTS(SELECT 1 FROM repository_local_disclosures
                    WHERE execution=?1 AND review_digest=?2 AND phase=1 AND input_tokens IS NOT NULL)",
                params![execution,review,local.projection,local.expires_at,result])?!=1
        {
            return Err("no current confirmed local evidence receipt".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn seal_local_implementation(
        &mut self,
        approved: &ApprovedRepositoryAssignment,
        execution: i64,
        review: &[u8; 32],
        local: LocalImplementation<'_>,
        result: &[u8; 32],
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        implementation_repository_current(&tx, local.director, approved, local.spec)?;
        repository_implementation::require_execution(&tx, local.spec, execution)?;
        let run = load_execution(&tx, execution)?;
        if run.stop_requested || run.outcome.is_some()
            || deadline_passed(&tx, run.effective_expires_at)?
            || tx.execute(
               "UPDATE repository_local_implementation SET result_digest=?5
                WHERE execution=?1 AND recipient_review=?2 AND release_review=?3
                AND expires_at=?4 AND expires_at>unixepoch() AND result_digest IS NULL
                AND EXISTS(SELECT 1 FROM repository_local_disclosures
                    WHERE execution=?1 AND review_digest=?2 AND phase=1 AND input_tokens IS NOT NULL)",
               params![execution,review,local.spec.review,local.expires_at,result],
            )? != 1
        {
            return Err("no current confirmed local Implementation receipt".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn confirm_local_repository_disclosure(
        &self,
        execution: i64,
        review: &[u8; 32],
        phase: u8,
        input: u64,
        output: u64,
    ) -> Result<()> {
        if input
            .checked_add(output)
            .is_none_or(|sum| sum > crate::local_research_model::TOKEN_BUDGET)
        {
            return Err("local inference exceeded its reviewed per-turn budget".into());
        }
        if self.0.execute(
            "UPDATE repository_local_disclosures SET input_tokens=?4,output_tokens=?5
                   WHERE review_digest=?1 AND phase=?2 AND execution=?3 AND input_tokens IS NULL",
            params![
                review,
                phase,
                execution,
                i64::try_from(input)?,
                i64::try_from(output)?
            ],
        )? != 1
        {
            return Err("no unconfirmed exact local repository disclosure".into());
        }
        Ok(())
    }
}

fn implementation_repository_current(
    connection: &rusqlite::Connection,
    director: [u8; 16],
    target: &ApprovedRepositoryAssignment,
    spec: &ImplementationSpec,
) -> Result<()> {
    if spec.hosted
        || repository_implementation::current(connection, director, target)?.as_ref() != Some(spec)
    {
        return Err("local Implementation spec release changed".into());
    }
    Ok(())
}
