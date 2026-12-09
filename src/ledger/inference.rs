//! Director-only recipient reviews and conservative per-request usage records.

pub(super) mod budget;
mod contractor_tool;
pub(super) use contractor_tool::SCHEMA as CONTRACTOR_TOOL_RESULT_SCHEMA;
mod repository;
pub(super) use repository::{
    AUTO_QUEUE_SCHEMA, CUTOVER_DISPATCH_SCHEMA, QUEUE_SCHEMA, REPOSITORY_TOOL_REVOCATIONS_SCHEMA,
    TOOL_RESULT_DISCLOSURE_SCHEMA,
};
pub(crate) use repository::{RepositoryQueueClaim, RepositoryQueueLaunch};

pub(crate) use budget::BudgetDecision;

use area51::source_bundle::{self, NamedSourceRevision};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::{Connection, Ledger, TaskCapsule, verify_approval};
use crate::{
    Result,
    responses::{RepositoryInferenceRequest, SubscriptionApproval, Usage},
};

pub(super) const SCHEMA: &str = "
CREATE TABLE inference_approvals (
    id INTEGER PRIMARY KEY,
    manifest BLOB NOT NULL UNIQUE,
    capsule BLOB NOT NULL,
    approved_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE inference_bindings (
    execution INTEGER PRIMARY KEY REFERENCES executions(id),
    approval INTEGER NOT NULL UNIQUE REFERENCES inference_approvals(id)
) STRICT;
CREATE TABLE inference_requests (
    id INTEGER PRIMARY KEY,
    execution INTEGER NOT NULL REFERENCES inference_bindings(execution),
    request_digest BLOB NOT NULL CHECK (length(request_digest) = 32),
    reserved_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE inference_completions (
    request INTEGER PRIMARY KEY REFERENCES inference_requests(id),
    input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
    output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
    confirmed_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER inference_approval_no_update BEFORE UPDATE ON inference_approvals
    BEGIN SELECT RAISE(ABORT, 'inference approval is immutable'); END;
CREATE TRIGGER inference_approval_no_delete BEFORE DELETE ON inference_approvals
    BEGIN SELECT RAISE(ABORT, 'inference approval is immutable'); END;
CREATE TRIGGER inference_binding_no_update BEFORE UPDATE ON inference_bindings
    BEGIN SELECT RAISE(ABORT, 'inference binding is immutable'); END;
CREATE TRIGGER inference_binding_no_delete BEFORE DELETE ON inference_bindings
    BEGIN SELECT RAISE(ABORT, 'inference binding is immutable'); END;
CREATE TRIGGER inference_request_no_update BEFORE UPDATE ON inference_requests
    BEGIN SELECT RAISE(ABORT, 'inference request is immutable'); END;
CREATE TRIGGER inference_request_no_delete BEFORE DELETE ON inference_requests
    BEGIN SELECT RAISE(ABORT, 'inference request is immutable'); END;
CREATE TRIGGER inference_completion_no_update BEFORE UPDATE ON inference_completions
    BEGIN SELECT RAISE(ABORT, 'inference completion is immutable'); END;
CREATE TRIGGER inference_completion_no_delete BEFORE DELETE ON inference_completions
    BEGIN SELECT RAISE(ABORT, 'inference completion is immutable'); END;
";

pub(super) const ARCHIVE_SCHEMA: &str = "
CREATE TABLE inference_archive_disclosures (
    request INTEGER PRIMARY KEY REFERENCES inference_requests(id),
    disclosure INTEGER NOT NULL REFERENCES archive_disclosures(id)
) STRICT;
CREATE TRIGGER inference_archive_no_update BEFORE UPDATE ON inference_archive_disclosures
    BEGIN SELECT RAISE(ABORT, 'inference Archive disclosures are immutable'); END;
CREATE TRIGGER inference_archive_no_delete BEFORE DELETE ON inference_archive_disclosures
    BEGIN SELECT RAISE(ABORT, 'inference Archive disclosures are immutable'); END;
";

pub(super) const NAMED_SOURCE_SCHEMA: &str = "
CREATE TABLE inference_named_source_disclosures (
    request INTEGER PRIMARY KEY REFERENCES inference_requests(id),
    disclosure INTEGER NOT NULL REFERENCES named_source_disclosures(id)
) STRICT;
CREATE TRIGGER inference_named_source_no_update BEFORE UPDATE ON inference_named_source_disclosures
    BEGIN SELECT RAISE(ABORT, 'inference named source disclosures are immutable'); END;
CREATE TRIGGER inference_named_source_no_delete BEFORE DELETE ON inference_named_source_disclosures
    BEGIN SELECT RAISE(ABORT, 'inference named source disclosures are immutable'); END;
";

pub(super) const PROGRAM_REQUEST_BUDGET_SCHEMA: &str = "
CREATE TABLE program_inference_request_limits (
    program TEXT PRIMARY KEY REFERENCES programs(name),
    max_requests INTEGER NOT NULL CHECK (max_requests BETWEEN 0 AND 4294967295)
) STRICT;
CREATE INDEX IF NOT EXISTS execution_cells_program_idx ON execution_cells(program, execution);
CREATE INDEX IF NOT EXISTS inference_requests_execution_idx ON inference_requests(execution);
";

pub(crate) const PROGRAM_REQUEST_BUDGET_EXHAUSTED: &str =
    "Program inference request budget exhausted";

const PROGRAM_REQUEST_RESERVATIONS: &str = "
    SELECT COUNT(*)
    FROM execution_cells AS placement
    JOIN inference_requests AS request ON request.execution = placement.execution
    WHERE placement.program = ?1
";

pub(super) const PROGRAM_TOKEN_ADMISSION_SCHEMA: &str = "
CREATE TABLE program_inference_token_limits (
    program TEXT PRIMARY KEY REFERENCES programs(name),
    admission_tokens INTEGER NOT NULL CHECK (admission_tokens >= 0)
) STRICT;
CREATE TABLE inference_token_holds (
    request INTEGER PRIMARY KEY REFERENCES inference_requests(id),
    allowance INTEGER NOT NULL CHECK (allowance > 0)
) STRICT;
CREATE TRIGGER inference_token_hold_no_update BEFORE UPDATE ON inference_token_holds
    BEGIN SELECT RAISE(ABORT, 'inference token allowance is immutable'); END;
CREATE TRIGGER inference_token_hold_no_delete BEFORE DELETE ON inference_token_holds
    BEGIN SELECT RAISE(ABORT, 'inference token allowance is immutable'); END;
";

pub(crate) const TOKEN_ADMISSION_EXHAUSTED: &str =
    "Program inference token admission limit exhausted";
const TOKEN_ADMISSION_EXCEEDED: &str = "Program inference usage exceeded its token admission limit";
const TOKEN_ADMISSION_INDETERMINATE: &str = "Program inference token usage is indeterminate because a pending request has no recorded allowance";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ProgramInferenceTokenUsage {
    pub(crate) limit: Option<u64>,
    pub(crate) confirmed: u64,
    pub(crate) held: u64,
    pub(crate) unpriced_requests: u64,
}

impl ProgramInferenceTokenUsage {
    fn accounted(&self) -> u64 {
        self.confirmed.saturating_add(self.held)
    }
}

enum RequestDisclosure<'a> {
    Archive(&'a [u8]),
    NamedSource(&'a NamedSourceRevision, Option<&'a [u8]>),
    Repository(&'a RepositoryInferenceRequest),
    ContractorChecksum(contractor_tool::ExactResult),
}

pub(crate) struct InferenceJournal {
    ledger: Ledger,
    execution: i64,
    approval: SubscriptionApproval,
    repository: Option<repository::BoundRepository>,
}

impl Ledger {
    pub(crate) fn lock_synthetic_inference_writer(
        &self,
    ) -> rusqlite::Result<rusqlite::Transaction<'_>> {
        rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)
    }

    pub(crate) fn program_inference_request_budget(
        &self,
        program: &str,
    ) -> Result<(Option<u32>, u64)> {
        let limit = program_request_limit(&self.0, program)?;
        Ok((limit, program_request_reservations(&self.0, program)?))
    }

    pub(crate) fn set_program_inference_request_limit(
        &self,
        program: &str,
        limit: u32,
    ) -> Result<()> {
        let changed = self.0.execute(
            "INSERT INTO program_inference_request_limits
             SELECT name, ?2 FROM programs WHERE name = ?1
             ON CONFLICT(program) DO UPDATE SET max_requests = excluded.max_requests",
            params![program, limit],
        )?;
        if changed != 1 {
            return Err("synthetic Program does not exist".into());
        }
        Ok(())
    }

    pub(crate) fn program_inference_token_usage(
        &self,
        program: &str,
    ) -> Result<ProgramInferenceTokenUsage> {
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let usage = self.program_inference_token_usage_in_snapshot(program)?;
        tx.commit()?;
        Ok(usage)
    }

    pub(super) fn program_inference_token_usage_in_snapshot(
        &self,
        program: &str,
    ) -> Result<ProgramInferenceTokenUsage> {
        let limit = program_token_limit(&self.0, program)?;
        program_token_usage(&self.0, program, limit)
    }

    pub(crate) fn set_program_inference_token_limit(
        &self,
        program: &str,
        limit: u64,
    ) -> Result<()> {
        let changed = self.0.execute(
            "INSERT INTO program_inference_token_limits
             SELECT name, ?2 FROM programs WHERE name = ?1
             ON CONFLICT(program) DO UPDATE SET admission_tokens = excluded.admission_tokens",
            params![program, i64::try_from(limit)?],
        )?;
        if changed != 1 {
            return Err("synthetic Program does not exist".into());
        }
        Ok(())
    }

    pub(crate) fn inference_usage(&self, execution: i64) -> Result<Usage> {
        usage(&self.0, execution)
    }

    pub(crate) fn pending_inference_execution(&self, approval: i64) -> Result<i64> {
        Ok(self.0.query_row(
            "SELECT b.execution FROM inference_bindings AS b
             JOIN inference_requests AS r ON r.execution = b.execution
             LEFT JOIN inference_completions AS c ON c.request = r.id
             WHERE b.approval = ?1 AND c.request IS NULL",
            [approval],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn inference_execution(&self, approval: i64) -> Result<i64> {
        Ok(self.0.query_row(
            "SELECT execution FROM inference_bindings WHERE approval = ?1",
            [approval],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn inference_capsule(&self, assignment: u32) -> Result<TaskCapsule> {
        let bytes: Vec<u8> = self
            .0
            .query_row(
                "SELECT capsule FROM approvals WHERE assignment = ?1
                   AND substr(capsule, 1, 4) <> X'00000000'",
                [assignment],
                |row| row.get(0),
            )
            .optional()?
            .ok_or("inference requires an approved task capsule")?;
        Ok(TaskCapsule::read(&mut bytes.as_slice())?)
    }

    pub(crate) fn approve_inference(
        &self,
        capsule: &TaskCapsule,
        approval: &SubscriptionApproval,
        reviewed: &[u8],
    ) -> Result<i64> {
        repository::deny_repository_on_legacy_route(approval)?;
        if approval.review()?.as_bytes() != reviewed {
            return Err("inference approval differs from reviewed preview".into());
        }
        let mut bytes = Vec::new();
        capsule.write(&mut bytes)?;
        if bytes != approval.capsule_bytes() {
            return Err("inference approval does not bind the selected capsule".into());
        }
        verify_approval(&self.0, capsule.assignment(), &bytes)?;
        let managed: Option<[u8; 32]> = self
            .0
            .query_row(
                "SELECT review_digest FROM director_assignment_reviews WHERE assignment = ?1",
                [capsule.assignment()],
                |row| row.get(0),
            )
            .optional()?;
        if managed.as_ref()
            != approval
                .managed_review()
                .map(|review| &review.assignment_review)
        {
            return Err("inference approval does not bind the managed Assignment review".into());
        }
        if let Some(contractor) = approval.contractor() {
            self.require_director_contractor(capsule.assignment(), &contractor.review_digest)?;
        }
        if approval.replace_output()
            && !self
                .director_assignment(capsule.assignment())?
                .replace_output
        {
            return Err("inference replacement requires an exact Director Assignment grant".into());
        }
        if managed.is_some()
            && self
                .director_assignment(capsule.assignment())?
                .component_check
                != approval.component_check()
        {
            return Err("inference review differs from the Assignment component check".into());
        }
        if let Some(archive) = approval.archive() {
            let assignment = self.director_assignment(capsule.assignment())?;
            if assignment.archive != Some(archive.reference)
                || self.reviewable_archive(
                    super::Scope {
                        program: &assignment.scope.program,
                        cell: &assignment.scope.cell,
                    },
                    archive.reference,
                )? != *archive
            {
                return Err(
                    "inference approval does not bind the exact managed Archive revision".into(),
                );
            }
        }
        let sources = approval.named_sources();
        if approval.search_named_source() && sources.is_empty() {
            return Err(
                "named source search requires an exact approved inference recipient revision"
                    .into(),
            );
        }
        if !sources.is_empty() {
            source_bundle::validate(&super::source_bundle_entries(sources))?;
            let assignment = self.director_assignment(capsule.assignment())?;
            if sources
                .iter()
                .any(|source| !assignment.source_bundle.contains(source))
            {
                return Err(
                    "inference approval does not bind the exact managed named source revision"
                        .into(),
                );
            }
        }
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO inference_approvals (manifest, capsule) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            params![reviewed, bytes],
        )?;
        let id = tx.query_row(
            "SELECT id FROM inference_approvals WHERE manifest = ?1 AND capsule = ?2",
            params![reviewed, bytes],
            |row| row.get(0),
        )?;
        if approval.contractor_checksum().is_some() {
            let director = approval
                .managed_review()
                .ok_or("missing current Contractor Director review")?
                .director;
            super::require_catalog_origin(&tx, super::DIRECTOR_APPLICATION_ID, Some(director))?;
            tx.execute("INSERT INTO contractor_checksum_recipients(approval,director) VALUES(?1,?2) ON CONFLICT DO NOTHING",params![id,director])?;
            contractor_tool::require_recipient(&tx, id, director)?;
        }
        tx.commit()?;
        Ok(id)
    }

    pub(crate) fn require_unused_inference(&self, approval: &SubscriptionApproval) -> Result<()> {
        repository::deny_repository_on_legacy_route(approval)?;
        let id = self.unused_inference_approval_id(approval)?;
        if approval.contractor_checksum().is_some() {
            contractor_tool::require_recipient(
                &self.0,
                id,
                approval
                    .managed_review()
                    .ok_or("missing current Contractor Director review")?
                    .director,
            )?;
        }
        Ok(())
    }

    pub(crate) fn revoke_contractor_checksum_recipient(
        &self,
        director: [u8; 16],
        id: i64,
    ) -> Result<()> {
        super::require_catalog_origin(&self.0, super::DIRECTOR_APPLICATION_ID, Some(director))?;
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        contractor_tool::require_recipient(&tx, id, director)?;
        tx.execute(
            "INSERT INTO contractor_checksum_recipient_revocations(approval) VALUES(?1)",
            [id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn unused_inference_approval_id(
        &self,
        approval: &SubscriptionApproval,
    ) -> Result<i64> {
        unused_inference_approval_id(&self.0, approval)
    }

    pub(crate) fn native_recipient_review(
        &self,
        approval: i64,
        capsule: &TaskCapsule,
        execution: Option<i64>,
    ) -> Result<Vec<u8>> {
        let mut capsule_bytes = Vec::new();
        capsule.write(&mut capsule_bytes)?;
        verify_approval(&self.0, capsule.assignment(), &capsule_bytes)?;
        let review = self
            .0
            .query_row(
                "SELECT reviewed.manifest FROM inference_approvals AS reviewed
             LEFT JOIN inference_bindings AS binding ON binding.approval = reviewed.id
             WHERE reviewed.id = ?1 AND reviewed.capsule = ?2
             AND binding.execution IS ?4
             AND NOT EXISTS (SELECT 1 FROM director_contractor_reviews WHERE assignment = ?3)",
                params![approval, capsule_bytes, capsule.assignment(), execution],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
            .ok_or(
                "no exact Native inference approval for the selected Assignment and execution",
            )?;
        if let Some(execution) = execution {
            self.check_execution_activity(execution, true)?;
        }
        Ok(review)
    }

    pub(crate) fn protected_native_recipient_review(
        &self,
        approval: i64,
        capsule: &TaskCapsule,
        execution: Option<i64>,
    ) -> Result<Vec<u8>> {
        let review = self.native_recipient_review(approval, capsule, execution)?;
        require_protected_native_review(&review)?;
        Ok(review)
    }

    // The caller holds the exclusive Director state lease. Resolve the exact
    // recipient binding and stop it within the same transaction.
    pub(crate) fn stop_bound_protected_native(
        &mut self,
        approval: i64,
        assignment: u32,
        recipient_sha256: &str,
    ) -> Result<Option<i64>> {
        if super::pragma(&self.0, "application_id")? != super::DIRECTOR_APPLICATION_ID {
            return Err("a Director-bound ledger is required".into());
        }
        let transaction = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let manifest: Vec<u8> = transaction.query_row(
            "SELECT manifest FROM inference_approvals WHERE id = ?1",
            [approval],
            |row| row.get(0),
        )?;
        require_protected_native_review(&manifest)?;
        if crate::package_release::digest_hex(&Sha256::digest(&manifest)) != recipient_sha256 {
            return Err("protected revocation recipient differs from activation".into());
        }
        let binding: Option<(i64, u32, Option<String>)> = transaction
            .query_row(
                "SELECT binding.execution, execution.assignment, run.outcome
             FROM inference_bindings AS binding
             JOIN executions AS execution ON execution.id = binding.execution
             JOIN director_execution_runs AS run ON run.execution = binding.execution
             WHERE binding.approval = ?1",
                [approval],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((execution, bound_assignment, outcome)) = binding else {
            return Ok(None);
        };
        if assignment != bound_assignment {
            return Err("protected revocation Assignment differs from the bound execution".into());
        }
        if outcome.is_some() {
            return Ok(None);
        }
        super::revoke_tree(&transaction, execution)?;
        transaction.commit()?;
        Ok(Some(execution))
    }

    pub(crate) fn bind_inference(
        mut self,
        execution: i64,
        approval: SubscriptionApproval,
    ) -> Result<InferenceJournal> {
        repository::deny_repository_on_legacy_route(&approval)?;
        let manifest = approval.review()?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let approved = tx.query_row(
            "SELECT selected.id FROM inference_approvals AS selected
             JOIN executions AS e ON e.id = ?1
             JOIN approvals AS capsule ON capsule.assignment = e.assignment AND capsule.capsule = selected.capsule
             LEFT JOIN director_execution_runs AS run ON run.execution = e.id
             LEFT JOIN director_assignment_reviews AS assignment_review ON assignment_review.assignment = e.assignment
             WHERE selected.manifest = ?2 AND selected.capsule = ?3
               AND ((?4 IS NULL AND run.execution IS NULL AND assignment_review.assignment IS NULL)
                    OR (assignment_review.review_digest = ?4 AND run.execution IS NOT NULL AND run.outcome IS NULL
                    AND NOT EXISTS(SELECT 1 FROM commissions WHERE child_execution = e.id)))
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1)
               AND ((?6 IS NULL AND NOT EXISTS (SELECT 1 FROM director_contractor_oci WHERE assignment = e.assignment))
                    OR EXISTS (SELECT 1 FROM director_contractor_oci image
                       JOIN director_contractor_oci_mounts mounted ON mounted.execution=e.id AND mounted.catalog_review=image.catalog_review
                       JOIN contractor_checksum_recipients tool ON tool.approval=selected.id
                       WHERE image.assignment=e.assignment AND image.catalog_review=?6 AND tool.director=?7))
               AND ((?5 IS NULL AND NOT EXISTS (SELECT 1 FROM director_contractor_runs WHERE execution = e.id))
                    OR EXISTS (SELECT 1 FROM director_contractor_runs AS c
                      JOIN director_contractor_reviews AS cr ON cr.assignment = c.assignment
                      WHERE c.execution = e.id AND cr.review_digest = ?5))",
            params![execution, manifest.as_bytes(), approval.capsule_bytes(), approval.managed_review().map(|review| review.assignment_review.as_slice()),
                approval.contractor().map(|review| review.review_digest.as_slice()),
                approval.contractor_checksum().map(|policy| policy.catalog_review.as_slice()),
                approval.managed_review().map(|review| review.director.as_slice())], |row| row.get::<_, i64>(0),
        ).optional()?.ok_or("exact inference recipient has no Director approval for this execution")?;
        tx.execute(
            "INSERT INTO inference_bindings (execution, approval) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            params![execution, approved],
        )?;
        let bound: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM inference_bindings WHERE execution = ?1 AND approval = ?2)",
            params![execution, approved], |row| row.get(0),
        )?;
        if !bound {
            return Err(
                "inference approval is already bound to another execution or recipient".into(),
            );
        }
        if approval.contractor_checksum().is_some() {
            contractor_tool::require_current(&tx, execution, &approval)?;
        }
        tx.commit()?;
        Ok(InferenceJournal {
            ledger: self,
            execution,
            approval,
            repository: None,
        })
    }

    pub(crate) fn show_inference_usage(&self) -> Result<()> {
        let mut approvals = self
            .0
            .prepare("SELECT id, manifest FROM inference_approvals ORDER BY id")?;
        let mut rows = approvals.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let manifest: Vec<u8> = row.get(1)?;
            println!("Inference approval {id}");
            print!("{}", std::str::from_utf8(&manifest)?);
        }
        let mut requests = self.0.prepare(
            "SELECT req.id, req.execution, binding.approval, completion.input_tokens, completion.output_tokens
             FROM inference_requests AS req JOIN inference_bindings AS binding ON binding.execution = req.execution
             LEFT JOIN inference_completions AS completion ON completion.request = req.id ORDER BY req.id",
        )?;
        let mut rows = requests.query([])?;
        while let Some(row) = rows.next()? {
            let (id, execution, approval): (i64, i64, i64) =
                (row.get(0)?, row.get(1)?, row.get(2)?);
            let tokens: (Option<i64>, Option<i64>) = (row.get(3)?, row.get(4)?);
            match tokens {
                (Some(input), Some(output)) => println!(
                    "Inference request {id} | execution {execution} | approval {approval} | confirmed | input {input} | output {output}"
                ),
                (None, None) => println!(
                    "Inference request {id} | execution {execution} | approval {approval} | unconfirmed"
                ),
                _ => return Err("inference usage row is inconsistent".into()),
            }
        }
        let mut archive = self.0.prepare(
            "SELECT a.request, a.disclosure, d.execution, b.approval, r.page, r.revision
             FROM inference_archive_disclosures AS a
             JOIN archive_disclosures AS d ON d.id = a.disclosure
             JOIN archive_disclosed_revisions AS r ON r.disclosure = d.id
             JOIN inference_bindings AS b ON b.execution = d.execution
             ORDER BY a.request",
        )?;
        let mut rows = archive.query([])?;
        while let Some(row) = rows.next()? {
            let (request, disclosure, execution, approval, page, revision) = (
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, u32>(4)?,
                row.get::<_, u32>(5)?,
            );
            println!(
                "Inference Archive {page}@{revision} | request {request} | execution {execution} | approval {approval} | disclosure {disclosure}"
            );
        }
        let mut named_sources = self.0.prepare(
            "SELECT n.request, n.disclosure, d.execution, b.approval, g.name, g.revision
             FROM inference_named_source_disclosures AS n
             JOIN named_source_disclosures AS d ON d.id = n.disclosure
             JOIN named_source_grants AS g ON g.assignment = d.assignment AND g.name = d.name
             JOIN inference_bindings AS b ON b.execution = d.execution
             ORDER BY n.request",
        )?;
        let mut rows = named_sources.query([])?;
        while let Some(row) = rows.next()? {
            let (request, disclosure, execution, approval, name, revision) = (
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, u32>(5)?,
            );
            println!(
                "Inference named source {name}@{revision} | request {request} | execution {execution} | approval {approval} | disclosure {disclosure}"
            );
        }
        Ok(())
    }
}

fn require_protected_native_review(manifest: &[u8]) -> Result<()> {
    // The exact reviewed rendering is immutable and its values escape newlines.
    if !manifest
        .split(|&byte| byte == b'\n')
        .any(|line| line == b"Managed protected native worker")
    {
        return Err("recipient does not have protected Native review scope".into());
    }
    Ok(())
}

fn unused_inference_approval_id(
    connection: &Connection,
    approval: &SubscriptionApproval,
) -> Result<i64> {
    connection
        .query_row(
            "SELECT reviewed.id FROM inference_approvals AS reviewed
             WHERE reviewed.manifest = ?1 AND reviewed.capsule = ?2 AND NOT EXISTS
               (SELECT 1 FROM inference_bindings AS binding WHERE binding.approval = reviewed.id)",
            params![approval.review()?.as_bytes(), approval.capsule_bytes()],
            |row| row.get(0),
        )
        .optional()?
        .filter(|id| *id > 0)
        .ok_or_else(|| "exact inference approval is absent or already used".into())
}

impl InferenceJournal {
    pub(crate) fn approval(&self) -> &SubscriptionApproval {
        &self.approval
    }

    pub(crate) fn require_binding(
        &self,
        execution: i64,
        approval: &SubscriptionApproval,
    ) -> std::io::Result<()> {
        if self.dispatch_execution() != execution || self.approval.review()? != approval.review()? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "inference journal does not match the reviewed recipient and execution",
            ));
        }
        Ok(())
    }

    fn dispatch_execution(&self) -> i64 {
        self.repository
            .as_ref()
            .map_or(self.execution, |repository| repository.dispatch_execution)
    }

    pub(crate) fn require_current(&self) -> std::io::Result<()> {
        self.ledger
            .check_execution_activity(self.dispatch_execution(), true)?;
        if self.approval.contractor_checksum().is_some() {
            contractor_tool::require_dispatch(&self.ledger.0, self.execution, &self.approval)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
        }
        if let Some(repository) = &self.repository {
            repository
                .verify_dispatch(&self.ledger.0, self.execution, &self.approval)
                .map_err(|error| std::io::Error::other(error.to_string()))?;
        } else {
            // A reserved request can outlive the source authority. Recheck
            // checkpoint handoffs before sending while keeping the hold charged.
            super::source_bundle::require_checkpoint_recipient_sources(
                &self.ledger.0,
                self.execution,
                self.approval.named_sources(),
            )
            .map_err(|error| {
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, error.to_string())
            })?;
        }
        Ok(())
    }

    pub(crate) fn usage(&self) -> Result<Usage> {
        usage(&self.ledger.0, self.execution)
    }

    pub(crate) fn begin_request(&mut self, body: &[u8]) -> Result<i64> {
        self.reserve_request(body, None)
    }

    pub(crate) fn begin_contractor_checksum_request(
        &mut self,
        first_request: i64,
        activation: [u8; 16],
        call: &crate::responses::contractor_tool::CodexChecksumCall,
        verified_digest: [u8; 32],
    ) -> Result<(i64, Vec<u8>)> {
        let policy = self
            .approval
            .contractor_checksum()
            .ok_or("missing Contractor checksum recipient approval")?;
        let initial_body = self
            .approval
            .contractor_request()
            .ok_or("missing Contractor initial request")?;
        let body = policy.continuation(
            initial_body,
            call,
            verified_digest,
            i64::try_from(jsonwebtoken::get_current_timestamp())?,
        )?;
        let projection_sha256 = policy.projection_digest(verified_digest);
        let receipt = self.reserve_request(
            &body,
            Some(RequestDisclosure::ContractorChecksum(
                contractor_tool::ExactResult {
                    first_request,
                    activation,
                    projection_sha256,
                },
            )),
        )?;
        Ok((receipt, body))
    }

    pub(crate) fn begin_repository_request(
        &mut self,
        request: &RepositoryInferenceRequest,
    ) -> Result<i64> {
        self.reserve_request(request.body(), Some(RequestDisclosure::Repository(request)))
    }

    pub(crate) fn begin_archive_request(&mut self, body: &[u8], markdown: &[u8]) -> Result<i64> {
        self.reserve_request(body, Some(RequestDisclosure::Archive(markdown)))
    }

    pub(crate) fn begin_named_source_request(
        &mut self,
        body: &[u8],
        target: &NamedSourceRevision,
        contents: &[u8],
    ) -> Result<i64> {
        self.reserve_request(
            body,
            Some(RequestDisclosure::NamedSource(target, Some(contents))),
        )
    }

    pub(crate) fn begin_named_source_match_request(
        &mut self,
        body: &[u8],
        target: &NamedSourceRevision,
    ) -> Result<i64> {
        if !self.approval.search_named_source() {
            return Err("named source search is unavailable for this inference recipient".into());
        }
        self.reserve_request(body, Some(RequestDisclosure::NamedSource(target, None)))
    }

    fn reserve_request(
        &mut self,
        body: &[u8],
        disclosure: Option<RequestDisclosure<'_>>,
    ) -> Result<i64> {
        if self.repository.is_some() != matches!(disclosure, Some(RequestDisclosure::Repository(_)))
        {
            return Err("repository inference requires its exact prepared request route".into());
        }
        if self
            .approval
            .contractor_request()
            .is_some_and(|expected| expected != body)
            && !matches!(&disclosure, Some(RequestDisclosure::ContractorChecksum(_)))
        {
            return Err("Contractor inference differs from the exact approved request".into());
        }
        // Match the usual Director-then-ledger lock order. The file lease is
        // released when this local reservation returns, before transport I/O.
        let authority = self
            .repository
            .as_ref()
            .map(|repository| repository.authority_lease(&self.approval))
            .transpose()?;
        let dispatch = self.dispatch_execution();
        let tx = self
            .ledger
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::assignment::require_execution_deadline(&tx, dispatch)?;
        let active: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM inference_bindings AS binding WHERE binding.execution = ?2
               AND EXISTS (SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')
               AND NOT EXISTS (SELECT 1 FROM director_execution_runs WHERE execution = ?1 AND outcome IS NOT NULL)
               AND NOT EXISTS (SELECT 1 FROM execution_revocations WHERE execution = ?1))",
            params![dispatch, self.execution], |row| row.get(0),
        )?;
        if !active {
            return Err("inference execution is not acknowledged and active".into());
        }
        super::source_bundle::require_checkpoint_recipient_sources(
            &tx,
            dispatch,
            self.approval.named_sources(),
        )?;
        let used = usage(&tx, self.execution)?;
        if let Some(policy) = self.approval.contractor_checksum() {
            contractor_tool::require_current(&tx, self.execution, &self.approval)?;
            if let Some(RequestDisclosure::ContractorChecksum(result)) = &disclosure {
                if used.completed_requests != 1 {
                    return Err(
                        "Contractor result requires a single prior confirmed request".into(),
                    );
                }
                let initial = self
                    .approval
                    .contractor_request()
                    .ok_or("missing Contractor initial request")?;
                contractor_tool::require_confirmed_first(
                    &tx,
                    self.execution,
                    result.first_request,
                    &Sha256::digest(initial).into(),
                )?;
                contractor_tool::require_activation(
                    &tx,
                    self.execution,
                    result.activation,
                    policy.probe.tool().key(),
                )?;
            } else if disclosure.is_some() || used.completed_requests != 0 {
                return Err("only the exact Contractor result may follow the first request".into());
            }
        } else if matches!(&disclosure, Some(RequestDisclosure::ContractorChecksum(_))) {
            return Err("Contractor result requires its own recipient review".into());
        }
        let mut environment_disclosure = None;
        if let Some(RequestDisclosure::Repository(request)) = disclosure {
            self.repository
                .as_ref()
                .ok_or("repository inference has no verified run binding")?
                .require_current(&tx, self.execution, &self.approval)?;
            match (
                dispatch != self.execution,
                self.approval.repository_cutover(),
                request.resumed_seal(),
            ) {
                (true, Some(recipient), Some(seal)) => {
                    super::hangar_environment::require_inference_resume(
                        &tx, dispatch, seal, recipient,
                    )?;
                }
                (false, _, None) | (true, None, None) => {}
                _ => {
                    return Err(
                        "repository request lacks the reviewed continuation disclosure".into(),
                    );
                }
            }
            let initial = self
                .approval
                .repository_initial_request_sha256()
                .ok_or("repository inference is missing its exact initial request commitment")?;
            let prior: Option<i64> = tx
                .query_row(
                    "SELECT request.id FROM inference_requests AS request
                 JOIN inference_completions AS done ON done.request = request.id
                 WHERE request.execution = ?1 ORDER BY request.id DESC LIMIT 1",
                    [self.execution],
                    |row| row.get(0),
                )
                .optional()?;
            if request.initial_request_sha256() != initial
                || request.completed_turns() != used.completed_requests
                || request.previous_request() != prior
                || (used.completed_requests == 0
                    && <[u8; 32]>::from(Sha256::digest(body)) != initial)
            {
                return Err(
                    "repository request differs from its approved context or previous receipt"
                        .into(),
                );
            }
            if let Some(result) = request.environment_result_disclosure(
                self.approval.repository_execution_tool(),
                self.approval.repository_recipient_is_pinned_loopback(),
                self.approval.repository_tool_result_policy(),
            )? {
                let binding = self
                    .repository
                    .as_ref()
                    .ok_or("missing repository result binding")?;
                let activation = request
                    .result_activation()
                    .ok_or("missing exact tool result activation receipt")?;
                binding.require_result_activation(&tx, &self.approval, &result, activation)?;
                environment_disclosure = Some((activation, result));
            }
        }
        let (requests, _) = self.approval.limits();
        let tokens = budget::effective(&tx, self.execution, &self.approval)?;
        let consumed = used.input.saturating_add(used.output);
        if used.unconfirmed_requests != 0
            || used.completed_requests >= requests
            || consumed >= tokens
        {
            return Err("stored inference budget exhausted or usage unconfirmed".into());
        }
        let archive_disclosure = if let Some(RequestDisclosure::Archive(markdown)) = disclosure {
            let archive = self
                .approval
                .archive()
                .filter(|archive| archive.markdown.as_bytes() == markdown)
                .ok_or(
                    "Archive result does not match the approved inference recipient and revision",
                )?;
            Some(
                tx.query_row(
                    "SELECT d.id FROM archive_disclosures AS d
                 JOIN archive_disclosed_revisions AS r ON r.disclosure = d.id
                 WHERE d.execution = ?1 AND d.kind = 'markdown' AND d.acknowledged_at IS NOT NULL
                   AND d.payload = ?2 AND r.page = ?3 AND r.revision = ?4
                 ORDER BY d.id DESC LIMIT 1",
                    params![
                        self.execution,
                        markdown,
                        archive.reference.page,
                        archive.reference.revision
                    ],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .ok_or("Archive result has no exact acknowledged worker disclosure")?,
            )
        } else {
            None
        };
        let named_source_disclosure = if let Some(RequestDisclosure::NamedSource(target, bytes)) =
            disclosure
        {
            let source = self.approval.named_sources().iter()
                .find(|source| source.target == *target && bytes.is_none_or(|body| source.body.as_bytes() == body))
                .ok_or("named source result does not match the approved inference recipient and revision")?;
            Some(tx.query_row(
                "SELECT d.id FROM named_source_disclosures AS d
                 JOIN named_source_grants AS g ON g.assignment = d.assignment AND g.name = d.name
                 JOIN named_source_revisions AS r
                   ON (r.program, r.cell, r.name, r.revision) = (g.program, g.cell, g.name, g.revision)
                 JOIN executions AS e ON e.id = d.execution AND e.assignment = d.assignment
                 WHERE d.execution = ?1 AND d.acknowledged_at IS NOT NULL
                   AND r.name = ?2 AND r.revision = ?3 AND r.body = ?4 AND r.digest = ?5",
                params![self.execution, target.name(), target.revision(), source.body, source.digest.as_slice()],
                |row| row.get::<_, i64>(0),
            ).optional()?.ok_or("named source result has no exact acknowledged worker disclosure")?)
        } else {
            None
        };
        // Both native and Contractor transports reserve here before sending.
        // Count committed requests irrespective of whether usage was confirmed.
        let program = execution_program(&tx, self.execution)?;
        if let Some(limit) = program_request_limit(&tx, &program)?
            && program_request_reservations(&tx, &program)? >= u64::from(limit)
        {
            return Err(PROGRAM_REQUEST_BUDGET_EXHAUSTED.into());
        }
        // SIWC has no provider-side cap for this request. Reserve the full
        // remaining reviewed allowance locally until usage can be confirmed.
        let allowance = i64::try_from(tokens - consumed).ok();
        if let Some(limit) = program_token_limit(&tx, &program)? {
            let accounted = program_token_usage(&tx, &program, Some(limit))?;
            if accounted.unpriced_requests != 0 {
                return Err(TOKEN_ADMISSION_INDETERMINATE.into());
            }
            if allowance
                .is_none_or(|hold| accounted.accounted().saturating_add(hold as u64) > limit)
            {
                return Err(TOKEN_ADMISSION_EXHAUSTED.into());
            }
        }
        let cost_hold =
            super::inference_cost::reserve(&tx, &program, &self.approval, tokens - consumed)?;
        let digest = Sha256::digest(body);
        tx.execute(
            "INSERT INTO inference_requests (execution, request_digest) VALUES (?1, ?2)",
            params![self.execution, digest.as_slice()],
        )?;
        let receipt = tx.last_insert_rowid();
        if let Some(RequestDisclosure::ContractorChecksum(result)) = disclosure {
            tx.execute("INSERT INTO contractor_checksum_result_disclosures
                (request,execution,first_request,activation,projection_sha256) VALUES(?1,?2,?3,?4,?5)",
                params![receipt,self.execution,result.first_request,result.activation,result.projection_sha256])?;
        }
        if let Some((activation, projection)) = environment_disclosure {
            tx.execute(
                "INSERT INTO repository_tool_result_disclosures
                 (request, execution, activation, projection_sha256, projection_bytes)
                 VALUES (?1,?2,?3,?4,?5)",
                params![
                    receipt,
                    dispatch,
                    activation,
                    projection.digest,
                    i64::try_from(projection.bytes)?
                ],
            )?;
        }
        if dispatch != self.execution {
            tx.execute(
                "INSERT INTO repository_inference_cutover_dispatches(receipt,execution) VALUES (?1,?2)",
                params![receipt, dispatch],
            )?;
        }
        if let Some(cost_hold) = cost_hold {
            cost_hold.record(&tx, receipt)?;
        }
        if let Some(allowance) = allowance {
            tx.execute(
                "INSERT INTO inference_token_holds (request, allowance) VALUES (?1, ?2)",
                params![receipt, allowance],
            )?;
        }
        if let Some(disclosure) = archive_disclosure {
            tx.execute(
                "INSERT INTO inference_archive_disclosures VALUES (?1, ?2)",
                params![receipt, disclosure],
            )?;
        }
        if let Some(disclosure) = named_source_disclosure {
            tx.execute(
                "INSERT INTO inference_named_source_disclosures VALUES (?1, ?2)",
                params![receipt, disclosure],
            )?;
        }
        if let Some(authority) = authority {
            authority.require_current()?;
        }
        tx.commit()?;
        Ok(receipt)
    }

    pub(crate) fn confirm(&self, receipt: i64, input: u64, output: u64) -> Result<Usage> {
        let tx =
            rusqlite::Transaction::new_unchecked(&self.ledger.0, TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "INSERT INTO inference_completions (request, input_tokens, output_tokens)
             SELECT id, ?3, ?4 FROM inference_requests AS request WHERE id = ?1 AND execution = ?2
             AND COALESCE((SELECT execution FROM repository_inference_cutover_dispatches
                 WHERE receipt=request.id), request.execution)=?5
             ON CONFLICT DO NOTHING",
            params![
                receipt,
                self.execution,
                i64::try_from(input)?,
                i64::try_from(output)?,
                self.dispatch_execution()
            ],
        )?;
        if changed != 1 {
            return Err(
                "inference request is unknown, belongs to another execution, or already confirmed"
                    .into(),
            );
        }
        let check = (|| -> Result<()> {
            let program = execution_program(&tx, self.execution)?;
            if let Some(limit) = program_token_limit(&tx, &program)? {
                let usage = program_token_usage(&tx, &program, Some(limit))?;
                if usage.unpriced_requests != 0 {
                    return Err(TOKEN_ADMISSION_INDETERMINATE.into());
                }
                if usage.accounted() > limit {
                    return Err(TOKEN_ADMISSION_EXCEEDED.into());
                }
            }
            super::inference_cost::check_confirmed(&tx, &program)
        })();
        // Authoritative usage is a charge even when it exceeded its hold and
        // the caller must reject the result. An unconfirmed receipt stays held.
        tx.commit()?;
        check?;
        self.usage()
    }
}

fn execution_program(connection: &Connection, execution: i64) -> Result<String> {
    let program = connection
        .query_row(
            "SELECT program FROM execution_cells WHERE execution = ?1",
            [execution],
            |row| row.get(0),
        )
        .optional()?;
    program.ok_or_else(|| "inference execution has no authoritative Program placement".into())
}

fn program_token_limit(connection: &Connection, program: &str) -> Result<Option<u64>> {
    let limit = connection
        .query_row(
            "SELECT limits.admission_tokens FROM programs
         LEFT JOIN program_inference_token_limits AS limits ON limits.program = programs.name
         WHERE programs.name = ?1",
            [program],
            |row| row.get::<_, Option<i64>>(0),
        )
        .optional()?
        .ok_or("synthetic Program does not exist")?;
    Ok(limit.map(u64::try_from).transpose()?)
}

fn program_token_usage(
    connection: &Connection,
    program: &str,
    limit: Option<u64>,
) -> Result<ProgramInferenceTokenUsage> {
    let mut usage = ProgramInferenceTokenUsage {
        limit,
        ..Default::default()
    };
    let mut query = connection.prepare(
        "SELECT completion.input_tokens, completion.output_tokens, hold.allowance
         FROM execution_cells AS placement
         JOIN inference_requests AS request ON request.execution = placement.execution
         LEFT JOIN inference_completions AS completion ON completion.request = request.id
         LEFT JOIN inference_token_holds AS hold ON hold.request = request.id
         WHERE placement.program = ?1",
    )?;
    let mut rows = query.query([program])?;
    while let Some(row) = rows.next()? {
        let input: Option<i64> = row.get(0)?;
        let output: Option<i64> = row.get(1)?;
        let allowance: Option<i64> = row.get(2)?;
        match (input, output, allowance) {
            (Some(input), Some(output), _) => {
                usage.confirmed = usage
                    .confirmed
                    .saturating_add(u64::try_from(input)?)
                    .saturating_add(u64::try_from(output)?);
            }
            (None, None, Some(allowance)) => {
                usage.held = usage.held.saturating_add(u64::try_from(allowance)?);
            }
            (None, None, None) => {
                usage.unpriced_requests = usage.unpriced_requests.saturating_add(1);
            }
            _ => return Err("inference usage row is inconsistent".into()),
        }
    }
    Ok(usage)
}

fn program_request_limit(connection: &Connection, program: &str) -> Result<Option<u32>> {
    let limit = connection
        .query_row(
            "SELECT limits.max_requests FROM programs
         LEFT JOIN program_inference_request_limits AS limits ON limits.program = programs.name
         WHERE programs.name = ?1",
            [program],
            |row| row.get::<_, Option<u32>>(0),
        )
        .optional()?;
    limit.ok_or_else(|| "synthetic Program does not exist".into())
}

fn program_request_reservations(connection: &Connection, program: &str) -> Result<u64> {
    let count: i64 =
        connection.query_row(PROGRAM_REQUEST_RESERVATIONS, [program], |row| row.get(0))?;
    Ok(u64::try_from(count)?)
}

fn usage(connection: &Connection, execution: i64) -> Result<Usage> {
    let (input, output, completed_requests, unconfirmed_requests): (i64, i64, u32, u32) = connection.query_row(
        "SELECT COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
                COUNT(completion.request), COUNT(req.id) - COUNT(completion.request)
         FROM inference_requests AS req LEFT JOIN inference_completions AS completion ON completion.request = req.id
         WHERE req.execution = ?1",
        [execution], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    Ok(Usage {
        input: u64::try_from(input)?,
        output: u64::try_from(output)?,
        completed_requests,
        unconfirmed_requests,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::Scope;
    use area51::capsule::{SourceFile, SourceRevision};

    fn program_budget_capsule(assignment: u32) -> Result<TaskCapsule> {
        Ok(TaskCapsule::new(
            assignment,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "synthetic Program budget fixture",
        )?)
    }

    fn reviewed_program_fixture(
        ledger: &mut Ledger,
        scope: Scope<&str>,
        assignment: u32,
        contractor: bool,
    ) -> Result<(i64, SubscriptionApproval)> {
        reviewed_program_fixture_for(
            ledger,
            scope,
            program_budget_capsule(assignment)?,
            contractor,
            "https://127.0.0.1:1234/v1/responses",
            42,
        )
    }

    fn reviewed_program_fixture_for(
        ledger: &mut Ledger,
        scope: Scope<&str>,
        capsule: TaskCapsule,
        contractor: bool,
        endpoint: &str,
        reviewed_tokens: u64,
    ) -> Result<(i64, SubscriptionApproval)> {
        use crate::{ledger::AssignmentGrants, responses::ManagedInferenceReview};

        let assignment = capsule.assignment();
        let assignment_review = [1; 32];
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &assignment_review,
            AssignmentGrants::default(),
        )?;
        let execution = ledger.begin_director_execution(
            &capsule,
            scope,
            assignment,
            &format!("a51-{assignment:08}"),
            None,
        )?;
        ledger.acknowledge(execution)?;
        let mut approval = SubscriptionApproval::new(
            &capsule,
            "synthetic account",
            "fixture",
            endpoint,
            if contractor { 1 } else { 8 },
            reviewed_tokens,
        )?
        .with_managed_review(ManagedInferenceReview {
            director: [0; 16],
            assignment_review,
            package_manifest: [2; 32],
            policy: 1,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: Vec::new(),
            search_named_source: false,
        });
        if contractor {
            let contractor_review = [3; 32];
            ledger.approve_director_contractor(assignment, &contractor_review)?;
            ledger.bind_director_contractor(execution, &contractor_review)?;
            approval = approval.with_contractor(contractor_review, [4; 32], &capsule)?;
        }
        ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
        Ok((execution, approval))
    }

    fn reserve_program_fixture(journal: &mut InferenceJournal) -> Result<i64> {
        let body = journal
            .approval()
            .contractor_request()
            .unwrap_or(b"synthetic native request")
            .to_vec();
        journal.begin_request(&body)
    }

    #[test]
    fn token_admission_serializes_holds_and_releases_only_confirmed_balance() -> Result<()> {
        use std::{sync::Barrier, thread};

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Token limited",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.set_program_inference_token_limit(scope.program, 57)?;
        let (native, native_approval) = reviewed_program_fixture(&mut ledger, scope, 1, false)?;
        let (contractor, contractor_approval) =
            reviewed_program_fixture(&mut ledger, scope, 2, true)?;
        let mut native = Ledger::open_for_launch(&path)?.bind_inference(native, native_approval)?;
        let mut contractor =
            Ledger::open_for_launch(&path)?.bind_inference(contractor, contractor_approval)?;

        native.ledger.0.execute_batch(
            "CREATE TEMP TRIGGER fixture_abort_hold BEFORE INSERT ON inference_token_holds
             BEGIN SELECT RAISE(ABORT, 'synthetic hold insertion failure'); END;",
        )?;
        assert!(reserve_program_fixture(&mut native).is_err());
        assert_eq!(native.usage()?, Usage::default());
        assert_eq!(
            ledger.program_inference_token_usage(scope.program)?,
            ProgramInferenceTokenUsage {
                limit: Some(57),
                ..Default::default()
            }
        );
        native
            .ledger
            .0
            .execute_batch("DROP TRIGGER fixture_abort_hold;")?;

        let ready = Barrier::new(2);
        let (native_result, contractor_result) = thread::scope(|workers| {
            let first = workers.spawn(|| {
                ready.wait();
                reserve_program_fixture(&mut native).map_err(|error| error.to_string())
            });
            let second = workers.spawn(|| {
                ready.wait();
                reserve_program_fixture(&mut contractor).map_err(|error| error.to_string())
            });
            (
                first.join().expect("native reservation thread"),
                second.join().expect("Contractor reservation thread"),
            )
        });
        let (winner, retry, receipt, denial) = match (native_result, contractor_result) {
            (Ok(receipt), Err(denial)) => (&native, &mut contractor, receipt, denial),
            (Err(denial), Ok(receipt)) => (&contractor, &mut native, receipt, denial),
            other => panic!("exactly one token allowance must fit: {other:?}"),
        };
        assert_eq!(denial, TOKEN_ADMISSION_EXHAUSTED);
        ledger.revoke_execution_tree(winner.execution)?;
        assert_eq!(
            reserve_program_fixture(retry).unwrap_err().to_string(),
            TOKEN_ADMISSION_EXHAUSTED
        );
        assert_eq!(
            ledger.program_inference_token_usage(scope.program)?,
            ProgramInferenceTokenUsage {
                limit: Some(57),
                held: 42,
                ..Default::default()
            }
        );
        assert_eq!(winner.confirm(receipt, 9, 6)?.completed_requests, 1);
        let next = reserve_program_fixture(retry)?;
        assert_eq!(
            ledger.program_inference_token_usage(scope.program)?,
            ProgramInferenceTokenUsage {
                limit: Some(57),
                confirmed: 15,
                held: 42,
                ..Default::default()
            }
        );
        retry.confirm(next, 4, 6)?;
        assert!(retry.confirm(next, 0, 0).is_err());
        assert_eq!(
            ledger.program_inference_token_usage(scope.program)?,
            ProgramInferenceTokenUsage {
                limit: Some(57),
                confirmed: 25,
                ..Default::default()
            }
        );
        Ok(())
    }

    #[test]
    fn token_admission_migration_prices_confirmed_usage_and_blocks_unknown_pending_usage()
    -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Migrated tokens",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;

        let (existing, approval) = reviewed_program_fixture(&mut ledger, scope, 1, false)?;
        let mut journal =
            Ledger::open_for_launch(&path)?.bind_inference(existing, approval.clone())?;
        let confirmed = reserve_program_fixture(&mut journal)?;
        journal.confirm(confirmed, 8, 4)?;
        let pending = reserve_program_fixture(&mut journal)?;
        let (new, new_approval) = reviewed_program_fixture(&mut ledger, scope, 2, false)?;
        drop(journal);
        ledger.0.execute_batch(
            "DROP TABLE director_claude_login_claims; DROP TABLE inference_cost_holds; DROP TABLE program_inference_cost_rates; DROP TABLE program_inference_cost_limits; DROP TABLE inference_token_holds;
             DROP TABLE program_inference_token_limits;
             ALTER TABLE director_assignment_reviews DROP COLUMN component_preset;
             DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics;
             PRAGMA user_version = 38;",
        )?;
        drop(ledger);

        let ledger = Ledger::create_or_open(&path)?;
        assert_eq!(
            ledger.program_inference_token_usage(scope.program)?,
            ProgramInferenceTokenUsage {
                confirmed: 12,
                unpriced_requests: 1,
                ..Default::default()
            }
        );
        ledger.set_program_inference_token_limit(scope.program, 100)?;
        let mut next = Ledger::open_for_launch(&path)?.bind_inference(new, new_approval)?;
        assert_eq!(
            reserve_program_fixture(&mut next).unwrap_err().to_string(),
            TOKEN_ADMISSION_INDETERMINATE
        );
        let old = Ledger::open_for_launch(&path)?.bind_inference(existing, approval)?;
        old.confirm(pending, 3, 3)?;
        assert_eq!(
            ledger.program_inference_token_usage(scope.program)?,
            ProgramInferenceTokenUsage {
                limit: Some(100),
                confirmed: 18,
                ..Default::default()
            }
        );
        reserve_program_fixture(&mut next)?;
        assert_eq!(
            ledger.program_inference_token_usage(scope.program)?.held,
            42
        );
        Ok(())
    }

    #[test]
    fn token_admission_records_contractor_overage_before_rejecting_delivery() -> Result<()> {
        contractor_overage_fixture(false)
    }

    #[test]
    fn estimated_cost_records_contractor_overage_before_rejecting_delivery() -> Result<()> {
        contractor_overage_fixture(true)
    }

    #[test]
    fn fresh_inference_tasks_do_not_reuse_previous_context_at_the_same_endpoint() -> Result<()> {
        use crate::responses::{ContractorResponses, ResponsesProvider, SubscriptionCredential};
        use area51::{
            agent::{ModelEvent, ModelInput, ModelProvider, ToolResult},
            protocol,
        };
        use serde_json::{Value, json};

        const TASKS: [(&str, &str); 4] = [
            (
                "Native assignment amber brief",
                "native-amber-private-output-canary",
            ),
            (
                "Native assignment violet brief",
                "native-violet-private-output-canary",
            ),
            (
                "Codex assignment green brief",
                "codex-green-private-output-canary",
            ),
            (
                "Codex assignment copper brief",
                "codex-copper-private-output-canary",
            ),
        ];
        let capsule = |index: usize| {
            TaskCapsule::new(
                index as u32 + 1,
                SourceRevision {
                    file: SourceFile::Clamp,
                    revision: index as u32 + 1,
                },
                TASKS[index].0,
            )
        };
        let mut expected = [
            (0, false),
            (0, true),
            (1, false),
            (1, true),
            (2, false),
            (3, false),
        ]
        .into_iter();
        let (route, server) = crate::signin::synthetic_task_context_responses(6, move |body| {
            let (index, continuation) = expected.next().ok_or("unexpected task context request")?;
            let capsule = capsule(index)?;
            let (brief, artifact) = TASKS[index];
            let request: Value = serde_json::from_str(body)?;
            if request["store"] != false
                || request["stream"] != true
                || request["model"] != "fixture"
                || [
                    "previous_response_id",
                    "conversation",
                    "prompt_cache_key",
                    "prompt_cache_retention",
                ]
                .iter()
                .any(|key| request.get(key).is_some())
                || TASKS.iter().enumerate().any(|(other, (brief, artifact))| {
                    other != index && (body.contains(brief) || body.contains(artifact))
                })
            {
                return Err(
                    "synthetic endpoint received cross-task context or persistence settings".into(),
                );
            }

            if index >= 2 {
                let mut reviewed: Value =
                    serde_json::from_slice(&protocol::contractor_request(Some(&capsule)))?;
                reviewed["model"] = json!("fixture");
                if request != reviewed {
                    return Err("Contractor request differs from its fresh task context".into());
                }
                return Ok(crate::responses::contractor_artifact_events(artifact, 12, 5).into());
            }

            let mut input = vec![json!({"role":"user","content":format!(
                "{brief}\nFile grant: clamp.rs revision {}.", capsule.grant().revision
            )})];
            let write = json!({"type":"function_call","name":"write_file","namespace":"workspace",
                "call_id":format!("call_task_{index}"),"arguments":json!({"file":"clamp.rs",
                    "revision":capsule.grant().revision,"contents":artifact}).to_string()});
            let result = if continuation {
                input.push(write);
                input.push(
                    json!({"type":"function_call_output","call_id":format!("call_task_{index}"),
                    "output":json!({"status":"written","contents":artifact}).to_string()}),
                );
                json!({"type":"function_call","name":"finish","namespace":"workspace",
                    "call_id":format!("finish_task_{index}"),"arguments":"{}"})
            } else {
                write
            };
            if request["input"].as_array() != Some(&input) {
                return Err("native request differs from its approved task-local history".into());
            }
            Ok(vec![
                json!({"type":"response.completed","response":{"status":"completed",
                "output":[result],"usage":{"input_tokens":12,"output_tokens":5,"total_tokens":17}}}),
            ])
        })?;

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program("Sequential synthetic inference")?;
        for (index, (_, artifact)) in TASKS.iter().enumerate() {
            let cell = format!("Synthetic task {}", index + 1);
            let scope = Scope {
                program: "Sequential synthetic inference",
                cell: &cell,
            };
            ledger.create_cell(scope.program, scope.cell)?;
            let (execution, approval) = reviewed_program_fixture_for(
                &mut ledger,
                scope,
                capsule(index)?,
                index >= 2,
                route.endpoint(),
                42,
            )?;
            let mut journal =
                Ledger::open_for_launch(&path)?.bind_inference(execution, approval.clone())?;
            let credential = SubscriptionCredential::new(
                "synthetic account".into(),
                zeroize::Zeroizing::new("synthetic-access".into()),
                jsonwebtoken::get_current_timestamp().saturating_add(60),
            );
            if index >= 2 {
                let delivery = ContractorResponses {
                    route: route.clone(),
                    approval,
                    credential,
                };
                let mut worker = Vec::new();
                assert_eq!(
                    delivery.relay(&path, execution, &mut journal, &mut worker, |bytes| {
                        assert_eq!(bytes, artifact.as_bytes());
                        Ok(())
                    })?,
                    *artifact
                );
                assert!(
                    worker
                        .windows(artifact.len())
                        .any(|bytes| bytes == artifact.as_bytes())
                );
                for (_, prior) in &TASKS[..index] {
                    assert!(
                        !worker
                            .windows(prior.len())
                            .any(|bytes| bytes == prior.as_bytes())
                    );
                }
            } else {
                let capsule = capsule(index)?;
                let mut provider =
                    ResponsesProvider::subscription(route.clone(), journal, credential)?
                        .with_stop_watch(&path, execution)?;
                if index == 1 {
                    let stale = ToolResult::Written(TASKS[0].1.as_bytes().to_vec());
                    let failure = provider
                        .stream(
                            ModelInput {
                                capsule: &capsule,
                                previous_result: Some(&stale),
                            },
                            &mut |_| panic!("fresh task emitted an event for a stale tool result"),
                        )
                        .unwrap_err();
                    assert_eq!(
                        failure.to_string(),
                        "Responses tool history is inconsistent"
                    );
                    assert_eq!(ledger.inference_usage(execution)?, Usage::default());
                }
                provider.stream(
                    ModelInput {
                        capsule: &capsule,
                        previous_result: None,
                    },
                    &mut |event| {
                        match event {
                            ModelEvent::WriteFile { target, contents } => {
                                assert_eq!(target, capsule.grant());
                                assert_eq!(contents, artifact.as_bytes());
                            }
                            _ => panic!("fresh task did not receive its own scoped write"),
                        }
                        Ok(())
                    },
                )?;
                let written = ToolResult::Written(artifact.as_bytes().to_vec());
                provider.stream(
                    ModelInput {
                        capsule: &capsule,
                        previous_result: Some(&written),
                    },
                    &mut |event| {
                        assert!(matches!(event, ModelEvent::Complete));
                        Ok(())
                    },
                )?;
            }
            let requests = if index < 2 { 2 } else { 1 };
            assert_eq!(
                ledger.inference_usage(execution)?,
                Usage {
                    input: 12 * u64::from(requests),
                    output: 5 * u64::from(requests),
                    completed_requests: requests,
                    unconfirmed_requests: 0,
                }
            );
            let (outcome, _) = ledger.finish_director_execution(
                execution,
                &capsule(index)?,
                Some(artifact.as_bytes()),
                None,
            )?;
            assert!(outcome == crate::ledger::DirectorExecutionOutcome::Completed);
            assert_eq!(ledger.artifact(execution)?.contents, artifact.as_bytes());
        }
        server
            .join()
            .map_err(|_| "synthetic task context provider panicked")??;
        Ok(())
    }

    #[test]
    fn contractor_denies_mismatched_journals_before_connecting() -> Result<()> {
        use crate::responses::{ContractorResponses, SubscriptionCredential};

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Contractor journal binding",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let (route, listener) = crate::signin::no_dispatch_responses()?;
        let capsule = program_budget_capsule(1)?;
        let (contractor, approval) =
            reviewed_program_fixture_for(&mut ledger, scope, capsule, true, route.endpoint(), 42)?;
        let (native, native_approval) = reviewed_program_fixture_for(
            &mut ledger,
            scope,
            program_budget_capsule(2)?,
            false,
            route.endpoint(),
            42,
        )?;

        let capsule = program_budget_capsule(1)?;
        let review = approval.contractor().unwrap();
        let other_approval = SubscriptionApproval::new(
            &capsule,
            "other account",
            "fixture",
            route.endpoint(),
            1,
            42,
        )?
        .with_managed_review(approval.managed_review().unwrap().clone())
        .with_contractor(review.review_digest, review.payload_digest, &capsule)?;
        assert_eq!(
            approval.contractor_request(),
            other_approval.contractor_request()
        );
        assert_ne!(approval.review()?, other_approval.review()?);
        let other = ledger.begin_director_execution(&capsule, scope, 3, "a51-00000003", None)?;
        ledger.acknowledge(other)?;
        ledger.bind_director_contractor(other, &review.review_digest)?;
        ledger.approve_inference(
            &capsule,
            &other_approval,
            other_approval.review()?.as_bytes(),
        )?;
        let delivery = ContractorResponses {
            route,
            approval: approval.clone(),
            credential: SubscriptionCredential::new(
                "synthetic account".into(),
                zeroize::Zeroizing::new("synthetic-access".into()),
                jsonwebtoken::get_current_timestamp().saturating_add(60),
            ),
        };

        for (execution, bound_execution, bound_approval) in [
            (native, native, native_approval),
            (other, other, other_approval),
            (other, contractor, approval),
        ] {
            let mut journal =
                Ledger::open_for_launch(&path)?.bind_inference(bound_execution, bound_approval)?;
            let mut worker = Vec::new();
            let denied = delivery
                .relay(&path, execution, &mut journal, &mut worker, |_| {
                    panic!("a mismatched journal reached artifact validation")
                })
                .unwrap_err();
            assert_eq!(
                denied.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                denied.to_string(),
                "inference journal does not match the reviewed recipient and execution"
            );
            assert!(worker.is_empty());
            assert_eq!(journal.usage()?, Usage::default());
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            ledger.program_inference_request_budget(scope.program)?,
            (None, 0)
        );
        assert!(ledger.artifacts()?.is_empty());
        Ok(())
    }

    #[test]
    fn contractor_expired_at_dispatch_charges_the_reservation_without_sending() -> Result<()> {
        use crate::responses::{ContractorResponses, SubscriptionCredential};

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        let scope = Scope {
            program: "Contractor expiry",
            cell: "Work",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let (route, listener) = crate::signin::no_dispatch_responses()?;
        let (execution, approval) = reviewed_program_fixture_for(
            &mut ledger,
            scope,
            program_budget_capsule(1)?,
            true,
            route.endpoint(),
            42,
        )?;
        let mut journal =
            Ledger::open_for_launch(&path)?.bind_inference(execution, approval.clone())?;
        let cutoff = jsonwebtoken::get_current_timestamp() + 60;
        let delivery = ContractorResponses {
            route,
            approval,
            credential: SubscriptionCredential::new(
                "synthetic account".into(),
                zeroize::Zeroizing::new("synthetic-access".into()),
                cutoff,
            ),
        };
        let mut worker = Vec::new();
        let mut times = [cutoff - 1, cutoff].into_iter();
        let denied = delivery
            .relay_with_clock(
                &path,
                execution,
                &mut journal,
                &mut worker,
                |_| panic!("an expired recipient reached artifact validation"),
                || times.next().expect("exactly two credential checks"),
            )
            .unwrap_err();
        assert_eq!(
            denied.to_string(),
            "Contractor subscription runtime, account, destination, or credential differs from review"
        );
        assert!(times.next().is_none());
        assert!(worker.is_empty());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            journal.usage()?,
            Usage {
                unconfirmed_requests: 1,
                ..Usage::default()
            }
        );
        assert!(reserve_program_fixture(&mut journal).is_err());
        assert!(ledger.artifacts()?.is_empty());
        Ok(())
    }

    #[test]
    fn managed_inference_refuses_provider_dispatch_without_a_writable_journal() -> Result<()> {
        use crate::responses::{ContractorResponses, ResponsesProvider, SubscriptionCredential};
        use area51::agent::{ModelInput, ModelProvider};
        use std::time::Duration;

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Synthetic inference journal outage",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let (route, listener) = crate::signin::no_dispatch_responses()?;
        let (native, native_approval) = reviewed_program_fixture_for(
            &mut ledger,
            scope,
            program_budget_capsule(1)?,
            false,
            route.endpoint(),
            42,
        )?;
        let (contractor, contractor_approval) = reviewed_program_fixture_for(
            &mut ledger,
            scope,
            program_budget_capsule(2)?,
            true,
            route.endpoint(),
            42,
        )?;
        let open = |execution, approval| -> Result<InferenceJournal> {
            let journal = Ledger::open_for_launch(&path)?.bind_inference(execution, approval)?;
            journal.ledger.0.busy_timeout(Duration::ZERO)?;
            Ok(journal)
        };
        let credential = || {
            SubscriptionCredential::new(
                "synthetic account".into(),
                zeroize::Zeroizing::new("synthetic-access".into()),
                jsonwebtoken::get_current_timestamp().saturating_add(60),
            )
        };
        let mut provider = ResponsesProvider::subscription(
            route.clone(),
            open(native, native_approval)?,
            credential(),
        )?
        .with_stop_watch(&path, native)?;
        let mut contractor_journal = open(contractor, contractor_approval.clone())?;
        let delivery = ContractorResponses {
            route,
            approval: contractor_approval,
            credential: credential(),
        };

        // Keep the authorization database readable while its writer is unavailable.
        let unavailable = ledger.lock_synthetic_inference_writer()?;
        let native_failure = provider
            .stream(
                ModelInput {
                    capsule: &program_budget_capsule(1)?,
                    previous_result: None,
                },
                &mut |_| panic!("unavailable native journal emitted a model event"),
            )
            .unwrap_err();
        assert_eq!(native_failure.to_string(), "database is locked");
        assert_eq!(provider.usage, Usage::default());

        let mut worker = Vec::new();
        let contractor_failure = delivery
            .relay(
                &path,
                contractor,
                &mut contractor_journal,
                &mut worker,
                |_| panic!("unavailable Contractor journal reached artifact validation"),
            )
            .unwrap_err();
        let sqlite = contractor_failure
            .downcast_ref::<rusqlite::Error>()
            .unwrap();
        assert_eq!(
            sqlite.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        assert!(worker.is_empty());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        unavailable.rollback()?;

        let reopened = Ledger::open_read_only(&path)?;
        assert_eq!(reopened.inference_usage(native)?, Usage::default());
        assert_eq!(reopened.inference_usage(contractor)?, Usage::default());
        assert_eq!(
            reopened.program_inference_request_budget(scope.program)?,
            (None, 0)
        );
        assert!(reopened.artifacts()?.is_empty());
        Ok(())
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RelayBoundary {
        Complete,
        RevokeAfterControl,
        RevokeAfterArtifact,
        AuthorizationReadOutage,
    }

    struct RelayRecorder {
        bytes: Vec<u8>,
        revoke: Option<(usize, Ledger, i64)>,
    }

    impl std::io::Write for RelayRecorder {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.bytes.extend_from_slice(bytes);
            if let Some((offset, _, _)) = &self.revoke
                && self.bytes.len() >= *offset
            {
                let (_, mut ledger, execution) = self.revoke.take().unwrap();
                ledger
                    .request_director_stop(execution)
                    .map_err(|error| std::io::Error::other(error.to_string()))?;
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn contractor_rechecks_authority_between_frames_and_preserves_confirmed_usage() -> Result<()> {
        for boundary in [
            RelayBoundary::Complete,
            RelayBoundary::RevokeAfterControl,
            RelayBoundary::RevokeAfterArtifact,
            RelayBoundary::AuthorizationReadOutage,
        ] {
            check_contractor_relay_boundary(boundary)?;
        }
        Ok(())
    }

    fn check_contractor_relay_boundary(boundary: RelayBoundary) -> Result<()> {
        use crate::responses::{
            ContractorResponses, SubscriptionCredential, contractor_artifact_events,
        };
        use area51::protocol::{self, CONTRACTOR_STREAM, CONTRACTOR_STREAM_END};

        const ARTIFACT: &str = "synthetic relay artifact canary";
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Contractor relay boundaries",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.set_program_inference_token_limit(scope.program, 128)?;
        let capsule = program_budget_capsule(1)?;
        let mut request: serde_json::Value =
            serde_json::from_slice(&protocol::contractor_request(Some(&capsule)))?;
        request["model"] = serde_json::json!("fixture");
        let (route, server) = crate::signin::synthetic_contractor_responses(
            serde_json::to_vec(&request)?,
            ARTIFACT.into(),
            None,
        )?;
        let (execution, approval) =
            reviewed_program_fixture_for(&mut ledger, scope, capsule, true, route.endpoint(), 42)?;
        let mut journal =
            Ledger::open_for_launch(&path)?.bind_inference(execution, approval.clone())?;
        let delivery = ContractorResponses {
            route,
            approval,
            credential: SubscriptionCredential::new(
                "synthetic account".into(),
                zeroize::Zeroizing::new("synthetic-access".into()),
                jsonwebtoken::get_current_timestamp().saturating_add(60),
            ),
        };

        let mut expected = Vec::new();
        if boundary != RelayBoundary::AuthorizationReadOutage {
            for event in contractor_artifact_events(ARTIFACT, 12, 5) {
                expected.push(CONTRACTOR_STREAM);
                protocol::write_bounded_bytes(
                    &mut expected,
                    format!("data: {event}\n").as_bytes(),
                )?;
                if (boundary == RelayBoundary::RevokeAfterControl
                    && event["type"] == "response.created")
                    || (boundary == RelayBoundary::RevokeAfterArtifact
                        && event["type"] == "response.output_text.delta")
                {
                    break;
                }
                expected.push(CONTRACTOR_STREAM);
                protocol::write_bounded_bytes(&mut expected, b"\n")?;
            }
            if boundary == RelayBoundary::Complete {
                expected.push(CONTRACTOR_STREAM_END);
            }
        }
        let revoke = if matches!(
            boundary,
            RelayBoundary::RevokeAfterControl | RelayBoundary::RevokeAfterArtifact
        ) {
            Some((expected.len(), Ledger::open_for_launch(&path)?, execution))
        } else {
            None
        };
        let mut broker = RelayRecorder {
            bytes: Vec::new(),
            revoke,
        };
        let result = delivery.relay(&path, execution, &mut journal, &mut broker, |artifact| {
            assert_eq!(artifact, ARTIFACT.as_bytes());
            if boundary == RelayBoundary::AuthorizationReadOutage {
                // The fixture's read dependency becomes unavailable only after confirmation.
                ledger.0.execute_batch(
                    "ALTER TABLE execution_revocations RENAME TO relay_fixture_revocations;",
                )?;
            }
            Ok(())
        });
        server
            .join()
            .map_err(|_| "synthetic Contractor provider panicked")??;
        assert_eq!(broker.bytes, expected);
        match boundary {
            RelayBoundary::Complete => assert_eq!(result?, ARTIFACT),
            RelayBoundary::RevokeAfterControl | RelayBoundary::RevokeAfterArtifact => {
                let denied = result.unwrap_err().downcast::<std::io::Error>().unwrap();
                assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
                assert_eq!(denied.to_string(), "execution authority is inactive");
            }
            RelayBoundary::AuthorizationReadOutage => {
                let outage = result.unwrap_err().downcast::<std::io::Error>().unwrap();
                assert_eq!(outage.kind(), std::io::ErrorKind::Other);
                assert!(
                    outage
                        .to_string()
                        .contains("no such table: execution_revocations")
                );
                ledger.0.execute_batch(
                    "ALTER TABLE relay_fixture_revocations RENAME TO execution_revocations;",
                )?;
            }
        }
        if boundary == RelayBoundary::RevokeAfterControl {
            assert!(
                !broker
                    .bytes
                    .windows(ARTIFACT.len())
                    .any(|bytes| bytes == ARTIFACT.as_bytes())
            );
        }
        drop(journal);
        let reopened = Ledger::open_read_only(&path)?;
        assert_eq!(
            reopened.inference_usage(execution)?,
            Usage {
                input: 12,
                output: 5,
                completed_requests: 1,
                unconfirmed_requests: 0
            }
        );
        assert_eq!(
            reopened.program_inference_token_usage(scope.program)?,
            ProgramInferenceTokenUsage {
                limit: Some(128),
                confirmed: 17,
                ..Default::default()
            }
        );
        assert!(reopened.artifacts()?.is_empty());
        Ok(())
    }

    #[test]
    fn contractor_workspace_policy_denial_holds_budget_without_releasing_worker_bytes() -> Result<()>
    {
        use crate::{
            responses::{ContractorResponses, SubscriptionCredential},
            signin::synthetic_contractor_policy_denial,
        };

        const ACCESS_TOKEN: &str = "synthetic-contractor-workspace-access";
        const ALLOWANCE: u64 = 42;
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Contractor workspace policy",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.set_program_inference_request_limit(scope.program, 3)?;
        ledger.set_program_inference_token_limit(scope.program, 128)?;

        let capsule = program_budget_capsule(1)?;
        let mut body: serde_json::Value =
            serde_json::from_slice(&area51::protocol::contractor_request(Some(&capsule)))?;
        body["model"] = serde_json::json!("fixture");
        let (route, server, observer) =
            synthetic_contractor_policy_denial(serde_json::to_vec(&body)?, ACCESS_TOKEN)?;
        let (execution, approval) = reviewed_program_fixture_for(
            &mut ledger,
            scope,
            capsule,
            true,
            route.endpoint(),
            ALLOWANCE,
        )?;
        drop(ledger);

        let mut journal =
            Ledger::open_for_launch(&path)?.bind_inference(execution, approval.clone())?;
        let transport = ContractorResponses {
            route,
            approval,
            credential: SubscriptionCredential::new(
                "synthetic account".into(),
                zeroize::Zeroizing::new(ACCESS_TOKEN.into()),
                jsonwebtoken::get_current_timestamp().saturating_add(60),
            ),
        };
        let mut broker = Vec::new();
        let mut relay = || {
            transport.relay(&path, execution, &mut journal, &mut broker, |_| {
                panic!("a denied workspace request reached artifact validation")
            })
        };
        let denial = relay();
        server
            .join()
            .map_err(|_| "synthetic Contractor policy fixture panicked")??;
        assert_eq!(
            denial.unwrap_err().to_string(),
            "Responses rejected the request (HTTP 403, structured error, code subscription_sharing_user_not_eligible)"
        );
        assert_eq!(
            relay().unwrap_err().to_string(),
            "stored inference budget exhausted or usage unconfirmed"
        );
        assert_eq!(
            observer.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(broker.is_empty());
        drop(journal);

        let reopened = Ledger::open_read_only(&path)?;
        assert_eq!(
            reopened.program_inference_request_budget(scope.program)?,
            (Some(3), 1)
        );
        assert_eq!(
            reopened.program_inference_token_usage(scope.program)?,
            ProgramInferenceTokenUsage {
                limit: Some(128),
                held: ALLOWANCE,
                ..Default::default()
            }
        );
        assert_eq!(
            reopened.inference_usage(execution)?,
            Usage {
                unconfirmed_requests: 1,
                ..Default::default()
            }
        );
        assert!(reopened.artifacts()?.is_empty());
        Ok(())
    }

    fn contractor_overage_fixture(estimated_cost: bool) -> Result<()> {
        use crate::responses::{ContractorResponses, SubscriptionCredential};

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Contractor overage",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        if estimated_cost {
            ledger.set_program_inference_cost_limit(scope.program, 16)?;
        } else {
            ledger.set_program_inference_token_limit(scope.program, 16)?;
        }
        let capsule = program_budget_capsule(1)?;
        let mut body: serde_json::Value =
            serde_json::from_slice(&area51::protocol::contractor_request(Some(&capsule)))?;
        body["model"] = serde_json::json!("fixture");
        let (route, server) = crate::signin::synthetic_contractor_responses(
            serde_json::to_vec(&body)?,
            "synthetic artifact response".into(),
            None,
        )?;
        if estimated_cost {
            cost_rate(
                &ledger,
                scope.program,
                route.endpoint(),
                1,
                1_000_000,
                1_000_000,
            )?;
        }
        let (execution, approval) =
            reviewed_program_fixture_for(&mut ledger, scope, capsule, true, route.endpoint(), 16)?;
        let transport = ContractorResponses {
            route,
            approval: approval.clone(),
            credential: SubscriptionCredential::new(
                "synthetic account".into(),
                zeroize::Zeroizing::new("synthetic-access".into()),
                jsonwebtoken::get_current_timestamp().saturating_add(60),
            ),
        };
        let mut journal = Ledger::open_for_launch(&path)?.bind_inference(execution, approval)?;
        let mut broker = Vec::new();
        let outcome = transport.relay(&path, execution, &mut journal, &mut broker, |_| {
            panic!("over-budget result reached artifact validation")
        });
        server
            .join()
            .map_err(|_| "synthetic Contractor provider panicked")??;
        assert_eq!(
            outcome.unwrap_err().to_string(),
            if estimated_cost {
                "Program estimated inference cost exceeded its admission limit"
            } else {
                TOKEN_ADMISSION_EXCEEDED
            }
        );
        assert!(broker.is_empty());
        assert!(ledger.artifacts()?.is_empty());
        assert_eq!(
            journal.usage()?,
            Usage {
                input: 12,
                output: 5,
                completed_requests: 1,
                unconfirmed_requests: 0
            }
        );
        if estimated_cost {
            assert_eq!(
                ledger.program_inference_cost_usage(scope.program)?,
                crate::ledger::ProgramInferenceCostUsage {
                    limit: Some(16),
                    confirmed_estimate: 17,
                    ..Default::default()
                }
            );
        } else {
            assert_eq!(
                ledger.program_inference_token_usage(scope.program)?,
                ProgramInferenceTokenUsage {
                    limit: Some(16),
                    confirmed: 17,
                    ..Default::default()
                }
            );
        }
        Ok(())
    }

    fn cost_rate(
        ledger: &Ledger,
        program: &str,
        endpoint: &str,
        revision: u32,
        input: u64,
        output: u64,
    ) -> Result<()> {
        ledger.add_program_inference_cost_rate(
            program,
            crate::ledger::InferenceCostRate {
                account: "synthetic account",
                model: "fixture",
                endpoint,
                revision,
                input,
                output,
            },
        )
    }

    #[test]
    fn estimated_cost_serializes_holds_and_preserves_rate_revision_on_confirmation() -> Result<()> {
        use crate::ledger::ProgramInferenceCostUsage;
        use std::{sync::Barrier, thread};

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Estimated cost",
            cell: "Work",
        };
        let endpoint = "https://127.0.0.1:1234/v1/responses";
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.set_program_inference_cost_limit(scope.program, 100)?;
        cost_rate(&ledger, scope.program, endpoint, 1, 500_000, 2_000_000)?;
        let (native_run, native_approval) = reviewed_program_fixture(&mut ledger, scope, 1, false)?;
        let (contractor_run, contractor_approval) =
            reviewed_program_fixture(&mut ledger, scope, 2, true)?;
        let mut native =
            Ledger::open_for_launch(&path)?.bind_inference(native_run, native_approval)?;
        let mut contractor =
            Ledger::open_for_launch(&path)?.bind_inference(contractor_run, contractor_approval)?;
        let ready = Barrier::new(2);
        let (native_result, contractor_result) = thread::scope(|workers| {
            let first = workers.spawn(|| {
                ready.wait();
                reserve_program_fixture(&mut native).map_err(|error| error.to_string())
            });
            let second = workers.spawn(|| {
                ready.wait();
                reserve_program_fixture(&mut contractor).map_err(|error| error.to_string())
            });
            (
                first.join().expect("native reservation thread"),
                second.join().expect("Contractor reservation thread"),
            )
        });
        let (winner, retry, receipt, denial) = match (native_result, contractor_result) {
            (Ok(receipt), Err(denial)) => (&native, &mut contractor, receipt, denial),
            (Err(denial), Ok(receipt)) => (&contractor, &mut native, receipt, denial),
            other => panic!("exactly one estimated cost hold must fit: {other:?}"),
        };
        assert_eq!(
            denial,
            "Program estimated inference cost admission limit exhausted"
        );
        assert_eq!(
            ledger.program_inference_cost_usage(scope.program)?,
            ProgramInferenceCostUsage {
                limit: Some(100),
                held_estimate: 84,
                ..Default::default()
            }
        );
        assert!(cost_rate(&ledger, scope.program, endpoint, 1, 0, 0).is_err());
        cost_rate(&ledger, scope.program, endpoint, 2, 1_000_000, 2_000_000)?;
        assert!(ledger.0.execute(
            "UPDATE program_inference_cost_rates SET input_micro_usd_per_million = 0 WHERE revision = 1",
            [],
        ).is_err());
        ledger.revoke_execution_tree(winner.execution)?;
        assert!(reserve_program_fixture(retry).is_err());
        winner.confirm(receipt, 10, 4)?;
        let next = reserve_program_fixture(retry)?;
        assert_eq!(
            ledger.program_inference_cost_usage(scope.program)?,
            ProgramInferenceCostUsage {
                limit: Some(100),
                confirmed_estimate: 13,
                held_estimate: 84,
                ..Default::default()
            }
        );
        retry.confirm(next, 8, 4)?;
        assert_eq!(
            ledger.program_inference_cost_usage(scope.program)?,
            ProgramInferenceCostUsage {
                limit: Some(100),
                confirmed_estimate: 29,
                ..Default::default()
            }
        );
        Ok(())
    }

    #[test]
    fn estimated_cost_migration_keeps_unpriced_history_and_requires_exact_rate_identity()
    -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Previously unpriced",
            cell: "Work",
        };
        let endpoint = "https://127.0.0.1:1234/v1/responses";
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let (first, approval) = reviewed_program_fixture(&mut ledger, scope, 1, false)?;
        let mut first = Ledger::open_for_launch(&path)?.bind_inference(first, approval)?;
        let receipt = reserve_program_fixture(&mut first)?;
        first.confirm(receipt, 8, 4)?;
        drop(first);
        ledger.0.execute_batch(
            "DROP TABLE director_claude_login_claims; DROP TABLE inference_cost_holds;
             DROP TABLE program_inference_cost_rates;
             DROP TABLE program_inference_cost_limits;
             ALTER TABLE director_assignment_reviews DROP COLUMN component_preset;
             DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics;
             PRAGMA user_version = 39;",
        )?;
        drop(ledger);

        let mut ledger = Ledger::create_or_open(&path)?;
        assert_eq!(
            ledger
                .program_inference_cost_usage(scope.program)?
                .unpriced_requests,
            1
        );
        ledger.set_program_inference_cost_limit(scope.program, 200)?;
        cost_rate(&ledger, scope.program, endpoint, 1, 500_000, 2_000_000)?;
        let (second, approval) = reviewed_program_fixture(&mut ledger, scope, 2, false)?;
        let mut second = Ledger::open_for_launch(&path)?.bind_inference(second, approval)?;
        assert_eq!(
            reserve_program_fixture(&mut second)
                .unwrap_err()
                .to_string(),
            "Program estimated inference cost includes requests without a recorded rate"
        );
        assert_eq!(second.usage()?, Usage::default());
        let tx = rusqlite::Transaction::new_unchecked(&ledger.0, TransactionBehavior::Immediate)?;
        for (account, model, reviewed_endpoint) in [
            ("another account", "fixture", endpoint),
            ("synthetic account", "different", endpoint),
            (
                "synthetic account",
                "fixture",
                "https://127.0.0.1:9876/v1/responses",
            ),
        ] {
            let approval = SubscriptionApproval::new(
                &program_budget_capsule(3)?,
                account,
                model,
                reviewed_endpoint,
                1,
                42,
            )?;
            assert!(
                super::super::inference_cost::reserve(&tx, scope.program, &approval, 42)
                    .is_err_and(|error| error.to_string()
                        == "exact inference recipient has no Director-defined Program cost rate")
            );
        }
        tx.rollback()?;
        assert_eq!(
            ledger
                .program_inference_cost_usage(scope.program)?
                .unpriced_requests,
            1
        );
        Ok(())
    }

    #[test]
    fn program_request_budget_serializes_native_and_contractor_reservations() -> Result<()> {
        use std::{sync::Barrier, thread};

        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Budgeted",
            cell: "Work",
        };
        let independent = Scope {
            program: "Independent",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        for placement in [scope, independent] {
            ledger.create_program(placement.program)?;
            ledger.create_cell(placement.program, placement.cell)?;
            ledger.set_program_inference_request_limit(placement.program, 1)?;
        }

        let (native, native_approval) = reviewed_program_fixture(&mut ledger, scope, 1, false)?;
        let (contractor, contractor_approval) =
            reviewed_program_fixture(&mut ledger, scope, 2, true)?;
        let (retry, retry_approval) = reviewed_program_fixture(&mut ledger, scope, 3, false)?;
        let (independent_run, independent_approval) =
            reviewed_program_fixture(&mut ledger, independent, 4, true)?;
        let mut native = Ledger::open_for_launch(&path)?.bind_inference(native, native_approval)?;
        let mut contractor =
            Ledger::open_for_launch(&path)?.bind_inference(contractor, contractor_approval)?;
        let ready = Barrier::new(2);
        let outcomes = thread::scope(|workers| {
            let first = workers.spawn(|| {
                ready.wait();
                reserve_program_fixture(&mut native).map_err(|error| error.to_string())
            });
            let second = workers.spawn(|| {
                ready.wait();
                reserve_program_fixture(&mut contractor).map_err(|error| error.to_string())
            });
            [
                first.join().expect("native reservation thread"),
                second.join().expect("Contractor reservation thread"),
            ]
        });
        let [allowed] = outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().ok())
            .collect::<Vec<_>>()[..]
        else {
            panic!("exactly one reservation must succeed: {outcomes:?}");
        };
        assert_eq!(
            outcomes
                .iter()
                .filter_map(|outcome| outcome.as_ref().err())
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["Program inference request budget exhausted"]
        );
        assert_eq!(
            ledger.program_inference_request_budget(scope.program)?,
            (Some(1), 1)
        );
        let mut retry = Ledger::open_for_launch(&path)?.bind_inference(retry, retry_approval)?;
        assert_eq!(
            reserve_program_fixture(&mut retry).unwrap_err().to_string(),
            "Program inference request budget exhausted"
        );

        let winner = if outcomes[0].is_ok() {
            &native
        } else {
            &contractor
        };
        assert_eq!(winner.usage()?.unconfirmed_requests, 1);
        assert_eq!(winner.confirm(*allowed, 8, 4)?.completed_requests, 1);
        ledger.revoke_execution_tree(winner.execution)?;
        assert_eq!(
            reserve_program_fixture(&mut retry).unwrap_err().to_string(),
            "Program inference request budget exhausted"
        );
        assert_eq!(
            ledger.program_inference_request_budget(scope.program)?,
            (Some(1), 1)
        );
        let mut independent = Ledger::open_for_launch(&path)?
            .bind_inference(independent_run, independent_approval)?;
        reserve_program_fixture(&mut independent)?;
        assert_eq!(
            ledger.program_inference_request_budget("Independent")?,
            (Some(1), 1)
        );

        ledger.set_program_inference_request_limit(scope.program, 2)?;
        reserve_program_fixture(&mut retry)?;
        assert_eq!(
            ledger.program_inference_request_budget(scope.program)?,
            (Some(2), 2)
        );
        Ok(())
    }

    #[test]
    fn program_request_budget_migrates_v37_and_counts_existing_reservations() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("state");
        let scope = Scope {
            program: "Prior Program",
            cell: "Work",
        };
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let (existing, approval) = reviewed_program_fixture(&mut ledger, scope, 1, false)?;
        let mut journal =
            Ledger::open_for_launch(&path)?.bind_inference(existing, approval.clone())?;
        reserve_program_fixture(&mut journal)?;
        drop(journal);
        ledger.0.execute_batch(
            "DROP TABLE director_claude_login_claims; DROP TABLE inference_cost_holds; DROP TABLE program_inference_cost_rates; DROP TABLE program_inference_cost_limits; DROP TABLE inference_token_holds; DROP TABLE program_inference_token_limits; DROP TABLE program_inference_request_limits;
             DROP INDEX execution_cells_program_idx;
             DROP INDEX inference_requests_execution_idx;
             ALTER TABLE director_assignment_reviews DROP COLUMN component_preset;
             DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics;
             PRAGMA user_version = 37;",
        )?;
        drop(ledger);

        let mut ledger = Ledger::create_or_open(&path)?;
        assert_eq!(
            ledger.program_inference_request_budget(scope.program)?,
            (None, 1)
        );
        assert_eq!(ledger.inference_usage(existing)?.unconfirmed_requests, 1);
        Ledger::open_for_launch(&path)?.bind_inference(existing, approval)?;
        let (next, next_approval) = reviewed_program_fixture(&mut ledger, scope, 2, false)?;
        let mut next = Ledger::open_for_launch(&path)?.bind_inference(next, next_approval)?;
        for limit in [0, 1] {
            ledger.set_program_inference_request_limit(scope.program, limit)?;
            assert_eq!(
                reserve_program_fixture(&mut next).unwrap_err().to_string(),
                "Program inference request budget exhausted"
            );
        }
        assert_eq!(
            ledger.program_inference_request_budget(scope.program)?,
            (Some(1), 1)
        );
        ledger.set_program_inference_request_limit(scope.program, 2)?;
        reserve_program_fixture(&mut next)?;
        Ok(())
    }

    #[test]
    fn named_source_reservation_requires_exact_acknowledged_disclosure_from_this_run() -> Result<()>
    {
        use crate::{ledger::AssignmentGrants, responses::ManagedInferenceReview};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        let scope = Scope {
            program: "Synthetic program",
            cell: "Clamp",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )?;
        let source = NamedSourceRevision::new("contract.rs", 7)?;
        let hidden = NamedSourceRevision::new("private.rs", 9)?;
        ledger.publish_named_source(scope, &source, "Reviewed contract.")?;
        ledger.publish_named_source(scope, &hidden, "Worker-only canary.")?;
        let bundle = ledger.reviewable_source_bundle(scope, &[source.clone(), hidden.clone()])?;
        let digest = [1; 32];
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &digest,
            AssignmentGrants {
                source_bundle: &bundle,
                ..AssignmentGrants::default()
            },
        )?;
        let first = ledger.begin_director_execution(&capsule, scope, 100, "a51-source01", None)?;
        let second = ledger.begin_director_execution(&capsule, scope, 101, "a51-source02", None)?;
        for execution in [first, second] {
            ledger.reserve_source_bundle(execution, &bundle)?;
            ledger.acknowledge(execution)?;
        }
        ledger.acknowledge_source_bundle(first, bundle.len())?;
        let approval = SubscriptionApproval::new(
            &capsule,
            "synthetic account",
            "fixture",
            "https://127.0.0.1:1234/v1/responses",
            2,
            42,
        )?
        .with_managed_review(ManagedInferenceReview {
            director: [0; 16],
            assignment_review: digest,
            package_manifest: [2; 32],
            policy: 1,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: vec![bundle[0].clone()],
            search_named_source: false,
        });
        let legacy = approval.review()?;
        assert_eq!(
            crate::package_release::digest_hex(&Sha256::digest(&legacy)),
            "e0e86d90a2b4962f66765cccc496de50e55f1497f624a88c36f4c8f3b8e377a0"
        );
        assert!(!legacy.contains("workspace.search_named_source"));
        ledger.approve_inference(&capsule, &approval, legacy.as_bytes())?;
        let mut unreviewed =
            Ledger::open_for_launch(&path)?.bind_inference(first, approval.clone())?;
        assert!(
            unreviewed
                .begin_named_source_match_request(b"not authorized", &source)
                .is_err()
        );
        let mut review = approval.managed_review().unwrap().clone();
        review.search_named_source = true;
        let approval = approval.with_managed_review(review);
        assert!(
            ledger
                .approve_inference(&capsule, &approval, legacy.as_bytes())
                .is_err()
        );
        ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
        let mut journal = Ledger::open_for_launch(&path)?.bind_inference(second, approval)?;
        assert_eq!(
            journal
                .begin_named_source_match_request(b"projection request", &source)
                .unwrap_err()
                .to_string(),
            "named source result has no exact acknowledged worker disclosure"
        );
        let begin = |journal: &mut InferenceJournal, target: &NamedSourceRevision, bytes: &[u8]| {
            journal.begin_named_source_request(b"serialized request", target, bytes)
        };
        assert_eq!(
            begin(&mut journal, &source, b"Reviewed contract.")
                .unwrap_err()
                .to_string(),
            "named source result has no exact acknowledged worker disclosure"
        );
        ledger.acknowledge_source_bundle(second, bundle.len())?;
        assert!(begin(&mut journal, &source, b"Changed contract.").is_err());
        assert!(begin(&mut journal, &hidden, b"Worker-only canary.").is_err());
        assert!(
            journal
                .begin_named_source_match_request(b"projection request", &hidden)
                .is_err()
        );
        assert!(
            journal
                .begin_named_source_match_request(
                    b"projection request",
                    &NamedSourceRevision::new(source.name(), source.revision() + 1)?
                )
                .is_err()
        );
        assert_eq!(ledger.inference_usage(second)?, Usage::default());
        let receipt = begin(&mut journal, &source, b"Reviewed contract.")?;
        journal.confirm(receipt, 1, 1)?;
        let receipt = journal.begin_named_source_match_request(b"projection request", &source)?;
        let recorded: (i64, Vec<u8>) = ledger.0.query_row(
            "SELECT d.execution, q.request_digest
             FROM inference_named_source_disclosures AS n
             JOIN named_source_disclosures AS d ON d.id = n.disclosure
             JOIN inference_requests AS q ON q.id = n.request
             WHERE n.request = ?1",
            [receipt],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(
            recorded,
            (second, Sha256::digest(b"projection request").to_vec())
        );
        assert!(
            ledger
                .0
                .execute(
                    "DELETE FROM inference_named_source_disclosures WHERE request = ?1",
                    [receipt]
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn migrates_v15_and_enforces_exact_review_and_durable_usage() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("ledger");
        let mut ledger = Ledger::create_or_open(&path)?;
        let scope = Scope {
            program: "Synthetic program",
            cell: "Clamp",
        };
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )?;
        ledger.approve_all(&[(&capsule, scope)], None)?;
        ledger.0.execute_batch("DROP TABLE director_claude_login_claims; DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; ALTER TABLE assembly_runs DROP COLUMN guest_diagnostics; DROP TABLE director_component_passes; DROP TABLE inference_named_source_disclosures; DROP TABLE named_source_disclosures; DROP TABLE named_source_grants; DROP TABLE named_source_revisions; DROP TABLE director_execution_recoveries; DROP TABLE inference_cost_holds; DROP TABLE program_inference_cost_rates; DROP TABLE program_inference_cost_limits; DROP TABLE inference_token_holds; DROP TABLE program_inference_token_limits; DROP TABLE program_inference_request_limits; DROP TABLE program_memory_limits; DROP TABLE program_worker_limits; DROP TABLE director_assembly_feedback_sends; DROP TABLE director_assembly_feedback; DROP TABLE director_assembly_inputs; DROP TABLE director_source_disclosures; DROP TABLE director_source_grants; DROP TABLE director_source_revisions; DROP TABLE inference_archive_disclosures; DROP TABLE director_commission_reservations; DROP TABLE director_commission_budgets; DROP TABLE director_contractor_runs; DROP TABLE director_contractor_reviews; DROP TABLE director_checkpoint_reviews; DROP TABLE director_checkpoint_restrictions; DROP TABLE director_information_clearances; DROP TABLE director_information_requests; DROP TABLE director_archive_proposal_grants; DROP TABLE director_commission_denials; DROP TABLE director_commission_reviews; DROP TRIGGER director_release_no_update; DROP TRIGGER director_release_no_delete; DROP TABLE director_release_denials; DROP TABLE director_release_reviews; DROP TABLE director_execution_runs; DROP TABLE director_assignment_reviews; DROP TABLE director_mission_revisions; DROP TABLE inference_completions; DROP TABLE inference_requests; DROP TABLE inference_bindings; DROP TABLE inference_approvals; PRAGMA user_version = 15;")?;
        drop(ledger);
        let mut ledger = Ledger::create_or_open(&path)?;
        assert_eq!(ledger.approved_capsule(&capsule, scope)?, capsule);
        let selected = SubscriptionApproval::new(
            &capsule,
            "account",
            "model",
            "https://127.0.0.1:1234/v1/responses",
            3,
            40,
        )?;
        let review = selected.review()?;
        let execution = ledger.begin_disclosure(&capsule, scope, 1, None)?;
        assert!(
            Ledger::open_for_launch(&path)?
                .bind_inference(execution, selected.clone())
                .is_err()
        );
        assert!(
            ledger
                .approve_inference(&capsule, &selected, b"altered approval")
                .is_err()
        );
        let selected_id = ledger.approve_inference(&capsule, &selected, review.as_bytes())?;
        assert_eq!(
            ledger.native_recipient_review(selected_id, &capsule, None)?,
            review.as_bytes()
        );
        assert!(
            ledger
                .native_recipient_review(selected_id, &capsule, Some(execution))
                .is_err()
        );
        let changed = SubscriptionApproval::new(
            &capsule,
            "account",
            "other-model",
            "https://127.0.0.1:1234/v1/responses",
            3,
            40,
        )?;
        assert!(
            Ledger::open_for_launch(&path)?
                .bind_inference(execution, changed)
                .is_err()
        );
        let mut journal =
            Ledger::open_for_launch(&path)?.bind_inference(execution, selected.clone())?;
        let other = ledger.begin_disclosure(&capsule, scope, 2, None)?;
        assert_eq!(
            ledger.native_recipient_review(selected_id, &capsule, Some(execution))?,
            review.as_bytes()
        );
        assert!(
            ledger
                .native_recipient_review(selected_id, &capsule, None)
                .is_err()
        );
        assert!(
            ledger
                .native_recipient_review(selected_id, &capsule, Some(other))
                .is_err()
        );
        assert!(
            Ledger::open_for_launch(&path)?
                .bind_inference(other, selected.clone())
                .is_err()
        );
        assert!(
            journal
                .begin_request(b"request before acknowledgement")
                .is_err()
        );
        ledger.acknowledge(execution)?;
        let first = journal.begin_request(b"first body")?;
        let mut competing = Ledger::open_for_launch(&path)?.bind_inference(execution, selected)?;
        assert_eq!(competing.usage()?.unconfirmed_requests, 1);
        assert!(competing.begin_request(b"overlapping body").is_err());
        assert_eq!(journal.confirm(first, 8, 4)?.completed_requests, 1);
        assert!(journal.confirm(first, 8, 4).is_err());
        let pending = competing.begin_request(b"second body")?;
        assert_eq!(journal.usage()?.unconfirmed_requests, 1);
        ledger.revoke_execution_tree(execution)?;
        assert!(competing.begin_request(b"after revocation").is_err());
        assert_eq!(journal.confirm(pending, 10, 5)?.completed_requests, 2);
        assert!(competing.begin_request(b"after recorded usage").is_err());
        Ok(())
    }
}
