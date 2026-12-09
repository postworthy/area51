//! Exact repository recipient reviews on the shared inference journal.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use area51::repository_capsule::RepositoryCapsule;
use rusqlite::OptionalExtension;
use rusqlite::{Transaction, TransactionBehavior, params};

use super::{
    Connection, InferenceJournal, Ledger, SubscriptionApproval, unused_inference_approval_id,
};
use crate::{
    Result,
    conformance::{POLICY, VerifiedNativeInstallation},
    director::VerifiedStateLease,
    director_assignment::repository::require_installation_review,
    ledger::{ApprovedRepositoryAssignment, repository::load_approved},
    package_release::{InstalledGeneration, ReleasePurpose},
};

mod queue;
pub(in crate::ledger) use queue::{AUTO_QUEUE_SCHEMA, QUEUE_SCHEMA};
pub(crate) use queue::{RepositoryQueueClaim, RepositoryQueueLaunch};

pub(super) struct BoundRepository {
    state: PathBuf,
    generation: Arc<InstalledGeneration>,
    capsule: RepositoryCapsule,
    inference_approval: i64,
    pub(super) dispatch_execution: i64,
    claim: Option<RepositoryQueueClaim>,
}

// The binding and all charges remain on the original execution. This link
// records the actual dispatch identity for requests sent by a successor.
pub(in crate::ledger) const CUTOVER_DISPATCH_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_inference_cutover_dispatches (
    receipt INTEGER PRIMARY KEY REFERENCES inference_requests(id),
    execution INTEGER NOT NULL REFERENCES hangar_cutover_successors(execution)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_inference_dispatch_no_update
    BEFORE UPDATE ON repository_inference_cutover_dispatches
    BEGIN SELECT RAISE(ABORT, 'inference dispatch evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_inference_dispatch_no_delete
    BEFORE DELETE ON repository_inference_cutover_dispatches
    BEGIN SELECT RAISE(ABORT, 'inference dispatch evidence is retained'); END;";

pub(in crate::ledger) const TOOL_RESULT_DISCLOSURE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_tool_result_disclosures (
    request INTEGER PRIMARY KEY REFERENCES inference_requests(id),
    execution INTEGER NOT NULL REFERENCES executions(id),
    activation BLOB NOT NULL REFERENCES hangar_environment_requests(request),
    projection_sha256 BLOB NOT NULL CHECK(length(projection_sha256)=32),
    projection_bytes INTEGER NOT NULL CHECK(projection_bytes>0)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_tool_result_disclosure_fixed
    BEFORE UPDATE ON repository_tool_result_disclosures
    BEGIN SELECT RAISE(ABORT, 'tool result disclosure evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_tool_result_disclosure_retained
    BEFORE DELETE ON repository_tool_result_disclosures
    BEGIN SELECT RAISE(ABORT, 'tool result disclosure evidence is retained'); END;";

pub(in crate::ledger) const REPOSITORY_TOOL_REVOCATIONS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS hangar_tool_revocations (
    request BLOB PRIMARY KEY REFERENCES hangar_environment_requests(request),
    revoked_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE IF NOT EXISTS repository_recipient_revocations (
    approval INTEGER PRIMARY KEY REFERENCES repository_inference_queue_recipients(approval),
    revoked_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER IF NOT EXISTS hangar_tool_revocation_fixed BEFORE UPDATE ON hangar_tool_revocations
    BEGIN SELECT RAISE(ABORT,'tool revocation is immutable'); END;
CREATE TRIGGER IF NOT EXISTS hangar_tool_revocation_retained BEFORE DELETE ON hangar_tool_revocations
    BEGIN SELECT RAISE(ABORT,'tool revocation is retained'); END;
CREATE TRIGGER IF NOT EXISTS repository_recipient_revocation_fixed BEFORE UPDATE ON repository_recipient_revocations
    BEGIN SELECT RAISE(ABORT,'recipient revocation is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_recipient_revocation_retained BEFORE DELETE ON repository_recipient_revocations
    BEGIN SELECT RAISE(ABORT,'recipient revocation is retained'); END;";

pub(super) fn deny_repository_on_legacy_route(approval: &SubscriptionApproval) -> Result<()> {
    if approval.repository_review().is_some()
        || RepositoryCapsule::has_discriminator(approval.capsule_bytes())
    {
        return Err("repository recipient approval requires the repository inference route".into());
    }
    Ok(())
}

impl Ledger {
    pub(crate) fn revoke_repository_recipient(
        &self,
        director: [u8; 16],
        approval: i64,
    ) -> Result<()> {
        crate::ledger::require_catalog_origin(
            &self.0,
            crate::ledger::DIRECTOR_APPLICATION_ID,
            Some(director),
        )?;
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "INSERT INTO repository_recipient_revocations(approval)
             SELECT approval FROM repository_inference_queue_recipients WHERE approval=?1 AND director=?2
             ON CONFLICT DO NOTHING", params![approval, director],
        )?;
        if changed != 1 {
            return Err("no current repository recipient approval in this Director state".into());
        }
        tx.execute(
            "UPDATE repository_inference_queue SET state='cancelled',finished_at=unixepoch()
            WHERE approval=?1 AND director=?2 AND state='queued'",
            params![approval, director],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn approve_repository_inference(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        approval: &SubscriptionApproval,
        reviewed: &[u8],
        installation: &VerifiedNativeInstallation,
    ) -> Result<i64> {
        self.approve_repository_inference_with_launch(
            director,
            approved,
            approval,
            reviewed,
            installation,
            None,
        )
    }

    pub(crate) fn approve_repository_inference_with_launch(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        approval: &SubscriptionApproval,
        reviewed: &[u8],
        installation: &VerifiedNativeInstallation,
        launch: Option<&RepositoryQueueLaunch>,
    ) -> Result<i64> {
        if approval.review()?.as_bytes() != reviewed {
            return Err("repository inference approval differs from reviewed preview".into());
        }
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let current = require_assignment(&tx, approval, &approved.capsule)?;
        if &current != approved {
            return Err(
                "repository inference approval differs from the selected Assignment".into(),
            );
        }
        require_runtime(director, &current, approval, installation)?;
        tx.execute(
            "INSERT INTO inference_approvals (manifest, capsule) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            params![reviewed, approval.capsule_bytes()],
        )?;
        let id = tx.query_row(
            "SELECT id FROM inference_approvals WHERE manifest = ?1 AND capsule = ?2",
            params![reviewed, approval.capsule_bytes()],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO repository_inference_queue_recipients (approval,director,assignment,account_key)
             VALUES (?1,?2,?3,?4) ON CONFLICT(approval) DO NOTHING",
            params![id,director,approved.capsule.assignment(),approval.repository_queue_account_key()],
        )?;
        require_unrevoked_recipient(&tx, id)?;
        if let Some(launch) = launch {
            let descriptor = serde_json::to_vec(launch)?;
            tx.execute(
                "INSERT INTO repository_inference_launch_descriptors(approval,descriptor)
                 VALUES (?1,?2) ON CONFLICT(approval) DO NOTHING",
                params![id, descriptor],
            )?;
            let exact: bool = tx.query_row(
                "SELECT descriptor=?2 FROM repository_inference_launch_descriptors WHERE approval=?1",
                params![id, descriptor],
                |row| row.get(0),
            )?;
            if !exact {
                return Err("repository approval already has a different launch descriptor".into());
            }
        }
        tx.commit()?;
        Ok(id)
    }

    pub(crate) fn require_unused_repository_inference(
        &self,
        approval: &SubscriptionApproval,
    ) -> Result<i64> {
        let capsule = RepositoryCapsule::from_bytes(approval.capsule_bytes())?;
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        require_assignment(&tx, approval, &capsule)?;
        let id = unused_inference_approval_id(&tx, approval)?;
        require_unrevoked_recipient(&tx, id)?;
        tx.commit()?;
        Ok(id)
    }

    #[cfg(test)]
    pub(crate) fn bind_repository_inference(
        self,
        execution: i64,
        approval: SubscriptionApproval,
        installation: &VerifiedNativeInstallation,
    ) -> Result<InferenceJournal> {
        self.bind_repository_inference_with_claim(execution, approval, installation, None)
    }

    pub(crate) fn bind_repository_inference_with_claim(
        mut self,
        execution: i64,
        approval: SubscriptionApproval,
        installation: &VerifiedNativeInstallation,
        claim: Option<&RepositoryQueueClaim>,
    ) -> Result<InferenceJournal> {
        let state = self
            .0
            .path()
            .and_then(|name| Path::new(name).parent())
            .ok_or("repository inference requires a Director ledger path")?
            .to_owned();
        let authority = VerifiedStateLease::acquire(&state, false)?;
        let capsule = RepositoryCapsule::from_bytes(approval.capsule_bytes())?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let approved = require_assignment(&tx, &approval, &capsule)?;
        require_runtime(authority.identity, &approved, &approval, installation)?;
        require_staging(&tx, execution, &approved)?;
        let origin = cutover_inference_origin(&tx, execution)?;
        let (owner, inference_approval) = if let Some(origin) = origin {
            let inference_approval = tx.query_row(
                "SELECT approval FROM inference_bindings WHERE execution=?1",
                [origin],
                |row| row.get(0),
            )?;
            queue::require_dispatch(&tx, inference_approval, claim)?;
            if super::usage(&tx, origin)?.unconfirmed_requests != 0 {
                return Err("predecessor inference usage is unconfirmed".into());
            }
            (origin, inference_approval)
        } else {
            let inference_approval = unused_inference_approval_id(&tx, &approval)?;
            queue::require_dispatch(&tx, inference_approval, claim)?;
            let inserted = tx.execute(
                "INSERT INTO inference_bindings (execution, approval) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                params![execution, inference_approval],
            )?;
            if inserted != 1 {
                return Err(
                    "repository inference approval already belongs to an execution or recipient"
                        .into(),
                );
            }
            (execution, inference_approval)
        };
        let bound = BoundRepository {
            state,
            generation: Arc::clone(&installation.generation),
            capsule,
            inference_approval,
            dispatch_execution: execution,
            claim: claim.cloned(),
        };
        bound.require_current(&tx, owner, &approval)?;
        authority.require_current()?;
        tx.commit()?;
        Ok(InferenceJournal {
            ledger: self,
            execution: owner,
            approval,
            repository: Some(bound),
        })
    }
}

impl BoundRepository {
    pub(super) fn require_result_activation(
        &self,
        connection: &Connection,
        approval: &SubscriptionApproval,
        result: &crate::responses::repository::DisclosedToolResult,
        activation: [u8; 16],
    ) -> Result<()> {
        let policy = approval
            .repository_tool_result_policy()
            .ok_or("no reviewed tool result policy")?;
        if policy.tool != result.tool.key() || result.bytes > policy.max_bytes {
            return Err("result differs from the exact reviewed tool projection".into());
        }
        let used: u32 = connection.query_row(
            "SELECT count(*) FROM repository_tool_result_disclosures WHERE execution=?1",
            [self.dispatch_execution],
            |row| row.get(0),
        )?;
        if used >= policy.max_results {
            return Err("reviewed external tool result allowance is exhausted".into());
        }
        require_worker_activation(
            connection,
            self.dispatch_execution,
            self.capsule.assignment(),
            result.tool.key(),
            activation,
        )
    }
    pub(super) fn authority_lease(
        &self,
        approval: &SubscriptionApproval,
    ) -> Result<VerifiedStateLease> {
        let review = approval
            .repository_review()
            .ok_or("repository inference review is missing")?;
        self.generation.require_current()?;
        let lease = VerifiedStateLease::acquire(&self.state, false)?;
        if lease.identity != review.director {
            return Err("repository inference has a different current Director".into());
        }
        Ok(lease)
    }

    pub(super) fn verify_dispatch(
        &self,
        connection: &Connection,
        execution: i64,
        approval: &SubscriptionApproval,
    ) -> Result<()> {
        let authority = self.authority_lease(approval)?;
        let tx = Transaction::new_unchecked(connection, TransactionBehavior::Deferred)?;
        self.require_current(&tx, execution, approval)?;
        if approval.repository_tool_result_policy().is_some() {
            let stale: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM repository_tool_result_disclosures d
                 JOIN hangar_environment_requests activation ON activation.request=d.activation
                 JOIN inference_requests r ON r.id=d.request
                 LEFT JOIN inference_completions c ON c.request=r.id
                 WHERE d.execution=?1 AND c.request IS NULL
                   AND (activation.state != 'applied' OR activation.expires_at <= unixepoch()
                     OR EXISTS(SELECT 1 FROM hangar_tool_revocations v WHERE v.request=d.activation)))",
                [self.dispatch_execution],
                |row| row.get(0),
            )?;
            if stale {
                return Err(
                    "tool activation expired or was revoked before provider dispatch".into(),
                );
            }
        }
        authority.require_current()?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn require_current(
        &self,
        connection: &Connection,
        execution: i64,
        approval: &SubscriptionApproval,
    ) -> Result<()> {
        require_unrevoked_recipient(connection, self.inference_approval)?;
        let approved = require_assignment(connection, approval, &self.capsule)?;
        require_staging(connection, self.dispatch_execution, &approved)?;
        if let Some(spec) = approval.implementation_spec() {
            crate::ledger::repository_implementation::require_execution(
                connection,
                spec,
                self.dispatch_execution,
            )?;
        }
        if cutover_inference_origin(connection, self.dispatch_execution)?
            .unwrap_or(self.dispatch_execution)
            != execution
        {
            return Err("repository inference no longer has its original budget owner".into());
        }
        let bound: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM inference_bindings AS binding
             JOIN inference_approvals AS reviewed ON reviewed.id = binding.approval
             WHERE binding.execution = ?1 AND binding.approval = ?2 AND reviewed.manifest = ?3
               AND reviewed.capsule = ?4)",
            params![
                execution,
                self.inference_approval,
                approval.review()?.as_bytes(),
                approval.capsule_bytes()
            ],
            |row| row.get(0),
        )?;
        if !bound {
            return Err("repository inference no longer has its exact recipient binding".into());
        }
        if self.dispatch_execution != execution {
            queue::require_dispatch(connection, self.inference_approval, self.claim.as_ref())?;
        }
        self.generation.require_current()
    }
}

fn require_unrevoked_recipient(connection: &Connection, approval: i64) -> Result<()> {
    let revoked: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM repository_recipient_revocations WHERE approval=?1)",
        [approval],
        |row| row.get(0),
    )?;
    if revoked {
        return Err("repository inference recipient approval was revoked".into());
    }
    Ok(())
}

fn require_worker_activation(
    connection: &Connection,
    execution: i64,
    assignment: u32,
    tool: &str,
    activation: [u8; 16],
) -> Result<()> {
    let current: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM hangar_environment_requests r
         WHERE r.execution=?1 AND r.assignment=?2 AND r.catalog_key=?3 AND r.request=?4
         AND r.requester='worker' AND r.state='applied' AND r.expires_at>unixepoch()
         AND NOT EXISTS(SELECT 1 FROM hangar_tool_revocations v WHERE v.request=r.request))",
        params![execution, assignment, tool, activation],
        |row| row.get(0),
    )?;
    if !current {
        return Err(
            "outgoing tool result requires its exact active reviewed worker activation".into(),
        );
    }
    Ok(())
}

fn require_tool_result_catalog(
    connection: &Connection,
    approval: &SubscriptionApproval,
    approved: &ApprovedRepositoryAssignment,
) -> Result<()> {
    let Some(policy) = approval.repository_tool_result_policy() else {
        return Ok(());
    };
    let catalog = approved
        .initial_oci
        .ok_or("tool result review requires exact OCI backing")?;
    let review = approval
        .repository_review()
        .ok_or("missing repository review")?;
    let valid: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM director_oci_approvals a
         WHERE a.review_sha256=?1 AND a.director=?2 AND a.program=?3 AND a.cell=?4
           AND ?5>unixepoch() AND a.expires_at>unixepoch() AND ?5<=a.expires_at
           AND NOT EXISTS(SELECT 1 FROM director_oci_revocations r WHERE r.review_sha256=a.review_sha256))",
        params![catalog.catalog_review, review.director, review.program, review.cell, policy.expires_at],
        |row| row.get(0),
    )?;
    if !valid {
        return Err("tool result authorization or exact OCI catalog is expired or revoked".into());
    }
    Ok(())
}

pub(super) fn cutover_inference_origin(
    connection: &Connection,
    execution: i64,
) -> Result<Option<i64>> {
    let registered: Option<(i64, bool)> = connection
        .query_row(
            "SELECT reap.execution, (
                successor.restored_at IS NOT NULL AND env.state='applied'
                AND cutover.failure IS NULL AND env.execution=reap.execution
                AND origin.assignment=env.assignment AND next.assignment=env.assignment
                AND original_run.outcome='stopped'
                AND NOT EXISTS(SELECT 1 FROM execution_revocations v WHERE v.execution=origin.id)
             )
             FROM hangar_cutover_successors AS successor
             JOIN hangar_cutover_reaps AS reap USING(request)
             JOIN hangar_cutovers AS cutover USING(request)
             JOIN hangar_environment_requests AS env USING(request)
             JOIN executions AS origin ON origin.id=reap.execution
             JOIN executions AS next ON next.id=successor.execution
             JOIN director_execution_runs AS original_run ON original_run.execution=origin.id
             WHERE successor.execution=?1",
            [execution],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match registered {
        Some((origin, true)) if origin != execution => Ok(Some(origin)),
        Some(_) => {
            Err("repository inference requires a restored, unrevoked predecessor lineage".into())
        }
        None => Ok(None),
    }
}

fn require_assignment(
    connection: &Connection,
    approval: &SubscriptionApproval,
    capsule: &RepositoryCapsule,
) -> Result<ApprovedRepositoryAssignment> {
    let review = approval
        .repository_review()
        .ok_or("repository inference review is missing")?;
    let current = load_approved(connection, review.director, capsule.assignment())?;
    let guest_only: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM commission_grants WHERE child_assignment = ?1)
             OR EXISTS(SELECT 1 FROM repository_clearance_reviews WHERE recipient_assignment = ?1)",
        [capsule.assignment()],
        |row| row.get(0),
    )?;
    if guest_only {
        return Err("repository guest-only Assignment cannot authorize provider disclosure".into());
    }
    if crate::ledger::repository_implementation::current(connection, review.director, &current)?
        .as_ref()
        != approval.implementation_spec()
    {
        return Err(
            "repository inference recipient lacks the exact approved implementation spec".into(),
        );
    }
    if &current.capsule != capsule
        || current.capsule.encode()? != approval.capsule_bytes()
        || review.assignment_review != current.review_digest
        || review.program != current.scope.program
        || review.cell != current.scope.cell
        || review.expires_at != current.expires_at
        || review.sources != current.sources
        || review.oci_tool
            != current
                .initial_oci
                .and_then(|environment| environment.preapproved_tool)
        || review.policy != POLICY
    {
        return Err(
            "repository inference differs from the exact approved Assignment scope or inputs"
                .into(),
        );
    }
    require_tool_result_catalog(connection, approval, &current)?;
    Ok(current)
}

fn require_runtime(
    director: [u8; 16],
    approved: &ApprovedRepositoryAssignment,
    approval: &SubscriptionApproval,
    installation: &VerifiedNativeInstallation,
) -> Result<()> {
    let review = approval
        .repository_review()
        .ok_or("repository inference review is missing")?;
    if review.director != director
        || review.package_manifest != installation.manifest_digest
        || installation.purpose != ReleasePurpose::Synthetic
    {
        return Err(
            "repository inference requires its exact Director and synthetic runtime".into(),
        );
    }
    installation.generation.require_current()?;
    require_installation_review(director, approved, installation)
}

fn require_staging(
    connection: &Connection,
    execution: i64,
    approved: &ApprovedRepositoryAssignment,
) -> Result<()> {
    let active: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM director_execution_runs AS run
         JOIN executions AS e ON run.execution = e.id
         JOIN execution_cells AS scope USING (execution)
         JOIN disclosures AS capsule ON capsule.execution = run.execution AND capsule.event = 'acknowledged'
         WHERE run.execution = ?1 AND e.assignment = ?2 AND scope.program = ?3 AND scope.cell = ?4
           AND run.effective_expires_at IS ?5 AND run.outcome IS NULL
           AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)
           AND NOT EXISTS(SELECT 1 FROM commissions WHERE child_execution = ?1)
           AND NOT EXISTS(SELECT 1 FROM director_contractor_runs WHERE execution = ?1))",
        params![execution, approved.capsule.assignment(), approved.scope.program, approved.scope.cell, approved.expires_at],
        |row| row.get(0),
    )?;
    if !active {
        return Err("repository inference requires its exact active acknowledged execution".into());
    }
    if let Some(input) = approved.capsule.opaque_input() {
        let exact: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_opaque_disclosures WHERE execution=?1
             AND (program,cell,name,digest,bytes)=(?2,?3,?4,?5,?6) AND acknowledged_at IS NOT NULL)",
            params![execution, approved.scope.program, approved.scope.cell,
                input.name().as_str(), input.sha256(), input.bytes() as i64],
            |row| row.get(0),
        )?;
        if !exact {
            return Err("opaque inspection requires its exact acknowledged staging receipt".into());
        }
    }
    let count: i64 = connection.query_row(
        "SELECT count(*) FROM repository_source_disclosures WHERE execution = ?1",
        [execution],
        |row| row.get(0),
    )?;
    if count != approved.capsule.inputs().len() as i64 {
        return Err(
            "repository inference receipt count differs from its exact staged inputs".into(),
        );
    }
    let mut query = connection.prepare(
        "SELECT EXISTS(SELECT 1 FROM repository_source_disclosures WHERE execution = ?1
         AND program = ?2 AND cell = ?3 AND path = ?4 AND name = ?5 AND revision = ?6 AND digest = ?7
         AND acknowledged_at IS NOT NULL)",
    )?;
    for input in approved.capsule.inputs() {
        let exact: bool = query.query_row(
            params![
                execution,
                approved.scope.program,
                approved.scope.cell,
                input.path().as_str(),
                input.source().name(),
                input.source().revision(),
                input.sha256()
            ],
            |row| row.get(0),
        )?;
        if !exact {
            return Err(
                "repository inference requires every exact acknowledged input receipt".into(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::{
        repository_capsule::{RepositoryInput, RepositoryOutput, RepositoryPath},
        source_bundle::NamedSourceRevision,
    };
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::DirBuilderExt;

    use crate::{
        director,
        director_assignment::repository::render_review,
        ledger::{Scope, source_bundle_entries},
        responses::{
            OPENAI_RESPONSES_ENDPOINT, RepositoryInferenceReview, SubscriptionRoute, Usage,
            repository::{RepositoryResponses, RepositoryToolResult},
        },
        scratch::ScratchRoot,
    };

    #[test]
    fn result_requires_the_exact_live_worker_activation() -> Result<()> {
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(
            "CREATE TABLE approvals(assignment INTEGER PRIMARY KEY);
            CREATE TABLE director_execution_runs(execution INTEGER PRIMARY KEY);
            INSERT INTO approvals VALUES (10),(11);
            INSERT INTO director_execution_runs VALUES (100),(101);",
        )?;
        connection.execute_batch(crate::ledger::hangar_environment::SCHEMA)?;
        connection.execute_batch(
            "CREATE TABLE repository_inference_queue_recipients(approval INTEGER PRIMARY KEY);
            INSERT INTO repository_inference_queue_recipients VALUES(50),(51);",
        )?;
        connection.execute_batch(REPOSITORY_TOOL_REVOCATIONS_SCHEMA)?;
        let key = "checksum.sha256";
        for (id, execution, assignment, tool, actor, state, ttl) in [
            (1u8, 100, 10, key, "worker", "applied", 3600),
            (2, 101, 10, key, "worker", "applied", 3600),
            (3, 100, 11, key, "worker", "applied", 3600),
            (4, 100, 10, "inspect.elf-main", "worker", "applied", 3600),
            (5, 100, 10, key, "director", "applied", 3600),
            (6, 100, 10, key, "worker", "applied", -1),
            (7, 100, 10, key, "worker", "reserved", 3600),
            (8, 100, 10, key, "worker", "pending", 3600),
        ] {
            connection.execute(
                "INSERT INTO hangar_environment_requests
                 (request,execution,assignment,catalog_key,requester,state,expires_at,reason,selection,review,approval)
                 VALUES(?1,?2,?3,?4,?5,?6,unixepoch()+?7,'synthetic',x'00',?8,?9)",
                params![[id;16], execution, assignment, tool, actor, state, ttl, [id;32],
                    (state != "pending").then_some("policy")],
            )?;
        }
        require_worker_activation(&connection, 100, 10, key, [1; 16])?;
        for crossed in 2..=9 {
            assert!(require_worker_activation(&connection, 100, 10, key, [crossed; 16]).is_err());
        }
        connection.execute(
            "INSERT INTO repository_recipient_revocations(approval) VALUES(50)",
            [],
        )?;
        assert!(require_unrevoked_recipient(&connection, 50).is_err());
        require_unrevoked_recipient(&connection, 51)?;
        require_worker_activation(&connection, 100, 10, key, [1; 16])?;
        connection.execute(
            "INSERT INTO hangar_tool_revocations(request) VALUES(?1)",
            [[1u8; 16]],
        )?;
        assert!(require_worker_activation(&connection, 100, 10, key, [1; 16]).is_err());
        require_unrevoked_recipient(&connection, 51)?;
        Ok(())
    }

    #[test]
    fn repository_inference_binds_one_run_and_reserves_exact_prepared_requests() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        director::report(Some(&state), true)?;
        let director = director::with_verified_state(&state, false, |_, director| Ok(director))?;
        let install_path = root.path().join("install");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&install_path)?;
        let mut installation = VerifiedNativeInstallation {
            generation: Arc::new(InstalledGeneration::acquire(&install_path)?),
            path: install_path,
            manifest_digest: [1; 32],
            profile: "repository inference fixture".into(),
            purpose: ReleasePurpose::Synthetic,
        };
        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Three Locks",
            cell: "Rules",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.create_cell(scope.program, "Sibling")?;

        let source = NamedSourceRevision::new("rules.rs", 1)?;
        let path = RepositoryPath::new("src/rules.rs")?;
        let initial = "pub fn rules() {}\n";
        ledger.publish_named_source(scope, &source, initial)?;
        let digest = Sha256::digest(initial).into();
        let capsule = RepositoryCapsule::new(
            1,
            RepositoryOutput::new(path.clone(), 2, digest)?,
            vec![RepositoryInput::new(path, source.clone(), digest)],
            "Revise the reviewed synthetic rules.",
        )?;
        let sources = ledger.reviewable_source_bundle(scope, &[source])?;
        let assigned = render_review(
            director,
            scope,
            &capsule,
            &sources,
            None,
            &installation.manifest_digest,
        )?;
        let assignment_review = Sha256::digest(assigned).into();
        ledger.approve_repository_assignment(
            director,
            scope,
            &capsule,
            &assignment_review,
            None,
        )?;
        let approved = ledger.approved_repository_assignment(director, capsule.assignment())?;

        let model = "synthetic-repository-fixture";
        let route = SubscriptionRoute::new(
            OPENAI_RESPONSES_ENDPOINT.into(),
            ureq::Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .build(),
        );
        let review = RepositoryInferenceReview {
            oci_tool: None,
            director,
            assignment_review,
            package_manifest: installation.manifest_digest,
            program: scope.program.into(),
            cell: scope.cell.into(),
            sources,
            expires_at: None,
            policy: POLICY,
        };
        let allowance = crate::budget_policy::MIN_MODEL_TOKEN_ALLOWANCE;
        let budget = crate::budget_policy::BudgetPolicy {
            mode: crate::budget_policy::BudgetMode::Manual,
            max_total_tokens: allowance + 2_000,
            max_requests: 2,
        };
        let for_review = |review| {
            SubscriptionApproval::new_repository(
                &capsule,
                "synthetic-account",
                model,
                &route,
                4,
                allowance,
                review,
            )?
            .with_repository_budget(budget)
        };
        let approval = for_review(review.clone())?;
        let rendered = approval.review()?;
        let crossed = for_review(RepositoryInferenceReview {
            cell: "Sibling".into(),
            ..review
        })?;
        assert!(
            ledger
                .approve_repository_inference(
                    director,
                    &approved,
                    &crossed,
                    crossed.review()?.as_bytes(),
                    &installation
                )
                .is_err()
        );
        assert!(
            ledger
                .approve_repository_inference(
                    director,
                    &approved,
                    &approval,
                    b"altered preview",
                    &installation
                )
                .is_err()
        );
        installation.manifest_digest = [2; 32];
        assert!(
            ledger
                .approve_repository_inference(
                    director,
                    &approved,
                    &approval,
                    rendered.as_bytes(),
                    &installation
                )
                .is_err()
        );
        installation.manifest_digest = [1; 32];
        let id = ledger.approve_repository_inference(
            director,
            &approved,
            &approval,
            rendered.as_bytes(),
            &installation,
        )?;
        check_repository_queue_reconnect(&state, director, &approved, &installation, &route)?;
        ledger.require_unused_repository_inference(&approval)?;
        assert!(ledger.require_unused_inference(&approval).is_err());

        let scratch = ScratchRoot::open_checked(&state, Some(director))?;
        let directory = scratch.reserve_inference(scope.program, false, &approval)?;
        let execution = ledger.begin_repository_execution(director, &approved, 100, &directory)?;
        assert!(
            Ledger::open_for_launch(&state)?
                .bind_repository_inference(execution, approval.clone(), &installation)
                .is_err()
        );
        ledger.acknowledge_repository_staging(director, execution, &approved)?;
        assert!(
            Ledger::open_for_launch(&state)?
                .bind_inference(execution, approval.clone())
                .is_err()
        );
        let mut journal = Ledger::open_for_launch(&state)?.bind_repository_inference(
            execution,
            approval.clone(),
            &installation,
        )?;
        assert_eq!(ledger.inference_execution(id)?, execution);
        assert!(
            Ledger::open_for_launch(&state)?
                .bind_repository_inference(execution, approval.clone(), &installation)
                .is_err()
        );
        assert!(
            ledger
                .require_unused_repository_inference(&approval)
                .is_err()
        );

        let entries = source_bundle_entries(&approved.sources);
        let fresh =
            || RepositoryResponses::new(&capsule, &entries, model)?.with_budget(allowance, budget);
        let mut loop_state = fresh()?;
        let first = loop_state.prepared_request_for_test()?;
        let wrong_model = RepositoryResponses::new(&capsule, &entries, "crossed-model")?
            .prepared_request_for_test()?;
        assert!(journal.begin_request(first.body()).is_err());
        assert!(journal.begin_repository_request(&wrong_model).is_err());
        ledger
            .0
            .execute_batch("DROP TRIGGER repository_source_attempt_no_update")?;
        ledger.0.execute(
            "UPDATE repository_source_disclosures SET digest = zeroblob(32)
            WHERE execution = ?1",
            [execution],
        )?;
        assert!(journal.begin_repository_request(&first).is_err());
        assert_eq!(journal.usage()?, Usage::default());
        ledger.0.execute(
            "UPDATE repository_source_disclosures SET digest = ?2 WHERE execution = ?1",
            params![execution, digest],
        )?;

        let request = journal.begin_repository_request(&first)?;
        assert!(journal.begin_repository_request(&first).is_err());
        journal.require_current()?;
        let recorded: [u8; 32] = ledger.0.query_row(
            "SELECT request_digest FROM inference_requests WHERE id = ?1",
            [request],
            |row| row.get(0),
        )?;
        assert_eq!(recorded, <[u8; 32]>::from(Sha256::digest(first.body())));
        journal.confirm(request, 10, 2)?;
        assert!(matches!(
            journal.request_budget(request, allowance + 500, "Confirm inherited test allowance")?,
            crate::ledger::BudgetDecision::Waiting
        ));
        ledger.decide_operator_budget_request(execution, 1, request, allowance + 500)?;
        assert!(journal.begin_repository_request(&first).is_err());

        let read = serde_json::json!({"status":"completed", "output":[{
            "type":"function_call", "namespace":"workspace", "call_id":"synthetic-call",
            "name":"read_file", "arguments":"{\"path\":\"src/rules.rs\",\"revision\":1}"
        }]});
        let prepare = |native: &mut RepositoryResponses<'_>, prior| -> Result<_> {
            native.finish_turn_for_test(
                &read,
                prior,
                RepositoryToolResult::Read(initial.as_bytes()),
            )?;
            Ok(native.prepared_request_for_test()?)
        };
        let mut crossed_state = fresh()?;
        let crossed_receipt = prepare(&mut crossed_state, request + 1)?;
        assert!(journal.begin_repository_request(&crossed_receipt).is_err());
        let second = prepare(&mut loop_state, request)?;
        let second_id = journal.begin_repository_request(&second)?;
        // The real KVM smoke verifies reap and restore. Here, set up just
        // those ledger facts to isolate the inference accounting checks.
        ledger.0.execute(
            "UPDATE director_execution_runs SET outcome='stopped',finished_at=unixepoch() WHERE execution=?1",
            [execution],
        )?;
        let crate::scratch::Reservation::Acquired(successor_dir) =
            scratch.reserve_program(scope.program, false)?
        else {
            return Err("synthetic successor could not reserve Program scratch".into());
        };
        let successor =
            ledger.begin_repository_execution(director, &approved, 101, &successor_dir)?;
        ledger.acknowledge_repository_staging(director, successor, &approved)?;
        ledger.0.execute(
            "INSERT INTO hangar_environment_requests
             (request,assignment,execution,requester,catalog_key,reason,selection,review,expires_at)
             VALUES(zeroblob(16),1,?1,'worker','new-base','synthetic fixture',x'01',zeroblob(32),unixepoch()+3600)",
            [execution],
        )?;
        ledger.0.execute_batch(
            "UPDATE hangar_environment_requests SET state='approved',approval='director';
             UPDATE hangar_environment_requests SET state='reserved';
             INSERT INTO hangar_cutover_checkpoints(request,sequence,seal,workspace,payload)
               VALUES(zeroblob(16),1,zeroblob(32),zeroblob(32),x'01');
             INSERT INTO hangar_cutovers(request,sequence) VALUES(zeroblob(16),1);",
        )?;
        ledger.0.execute(
            "INSERT INTO hangar_cutover_reaps(request,execution,peer_pid) VALUES(zeroblob(16),?1,100)",
            [execution],
        )?;
        ledger.0.execute(
            "INSERT INTO hangar_cutover_successors(request,execution) VALUES(zeroblob(16),?1)",
            [successor],
        )?;
        assert!(
            Ledger::open_for_launch(&state)?
                .bind_repository_inference(successor, approval.clone(), &installation)
                .is_err()
        );
        ledger.0.execute_batch(
            "UPDATE hangar_cutover_successors SET restored_at=unixepoch();
             UPDATE hangar_environment_requests SET state='applied';",
        )?;
        let unconfirmed = Ledger::open_for_launch(&state)?
            .bind_repository_inference(successor, approval.clone(), &installation)
            .err()
            .ok_or("unconfirmed predecessor usage was not held")?;
        assert!(unconfirmed.to_string().contains("unconfirmed"));
        journal.confirm(second_id, 10, 2)?;
        let changed_route = SubscriptionApproval::new_repository(
            &capsule,
            "different-account",
            model,
            &route,
            4,
            allowance,
            approval.repository_review().unwrap().clone(),
        )?
        .with_repository_budget(budget)?;
        ledger.approve_repository_inference(
            director,
            &approved,
            &changed_route,
            changed_route.review()?.as_bytes(),
            &installation,
        )?;
        assert!(
            Ledger::open_for_launch(&state)?
                .bind_repository_inference(successor, changed_route.clone(), &installation)
                .is_err()
        );
        ledger.require_unused_repository_inference(&changed_route)?;
        let mut continued = Ledger::open_for_launch(&state)?.bind_repository_inference(
            successor,
            approval.clone(),
            &installation,
        )?;
        continued.require_current()?;
        continued.require_binding(successor, &approval)?;
        assert!(continued.require_binding(execution, &approval).is_err());
        assert_eq!(continued.usage()?.completed_requests, 2);
        assert_eq!(continued.usage()?.input, 20);
        assert_eq!(continued.effective_token_limit()?, allowance + 500);
        assert!(journal.require_current().is_err());
        assert!(journal.begin_repository_request(&second).is_err());
        assert!(continued.begin_repository_request(&first).is_err());
        let third = prepare(&mut loop_state, second_id)?;
        let third_id = continued.begin_repository_request(&third)?;
        assert!(journal.confirm(third_id, 1, 1).is_err());
        continued.confirm(third_id, 10, 2)?;
        assert!(matches!(
            continued.request_budget(
                third_id,
                allowance + 1000,
                "Confirm successor review scope"
            )?,
            crate::ledger::BudgetDecision::Waiting
        ));
        assert!(ledger.operator_pending_budget(execution, 1)?.is_none());
        assert!(ledger.operator_pending_budget(successor, 1)?.is_some());
        assert!(
            ledger
                .decide_operator_budget_request(execution, 1, third_id, allowance + 1000)
                .is_err()
        );
        ledger.decide_operator_budget_request(successor, 1, third_id, allowance + 1000)?;
        let dispatch: i64 = ledger.0.query_row(
            "SELECT execution FROM repository_inference_cutover_dispatches WHERE receipt=?1",
            [third_id],
            |row| row.get(0),
        )?;
        assert_eq!(dispatch, successor);
        assert_eq!(journal.usage()?.completed_requests, 3);
        let fourth = prepare(&mut loop_state, third_id)?;
        let fourth_id = continued.begin_repository_request(&fourth)?;
        let hold: i64 = ledger.0.query_row(
            "SELECT allowance FROM inference_token_holds WHERE request=?1",
            [fourth_id],
            |row| row.get(0),
        )?;
        assert_eq!(u64::try_from(hold)?, allowance + 1000 - 36);
        continued.confirm(fourth_id, 10, 2)?;
        let fifth = prepare(&mut loop_state, fourth_id)?;
        assert!(continued.begin_repository_request(&fifth).is_err());
        ledger.request_director_stop(successor)?;
        assert!(continued.require_current().is_err());
        successor_dir.close()?;
        directory.close()?;
        Ok(())
    }

    fn check_repository_queue_reconnect(
        state: &Path,
        director: [u8; 16],
        base: &ApprovedRepositoryAssignment,
        installation: &VerifiedNativeInstallation,
        route: &SubscriptionRoute,
    ) -> Result<()> {
        let ledger = Ledger::open_for_launch(state)?;
        let scope = Scope {
            program: base.scope.program.as_str(),
            cell: base.scope.cell.as_str(),
        };
        let queue = |assignment, account, automatic: bool| -> Result<_> {
            let capsule = RepositoryCapsule::new(
                assignment,
                base.capsule.output().clone(),
                base.capsule.inputs().to_vec(),
                "Synthetic queue fixture.",
            )?;
            let review = render_review(
                director,
                scope,
                &capsule,
                &base.sources,
                None,
                &installation.manifest_digest,
            )?;
            let digest = Sha256::digest(review).into();
            ledger.approve_repository_assignment(director, scope, &capsule, &digest, None)?;
            let approved = ledger.approved_repository_assignment(director, assignment)?;
            let approval = SubscriptionApproval::new_repository(
                &capsule,
                account,
                "queue-model",
                route,
                3,
                8192,
                RepositoryInferenceReview {
                    oci_tool: None,
                    director,
                    assignment_review: digest,
                    package_manifest: installation.manifest_digest,
                    program: scope.program.into(),
                    cell: scope.cell.into(),
                    expires_at: None,
                    policy: POLICY,
                    sources: approved.sources.clone(),
                },
            )?;
            let launch = RepositoryQueueLaunch {
                profiles: state.join("synthetic-profiles"),
                profile: "synthetic".into(),
                model: "queue-model".into(),
                requests: 3,
                tokens: 8192,
                policy: None,
                timing: Default::default(),
                catalog_review: false,
                tool_result: None,
                implementation_release: None,
            };
            let id = ledger.approve_repository_inference_with_launch(
                director,
                &approved,
                &approval,
                approval.review()?.as_bytes(),
                installation,
                automatic.then_some(&launch),
            )?;
            if !automatic {
                assert!(
                    ledger
                        .enqueue_repository_inference_mode(director, id, true)
                        .is_err()
                );
            } else {
                let changed = RepositoryQueueLaunch {
                    profile: "different".into(),
                    ..launch
                };
                assert!(
                    ledger
                        .approve_repository_inference_with_launch(
                            director,
                            &approved,
                            &approval,
                            approval.review()?.as_bytes(),
                            installation,
                            Some(&changed),
                        )
                        .is_err()
                );
            }
            let job = ledger.enqueue_repository_inference_mode(director, id, automatic)?;
            assert!(ledger.enqueue_repository_inference(director, id).is_err());
            Ok((job, approved, approval))
        };
        let (first, _, a) = queue(101, "queue-account", true)?;
        let (second, approved, b) = queue(102, "queue-account", true)?;
        let (third, _, c) = queue(103, "queue-account", true)?;
        let (independent, _, d) = queue(104, "other-account", false)?;
        let reopened = Ledger::open_for_launch(state)?;
        assert!(reopened.repository_inference_queue([0; 16]).is_err());
        assert!(
            reopened
                .claim_repository_inference(director, &b, None)
                .is_err()
        );
        let selected = reopened.next_automatic_repository_job(director)?.unwrap();
        assert_eq!((selected.job, selected.assignment), (first, 101));
        assert_eq!(selected.launch.profile, "synthetic");
        assert_eq!(
            reopened.require_unused_repository_inference(&a)?,
            selected.approval
        );
        assert!(
            reopened
                .claim_repository_inference(director, &a, Some(second))
                .is_err()
        );
        let live = reopened
            .claim_repository_inference(director, &a, Some(first))?
            .unwrap();
        assert!(
            reopened
                .claim_repository_inference(director, &b, None)
                .is_err()
        );
        let other = reopened
            .claim_repository_inference(director, &d, None)?
            .unwrap();
        reopened.finish_repository_inference_claim(&other, false)?;
        assert!(
            reopened
                .cancel_queued_repository_inference(director, first)
                .is_err()
        );
        assert!(
            reopened
                .cancel_queued_repository_inference([0; 16], third)
                .is_err()
        );
        reopened.cancel_queued_repository_inference(director, third)?;
        assert!(
            reopened
                .claim_repository_inference(director, &c, None)
                .is_err()
        );
        // Simulate process death: only the automatic claim is failed, never
        // released for a second send or confused with a manual claim.
        reopened.fail_abandoned_automatic_repository_claims(director)?;
        assert!(
            reopened
                .finish_repository_inference_claim(&live, true)
                .is_err()
        );
        assert_eq!(
            reopened
                .next_automatic_repository_job(director)?
                .unwrap()
                .job,
            second
        );
        assert!(
            reopened
                .claim_repository_inference(director, &a, None)
                .is_err()
        );
        let next = reopened
            .claim_repository_inference(director, &b, None)?
            .unwrap();
        let directory = ScratchRoot::open_checked(state, Some(director))?.reserve_inference(
            scope.program,
            false,
            &b,
        )?;
        let execution =
            reopened.begin_repository_execution(director, &approved, 123, &directory)?;
        reopened.acknowledge_repository_staging(director, execution, &approved)?;
        assert!(
            Ledger::open_for_launch(state)?
                .bind_repository_inference(execution, b.clone(), installation)
                .is_err()
        );
        assert!(
            Ledger::open_for_launch(state)?
                .bind_repository_inference_with_claim(
                    execution,
                    b.clone(),
                    installation,
                    Some(&live)
                )
                .is_err()
        );
        Ledger::open_for_launch(state)?.bind_repository_inference_with_claim(
            execution,
            b.clone(),
            installation,
            Some(&next),
        )?;
        assert!(
            Ledger::open_for_launch(state)?
                .bind_repository_inference_with_claim(execution, b, installation, Some(&next))
                .is_err()
        );
        reopened.finish_repository_inference_claim(&next, true)?;
        let observed = reopened
            .repository_inference_queue(director)?
            .into_iter()
            .map(|job| (job.job, job.assignment, job.state))
            .collect::<Vec<_>>();
        assert_eq!(
            observed,
            [
                (independent, 104, "failed".into()),
                (third, 103, "cancelled".into()),
                (second, 102, "completed".into()),
                (first, 101, "failed".into()),
            ]
        );
        Ok(())
    }
}
