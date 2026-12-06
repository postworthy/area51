//! Exact repository recipient reviews on the shared inference journal.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use area51::repository_capsule::RepositoryCapsule;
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

pub(super) struct BoundRepository {
    state: PathBuf,
    generation: Arc<InstalledGeneration>,
    capsule: RepositoryCapsule,
    inference_approval: i64,
}

pub(super) fn deny_repository_on_legacy_route(approval: &SubscriptionApproval) -> Result<()> {
    if approval.repository_review().is_some()
        || RepositoryCapsule::has_discriminator(approval.capsule_bytes())
    {
        return Err("repository recipient approval requires the repository inference route".into());
    }
    Ok(())
}

impl Ledger {
    pub(crate) fn approve_repository_inference(
        &self,
        director: [u8; 16],
        approved: &ApprovedRepositoryAssignment,
        approval: &SubscriptionApproval,
        reviewed: &[u8],
        installation: &VerifiedNativeInstallation,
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
        tx.commit()?;
        Ok(id)
    }

    pub(crate) fn require_unused_repository_inference(
        &self,
        approval: &SubscriptionApproval,
    ) -> Result<()> {
        let capsule = RepositoryCapsule::from_bytes(approval.capsule_bytes())?;
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        require_assignment(&tx, approval, &capsule)?;
        unused_inference_approval_id(&tx, approval)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn bind_repository_inference(
        mut self,
        execution: i64,
        approval: SubscriptionApproval,
        installation: &VerifiedNativeInstallation,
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
        let inference_approval = unused_inference_approval_id(&tx, &approval)?;
        let inserted = tx.execute(
            "INSERT INTO inference_bindings (execution, approval) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            params![execution, inference_approval],
        )?;
        if inserted != 1 {
            return Err(
                "repository inference approval already belongs to an execution or recipient".into(),
            );
        }
        authority.require_current()?;
        tx.commit()?;
        Ok(InferenceJournal {
            ledger: self,
            execution,
            approval,
            repository: Some(BoundRepository {
                state,
                generation: Arc::clone(&installation.generation),
                capsule,
                inference_approval,
            }),
        })
    }
}

impl BoundRepository {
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
        let approved = require_assignment(connection, approval, &self.capsule)?;
        require_staging(connection, execution, &approved)?;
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
        self.generation.require_current()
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
    if &current.capsule != capsule
        || current.capsule.encode()? != approval.capsule_bytes()
        || review.assignment_review != current.review_digest
        || review.program != current.scope.program
        || review.cell != current.scope.cell
        || review.expires_at != current.expires_at
        || review.sources != current.sources
        || review.policy != POLICY
    {
        return Err(
            "repository inference differs from the exact approved Assignment scope or inputs"
                .into(),
        );
    }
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
            director,
            assignment_review,
            package_manifest: installation.manifest_digest,
            program: scope.program.into(),
            cell: scope.cell.into(),
            sources,
            expires_at: None,
            policy: POLICY,
        };
        let for_review = |review| {
            SubscriptionApproval::new_repository(
                &capsule,
                "synthetic-account",
                model,
                &route,
                3,
                100,
                review,
            )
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
        let mut loop_state = RepositoryResponses::new(&capsule, &entries, model)?;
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
        let mut crossed_state = RepositoryResponses::new(&capsule, &entries, model)?;
        let crossed_receipt = prepare(&mut crossed_state, request + 1)?;
        assert!(journal.begin_repository_request(&crossed_receipt).is_err());
        let second = prepare(&mut loop_state, request)?;
        let second_id = journal.begin_repository_request(&second)?;
        journal.confirm(second_id, 10, 2)?;
        ledger.request_director_stop(execution)?;
        assert!(journal.require_current().is_err());
        assert!(journal.begin_repository_request(&second).is_err());
        assert_eq!(journal.usage()?.completed_requests, 2);
        directory.close()?;
        Ok(())
    }
}
