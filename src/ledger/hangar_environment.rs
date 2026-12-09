//! Shared request storage. Only broker-derived scope is used here. Policy and
//! the exact review must be rechecked before any guest-side operation.

use area51::hangar_checkpoint::{self as checkpoint, Checkpoint};
use area51::hangar_environment::{Activation, Hash, Request, Requester, Review, Scope, Selection};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::Digest;

use super::{DIRECTOR_APPLICATION_ID, Ledger, pragma, require_catalog_origin};
use crate::Result;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS hangar_environment_requests (
    request BLOB PRIMARY KEY CHECK(length(request) = 16),
    assignment INTEGER NOT NULL REFERENCES approvals(assignment),
    execution INTEGER NOT NULL REFERENCES director_execution_runs(execution),
    requester TEXT NOT NULL CHECK(requester IN ('worker', 'director')),
    catalog_key TEXT NOT NULL CHECK(length(CAST(catalog_key AS BLOB)) BETWEEN 1 AND 96),
    reason TEXT NOT NULL CHECK(length(CAST(reason AS BLOB)) BETWEEN 1 AND 512),
    selection BLOB NOT NULL CHECK(length(selection) BETWEEN 1 AND 32768),
    review BLOB NOT NULL UNIQUE CHECK(length(review) = 32),
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending'
      CHECK(state IN ('pending', 'denied', 'approved', 'reserved', 'failed', 'applied')),
    approval TEXT CHECK(approval IN ('director', 'policy')),
    CHECK((approval IS NULL) = (state IN ('pending', 'denied')))
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS hangar_environment_one_reservation
    ON hangar_environment_requests(assignment) WHERE state = 'reserved';
CREATE TRIGGER IF NOT EXISTS hangar_environment_immutable
    BEFORE UPDATE OF request, assignment, execution, requester, catalog_key, reason,
      selection, review, expires_at ON hangar_environment_requests
    BEGIN SELECT RAISE(ABORT, 'environment request evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS hangar_environment_transitions
    BEFORE UPDATE OF state, approval ON hangar_environment_requests
    WHEN NOT (
      (OLD.state = 'pending' AND NEW.state IN ('approved', 'denied'))
      OR (OLD.state = 'approved' AND NEW.state = 'reserved' AND NEW.approval IS OLD.approval)
      OR (OLD.state = 'reserved' AND NEW.state IN ('applied', 'failed') AND NEW.approval IS OLD.approval)
    )
    BEGIN SELECT RAISE(ABORT, 'invalid environment request state transition'); END;
CREATE TRIGGER IF NOT EXISTS hangar_environment_retained
    BEFORE DELETE ON hangar_environment_requests
    BEGIN SELECT RAISE(ABORT, 'environment request evidence is retained'); END;";

pub(super) const INITIAL_OCI_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS assignment_initial_oci (
    assignment INTEGER PRIMARY KEY REFERENCES approvals(assignment),
    catalog_review BLOB NOT NULL REFERENCES director_oci_approvals(review_sha256)
        CHECK(length(catalog_review) = 32)
) STRICT;
CREATE TRIGGER IF NOT EXISTS assignment_initial_oci_immutable
    BEFORE UPDATE ON assignment_initial_oci
    BEGIN SELECT RAISE(ABORT, 'Assignment OCI selection is immutable'); END;
CREATE TRIGGER IF NOT EXISTS assignment_initial_oci_retained
    BEFORE DELETE ON assignment_initial_oci
    BEGIN SELECT RAISE(ABORT, 'Assignment OCI selection is retained'); END;";

// Intentionally has no selection, approval or activation transition.
pub(super) const CATALOG_NEEDS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS hangar_catalog_needs (
    execution INTEGER NOT NULL REFERENCES director_execution_runs(execution),
    capability TEXT NOT NULL CHECK(length(CAST(capability AS BLOB)) BETWEEN 1 AND 96),
    reason TEXT NOT NULL CHECK(length(CAST(reason AS BLOB)) BETWEEN 1 AND 512),
    recorded_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY(execution, capability)
) STRICT;
CREATE TRIGGER IF NOT EXISTS hangar_catalog_needs_fixed
    BEFORE UPDATE ON hangar_catalog_needs
    BEGIN SELECT RAISE(ABORT,'catalog need is immutable'); END;
CREATE TRIGGER IF NOT EXISTS hangar_catalog_needs_retained
    BEFORE DELETE ON hangar_catalog_needs
    BEGIN SELECT RAISE(ABORT,'catalog need is retained'); END;";

impl Ledger {
    pub(crate) fn record_catalog_need(&mut self, scope: Scope, request: &Request) -> Result<bool> {
        if scope.requester != Requester::Worker {
            return Err("a catalog need requires its authenticated worker".into());
        }
        let execution = i64::try_from(scope.execution)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        owner(&tx, scope)?;
        running(&tx, scope, clock(&tx)?)?;
        let acknowledged: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM disclosures WHERE execution=?1 AND event='acknowledged')
                AND EXISTS(SELECT 1 FROM assignment_initial_oci WHERE assignment=?2)",
            params![execution, scope.assignment],
            |row| row.get(0),
        )?;
        if !acknowledged {
            return Err("catalog needs require an acknowledged OCI Assignment".into());
        }
        let prior: Option<String> = tx
            .query_row(
                "SELECT reason FROM hangar_catalog_needs WHERE execution=?1 AND capability=?2",
                params![execution, request.catalog_key()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(prior) = prior {
            return Ok(prior == request.reason());
        }
        let inserted = tx.execute(
            "INSERT INTO hangar_catalog_needs(execution,capability,reason)
             SELECT ?1,?2,?3 WHERE (SELECT count(*) FROM hangar_catalog_needs WHERE execution=?1)<8",
            params![execution,request.catalog_key(),request.reason()],
        )?;
        tx.commit()?;
        Ok(inserted == 1)
    }

    pub(crate) fn write_catalog_needs(
        &self,
        execution: Option<i64>,
        mut out: impl std::io::Write,
    ) -> Result<()> {
        let mut query = self.0.prepare(
            "SELECT n.execution,e.assignment,c.program,c.cell,n.capability,n.reason,n.recorded_at
             FROM hangar_catalog_needs n JOIN executions e ON e.id=n.execution
             JOIN execution_cells c ON c.execution=n.execution
             WHERE (?1 IS NULL OR n.execution=?1)
             ORDER BY n.recorded_at DESC,n.execution DESC,n.capability LIMIT 256",
        )?;
        for item in query.query_map([execution], |r| {
            Ok(serde_json::json!({
                "execution":r.get::<_,i64>(0)?,"assignment":r.get::<_,u32>(1)?,
                "program":r.get::<_,String>(2)?,"cell":r.get::<_,String>(3)?,
                "capability":r.get::<_,String>(4)?,"justification":r.get::<_,String>(5)?,
                "recorded_at":r.get::<_,i64>(6)?,"status":"review_only_no_authority",
            }))
        })? {
            serde_json::to_writer(&mut out, &item?)?;
            writeln!(out)?;
        }
        Ok(())
    }
}

pub(super) const CUTOVER_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS hangar_cutover_checkpoints (
    request BLOB NOT NULL REFERENCES hangar_environment_requests(request),
    sequence INTEGER NOT NULL CHECK(sequence BETWEEN 1 AND 4294967295),
    seal BLOB NOT NULL CHECK(length(seal)=32),
    workspace BLOB NOT NULL CHECK(length(workspace)=32),
    payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 8429568),
    staged_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY(request, sequence),
    UNIQUE(request, seal)
) STRICT;
CREATE TABLE IF NOT EXISTS hangar_cutovers (
    request BLOB PRIMARY KEY,
    sequence INTEGER NOT NULL,
    started_at INTEGER NOT NULL DEFAULT (unixepoch()),
    failure TEXT CHECK(failure IN ('admission', 'restore', 'interrupted')),
    FOREIGN KEY(request, sequence) REFERENCES hangar_cutover_checkpoints(request, sequence)
) STRICT;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_checkpoint_no_update
    BEFORE UPDATE ON hangar_cutover_checkpoints
    BEGIN SELECT RAISE(ABORT, 'cutover checkpoint is immutable'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_checkpoint_no_delete
    BEFORE DELETE ON hangar_cutover_checkpoints
    BEGIN SELECT RAISE(ABORT, 'cutover checkpoint is retained'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_no_identity_update
    BEFORE UPDATE OF request, sequence, started_at ON hangar_cutovers
    BEGIN SELECT RAISE(ABORT, 'cutover identity is immutable'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_failure_once
    BEFORE UPDATE OF failure ON hangar_cutovers WHEN OLD.failure IS NOT NULL OR NEW.failure IS NULL
    BEGIN SELECT RAISE(ABORT, 'cutover failure is immutable'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_no_delete
    BEFORE DELETE ON hangar_cutovers
    BEGIN SELECT RAISE(ABORT, 'cutover evidence is retained'); END;";

pub(super) const SUCCESSOR_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS hangar_cutover_reaps (
    request BLOB PRIMARY KEY REFERENCES hangar_cutovers(request),
    execution INTEGER NOT NULL UNIQUE REFERENCES director_execution_runs(execution),
    peer_pid INTEGER NOT NULL CHECK(peer_pid>0),
    reaped_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE IF NOT EXISTS hangar_cutover_successors (
    request BLOB PRIMARY KEY REFERENCES hangar_cutover_reaps(request),
    execution INTEGER UNIQUE REFERENCES director_execution_runs(execution),
    restored_at INTEGER,
    CHECK(restored_at IS NULL OR execution IS NOT NULL)
) STRICT;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_reap_no_update
    BEFORE UPDATE ON hangar_cutover_reaps BEGIN SELECT RAISE(ABORT,'cutover reap is immutable'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_reap_no_delete
    BEFORE DELETE ON hangar_cutover_reaps BEGIN SELECT RAISE(ABORT,'cutover reap is retained'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_successor_no_delete
    BEFORE DELETE ON hangar_cutover_successors BEGIN SELECT RAISE(ABORT,'cutover successor is retained'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_successor_identity
    BEFORE UPDATE OF request ON hangar_cutover_successors BEGIN SELECT RAISE(ABORT,'cutover successor identity is immutable'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_successor_execution_once
    BEFORE UPDATE OF execution ON hangar_cutover_successors WHEN OLD.execution IS NOT NULL OR NEW.execution IS NULL
    BEGIN SELECT RAISE(ABORT,'cutover successor claimed once'); END;
CREATE TRIGGER IF NOT EXISTS hangar_cutover_successor_restore_once
    BEFORE UPDATE OF restored_at ON hangar_cutover_successors WHEN OLD.restored_at IS NOT NULL OR NEW.restored_at IS NULL
    BEGIN SELECT RAISE(ABORT,'cutover restored once'); END;";

pub(super) fn migrate_tool_policy(tx: &Transaction<'_>) -> Result<()> {
    let present: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('assignment_initial_oci')
                       WHERE name='preapproved_tool')",
        [],
        |row| row.get(0),
    )?;
    if !present {
        tx.execute_batch(
            "ALTER TABLE assignment_initial_oci ADD COLUMN preapproved_tool INTEGER
             CHECK(preapproved_tool IS NULL OR preapproved_tool BETWEEN 1 AND 255);",
        )?;
    }
    Ok(())
}

pub(super) fn migrate_tool_bundle(tx: &Transaction<'_>) -> Result<()> {
    let present: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('assignment_initial_oci') WHERE name='bundle')",
        [], |row| row.get(0),
    )?;
    if !present {
        tx.execute_batch(
            "ALTER TABLE assignment_initial_oci ADD COLUMN bundle BLOB
             CHECK(bundle IS NULL OR length(bundle)=32);",
        )?;
    }
    Ok(())
}

/// Instantiated only by the broker after evaluating deterministic policy or
/// witnessing a Director confirmation. A worker cannot submit this value.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(crate) enum Approval {
    Director,
    Policy,
}

type Id = [u8; 16];

#[derive(Clone, Copy)]
pub(crate) struct CutoverReview {
    pub(crate) scope: Scope,
    pub(crate) request: Id,
    pub(crate) exact: Hash,
    /// Revalidated by the broker's current policy resolver, not a value
    /// accepted from a worker or inferred from historical approval bytes.
    pub(crate) policy: Option<Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StagedCheckpoint {
    pub(crate) sequence: u32,
    pub(crate) seal: Hash,
    pub(crate) workspace: Hash,
}

pub(crate) struct CutoverSuccessor {
    review: CutoverReview,
    sealed: StagedCheckpoint,
    checkpoint: Checkpoint,
    selection: Selection,
}

impl CutoverSuccessor {
    pub(crate) fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    pub(crate) fn selection(&self) -> &Selection {
        &self.selection
    }

    pub(crate) fn seal(&self) -> Hash {
        self.sealed.seal
    }
}

pub(super) fn require_inference_resume(
    connection: &Connection,
    execution: i64,
    seal: Hash,
    recipient: crate::responses::RepositoryCutoverRecipient,
) -> Result<()> {
    let (encoded, stored_seal, payload): (Vec<u8>, Hash, Vec<u8>) = connection.query_row(
        "SELECT env.selection, checkpoint.seal, checkpoint.payload
         FROM hangar_cutover_successors successor
         JOIN hangar_environment_requests env USING(request)
         JOIN hangar_cutovers cutover USING(request)
         JOIN hangar_cutover_checkpoints checkpoint USING(request,sequence)
         WHERE successor.execution=?1 AND successor.restored_at IS NOT NULL
           AND env.state='applied' AND cutover.failure IS NULL",
        [execution],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let selection: Selection = serde_json::from_slice(&encoded)?;
    let checkpoint = Checkpoint::decode(&payload)?;
    if seal != stored_seal
        || selection.configuration != recipient.target
        || <Hash>::from(sha2::Sha256::digest(checkpoint.note().as_bytes())) != recipient.note_sha256
    {
        return Err(
            "repository model continuation does not match its exact restored note and image".into(),
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum CutoverFailure {
    Admission,
    Restore,
    Interrupted,
}

#[derive(Debug)]
pub(crate) struct StaleCutover;

impl std::fmt::Display for StaleCutover {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("cutover checkpoint is stale or the workspace changed; stage it again")
    }
}

impl std::error::Error for StaleCutover {}

fn require_unstarted_cutover(tx: &Connection, review: CutoverReview) -> Result<()> {
    let running = current(
        tx,
        review.scope,
        review.request,
        review.exact,
        review.policy,
    )?;
    let started: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM hangar_cutovers WHERE request=?1)",
        [review.request],
        |row| row.get(0),
    )?;
    if running.state != "reserved"
        || running.selection.activation != Activation::BaseCutover
        || started
    {
        return Err("no unstarted reserved base cutover in this requester scope".into());
    }
    Ok(())
}

fn decode_staged(
    review: CutoverReview,
    sequence: u32,
    seal: Hash,
    workspace: Hash,
    bytes: &[u8],
) -> Result<(StagedCheckpoint, Checkpoint)> {
    let checkpoint = Checkpoint::decode(bytes)?;
    if checkpoint.workspace().fingerprint() != workspace
        || checkpoint::seal(
            review.scope,
            review.request,
            review.exact,
            sequence,
            &checkpoint,
        )? != seal
    {
        return Err("cutover checkpoint does not match its immutable seal".into());
    }
    Ok((
        StagedCheckpoint {
            sequence,
            seal,
            workspace,
        },
        checkpoint,
    ))
}

fn sealed_transition(
    tx: &Connection,
    review: CutoverReview,
) -> Result<(StagedCheckpoint, Checkpoint)> {
    owner(tx, review.scope)?;
    let stored = read(tx, review.scope, review.request)?;
    stored.current(
        review.scope,
        review.request,
        review.exact,
        review.policy,
        clock(tx)?,
    )?;
    if stored.state != "reserved" || stored.selection.activation != Activation::BaseCutover {
        return Err("successor requires an unspent exact base transition".into());
    }
    let (sequence, hash, workspace, payload): StoredCheckpoint = tx
        .query_row(
            "SELECT p.sequence,p.seal,p.workspace,p.payload
         FROM hangar_cutover_checkpoints AS p JOIN hangar_cutovers AS c USING(request,sequence)
         WHERE p.request=?1 AND c.failure IS NULL",
            [review.request],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?
        .ok_or("no active sealed checkpoint for this cutover")?;
    decode_staged(review, sequence, hash, workspace, &payload)
}

fn require_predecessor_gone(tx: &Connection, review: CutoverReview) -> Result<()> {
    let ready: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM hangar_cutover_reaps AS reap
           JOIN director_execution_runs AS run USING(execution)
           WHERE reap.request=?1 AND reap.execution=?2 AND run.outcome='stopped'
           AND (run.effective_expires_at IS NULL OR run.effective_expires_at>unixepoch())
           AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution=reap.execution))
         AND NOT EXISTS(SELECT 1 FROM director_execution_runs AS run
           JOIN executions AS e ON e.id=run.execution
           WHERE e.assignment=?3 AND run.outcome IS NULL)",
        params![
            review.request,
            i64::try_from(review.scope.execution)?,
            review.scope.assignment
        ],
        |row| row.get(0),
    )?;
    if !ready {
        return Err(
            "cutover successor requires the reaped predecessor and an idle Assignment".into(),
        );
    }
    Ok(())
}

pub(super) fn require_repository_start(
    tx: &Connection,
    director: [u8; 16],
    assignment: u32,
    successor: Option<&CutoverSuccessor>,
) -> Result<()> {
    if let Some(successor) = successor {
        let review = successor.review;
        if review.scope.director != director || review.scope.assignment != assignment {
            return Err("successor crossed an Assignment or Director".into());
        }
        require_predecessor_gone(tx, review)?;
        if sealed_transition(tx, review)?.0 != successor.sealed {
            return Err("successor no longer matches the sealed checkpoint".into());
        }
        let claim: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM hangar_cutover_successors WHERE request=?1 AND execution IS NULL)",
            [review.request], |row| row.get(0),
        )?;
        if !claim {
            return Err("no unused successor launch claim".into());
        }
    } else {
        let transitioning: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM hangar_environment_requests AS r JOIN hangar_cutovers AS c USING(request)
                          WHERE r.assignment=?1 AND r.state='reserved' AND c.failure IS NULL)",
            [assignment], |row| row.get(0),
        )?;
        if transitioning {
            return Err("an exact base cutover holds this Assignment".into());
        }
    }
    Ok(())
}

pub(super) fn register_successor(
    tx: &Connection,
    successor: &CutoverSuccessor,
    execution: i64,
) -> Result<()> {
    if tx.execute(
        "UPDATE hangar_cutover_successors SET execution=?2 WHERE request=?1 AND execution IS NULL",
        params![successor.review.request, execution],
    )? != 1
    {
        return Err("successor already registered".into());
    }
    Ok(())
}

type StoredCheckpoint = (u32, Hash, Hash, Vec<u8>);

// Native transport will call these methods after it confirms the guest
// workspace. No checkpoint can yet trigger a live successor launch.
#[allow(dead_code)]
impl Ledger {
    pub(crate) fn record_cutover_reap(
        &mut self,
        review: CutoverReview,
        reaped: &crate::poc::ReapedWorker,
    ) -> Result<()> {
        if !reaped.allows_publication() {
            return Err("predecessor did not finish an ordinary managed reap".into());
        }
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        sealed_transition(&tx, review)?;
        running(&tx, review.scope, clock(&tx)?)?;
        let execution = i64::try_from(review.scope.execution)?;
        if tx.execute(
            "INSERT INTO hangar_cutover_reaps(request,execution,peer_pid)
             SELECT ?1,id,peer_pid FROM executions WHERE id=?2 AND assignment=?3 AND peer_pid=?4",
            params![
                review.request,
                execution,
                review.scope.assignment,
                reaped.pid()
            ],
        )? != 1
            || !super::repository_artifact::finish_run(
                &tx,
                execution,
                super::DirectorExecutionOutcome::Stopped,
            )?
        {
            return Err("cutover reap did not match its predecessor".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn claim_cutover_successor(
        &mut self,
        review: CutoverReview,
    ) -> Result<CutoverSuccessor> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (sealed, checkpoint) = sealed_transition(&tx, review)?;
        require_predecessor_gone(&tx, review)?;
        if tx.execute(
            "INSERT INTO hangar_cutover_successors(request) VALUES (?1)
             ON CONFLICT DO NOTHING",
            [review.request],
        )? != 1
        {
            return Err("cutover successor has already been claimed".into());
        }
        let selection = read(&tx, review.scope, review.request)?.selection;
        tx.commit()?;
        Ok(CutoverSuccessor {
            review,
            sealed,
            checkpoint,
            selection,
        })
    }

    pub(crate) fn preflight_cutover_successor(&self, successor: &CutoverSuccessor) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        require_repository_start(
            &tx,
            successor.review.scope.director,
            successor.review.scope.assignment,
            Some(successor),
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn preflight_repository_without_cutover(
        &self,
        director: [u8; 16],
        assignment: u32,
    ) -> Result<()> {
        require_repository_start(&self.0, director, assignment, None)
    }

    pub(crate) fn complete_cutover_restore(
        &mut self,
        successor: &CutoverSuccessor,
        execution: i64,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let review = successor.review;
        if sealed_transition(&tx, review)?.0 != successor.sealed {
            return Err("successor restore is outside its sealed selection".into());
        }
        let successor_scope = Scope {
            execution: u64::try_from(execution)?,
            ..review.scope
        };
        running(&tx, successor_scope, clock(&tx)?)?;
        if tx.execute(
            "UPDATE hangar_cutover_successors SET restored_at=unixepoch()
             WHERE request=?1 AND execution=?2 AND restored_at IS NULL",
            params![review.request, execution],
        )? != 1 || tx.execute(
            "UPDATE hangar_environment_requests SET state='applied' WHERE request=?1 AND state='reserved'",
            [review.request],
        )? != 1 {
            return Err("successor restore does not match its registered execution".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn stage_native_cutover<S: std::io::Read + std::io::Write>(
        &mut self,
        review: CutoverReview,
        guest: &mut area51::repository_native::HostRepository<'_, S>,
        note: &str,
        explicit_no_work: bool,
    ) -> Result<StagedCheckpoint> {
        let workspace = guest.capture_cutover_workspace()?;
        let checkpoint = Checkpoint::stage(workspace, note, explicit_no_work)?;
        self.stage_cutover_checkpoint(review, &checkpoint)
    }

    pub(crate) fn freeze_and_begin_native_cutover<S: std::io::Read + std::io::Write>(
        &mut self,
        review: CutoverReview,
        guest: &mut area51::repository_native::HostRepository<'_, S>,
        seal: Hash,
    ) -> Result<StagedCheckpoint> {
        let frozen = guest.freeze_cutover_workspace()?;
        match self.begin_cutover(review, seal, frozen.fingerprint()) {
            Ok(checkpoint) => Ok(checkpoint),
            Err(error) => {
                // A failed thaw poisons the broker transport. The caller
                // must retire that worker, not continue issuing tools.
                guest.thaw_cutover_workspace()?;
                Err(error)
            }
        }
    }

    fn stage_cutover_checkpoint(
        &mut self,
        review: CutoverReview,
        checkpoint: &Checkpoint,
    ) -> Result<StagedCheckpoint> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_unstarted_cutover(&tx, review)?;
        let prior: Option<StoredCheckpoint> = tx
            .query_row(
                "SELECT sequence,seal,workspace,payload FROM hangar_cutover_checkpoints
             WHERE request=?1 ORDER BY sequence DESC LIMIT 1",
                [review.request],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let encoded = checkpoint.encode()?;
        if let Some((sequence, seal, workspace, bytes)) = &prior
            && *bytes == encoded
        {
            let (staged, _) = decode_staged(review, *sequence, *seal, *workspace, bytes)?;
            tx.commit()?;
            return Ok(staged);
        }
        let total: i64 = tx.query_row(
            "SELECT coalesce(sum(length(payload)),0) FROM hangar_cutover_checkpoints WHERE request=?1",
            [review.request], |row| row.get(0),
        )?;
        // Preserve immutable receipts without letting retries accumulate
        // unbounded storage. Replaying the latest exact stage is free.
        if u64::try_from(total)? + encoded.len() as u64
            > (checkpoint::MAX_CHECKPOINT_BYTES * 4) as u64
        {
            return Err("checkpoint history exceeds its bounded storage allowance".into());
        }
        let sequence = prior
            .as_ref()
            .map_or(0, |row| row.0)
            .checked_add(1)
            .ok_or("checkpoint sequence exhausted")?;
        let staged = StagedCheckpoint {
            sequence,
            seal: checkpoint::seal(
                review.scope,
                review.request,
                review.exact,
                sequence,
                checkpoint,
            )?,
            workspace: checkpoint.workspace().fingerprint(),
        };
        tx.execute(
            "INSERT INTO hangar_cutover_checkpoints(request,sequence,seal,workspace,payload)
             VALUES (?1,?2,?3,?4,?5)",
            params![
                review.request,
                staged.sequence,
                staged.seal,
                staged.workspace,
                encoded
            ],
        )?;
        tx.commit()?;
        Ok(staged)
    }

    /// The adapter holds its workspace write freeze while making a fresh
    /// observation and reserving cutover. The verified hash is not a hash
    /// supplied by a worker tool call or the earlier stage acknowledgement.
    fn begin_cutover(
        &mut self,
        review: CutoverReview,
        seal: Hash,
        observed_frozen_workspace: Hash,
    ) -> Result<StagedCheckpoint> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_unstarted_cutover(&tx, review)?;
        let Some((seq, hash, workspace, bytes)): Option<StoredCheckpoint> = tx
            .query_row(
                "SELECT sequence,seal,workspace,payload FROM hangar_cutover_checkpoints
             WHERE request=?1 ORDER BY sequence DESC LIMIT 1",
                [review.request],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
        else {
            return Err("no durable checkpoint for this base cutover".into());
        };
        let (staged, _) = decode_staged(review, seq, hash, workspace, &bytes)?;
        if staged.seal != seal || staged.workspace != observed_frozen_workspace {
            return Err(StaleCutover.into());
        }
        tx.execute(
            "INSERT INTO hangar_cutovers(request,sequence) VALUES (?1,?2)",
            params![review.request, staged.sequence],
        )?;
        tx.commit()?;
        Ok(staged)
    }

    /// Settlement retains the checkpoint even after process failure, expiry
    /// or policy revocation. It can never grant a retry or an implicit launch.
    pub(crate) fn fail_cutover(
        &mut self,
        review: CutoverReview,
        failure: CutoverFailure,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        owner(&tx, review.scope)?;
        let stored = read(&tx, review.scope, review.request)?;
        let reason = match failure {
            CutoverFailure::Admission => "admission",
            CutoverFailure::Restore => "restore",
            CutoverFailure::Interrupted => "interrupted",
        };
        if stored.review != review.exact
            || stored.state != "reserved"
            || stored.selection.activation != Activation::BaseCutover
            || tx.execute(
                "UPDATE hangar_cutovers SET failure=?2 WHERE request=?1 AND failure IS NULL",
                params![review.request, reason],
            )? != 1
            || tx.execute(
                "UPDATE hangar_environment_requests SET state='failed' WHERE request=?1",
                [review.request],
            )? != 1
        {
            return Err("cannot settle this base cutover failure".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn settle_unrestored_cutover(&mut self, review: CutoverReview) -> Result<()> {
        owner(&self.0, review.scope)?;
        let stored = read(&self.0, review.scope, review.request)?;
        if stored.review != review.exact || stored.selection.activation != Activation::BaseCutover {
            return Err("cannot settle a different base cutover".into());
        }
        if stored.state == "failed" {
            return Ok(());
        }
        let status: Option<(Option<i64>, Option<i64>)> = self
            .0
            .query_row(
                "SELECT execution,restored_at FROM hangar_cutover_successors WHERE request=?1",
                [review.request],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match status {
            Some((_, Some(_))) => Ok(()), // Ordinary task failure after a successful restore.
            Some((Some(_), None)) => self.fail_cutover(review, CutoverFailure::Restore),
            _ => self.fail_cutover(review, CutoverFailure::Admission),
        }
    }

    pub(crate) fn settle_interrupted_origin(&mut self, review: CutoverReview) -> Result<()> {
        owner(&self.0, review.scope)?;
        let stored = read(&self.0, review.scope, review.request)?;
        if stored.review == review.exact
            && stored.state == "failed"
            && stored.selection.activation == Activation::BaseCutover
        {
            return Ok(());
        }
        self.fail_cutover(review, CutoverFailure::Interrupted)
    }

    /// Private Director recovery only. Historical bytes never convey
    /// current scope, launch or disclosure authority.
    pub(crate) fn failed_cutover_checkpoint(
        &self,
        authority: &crate::director::VerifiedStateLease,
        review: CutoverReview,
    ) -> Result<(StagedCheckpoint, Checkpoint)> {
        authority.require_current()?;
        if authority.identity != review.scope.director {
            return Err("checkpoint recovery crossed Director state".into());
        }
        owner(&self.0, review.scope)?;
        let stored = read(&self.0, review.scope, review.request)?;
        let (seq, hash, workspace, bytes): StoredCheckpoint = self.0.query_row(
            "SELECT p.sequence,p.seal,p.workspace,p.payload FROM hangar_cutover_checkpoints AS p
             LEFT JOIN hangar_cutovers AS c USING(request)
             WHERE p.request=?1 AND ((c.failure IS NOT NULL AND c.sequence=p.sequence)
               OR (c.request IS NULL AND p.sequence=(SELECT max(sequence)
                   FROM hangar_cutover_checkpoints WHERE request=p.request)))",
            [review.request], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).optional()?.ok_or("no retained failed cutover in this requester scope")?;
        if stored.review != review.exact
            || stored.state != "failed"
            || stored.selection.activation != Activation::BaseCutover
        {
            return Err("failed cutover recovery does not match its review".into());
        }
        decode_staged(review, seq, hash, workspace, &bytes)
    }

    pub(crate) fn recover_failed_checkpoint(
        &self,
        authority: &crate::director::VerifiedStateLease,
        execution: i64,
        seal: Hash,
    ) -> Result<Checkpoint> {
        let execution_scope = u64::try_from(execution)?;
        authority.require_current()?;
        require_catalog_origin(&self.0, DIRECTOR_APPLICATION_ID, Some(authority.identity))?;
        let (request, exact, assignment, requester): (Id, Hash, u32, String) = self
            .0
            .query_row(
                "SELECT env.request,env.review,env.assignment,env.requester
             FROM hangar_environment_requests env
             JOIN hangar_cutover_checkpoints checkpoint USING(request)
             JOIN director_execution_runs run ON run.execution=env.execution
             WHERE env.execution=?1 AND checkpoint.seal=?2 AND env.state='failed'
               AND run.outcome IS NOT NULL
               AND NOT EXISTS(SELECT 1 FROM hangar_cutover_successors successor
                  JOIN director_execution_runs pending ON pending.execution=successor.execution
                  WHERE successor.request=env.request AND pending.outcome IS NULL)",
                params![execution, seal],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
            .ok_or("no stopped execution has this recoverable checkpoint")?;
        let requester = match requester.as_str() {
            "worker" => Requester::Worker,
            "director" => Requester::Director,
            _ => return Err("unrecognized checkpoint requester".into()),
        };
        let (staged, checkpoint) = self.failed_cutover_checkpoint(
            authority,
            CutoverReview {
                scope: Scope {
                    director: authority.identity,
                    assignment,
                    execution: execution_scope,
                    requester,
                },
                request,
                exact,
                policy: None,
            },
        )?;
        if staged.seal != seal {
            return Err("checkpoint is not the settled recovery revision".into());
        }
        Ok(checkpoint)
    }

    pub(crate) fn recoverable_checkpoints(
        &self,
        authority: &crate::director::VerifiedStateLease,
    ) -> Result<serde_json::Value> {
        authority.require_current()?;
        require_catalog_origin(&self.0, DIRECTOR_APPLICATION_ID, Some(authority.identity))?;
        let mut query = self.0.prepare(
            "SELECT env.execution,env.assignment,checkpoint.seal,
                    coalesce(cutover.failure,'not_triggered'),checkpoint.staged_at
             FROM hangar_environment_requests env
             JOIN director_execution_runs origin ON origin.execution=env.execution
             JOIN hangar_cutover_checkpoints checkpoint USING(request)
             LEFT JOIN hangar_cutovers cutover USING(request)
             LEFT JOIN hangar_cutover_successors successor USING(request)
             LEFT JOIN director_execution_runs future ON future.execution=successor.execution
             WHERE env.state='failed' AND origin.outcome IS NOT NULL
               AND (future.execution IS NULL OR future.outcome IS NOT NULL)
               AND ((cutover.failure IS NOT NULL AND cutover.sequence=checkpoint.sequence)
                 OR (cutover.request IS NULL AND checkpoint.sequence=(SELECT max(sequence)
                   FROM hangar_cutover_checkpoints WHERE request=env.request)))
             ORDER BY env.execution DESC, env.request",
        )?;
        let list = query
            .query_map([], |row| {
                let seal: Hash = row.get(2)?;
                Ok(serde_json::json!({
                    "execution":row.get::<_, i64>(0)?,
                    "assignment":row.get::<_, u32>(1)?,
                    "seal":crate::package_release::digest_hex(&seal),
                    "status":row.get::<_, String>(3)?,
                    "staged_at":row.get::<_, i64>(4)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(serde_json::Value::Array(list))
    }
}

fn requester(value: Requester) -> &'static str {
    match value {
        Requester::Worker => "worker",
        Requester::Director => "director",
    }
}

fn owner(connection: &Connection, scope: Scope) -> Result<()> {
    if pragma(connection, "application_id")? != DIRECTOR_APPLICATION_ID {
        return Err("environment requests require a Director-owned ledger".into());
    }
    require_catalog_origin(connection, DIRECTOR_APPLICATION_ID, Some(scope.director))
}

fn running(connection: &Connection, scope: Scope, now: u64) -> Result<()> {
    let active: bool = connection.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM executions AS e JOIN director_execution_runs AS r ON r.execution=e.id
            JOIN execution_cells AS c ON c.execution=e.id
            WHERE e.id=?1 AND e.assignment=?2 AND r.outcome IS NULL
            AND (r.effective_expires_at IS NULL OR r.effective_expires_at>?3)
            AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution=e.id))",
        params![
            i64::try_from(scope.execution)?,
            scope.assignment,
            i64::try_from(now)?
        ],
        |row| row.get(0),
    )?;
    if !active {
        return Err("environment request has no current execution in this Assignment".into());
    }
    Ok(())
}

struct Stored {
    request: Request,
    selection: Selection,
    review: Hash,
    expires_at: u64,
    state: String,
}

impl Stored {
    fn current(
        &self,
        scope: Scope,
        id: Id,
        exact: Hash,
        policy: Option<Hash>,
        now: u64,
    ) -> Result<()> {
        let bound = Review::bind(scope, id, &self.request, &self.selection, self.expires_at)?;
        bound.require_current(exact, now)?;
        if exact != self.review || policy != Some(self.selection.policy) {
            return Err("environment review or policy no longer matches".into());
        }
        Ok(())
    }
}

fn read(connection: &Connection, scope: Scope, id: Id) -> Result<Stored> {
    let (key, reason, selection, review, expires_at, state): (
        String,
        String,
        Vec<u8>,
        Hash,
        i64,
        String,
    ) = connection
        .query_row(
            "SELECT catalog_key, reason, selection, review, expires_at, state
             FROM hangar_environment_requests
             WHERE request=?1 AND execution=?2 AND assignment=?3 AND requester=?4",
            params![
                id,
                i64::try_from(scope.execution)?,
                scope.assignment,
                requester(scope.requester)
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?
        .ok_or("no environment request in this requester scope")?;
    Ok(Stored {
        request: Request::new(&key, &reason)?,
        selection: serde_json::from_slice(&selection)?,
        review,
        expires_at: u64::try_from(expires_at)?,
        state,
    })
}

fn clock(connection: &Connection) -> Result<u64> {
    Ok(u64::try_from(connection.query_row(
        "SELECT unixepoch()",
        [],
        |row| row.get::<_, i64>(0),
    )?)?)
}

// The broker adapter is the next increment. Until it is wired there is no
// public entry point or guest launch capable of spending these requests.
#[allow(dead_code)]
impl Ledger {
    pub(crate) fn preview_worker_environment(
        &self,
        director: [u8; 16],
        execution: i64,
        id: Id,
    ) -> Result<(Scope, Hash, Hash, Vec<u8>)> {
        let scope = worker_scope(&self.0, director, execution)?;
        let now = clock(&self.0)?;
        running(&self.0, scope, now)?;
        let stored = read(&self.0, scope, id)?;
        require_unrevoked_tool(&self.0, id)?;
        let policy = stored.selection.policy;
        stored.current(scope, id, stored.review, Some(policy), now)?;
        if stored.state != "pending" || stored.selection.activation != Activation::Additive {
            return Err("no pending additive tool request in this execution".into());
        }
        let mut bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "mode":"reviewed-native-tool-grant-v1",
            "director":crate::package_release::digest_hex(&director),
            "execution":execution, "assignment":scope.assignment,
            "request":crate::package_release::digest_hex(&id),
            "tool":stored.request.catalog_key(), "worker_reason":stored.request.reason(),
            "selection":stored.selection, "expires_at":stored.expires_at,
            "grant_digest":crate::package_release::digest_hex(&stored.review),
            "disclosure":"none; an independent reviewed recipient policy is required",
        }))?;
        bytes.push(b'\n');
        Ok((scope, stored.review, policy, bytes))
    }

    pub(crate) fn revoke_worker_environment(
        &self,
        director: [u8; 16],
        execution: i64,
        id: Id,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let scope = worker_scope(&tx, director, execution)?;
        let stored = read(&tx, scope, id)?;
        if stored.selection.activation != Activation::Additive {
            return Err("this request is not an additive worker tool grant".into());
        }
        require_unrevoked_tool(&tx, id)?;
        tx.execute(
            "INSERT INTO hangar_tool_revocations(request) VALUES(?1)",
            [id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn worker_environment_approved(
        &self,
        scope: Scope,
        id: Id,
        exact: Hash,
        policy: Hash,
    ) -> Result<bool> {
        let stored = current(&self.0, scope, id, exact, Some(policy))?;
        match stored.state.as_str() {
            "pending" => Ok(false),
            "approved" => Ok(true),
            _ => Err("tool approval is no longer pending or available".into()),
        }
    }

    pub(crate) fn propose_environment(
        &mut self,
        scope: Scope,
        id: Id,
        request: &Request,
        selection: &Selection,
        expires_at: u64,
    ) -> Result<Hash> {
        let bound = Review::bind(scope, id, request, selection, expires_at)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        owner(&tx, scope)?;
        let now = clock(&tx)?;
        running(&tx, scope, now)?;
        bound.require_current(bound.fingerprint(), now)?;
        tx.execute(
            "INSERT INTO hangar_environment_requests
             (request, assignment, execution, requester, catalog_key, reason, selection, review, expires_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(request) DO NOTHING",
            params![id, scope.assignment, i64::try_from(scope.execution)?, requester(scope.requester), request.catalog_key(),
                request.reason(), serde_json::to_vec(selection)?, bound.fingerprint(), i64::try_from(expires_at)?],
        )?;
        let stored = read(&tx, scope, id)?;
        stored.current(scope, id, bound.fingerprint(), Some(selection.policy), now)?;
        tx.commit()?;
        Ok(bound.fingerprint())
    }

    pub(crate) fn approve_environment(
        &mut self,
        scope: Scope,
        id: Id,
        exact: Hash,
        policy: Option<Hash>,
        authority: Approval,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = current(&tx, scope, id, exact, policy)?;
        let approval = match authority {
            Approval::Director => "director",
            Approval::Policy => "policy",
        };
        if stored.state != "pending" || tx.execute(
            "UPDATE hangar_environment_requests SET state='approved', approval=?2 WHERE request=?1",
            params![id, approval],
        )? != 1 {
            return Err("environment request is not pending".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn reserve_environment(
        &mut self,
        scope: Scope,
        id: Id,
        exact: Hash,
        policy: Option<Hash>,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = current(&tx, scope, id, exact, policy)?;
        if stored.state != "approved"
            || tx.execute(
                "UPDATE hangar_environment_requests SET state='reserved' WHERE request=?1
             AND NOT EXISTS (SELECT 1 FROM hangar_environment_requests
                             WHERE assignment=?2 AND state='reserved')",
                params![id, scope.assignment],
            )? != 1
        {
            return Err(
                "environment request is spent, unapproved or blocked by a running transition"
                    .into(),
            );
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn require_reserved_environment(
        &self,
        scope: Scope,
        id: Id,
        exact: Hash,
        policy: Option<Hash>,
    ) -> Result<Selection> {
        // Read all of the checks from one snapshot. The broker must also hold
        // the shared Director authority lease while it exposes the selection.
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        let stored = current(&tx, scope, id, exact, policy)?;
        if stored.state != "reserved" {
            return Err("no current environment reservation".into());
        }
        tx.commit()?;
        Ok(stored.selection)
    }

    pub(crate) fn fail_environment(&mut self, scope: Scope, id: Id, exact: Hash) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        owner(&tx, scope)?;
        // Failure settlement must remain possible after expiry, worker
        // teardown or revocation, but it never grants authority or retries.
        let stored = read(&tx, scope, id)?;
        if stored.review != exact
            || stored.state != "reserved"
            || tx.execute(
                "UPDATE hangar_environment_requests SET state='failed' WHERE request=?1
                 AND NOT EXISTS(SELECT 1 FROM hangar_cutovers WHERE request=?1)",
                [id],
            )? != 1
        {
            return Err("cannot settle this environment reservation".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn apply_environment(
        &mut self,
        scope: Scope,
        id: Id,
        exact: Hash,
        policy: Option<Hash>,
    ) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = current(&tx, scope, id, exact, policy)?;
        if stored.state != "reserved"
            || stored.selection.activation != Activation::Additive
            || tx.execute(
                "UPDATE hangar_environment_requests SET state='applied' WHERE request=?1",
                [id],
            )? != 1
        {
            return Err("cannot publish this environment reservation".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn require_applied_environment(
        &self,
        scope: Scope,
        id: Id,
        exact: Hash,
        policy: Option<Hash>,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Deferred)?;
        if current(&tx, scope, id, exact, policy)?.state != "applied" {
            return Err("environment tool was not activated".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn deny_environment(&mut self, scope: Scope, id: Id, exact: Hash) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        owner(&tx, scope)?;
        let stored = read(&tx, scope, id)?;
        if stored.review != exact
            || stored.state != "pending"
            || tx.execute(
                "UPDATE hangar_environment_requests SET state='denied' WHERE request=?1",
                [id],
            )? != 1
        {
            return Err("cannot deny this environment request".into());
        }
        tx.commit()?;
        Ok(())
    }
}

fn current(
    connection: &Connection,
    scope: Scope,
    id: Id,
    exact: Hash,
    policy: Option<Hash>,
) -> Result<Stored> {
    owner(connection, scope)?;
    require_unrevoked_tool(connection, id)?;
    let now = clock(connection)?;
    running(connection, scope, now)?;
    let stored = read(connection, scope, id)?;
    stored.current(scope, id, exact, policy, now)?;
    Ok(stored)
}

fn worker_scope(connection: &Connection, director: [u8; 16], execution: i64) -> Result<Scope> {
    let assignment = connection.query_row(
        "SELECT assignment FROM executions WHERE id=?1",
        [execution],
        |row| row.get(0),
    )?;
    let scope = Scope {
        director,
        assignment,
        execution: execution.try_into()?,
        requester: Requester::Worker,
    };
    owner(connection, scope)?;
    Ok(scope)
}

fn require_unrevoked_tool(connection: &Connection, id: Id) -> Result<()> {
    let revoked: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM hangar_tool_revocations WHERE request=?1)",
        [id],
        |row| row.get(0),
    )?;
    if revoked {
        return Err("worker tool grant was revoked".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::hangar_checkpoint::{StagedFile, Workspace};
    use area51::hangar_environment::{Activation, Object, Platform};
    use std::path::Path;

    fn fixture(state: &Path) -> Result<(Ledger, Scope, Request, Selection, u64)> {
        crate::director::report(Some(state), true)?;
        let lease = crate::director::VerifiedStateLease::acquire(state, true)?;
        let mut ledger = Ledger::create_or_open(state)?;
        ledger.create_program("Synthetic")?;
        ledger.create_cell("Synthetic", "Build")?;
        ledger.create_cell("Synthetic", "Other")?;
        ledger.0.execute_batch(
            "INSERT INTO approvals(assignment,capsule) VALUES (1,X'00'), (2,X'00');
             INSERT INTO executions(id,assignment,peer_pid) VALUES (11,1,100), (12,2,101);
             INSERT INTO execution_cells(execution,program,cell)
                 VALUES (11,'Synthetic','Build'), (12,'Synthetic','Other');
             INSERT INTO director_execution_runs(execution,scratch,effective_expires_at)
                 VALUES (11,'000000000001',NULL), (12,'000000000002',unixepoch()+120);",
        )?;
        let expires = clock(&ledger.0)? + 60;
        let scope = Scope {
            director: lease.identity,
            assignment: 1,
            execution: 11,
            requester: Requester::Worker,
        };
        Ok((
            ledger,
            scope,
            Request::new("build.synth", "Compile the example")?,
            Selection {
                platform: Platform::LinuxAmd64,
                activation: Activation::Additive,
                base: [3; 32],
                profile: [4; 32],
                configuration: [5; 32],
                policy: [6; 32],
                objects: vec![Object {
                    digest: [7; 32],
                    bytes: 40,
                }],
                max_bytes: 64,
                max_seconds: 30,
            },
            expires,
        ))
    }

    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    #[test]
    fn catalog_suggestions_are_scoped_bounded_and_cannot_be_spent() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (mut ledger, scope, request, selection, expiry) =
            fixture(&root.path().join("director"))?;
        assert!(ledger.record_catalog_need(scope, &request).is_err());
        let exact = b"synthetic approved OCI backing";
        let hash: Hash = sha2::Sha256::digest(exact).into();
        ledger.approve_oci(
            crate::oci_catalog::LaunchGate {
                director: scope.director,
                scope: super::super::Scope {
                    program: "Synthetic",
                    cell: "Build",
                },
                hash,
                expires_at: expiry.try_into()?,
            },
            exact,
        )?;
        ledger.0.execute(
            "INSERT INTO assignment_initial_oci(assignment,catalog_review) VALUES(1,?1)",
            [hash],
        )?;
        ledger.0.execute_batch(
            "INSERT INTO disclosures(execution,event)
            VALUES(11,'sending'),(11,'acknowledged');",
        )?;
        assert!(
            ledger
                .record_catalog_need(
                    Scope {
                        assignment: 2,
                        ..scope
                    },
                    &request
                )
                .is_err()
        );
        assert!(
            ledger
                .record_catalog_need(
                    Scope {
                        director: [9; 16],
                        ..scope
                    },
                    &request
                )
                .is_err()
        );
        assert!(
            ledger
                .record_catalog_need(
                    Scope {
                        requester: Requester::Director,
                        ..scope
                    },
                    &request
                )
                .is_err()
        );
        assert!(ledger.record_catalog_need(scope, &request)?);
        assert!(ledger.record_catalog_need(scope, &request)?);
        assert!(!ledger.record_catalog_need(
            scope,
            &Request::new(request.catalog_key(), "Changed reason")?
        )?);
        for n in 1..=7 {
            assert!(ledger.record_catalog_need(
                scope,
                &Request::new(&format!("build.tool-{n}"), "Fixture tool")?
            )?);
        }
        assert!(!ledger.record_catalog_need(scope, &Request::new("build.extra", "Too many")?)?);
        assert!(
            ledger
                .reserve_environment(scope, [3; 16], [4; 32], Some(selection.policy))
                .is_err()
        );
        assert_eq!(
            ledger.0.query_row(
                "SELECT count(*) FROM hangar_environment_requests",
                [],
                |row| row.get::<_, i64>(0)
            )?,
            0
        );
        let mut view = Vec::new();
        ledger.write_catalog_needs(Some(12), &mut view)?;
        assert!(view.is_empty());
        ledger.write_catalog_needs(Some(11), &mut view)?;
        assert_eq!(
            view.split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .count(),
            8
        );
        ledger.request_director_stop(11)?;
        assert!(ledger.record_catalog_need(scope, &request).is_err());
        Ok(())
    }

    #[test]
    fn a_director_reviews_only_the_exact_pending_worker_tool() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (mut ledger, scope, request, selection, expiry) =
            fixture(&root.path().join("director"))?;
        let id = [16; 16];
        let policy = selection.policy;
        let exact = ledger.propose_environment(scope, id, &request, &selection, expiry)?;
        assert!(!ledger.worker_environment_approved(scope, id, exact, policy)?);
        assert!(
            ledger
                .reserve_environment(scope, id, exact, Some(policy))
                .is_err()
        );
        assert!(
            ledger
                .preview_worker_environment(scope.director, 12, id)
                .is_err()
        );
        assert!(ledger.preview_worker_environment([99; 16], 11, id).is_err());
        let (reviewed_scope, review, reviewed_policy, preview) =
            ledger.preview_worker_environment(scope.director, 11, id)?;
        assert_eq!(
            (reviewed_scope, review, reviewed_policy),
            (scope, exact, policy)
        );
        let model_disclosure = serde_json::from_slice::<serde_json::Value>(&preview)?;
        assert_eq!(
            model_disclosure["disclosure"],
            "none; an independent reviewed recipient policy is required"
        );
        assert!(
            ledger
                .approve_environment(scope, id, [0; 32], Some(policy), Approval::Director)
                .is_err()
        );
        ledger.approve_environment(scope, id, exact, Some(policy), Approval::Director)?;
        assert!(ledger.worker_environment_approved(scope, id, exact, policy)?);
        assert!(
            ledger
                .preview_worker_environment(scope.director, 11, id)
                .is_err()
        );
        ledger.reserve_environment(scope, id, exact, Some(policy))?;
        ledger.apply_environment(scope, id, exact, Some(policy))?;
        ledger.require_applied_environment(scope, id, exact, Some(policy))?;
        assert!(
            ledger
                .revoke_worker_environment(scope.director, 12, id)
                .is_err()
        );
        ledger.revoke_worker_environment(scope.director, 11, id)?;
        assert!(
            ledger
                .require_applied_environment(scope, id, exact, Some(policy))
                .is_err()
        );
        assert!(
            ledger
                .worker_environment_approved(scope, id, exact, policy)
                .is_err()
        );
        assert!(
            ledger
                .reserve_environment(scope, id, exact, Some(policy))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn base_cutover_requires_latest_frozen_checkpoint_and_retains_failure_bytes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("director");
        let (mut ledger, scope, request, mut selection, expires) = fixture(&state)?;
        selection.activation = Activation::BaseCutover;
        let id = [9; 16];
        let policy = Some(selection.policy);
        let exact = ledger.propose_environment(scope, id, &request, &selection, expires)?;
        let review = CutoverReview {
            scope,
            request: id,
            exact,
            policy,
        };
        ledger.approve_environment(scope, id, exact, policy, Approval::Director)?;
        ledger.reserve_environment(scope, id, exact, policy)?;
        let source = |bytes: &[u8]| -> Result<_> {
            Ok(Checkpoint::stage(
                Workspace::capture(vec![StagedFile {
                    path: area51::repository_capsule::RepositoryPath::new("work/edit.txt")?,
                    bytes: bytes.to_vec(),
                }])?,
                "Run the remaining checks.",
                false,
            )?)
        };
        let first = source(b"first")?;
        let second = source(b"second")?;
        assert!(
            ledger
                .begin_cutover(review, [0; 32], first.workspace().fingerprint())
                .is_err()
        );
        let a = ledger.stage_cutover_checkpoint(review, &first)?;
        assert_eq!(ledger.stage_cutover_checkpoint(review, &first)?, a);
        assert!(
            ledger
                .begin_cutover(review, a.seal, second.workspace().fingerprint())
                .is_err()
        );
        let b = ledger.stage_cutover_checkpoint(review, &second)?;
        assert!(ledger.begin_cutover(review, a.seal, b.workspace).is_err());
        let crossed = CutoverReview {
            scope: Scope {
                assignment: 2,
                execution: 12,
                ..scope
            },
            ..review
        };
        assert!(ledger.begin_cutover(crossed, b.seal, b.workspace).is_err());
        let revoked = CutoverReview {
            policy: None,
            ..review
        };
        assert!(ledger.begin_cutover(revoked, b.seal, b.workspace).is_err());
        assert!(ledger.apply_environment(scope, id, exact, policy).is_err());
        assert_eq!(ledger.begin_cutover(review, b.seal, b.workspace)?, b);
        assert!(ledger.begin_cutover(review, b.seal, b.workspace).is_err());
        assert!(
            ledger
                .preflight_repository_without_cutover(scope.director, scope.assignment)
                .is_err()
        );
        assert!(ledger.claim_cutover_successor(review).is_err());
        // An administrative DB state by itself is not physical reap proof.
        ledger.0.execute(
            "UPDATE director_execution_runs SET outcome='stopped',finished_at=unixepoch() WHERE execution=?1",
            [i64::try_from(scope.execution)?],
        )?;
        assert!(ledger.claim_cutover_successor(review).is_err());
        assert!(ledger.stage_cutover_checkpoint(review, &first).is_err());
        assert!(ledger.fail_environment(scope, id, exact).is_err());
        drop(ledger);
        let mut reopened = Ledger::open_for_launch(&state)?;
        reopened.fail_cutover(revoked, CutoverFailure::Admission)?;
        assert!(
            reopened
                .fail_cutover(review, CutoverFailure::Restore)
                .is_err()
        );
        assert!(
            reopened
                .fail_cutover(review, CutoverFailure::Interrupted)
                .is_err()
        );
        let authority = crate::director::VerifiedStateLease::acquire(&state, false)?;
        assert_eq!(
            reopened.failed_cutover_checkpoint(&authority, revoked)?,
            (b, second.clone())
        );
        let execution = i64::try_from(scope.execution)?;
        assert_eq!(
            reopened.recover_failed_checkpoint(&authority, execution, b.seal)?,
            second
        );
        assert!(
            reopened
                .recover_failed_checkpoint(&authority, execution, a.seal)
                .is_err()
        );
        assert!(
            reopened
                .recover_failed_checkpoint(&authority, execution + 1, b.seal)
                .is_err()
        );
        let listed = reopened.recoverable_checkpoints(&authority)?;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["status"], "admission");
        assert!(listed[0].get("continuation_note").is_none());
        reopened.settle_interrupted_origin(revoked)?;
        assert!(
            reopened
                .failed_cutover_checkpoint(&authority, crossed)
                .is_err()
        );
        assert!(reopened.begin_cutover(review, b.seal, b.workspace).is_err());
        Ok(())
    }

    #[test]
    fn stale_native_stage_thaws_worker_and_only_latest_bytes_are_recoverable() -> Result<()> {
        use area51::{
            protocol,
            repository_capsule::{
                RepositoryCapsule, RepositoryInput, RepositoryOutput, RepositoryPath,
            },
            repository_native::{self, HostRepository, RUN_REPOSITORY_NATIVE},
            source_bundle::NamedSourceRevision,
        };
        use sha2::{Digest, Sha256};
        use std::{os::unix::net::UnixStream, thread};
        let root = tempfile::tempdir()?;
        let state = root.path().join("director");
        let (mut ledger, scope, request, mut selection, expires) = fixture(&state)?;
        selection.activation = Activation::BaseCutover;
        let id = [11; 16];
        let policy = Some(selection.policy);
        let exact = ledger.propose_environment(scope, id, &request, &selection, expires)?;
        let review = CutoverReview {
            scope,
            request: id,
            exact,
            policy,
        };
        ledger.approve_environment(scope, id, exact, policy, Approval::Director)?;
        ledger.reserve_environment(scope, id, exact, policy)?;

        let (mut host, mut worker) = UnixStream::pair()?;
        let job = thread::spawn(move || {
            assert_eq!(protocol::read::<1>(&mut worker)?, [RUN_REPOSITORY_NATIVE]);
            repository_native::run_guest(&mut worker)
        });
        let path = RepositoryPath::new("src/example.c")?;
        let source = NamedSourceRevision::new("example.c", 1)?;
        let original = b"int example(void) { return 1; }\n";
        let changed = b"int example(void) { return 2; }\n";
        let hash: Hash = Sha256::digest(original).into();
        let capsule = RepositoryCapsule::new(
            scope.assignment,
            RepositoryOutput::new(path.clone(), 2, hash)?,
            vec![RepositoryInput::new(path.clone(), source.clone(), hash)],
            "Continue the synthetic edit after the environment change.",
        )?;
        let mut guest = HostRepository::stage(&mut host, &capsule, &[(&source, original)])?;
        let old = ledger.stage_native_cutover(review, &mut guest, "No pending edit", true)?;
        assert!(guest.replace(&path, 2, &hash, changed)?);
        let stale = ledger
            .freeze_and_begin_native_cutover(review, &mut guest, old.seal)
            .expect_err("changed workspace must not authorize cutover");
        assert!(stale.is::<StaleCutover>());
        let new = ledger.stage_native_cutover(review, &mut guest, "Run the test suite", false)?;
        assert_eq!(
            ledger.freeze_and_begin_native_cutover(review, &mut guest, new.seal)?,
            new
        );
        guest.abort()?;
        job.join().unwrap()?;

        drop(ledger);
        let mut reopened = Ledger::open_for_launch(&state)?;
        reopened.settle_interrupted_origin(review)?;
        let authority = crate::director::VerifiedStateLease::acquire(&state, false)?;
        let (_, retained) = reopened.failed_cutover_checkpoint(&authority, review)?;
        assert_eq!(retained.workspace().files()[0].bytes, changed);
        assert_eq!(retained.note(), "Run the test suite");
        Ok(())
    }

    #[test]
    fn request_requires_exact_scope_selection_and_current_policy() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let state = tmp.path().join("director");
        let (mut ledger, scope, request, selection, expires) = fixture(&state)?;
        let id = [1; 16];
        let policy = Some(selection.policy);
        let exact = ledger.propose_environment(scope, id, &request, &selection, expires)?;
        assert_eq!(
            exact,
            ledger.propose_environment(scope, id, &request, &selection, expires)?
        );
        assert!(
            ledger
                .propose_environment(scope, id, &request, &selection, expires + 1)
                .is_err()
        );
        let crossed = Scope {
            assignment: 2,
            execution: 12,
            ..scope
        };
        assert!(
            ledger
                .propose_environment(crossed, id, &request, &selection, expires)
                .is_err()
        );
        for other in [
            crossed,
            Scope {
                director: [9; 16],
                ..scope
            },
            Scope {
                requester: Requester::Director,
                ..scope
            },
        ] {
            assert!(
                ledger
                    .approve_environment(other, id, exact, policy, Approval::Director)
                    .is_err()
            );
        }
        assert!(
            ledger
                .reserve_environment(scope, id, exact, policy)
                .is_err()
        );
        assert!(
            ledger
                .approve_environment(scope, id, [8; 32], policy, Approval::Director)
                .is_err()
        );
        assert!(
            ledger
                .approve_environment(scope, id, exact, None, Approval::Director)
                .is_err()
        );
        ledger.approve_environment(scope, id, exact, policy, Approval::Director)?;
        assert!(
            ledger
                .reserve_environment(scope, id, exact, Some([8; 32]))
                .is_err()
        );
        ledger.reserve_environment(scope, id, exact, policy)?;
        assert!(
            ledger
                .reserve_environment(scope, id, exact, policy)
                .is_err()
        );
        assert_eq!(
            ledger.require_reserved_environment(scope, id, exact, policy)?,
            selection
        );
        assert!(
            ledger
                .require_reserved_environment(scope, id, exact, None)
                .is_err()
        );
        assert!(ledger.apply_environment(scope, id, exact, None).is_err());
        ledger.apply_environment(scope, id, exact, policy)?;
        assert!(
            ledger
                .require_reserved_environment(scope, id, exact, policy)
                .is_err()
        );
        assert!(
            ledger
                .propose_environment(scope, id, &request, &selection, expires)
                .is_ok()
        );
        assert!(
            ledger
                .approve_environment(scope, id, exact, policy, Approval::Policy)
                .is_err()
        );

        let denied = ledger.propose_environment(scope, [2; 16], &request, &selection, expires)?;
        ledger.deny_environment(scope, [2; 16], denied)?;
        assert!(
            ledger
                .approve_environment(scope, [2; 16], denied, policy, Approval::Policy)
                .is_err()
        );
        assert!(
            ledger
                .propose_environment(scope, [3; 16], &request, &selection, clock(&ledger.0)?)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn only_one_concurrent_reservation_and_revocation_stops_activation() -> Result<()> {
        use std::sync::{Arc, Barrier};
        let tmp = tempfile::tempdir()?;
        let state = tmp.path().join("director");
        let (mut ledger, scope, request, selection, expires) = fixture(&state)?;
        let policy = Some(selection.policy);
        let ids = [[1; 16], [2; 16]];
        let mut reviews = [[0; 32]; 2];
        for (i, id) in ids.into_iter().enumerate() {
            reviews[i] = ledger.propose_environment(scope, id, &request, &selection, expires)?;
            ledger.approve_environment(scope, id, reviews[i], policy, Approval::Policy)?;
        }
        let gate = Arc::new(Barrier::new(2));
        let jobs = ids
            .into_iter()
            .zip(reviews)
            .map(|(id, review)| {
                let state = state.clone();
                let gate = Arc::clone(&gate);
                std::thread::spawn(move || {
                    let mut conn = Ledger::open_for_launch(&state).unwrap();
                    conn.0
                        .busy_timeout(std::time::Duration::from_secs(2))
                        .unwrap();
                    gate.wait();
                    (
                        id,
                        review,
                        conn.reserve_environment(scope, id, review, policy).is_ok(),
                    )
                })
            })
            .collect::<Vec<_>>();
        let results = jobs
            .into_iter()
            .map(|job| job.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|(_, _, won)| *won).count(), 1);
        let &(id, review, _) = results.iter().find(|(_, _, won)| *won).unwrap();
        let reopened = Ledger::open_for_launch(&state)?;
        reopened.require_reserved_environment(scope, id, review, policy)?;
        ledger.0.execute(
            "INSERT INTO execution_revocations(execution,revoked_by) VALUES (?1,?1)",
            [i64::try_from(scope.execution)?],
        )?;
        assert!(
            reopened
                .require_reserved_environment(scope, id, review, policy)
                .is_err()
        );
        assert!(ledger.apply_environment(scope, id, review, policy).is_err());
        ledger.fail_environment(scope, id, review)?;
        assert!(ledger.fail_environment(scope, id, review).is_err());
        assert!(
            results
                .iter()
                .filter(|(_, _, won)| !*won)
                .all(|(id, review, _)| {
                    ledger
                        .reserve_environment(scope, *id, *review, policy)
                        .is_err()
                })
        );
        Ok(())
    }
}
