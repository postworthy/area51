//! One-use verifier authority for the existing isolated Assembly supervisor.

use std::path::Path;

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::super::assignment::{deadline_passed, record_expiration};
use super::{
    Ledger, PatchVerification, PatchVerifierReview, active_patch, candidate, insert_attempt,
    load_execution, record_verdict, verifier_review_digest,
};
use crate::{
    Result,
    conformance::VerifiedNativeInstallation,
    poc::repository_assembly::{
        self, RepositoryAssemblyAuthority, RepositoryAssemblyOutcome, RepositoryAssemblyReview,
        SendBoundary,
    },
    scratch::AssemblyLeaseBinding,
};

impl Ledger {
    pub(crate) fn execute_patch_verifier(
        &self,
        state: &Path,
        installation: &VerifiedNativeInstallation,
        expected: &PatchVerifierReview,
    ) -> Result<i64> {
        let mut authority = PatchVerifierAuthority::new(self, expected);
        repository_assembly::execute_reviewed(
            state,
            expected.director,
            &expected.program,
            installation,
            expected.plan(),
            &mut authority,
        )
    }

    pub(crate) fn reconcile_abandoned_patch_verifier(
        &self,
        scratch: &AssemblyLeaseBinding<'_>,
        program: Option<&str>,
    ) -> Result<Option<i64>> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        type StoredLease = (i64, [u8; 16], [u8; 16], String, bool);
        let stored: Option<StoredLease> = tx
            .query_row(
                "SELECT execution, directory_identity, file_identity, program, finished
             FROM repository_patch_verifier_leases WHERE scratch=?1",
                [scratch.scratch],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((run, directory, file, selected, terminal)) = stored else {
            return Ok(None);
        };
        if directory != scratch.directory_identity
            || file != scratch.file_identity
            || program != Some(selected.as_str())
        {
            return Err("abandoned patch verifier differs from its exact scratch lease".into());
        }
        if terminal {
            return Ok(None);
        }
        tx.execute(
            "UPDATE repository_patch_verifier_leases SET finished=1 WHERE execution=?1",
            [run],
        )?;
        finish_aborted(&tx, run)?;
        // Lease recovery only closes an attempt. It cannot claim a checker’s
        // report, recreate approval, or publish any candidate bytes.
        tx.commit()?;
        Ok(Some(run))
    }

    pub(crate) fn is_terminal_patch_verifier_scratch(
        &self,
        scratch: &str,
        directory_identity: [u8; 16],
    ) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_patch_verifier_leases
             WHERE scratch=?1 AND directory_identity=?2 AND finished=1)",
            params![scratch, directory_identity],
            |row| row.get(0),
        )?)
    }
}

pub(super) struct PatchVerifierAuthority<'a> {
    ledger: &'a Ledger,
    expected: &'a PatchVerifierReview,
    proof: Option<PatchVerification>,
}

impl<'a> PatchVerifierAuthority<'a> {
    pub(super) fn new(ledger: &'a Ledger, expected: &'a PatchVerifierReview) -> Self {
        Self {
            ledger,
            expected,
            proof: None,
        }
    }

    fn require_current(
        &self,
        tx: &Transaction<'_>,
        review: &RepositoryAssemblyReview<'_>,
    ) -> Result<()> {
        let expected = self.expected;
        let approval = active_patch(tx, expected.director, expected.execution)?;
        let (manifest, _) = candidate(tx, expected.execution, &approval)?;
        if manifest != expected.manifest
            || review.director != expected.director
            || review.program != expected.program
            || review.program != approval.scope.program
            || review.plan != expected.plan()
            || verifier_review_digest(
                manifest,
                review.plan_sha256,
                review.package_manifest,
                review.compiler_overlay,
            ) != expected.digest()
        {
            return Err("Assembly verifier differs from its exact patch review".into());
        }
        Ok(())
    }

    fn phase(
        &self,
        tx: &Transaction<'_>,
        run: i64,
        scratch: &AssemblyLeaseBinding<'_>,
    ) -> Result<u8> {
        let proof = self
            .proof
            .as_ref()
            .ok_or("patch verifier did not reserve a lease")?;
        if run != proof.execution {
            return Err("patch verifier run identity differs".into());
        }
        tx.query_row(
            "SELECT lease.phase FROM repository_patch_verifier_leases AS lease
             JOIN repository_patch_verifications AS verification USING (execution)
             WHERE execution=?1 AND scratch=?2 AND directory_identity=?3 AND file_identity=?4
               AND program=?5 AND finished=0 AND verification.nonce=?6
               AND verification.outcome IS NULL",
            params![
                run,
                scratch.scratch,
                scratch.directory_identity,
                scratch.file_identity,
                self.expected.program,
                proof.nonce,
            ],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| "exact pending patch verifier scratch is unavailable".into())
    }
}

impl RepositoryAssemblyAuthority for PatchVerifierAuthority<'_> {
    fn consume_and_reserve(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        scratch: &AssemblyLeaseBinding<'_>,
    ) -> Result<i64> {
        let tx = Transaction::new_unchecked(&self.ledger.0, TransactionBehavior::Immediate)?;
        self.require_current(&tx, review)?;
        let expected = self.expected;
        let run = expected.execution;
        if self.proof.is_some() || load_execution(&tx, run)?.scratch == scratch.scratch {
            return Err("patch verification requires a fresh independent scratch lease".into());
        }
        let proof = insert_attempt(
            &tx,
            expected.director,
            run,
            expected.manifest,
            expected.digest(),
        )?;
        tx.execute(
            "INSERT INTO repository_patch_verifier_leases
               (execution, program, scratch, directory_identity, file_identity)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run,
                expected.program,
                scratch.scratch,
                scratch.directory_identity,
                scratch.file_identity
            ],
        )?;
        tx.commit()?;
        self.proof = Some(proof);
        Ok(run)
    }

    fn send_current(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        run: i64,
        scratch: &AssemblyLeaseBinding<'_>,
        boundary: SendBoundary,
        write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.ledger.0, TransactionBehavior::Immediate)?;
        let predecessor = match boundary {
            SendBoundary::Stage => 0,
            SendBoundary::Run(receipt) if receipt.plan_sha256() == review.plan_sha256 => 1,
            SendBoundary::Run(_) => {
                return Err("patch verifier did not echo the reviewed stage".into());
            }
        };
        if self.phase(&tx, run, scratch)? != predecessor {
            return Err("patch verifier send lacks its exact predecessor".into());
        }
        self.require_current(&tx, review)?;
        tx.execute(
            "UPDATE repository_patch_verifier_leases SET phase=phase+1 WHERE execution=?1",
            [run],
        )?;
        // The bounded broker write and the phase change share the revocation
        // lock. A fault ends this attempt; the approval cannot be replayed.
        write()?;
        tx.commit()?;
        Ok(())
    }

    fn settle(
        &mut self,
        review: &RepositoryAssemblyReview<'_>,
        run: i64,
        scratch: &AssemblyLeaseBinding<'_>,
        outcome: &RepositoryAssemblyOutcome,
        current: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let tx = Transaction::new_unchecked(&self.ledger.0, TransactionBehavior::Immediate)?;
        let phase = self.phase(&tx, run, scratch)?;
        let verdict = match outcome {
            RepositoryAssemblyOutcome::ReportedPass => Some((true, &[][..])),
            RepositoryAssemblyOutcome::ReportedFailure(bytes) => Some((false, bytes.as_slice())),
            _ => None,
        };
        let mut released = false;
        if let Some((passed, diagnostic)) = verdict
            && phase == 2
            && self.require_current(&tx, review).is_ok()
            && current()
        {
            let proof = self.proof.as_ref().ok_or("missing verifier attempt")?;
            let mut digest = Sha256::new();
            digest.update(b"AREA51 reaped patch test report v1\0");
            digest.update(proof.nonce);
            digest.update(proof.plan);
            digest.update([u8::from(passed)]);
            digest.update(Sha256::digest(diagnostic));
            record_verdict(&tx, proof, digest.finalize().into(), passed)?;
            released = true;
        }
        tx.execute(
            "UPDATE repository_patch_verifier_leases SET finished=1 WHERE execution=?1",
            [run],
        )?;
        if !released {
            finish_aborted(&tx, run)?;
        }
        tx.commit()?;
        Ok(released)
    }
}

fn finish_aborted(tx: &Transaction<'_>, execution: i64) -> Result<()> {
    let run = load_execution(tx, execution)?;
    if run.outcome.is_some() {
        return Ok(());
    }
    if !run.stop_requested && deadline_passed(tx, run.effective_expires_at)? {
        return record_expiration(tx, execution);
    }
    tx.execute(
        "UPDATE director_execution_runs SET outcome=?2, finished_at=unixepoch()
         WHERE execution=?1 AND outcome IS NULL",
        params![
            execution,
            if run.stop_requested {
                "stopped"
            } else {
                "failed"
            }
        ],
    )?;
    Ok(())
}
