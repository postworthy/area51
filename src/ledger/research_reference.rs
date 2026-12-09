//! Immutable binary custody and exact Research grants, never named-source rows.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{
    Result,
    research_reference::{MAX_RESEARCH_REFERENCE_BYTES, ReferenceBinding, current_seconds},
};

use super::{DIRECTOR_APPLICATION_ID, Ledger, pragma, require_catalog_origin};

pub(super) fn migrate_tool_requests(tx: &Transaction<'_>) -> Result<()> {
    let present: bool = tx.query_row(
    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('research_spec_receipts') WHERE name='tool_request')",
    [],
    |row| row.get(0),
)?;
    if !present {
        tx.execute_batch(
        "ALTER TABLE research_spec_receipts ADD COLUMN tool_request INTEGER NOT NULL DEFAULT 0 CHECK(tool_request IN (0,1));",
    )?;
    }
    Ok(())
}

pub(super) fn migrate(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS research_reference_objects (
            digest BLOB PRIMARY KEY CHECK(length(digest) = 32),
            body BLOB NOT NULL CHECK(length(body) BETWEEN 64 AND {MAX_RESEARCH_REFERENCE_BYTES})
        ) STRICT;
        CREATE TABLE IF NOT EXISTS research_reference_grants (
            director BLOB NOT NULL CHECK(length(director) = 16),
            assignment INTEGER NOT NULL CHECK(assignment BETWEEN 1 AND 4294967295),
            program TEXT NOT NULL,
            cell TEXT NOT NULL,
            name TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK(revision > 0),
            expires_at INTEGER NOT NULL CHECK(expires_at > 0),
            digest BLOB NOT NULL REFERENCES research_reference_objects(digest),
            exact_review BLOB NOT NULL CHECK(length(exact_review) > 0),
            PRIMARY KEY(assignment),
            UNIQUE(program,cell,name,revision),
            FOREIGN KEY(program,cell) REFERENCES cells(program,name)
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS research_reference_fixed_object BEFORE UPDATE ON research_reference_objects
            BEGIN SELECT RAISE(ABORT,'Research reference objects are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS research_reference_retained_object BEFORE DELETE ON research_reference_objects
            BEGIN SELECT RAISE(ABORT,'Research reference objects are retained'); END;
        CREATE TRIGGER IF NOT EXISTS research_reference_fixed_grant BEFORE UPDATE ON research_reference_grants
            BEGIN SELECT RAISE(ABORT,'Research reference grants are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS research_reference_retained_grant BEFORE DELETE ON research_reference_grants
            BEGIN SELECT RAISE(ABORT,'Research reference grants are retained'); END;"
    ))?;
    Ok(())
}

pub(super) fn migrate_observation(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS research_observation_attempts (
            review_sha256 BLOB PRIMARY KEY CHECK(length(review_sha256) = 32),
            assignment INTEGER NOT NULL REFERENCES research_reference_grants(assignment),
            started_at INTEGER NOT NULL
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS research_observation_fixed_attempt
        BEFORE UPDATE ON research_observation_attempts
            BEGIN SELECT RAISE(ABORT,'Research observation attempts are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS research_observation_retained_attempt
        BEFORE DELETE ON research_observation_attempts
            BEGIN SELECT RAISE(ABORT,'Research observation attempts are retained'); END;",
    )?;
    Ok(())
}

pub(super) fn migrate_model_disclosure(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS research_observation_receipts (
            review_sha256 BLOB PRIMARY KEY REFERENCES research_observation_attempts(review_sha256),
            receipt_sha256 BLOB NOT NULL UNIQUE CHECK(length(receipt_sha256) = 32)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS research_model_attempts (
            review_sha256 BLOB PRIMARY KEY CHECK(length(review_sha256) = 32),
            assignment INTEGER NOT NULL REFERENCES research_reference_grants(assignment),
            started_at INTEGER NOT NULL
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS research_observation_receipt_fixed
        BEFORE UPDATE ON research_observation_receipts
            BEGIN SELECT RAISE(ABORT,'Research observation receipts are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS research_observation_receipt_retained
        BEFORE DELETE ON research_observation_receipts
            BEGIN SELECT RAISE(ABORT,'Research observation receipts are retained'); END;
        CREATE TRIGGER IF NOT EXISTS research_model_attempt_fixed
        BEFORE UPDATE ON research_model_attempts
            BEGIN SELECT RAISE(ABORT,'Research model attempts are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS research_model_attempt_retained
        BEFORE DELETE ON research_model_attempts
            BEGIN SELECT RAISE(ABORT,'Research model attempts are retained'); END;",
    )?;
    Ok(())
}

pub(super) fn migrate_spec_clearance(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS research_spec_receipts (
            model_review BLOB PRIMARY KEY REFERENCES research_model_attempts(review_sha256),
            receipt_sha256 BLOB NOT NULL UNIQUE CHECK(length(receipt_sha256) = 32)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS clean_room_spec_deliveries (
            recipient_assignment INTEGER PRIMARY KEY CHECK(recipient_assignment BETWEEN 1 AND 4294967295),
            receipt_sha256 BLOB NOT NULL REFERENCES research_spec_receipts(receipt_sha256),
            spec_sha256 BLOB NOT NULL CHECK(length(spec_sha256) = 32),
            program TEXT NOT NULL,
            cell TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK(revision > 0),
            review_sha256 BLOB NOT NULL UNIQUE CHECK(length(review_sha256) = 32),
            expires_at INTEGER NOT NULL,
            delivered_at INTEGER,
            FOREIGN KEY(program,cell) REFERENCES cells(program,name)
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS research_spec_receipt_fixed BEFORE UPDATE ON research_spec_receipts
            BEGIN SELECT RAISE(ABORT,'Research spec receipts are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS research_spec_receipt_retained BEFORE DELETE ON research_spec_receipts
            BEGIN SELECT RAISE(ABORT,'Research spec receipts are retained'); END;
        CREATE TRIGGER IF NOT EXISTS clean_room_spec_retained BEFORE DELETE ON clean_room_spec_deliveries
            BEGIN SELECT RAISE(ABORT,'Clean-room spec deliveries are retained'); END;
        CREATE TRIGGER IF NOT EXISTS clean_room_spec_ack_once
        BEFORE UPDATE ON clean_room_spec_deliveries
        WHEN OLD.delivered_at IS NOT NULL OR NEW.delivered_at IS NULL
          OR NEW.recipient_assignment != OLD.recipient_assignment OR NEW.receipt_sha256 != OLD.receipt_sha256
          OR NEW.spec_sha256 != OLD.spec_sha256 OR NEW.program != OLD.program OR NEW.cell != OLD.cell
          OR NEW.revision != OLD.revision OR NEW.review_sha256 != OLD.review_sha256
          OR NEW.expires_at != OLD.expires_at
            BEGIN SELECT RAISE(ABORT,'Clean-room delivery only allows first receipt'); END;",
    )?;
    Ok(())
}

pub(super) fn migrate_clean_room_verification(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS clean_room_candidates (
            recipient_assignment INTEGER PRIMARY KEY REFERENCES clean_room_spec_deliveries(recipient_assignment),
            receipt_sha256 BLOB NOT NULL UNIQUE CHECK(length(receipt_sha256) = 32)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS clean_room_verifications (
            review_sha256 BLOB PRIMARY KEY CHECK(length(review_sha256) = 32),
            receipt_sha256 BLOB NOT NULL REFERENCES clean_room_candidates(receipt_sha256),
            expires_at INTEGER NOT NULL,
            outcome TEXT CHECK(outcome IN ('pass','mismatch','compile-rejected')),
            report_sha256 BLOB CHECK(length(report_sha256) = 32),
            CHECK((outcome IS NULL) = (report_sha256 IS NULL))
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS clean_room_candidate_fixed BEFORE UPDATE ON clean_room_candidates
            BEGIN SELECT RAISE(ABORT,'Implementation receipts are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS clean_room_candidate_retained BEFORE DELETE ON clean_room_candidates
            BEGIN SELECT RAISE(ABORT,'Implementation receipts are retained'); END;
        CREATE TRIGGER IF NOT EXISTS clean_room_verification_retained BEFORE DELETE ON clean_room_verifications
            BEGIN SELECT RAISE(ABORT,'Verification reviews are retained'); END;
        CREATE TRIGGER IF NOT EXISTS clean_room_verification_settle_once BEFORE UPDATE ON clean_room_verifications
        WHEN OLD.outcome IS NOT NULL OR NEW.outcome IS NULL OR NEW.receipt_sha256 != OLD.receipt_sha256
            OR NEW.review_sha256 != OLD.review_sha256 OR NEW.expires_at != OLD.expires_at
            BEGIN SELECT RAISE(ABORT,'Verification only allows the first result'); END;",
    )?;
    Ok(())
}

pub(super) fn migrate_clean_room_retry(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS clean_room_retries (
            failed_assignment INTEGER PRIMARY KEY REFERENCES clean_room_candidates(recipient_assignment),
            recipient_assignment INTEGER NOT NULL UNIQUE REFERENCES clean_room_spec_deliveries(recipient_assignment),
            verification BLOB NOT NULL REFERENCES clean_room_verifications(review_sha256),
            CHECK(failed_assignment != recipient_assignment)
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS clean_room_retry_fixed BEFORE UPDATE ON clean_room_retries
            BEGIN SELECT RAISE(ABORT,'Clean-room retries are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS clean_room_retry_retained BEFORE DELETE ON clean_room_retries
            BEGIN SELECT RAISE(ABORT,'Clean-room retries are retained'); END;",
    )?;
    Ok(())
}

fn require_owner(connection: &Connection, director: [u8; 16]) -> Result<()> {
    if pragma(connection, "application_id")? != DIRECTOR_APPLICATION_ID {
        return Err("Research reference requires Director-owned state".into());
    }
    require_catalog_origin(connection, DIRECTOR_APPLICATION_ID, Some(director))
}

impl Ledger {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn clean_room_retry_feedback(
        &self,
        release: &crate::research_reference::clearance::Release<'_>,
        spec: [u8; 32],
    ) -> Result<Option<&'static str>> {
        let Some(retry) = &release.retry else {
            return Ok(None);
        };
        require_owner(&self.0, release.director)?;
        let outcome: Option<String> = self.0.query_row(
            "SELECT verification.outcome
             FROM clean_room_verifications AS verification
             JOIN clean_room_candidates AS candidate USING(receipt_sha256)
             JOIN clean_room_spec_deliveries AS delivery USING(recipient_assignment)
             WHERE verification.review_sha256=?1 AND delivery.recipient_assignment=?2
               AND delivery.program=?3 AND delivery.cell=?4 AND delivery.spec_sha256=?5
               AND delivery.revision=?6 AND delivery.receipt_sha256=?7
               AND (?8 IS NULL OR (candidate.receipt_sha256=?8 AND verification.report_sha256=?9))
               AND NOT EXISTS(SELECT 1 FROM clean_room_retries WHERE failed_assignment=?2 OR recipient_assignment=?2)",
            params![retry.verification, retry.assignment, release.recipient.program,
                release.recipient.cell, spec, release.revision, release.receipt,
                retry.evidence.as_ref().map(|evidence| evidence.candidate),
                retry.evidence.as_ref().map(|evidence| evidence.report)],
            |row| row.get(0),
        ).optional()?;
        match outcome.as_deref() {
            Some("compile-rejected") => Ok(Some("The previous candidate did not compile. Recheck all Rust type conversions, borrows and standard library method calls.")),
            Some("mismatch") => Ok(Some("The previous candidate failed independent behavioral verification. Recheck the exact input, output streams and exit codes against the approved contract.")),
            _ => Err("retry requires an unused exact failed verification of this same Assignment contract".into()),
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn record_clean_room_candidate(
        &self,
        director: [u8; 16],
        review: [u8; 32],
        result: [u8; 32],
    ) -> Result<()> {
        require_owner(&self.0, director)?;
        if self.0.execute(
            "INSERT INTO clean_room_candidates(recipient_assignment,receipt_sha256)
             SELECT recipient_assignment,?2 FROM clean_room_spec_deliveries
             WHERE review_sha256=?1 AND delivered_at IS NOT NULL AND expires_at>unixepoch()",
            params![review, result],
        )? != 1
        {
            return Err("Implementation result has no current spec-delivery receipt".into());
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn require_clean_room_candidate(
        &self,
        director: [u8; 16],
        program: &str,
        assignment: u32,
        receipt: [u8; 32],
    ) -> Result<()> {
        require_owner(&self.0, director)?;
        let found: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM clean_room_candidates AS candidate
                JOIN clean_room_spec_deliveries AS delivery USING(recipient_assignment)
                WHERE candidate.receipt_sha256=?1 AND delivery.program=?2 AND recipient_assignment=?3)",
            params![receipt, program, assignment],
            |row| row.get(0),
        )?;
        if !found {
            return Err(
                "candidate receipt is not registered to this Implementation Assignment".into(),
            );
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn require_passing_clean_room_export(
        &self,
        director: [u8; 16],
        review: [u8; 32],
        receipt: [u8; 32],
        report: [u8; 32],
    ) -> Result<()> {
        require_owner(&self.0, director)?;
        let accepted: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM clean_room_verifications
             WHERE review_sha256=?1 AND receipt_sha256=?2 AND report_sha256=?3 AND outcome='pass')",
            params![review, receipt, report],
            |row| row.get(0),
        )?;
        if !accepted {
            return Err(
                "clean-room export requires the exact recorded passing Assembly result".into(),
            );
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn reserve_clean_room_verification(
        &self,
        review: &crate::research_reference::verification::AssemblyReview<'_>,
        approval: [u8; 32],
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        self.require_clean_room_candidate(
            review.director,
            review.program,
            review.assignment,
            review.candidate,
        )?;
        if tx.execute(
            "INSERT INTO clean_room_verifications(review_sha256,receipt_sha256,expires_at)
             SELECT ?1,?2,?3 WHERE ?3>unixepoch() ON CONFLICT DO NOTHING",
            params![approval, review.candidate, review.expires_at],
        )? != 1
        {
            return Err("Assembly verification was already spent or expired".into());
        }
        tx.commit()?;
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn complete_clean_room_verification(
        &self,
        director: [u8; 16],
        approval: [u8; 32],
        outcome: &str,
        report: [u8; 32],
    ) -> Result<()> {
        require_owner(&self.0, director)?;
        if self.0.execute(
            "UPDATE clean_room_verifications SET outcome=?2,report_sha256=?3
             WHERE review_sha256=?1 AND outcome IS NULL AND expires_at>unixepoch()",
            params![approval, outcome, report],
        )? != 1
        {
            return Err("Assembly verification no longer current".into());
        }
        Ok(())
    }

    /// Return only a settled, exact-report verdict. No case data crosses
    /// into the Director assistant's read-only status.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn clean_room_operator_verdict(
        &self,
        director: [u8; 16],
        review_digest: &str,
        report_digest: [u8; 32],
    ) -> Result<Option<&'static str>> {
        require_owner(&self.0, director)?;
        let outcome: Option<String> = self
            .0
            .query_row(
                "SELECT outcome FROM clean_room_verifications
             WHERE lower(hex(review_sha256))=?1 AND report_sha256=?2 AND outcome IS NOT NULL",
                params![review_digest, report_digest],
                |row| row.get(0),
            )
            .optional()?;
        Ok(match outcome.as_deref() {
            Some("pass") => Some("pass"),
            Some("mismatch") => Some("mismatch"),
            Some("compile-rejected") => Some("compile-rejected"),
            _ => None,
        })
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn record_research_spec(
        &self,
        binding: ReferenceBinding<'_>,
        review: [u8; 32],
        receipt: [u8; 32],
        tool_request: bool,
    ) -> Result<()> {
        require_owner(&self.0, binding.director)?;
        binding.validate_time(current_seconds()?)?;
        if self.0.execute(
            "INSERT INTO research_spec_receipts(model_review,receipt_sha256,tool_request)
             SELECT review_sha256,?1,?4 FROM research_model_attempts WHERE assignment=?2 AND review_sha256=?3",
            params![receipt, binding.assignment, review, tool_request],
        )? != 1 {
            return Err("Research spec has no matching model attempt".into());
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn require_research_tool_request(
        &self,
        binding: ReferenceBinding<'_>,
        receipt: [u8; 32],
    ) -> Result<()> {
        read_exact(&self.0, binding)?;
        let found: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM research_spec_receipts AS receipt
             JOIN research_model_attempts AS attempt ON attempt.review_sha256=receipt.model_review
             WHERE receipt.receipt_sha256=?1 AND attempt.assignment=?2 AND receipt.tool_request=1)",
            params![receipt, binding.assignment],
            |row| row.get(0),
        )?;
        if !found {
            return Err("tool request is not authenticated for this Research Assignment".into());
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn preflight_clean_room_spec(
        &self,
        release: &crate::research_reference::clearance::Release<'_>,
    ) -> Result<String> {
        require_owner(&self.0, release.director)?;
        self.require_cell(release.recipient)?;
        let source: Option<(String, i64)> = self
            .0
            .query_row(
                "SELECT grant.cell,grant.expires_at FROM research_spec_receipts AS receipt
             JOIN research_model_attempts AS attempt ON attempt.review_sha256=receipt.model_review
             JOIN research_reference_grants AS grant USING(assignment)
             WHERE receipt.receipt_sha256=?1 AND grant.director=?2 AND grant.program=?3
               AND grant.assignment=?4 AND receipt.tool_request=0",
                params![
                    release.receipt,
                    release.director,
                    release.recipient.program,
                    release.source_assignment
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (cell, source_expiry) =
            source.ok_or("no completed Research spec in that source Assignment")?;
        if cell == release.recipient.cell
            || release.source_assignment == release.assignment
            || release.revision == 0
            || release.assignment == 0
            || release.expires_at <= current_seconds()?
            || release.expires_at > source_expiry
        {
            return Err("spec Clearance requires a separate Cell and current expiry".into());
        }
        self.require_clean_room_pair(release, &cell)?;
        let used: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM clean_room_spec_deliveries WHERE recipient_assignment=?1)
                 OR EXISTS(SELECT 1 FROM research_reference_grants WHERE assignment=?1)
                 OR EXISTS(SELECT 1 FROM assignment_cells WHERE assignment=?1)
                 OR EXISTS(SELECT 1 FROM executions WHERE assignment=?1)",
            [release.assignment],
            |row| row.get(0),
        )?;
        if used {
            return Err(
                "Implementation Assignment is not fresh or its Clearance was already spent".into(),
            );
        }
        Ok(cell)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn require_clean_room_pair(
        &self,
        release: &crate::research_reference::clearance::Release<'_>,
        source_cell: &str,
    ) -> Result<()> {
        let mut pair = [source_cell, release.recipient.cell];
        pair.sort_unstable();
        let prohibited: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM director_prohibited_cell_pairs
             WHERE program=?1 AND first_cell=?2 AND second_cell=?3)",
            params![release.recipient.program, pair[0], pair[1]],
            |row| row.get(0),
        )?;
        if prohibited {
            return Err("spec Clearance includes a prohibited Cell pair".into());
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn require_clean_room_delivery(
        &self,
        release: &crate::research_reference::clearance::Release<'_>,
        review: [u8; 32],
        delivered: bool,
    ) -> Result<()> {
        require_owner(&self.0, release.director)?;
        let source: Option<String> = self
            .0
            .query_row(
                "SELECT grant.cell FROM clean_room_spec_deliveries AS delivery
             JOIN research_spec_receipts AS receipt USING(receipt_sha256)
             JOIN research_model_attempts AS attempt ON attempt.review_sha256=receipt.model_review
             JOIN research_reference_grants AS grant USING(assignment)
             WHERE delivery.review_sha256=?1 AND delivery.recipient_assignment=?2
               AND delivery.expires_at>unixepoch() AND (delivery.delivered_at IS NOT NULL)=?3
               AND NOT EXISTS(SELECT 1 FROM assignment_cells WHERE assignment=?2)
               AND NOT EXISTS(SELECT 1 FROM executions WHERE assignment=?2)",
                params![review, release.assignment, delivered],
                |row| row.get(0),
            )
            .optional()?;
        self.require_clean_room_pair(
            release,
            &source.ok_or("spec Clearance is no longer current")?,
        )
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn spend_clean_room_spec(
        &self,
        release: &crate::research_reference::clearance::Release<'_>,
        spec: [u8; 32],
        review: [u8; 32],
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        self.preflight_clean_room_spec(release)?;
        self.clean_room_retry_feedback(release, spec)?;
        tx.execute(
            "INSERT INTO clean_room_spec_deliveries
             (recipient_assignment,receipt_sha256,spec_sha256,program,cell,revision,review_sha256,expires_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![release.assignment, release.receipt, spec, release.recipient.program,
                release.recipient.cell, release.revision, review, release.expires_at],
        )?;
        if let Some(retry) = &release.retry {
            tx.execute(
                "INSERT INTO clean_room_retries(failed_assignment,recipient_assignment,verification) VALUES(?1,?2,?3)",
                params![retry.assignment, release.assignment, retry.verification],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn acknowledge_clean_room_spec(
        &self,
        director: [u8; 16],
        review: [u8; 32],
    ) -> Result<()> {
        require_owner(&self.0, director)?;
        if self.0.execute(
            "UPDATE clean_room_spec_deliveries SET delivered_at=unixepoch()
             WHERE review_sha256=?1 AND expires_at>unixepoch() AND delivered_at IS NULL",
            [review],
        )? != 1
        {
            return Err("could not acknowledge current spec Clearance".into());
        }
        Ok(())
    }

    pub(crate) fn record_research_observation(
        &self,
        binding: ReferenceBinding<'_>,
        review: [u8; 32],
        receipt: [u8; 32],
    ) -> Result<()> {
        require_owner(&self.0, binding.director)?;
        binding.validate_time(current_seconds()?)?;
        if self.0.execute(
            "INSERT INTO research_observation_receipts(review_sha256,receipt_sha256)
             SELECT review_sha256,?1 FROM research_observation_attempts
             WHERE assignment=?2 AND review_sha256=?3",
            params![receipt, binding.assignment, review],
        )? != 1
        {
            return Err("Research receipt has no matching observation attempt".into());
        }
        Ok(())
    }

    pub(crate) fn require_research_observation(
        &self,
        binding: ReferenceBinding<'_>,
        receipt: [u8; 32],
    ) -> Result<()> {
        require_owner(&self.0, binding.director)?;
        binding.validate_time(current_seconds()?)?;
        let matches: bool = self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM research_observation_receipts AS receipt
             JOIN research_observation_attempts AS attempt USING(review_sha256)
             WHERE assignment=?1 AND receipt_sha256=?2)",
            params![binding.assignment, receipt],
            |row| row.get(0),
        )?;
        if !matches {
            return Err("observation receipt is not verified for this Research Assignment".into());
        }
        Ok(())
    }

    pub(crate) fn consume_research_model_review(
        &self,
        binding: ReferenceBinding<'_>,
        digest: [u8; 32],
        receipts: &[[u8; 32]],
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        read_exact(&tx, binding)?;
        // Receipts and grants are immutable control-plane records. Check them
        // again before recording the one-shot disclosure.
        for receipt in receipts {
            self.require_research_observation(binding, *receipt)?;
        }
        if tx.execute(
            "INSERT INTO research_model_attempts(review_sha256,assignment,started_at)
             VALUES(?1,?2,?3) ON CONFLICT DO NOTHING",
            params![digest, binding.assignment, current_seconds()?],
        )? != 1
        {
            return Err("Research model review was already spent".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn consume_research_observation(
        &self,
        binding: ReferenceBinding<'_>,
        digest: [u8; 32],
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        read_exact(&tx, binding)?;
        if tx.execute(
            "INSERT INTO research_observation_attempts (review_sha256,assignment,started_at)
             VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
            params![digest, binding.assignment, current_seconds()?],
        )? != 1
        {
            return Err("Research observation review was already spent".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn research_staging_input(
        &self,
        binding: ReferenceBinding<'_>,
        exact_review: &[u8],
    ) -> Result<Vec<u8>> {
        let body = read_exact(&self.0, binding)?;
        if binding.review(&body)? != exact_review {
            return Err("Research staging requires the exact immutable Director review".into());
        }
        Ok(body)
    }

    pub(crate) fn approve_research_reference(
        &self,
        binding: ReferenceBinding<'_>,
        body: &[u8],
        preview: &[u8],
    ) -> Result<()> {
        require_owner(&self.0, binding.director)?;
        self.require_cell(binding.scope)?;
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        binding.validate_time(current_seconds()?)?;
        let was_recipient: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM clean_room_spec_deliveries WHERE recipient_assignment=?1)",
            [binding.assignment],
            |row| row.get(0),
        )?;
        if was_recipient {
            return Err("Implementation Assignment cannot acquire a Research reference".into());
        }
        if binding.review(body)? != preview {
            return Err("Research reference differs from its exact Director review".into());
        }
        tx.execute(
            "INSERT INTO research_reference_objects(digest,body) VALUES(?1,?2)
             ON CONFLICT(digest) DO NOTHING",
            params![binding.digest, body],
        )?;
        tx.execute(
            "INSERT INTO research_reference_grants
             (director,assignment,program,cell,name,revision,expires_at,digest,exact_review)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT DO NOTHING",
            params![
                binding.director,
                binding.assignment,
                binding.scope.program,
                binding.scope.cell,
                binding.reference.name(),
                binding.reference.revision(),
                binding.expires_at,
                binding.digest,
                preview,
            ],
        )?;
        // Resolving the persisted binding before commit prevents an occupied
        // grant or content key from behaving like a successful approval.
        if read_exact(&tx, binding)? != body {
            return Err("stored Research reference bytes differ from approval".into());
        }
        tx.commit()?;
        Ok(())
    }
}

/// This must remain a control-plane interface. It is not a worker retrieval
/// tool, and binds only to a Director-created Research launch selection.
fn read_exact(connection: &Connection, binding: ReferenceBinding<'_>) -> Result<Vec<u8>> {
    require_owner(connection, binding.director)?;
    let now = current_seconds()?;
    binding.validate_time(now)?;
    let record: Option<(Vec<u8>, Vec<u8>)> = connection
        .query_row(
            "SELECT object.body, grant.exact_review FROM research_reference_grants AS grant
         JOIN research_reference_objects AS object ON object.digest=grant.digest
         WHERE grant.director=?1 AND grant.assignment=?2 AND grant.program=?3 AND grant.cell=?4
          AND grant.name=?5 AND grant.revision=?6 AND grant.expires_at=?7 AND grant.digest=?8
          AND grant.expires_at>?9",
            params![
                binding.director,
                binding.assignment,
                binding.scope.program,
                binding.scope.cell,
                binding.reference.name(),
                binding.reference.revision(),
                binding.expires_at,
                binding.digest,
                now
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (body, preview) = record.ok_or("no exact approved Research reference in this scope")?;
    if binding.review(&body)? != preview {
        return Err("stored Research reference differs from its immutable review".into());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use area51::source_bundle::NamedSourceRevision;
    use sha2::{Digest, Sha256};

    use super::*;

    use crate::ledger::Scope;

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn clean_room_retry_binds_failed_verification_same_contract_and_one_successor() -> Result<()> {
        use crate::research_reference::{
            clearance::{Release, Retry},
            verification::AssemblyReview,
        };

        let temp = tempfile::tempdir()?;
        let state = temp.path().join("director");
        crate::director::report(Some(&state), true)?;
        crate::director::with_verified_state(&state, true, |state, director| {
            let mut ledger = Ledger::create_or_open(state)?;
            ledger.create_program("Synthetic")?;
            ledger.create_cell("Synthetic", "Research")?;
            ledger.create_cell("Synthetic", "Implementation")?;
            let mut elf = [0u8; 64];
            elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            elf[16..24].copy_from_slice(&[3, 0, 62, 0, 1, 0, 0, 0]);
            elf[52] = 64;
            let input = NamedSourceRevision::new("fixture", 1)?;
            let expires_at = current_seconds()? + 120;
            let original = ReferenceBinding {
                director,
                scope: Scope {
                    program: "Synthetic",
                    cell: "Research",
                },
                reference: &input,
                assignment: 1,
                expires_at,
                digest: Sha256::digest(elf).into(),
            };
            ledger.approve_research_reference(original, &elf, &original.review(&elf)?)?;
            ledger.consume_research_observation(original, [2; 32])?;
            ledger.record_research_observation(original, [2; 32], [3; 32])?;
            ledger.consume_research_model_review(original, [4; 32], &[[3; 32]])?;
            ledger.record_research_spec(original, [4; 32], [5; 32], false)?;
            ledger.consume_research_model_review(original, [12; 32], &[])?;
            ledger.record_research_spec(original, [12; 32], [13; 32], true)?;
            assert!(
                ledger
                    .require_research_tool_request(original, [5; 32])
                    .is_err()
            );
            assert!(
                ledger
                    .require_research_tool_request(original, [14; 32])
                    .is_err()
            );
            ledger.require_research_tool_request(original, [13; 32])?;
            let mut release = Release {
                director,
                receipt: [5; 32],
                source_assignment: 1,
                recipient: Scope {
                    program: "Synthetic",
                    cell: "Implementation",
                },
                assignment: 2,
                revision: 1,
                expires_at,
                retry: None,
            };
            release.receipt = [13; 32];
            assert!(
                ledger
                    .spend_clean_room_spec(&release, [6; 32], [7; 32])
                    .is_err()
            );
            release.receipt = [5; 32];
            ledger.spend_clean_room_spec(&release, [6; 32], [7; 32])?;
            ledger.acknowledge_clean_room_spec(director, [7; 32])?;
            ledger.record_clean_room_candidate(director, [7; 32], [8; 32])?;
            let approval = AssemblyReview {
                state,
                director,
                program: "Synthetic",
                assignment: 2,
                expires_at,
                candidate: [8; 32],
                package_manifest: [0; 32],
                compiler_overlay: [0; 32],
            };
            ledger.reserve_clean_room_verification(&approval, [9; 32])?;
            release.assignment = 3;
            release.retry = Some(Retry {
                assignment: 2,
                verification: [9; 32],
                evidence: Some(crate::research_reference::clearance::RetryEvidence {
                    candidate: [8; 32],
                    report: [10; 32],
                }),
            });
            assert!(ledger.clean_room_retry_feedback(&release, [6; 32]).is_err());
            ledger.complete_clean_room_verification(director, [9; 32], "mismatch", [10; 32])?;
            let review_digest = "09".repeat(32);
            assert_eq!(
                ledger.clean_room_operator_verdict(director, &review_digest, [10; 32])?,
                Some("mismatch")
            );
            assert_eq!(
                ledger.clean_room_operator_verdict(director, &review_digest, [99; 32])?,
                None
            );
            assert_eq!(
                ledger.clean_room_operator_verdict(director, &"10".repeat(32), [10; 32])?,
                None
            );
            assert!(
                ledger
                    .clean_room_operator_verdict([0; 16], &review_digest, [10; 32])
                    .is_err()
            );
            release
                .retry
                .as_mut()
                .unwrap()
                .evidence
                .as_mut()
                .unwrap()
                .report = [14; 32];
            assert!(ledger.clean_room_retry_feedback(&release, [6; 32]).is_err());
            release
                .retry
                .as_mut()
                .unwrap()
                .evidence
                .as_mut()
                .unwrap()
                .report = [10; 32];
            release
                .retry
                .as_mut()
                .unwrap()
                .evidence
                .as_mut()
                .unwrap()
                .candidate = [15; 32];
            assert!(ledger.clean_room_retry_feedback(&release, [6; 32]).is_err());
            release
                .retry
                .as_mut()
                .unwrap()
                .evidence
                .as_mut()
                .unwrap()
                .candidate = [8; 32];
            assert!(
                ledger
                    .clean_room_retry_feedback(&release, [11; 32])
                    .is_err()
            );
            assert!(
                ledger
                    .clean_room_retry_feedback(&release, [6; 32])?
                    .unwrap()
                    .contains("behavioral verification")
            );
            ledger.spend_clean_room_spec(&release, [6; 32], [12; 32])?;
            release.assignment = 4;
            assert!(
                ledger
                    .spend_clean_room_spec(&release, [6; 32], [13; 32])
                    .is_err()
            );
            Ok(())
        })
    }

    #[test]
    fn research_custody_does_not_alias_text_or_accept_crossed_or_changed_reviews() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("director");
        crate::director::report(Some(&state), true)?;
        crate::director::with_verified_state(&state, true, |path, director| {
            let mut ledger = Ledger::create_or_open(path)?;
            ledger.create_program("Synthetic")?;
            ledger.create_cell("Synthetic", "Research")?;
            ledger.create_cell("Synthetic", "Implementation")?;
            let scope = Scope {
                program: "Synthetic",
                cell: "Research",
            };
            let mut body = [0u8; 128];
            body[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            body[16..24].copy_from_slice(&[3, 0, 62, 0, 1, 0, 0, 0]);
            body[52] = 64;
            let reference = NamedSourceRevision::new("fixture", 1)?;
            let binding = ReferenceBinding {
                director,
                scope,
                reference: &reference,
                assignment: 41,
                expires_at: current_seconds()? + 60,
                digest: Sha256::digest(body).into(),
            };
            let review = binding.review(&body)?;
            ledger.approve_research_reference(binding, &body, &review)?;
            assert_eq!(read_exact(&ledger.0, binding)?, body);
            assert!(
                read_exact(
                    &ledger.0,
                    ReferenceBinding {
                        scope: Scope {
                            cell: "Implementation",
                            ..scope
                        },
                        ..binding
                    }
                )
                .is_err()
            );
            assert!(
                read_exact(
                    &ledger.0,
                    ReferenceBinding {
                        assignment: 42,
                        ..binding
                    }
                )
                .is_err()
            );
            assert!(
                read_exact(
                    &ledger.0,
                    ReferenceBinding {
                        director: [0; 16],
                        ..binding
                    }
                )
                .is_err()
            );
            assert!(
                read_exact(
                    &ledger.0,
                    ReferenceBinding {
                        expires_at: 1,
                        ..binding
                    }
                )
                .is_err()
            );
            assert!(
                read_exact(
                    &ledger.0,
                    ReferenceBinding {
                        reference: &NamedSourceRevision::new("fixture", 2)?,
                        ..binding
                    }
                )
                .is_err()
            );
            body[64] ^= 1;
            let changed = ReferenceBinding {
                digest: Sha256::digest(body).into(),
                ..binding
            };
            assert!(
                ledger
                    .approve_research_reference(changed, &body, &review)
                    .is_err()
            );
            assert!(
                ledger
                    .approve_research_reference(changed, &body, &changed.review(&body)?)
                    .is_err()
            );
            let objects: u32 =
                ledger
                    .0
                    .query_row("SELECT count(*) FROM research_reference_objects", [], |r| {
                        r.get(0)
                    })?;
            assert_eq!(objects, 1);
            let text_objects: u32 =
                ledger
                    .0
                    .query_row("SELECT count(*) FROM named_source_revisions", [], |r| {
                        r.get(0)
                    })?;
            assert_eq!(text_objects, 0);
            Ok(())
        })
    }
}
