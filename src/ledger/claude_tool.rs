//! Host authorization to release a projection through retained Claude Code.
//! The CLI owns TLS. A durable receipt records a permitted disclosure attempt,
//! not a claim that Anthropic received or accounted for a request.

use area51::hangar_environment::BundledTool;
use rusqlite::{Connection, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::Ledger;
use crate::Result;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS claude_tool_approvals (
    assignment INTEGER PRIMARY KEY REFERENCES director_contractor_reviews(assignment),
    director BLOB NOT NULL CHECK(length(director)=16),
    recipient BLOB NOT NULL CHECK(length(recipient)=32),
    catalog BLOB NOT NULL REFERENCES director_oci_approvals(review_sha256),
    tool TEXT NOT NULL CHECK(tool IN ('checksum.sha256','inspect.elf-metadata','inspect.byte-window')),
    input_revision INTEGER NOT NULL CHECK(input_revision>0),
    input_sha256 BLOB NOT NULL CHECK(length(input_sha256)=32),
    projection_sha256 BLOB NOT NULL CHECK(length(projection_sha256)=32),
    max_bytes INTEGER NOT NULL CHECK(max_bytes BETWEEN 1 AND 4096),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS claude_tool_revocations (
    assignment INTEGER PRIMARY KEY REFERENCES claude_tool_approvals(assignment),
    revoked_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE IF NOT EXISTS claude_tool_disclosures (
    assignment INTEGER PRIMARY KEY REFERENCES claude_tool_approvals(assignment),
    execution INTEGER NOT NULL UNIQUE REFERENCES director_contractor_runs(execution),
    activation BLOB NOT NULL UNIQUE REFERENCES hangar_environment_requests(request),
    projection_bytes INTEGER NOT NULL CHECK(projection_bytes BETWEEN 1 AND 4096),
    reserved_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER IF NOT EXISTS claude_tool_approval_fixed BEFORE UPDATE ON claude_tool_approvals
    BEGIN SELECT RAISE(ABORT,'Claude tool approval is immutable'); END;
CREATE TRIGGER IF NOT EXISTS claude_tool_approval_retained BEFORE DELETE ON claude_tool_approvals
    BEGIN SELECT RAISE(ABORT,'Claude tool approval is retained'); END;
CREATE TRIGGER IF NOT EXISTS claude_tool_revoke_fixed BEFORE UPDATE ON claude_tool_revocations
    BEGIN SELECT RAISE(ABORT,'Claude tool revocation is immutable'); END;
CREATE TRIGGER IF NOT EXISTS claude_tool_revoke_retained BEFORE DELETE ON claude_tool_revocations
    BEGIN SELECT RAISE(ABORT,'Claude tool revocation is retained'); END;
CREATE TRIGGER IF NOT EXISTS claude_tool_disclosure_fixed BEFORE UPDATE ON claude_tool_disclosures
    BEGIN SELECT RAISE(ABORT,'Claude tool disclosure is immutable'); END;
CREATE TRIGGER IF NOT EXISTS claude_tool_disclosure_retained BEFORE DELETE ON claude_tool_disclosures
    BEGIN SELECT RAISE(ABORT,'Claude tool disclosure is retained'); END;";

/// Widen the stored key to the existing portable byte-window tool. Preserve
/// every approval, revocation and consumed result. Legacy metadata keys stay
/// readable as history but cannot be used by the current release gate.
pub(super) fn migrate_v93(db: &Connection) -> Result<()> {
    db.execute_batch(
        "DROP TRIGGER claude_tool_approval_fixed;
        DROP TRIGGER claude_tool_approval_retained;
        DROP TRIGGER claude_tool_revoke_fixed;
        DROP TRIGGER claude_tool_revoke_retained;
        DROP TRIGGER claude_tool_disclosure_fixed;
        DROP TRIGGER claude_tool_disclosure_retained;
        ALTER TABLE claude_tool_disclosures RENAME TO claude_tool_disclosures_v93;
        ALTER TABLE claude_tool_revocations RENAME TO claude_tool_revocations_v93;
        ALTER TABLE claude_tool_approvals RENAME TO claude_tool_approvals_v93;",
    )?;
    db.execute_batch(SCHEMA)?;
    db.execute_batch(
        "INSERT INTO claude_tool_approvals SELECT * FROM claude_tool_approvals_v93;
        INSERT INTO claude_tool_revocations SELECT * FROM claude_tool_revocations_v93;
        INSERT INTO claude_tool_disclosures SELECT * FROM claude_tool_disclosures_v93;
        DROP TABLE claude_tool_disclosures_v93;
        DROP TABLE claude_tool_revocations_v93;
        DROP TABLE claude_tool_approvals_v93;",
    )?;
    Ok(())
}

/// All fields come from an exact Director review. The recipient digest binds
/// the installation, Assignment, org, exclusive CLI-owned profile identity,
/// and approved provider authority. The guest supplies none of these fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClaudeToolReview {
    pub(crate) director: [u8; 16],
    pub(crate) assignment: u32,
    pub(crate) recipient: [u8; 32],
    pub(crate) catalog: [u8; 32],
    pub(crate) tool: BundledTool,
    pub(crate) input_revision: u32,
    pub(crate) input_sha256: [u8; 32],
    pub(crate) projection_sha256: [u8; 32],
    pub(crate) max_bytes: u32,
    pub(crate) expires_at: i64,
}

const CURRENT: &str = "SELECT EXISTS(SELECT 1 FROM claude_tool_approvals a
    JOIN director_contractor_reviews c USING(assignment)
    JOIN director_contractor_oci o USING(assignment)
    JOIN director_oci_approvals image ON image.review_sha256=o.catalog_review
    JOIN director_ledger_origin origin ON origin.singleton=1
    WHERE a.assignment=?1 AND a.director=?2 AND a.recipient=?3 AND a.catalog=?4
      AND a.tool=?5 AND a.input_revision=?6 AND a.input_sha256=?7
      AND a.projection_sha256=?8 AND a.max_bytes=?9 AND a.expires_at=?10
      AND c.review_digest=a.recipient AND image.review_sha256=a.catalog
      AND image.director=a.director AND origin.director=a.director
      AND a.expires_at>unixepoch() AND image.expires_at>=a.expires_at
      AND NOT EXISTS(SELECT 1 FROM claude_tool_revocations v WHERE v.assignment=a.assignment)
      AND NOT EXISTS(SELECT 1 FROM director_oci_revocations v WHERE v.review_sha256=a.catalog))";

impl ClaudeToolReview {
    fn validate(self) -> Result<()> {
        if !matches!(self.tool, BundledTool::Sha256 | BundledTool::ByteWindow)
            || self.director == [0; 16]
            || self.assignment == 0
            || self.input_revision == 0
            || [
                self.recipient,
                self.catalog,
                self.input_sha256,
                self.projection_sha256,
            ]
            .contains(&[0; 32])
            || !(1..=4096).contains(&self.max_bytes)
            || (self.tool == BundledTool::Sha256 && self.max_bytes != 64)
            || self.expires_at <= 0
        {
            return Err("invalid Claude tool result review".into());
        }
        Ok(())
    }

    fn require_current(self, db: &Connection) -> Result<()> {
        self.validate()?;
        let exact: bool = db.query_row(
            CURRENT,
            params![
                self.assignment,
                self.director,
                self.recipient,
                self.catalog,
                self.tool.key(),
                self.input_revision,
                self.input_sha256,
                self.projection_sha256,
                self.max_bytes,
                self.expires_at
            ],
            |r| r.get(0),
        )?;
        if !exact {
            return Err("no current exact Claude result and recipient approval".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{AssignmentGrants, Scope};
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    const PROJECTION: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const ACTIVATION: [u8; 16] = [31; 16];

    fn fixture(state: &std::path::Path) -> Result<(Ledger, ClaudeToolReview, i64)> {
        fixture_with(state, BundledTool::Sha256, PROJECTION, 64)
    }

    fn fixture_with(
        state: &std::path::Path,
        tool: BundledTool,
        projection: &[u8],
        max_bytes: u32,
    ) -> Result<(Ledger, ClaudeToolReview, i64)> {
        crate::director::report(Some(state), true)?;
        let director = crate::director::with_verified_state(state, false, |_, id| Ok(id))?;
        let mut ledger = Ledger::create_or_open(state)?;
        let scope = Scope {
            program: "Claude result",
            cell: "Synthetic",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 1,
        };
        let capsule = TaskCapsule::new(109, grant, "Synthetic")?;
        ledger.publish_source(scope, grant, "pub const BENIGN: u32 = 42;\n")?;
        let source = ledger.reviewable_source(scope, grant)?;
        let assignment_review = [4; 32];
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &assignment_review,
            AssignmentGrants {
                source_input: Some(&source),
                ..Default::default()
            },
        )?;
        let now: i64 = ledger.0.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
        let result = ClaudeToolReview {
            director,
            assignment: 109,
            recipient: [7; 32],
            catalog: [8; 32],
            tool,
            input_revision: 1,
            input_sha256: [9; 32],
            projection_sha256: Sha256::digest(projection).into(),
            max_bytes,
            expires_at: now + 600,
        };
        ledger.0.execute(
            "INSERT INTO director_oci_approvals VALUES(?1,?2,?3,?4,?5,X'01')",
            params![
                result.catalog,
                director,
                scope.program,
                scope.cell,
                now + 1200
            ],
        )?;
        ledger.approve_contractor_oci(
            result.assignment,
            &result.recipient,
            result.catalog,
            director,
        )?;
        let claim = ledger.consume_director_claude_recipient(
            director,
            result.assignment,
            &assignment_review,
            &result.recipient,
        )?;
        let run = ledger.begin_director_execution(&capsule, scope, 1, "a51-claude09", None)?;
        claim.bind(&ledger, run)?;
        ledger.acknowledge_contractor_oci_mount(run, result.catalog)?;
        ledger.acknowledge(run)?;
        // Fixture inserts the terminal state to isolate the disclosure gate.
        // Activation transitions are covered by the shared Hangar tests.
        ledger.0.execute(
            "INSERT INTO hangar_environment_requests(request,assignment,execution,
            requester,catalog_key,reason,selection,review,expires_at,state,approval)
            VALUES(?1,?2,?3,'worker',?6,'synthetic',X'01',?4,?5,'applied','director')",
            params![
                ACTIVATION,
                result.assignment,
                run,
                [12u8; 32],
                now + 600,
                tool.key()
            ],
        )?;
        Ok((ledger, result, run))
    }

    #[test]
    fn static_projection_requires_one_exact_byte_window_grant() -> Result<()> {
        use area51::contractor_elf_fixture as elf;
        let tmp = tempfile::tempdir()?;
        let (ledger, review, run) = fixture_with(
            &tmp.path().canonicalize()?.join("state"),
            BundledTool::ByteWindow,
            elf::EXPECTED.as_bytes(),
            elf::PROJECTION_LIMIT.try_into()?,
        )?;
        ledger.approve_claude_tool_release(review)?;
        assert!(
            ledger
                .reserve_claude_tool_release(review, run, ACTIVATION, elf::INPUT)
                .is_err()
        );
        assert!(
            ledger
                .reserve_claude_tool_release(review, run, ACTIVATION, PROJECTION)
                .is_err()
        );
        ledger.reserve_claude_tool_release(review, run, ACTIVATION, elf::EXPECTED.as_bytes())?;
        assert!(
            ledger
                .reserve_claude_tool_release(review, run, ACTIVATION, elf::EXPECTED.as_bytes())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn spent_time_windows_cannot_release_a_matching_result() -> Result<()> {
        // Construct expired rows directly so the test does not sleep or
        // replace a production clock. The release gate still uses SQLite's
        // wall clock and the real, immutable schema.
        let tmp = tempfile::tempdir()?;
        let (ledger, approval, run) = fixture(&tmp.path().canonicalize()?.join("state"))?;
        let expired = ClaudeToolReview {
            expires_at: 1,
            ..approval
        };
        ledger.0.execute(
            "INSERT INTO claude_tool_approvals VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                expired.assignment,
                expired.director,
                expired.recipient,
                expired.catalog,
                expired.tool.key(),
                expired.input_revision,
                expired.input_sha256,
                expired.projection_sha256,
                expired.max_bytes,
                expired.expires_at
            ],
        )?;
        assert!(
            ledger
                .reserve_claude_tool_release(expired, run, ACTIVATION, PROJECTION)
                .is_err()
        );

        let tmp = tempfile::tempdir()?;
        let (ledger, approval, run) = fixture(&tmp.path().canonicalize()?.join("state"))?;
        ledger.approve_claude_tool_release(approval)?;
        let stale = [25_u8; 16];
        ledger.0.execute("INSERT INTO hangar_environment_requests(request,assignment,execution,requester,catalog_key,
            reason,selection,review,expires_at,state,approval) VALUES(?1,?2,?3,'worker','checksum.sha256',
                'synthetic stale grant',X'01',?4,1,'applied','director')", params![stale,approval.assignment,run,[29_u8;32]])?;
        assert!(
            ledger
                .reserve_claude_tool_release(approval, run, stale, PROJECTION)
                .is_err()
        );
        assert_eq!(
            ledger
                .0
                .query_row("SELECT COUNT(*) FROM claude_tool_disclosures", [], |r| r
                    .get::<_, i64>(0))?,
            0
        );
        ledger.reserve_claude_tool_release(approval, run, ACTIVATION, PROJECTION)?;
        Ok(())
    }

    #[test]
    fn exact_result_approval_is_independent_bounded_and_durably_spent() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let state = tmp.path().canonicalize()?.join("state");
        let (ledger, review, run) = fixture(&state)?;
        let reserve = |ledger: &Ledger| {
            ledger.reserve_claude_tool_release(review, run, ACTIVATION, PROJECTION)
        };
        assert!(
            reserve(&ledger).is_err(),
            "an applied tool cannot authorize its own disclosure"
        );
        assert!(
            ledger
                .approve_claude_tool_release(ClaudeToolReview {
                    director: [7; 16],
                    ..review
                })
                .is_err()
        );
        assert!(
            ledger
                .approve_claude_tool_release(ClaudeToolReview {
                    expires_at: 1,
                    ..review
                })
                .is_err()
        );
        ledger.approve_claude_tool_release(review)?;
        for changed in [
            ClaudeToolReview {
                recipient: [7; 32].map(|x| x + 1),
                ..review
            },
            ClaudeToolReview {
                catalog: [11; 32],
                ..review
            },
            ClaudeToolReview {
                input_revision: 2,
                ..review
            },
            ClaudeToolReview {
                input_sha256: [13; 32],
                ..review
            },
            ClaudeToolReview {
                projection_sha256: [14; 32],
                ..review
            },
        ] {
            assert!(ledger.require_claude_tool_release(changed).is_err());
            assert!(
                ledger
                    .reserve_claude_tool_release(changed, run, ACTIVATION, PROJECTION)
                    .is_err()
            );
        }
        for (execution, activation, projection) in [
            (run + 1, ACTIVATION, PROJECTION),
            (run, [8; 16], PROJECTION),
            (run, ACTIVATION, &[b'a'; 65]),
            (run, ACTIVATION, &[b'a'; 64]),
        ] {
            assert!(
                ledger
                    .reserve_claude_tool_release(review, execution, activation, projection)
                    .is_err()
            );
        }
        assert!(
            ledger
                .revoke_claude_tool_release([99; 16], review.assignment)
                .is_err()
        );
        reserve(&ledger)?;
        let row: (i64, [u8; 16], u32) = ledger.0.query_row(
            "SELECT execution,activation,projection_bytes
            FROM claude_tool_disclosures WHERE assignment=?1",
            [review.assignment],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!(row, (run, ACTIVATION, 64));
        assert!(
            ledger
                .0
                .execute("DELETE FROM claude_tool_disclosures", [])
                .is_err()
        );
        // The previous version's checksum receipt must remain spent through
        // the static-tool key migration as well as a normal reopen.
        ledger.0.pragma_update(None, "user_version", 93)?;
        drop(ledger);
        assert!(Ledger::open_for_launch(&state).is_err());
        drop(Ledger::create_or_open(&state)?);
        let same = Ledger::open_for_launch(&state)?;
        assert!(reserve(&same).is_err());
        same.revoke_claude_tool_release(review.director, review.assignment)?;
        assert!(same.require_claude_tool_release(review).is_err());
        Ok(())
    }

    #[test]
    fn current_result_approval_does_not_override_live_revocations() -> Result<()> {
        for denial in ["result", "execution", "activation", "catalog"] {
            let temp = tempfile::tempdir()?;
            let (mut ledger, r, run) = fixture(&temp.path().canonicalize()?.join("state"))?;
            ledger.approve_claude_tool_release(r)?;
            match denial {
                "result" => ledger.revoke_claude_tool_release(r.director, r.assignment)?,
                "execution" => {
                    ledger.request_director_stop(run)?;
                }
                "activation" => {
                    ledger.0.execute(
                        "INSERT INTO hangar_tool_revocations(request) VALUES(?1)",
                        [ACTIVATION],
                    )?;
                }
                "catalog" => {
                    ledger.0.execute(
                        "INSERT INTO director_oci_revocations(review_sha256) VALUES(?1)",
                        [r.catalog],
                    )?;
                }
                _ => unreachable!(),
            }
            assert!(
                ledger
                    .reserve_claude_tool_release(r, run, ACTIVATION, PROJECTION)
                    .is_err(),
                "{denial}"
            );
            assert_eq!(
                ledger
                    .0
                    .query_row("SELECT COUNT(*) FROM claude_tool_disclosures", [], |r| r
                        .get::<_, i64>(0))?,
                0
            );
        }
        Ok(())
    }
}

impl Ledger {
    pub(crate) fn approve_claude_tool_release(&self, review: ClaudeToolReview) -> Result<()> {
        review.validate()?;
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO claude_tool_approvals(assignment,director,recipient,catalog,
            tool,input_revision,input_sha256,projection_sha256,max_bytes,expires_at)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT DO NOTHING",
            params![
                review.assignment,
                review.director,
                review.recipient,
                review.catalog,
                review.tool.key(),
                review.input_revision,
                review.input_sha256,
                review.projection_sha256,
                review.max_bytes,
                review.expires_at
            ],
        )?;
        review.require_current(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn revoke_claude_tool_release(
        &self,
        director: [u8; 16],
        assignment: u32,
    ) -> Result<()> {
        let changed = self.0.execute(
            "INSERT INTO claude_tool_revocations(assignment)
            SELECT a.assignment FROM claude_tool_approvals a
            JOIN director_ledger_origin origin ON origin.singleton=1
            WHERE a.assignment=?1 AND a.director=?2 AND origin.director=a.director",
            params![assignment, director],
        )?;
        if changed != 1 {
            return Err("no Claude tool release for this Director and Assignment".into());
        }
        Ok(())
    }

    pub(crate) fn require_claude_tool_release(&self, review: ClaudeToolReview) -> Result<()> {
        review.require_current(&self.0)
    }

    /// Reserve before the guest can add the checked bytes to model context.
    /// A failed send spends the approval. Raw outputs never enter this table.
    pub(crate) fn reserve_claude_tool_release(
        &self,
        review: ClaudeToolReview,
        execution: i64,
        activation: [u8; 16],
        projection: &[u8],
    ) -> Result<()> {
        if projection.is_empty()
            || projection.len() > review.max_bytes as usize
            || (review.tool == BundledTool::Sha256
                && (projection.len() != 64
                    || !projection
                        .iter()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))))
            || <[u8; 32]>::from(Sha256::digest(projection)) != review.projection_sha256
        {
            return Err("Claude tool result differs from the bounded reviewed projection".into());
        }
        let tx = rusqlite::Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        review.require_current(&tx)?;
        let changed = tx.execute("INSERT INTO claude_tool_disclosures(assignment,execution,activation,projection_bytes)
            SELECT c.assignment,c.execution,tool.request,?6 FROM director_contractor_runs c
            JOIN director_execution_runs run USING(execution)
            JOIN director_claude_recipient_claims claim USING(assignment)
            JOIN director_contractor_oci_mounts mount USING(execution)
            JOIN hangar_environment_requests tool USING(assignment,execution)
            WHERE c.assignment=?1 AND c.execution=?2 AND tool.request=?3
              AND claim.review_digest=?4 AND mount.catalog_review=?5 AND tool.catalog_key=?7
              AND tool.requester='worker' AND tool.state='applied' AND tool.approval='director'
              AND tool.expires_at>unixepoch() AND run.outcome IS NULL
              AND (run.effective_expires_at IS NULL OR run.effective_expires_at>unixepoch())
              AND EXISTS(SELECT 1 FROM disclosures d WHERE d.execution=c.execution AND d.event='acknowledged')
              AND NOT EXISTS(SELECT 1 FROM hangar_tool_revocations v WHERE v.request=tool.request)
              AND NOT EXISTS(SELECT 1 FROM execution_revocations v WHERE v.execution=c.execution)
            ON CONFLICT DO NOTHING",
            params![review.assignment,execution,activation,review.recipient,review.catalog,u32::try_from(projection.len())?,review.tool.key()])?;
        if changed != 1 {
            return Err("Claude tool result has no unused exact active execution and grant".into());
        }
        tx.commit()?;
        Ok(())
    }
}
