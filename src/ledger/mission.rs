//! Private Director notes. Worker capsules and Archive grants have no mission-note resource type.

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::Result;

use super::Ledger;

pub(crate) const MAX_NOTE_BYTES: usize = 16 * 1024;

pub(super) const SCHEMA: &str = "
CREATE TABLE director_mission_revisions (
    program TEXT NOT NULL REFERENCES programs(name),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 4294967295),
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 16384),
    PRIMARY KEY (program, revision)
) STRICT;
CREATE TRIGGER director_mission_no_update BEFORE UPDATE ON director_mission_revisions
    BEGIN SELECT RAISE(ABORT, 'Director mission revision is immutable'); END;
CREATE TRIGGER director_mission_no_delete BEFORE DELETE ON director_mission_revisions
    BEGIN SELECT RAISE(ABORT, 'Director mission revision is immutable'); END;
";

impl Ledger {
    pub(crate) fn record_mission(&mut self, program: &str, base: u32, body: &str) -> Result<u32> {
        validate_note(body)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<u32> = tx
            .query_row(
                "SELECT COALESCE((SELECT MAX(revision) FROM director_mission_revisions
                            WHERE program = ?1), 0)
             FROM programs WHERE name = ?1",
                [program],
                |row| row.get(0),
            )
            .optional()?;
        let existing = existing.ok_or("synthetic Program does not exist")?;
        if base != existing {
            return Err("Director mission base revision is stale".into());
        }
        let revision = base
            .checked_add(1)
            .ok_or("Director mission revision limit reached")?;
        tx.execute(
            "INSERT INTO director_mission_revisions (program, revision, body) VALUES (?1, ?2, ?3)",
            params![program, revision, body],
        )?;
        tx.commit()?;
        Ok(revision)
    }

    pub(crate) fn read_mission(&self, program: &str, revision: Option<u32>) -> Result<String> {
        let body: String = self
            .0
            .query_row(
                "SELECT body FROM director_mission_revisions
             WHERE program = ?1 AND revision = COALESCE(?2,
                  (SELECT MAX(revision) FROM director_mission_revisions WHERE program = ?1))",
                params![program, revision],
                |row| row.get(0),
            )
            .optional()?
            .ok_or("Director mission revision is unavailable")?;
        validate_note(&body)?;
        Ok(body)
    }
}

fn validate_note(body: &str) -> Result<()> {
    if body.trim().is_empty() || body.len() > MAX_NOTE_BYTES {
        return Err("Director mission note must contain text within 16384 bytes".into());
    }
    if body
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err("Director mission note contains a disallowed control character".into());
    }
    Ok(())
}
