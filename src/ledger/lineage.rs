//! Director-reviewed Cell pairs and pre-delivery lineage exposure checks.

use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
};

use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::POLICY,
    director::{organization_name, with_verified_state},
    director_assignment::{MAX_INPUT_BYTES, read_file},
    package_release::digest_hex,
};

use super::Ledger;

pub(super) const SCHEMA: &str = "
CREATE TABLE director_prohibited_cell_pairs (
    program TEXT NOT NULL,
    first_cell TEXT NOT NULL,
    second_cell TEXT NOT NULL CHECK(first_cell < second_cell),
    director BLOB NOT NULL CHECK(length(director) = 16),
    policy INTEGER NOT NULL CHECK(policy > 0),
    review_digest BLOB NOT NULL UNIQUE CHECK(length(review_digest) = 32),
    approved_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY(program, first_cell, second_cell),
    FOREIGN KEY(program, first_cell) REFERENCES cells(program, name),
    FOREIGN KEY(program, second_cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER director_prohibited_cell_pair_no_update BEFORE UPDATE ON director_prohibited_cell_pairs
    BEGIN SELECT RAISE(ABORT, 'Director Cell pair is immutable'); END;
CREATE TRIGGER director_prohibited_cell_pair_no_delete BEFORE DELETE ON director_prohibited_cell_pairs
    BEGIN SELECT RAISE(ABORT, 'Director Cell pair is immutable'); END;
";

#[derive(Clone, Copy)]
struct Pair<'a> {
    program: &'a str,
    first: &'a str,
    second: &'a str,
}

impl<'a> Pair<'a> {
    fn new(program: &'a OsStr, first: &'a OsStr, second: &'a OsStr) -> Result<Self> {
        let program = organization_name(program)?;
        let mut cells = [organization_name(first)?, organization_name(second)?];
        if cells[0] == cells[1] {
            return Err("prohibited pair requires two distinct Cells".into());
        }
        cells.sort_unstable();
        Ok(Self {
            program,
            first: cells[0],
            second: cells[1],
        })
    }

    fn render(self, connection: &Connection, director: [u8; 16]) -> Result<String> {
        let count: u8 = connection.query_row(
            "SELECT count(*) FROM cells WHERE program = ?1 AND name IN (?2, ?3)",
            params![self.program, self.first, self.second],
            |row| row.get(0),
        )?;
        if count != 2 {
            return Err("prohibited pair requires two existing Cells in the exact Program".into());
        }
        Ok(format!(
            "AREA51 synthetic prohibited Cell pair review v1\nDirector {}\nPolicy {}\nProgram {:?}\nCells {:?} + {:?}\nDeny new Clearance and Assembly feedback reservations when the projected lineage includes both Cells.\nPrior disclosures and provenance are retained.\n",
            digest_hex(&director),
            POLICY,
            self.program,
            self.first,
            self.second
        ))
    }
}

pub(crate) fn review(
    state: &Path,
    program: &OsStr,
    first: &OsStr,
    second: &OsStr,
    reviewed: Option<&Path>,
) -> Result<()> {
    let pair = Pair::new(program, first, second)?;
    let reviewed = reviewed
        .map(|file| read_file(file, MAX_INPUT_BYTES))
        .transpose()?;
    with_verified_state(state, reviewed.is_some(), |path, director| {
        if let Some(reviewed) = reviewed {
            let ledger = Ledger::open_for_launch(path)?;
            approve(&ledger, pair, director, &reviewed)?;
            println!("Approved prohibited Cell pair.");
        } else {
            let ledger = Ledger::open_read_only(path)?;
            let exact = pair.render(&ledger.0, director)?;
            io::stdout().lock().write_all(exact.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn list(state: &Path, program: &OsStr) -> Result<()> {
    let program = organization_name(program)?;
    with_verified_state(state, false, |path, _| {
        let ledger = Ledger::open_read_only(path)?;
        write_pairs(&ledger, program, &mut io::stdout().lock())
    })
}

fn write_pairs(ledger: &Ledger, program: &str, output: &mut impl Write) -> Result<()> {
    let tx = ledger.0.unchecked_transaction()?;
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM programs WHERE name = ?1)",
        [program],
        |row| row.get(0),
    )?;
    if !exists {
        return Err("no exact Program for prohibited Cell pair listing".into());
    }

    let mut statement = tx.prepare(
        "SELECT first_cell, second_cell, director, policy, review_digest, approved_at
         FROM director_prohibited_cell_pairs WHERE program = ?1
         ORDER BY first_cell, second_cell",
    )?;
    let mut rows = statement.query([program])?;
    writeln!(output, "Prohibited Cell pairs for Program {program:?}")?;
    let mut found = false;
    while let Some(row) = rows.next()? {
        let first: String = row.get(0)?;
        let second: String = row.get(1)?;
        let first = organization_name(OsStr::new(&first))?;
        let second = organization_name(OsStr::new(&second))?;
        let director: [u8; 16] = row.get(2)?;
        let policy: u32 = row.get(3)?;
        let digest: [u8; 32] = row.get(4)?;
        let approved_at: i64 = row.get(5)?;
        writeln!(
            output,
            "Cells {first:?} + {second:?} | Director {} | Approval policy {policy} | Review SHA-256 {} | Approved at Unix time {approved_at}",
            digest_hex(&director),
            digest_hex(&digest),
        )?;
        found = true;
    }
    if !found {
        writeln!(output, "No prohibited Cell pairs.")?;
    }
    Ok(())
}

fn approve(ledger: &Ledger, pair: Pair<'_>, director: [u8; 16], reviewed: &[u8]) -> Result<()> {
    let tx = Transaction::new_unchecked(&ledger.0, TransactionBehavior::Immediate)?;
    if pair.render(&tx, director)?.as_bytes() != reviewed {
        return Err("reviewed prohibited Cell pair differs from the exact Director preview".into());
    }
    let digest = Sha256::digest(reviewed);
    let exact = params![
        pair.program,
        pair.first,
        pair.second,
        director.as_slice(),
        POLICY,
        digest.as_slice()
    ];
    tx.execute(
        "INSERT INTO director_prohibited_cell_pairs
         (program, first_cell, second_cell, director, policy, review_digest)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
        exact,
    )?;
    let recorded: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM director_prohibited_cell_pairs
         WHERE (program, first_cell, second_cell, director, policy, review_digest)
            = (?1, ?2, ?3, ?4, ?5, ?6))",
        exact,
        |row| row.get(0),
    )?;
    if !recorded {
        return Err("stored prohibited Cell pair differs from the exact Director preview".into());
    }
    tx.commit()?;
    Ok(())
}

pub(super) enum Incoming {
    Artifact(i64),
    Assembly(i64),
}

pub(super) struct Exposure {
    pub lineage: u32,
    pub cells: u32,
    pub maximum: Option<u32>,
    pub prohibited: bool,
}

/// Called inside the same IMMEDIATE writer transaction as the delivery reservation.
pub(super) fn projected(
    tx: &Transaction<'_>,
    execution: i64,
    incoming: Incoming,
) -> Result<Exposure> {
    let (artifact, assembly) = match incoming {
        Incoming::Artifact(source) => (Some(source), None),
        Incoming::Assembly(run) => (None, Some(run)),
    };
    Ok(tx.query_row(
        "WITH root AS (
             SELECT lineage FROM execution_lineages WHERE execution = ?1
         ), exposure AS (
             SELECT program, cell FROM lineage_cell_exposure JOIN root USING(lineage)
             UNION
             SELECT program, cell FROM artifact_cell_restrictions WHERE execution = ?2
             UNION
             SELECT restrictions.program, restrictions.cell
             FROM director_assembly_inputs AS input
             JOIN artifact_cell_restrictions AS restrictions USING(execution)
             WHERE input.run = ?3
         )
         SELECT lineage, (SELECT count(*) FROM exposure), limits.max_cells, EXISTS(
             SELECT 1 FROM director_prohibited_cell_pairs AS pair
             JOIN exposure AS first ON (first.program, first.cell) = (pair.program, pair.first_cell)
             JOIN exposure AS second ON (second.program, second.cell) = (pair.program, pair.second_cell)
         )
         FROM root LEFT JOIN lineage_limits AS limits ON limits.assignment = root.lineage",
        params![execution, artifact, assembly],
        |row| Ok(Exposure {
            lineage: row.get(0)?,
            cells: row.get(1)?,
            maximum: row.get(2)?,
            prohibited: row.get(3)?,
        }),
    )?)
}

#[cfg(test)]
pub(super) fn approve_fixture(
    ledger: &Ledger,
    program: &str,
    first: &str,
    second: &str,
) -> Result<()> {
    let pair = Pair::new(OsStr::new(program), OsStr::new(first), OsStr::new(second))?;
    let director = [42; 16];
    let exact = pair.render(&ledger.0, director)?;
    approve(ledger, pair, director, exact.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    const PROGRAM: &str = "Synthetic pair policy";

    #[test]
    fn pair_review_migrates_and_binds_exact_cells_and_director() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        ledger.create_program(PROGRAM)?;
        ledger.create_cell(PROGRAM, "Invert")?;
        ledger.create_cell(PROGRAM, "Severity")?;
        ledger.0.execute_batch(
            "DROP TABLE director_claude_login_claims; DROP TABLE director_assembly_leases; DROP TABLE named_source_checkpoint_origins; DROP TABLE director_prohibited_cell_pairs; PRAGMA user_version = 42;",
        )?;
        drop(ledger);
        let ledger = Ledger::create_or_open(&path)?;
        let director = [23; 16];
        let pair = Pair::new(
            OsStr::new(PROGRAM),
            OsStr::new("Severity"),
            OsStr::new("Invert"),
        )?;
        let exact = pair.render(&ledger.0, director)?;
        let reverse = Pair::new(
            OsStr::new(PROGRAM),
            OsStr::new("Invert"),
            OsStr::new("Severity"),
        )?;
        assert_eq!(reverse.render(&ledger.0, director)?, exact);
        let unknown = Pair::new(
            OsStr::new(PROGRAM),
            OsStr::new("Invert"),
            OsStr::new("Missing"),
        )?;
        assert!(unknown.render(&ledger.0, director).is_err());
        assert!(
            Pair::new(
                OsStr::new(PROGRAM),
                OsStr::new("Invert"),
                OsStr::new("Invert")
            )
            .is_err()
        );
        assert!(approve(&ledger, pair, [24; 16], exact.as_bytes()).is_err());
        assert!(approve(&ledger, pair, director, exact.trim_end().as_bytes()).is_err());
        approve(&ledger, pair, director, exact.as_bytes())?;
        approve(&ledger, reverse, director, exact.as_bytes())?;
        assert!(
            ledger
                .0
                .execute("UPDATE director_prohibited_cell_pairs SET policy = 999", [])
                .is_err()
        );
        assert!(
            ledger
                .0
                .execute("DELETE FROM director_prohibited_cell_pairs", [])
                .is_err()
        );
        assert_eq!(
            ledger.0.query_row(
                "SELECT policy FROM director_prohibited_cell_pairs",
                [],
                |row| row.get::<_, u32>(0)
            )?,
            POLICY
        );
        Ok(())
    }

    #[test]
    fn pair_list_reports_only_exact_program_and_recorded_review_metadata() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        for program in [PROGRAM, "Unrelated", "Empty"] {
            ledger.create_program(program)?;
        }
        for cell in ["Clamp", "Invert", "Severity"] {
            ledger.create_cell(PROGRAM, cell)?;
        }
        for cell in ["Other A", "Other B"] {
            ledger.create_cell("Unrelated", cell)?;
        }
        approve_fixture(&ledger, PROGRAM, "Severity", "Invert")?;
        approve_fixture(&ledger, "Unrelated", "Other A", "Other B")?;
        let pair = Pair::new(
            OsStr::new(PROGRAM),
            OsStr::new("Invert"),
            OsStr::new("Severity"),
        )?;
        let exact_review = pair.render(&ledger.0, [42; 16])?;
        let exact_digest = digest_hex(&Sha256::digest(exact_review.as_bytes()));
        let approved_at: i64 = ledger.0.query_row(
            "SELECT approved_at FROM director_prohibited_cell_pairs WHERE program = ?1",
            [PROGRAM],
            |row| row.get(0),
        )?;
        // Imported historical test fixture for a recorded policy that is still active.
        ledger.0.execute(
            "INSERT INTO director_prohibited_cell_pairs VALUES
             (?1, 'Clamp', 'Severity', ?2, ?3, ?4, 123)",
            params![PROGRAM, [24_u8; 16], POLICY - 1, [17_u8; 32]],
        )?;
        drop(ledger);

        let database = path.join(super::super::DATABASE);
        let before = std::fs::read(&database)?;
        let ledger = Ledger::open_read_only(&path)?;
        let mut text = Vec::new();
        write_pairs(&ledger, PROGRAM, &mut text)?;
        assert_eq!(
            String::from_utf8(text)?,
            format!(
                "Prohibited Cell pairs for Program {PROGRAM:?}\nCells \"Clamp\" + \"Severity\" | Director {} | Approval policy {} | Review SHA-256 {} | Approved at Unix time 123\nCells \"Invert\" + \"Severity\" | Director {} | Approval policy {POLICY} | Review SHA-256 {exact_digest} | Approved at Unix time {approved_at}\n",
                "18".repeat(16),
                POLICY - 1,
                "11".repeat(32),
                "2a".repeat(16),
            )
        );
        let mut empty = Vec::new();
        write_pairs(&ledger, "Empty", &mut empty)?;
        assert_eq!(
            empty,
            b"Prohibited Cell pairs for Program \"Empty\"\nNo prohibited Cell pairs.\n"
        );
        let mut missing = Vec::new();
        assert!(write_pairs(&ledger, "synthetic pair policy", &mut missing).is_err());
        assert!(missing.is_empty());
        let mut log = Vec::new();
        ledger.write_operations_log(None, &mut log)?;
        let log = std::str::from_utf8(&log)?;
        assert_eq!(log.lines().count(), 3);
        assert!(
            log.lines()
                .all(|line| line.contains("\"kind\":\"prohibited-cell-pair\""))
        );
        assert_eq!(std::fs::read(database)?, before);
        Ok(())
    }

    #[test]
    fn pair_policy_spans_attempts_retries_and_children_and_preserves_prior_exposure() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state");
        let mut ledger = Ledger::create_or_open(&path)?;
        let scope = |cell| super::super::Scope {
            program: PROGRAM,
            cell,
        };
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 1,
        };
        let [parent, child, a, b, unrelated, historical] = [1, 2, 3, 4, 5, 6].map(|assignment| {
            TaskCapsule::new(assignment, grant, "Synthetic pair fixture").unwrap()
        });
        let clamp = scope("Clamp");
        let invert = scope("Invert");
        let severity = scope("Severity");
        ledger.approve_all(
            &[
                (&parent, clamp),
                (&child, clamp),
                (&a, invert),
                (&b, severity),
                (&unrelated, clamp),
                (&historical, clamp),
            ],
            Some((parent.assignment(), child.assignment())),
        )?;
        for capsule in [&parent, &unrelated, &historical] {
            ledger.approve_lineage_limit(capsule.assignment(), 3)?;
        }
        let a_run = ledger.begin_disclosure(&a, invert, 101, None)?;
        let b_run = ledger.begin_disclosure(&b, severity, 102, None)?;
        let parent_run = ledger.begin_disclosure(&parent, clamp, 103, None)?;
        let historical_run = ledger.begin_disclosure(&historical, clamp, 104, None)?;
        let historical_second = ledger.begin_disclosure(&historical, clamp, 109, None)?;
        for execution in [a_run, b_run, parent_run, historical_run, historical_second] {
            ledger.acknowledge(execution)?;
        }
        ledger.record_completed_artifact(a_run, &a, b"first donor")?;
        ledger.record_completed_artifact(b_run, &b, b"second donor")?;
        for (donor, contents) in [
            (&a, b"first donor".as_slice()),
            (&b, b"second donor".as_slice()),
        ] {
            for recipient in [&parent, &child, &historical, &unrelated] {
                ledger.approve_release(
                    donor.assignment(),
                    contents,
                    recipient.assignment(),
                    b"Exact reviewed payload",
                )?;
            }
        }
        let send = |ledger: &Ledger, source, recipient| -> Result<bool> {
            let request = ledger.request_release(source, recipient)?;
            Ok(ledger.take_release(request, recipient)?.is_some())
        };

        assert!(send(&ledger, a_run, parent_run)?);
        assert!(send(&ledger, a_run, historical_run)?);
        assert!(send(&ledger, b_run, historical_second)?);
        let attempts = |ledger: &Ledger| -> Result<Vec<(i64, i64, bool)>> {
            let mut statement = ledger.0.prepare(
                "SELECT source_execution, recipient_execution, acknowledged_at IS NOT NULL
                 FROM release_requests WHERE attempted_at IS NOT NULL ORDER BY id",
            )?;
            Ok(statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?)
        };
        let prior_attempts = attempts(&ledger)?;
        approve_fixture(&ledger, PROGRAM, "Severity", "Invert")?;
        assert_eq!(attempts(&ledger)?, prior_attempts);

        let child_run = ledger.begin_disclosure(&child, clamp, 105, Some(parent_run))?;
        ledger.acknowledge(child_run)?;
        assert!(!send(&ledger, b_run, child_run)?);
        drop(ledger);

        let mut ledger = Ledger::open_for_launch(&path)?;
        let retry = ledger.begin_disclosure(&parent, clamp, 106, None)?;
        let history_retry = ledger.begin_disclosure(&historical, clamp, 107, None)?;
        let unrelated_run = ledger.begin_disclosure(&unrelated, clamp, 108, None)?;
        for execution in [retry, history_retry, unrelated_run] {
            ledger.acknowledge(execution)?;
        }
        assert!(!send(&ledger, b_run, retry)?);
        assert!(!send(&ledger, a_run, history_retry)?);
        assert_eq!(attempts(&ledger)?, prior_attempts);
        assert!(send(&ledger, b_run, unrelated_run)?);
        Ok(())
    }
}
