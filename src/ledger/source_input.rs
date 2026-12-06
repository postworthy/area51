use area51::{
    agent::MAX_ARTIFACT_BYTES,
    capsule::{SourceFile, SourceRevision},
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use super::{Ledger, Scope};
use crate::Result;

pub(super) const SCHEMA: &str = "
CREATE TABLE director_source_revisions (
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    file TEXT NOT NULL CHECK(file IN ('clamp.rs','invert.rs','severity.rs')),
    revision INTEGER NOT NULL CHECK(revision > 0),
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 4096),
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    PRIMARY KEY(program, cell, file, revision),
    FOREIGN KEY(program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER director_source_revision_no_update BEFORE UPDATE ON director_source_revisions
    BEGIN SELECT RAISE(ABORT, 'source revision is immutable'); END;
CREATE TRIGGER director_source_revision_no_delete BEFORE DELETE ON director_source_revisions
    BEGIN SELECT RAISE(ABORT, 'source revision is immutable'); END;
CREATE TABLE director_source_grants (
    assignment INTEGER PRIMARY KEY REFERENCES director_assignment_reviews(assignment),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    file TEXT NOT NULL,
    revision INTEGER NOT NULL,
    FOREIGN KEY(program, cell, file, revision) REFERENCES director_source_revisions
) STRICT;
CREATE TRIGGER director_source_grant_no_update BEFORE UPDATE ON director_source_grants
    BEGIN SELECT RAISE(ABORT, 'source grant is immutable'); END;
CREATE TRIGGER director_source_grant_no_delete BEFORE DELETE ON director_source_grants
    BEGIN SELECT RAISE(ABORT, 'source grant is immutable'); END;
CREATE TABLE director_source_disclosures (
    execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    assignment INTEGER NOT NULL REFERENCES director_source_grants(assignment),
    attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    acknowledged_at INTEGER
) STRICT;
";

#[derive(PartialEq, Eq)]
pub(crate) struct ReviewedSource {
    pub(crate) target: SourceRevision,
    pub(crate) body: String,
    pub(crate) digest: [u8; 32],
}

impl Ledger {
    pub(crate) fn publish_source(
        &self,
        scope: Scope<&str>,
        target: SourceRevision,
        body: &str,
    ) -> Result<()> {
        if target.revision == 0 || body.is_empty() || body.len() > MAX_ARTIFACT_BYTES {
            return Err("invalid synthetic source input".into());
        }
        self.require_cell(scope)?;
        let digest = Sha256::digest(body);
        self.0.execute(
            "INSERT INTO director_source_revisions VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT DO NOTHING",
            params![
                scope.program,
                scope.cell,
                target.file.filename(),
                target.revision,
                body,
                digest.as_slice()
            ],
        )?;
        if self.reviewable_source(scope, target)?.body != body {
            return Err("stored source input revision differs from the published bytes".into());
        }
        Ok(())
    }

    pub(crate) fn reviewable_source(
        &self,
        scope: Scope<&str>,
        target: SourceRevision,
    ) -> Result<ReviewedSource> {
        reviewable(&self.0, scope, target)
    }

    pub(crate) fn reserve_director_source(
        &self,
        execution: i64,
        input: &ReviewedSource,
    ) -> Result<()> {
        let changed = self.0.execute(
            "INSERT INTO director_source_disclosures(execution, assignment)
             SELECT run.execution, e.assignment
             FROM director_execution_runs AS run JOIN executions AS e ON e.id = run.execution
             JOIN execution_cells AS placement ON placement.execution = run.execution
             JOIN director_source_grants AS g ON g.assignment = e.assignment
                AND g.program = placement.program AND g.cell = placement.cell
             JOIN director_source_revisions AS source
                ON (source.program, source.cell, source.file, source.revision) = (g.program, g.cell, g.file, g.revision)
             WHERE run.execution = ?1 AND run.outcome IS NULL
                AND (run.effective_expires_at IS NULL OR run.effective_expires_at > unixepoch())
                AND g.file = ?2 AND g.revision = ?3 AND digest = ?4 AND body = ?5
                AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)
                AND NOT EXISTS(SELECT 1 FROM commissions WHERE child_execution = ?1)",
            params![execution, input.target.file.filename(), input.target.revision, input.digest, input.body],
        )?;
        if changed != 1 {
            return Err("managed execution has no exact source input grant".into());
        }
        Ok(())
    }

    pub(crate) fn acknowledge_director_source(&self, execution: i64) -> Result<()> {
        let changed = self.0.execute(
            "UPDATE director_source_disclosures SET acknowledged_at = unixepoch()
             WHERE execution = ?1 AND acknowledged_at IS NULL
                AND EXISTS(SELECT 1 FROM director_execution_runs
                    WHERE execution = ?1 AND outcome IS NULL
                      AND (effective_expires_at IS NULL OR effective_expires_at > unixepoch()))
                AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)
                AND EXISTS(SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')",
            [execution],
        )?;
        if changed != 1 {
            return Err("source input receipt is unavailable for this execution".into());
        }
        Ok(())
    }

    pub(crate) fn source_disclosure(
        &self,
        execution: i64,
    ) -> Result<Option<(ReviewedSource, bool)>> {
        let entry: Option<(u32, bool)> = self.0.query_row(
            "SELECT assignment, acknowledged_at IS NOT NULL FROM director_source_disclosures WHERE execution = ?1",
            [execution], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        entry
            .map(|(assignment, acknowledged)| {
                let source = approved_source(&self.0, assignment)?
                    .ok_or("stored source disclosure has no approval")?;
                Ok((source, acknowledged))
            })
            .transpose()
    }
}

pub(super) fn stage_grant(
    connection: &Connection,
    assignment: u32,
    scope: Scope<&str>,
    input: &ReviewedSource,
) -> Result<()> {
    if reviewable(connection, scope, input.target)? != *input {
        return Err("source input changed before Assignment approval".into());
    }
    connection.execute(
        "INSERT INTO director_source_grants VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            assignment,
            scope.program,
            scope.cell,
            input.target.file.filename(),
            input.target.revision
        ],
    )?;
    Ok(())
}

pub(super) fn approved_source(
    connection: &Connection,
    assignment: u32,
) -> Result<Option<ReviewedSource>> {
    let grant: Option<(String, String, String, u32)> = connection.query_row(
        "SELECT program, cell, file, revision FROM director_source_grants WHERE assignment = ?1",
        [assignment], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).optional()?;
    grant
        .map(|(program, cell, file, revision)| {
            let file = SourceFile::from_filename(&file)
                .ok_or("stored source input has an unknown file")?;
            reviewable(
                connection,
                Scope {
                    program: &program,
                    cell: &cell,
                },
                SourceRevision { file, revision },
            )
        })
        .transpose()
}

fn reviewable(
    connection: &Connection,
    scope: Scope<&str>,
    target: SourceRevision,
) -> Result<ReviewedSource> {
    let (body, digest): (String, [u8; 32]) = connection.query_row(
        "SELECT body, digest FROM director_source_revisions WHERE program = ?1 AND cell = ?2 AND file = ?3 AND revision = ?4",
        params![scope.program, scope.cell, target.file.filename(), target.revision],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?.ok_or("exact source input is unavailable for this Assignment Cell")?;
    if <[u8; 32]>::from(Sha256::digest(&body)) != digest {
        return Err("source input digest differs from the stored revision".into());
    }
    Ok(ReviewedSource {
        target,
        body,
        digest,
    })
}
