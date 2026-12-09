//! Immutable named source revisions and per-file disclosure records.

use area51::source_bundle::{self, NamedSourceRevision, SourceEntry};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use super::{Ledger, Scope, checkpoint};
use crate::Result;

pub(super) const SCHEMA: &str = "
CREATE TABLE named_source_revisions (
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    name TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision > 0),
    body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 4096),
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    PRIMARY KEY(program, cell, name, revision),
    FOREIGN KEY(program, cell) REFERENCES cells(program, name)
) STRICT;
CREATE TRIGGER named_source_revision_no_update BEFORE UPDATE ON named_source_revisions
    BEGIN SELECT RAISE(ABORT, 'named source revision is immutable'); END;
CREATE TRIGGER named_source_revision_no_delete BEFORE DELETE ON named_source_revisions
    BEGIN SELECT RAISE(ABORT, 'named source revision is immutable'); END;
CREATE TABLE named_source_grants (
    assignment INTEGER NOT NULL REFERENCES director_assignment_reviews(assignment),
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    name TEXT NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY(assignment, name),
    FOREIGN KEY(program, cell, name, revision) REFERENCES named_source_revisions(program, cell, name, revision)
) STRICT;
CREATE TRIGGER named_source_grant_no_update BEFORE UPDATE ON named_source_grants
    BEGIN SELECT RAISE(ABORT, 'named source grant is immutable'); END;
CREATE TRIGGER named_source_grant_no_delete BEFORE DELETE ON named_source_grants
    BEGIN SELECT RAISE(ABORT, 'named source grant is immutable'); END;
CREATE TABLE named_source_disclosures (
    id INTEGER PRIMARY KEY,
    execution INTEGER NOT NULL REFERENCES director_execution_runs(execution),
    assignment INTEGER NOT NULL,
    name TEXT NOT NULL,
    attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
    acknowledged_at INTEGER,
    UNIQUE(execution, name),
    FOREIGN KEY(assignment, name) REFERENCES named_source_grants(assignment, name)
) STRICT;
";

pub(super) fn migrate_repository_source_capacity(tx: &Transaction<'_>) -> Result<()> {
    let max = source_bundle::MAX_REPOSITORY_SOURCE_BYTES;
    tx.pragma_update(None, "defer_foreign_keys", true)?;
    // Copy exact rows. The child tables still reference named_source_revisions.
    tx.execute_batch(&format!(
        "CREATE TABLE named_source_revisions_next (
            program TEXT NOT NULL, cell TEXT NOT NULL, name TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK(revision > 0),
            body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND {max}),
            digest BLOB NOT NULL CHECK(length(digest) = 32),
            PRIMARY KEY(program, cell, name, revision),
            FOREIGN KEY(program, cell) REFERENCES cells(program, name)
         ) STRICT;
         INSERT INTO named_source_revisions_next SELECT * FROM named_source_revisions;
         DROP TABLE named_source_revisions;
         ALTER TABLE named_source_revisions_next RENAME TO named_source_revisions;
         CREATE TRIGGER named_source_revision_no_update BEFORE UPDATE ON named_source_revisions
            BEGIN SELECT RAISE(ABORT, 'named source revision is immutable'); END;
         CREATE TRIGGER named_source_revision_no_delete BEFORE DELETE ON named_source_revisions
            BEGIN SELECT RAISE(ABORT, 'named source revision is immutable'); END;"
    ))?;
    if tx.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err("named source migration detected an invalid foreign key".into());
    }
    tx.pragma_update(None, "defer_foreign_keys", false)?;
    Ok(())
}

pub(super) const CHECKPOINT_ORIGINS_SCHEMA: &str = "
CREATE TABLE named_source_checkpoint_origins (
    program TEXT NOT NULL,
    cell TEXT NOT NULL,
    name TEXT NOT NULL,
    revision INTEGER NOT NULL,
    source_execution INTEGER NOT NULL UNIQUE REFERENCES task_checkpoints(source_execution),
    PRIMARY KEY(program, cell, name, revision),
    FOREIGN KEY(program, cell, name, revision) REFERENCES named_source_revisions(program, cell, name, revision)
) STRICT;
CREATE TRIGGER named_source_checkpoint_origin_no_update BEFORE UPDATE ON named_source_checkpoint_origins
    BEGIN SELECT RAISE(ABORT, 'named source checkpoint origin is immutable'); END;
CREATE TRIGGER named_source_checkpoint_origin_no_delete BEFORE DELETE ON named_source_checkpoint_origins
    BEGIN SELECT RAISE(ABORT, 'named source checkpoint origin is immutable'); END;
";

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReviewedNamedSource {
    pub(crate) target: NamedSourceRevision,
    pub(crate) body: String,
    pub(crate) digest: [u8; 32],
    pub(crate) checkpoint_origin: Option<i64>,
}

pub(crate) fn entries(sources: &[ReviewedNamedSource]) -> Vec<SourceEntry<'_>> {
    sources
        .iter()
        .map(|source| (&source.target, source.body.as_bytes()))
        .collect()
}

impl Ledger {
    pub(crate) fn publish_named_source(
        &self,
        scope: Scope<&str>,
        target: &NamedSourceRevision,
        body: &str,
    ) -> Result<()> {
        self.publish_named_sources(scope, &[(target, body.as_bytes())])
    }

    pub(crate) fn publish_named_sources(
        &self,
        scope: Scope<&str>,
        sources: &[SourceEntry<'_>],
    ) -> Result<()> {
        source_bundle::validate(sources)?;
        self.publish_validated_named_sources(scope, sources)
    }

    pub(crate) fn publish_checkout_sources(
        &self,
        scope: Scope<&str>,
        sources: &[SourceEntry<'_>],
    ) -> Result<()> {
        source_bundle::validate_checkout(sources)?;
        self.publish_validated_named_sources(scope, sources)
    }

    fn publish_validated_named_sources(
        &self,
        scope: Scope<&str>,
        sources: &[SourceEntry<'_>],
    ) -> Result<()> {
        self.require_cell(scope)?;
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        for (target, bytes) in sources {
            let body = std::str::from_utf8(bytes)?;
            let digest = Sha256::digest(body);
            tx.execute(
                "INSERT INTO named_source_revisions VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT DO NOTHING",
                params![
                    scope.program,
                    scope.cell,
                    target.name(),
                    target.revision(),
                    body,
                    digest.as_slice()
                ],
            )?;
            if reviewable(&tx, scope, target)?.body != body {
                return Err("stored named source revision differs from the published bytes".into());
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn reviewable_source_bundle(
        &self,
        scope: Scope<&str>,
        targets: &[NamedSourceRevision],
    ) -> Result<Vec<ReviewedNamedSource>> {
        if !(1..=source_bundle::MAX_BUNDLE_FILES).contains(&targets.len()) {
            return Err("source bundle must contain one to four files".into());
        }
        if targets
            .windows(2)
            .any(|pair| pair[0].name() == pair[1].name())
        {
            return Err("source bundle names must be unique".into());
        }
        let reviewed = targets
            .iter()
            .map(|target| reviewable(&self.0, scope, target))
            .collect::<Result<Vec<_>>>()?;
        source_bundle::validate(&entries(&reviewed))?;
        Ok(reviewed)
    }

    pub(crate) fn reviewable_repository_sources(
        &self,
        scope: Scope<&str>,
        targets: &[NamedSourceRevision],
    ) -> Result<Vec<ReviewedNamedSource>> {
        self.reviewable_repository_sources_for(scope, targets, false)
    }

    pub(crate) fn reviewable_repository_sources_for(
        &self,
        scope: Scope<&str>,
        targets: &[NamedSourceRevision],
        patch: bool,
    ) -> Result<Vec<ReviewedNamedSource>> {
        let max_inputs = if patch {
            area51::repository_capsule::MAX_PATCH_INPUTS
        } else {
            source_bundle::MAX_BUNDLE_FILES
        };
        if !(1..=max_inputs).contains(&targets.len())
            || targets.windows(2).any(|p| p[0].name() >= p[1].name())
        {
            return Err("repository input paths must be bounded, unique, and ordered".into());
        }
        let reviewed = targets
            .iter()
            .map(|target| reviewable(&self.0, scope, target))
            .collect::<Result<Vec<_>>>()?;
        if patch {
            source_bundle::validate_patch_sources(&entries(&reviewed))?;
        } else {
            source_bundle::validate_repository(&entries(&reviewed))?;
        }
        Ok(reviewed)
    }

    pub(crate) fn reserve_source_bundle(
        &self,
        execution: i64,
        bundle: &[ReviewedNamedSource],
    ) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let assignment: u32 = tx.query_row(
            "SELECT assignment FROM executions WHERE id = ?1",
            [execution],
            |row| row.get(0),
        )?;
        if bundle.is_empty() || bundle != approved_bundle(&tx, assignment)? {
            return Err("execution differs from its exact reviewed source bundle".into());
        }
        let inserted = tx.execute(
            "INSERT INTO named_source_disclosures (execution, assignment, name)
             SELECT run.execution, g.assignment, g.name
             FROM director_execution_runs AS run JOIN executions AS e ON e.id = run.execution
             JOIN execution_cells AS placement ON placement.execution = run.execution
             JOIN named_source_grants AS g ON g.assignment = e.assignment
                AND g.program = placement.program AND g.cell = placement.cell
             WHERE run.execution = ?1 AND run.outcome IS NULL
                AND (run.effective_expires_at IS NULL OR run.effective_expires_at > unixepoch())
                AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)
                AND NOT EXISTS(SELECT 1 FROM commissions WHERE child_execution = ?1)",
            [execution],
        )?;
        if inserted != bundle.len() {
            return Err("execution has no exact source bundle reservation".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn acknowledge_source_bundle(&self, execution: i64, count: usize) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE named_source_disclosures SET acknowledged_at = unixepoch()
             WHERE execution = ?1 AND acknowledged_at IS NULL
               AND EXISTS(SELECT 1 FROM director_execution_runs
                   WHERE execution = ?1 AND outcome IS NULL
                     AND (effective_expires_at IS NULL OR effective_expires_at > unixepoch()))
               AND NOT EXISTS(SELECT 1 FROM execution_revocations WHERE execution = ?1)
               AND EXISTS(SELECT 1 FROM disclosures WHERE execution = ?1 AND event = 'acknowledged')",
            [execution],
        )?;
        if count == 0 || changed != count {
            return Err("source bundle receipt does not match the attempt".into());
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn source_bundle_disclosures(
        &self,
        execution: i64,
    ) -> Result<Vec<(ReviewedNamedSource, bool)>> {
        let mut query = self.0.prepare(
            "SELECT g.program, g.cell, g.name, g.revision, d.acknowledged_at IS NOT NULL
             FROM named_source_disclosures AS d JOIN named_source_grants AS g USING(assignment, name)
             WHERE d.execution = ?1 ORDER BY d.name",
        )?;
        let mut rows = query.query([execution])?;
        let mut results = Vec::new();
        while let Some(row) = rows.next()? {
            let (program, cell, name): (String, String, String) =
                (row.get(0)?, row.get(1)?, row.get(2)?);
            let target = NamedSourceRevision::new(&name, row.get(3)?)?;
            let source = load_revision(
                &self.0,
                Scope {
                    program: &program,
                    cell: &cell,
                },
                &target,
            )?;
            results.push((source, row.get(4)?));
        }
        Ok(results)
    }
}

pub(super) fn stage_bundle(
    connection: &Connection,
    assignment: u32,
    scope: Scope<&str>,
    bundle: &[ReviewedNamedSource],
) -> Result<()> {
    source_bundle::validate(&entries(bundle))?;
    for source in bundle {
        if reviewable(connection, scope, &source.target)? != *source {
            return Err("named source changed before Assignment approval".into());
        }
        connection.execute(
            "INSERT INTO named_source_grants VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                assignment,
                scope.program,
                scope.cell,
                source.target.name(),
                source.target.revision()
            ],
        )?;
    }
    Ok(())
}

pub(super) fn approved_bundle(
    connection: &Connection,
    assignment: u32,
) -> Result<Vec<ReviewedNamedSource>> {
    let mut query = connection.prepare(
        "SELECT program, cell, name, revision FROM named_source_grants WHERE assignment = ?1 ORDER BY name",
    )?;
    let mut rows = query.query([assignment])?;
    let mut bundle = Vec::new();
    while let Some(row) = rows.next()? {
        let (program, cell, name): (String, String, String) =
            (row.get(0)?, row.get(1)?, row.get(2)?);
        let target = NamedSourceRevision::new(&name, row.get(3)?)?;
        bundle.push(reviewable(
            connection,
            Scope {
                program: &program,
                cell: &cell,
            },
            &target,
        )?);
    }
    if !bundle.is_empty() {
        source_bundle::validate(&entries(&bundle))?;
    }
    Ok(bundle)
}

pub(super) fn require_checkpoint_recipient_sources(
    connection: &Connection,
    execution: i64,
    sources: &[ReviewedNamedSource],
) -> Result<()> {
    if sources
        .iter()
        .all(|source| source.checkpoint_origin.is_none())
    {
        return Ok(());
    }
    let assignment: u32 = connection.query_row(
        "SELECT assignment FROM executions WHERE id = ?1",
        [execution],
        |row| row.get(0),
    )?;
    let bundle = approved_bundle(connection, assignment)?;
    if sources
        .iter()
        .any(|source| source.checkpoint_origin.is_some() && !bundle.contains(source))
    {
        return Err("checkpoint handoff differs from the exact inference review".into());
    }
    Ok(())
}

fn reviewable(
    connection: &Connection,
    scope: Scope<&str>,
    target: &NamedSourceRevision,
) -> Result<ReviewedNamedSource> {
    let reviewed = load_revision(connection, scope, target)?;
    if let Some(origin) = reviewed.checkpoint_origin {
        checkpoint::require_handoff_source(connection, origin, scope, &reviewed)?;
    }
    Ok(reviewed)
}

pub(super) fn load_revision(
    connection: &Connection,
    scope: Scope<&str>,
    target: &NamedSourceRevision,
) -> Result<ReviewedNamedSource> {
    let (body, digest, checkpoint_origin): (String, [u8; 32], Option<i64>) = connection
        .query_row(
            "SELECT r.body, r.digest, origin.source_execution
         FROM named_source_revisions AS r
         LEFT JOIN named_source_checkpoint_origins AS origin USING(program, cell, name, revision)
         WHERE r.program = ?1 AND r.cell = ?2 AND r.name = ?3 AND r.revision = ?4",
            params![scope.program, scope.cell, target.name(), target.revision()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or("exact named source revision is unavailable for this Assignment Cell")?;
    if <[u8; 32]>::from(Sha256::digest(&body)) != digest {
        return Err("named source digest differs from the stored revision".into());
    }
    Ok(ReviewedNamedSource {
        target: target.clone(),
        body,
        digest,
        checkpoint_origin,
    })
}
