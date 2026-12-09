//! Explicit second release from a completed guest-only check to a scoped
//! model recipient. Existing Clearance remains guest-only.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::{Result, conformance::POLICY, package_release::digest_hex};

use super::{
    DIRECTOR_APPLICATION_ID, Ledger,
    lineage::{Incoming, projected},
    repository::{ApprovedRepositoryAssignment, load_approved},
    repository_clearance::completed_projection,
    require_catalog_origin,
};

pub(super) fn migrate(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch("
        CREATE TABLE IF NOT EXISTS repository_implementation_releases(
            assignment INTEGER PRIMARY KEY REFERENCES repository_assignment_approvals(assignment),
            clearance INTEGER NOT NULL REFERENCES repository_clearance_reviews(id),
            director BLOB NOT NULL CHECK(length(director)=16),
            review BLOB NOT NULL UNIQUE CHECK(length(review)=32)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS repository_implementation_attempts(
            assignment INTEGER PRIMARY KEY REFERENCES repository_implementation_releases(assignment),
            execution INTEGER NOT NULL UNIQUE REFERENCES director_execution_runs(execution)
        ) STRICT;
        CREATE TRIGGER IF NOT EXISTS repository_implementation_release_fixed
          BEFORE UPDATE ON repository_implementation_releases
            BEGIN SELECT RAISE(ABORT,'implementation release is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS repository_implementation_release_retained
          BEFORE DELETE ON repository_implementation_releases
            BEGIN SELECT RAISE(ABORT,'implementation release is retained'); END;
        CREATE TRIGGER IF NOT EXISTS repository_implementation_attempt_fixed
          BEFORE UPDATE ON repository_implementation_attempts
            BEGIN SELECT RAISE(ABORT,'implementation attempt is immutable'); END;
        CREATE TRIGGER IF NOT EXISTS repository_implementation_attempt_retained
          BEFORE DELETE ON repository_implementation_attempts
            BEGIN SELECT RAISE(ABORT,'implementation attempt is retained'); END;
    ")?;
    let view: String = tx.query_row(
        "SELECT sql FROM sqlite_schema WHERE type='view' AND name='execution_cell_restrictions'",
        [],
        |row| row.get(0),
    )?;
    // Migration tests may reopen a downgraded catalog with newer retained
    // records. Do not append the same provenance branch a second time.
    if !view.contains("repository_implementation_attempts") {
        tx.execute_batch(&format!(
            "DROP VIEW execution_cell_restrictions; {view}
            UNION
            SELECT a.execution, scope.program, scope.cell
            FROM repository_implementation_attempts a
            JOIN repository_implementation_releases r USING(assignment)
            JOIN repository_clearance_reviews c ON c.id=r.clearance
            JOIN artifact_cell_restrictions scope ON scope.execution=c.source_execution;"
        ))?;
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ImplementationSpec {
    pub(crate) hosted: bool,
    pub(crate) clearance: i64,
    pub(crate) assignment: u32,
    pub(crate) source: i64,
    pub(crate) digest: [u8; 32],
    pub(crate) review: [u8; 32],
    pub(crate) expires_at: i64,
    pub(crate) text: String,
}

fn projection(
    connection: &Connection,
    director: [u8; 16],
    clearance: i64,
    target: &ApprovedRepositoryAssignment,
    hosted: bool,
) -> Result<(ImplementationSpec, String)> {
    require_catalog_origin(connection, DIRECTOR_APPLICATION_ID, Some(director))?;
    let (source, delivery, expires, payload) =
        completed_projection(connection, director, clearance)?;
    let guest = load_approved(connection, director, delivery)?;
    let assignment = target.capsule.assignment();
    target.capsule.require_single_output()?;
    if assignment == delivery
        || guest.scope != target.scope
        || target.capsule.opaque_input().is_some()
        || target.initial_oci.is_some()
    {
        return Err(
            "implementation requires a distinct ordinary Assignment in the reviewed delivery Cell"
                .into(),
        );
    }
    let text = String::from_utf8(payload)?;
    let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
    let (version, recipient) = if hosted {
        (
            2,
            "Eligible for one separate, exactly reviewed Native OpenAI recipient. The model receives the new brief, this exact spec and write-only output metadata. No research source or baseline bytes. The earlier guest-only clearance is unchanged.",
        )
    } else {
        (
            1,
            "One separate synthetic pinned-loopback model review and Native execution only. The earlier guest-only clearance is unchanged.",
        )
    };
    let preview = format!(
        "AREA51 implementation spec release v{version}\nDirector {} | Policy {POLICY}\nClearance {clearance} | source execution {source}\nAssignment {assignment} | Program {:?} | Cell {:?}\nAssignment review {}\nExpires {expires}\nExact spec SHA-256 {}\nExact spec {:?}\n{recipient}\n",
        digest_hex(&director),
        target.scope.program,
        target.scope.cell,
        digest_hex(&target.review_digest),
        digest_hex(&digest),
        text,
    );
    let review = Sha256::digest(preview.as_bytes()).into();
    Ok((
        ImplementationSpec {
            hosted,
            clearance,
            assignment,
            source,
            digest,
            review,
            expires_at: expires,
            text,
        },
        preview,
    ))
}

impl Ledger {
    #[cfg(test)]
    pub(crate) fn review_implementation_spec(
        &self,
        director: [u8; 16],
        clearance: i64,
        assignment: u32,
        exact: Option<&[u8]>,
    ) -> Result<String> {
        self.review_implementation_spec_for_recipient(director, clearance, assignment, false, exact)
    }

    pub(crate) fn review_implementation_spec_for_recipient(
        &self,
        director: [u8; 16],
        clearance: i64,
        assignment: u32,
        hosted: bool,
        exact: Option<&[u8]>,
    ) -> Result<String> {
        let tx = Transaction::new_unchecked(
            &self.0,
            if exact.is_some() {
                TransactionBehavior::Immediate
            } else {
                TransactionBehavior::Deferred
            },
        )?;
        let target = load_approved(&tx, director, assignment)?;
        let fresh: bool = tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM executions WHERE assignment=?1)
                AND NOT EXISTS(SELECT 1 FROM repository_implementation_releases WHERE assignment=?1)
                AND NOT EXISTS(SELECT 1 FROM commission_grants WHERE child_assignment=?1)
                AND NOT EXISTS(SELECT 1 FROM release_approvals WHERE recipient_assignment=?1)
                AND NOT EXISTS(SELECT 1 FROM repository_clearance_reviews WHERE recipient_assignment=?1)
                AND NOT EXISTS(SELECT 1 FROM inference_approvals AS i JOIN approvals a ON a.capsule=i.capsule
                               WHERE a.assignment=?1)",
            [assignment], |row| row.get(0),
        )?;
        if !fresh {
            return Err(
                "implementation release requires a fresh Assignment without alternate recipients"
                    .into(),
            );
        }
        let (spec, preview) = projection(&tx, director, clearance, &target, hosted)?;
        if let Some(exact) = exact {
            if preview.as_bytes() != exact {
                return Err("implementation spec release differs from exact review".into());
            }
            tx.execute(
                "INSERT INTO repository_implementation_releases(assignment,clearance,director,review) VALUES(?1,?2,?3,?4)",
                params![assignment, clearance, director, spec.review],
            )?;
            super::clearance::set_lineage_limit(&tx, assignment, 2)?;
        }
        tx.commit()?;
        Ok(preview)
    }

    pub(crate) fn implementation_spec(
        &self,
        director: [u8; 16],
        target: &ApprovedRepositoryAssignment,
    ) -> Result<Option<ImplementationSpec>> {
        current(&self.0, director, target)
    }
}

pub(super) fn current(
    connection: &Connection,
    director: [u8; 16],
    target: &ApprovedRepositoryAssignment,
) -> Result<Option<ImplementationSpec>> {
    let stored: Option<(i64,[u8;16],[u8;32])> = connection.query_row(
        "SELECT clearance,director,review FROM repository_implementation_releases WHERE assignment=?1",
        [target.capsule.assignment()],|row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).optional()?;
    let Some((clearance, owner, review)) = stored else {
        return Ok(None);
    };
    if owner != director {
        return Err("implementation release crossed Director state".into());
    }
    // Existing receipts did not store a version column. The exact review digest
    // authenticates the version as well as the content and recipient.
    for hosted in [false, true] {
        let (spec, _) = projection(connection, director, clearance, target, hosted)?;
        if spec.review == review {
            return Ok(Some(spec));
        }
    }
    Err("implementation release no longer matches its exact review".into())
}

pub(super) fn require_execution(
    connection: &Connection,
    spec: &ImplementationSpec,
    execution: i64,
) -> Result<()> {
    let matches: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM repository_implementation_attempts
          WHERE assignment=?1 AND execution=?2)",
        params![spec.assignment, execution],
        |row| row.get(0),
    )?;
    if !matches {
        return Err("implementation inference requires its exact one-shot execution".into());
    }
    let exposure = projected(connection, execution, Incoming::Artifact(spec.source))?;
    if exposure.prohibited
        || exposure.maximum != Some(2)
        || exposure.cells > 2
        || exposure.lineage != spec.assignment
    {
        return Err("implementation spec is prohibited by the current exposure policy".into());
    }
    Ok(())
}

pub(super) fn publication_allowed(
    connection: &Connection,
    assignment: u32,
    execution: i64,
    bytes: &[u8],
) -> Result<bool> {
    let owner: Option<[u8; 16]> = connection
        .query_row(
            "SELECT director FROM repository_implementation_releases WHERE assignment=?1",
            [assignment],
            |row| row.get(0),
        )
        .optional()?;
    let Some(director) = owner else {
        return Ok(true);
    };
    let target = load_approved(connection, director, assignment)?;
    let spec = current(connection, director, &target)?.ok_or("missing implementation release")?;
    require_execution(connection, &spec, execution)?;
    let local: Option<bool> = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM repository_local_disclosures d
           WHERE d.execution=l.execution AND d.review_digest=l.recipient_review
           AND d.phase=1 AND d.input_tokens IS NOT NULL)
           AND l.release_review=?2 AND l.result_digest IS ?3 AND l.expires_at>unixepoch()
         FROM repository_local_implementation l WHERE l.execution=?1",
            params![
                execution,
                spec.review,
                <[u8; 32]>::from(Sha256::digest(bytes))
            ],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(local) = local {
        return Ok(local);
    }
    Ok(connection.query_row(
        "SELECT count(*)>=2 AND count(*)=count(done.request)
         FROM inference_requests q LEFT JOIN inference_completions done ON done.request=q.id
         WHERE q.execution=?1",
        [execution],
        |row| row.get(0),
    )?)
}
