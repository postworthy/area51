//! Exact, same-Cell projections for a separately reviewed offline recipient.
//! Director-only invocation receipts never become ordinary worker resources.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    Ledger, Scope, repository::require_director, repository_artifact::read_repository_artifact,
    repository_invocation::read_invocation,
};
use crate::{Result, package_release::digest_hex};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS repository_evidence_runs (
    execution INTEGER PRIMARY KEY REFERENCES director_execution_runs(execution),
    recipient_review BLOB NOT NULL UNIQUE CHECK(length(recipient_review)=32),
    selectors BLOB NOT NULL CHECK(length(selectors) BETWEEN 1 AND 4096),
    projection_digest BLOB NOT NULL CHECK(length(projection_digest)=32),
    expires_at INTEGER NOT NULL,
    output_digest BLOB CHECK(length(output_digest)=32)
) STRICT;
CREATE TRIGGER IF NOT EXISTS repository_evidence_run_fixed
    BEFORE UPDATE ON repository_evidence_runs
    WHEN OLD.output_digest IS NOT NULL OR NEW.output_digest IS NULL
      OR OLD.execution!=NEW.execution OR OLD.recipient_review!=NEW.recipient_review
      OR OLD.selectors!=NEW.selectors OR OLD.projection_digest!=NEW.projection_digest
      OR OLD.expires_at!=NEW.expires_at
    BEGIN SELECT RAISE(ABORT,'evidence review is immutable'); END;
CREATE TRIGGER IF NOT EXISTS repository_evidence_run_retained
    BEFORE DELETE ON repository_evidence_runs
    BEGIN SELECT RAISE(ABORT,'evidence review is retained'); END;";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Selector {
    TextArtifact {
        execution: i64,
    },
    Invocation {
        execution: i64,
        include_stdout: bool,
        include_stderr: bool,
    },
}

impl Selector {
    fn execution(&self) -> i64 {
        match self {
            Self::TextArtifact { execution } | Self::Invocation { execution, .. } => *execution,
        }
    }
}

pub(crate) struct Projection {
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    pub(crate) evidence: Vec<Value>,
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    pub(crate) provenance: Vec<Value>,
    pub(crate) digest: [u8; 32],
}

fn project(
    connection: &Connection,
    director: [u8; 16],
    scope: &Scope<String>,
    selectors: &[Selector],
) -> Result<Projection> {
    require_director(connection, director)?;
    if !(1..=16).contains(&selectors.len()) {
        return Err("choose between one and sixteen exact evidence receipts".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut evidence = Vec::new();
    let mut provenance = Vec::new();
    for selector in selectors {
        let execution = selector.execution();
        if execution <= 0 || !seen.insert(execution) {
            return Err("evidence execution IDs must be distinct and positive".into());
        }
        // Check placement and inherited restrictions before obtaining content.
        let same: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM execution_cells
               WHERE execution=?1 AND program=?2 AND cell=?3)
             AND NOT EXISTS(SELECT 1 FROM execution_cell_restrictions
               WHERE execution=?1 AND (program,cell)!=(?2,?3))",
            params![execution, scope.program, scope.cell],
            |r| r.get(0),
        )?;
        if !same {
            return Err("evidence is unavailable in the exact recipient Cell".into());
        }
        let (payload, source_digest) = match selector {
            Selector::TextArtifact { .. } => {
                let artifact = read_repository_artifact(connection, execution)?;
                if artifact.restrictions.as_slice() != std::slice::from_ref(scope) {
                    return Err("evidence artifact carries other Cell restrictions".into());
                }
                let text = area51::clean_room_wire::validate(&artifact.contents)?;
                (json!({"kind":"text_artifact","text":text}), artifact.digest)
            }
            Selector::Invocation {
                include_stdout,
                include_stderr,
                ..
            } => {
                let (result, digest) = read_invocation(connection, director, execution)?;
                let mut data = json!({"kind":"invocation"});
                match result {
                    Ok(result) => {
                        data["exit_code"] = json!(result.code);
                        if *include_stdout {
                            data["stdout_hex"] = json!(digest_hex(&result.stdout));
                        }
                        if *include_stderr {
                            data["stderr_hex"] = json!(digest_hex(&result.stderr));
                        }
                    }
                    Err(reason) => {
                        data["rejection"] = json!(match reason {
                            area51::research_observation::Rejection::OutputLimit => "output_limit",
                            area51::research_observation::Rejection::Deadline => "deadline",
                            area51::research_observation::Rejection::AbnormalExit =>
                                "abnormal_exit",
                            area51::research_observation::Rejection::RuntimeMissing =>
                                "runtime_missing",
                            area51::research_observation::Rejection::RuntimeDenied =>
                                "runtime_denied",
                        })
                    }
                }
                (data, digest)
            }
        };
        provenance.push(
            json!({"selector":selector,"source_sha256":digest_hex(&source_digest),
            "projection_sha256":digest_hex(&Sha256::digest(serde_json::to_vec(&payload)?))}),
        );
        evidence.push(payload);
    }
    let digest = Sha256::digest(serde_json::to_vec(&provenance)?).into();
    Ok(Projection {
        evidence,
        provenance,
        digest,
    })
}

impl Ledger {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn project_repository_evidence(
        &self,
        director: [u8; 16],
        scope: &Scope<String>,
        selectors: &[Selector],
    ) -> Result<Projection> {
        project(&self.0, director, scope, selectors)
    }
}

pub(super) fn publication_allowed(
    connection: &Connection,
    execution: i64,
    scope: &Scope<String>,
    bytes: &[u8],
) -> Result<bool> {
    let stored = connection
        .query_row(
            "SELECT selectors,projection_digest,output_digest,origin.director,
            expires_at>unixepoch() AND EXISTS(SELECT 1 FROM repository_local_disclosures d
                WHERE d.execution=r.execution AND d.review_digest=r.recipient_review
                  AND d.phase=1 AND d.input_tokens IS NOT NULL)
         FROM repository_evidence_runs r CROSS JOIN director_ledger_origin origin
         WHERE r.execution=?1",
            [execution],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, [u8; 32]>(1)?,
                    row.get::<_, Option<[u8; 32]>>(2)?,
                    row.get::<_, [u8; 16]>(3)?,
                    row.get::<_, bool>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((selectors, pin, output, director, confirmed)) = stored else {
        return Ok(true);
    };
    Ok(confirmed
        && output == Some(Sha256::digest(bytes).into())
        && project(
            connection,
            director,
            scope,
            &serde_json::from_slice::<Vec<Selector>>(&selectors)?,
        )?
        .digest
            == pin)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) struct LocalEvidence<'a> {
    pub(crate) director: [u8; 16],
    pub(crate) selectors: &'a [Selector],
    pub(crate) projection: [u8; 32],
    pub(crate) expires_at: i64,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl LocalEvidence<'_> {
    pub(super) fn require_current(
        &self,
        connection: &Connection,
        scope: &Scope<String>,
    ) -> Result<()> {
        if super::assignment::deadline_passed(connection, Some(self.expires_at))?
            || project(connection, self.director, scope, self.selectors)?.digest != self.projection
        {
            return Err("offline evidence projection changed or expired".into());
        }
        Ok(())
    }
}
