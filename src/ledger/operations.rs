//! Director audit projection. The original ledger remains the source of each event.

use std::io::Write;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Artifact, Ledger};
use crate::Result;

pub(crate) const OPERATIONS_PAGE_ROWS: u32 = 50;

const EVENTS: &str = "
WITH events(kind, object_id, recorded_at, execution, related_execution, phase, ordering) AS (
    SELECT 'capsule', execution, recorded_at, execution, NULL, event,
           CASE event WHEN 'sending' THEN 20 ELSE 30 END
    FROM disclosures
    UNION ALL
    SELECT 'commission', c.child_execution, d.recorded_at, c.child_execution, c.parent_execution, 'issued', 10
    FROM commissions c JOIN disclosures d ON d.execution = c.child_execution AND d.event = 'sending'
    UNION ALL
    SELECT 'commission-denial', id, denied_at, parent_execution, NULL, reason, 60
    FROM director_commission_denials
    UNION ALL
    SELECT 'commission-reservation', parent_execution, reserved_at, parent_execution, NULL, 'reserved', 35
    FROM director_commission_reservations
    UNION ALL
    SELECT 'revocation', execution, revoked_at, execution, revoked_by, 'recorded', 60
    FROM execution_revocations
    UNION ALL
    SELECT 'managed', execution, finished_at, execution, NULL, {managed_phase}, 70
    FROM director_execution_runs WHERE outcome IS NOT NULL
    UNION ALL
    SELECT 'managed-recovery', execution, recovered_at, execution, NULL, 'abandoned', 71
    FROM director_execution_recoveries
    UNION ALL
    SELECT 'contractor', execution, bound_at, execution, NULL, 'bound', 15
    FROM director_contractor_runs
    UNION ALL
    SELECT 'artifact', a.execution, r.finished_at, a.execution, NULL, 'published', 80
    FROM completed_artifacts a LEFT JOIN director_execution_runs r USING(execution)
    {component_check_events}
    UNION ALL
    SELECT 'assembly', id, started_at, NULL, NULL, 'started', 90
    FROM assembly_runs
    UNION ALL
    SELECT 'assembly', id, finished_at, NULL, NULL,
           CASE succeeded WHEN 1 THEN 'succeeded' ELSE 'failed' END, 100
    FROM assembly_runs WHERE finished_at IS NOT NULL
    {assembly_recovery_events}
    UNION ALL
    SELECT 'assembly-feedback', send.approval, send.attempted_at, send.execution, approval.source_execution, 'sending', 40
    FROM director_assembly_feedback_sends AS send JOIN director_assembly_feedback AS approval ON approval.id = send.approval
    UNION ALL
    SELECT 'assembly-feedback', send.approval, send.acknowledged_at, send.execution, approval.source_execution, 'acknowledged', 50
    FROM director_assembly_feedback_sends AS send JOIN director_assembly_feedback AS approval ON approval.id = send.approval
    WHERE send.acknowledged_at IS NOT NULL
    UNION ALL
    SELECT 'archive-disclosure', id, attempted_at, execution, NULL, 'sending', 40
    FROM archive_disclosures
    UNION ALL
    SELECT 'archive-disclosure', id, acknowledged_at, execution, NULL, 'acknowledged', 50
    FROM archive_disclosures WHERE acknowledged_at IS NOT NULL
    UNION ALL
    SELECT 'source-input', execution, attempted_at, execution, NULL, 'sending', 40
    FROM director_source_disclosures
    UNION ALL
    SELECT 'source-input', execution, acknowledged_at, execution, NULL, 'acknowledged', 50
    FROM director_source_disclosures WHERE acknowledged_at IS NOT NULL
    {source_bundle_events}
    UNION ALL
    SELECT 'archive-proposal', id, proposed_at, producing_execution, NULL, 'submitted', 40
    FROM archive_proposals
    UNION ALL
    SELECT 'archive-proposal', a.proposal, a.accepted_at, p.producing_execution, NULL, 'accepted', 50
    FROM archive_acceptances a JOIN archive_proposals p ON p.id = a.proposal
    UNION ALL
    SELECT 'clearance', id, attempted_at, recipient_execution, source_execution, 'sending', 40
    FROM release_requests WHERE attempted_at IS NOT NULL
    UNION ALL
    SELECT 'clearance', id, acknowledged_at, recipient_execution, source_execution, 'acknowledged', 50
    FROM release_requests WHERE acknowledged_at IS NOT NULL
    UNION ALL
    SELECT 'clearance', r.id, d.denied_at, r.recipient_execution, r.source_execution, 'exposure-denied', 50
    FROM release_exposure_denials d JOIN release_requests r ON r.id = d.request
    UNION ALL
    SELECT 'clearance-denial', id, denied_at, recipient, requested_source, 'denied', 60
    FROM director_release_denials
    {prohibited_pair_events}
    UNION ALL
    SELECT 'information-request', id, recorded_at, execution, NULL, 'submitted', 40
    FROM director_information_requests
    UNION ALL
    SELECT 'inference-request', id, reserved_at, execution, NULL, 'reserved', 40
    FROM inference_requests
    UNION ALL
    SELECT 'inference-request', r.id, c.confirmed_at, r.execution, NULL, 'confirmed', 50
    FROM inference_requests r JOIN inference_completions c ON c.request = r.id
    UNION ALL
    SELECT 'checkpoint', source_execution, stopped_at, source_execution, NULL, 'sealed', 40
    FROM task_checkpoints WHERE stopped_at IS NOT NULL
    UNION ALL
    SELECT 'checkpoint', source_execution, attempted_at, recipient_execution, source_execution, 'restoring', 40
    FROM checkpoint_resumes
    UNION ALL
    SELECT 'checkpoint', source_execution, acknowledged_at, recipient_execution, source_execution, 'restored', 50
    FROM checkpoint_resumes WHERE acknowledged_at IS NOT NULL
    UNION ALL
    SELECT 'inference', id, reserved_at, execution, NULL, 'reserved', 40 FROM inference_requests
    UNION ALL
    SELECT 'inference', c.request, c.confirmed_at, r.execution, NULL, 'confirmed', 50
    FROM inference_completions c JOIN inference_requests r ON r.id = c.request
)
SELECT a.kind, a.object_id, a.recorded_at, a.execution, a.related_execution, a.phase,
       e.assignment, s.program, s.cell
FROM events a
LEFT JOIN executions e ON e.id = a.execution
LEFT JOIN execution_cells s ON s.execution = a.execution
WHERE (?1 IS NULL OR a.execution = ?1)
ORDER BY a.recorded_at IS NULL, a.recorded_at, a.ordering, a.kind, a.object_id,
         a.execution, a.related_execution, a.phase
LIMIT ?2 OFFSET ?3
";

impl Ledger {
    pub(crate) fn artifact_review(&self, execution: i64) -> Result<Option<(Artifact, Value)>> {
        let tx = self.0.unchecked_transaction()?;
        let artifact = match Self::read_artifact(&tx, execution) {
            Ok(artifact) => artifact,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let provenance = artifact_provenance(&tx, &artifact)?;
        Ok(Some((artifact, provenance)))
    }

    pub(crate) fn write_operations_log(
        &self,
        exact_execution: Option<i64>,
        output: &mut impl Write,
    ) -> Result<()> {
        self.visit_operations_log(exact_execution, 0, None, |event| {
            serde_json::to_writer(&mut *output, &event)?;
            writeln!(output)?;
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn visit_operations_log_page(
        &self,
        exact_execution: Option<i64>,
        offset: u32,
        emit: impl FnMut(Value) -> Result<()>,
    ) -> Result<bool> {
        self.visit_operations_log(exact_execution, offset, Some(OPERATIONS_PAGE_ROWS), emit)
    }

    fn visit_operations_log(
        &self,
        exact_execution: Option<i64>,
        offset: u32,
        page_size: Option<u32>,
        mut emit: impl FnMut(Value) -> Result<()>,
    ) -> Result<bool> {
        // A single read transaction also keeps detail rows on the same snapshot.
        let tx = self.0.unchecked_transaction()?;
        if let Some(id) = exact_execution {
            let present: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM executions WHERE id = ?1)",
                [id],
                |row| row.get(0),
            )?;
            if !present {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "unknown Operations Log execution",
                )
                .into());
            }
        }
        let version = super::pragma(&tx, "user_version")?;
        let managed_phase = if version >= 32 {
            "CASE WHEN expired_at IS NOT NULL THEN 'expired' ELSE outcome END"
        } else {
            "outcome"
        };
        let source_bundle_events = if version >= 33 {
            "UNION ALL
             SELECT 'source-bundle', id, attempted_at, execution, NULL, 'sending', 40 FROM named_source_disclosures
             UNION ALL
             SELECT 'source-bundle', id, acknowledged_at, execution, NULL, 'acknowledged', 50
             FROM named_source_disclosures WHERE acknowledged_at IS NOT NULL"
        } else {
            ""
        };
        let component_check_events = if version >= 36 {
            "UNION ALL
             SELECT 'component-check', p.execution, r.finished_at, p.execution, NULL, 'passed', 75
             FROM director_component_passes p JOIN director_execution_runs r USING(execution)"
        } else {
            ""
        };
        let assembly_recovery_events = if version >= 45 {
            "UNION ALL
             SELECT 'assembly-recovery', run, recovered_at, NULL, NULL, 'abandoned', 101
             FROM director_assembly_leases WHERE recovered_at IS NOT NULL"
        } else {
            ""
        };
        let prohibited_pair_events = if version >= 43 {
            "UNION ALL
             SELECT 'prohibited-cell-pair', rowid, approved_at, NULL, NULL, 'activated', 55
             FROM director_prohibited_cell_pairs"
        } else {
            ""
        };
        let query = EVENTS
            .replace("{managed_phase}", managed_phase)
            .replace("{source_bundle_events}", source_bundle_events)
            .replace("{assembly_recovery_events}", assembly_recovery_events)
            .replace("{prohibited_pair_events}", prohibited_pair_events)
            .replace("{component_check_events}", component_check_events);
        let mut statement = tx.prepare(&query)?;
        let limit = page_size.map_or(-1, |size| i64::from(size) + 1);
        let mut rows = statement.query(rusqlite::params![exact_execution, limit, offset])?;
        let mut remaining = page_size;
        while let Some(row) = rows.next()? {
            if let Some(count) = &mut remaining {
                if *count == 0 {
                    return Ok(true);
                }
                *count -= 1;
            }
            let kind: String = row.get(0)?;
            let id: i64 = row.get(1)?;
            let phase: String = row.get(5)?;
            let mut event = json!({
                "id": format!("{kind}:{id}:{phase}"),
                "kind": kind,
                "phase": phase,
                "recorded_at": row.get::<_, Option<i64>>(2)?,
                "execution": row.get::<_, Option<i64>>(3)?,
                "related_execution": row.get::<_, Option<i64>>(4)?,
                "assignment": row.get::<_, Option<u32>>(6)?,
                "program": row.get::<_, Option<String>>(7)?,
                "cell": row.get::<_, Option<String>>(8)?,
            });
            match kind.as_str() {
                "prohibited-cell-pair" => {
                    let (program, first, second, director, policy, digest): (
                        String,
                        String,
                        String,
                        [u8; 16],
                        u32,
                        [u8; 32],
                    ) = tx.query_row(
                        "SELECT program, first_cell, second_cell, director, policy, review_digest
                         FROM director_prohibited_cell_pairs WHERE rowid = ?1",
                        [id],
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
                    )?;
                    let review_sha256 = hex(&digest);
                    event["id"] = json!(format!("{kind}:{review_sha256}:{phase}"));
                    event["program"] = json!(program);
                    event["prohibited_pair"] = json!({
                        "cells": [first, second],
                        "director": hex(&director),
                        "policy": policy,
                        "review_sha256": review_sha256,
                    });
                }
                "source-bundle" => {
                    let (name, revision, digest): (String, u32, [u8; 32]) = tx.query_row(
                        "SELECT g.name, g.revision, source.digest FROM named_source_disclosures AS d
                         JOIN named_source_grants AS g USING(assignment, name)
                         JOIN named_source_revisions AS source
                           ON (source.program, source.cell, source.name, source.revision) =
                              (g.program, g.cell, g.name, g.revision)
                         WHERE d.id = ?1",
                        [id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )?;
                    event["source"] =
                        json!({ "name": name, "revision": revision, "sha256": hex(&digest) });
                }
                "artifact" => {
                    let artifact = Self::read_artifact(&tx, id)?;
                    event["artifact"] = artifact_provenance(&tx, &artifact)?;
                }
                "component-check" => {
                    let digest: [u8; 32] = tx.query_row(
                        "SELECT source_digest FROM director_component_passes WHERE execution = ?1",
                        [id],
                        |row| row.get(0),
                    )?;
                    let case = if version >= 41 {
                        let assignment = row.get::<_, u32>(6)?;
                        super::assignment::component_check(&tx, assignment)?
                            .ok_or("component pass has no approved case")?
                            .name()
                    } else {
                        area51::agent::COMPONENT_CASE
                    };
                    event["component"] = json!({
                        "case": case,
                        "sha256": hex(&digest),
                    });
                }
                "assembly" => {
                    let (mode, manifest): (String, Vec<u8>) = tx.query_row(
                        "SELECT mode, manifest FROM assembly_runs WHERE id = ?1",
                        [id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )?;
                    event["assembly"] = json!({
                        "mode": mode,
                        "manifest_sha256": hex(Sha256::digest(&manifest).as_slice()),
                    });
                }
                "assembly-feedback" => {
                    let (run, manifest, review, payload): (i64, [u8; 32], [u8; 32], [u8; 32]) = tx.query_row(
                        "SELECT run, manifest_digest, review_digest, payload_digest FROM director_assembly_feedback WHERE id = ?1",
                        [id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )?;
                    event["feedback"] = json!({
                        "run": run,
                        "manifest_sha256": hex(&manifest),
                        "review_sha256": hex(&review),
                        "payload_sha256": hex(&payload),
                    });
                }
                _ => {}
            }
            emit(event)?;
        }
        Ok(false)
    }
}

fn artifact_provenance(connection: &rusqlite::Connection, artifact: &Artifact) -> Result<Value> {
    let grant = artifact.capsule.grant();
    let restrictions = artifact
        .restrictions
        .iter()
        .map(|scope| json!({"program":scope.program, "cell":scope.cell}))
        .collect::<Vec<_>>();
    let mut event = json!({
        "file": grant.file.filename(), "revision": grant.revision, "bytes": artifact.contents.len(),
        "sha256": hex(&artifact.digest), "restrictions": restrictions,
    });
    let contractor: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM director_contractor_runs WHERE execution = ?1)",
        [artifact.execution],
        |row| row.get(0),
    )?;
    if contractor {
        event["runtime"] = json!("codex");
    }
    Ok(event)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::Scope;
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    #[test]
    fn audit_projects_metadata_and_exact_execution_scope() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().canonicalize()?.join("ledger");
        let mut ledger = Ledger::create_or_open(&directory)?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Test",
        };
        let capsule = TaskCapsule::new(
            41,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 2,
            },
            "brief canary",
        )?;
        ledger.approve_all(&[(&capsule, scope)], None)?;
        let first = ledger.begin_disclosure(&capsule, scope, 101, None)?;
        let second = ledger.begin_disclosure(&capsule, scope, 102, None)?;
        ledger.acknowledge(first)?;
        ledger.record_completed_artifact(first, &capsule, b"artifact canary")?;
        ledger.approve_assembly(b"manifest canary")?;
        let assembly = ledger.begin_assembly(b"manifest canary", false)?;
        ledger.finish_assembly(assembly, true)?;
        ledger.create_cell(scope.program, "Other")?;
        crate::ledger::lineage::approve_fixture(&ledger, scope.program, scope.cell, "Other")?;
        let (approved_at, policy, digest): (i64, u32, [u8; 32]) = ledger.0.query_row(
            "SELECT approved_at, policy, review_digest FROM director_prohibited_cell_pairs",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;

        let read = |execution| -> Result<Vec<Value>> {
            let mut bytes = Vec::new();
            Ledger::open_read_only(&directory)?.write_operations_log(execution, &mut bytes)?;
            let lines = std::str::from_utf8(&bytes)?;
            assert!(!lines.contains("canary"));
            Ok(lines
                .lines()
                .map(serde_json::from_str)
                .collect::<serde_json::Result<Vec<_>>>()?)
        };
        let view = read(None)?;
        assert_eq!(view, read(None)?);
        let pair_id = format!("prohibited-cell-pair:{}:activated", hex(&digest));
        let pair = view.iter().find(|event| event["id"] == pair_id).unwrap();
        assert_eq!(
            pair,
            &json!({
                "id": pair_id,
                "kind": "prohibited-cell-pair",
                "phase": "activated",
                "recorded_at": approved_at,
                "execution": null,
                "related_execution": null,
                "assignment": null,
                "program": scope.program,
                "cell": null,
                "prohibited_pair": {
                    "cells": ["Other", scope.cell],
                    "director": hex(&[42; 16]),
                    "policy": policy,
                    "review_sha256": hex(&digest),
                },
            })
        );
        let expected = view
            .iter()
            .filter(|event| event["execution"] == first)
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(read(Some(first))?, expected);
        assert_eq!(read(Some(second))?.len(), 1);
        assert!(read(Some(999)).is_err());
        let artifact = expected
            .iter()
            .find(|event| event["kind"] == "artifact")
            .unwrap();
        assert!(artifact["recorded_at"].is_null());
        assert_eq!(artifact["artifact"]["file"], "clamp.rs");
        assert_eq!(artifact["artifact"]["revision"], 2);
        assert_eq!(
            artifact["artifact"]["sha256"],
            hex(&Sha256::digest(b"artifact canary"))
        );
        let read_ledger = Ledger::open_read_only(&directory)?;
        let mut page = Vec::new();
        assert!(!read_ledger.visit_operations_log_page(None, 0, |event| {
            page.push(event);
            Ok(())
        })?);
        assert_eq!(page, view);
        let (verified, provenance) = read_ledger.artifact_review(first)?.unwrap();
        assert_eq!(verified.contents, b"artifact canary");
        assert_eq!(provenance, artifact["artifact"]);
        assert!(read_ledger.artifact_review(second)?.is_none());
        drop(read_ledger);

        let assembled = view
            .iter()
            .find(|event| event["id"] == "assembly:1:succeeded")
            .unwrap();
        assert_eq!(
            assembled["assembly"]["manifest_sha256"],
            hex(&Sha256::digest(b"manifest canary"))
        );
        // Read a snapshot from the last ledger schema that predates these approvals.
        let snapshot = tempfile::NamedTempFile::new_in(&directory)?;
        ledger.write_snapshot(snapshot.path())?;
        rusqlite::Connection::open(snapshot.path())?.execute_batch(
            "DROP TABLE director_assembly_leases;
             DROP TABLE named_source_checkpoint_origins;
             DROP TABLE director_prohibited_cell_pairs;
             PRAGMA user_version = 42;",
        )?;
        let mut legacy_log = Vec::new();
        Ledger::open_snapshot(snapshot.path())?.write_operations_log(None, &mut legacy_log)?;
        let legacy_view = std::str::from_utf8(&legacy_log)?
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<Vec<Value>>>()?;
        assert_eq!(
            legacy_view,
            view.into_iter()
                .filter(|event| event["kind"] != "prohibited-cell-pair")
                .collect::<Vec<_>>()
        );
        ledger.0.execute(
            "UPDATE artifact_objects SET contents = ?1",
            [b"altered! canary".as_slice()],
        )?;
        let mut bytes = Vec::new();
        let error = Ledger::open_read_only(&directory)?
            .write_operations_log(Some(first), &mut bytes)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("stored artifact failed integrity verification for execution {first}")
        );
        assert!(!std::str::from_utf8(&bytes)?.contains("\"kind\":\"artifact\""));
        assert!(
            Ledger::open_read_only(&directory)?
                .artifact_review(first)
                .is_err()
        );
        Ok(())
    }
}
