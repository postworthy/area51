//! Contractor-specific inference receipts. Authorization to run a tool is
//! distinct from permission to attach the result to a provider request.

use rusqlite::{Connection, OptionalExtension, params};

use crate::{Result, responses::SubscriptionApproval};

pub(in crate::ledger) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS contractor_checksum_recipients (
    approval INTEGER PRIMARY KEY REFERENCES inference_approvals(id),
    director BLOB NOT NULL CHECK(length(director)=16)
) STRICT;
CREATE TABLE IF NOT EXISTS contractor_checksum_recipient_revocations (
    approval INTEGER PRIMARY KEY REFERENCES contractor_checksum_recipients(approval),
    revoked_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TRIGGER IF NOT EXISTS contractor_checksum_recipient_fixed BEFORE UPDATE ON contractor_checksum_recipients
    BEGIN SELECT RAISE(ABORT,'Contractor checksum recipient is immutable'); END;
CREATE TRIGGER IF NOT EXISTS contractor_checksum_recipient_retained BEFORE DELETE ON contractor_checksum_recipients
    BEGIN SELECT RAISE(ABORT,'Contractor checksum recipient is retained'); END;
CREATE TRIGGER IF NOT EXISTS contractor_checksum_revocation_fixed BEFORE UPDATE ON contractor_checksum_recipient_revocations
    BEGIN SELECT RAISE(ABORT,'Contractor checksum revocation is immutable'); END;
CREATE TRIGGER IF NOT EXISTS contractor_checksum_revocation_retained BEFORE DELETE ON contractor_checksum_recipient_revocations
    BEGIN SELECT RAISE(ABORT,'Contractor checksum revocation is retained'); END;
CREATE TABLE IF NOT EXISTS contractor_checksum_result_disclosures (
    request INTEGER PRIMARY KEY REFERENCES inference_requests(id),
    execution INTEGER NOT NULL UNIQUE REFERENCES inference_bindings(execution),
    first_request INTEGER NOT NULL UNIQUE REFERENCES inference_completions(request),
    activation BLOB NOT NULL REFERENCES hangar_environment_requests(request),
    projection_sha256 BLOB NOT NULL CHECK(length(projection_sha256)=32)
) STRICT;
CREATE TRIGGER IF NOT EXISTS contractor_checksum_disclosure_fixed
    BEFORE UPDATE ON contractor_checksum_result_disclosures
    BEGIN SELECT RAISE(ABORT,'Contractor result disclosure is immutable'); END;
CREATE TRIGGER IF NOT EXISTS contractor_checksum_disclosure_retained
    BEFORE DELETE ON contractor_checksum_result_disclosures
    BEGIN SELECT RAISE(ABORT,'Contractor result disclosure is retained'); END;";

pub(super) struct ExactResult {
    pub(super) first_request: i64,
    pub(super) activation: [u8; 16],
    pub(super) projection_sha256: [u8; 32],
}

pub(super) fn require_recipient(
    connection: &Connection,
    id: i64,
    director: [u8; 16],
) -> Result<()> {
    let current:bool=connection.query_row("SELECT EXISTS(SELECT 1 FROM contractor_checksum_recipients r
        WHERE r.approval=?1 AND r.director=?2 AND NOT EXISTS(SELECT 1 FROM contractor_checksum_recipient_revocations v WHERE v.approval=r.approval))",
        params![id,director], |row| row.get(0))?;
    if !current {
        return Err("Contractor checksum recipient approval is absent or revoked".into());
    }
    Ok(())
}

pub(super) fn require_current(
    connection: &Connection,
    execution: i64,
    approval: &SubscriptionApproval,
) -> Result<()> {
    let checksum = approval
        .contractor_checksum()
        .ok_or("no reviewed Contractor checksum recipient")?;
    let contractor = approval.contractor().ok_or("no Contractor review")?;
    let director = approval
        .managed_review()
        .ok_or("missing exact Director recipient")?
        .director;
    let recipient = connection
        .query_row(
            "SELECT approval FROM inference_bindings WHERE execution=?1",
            [execution],
            |row| row.get(0),
        )
        .optional()?
        .ok_or("missing exact Contractor recipient binding")?;
    require_recipient(connection, recipient, director)?;
    let exact: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM director_contractor_runs c
            JOIN director_contractor_reviews reviewed USING(assignment)
            JOIN director_contractor_oci image USING(assignment)
            JOIN director_contractor_oci_mounts mount ON mount.execution=c.execution AND mount.catalog_review=image.catalog_review
            JOIN director_oci_approvals oci ON oci.review_sha256=image.catalog_review
            JOIN inference_bindings binding USING(execution)
            JOIN inference_approvals recipient ON recipient.id=binding.approval
          WHERE c.execution=?1 AND reviewed.review_digest=?2 AND image.catalog_review=?3
            AND recipient.manifest=?4 AND oci.expires_at>=?5 AND ?5>unixepoch()
            AND NOT EXISTS(SELECT 1 FROM director_oci_revocations rev WHERE rev.review_sha256=image.catalog_review))",
        params![execution, contractor.review_digest, checksum.catalog_review, approval.review()?.as_bytes(), checksum.expires_at],
        |row| row.get(0),
    )?;
    if !exact {
        return Err(
            "Contractor tool result recipient or exact mounted OCI authority is not current".into(),
        );
    }
    Ok(())
}

pub(super) fn require_dispatch(
    connection: &Connection,
    execution: i64,
    approval: &SubscriptionApproval,
) -> Result<()> {
    require_current(connection, execution, approval)?;
    let pending: Option<[u8;16]> = connection.query_row(
        "SELECT d.activation FROM contractor_checksum_result_disclosures d
         WHERE execution=?1 AND NOT EXISTS(SELECT 1 FROM inference_completions c WHERE c.request=d.request)",
        [execution], |row| row.get(0),
    ).optional()?;
    if let Some(activation) = pending {
        let tool = approval
            .contractor_checksum()
            .ok_or("missing exact result policy")?
            .probe
            .tool()
            .key();
        require_activation(connection, execution, activation, tool)?;
    }
    Ok(())
}

pub(super) fn require_activation(
    connection: &Connection,
    execution: i64,
    activation: [u8; 16],
    catalog_key: &str,
) -> Result<()> {
    let exact: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM hangar_environment_requests r
           JOIN director_contractor_runs c USING(execution,assignment)
           WHERE r.execution=?1 AND r.request=?2 AND r.requester='worker'
             AND r.catalog_key=?3 AND r.state='applied' AND r.approval='director'
             AND r.expires_at>unixepoch()
             AND NOT EXISTS(SELECT 1 FROM hangar_tool_revocations rev WHERE rev.request=r.request))",
        params![execution, activation, catalog_key], |row| row.get(0),
    )?;
    if !exact {
        return Err(
            "Contractor result requires its exact active Director-approved tool grant".into(),
        );
    }
    Ok(())
}

pub(super) fn require_confirmed_first(
    connection: &Connection,
    execution: i64,
    first: i64,
    digest: &[u8; 32],
) -> Result<()> {
    let exact: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM inference_requests r JOIN inference_completions c ON c.request=r.id
           WHERE r.execution=?1 AND r.id=?2 AND r.request_digest=?3)", params![execution, first, digest], |row| row.get(0),
    )?;
    if !exact {
        return Err("Contractor result has no exact confirmed first request".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::responses::{
        ManagedInferenceReview, OPENAI_RESPONSES_ENDPOINT,
        contractor_tool::ContractorChecksumReview,
    };
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

    #[test]
    fn requires_exact_recipient_catalog_confirmed_request_and_live_director_grant() -> Result<()> {
        let c = Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE director_contractor_runs(execution INTEGER,assignment INTEGER);
            CREATE TABLE director_contractor_reviews(assignment INTEGER,review_digest BLOB);
            CREATE TABLE director_contractor_oci(assignment INTEGER,catalog_review BLOB);
            CREATE TABLE director_contractor_oci_mounts(execution INTEGER,catalog_review BLOB);
            CREATE TABLE director_oci_approvals(review_sha256 BLOB,expires_at INTEGER);
            CREATE TABLE director_oci_revocations(review_sha256 BLOB);
            CREATE TABLE inference_bindings(execution INTEGER PRIMARY KEY,approval INTEGER);
            CREATE TABLE inference_approvals(id INTEGER PRIMARY KEY,manifest BLOB);
            CREATE TABLE inference_requests(id INTEGER PRIMARY KEY,execution INTEGER,request_digest BLOB);
            CREATE TABLE inference_completions(request INTEGER PRIMARY KEY);
            CREATE TABLE hangar_environment_requests(request BLOB PRIMARY KEY, execution INTEGER,assignment INTEGER,requester TEXT,catalog_key TEXT,state TEXT,approval TEXT,expires_at INTEGER);
            CREATE TABLE hangar_tool_revocations(request BLOB);
            INSERT INTO director_contractor_runs VALUES(7,108);
            INSERT INTO inference_bindings VALUES(7,8);")?;
        c.execute_batch(SCHEMA)?;
        let capsule = TaskCapsule::new(
            108,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "Synthetic",
        )?;
        let expires: i64 = c.query_row("SELECT unixepoch()+120", [], |row| row.get(0))?;
        let approve = |account: &str| -> Result<SubscriptionApproval> {
            Ok(SubscriptionApproval::new(
                &capsule,
                account,
                "reviewed-model",
                OPENAI_RESPONSES_ENDPOINT,
                2,
                8192,
            )?
            .with_managed_review(ManagedInferenceReview {
                director: [1; 16],
                assignment_review: [2; 32],
                package_manifest: [3; 32],
                policy: crate::conformance::POLICY,
                replace_output: false,
                component_check: None,
                archive: None,
                named_sources: Vec::new(),
                search_named_source: false,
            })
            .with_contractor_checksum(
                [4; 32],
                [5; 32],
                &capsule,
                ContractorChecksumReview {
                    probe: area51::contractor_tool_result::ProbeKind::Checksum,
                    catalog_review: [6; 32],
                    input_sha256: [7; 32],
                    input_revision: 1,
                    max_bytes: 64,
                    expires_at: expires,
                },
            )?)
        };
        let approval = approve("selected-account")?;
        c.execute(
            "INSERT INTO inference_approvals VALUES(8,?1)",
            [approval.review()?.as_bytes()],
        )?;
        c.execute(
            "INSERT INTO contractor_checksum_recipients VALUES(8,?1)",
            [[1u8; 16]],
        )?;
        c.execute(
            "INSERT INTO director_contractor_reviews VALUES(108,?1)",
            [[4u8; 32]],
        )?;
        c.execute(
            "INSERT INTO director_contractor_oci VALUES(108,?1)",
            [[6u8; 32]],
        )?;
        c.execute(
            "INSERT INTO director_contractor_oci_mounts VALUES(7,?1)",
            [[6u8; 32]],
        )?;
        c.execute(
            "INSERT INTO director_oci_approvals VALUES (?1,?2)",
            params![[6u8; 32], expires],
        )?;
        require_current(&c, 7, &approval)?;
        assert!(require_current(&c, 7, &approve("crossed-account")?).is_err());
        assert!(require_current(&c, 8, &approval).is_err());
        c.execute(
            "INSERT INTO inference_requests VALUES(20,7,?1)",
            [[9u8; 32]],
        )?;
        assert!(require_confirmed_first(&c, 7, 20, &[9; 32]).is_err());
        c.execute("INSERT INTO inference_completions VALUES(20)", [])?;
        assert!(require_confirmed_first(&c, 7, 20, &[8; 32]).is_err());
        require_confirmed_first(&c, 7, 20, &[9; 32])?;
        for (id, owner, expiry) in [
            (1u8, "director", expires),
            (2, "policy", expires),
            (3, "director", expires - 240),
        ] {
            c.execute("INSERT INTO hangar_environment_requests VALUES(?1,7,108,'worker','checksum.sha256','applied',?2,?3)",params![[id;16],owner,expiry])?;
        }
        require_activation(&c, 7, [1; 16], "checksum.sha256")?;
        assert!(require_activation(&c, 8, [1; 16], "checksum.sha256").is_err());
        assert!(require_activation(&c, 7, [2; 16], "checksum.sha256").is_err());
        assert!(require_activation(&c, 7, [3; 16], "checksum.sha256").is_err());
        assert!(require_activation(&c, 7, [1; 16], "inspect.byte-window").is_err());
        c.execute(
            "INSERT INTO inference_requests VALUES(21,7,?1)",
            [[5u8; 32]],
        )?;
        c.execute(
            "INSERT INTO contractor_checksum_result_disclosures VALUES(21,7,20,?1,?2)",
            params![[1u8; 16], [0u8; 32]],
        )?;
        require_dispatch(&c, 7, &approval)?;
        c.execute(
            "INSERT INTO contractor_checksum_recipient_revocations(approval) VALUES(8)",
            [],
        )?;
        assert!(require_dispatch(&c, 7, &approval).is_err());
        require_activation(&c, 7, [1; 16], "checksum.sha256")?;
        c.execute(
            "INSERT INTO hangar_tool_revocations VALUES(?1)",
            [[1u8; 16]],
        )?;
        assert!(require_dispatch(&c, 7, &approval).is_err());
        c.execute(
            "INSERT INTO director_oci_revocations VALUES(?1)",
            [[6u8; 32]],
        )?;
        assert!(require_current(&c, 7, &approval).is_err());
        Ok(())
    }
}
