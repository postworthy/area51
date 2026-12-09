//! Authenticated Contractor adapter for the shared Hangar activation ledger.

use std::time::{Duration, Instant};

use area51::{
    contractor_tool_result::{CodexChecksumResult, ProbeKind},
    hangar_environment::{Requester, Scope},
    protocol::{self as p, *},
};
use sha2::{Digest, Sha256};

use crate::{
    Result, director::VerifiedStateLease, ledger::Ledger, oci_catalog,
    responses::ContractorResponses,
};

use super::super::{contractor_environment, repository_environment::ToolActivation};
use super::{CONTRACTOR_SOURCE, CodexWire, ContractorReply, Launch, contractor_submission};

enum Held<'a> {
    Checksum(contractor_environment::HeldChecksum<'a>),
    Elf(contractor_environment::HeldElfProjection<'a>),
}

impl Launch<'_> {
    pub(super) fn relay_checksum(
        &self,
        ledger: &Ledger,
        execution: i64,
        wire: &mut CodexWire<'_>,
        delivery: &ContractorResponses,
        catalog: [u8; 32],
    ) -> Result<String> {
        let policy = delivery
            .approval
            .contractor_checksum()
            .ok_or("missing Contractor checksum disclosure approval")?;
        let mut journal = Ledger::open_for_launch(self.state)
            .map_err(|error| format!("could not open Codex tool inference ledger: {error}"))?
            .bind_inference(execution, delivery.approval.clone())
            .map_err(|error| format!("could not bind Codex tool inference recipient: {error}"))?;
        let stream = wire.environment_channel();
        let turn = delivery.checksum_first(self.state, execution, &mut journal, stream)?;
        let requested = contractor_environment::read_request_for(stream, policy.probe)?;
        if requested != turn.call.request {
            return Err("Contractor tool request differs from the exact model call".into());
        }
        let authority = VerifiedStateLease::acquire(self.state, false)?;
        ledger.require_contractor_oci(self.capsule.assignment(), self.review, catalog)?;
        ledger.require_contractor_oci_mount(execution, catalog)?;
        let image = oci_catalog::authorize(&authority, self.scope, catalog)?;
        let binding = ToolActivation {
            scope: Scope {
                director: self.director,
                assignment: self.capsule.assignment(),
                execution: execution.try_into()?,
                requester: Requester::Worker,
            },
            policy: *self.review,
            expires_at: Some(policy.expires_at),
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        let held = match policy.probe {
            ProbeKind::Checksum => Held::Checksum(contractor_environment::activate_with_director(
                stream, authority, &image, binding, &requested, deadline,
            )?),
            ProbeKind::ElfHeader => {
                stream.set_read_timeout(Some(Duration::from_secs(6)))?;
                Held::Elf(contractor_environment::activate_elf_with_director(
                    stream, authority, &image, binding, &requested, deadline,
                )?)
            }
        };
        let result = match &held {
            Held::Checksum(value) => value.identity(),
            Held::Elf(value) => value.identity(),
        };
        let expected = policy.expected_result_commitment();
        delivery.checksum_continue(
            self.state,
            execution,
            &mut journal,
            stream,
            &turn,
            result,
            |stream| {
                let authority = VerifiedStateLease::acquire(self.state, false)?;
                match held {
                    Held::Checksum(value) => {
                        value.release(&authority, stream, expected)?;
                    }
                    Held::Elf(value) => {
                        value.release(&authority, stream)?;
                    }
                }
                drop(authority);
                stream.set_read_timeout(Some(Duration::from_secs(25)))?;
                expect_continuation(stream)?;
                let output = serde_json::from_slice(&p::read_bounded_bytes(stream)?)?;
                policy
                    .probe
                    .envelope(CONTRACTOR_ENVIRONMENT_CALL)?
                    .require_item(&output)?;
                Ok(())
            },
            |artifact| {
                let actual = contractor_submission(artifact, self.capsule)?
                    .ok_or("missing exact Contractor checksum artifact")?;
                let expected = match policy.probe {
                    ProbeKind::Checksum => format!(
                        "pub const REVIEWED_SHA256: &str = \"{}\";\n",
                        crate::package_release::digest_hex(&expected)
                    ),
                    ProbeKind::ElfHeader => area51::contractor_elf_fixture::ARTIFACT.to_owned(),
                };
                let consistent = actual == expected.as_bytes()
                    || (policy.probe == ProbeKind::ElfHeader
                        && actual.strip_suffix(b"\n") == Some(expected.as_bytes()));
                if !consistent {
                    return Err(
                        "Contractor artifact differs from independently expected tool output"
                            .into(),
                    );
                }
                Ok(())
            },
        )
    }

    pub(super) fn relay_environment(
        &self,
        ledger: &Ledger,
        execution: i64,
        wire: &mut CodexWire<'_>,
        request: &[u8],
        catalog: [u8; 32],
    ) -> Result<()> {
        wire.relay_fixture(ContractorReply::EnvironmentRequest, false, request, || {
            Ok(())
        })?;
        let stream = wire.environment_channel();
        let requested = contractor_environment::read_request(stream)?;
        let authority = VerifiedStateLease::acquire(self.state, false)?;
        ledger.require_contractor_oci(self.capsule.assignment(), self.review, catalog)?;
        ledger.require_contractor_oci_mount(execution, catalog)?;
        let image = oci_catalog::authorize(&authority, self.scope, catalog)?;
        let binding = ToolActivation {
            scope: Scope {
                assignment: self.capsule.assignment(),
                director: self.director,
                execution: execution.try_into()?,
                requester: Requester::Worker,
            },
            policy: *self.review,
            expires_at: None,
        };
        let result =
            contractor_environment::activate(stream, &authority, &image, binding, &requested)?;
        ledger.require_contractor_oci_mount(execution, catalog)?;
        let tool = result.release_to_fixture(&authority, stream)?;
        drop(authority);
        stream.set_read_timeout(Some(Duration::from_secs(25)))?;
        expect_continuation(stream)?;
        let output = serde_json::from_slice(&p::read_bounded_bytes(stream)?)?;
        CodexChecksumResult::new(
            CONTRACTOR_ENVIRONMENT_CALL,
            Sha256::digest(CONTRACTOR_ENVIRONMENT_INPUT).into(),
            64,
        )?
        .require_item(&output)?;
        let gate = tool.authorize_use(self.state)?;
        ledger.require_contractor_oci_mount(execution, catalog)?;
        drop(gate);
        println!(
            "Execution {execution} used the reviewed OCI checksum tool in its active Codex turn."
        );
        wire.relay_fixture(
            ContractorReply::Artifact(
                serde_json::json!({
                    "file": self.capsule.grant().file.filename(),
                    "revision": self.capsule.grant().revision,
                    "contents": CONTRACTOR_SOURCE,
                })
                .to_string(),
            ),
            false,
            request,
            || Ok(()),
        )
    }
}

fn expect_continuation(stream: &mut std::os::unix::net::UnixStream) -> Result<()> {
    match p::read::<1>(stream)?[0] {
        CONTRACTOR_ENVIRONMENT_CONTINUE => Ok(()),
        CONTRACTOR_FAILED => {
            let reason = p::read_bounded_bytes(stream)?;
            let detail =
                if reason.starts_with(b"Codex continuation lacks the exact bounded tool result") {
                    "Codex rejected the exact continuation output"
                } else if reason.starts_with(b"Codex did not advertise the exact reviewed tool") {
                    "Codex omitted the reviewed tool declaration"
                } else {
                    "Codex failed before its bounded continuation"
                };
            Err(detail.into())
        }
        _ => Err("unexpected broker opcode before Contractor continuation".into()),
    }
}
