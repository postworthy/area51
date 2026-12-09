//! Build Codex tool turns on the trusted host. Never forward an arbitrary
//! app-server request or a provider-supplied output item as continuation input.

use std::io;

use area51::{
    contractor_elf_fixture,
    contractor_tool_result::{CodexChecksumResult, ProbeKind},
    hangar_environment::Request,
    protocol::{CONTRACTOR_ENVIRONMENT_TOOL, contractor_environment_receipt},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{MAX_SUBSCRIPTION_REQUEST_BYTES, invalid};
use crate::package_release::digest_hex;

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContractorChecksumReview {
    #[serde(default)]
    pub(crate) probe: ProbeKind,
    pub(crate) catalog_review: [u8; 32],
    pub(crate) input_sha256: [u8; 32],
    pub(crate) input_revision: u32,
    pub(crate) max_bytes: usize,
    pub(crate) expires_at: i64,
}

impl ContractorChecksumReview {
    pub(super) fn initial_request(&self, trusted_base: &[u8]) -> io::Result<Vec<u8>> {
        if self.input_revision == 0 || self.max_bytes != self.probe.limit() || self.expires_at <= 0
        {
            return Err(invalid(
                "invalid exact Contractor checksum disclosure review",
            ));
        }
        let mut request: Value = serde_json::from_slice(trusted_base)?;
        let description = match self.probe {
            ProbeKind::Checksum => {
                "Request the reviewed Hangar checksum tool for the staged input. Supply a task reason."
            }
            ProbeKind::ElfHeader => {
                "Request static inspection of the reviewed ELF header. Supply a task reason."
            }
        };
        request["tools"] = json!([{
            "type":"function", "name":CONTRACTOR_ENVIRONMENT_TOOL,
            "description":description,
            "strict":true,
            "parameters":{"type":"object", "additionalProperties":false,
                "required":["catalog_key","reason"], "properties":{
                    "catalog_key":{"type":"string","enum":[self.probe.tool().key()]},
                    "reason":{"type":"string","minLength":1,"maxLength":area51::hangar_environment::MAX_REASON_BYTES}
                }}
        }]);
        request["tool_choice"] = "required".into();
        request["parallel_tool_calls"] = false.into();
        encode(&request)
    }

    pub(crate) fn continuation(
        &self,
        trusted_initial: &[u8],
        call: &CodexChecksumCall,
        verified_digest: [u8; 32],
        now: i64,
    ) -> io::Result<Vec<u8>> {
        if now >= self.expires_at
            || verified_digest != self.expected_result_commitment()
            || call.request.catalog_key() != self.probe.tool().key()
        {
            return Err(invalid(
                "Contractor checksum result expired or differs from the reviewed input",
            ));
        }
        let mut request: Value = serde_json::from_slice(trusted_initial)?;
        let items = request["input"]
            .as_array_mut()
            .ok_or_else(|| invalid("missing approved input"))?;
        if items.len() != 1 || items[0]["role"] != "user" {
            return Err(invalid(
                "Contractor continuation must start from the approved initial context",
            ));
        }
        items.push(call.item());
        let message = match self.probe {
            ProbeKind::Checksum => contractor_environment_receipt(&verified_digest),
            ProbeKind::ElfHeader => contractor_elf_fixture::EXPECTED.to_owned(),
        };
        items.push(json!({"type":"function_call_output", "call_id":call.id, "output":message}));
        match self.probe {
            ProbeKind::Checksum => {
                CodexChecksumResult::new(&call.id, verified_digest, self.max_bytes)?
            }
            ProbeKind::ElfHeader => {
                CodexChecksumResult::elf_header(&call.id, &message, self.max_bytes)?
            }
        }
        .require_output(&request)?;
        request["tool_choice"] = "none".into();
        encode(&request)
    }

    pub(super) fn review_line(&self) -> String {
        if self.probe == ProbeKind::ElfHeader {
            return format!(
                "Separate Contractor static result review v1 | catalog SHA-256 {} | input revision {} SHA-256 {} | max {} UTF-8 bytes | one result | expires {}\nExpected projection: {}\nTool execution still requires separate Director approval.\n",
                digest_hex(&self.catalog_review),
                self.input_revision,
                digest_hex(&self.input_sha256),
                self.max_bytes,
                self.expires_at,
                contractor_elf_fixture::EXPECTED
            );
        }
        format!(
            "Separate Contractor checksum result review v1 | catalog SHA-256 {} | input revision {} SHA-256 {} | 64 hex bytes | one result | expires {}\nTool execution still requires separate Director approval.\n",
            digest_hex(&self.catalog_review),
            self.input_revision,
            digest_hex(&self.input_sha256),
            self.expires_at
        )
    }

    pub(crate) fn expected_result_commitment(&self) -> [u8; 32] {
        match self.probe {
            ProbeKind::Checksum => self.input_sha256,
            ProbeKind::ElfHeader => {
                Sha256::digest(contractor_elf_fixture::EXPECTED.as_bytes()).into()
            }
        }
    }

    pub(crate) fn projection_digest(&self, verified_result: [u8; 32]) -> [u8; 32] {
        match self.probe {
            ProbeKind::Checksum => Sha256::digest(digest_hex(&verified_result).as_bytes()).into(),
            ProbeKind::ElfHeader => verified_result,
        }
    }
}

pub(crate) struct CodexChecksumCall {
    pub(super) id: String,
    pub(crate) request: Request,
}

impl CodexChecksumCall {
    pub(super) fn from_completed(terminal: &Value, probe: ProbeKind) -> io::Result<Self> {
        if terminal["status"] != "completed" {
            return Err(invalid("Contractor tool turn did not complete"));
        }
        let items = terminal["output"]
            .as_array()
            .ok_or_else(|| invalid("missing Contractor tool call"))?;
        let mut calls = items.iter().filter(|item| item["type"] != "reasoning");
        let call = calls
            .next()
            .ok_or_else(|| invalid("missing Contractor tool call"))?;
        if calls.next().is_some()
            || call["type"] != "function_call"
            || call["name"] != CONTRACTOR_ENVIRONMENT_TOOL
            || !call["namespace"].is_null()
        {
            return Err(invalid("unapproved Contractor tool call"));
        }
        let id = call["call_id"]
            .as_str()
            .ok_or_else(|| invalid("missing Contractor tool call ID"))?;
        CodexChecksumResult::new(id, [0; 32], 64)?;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Arguments {
            catalog_key: String,
            reason: String,
        }
        let arguments: Arguments = serde_json::from_str(
            call["arguments"]
                .as_str()
                .filter(|text| text.len() <= 4096)
                .ok_or_else(|| invalid("missing or oversized Contractor tool arguments"))?,
        )?;
        let request = Request::new(&arguments.catalog_key, &arguments.reason)?;
        if request.catalog_key() != probe.tool().key() {
            return Err(invalid("Contractor tool is outside the exact review"));
        }
        Ok(Self {
            id: id.to_owned(),
            request,
        })
    }

    fn item(&self) -> Value {
        json!({"type":"function_call", "call_id":self.id, "name":CONTRACTOR_ENVIRONMENT_TOOL,
            "arguments":json!({"catalog_key":self.request.catalog_key(), "reason":self.request.reason()}).to_string()})
    }

    pub(super) fn guest_events(&self, input: u64, output: u64) -> [Value; 4] {
        let mut call = self.item();
        // This call ID belongs to the isolated app-server adapter. The host
        // keeps the original provider call ID for the outbound continuation.
        call["call_id"] = area51::protocol::CONTRACTOR_ENVIRONMENT_CALL.into();
        call["id"] = "fc_area51_checksum".into();
        let mut added = call.clone();
        added["arguments"] = "".into();
        added["status"] = "in_progress".into();
        call["status"] = "completed".into();
        [
            json!({"type":"response.created","response":{"id":"resp_area51_checksum"}}),
            json!({"type":"response.output_item.added","output_index":0,"item":added}),
            json!({"type":"response.output_item.done","output_index":0,"item":call}),
            json!({"type":"response.completed","response":{"id":"resp_area51_checksum","status":"completed",
                "output":[call],"usage":{"input_tokens":input,"output_tokens":output,"total_tokens":input.saturating_add(output)}}}),
        ]
    }
}

fn encode(value: &Value) -> io::Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_SUBSCRIPTION_REQUEST_BYTES {
        return Err(invalid("Contractor request exceeds its byte bound"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_only_the_reviewed_initial_body_and_bounded_continuation() -> io::Result<()> {
        let policy = ContractorChecksumReview {
            probe: ProbeKind::Checksum,
            catalog_review: [1; 32],
            input_sha256: [2; 32],
            input_revision: 1,
            max_bytes: 64,
            expires_at: 100,
        };
        let raw = br#"{"model":"reviewed-model","stream":true,"store":false,"input":[{"role":"user","content":"Approved brief"}]}"#;
        let initial = policy.initial_request(raw)?;
        let initial_json: Value = serde_json::from_slice(&initial)?;
        assert_eq!(initial_json["tool_choice"], "required");
        assert_eq!(initial_json["tools"].as_array().unwrap().len(), 1);
        assert!(!String::from_utf8_lossy(&initial).contains(&digest_hex(&policy.input_sha256)));
        let item = json!({"type":"function_call","name":CONTRACTOR_ENVIRONMENT_TOOL,"call_id":"call-dynamic-1",
            "arguments":r#"{"catalog_key":"checksum.sha256","reason":"Check the approved fixture"}"#,
            "provider_extra":"discarded-canary"});
        let call = CodexChecksumCall::from_completed(
            &json!({"status":"completed", "output":[
                {"type":"reasoning","opaque":"private-reasoning-canary"}, item.clone()
            ]}),
            ProbeKind::Checksum,
        )?;
        let next = policy.continuation(&initial, &call, policy.input_sha256, 99)?;
        let wire = String::from_utf8_lossy(&next);
        assert!(!wire.contains("discarded-canary") && !wire.contains("private-reasoning-canary"));
        let request: Value = serde_json::from_slice(&next)?;
        assert_eq!(request["model"], initial_json["model"]);
        assert_eq!(request["store"], false);
        assert_eq!(request["tool_choice"], "none");
        assert_eq!(request["input"][0], initial_json["input"][0]);
        assert_eq!(request["input"][2]["call_id"], "call-dynamic-1");
        assert!(policy.continuation(&initial, &call, [7; 32], 99).is_err());
        assert!(
            policy
                .continuation(&initial, &call, policy.input_sha256, 100)
                .is_err()
        );
        assert!(
            policy
                .continuation(&next, &call, policy.input_sha256, 99)
                .is_err()
        );
        assert!(
            CodexChecksumCall::from_completed(
                &json!({"status":"completed","output":[item.clone(),item.clone()]}),
                ProbeKind::Checksum,
            )
            .is_err()
        );
        let mut forged = item;
        forged["arguments"] =
            r#"{"catalog_key":"checksum.sha256","reason":"Check","path":"unreviewed"}"#.into();
        assert!(
            CodexChecksumCall::from_completed(
                &json!({"status":"completed","output":[forged]}),
                ProbeKind::Checksum
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn static_review_binds_the_separate_header_tool_and_exact_projection() -> io::Result<()> {
        let probe = ProbeKind::ElfHeader;
        let review = ContractorChecksumReview {
            probe,
            catalog_review: [1; 32],
            input_sha256: probe.input_sha256(),
            input_revision: 1,
            max_bytes: probe.limit(),
            expires_at: 100,
        };
        let first = review.initial_request(br#"{"model":"fixture","store":false,"input":[{"role":"user","content":"Approved header task"}]}"#)?;
        let wire: Value = serde_json::from_slice(&first)?;
        assert_eq!(
            wire["tools"][0]["parameters"]["properties"]["catalog_key"]["enum"],
            json!(["inspect.byte-window"])
        );
        assert!(!String::from_utf8_lossy(&first).contains("AArch64"));
        let completed = json!({"status":"completed","output":[{"type":"function_call","name":CONTRACTOR_ENVIRONMENT_TOOL,"call_id":"call-elf","arguments":"{\"catalog_key\":\"inspect.byte-window\",\"reason\":\"Classify the approved header\"}"}]});
        assert!(CodexChecksumCall::from_completed(&completed, ProbeKind::Checksum).is_err());
        let call = CodexChecksumCall::from_completed(&completed, probe)?;
        assert!(
            review
                .continuation(&first, &call, review.input_sha256, 99)
                .is_err()
        );
        let next: Value = serde_json::from_slice(&review.continuation(
            &first,
            &call,
            review.expected_result_commitment(),
            99,
        )?)?;
        assert_eq!(next["input"][2]["output"], contractor_elf_fixture::EXPECTED);
        assert!(!next.to_string().contains("never disclose"));
        Ok(())
    }
}
