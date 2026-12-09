//! Exact wire checks shared by a guest adapter and its trusted broker.
//!
//! A validated projection is not approval. The broker must also check the
//! current recipient, activation and one-use reservation before dispatch.

use std::io;

use serde_json::{Value, json};

use crate::{
    contractor_elf_fixture,
    hangar_environment::BundledTool,
    protocol::{
        CONTRACTOR_ENVIRONMENT_CALL, CONTRACTOR_ENVIRONMENT_INPUT, CONTRACTOR_ENVIRONMENT_TOOL,
        contractor_environment_receipt,
    },
};
use sha2::{Digest, Sha256};

/// Immutable synthetic tool cases. The Assignment pins the case before the
/// model reads its prompt. A tool call cannot switch input or result type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"),
    derive(serde::Deserialize, serde::Serialize),
    serde(rename_all = "snake_case")
)]
pub enum ProbeKind {
    #[default]
    Checksum,
    ElfHeader,
}

impl ProbeKind {
    pub fn from_brief(brief: &str) -> Self {
        if brief == contractor_elf_fixture::BRIEF {
            Self::ElfHeader
        } else {
            Self::Checksum
        }
    }
    pub const fn tool(self) -> BundledTool {
        match self {
            Self::Checksum => BundledTool::Sha256,
            Self::ElfHeader => BundledTool::ByteWindow,
        }
    }
    pub fn input_sha256(self) -> [u8; 32] {
        let input: &[u8] = match self {
            Self::Checksum => CONTRACTOR_ENVIRONMENT_INPUT,
            Self::ElfHeader => contractor_elf_fixture::INPUT,
        };
        Sha256::digest(input).into()
    }
    pub const fn limit(self) -> usize {
        match self {
            Self::Checksum => 64,
            Self::ElfHeader => contractor_elf_fixture::PROJECTION_LIMIT,
        }
    }
    pub fn envelope(self, call: &str) -> io::Result<CodexToolResult<'_>> {
        match self {
            Self::Checksum => CodexToolResult::new(call, self.input_sha256(), self.limit()),
            Self::ElfHeader => {
                CodexToolResult::elf_header(call, contractor_elf_fixture::EXPECTED, self.limit())
            }
        }
    }
    pub fn normalize_guest_result(self, request: &Value) -> io::Result<Value> {
        self.envelope(CONTRACTOR_ENVIRONMENT_CALL)?
            .normalize_app_server_output(request)
    }
}

pub struct CodexToolResult<'a> {
    call_id: &'a str,
    receipt: String,
}

// Existing callers and signed-out fixtures retain the checksum constructor.
pub type CodexChecksumResult<'a> = CodexToolResult<'a>;

impl<'a> CodexToolResult<'a> {
    pub fn new(
        call_id: &'a str,
        checksum: [u8; 32],
        max_projection_bytes: usize,
    ) -> io::Result<Self> {
        if max_projection_bytes < 64 {
            return Err(invalid());
        }
        Self::bind(call_id, contractor_environment_receipt(&checksum))
    }

    /// The expected projection was independently chosen by the synthetic
    /// qualification. This validates text, not authority or provenance.
    pub fn elf_header(call_id: &'a str, projection: &str, ceiling: usize) -> io::Result<Self> {
        if projection != crate::contractor_elf_fixture::EXPECTED
            || projection.len() > ceiling
            || ceiling > crate::contractor_elf_fixture::PROJECTION_LIMIT
        {
            return Err(invalid());
        }
        Self::bind(call_id, projection.to_owned())
    }

    fn bind(call_id: &'a str, receipt: String) -> io::Result<Self> {
        if !(1..=128).contains(&call_id.len())
            || !call_id.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(invalid());
        }
        Ok(Self { call_id, receipt })
    }

    /// Verify the exact output item for this single-result continuation. Other
    /// context and tool definitions require their own checks at the recipient.
    pub fn require_output<'v>(&self, request: &'v Value) -> io::Result<&'v Value> {
        let output = Self::unique_output(request)?;
        self.require_item(output)?;
        Ok(output)
    }

    /// Strip the pinned app-server's optional item metadata. It is not part
    /// of the projection and no values from it may reach the host receiver.
    pub fn normalize_app_server_output(&self, request: &Value) -> io::Result<Value> {
        let output = Self::unique_output(request)?;
        let object = output.as_object().ok_or_else(invalid)?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "type"
                    | "call_id"
                    | "output"
                    | "id"
                    | "name"
                    | "namespace"
                    | "internal_chat_message_metadata_passthrough"
            )
        }) || !output["namespace"].is_null()
            || !(output["name"].is_null() || output["name"] == CONTRACTOR_ENVIRONMENT_TOOL)
            || !(output["id"].is_null()
                || output["id"].as_str().is_some_and(|id| {
                    (1..=128).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_graphic())
                }))
            || !(output["internal_chat_message_metadata_passthrough"].is_null()
                || output["internal_chat_message_metadata_passthrough"].is_object())
        {
            return Err(invalid());
        }
        let normalized =
            json!({"type":output["type"],"call_id":output["call_id"],"output":output["output"]});
        self.require_item(&normalized)?;
        Ok(normalized)
    }

    fn unique_output(request: &Value) -> io::Result<&Value> {
        let items = request["input"].as_array().ok_or_else(invalid)?;
        let mut outputs = items
            .iter()
            .filter(|item| item["type"] == "function_call_output");
        let output = outputs.next().ok_or_else(invalid)?;
        if outputs.next().is_some() {
            return Err(invalid());
        }
        Ok(output)
    }

    pub fn require_item(&self, output: &Value) -> io::Result<()> {
        let receipt = self.receipt.as_str();
        let object = output.as_object().ok_or_else(invalid)?;
        if output["type"] != "function_call_output"
            || object
                .keys()
                .any(|key| !matches!(key.as_str(), "type" | "call_id" | "output"))
            || output["call_id"] != self.call_id
            || (output["output"] != receipt
                && output["output"] != json!([{"type":"input_text","text":receipt}]))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Codex continuation lacks the exact bounded tool result",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_result_rejects_crossed_replayed_or_enriched_output() -> io::Result<()> {
        let digest = [4; 32];
        let projected = CodexChecksumResult::new("call-1", digest, 64)?;
        assert!(CodexChecksumResult::new("call-1", digest, 63).is_err());
        assert!(CodexChecksumResult::new("call\n1", digest, 64).is_err());
        let exact = json!({"type":"function_call_output","call_id":"call-1",
            "output":contractor_environment_receipt(&digest)});
        projected.require_output(&json!({"input":[exact.clone()]}))?;
        let mut tagged = exact.clone();
        tagged["id"] = "fco_1".into();
        tagged["name"] = CONTRACTOR_ENVIRONMENT_TOOL.into();
        tagged["internal_chat_message_metadata_passthrough"] = json!({"create_time":42});
        assert_eq!(
            projected.normalize_app_server_output(&json!({"input":[tagged.clone()]}))?,
            exact
        );
        assert!(projected.require_item(&tagged).is_err());
        tagged["namespace"] = "another".into();
        assert!(
            projected
                .normalize_app_server_output(&json!({"input":[tagged]}))
                .is_err()
        );
        let mut structured = exact.clone();
        structured["output"] = json!([{"type":"input_text","text":exact["output"]}]);
        projected.require_item(&structured)?;
        structured["output"][0]["annotation"] = "synthetic-canary".into();
        assert!(projected.require_item(&structured).is_err());
        let mut altered = exact.clone();
        altered["call_id"] = "call-2".into();
        assert!(
            projected
                .require_output(&json!({"input":[altered]}))
                .is_err()
        );
        assert!(
            projected
                .require_output(&json!({"input":[exact.clone(),exact.clone()]}))
                .is_err()
        );
        let mut extra = exact;
        extra["unreviewed"] = "synthetic-canary".into();
        assert!(projected.require_output(&json!({"input":[extra]})).is_err());
        Ok(())
    }

    #[test]
    fn elf_header_continuation_cannot_add_bytes_or_fields() -> io::Result<()> {
        use crate::contractor_elf_fixture::{EXPECTED, PROJECTION_LIMIT};
        let envelope = CodexToolResult::elf_header("static-call-1", EXPECTED, PROJECTION_LIMIT)?;
        let output =
            |text| json!({"type":"function_call_output","call_id":"static-call-1","output":text});
        envelope.require_item(&output(EXPECTED))?;
        assert!(
            CodexToolResult::elf_header("static-call-1", EXPECTED, EXPECTED.len() - 1).is_err()
        );
        let enriched = format!("{EXPECTED}\nnever disclose payload");
        assert!(envelope.require_item(&output(&enriched)).is_err());
        assert!(CodexToolResult::elf_header("static-call-1", &enriched, PROJECTION_LIMIT).is_err());
        Ok(())
    }
}
