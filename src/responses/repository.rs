//! Exact repository tool context and receipts for the host Responses transport.

use std::{
    io::{self, BufRead, Read},
    path::Path,
};

use area51::{
    agent::ModelEvent,
    hangar_environment::BundledTool,
    repository_capsule::{MAX_MODEL_PAGE_BYTES, RepositoryCapsule, RepositoryPath},
    repository_native::{PreparedPatchReceipt, patch_offer_digest},
    repository_patch::{FilePatch, MAX_PATCH_HUNKS, PatchHunk},
    source_bundle::{self, SourceEntry},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    MAX_SUBSCRIPTION_REQUEST_BYTES, PreparedTurn, ResponsesProvider, SubscriptionCredential,
    SubscriptionRoute, WORKSPACE_NAMESPACE, invalid, valid_model_slug,
};
use crate::{
    budget_policy::{
        BudgetPolicy, MAX_EXTENSION_TOKENS, MAX_JUSTIFICATION_BYTES, valid_justification,
    },
    ledger::{BudgetDecision, InferenceJournal},
    package_release::digest_hex,
};

const MODEL_INPUT_FILE_BYTES: usize = 16 * 1024;
const MODEL_INPUT_BUNDLE_BYTES: usize = 32 * 1024;

pub(super) fn request_byte_limit(capsule: &RepositoryCapsule) -> usize {
    if let Some(patch) = capsule.patch_grant() {
        return 320 * 1024 + patch.max_edit_bytes() * 8;
    }
    let replacement = replacement_request_byte_limit(capsule.output().max_bytes());
    if capsule.model_disclosure_bytes().is_some() {
        // Allow encoding overhead for the one previous page, including nested
        // JSON escaping. This does not increase the authorized source bytes.
        replacement.max(96 * 1024)
    } else {
        replacement
    }
}

fn replacement_request_byte_limit(output_bytes: usize) -> usize {
    if output_bytes == area51::repository_capsule::LEGACY_OUTPUT_BYTES {
        MAX_SUBSCRIPTION_REQUEST_BYTES
    } else {
        // Context, schema and JSON escaping for the preceding tool call.
        320 * 1024 + output_bytes * 8
    }
}

pub(super) const MAX_LINE_BYTES: usize = 512 * 1024;
pub(super) const MAX_EVENT_BYTES: usize = 512 * 1024;
pub(super) const MAX_STREAM_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) struct RepositoryStreamLimits {
    pub(super) line: usize,
    pub(super) event: usize,
    pub(super) stream: usize,
}

impl RepositoryStreamLimits {
    pub(super) const LEGACY: Self = Self {
        line: MAX_LINE_BYTES,
        event: MAX_EVENT_BYTES,
        stream: MAX_STREAM_BYTES,
    };

    pub(super) fn for_capsule(capsule: &RepositoryCapsule) -> Self {
        if capsule.patch_grant().is_none() {
            return Self::LEGACY;
        }
        // A terminal event can carry nested JSON for the whole offer. The
        // stream may also carry argument deltas and a completed item copy.
        // This does not widen the separately enforced decoded edit ceiling.
        let event = request_byte_limit(capsule).max(MAX_EVENT_BYTES);
        Self {
            line: event,
            event,
            stream: MAX_STREAM_BYTES + event * 3,
        }
    }
}

#[derive(Default)]
struct StreamObservation {
    bytes: usize,
    events: usize,
    longest_line: usize,
}

impl StreamObservation {
    fn error(&self, kind: io::ErrorKind, reason: &'static str) -> io::Error {
        io::Error::new(
            kind,
            format!(
                "Repository Responses {reason} ({} bytes observed, {} complete events, longest observed line {} bytes)",
                self.bytes, self.events, self.longest_line,
            ),
        )
    }

    fn invalid(&self, reason: &'static str) -> io::Error {
        self.error(io::ErrorKind::InvalidData, reason)
    }
}

#[derive(Deserialize)]
struct EventType {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct TextDelta {
    delta: String,
}

#[derive(Deserialize)]
struct CompletedEvent {
    response: CompletedResponse,
}

#[derive(Deserialize)]
struct CompletedResponse {
    status: String,
    output: Vec<CompletionItem>,
    usage: CompletionUsage,
}

#[derive(Deserialize)]
struct CompletionItem {
    #[serde(rename = "type")]
    kind: String,
    namespace: Option<String>,
    call_id: Option<String>,
    name: Option<String>,
    arguments: Option<String>,
}

#[derive(Deserialize)]
struct CompletionUsage {
    input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
}

/// Consume at most one sentinel byte beyond the remaining aggregate or line
/// allowance so an exact EOF can be distinguished from exhausted framing.
pub(super) fn read_repository_response(
    reader: &mut impl BufRead,
    require_event_framing: bool,
    limits: RepositoryStreamLimits,
    emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
) -> io::Result<Value> {
    let mut observed = StreamObservation::default();
    let mut line = Vec::new();
    let mut data = Vec::new();
    loop {
        line.clear();
        let remaining = limits.stream - observed.bytes;
        let read = reader
            .take((remaining.min(limits.line) + 1) as u64)
            .read_until(b'\n', &mut line);
        observed.bytes += line.len();
        observed.longest_line = observed.longest_line.max(line.len());
        let read = read.map_err(|error| observed.error(error.kind(), "stream read failed"))?;
        if read > remaining {
            return Err(observed.invalid("aggregate stream limit exceeded"));
        }
        if read > limits.line {
            return Err(observed.invalid("event line limit exceeded"));
        }
        if read == 0 {
            return Err(observed.invalid("stream ended before completion"));
        }
        if !line.ends_with(b"\n") {
            return Err(observed.invalid("stream ended inside an event line"));
        }
        let line = std::str::from_utf8(&line)
            .map_err(|_| observed.invalid("event line is not UTF-8"))?
            .trim_end_matches(['\r', '\n']);
        if require_event_framing
            && !line.is_empty()
            && ![":", "data:", "event:", "id:", "retry:"]
                .iter()
                .any(|field| line.starts_with(field))
        {
            return Err(observed.invalid("event framing is invalid"));
        }
        if let Some(value) = line.strip_prefix("data:") {
            let value = value.strip_prefix(' ').unwrap_or(value);
            if data.len() + value.len() + 1 > limits.event {
                return Err(observed.invalid("assembled event limit exceeded"));
            }
            data.extend_from_slice(value.as_bytes());
            data.push(b'\n');
        } else if line.is_empty() && !data.is_empty() {
            let result = project_repository_event(&data, &mut observed, emit)?;
            data.clear();
            if let Some(terminal) = result {
                return Ok(terminal);
            }
        }
    }
}

fn project_repository_event(
    data: &[u8],
    observed: &mut StreamObservation,
    emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
) -> io::Result<Option<Value>> {
    let event: EventType =
        serde_json::from_slice(data).map_err(|_| observed.invalid("event JSON is invalid"))?;
    observed.events += 1;
    match event.kind.as_str() {
        "response.output_text.delta" => {
            let delta: TextDelta = serde_json::from_slice(data)
                .map_err(|_| observed.invalid("text delta is invalid"))?;
            if delta.delta.len() > area51::repository_capsule::MAX_REPOSITORY_OUTPUT_BYTES {
                return Err(observed.invalid("text delta limit exceeded"));
            }
            emit(ModelEvent::Text(&delta.delta))?;
        }
        "response.completed" => {
            let completed: CompletedEvent = serde_json::from_slice(data)
                .map_err(|_| observed.invalid("completion event is invalid"))?;
            let response = completed.response;
            if response.status != "completed" {
                return Err(observed.invalid("completion status is invalid"));
            }
            let output: Vec<_> = response.output.into_iter().map(|item| {
                if item.kind == "function_call" {
                    json!({"type": item.kind, "namespace": item.namespace, "call_id": item.call_id,
                        "name": item.name, "arguments": item.arguments})
                } else {
                    json!({"type": item.kind})
                }
            }).collect();
            return Ok(Some(json!({
                "status": response.status,
                "output": output,
                "usage": {
                    "input_tokens": response.usage.input_tokens,
                    "output_tokens": response.usage.output_tokens,
                    "total_tokens": response.usage.total_tokens,
                },
            })));
        }
        "error" | "response.failed" | "response.incomplete" => {
            return Err(observed.invalid("provider did not complete the turn"));
        }
        _ => {}
    }
    Ok(None)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RepositoryAction {
    Read {
        path: RepositoryPath,
        revision: u32,
    },
    ReadRange {
        path: RepositoryPath,
        revision: u32,
        offset: usize,
        length: usize,
    },
    Replace {
        path: RepositoryPath,
        revision: u32,
        base_sha256: [u8; 32],
        contents: Vec<u8>,
    },
    PreparePatch(PatchOffer),
    RequestBudget {
        total_tokens: u64,
        justification: String,
    },
    RequestEnvironment(area51::hangar_environment::Request),
    RequestCatalogReview(area51::hangar_environment::Request),
    StageEnvironment {
        note: String,
        no_work: bool,
    },
    ApplyEnvironment {
        seal: [u8; 32],
    },
    ChecksumWithTool {
        path: RepositoryPath,
        revision: u32,
    },
    ChecksumOpaque,
    ObserveOpaque,
    AnalyzeOpaqueElf,
    CompileWithTool {
        path: RepositoryPath,
        revision: u32,
    },
    Complete,
}

pub(crate) enum RepositoryToolResult<'a> {
    Read(&'a [u8]),
    Replaced,
    PatchPrepared(PreparedPatchReceipt),
    Denied,
    ToolActivated,
    CatalogReviewRecorded,
    ToolChecksum([u8; 32]),
    OpaqueChecksum([u8; 32]),
    OpaqueObservation(Vec<u8>),
    OpaqueElfAnalysis(Vec<u8>),
    ToolObject { digest: [u8; 32], bytes: usize },
    Budget(BudgetDecision),
    CutoverStaged([u8; 32]),
    CutoverNeedsRestage,
    CutoverTriggered,
}

struct Call {
    wire: Value,
    action: RepositoryAction,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PatchOffer(Vec<PatchFile>);

#[derive(Clone, Debug, Eq, PartialEq)]
struct PatchFile {
    path: RepositoryPath,
    base_revision: u32,
    base_digest: [u8; 32],
    hunks: Vec<PatchText>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct PatchText {
    offset: usize,
    expected: String,
    replacement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchFileArgs {
    path: String,
    base_revision: u32,
    base_sha256: String,
    hunks: Vec<PatchText>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchArgs {
    files: Vec<PatchFileArgs>,
}

impl PatchOffer {
    fn parse(args: &str, capsule: &RepositoryCapsule) -> io::Result<Self> {
        let args: PatchArgs = decode_arguments(args)?;
        let grant = capsule
            .patch_grant()
            .ok_or_else(|| invalid("missing atomic patch grant"))?;
        if !(1..=grant.writes().len()).contains(&args.files.len()) {
            return Err(invalid("repository patch exceeds the exact write set"));
        }
        let mut hunks_left = MAX_PATCH_HUNKS;
        let mut bytes_left = grant.max_edit_bytes();
        let mut files = Vec::<PatchFile>::with_capacity(args.files.len());
        for file in args.files {
            let path = RepositoryPath::new(&file.path)?;
            let write = grant
                .writes()
                .iter()
                .find(|write| {
                    write.path() == &path
                        && write.base_revision() == file.base_revision
                        && digest_hex(write.base_sha256()) == file.base_sha256
                })
                .ok_or_else(|| invalid("repository patch does not name an exact write grant"))?;
            if files.iter().any(|prior| prior.path == path)
                || !(1..=hunks_left).contains(&file.hunks.len())
            {
                return Err(invalid("repository patch exceeds path or hunk bounds"));
            }
            hunks_left -= file.hunks.len();
            for hunk in &file.hunks {
                bytes_left = bytes_left
                    .checked_sub(hunk.expected.len())
                    .and_then(|left| left.checked_sub(hunk.replacement.len()))
                    .ok_or_else(|| {
                        invalid("repository patch exceeds the reviewed edit-byte ceiling")
                    })?;
            }
            files.push(PatchFile {
                path,
                base_revision: file.base_revision,
                base_digest: *write.base_sha256(),
                hunks: file.hunks,
            });
        }
        Ok(Self(files))
    }

    pub(crate) fn with_patches<T>(&self, apply: impl FnOnce(&[FilePatch<'_>]) -> T) -> T {
        let hunks: Vec<Vec<_>> = self
            .0
            .iter()
            .map(|file| {
                file.hunks
                    .iter()
                    .map(|hunk| PatchHunk {
                        offset: hunk.offset,
                        expected: &hunk.expected,
                        replacement: &hunk.replacement,
                    })
                    .collect()
            })
            .collect();
        let files: Vec<_> = self
            .0
            .iter()
            .zip(&hunks)
            .map(|(file, hunks)| FilePatch {
                path: &file.path,
                base_revision: file.base_revision,
                base_digest: file.base_digest,
                hunks,
            })
            .collect();
        apply(&files)
    }
}

/// The private constructor binds the initial request and confirmed tool receipts.
pub(crate) struct RepositoryInferenceRequest {
    body: Vec<u8>,
    initial_request_sha256: [u8; 32],
    completed_turns: u32,
    previous_request: Option<i64>,
    result_activation: Option<[u8; 16]>,
    resumed_seal: Option<[u8; 32]>,
}

pub(crate) struct DisclosedToolResult {
    pub(crate) tool: BundledTool,
    pub(crate) bytes: usize,
    pub(crate) digest: [u8; 32],
}

impl RepositoryInferenceRequest {
    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }

    pub(crate) fn initial_request_sha256(&self) -> [u8; 32] {
        self.initial_request_sha256
    }

    pub(crate) fn completed_turns(&self) -> u32 {
        self.completed_turns
    }

    pub(crate) fn previous_request(&self) -> Option<i64> {
        self.previous_request
    }

    pub(crate) fn result_activation(&self) -> Option<[u8; 16]> {
        self.result_activation
    }

    pub(crate) fn resumed_seal(&self) -> Option<[u8; 32]> {
        self.resumed_seal
    }

    /// Check the actual outgoing tool-output item at the broker boundary,
    /// independently of which model or guest produced the preceding result.
    #[cfg(test)]
    fn require_environment_result_authority(
        &self,
        reviewed_tool: Option<BundledTool>,
        pinned_loopback: bool,
    ) -> io::Result<()> {
        self.environment_result_disclosure(reviewed_tool, pinned_loopback, None)
            .map(|_| ())
    }

    pub(crate) fn environment_result_disclosure(
        &self,
        reviewed_tool: Option<BundledTool>,
        pinned_loopback: bool,
        hosted_policy: Option<&super::RepositoryToolResultPolicy>,
    ) -> io::Result<Option<DisclosedToolResult>> {
        let wire: Value = serde_json::from_slice(&self.body)?;
        let items = wire["input"]
            .as_array()
            .ok_or_else(|| invalid("repository request input is not an array"))?;
        let Some((result, preceding)) = items.split_last() else {
            return Err(invalid("repository request input is missing"));
        };
        if preceding
            .iter()
            .any(|item| item["type"] == "function_call_output")
        {
            return Err(invalid(
                "repository request includes an unexpected earlier tool output",
            ));
        }
        if result["type"] != "function_call_output" {
            return Ok(None);
        }
        let output = result["output"]
            .as_str()
            .ok_or_else(|| invalid("repository tool output is missing"))?;
        let content: Value = serde_json::from_str(output)?;
        let call = preceding
            .last()
            .filter(|call| {
                call["type"] == "function_call"
                    && call["namespace"] == WORKSPACE_NAMESPACE
                    && call["call_id"].as_str().is_some()
                    && call["call_id"] == result["call_id"]
            })
            .ok_or_else(|| invalid("repository tool output lacks its exact preceding call"))?;
        let projection = match call["name"].as_str() {
            Some("checksum_with_tool") => ("verified_checksum", Some(BundledTool::Sha256), false),
            Some("compile_with_tool") => ("compiled_object", Some(BundledTool::CObject), false),
            Some("checksum_opaque") => {
                ("verified_opaque_checksum", Some(BundledTool::Sha256), true)
            }
            Some("observe_opaque") => (
                "reviewed_opaque_observation",
                Some(BundledTool::ByteWindow),
                true,
            ),
            Some("analyze_opaque_elf") => (
                "reviewed_elf_observation",
                reviewed_tool.filter(|tool| tool.elf_query().is_some()),
                true,
            ),
            _ if matches!(
                content["status"].as_str(),
                Some(
                    "verified_checksum"
                        | "compiled_object"
                        | "verified_opaque_checksum"
                        | "reviewed_opaque_observation"
                        | "reviewed_elf_observation"
                )
            ) =>
            {
                return Err(invalid(
                    "environment projection is attached to another tool",
                ));
            }
            _ => return Ok(None),
        };
        let (status, compatible_tool, loopback_only) = projection;
        if content["status"] != status
            || compatible_tool.is_none()
            || compatible_tool != reviewed_tool
        {
            return Err(invalid(
                "environment result differs from the exact reviewed tool",
            ));
        }
        if loopback_only
            && !pinned_loopback
            && (status != "reviewed_elf_observation" || hosted_policy.is_none())
        {
            return Err(invalid(
                "opaque tool result has no authority for this model recipient",
            ));
        }
        let digest = || {
            content["sha256"]
                .as_str()
                .is_some_and(crate::package_release::valid_digest)
        };
        let fields: &[_] = match status {
            "verified_checksum" | "verified_opaque_checksum" if digest() => &["sha256"],
            "compiled_object"
                if digest()
                    && content["bytes"].as_u64().is_some_and(|n| {
                        (64..=area51::hangar_environment::MAX_OBJECT_BYTES as u64).contains(&n)
                    }) =>
            {
                &["sha256", "bytes"]
            }
            "reviewed_opaque_observation"
                if content["bytes_hex"].as_str().is_some_and(|s| {
                    (2..=2 * area51::repository_capsule::MAX_OPAQUE_WINDOW_BYTES).contains(&s.len())
                        && s.len().is_multiple_of(2)
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                }) =>
            {
                &["bytes_hex"]
            }
            "reviewed_elf_observation" => {
                let field = compatible_tool
                    .and_then(BundledTool::elf_query)
                    .expect("reviewed query")
                    .result_field();
                let text = content[field]
                    .as_str()
                    .ok_or_else(|| invalid("ELF projection text is missing"))?;
                area51::hangar_environment::validate_elf_analysis(text.as_bytes())?;
                if content["trust"] != "untrusted_tool_output" {
                    return Err(invalid("ELF projection must be marked untrusted"));
                }
                // Nothing besides the selected text and the trust marker can
                // accompany this projection (apart from fixed budget metadata).
                validate_environment_output_fields(&content, &[field, "trust"])?;
                if let Some(policy) = hosted_policy {
                    let tool = compatible_tool.expect("reviewed tool");
                    if policy.tool != tool.key()
                        || policy.projection != super::ToolResultProjection::BoundedUtf8TextV1
                        || text.len() > policy.max_bytes
                    {
                        return Err(invalid(
                            "outgoing text falls outside the exact result-disclosure review",
                        ));
                    }
                    return Ok(Some(DisclosedToolResult {
                        tool,
                        bytes: text.len(),
                        digest: Sha256::digest(text.as_bytes()).into(),
                    }));
                }
                return Ok(None);
            }
            _ => return Err(invalid("environment tool result projection is malformed")),
        };
        validate_environment_output_fields(&content, fields)?;
        if let Some(policy) = hosted_policy {
            let tool = compatible_tool.expect("reviewed tool");
            if policy.tool != tool.key()
                || status != "verified_checksum"
                || policy.projection != super::ToolResultProjection::VerifiedSha256V1
            {
                return Err(invalid(
                    "outgoing result falls outside the exact result-disclosure review",
                ));
            }
            let text = content["sha256"].as_str().expect("validated checksum");
            if text.len() > policy.max_bytes {
                return Err(invalid(
                    "outgoing checksum falls outside the exact result-disclosure review",
                ));
            }
            return Ok(Some(DisclosedToolResult {
                tool,
                bytes: text.len(),
                digest: Sha256::digest(text.as_bytes()).into(),
            }));
        }
        Ok(None)
    }
}

fn validate_environment_output_fields(content: &Value, fields: &[&str]) -> io::Result<()> {
    let object = content
        .as_object()
        .ok_or_else(|| invalid("environment projection is not an object"))?;
    if object
        .keys()
        .any(|key| key != "status" && key != "budget" && !fields.contains(&key.as_str()))
    {
        return Err(invalid("unexpected field in environment tool result"));
    }
    if let Some(budget) = object.get("budget") {
        let expected = ["confirmed_tokens", "threshold", "requests_remaining"];
        if !budget.as_object().is_some_and(|fields| {
            fields.len() == expected.len()
                && expected
                    .iter()
                    .all(|key| fields.get(*key).is_some_and(Value::is_u64))
        }) {
            return Err(invalid(
                "environment tool result budget metadata is malformed",
            ));
        }
    }
    Ok(())
}

pub(crate) struct RepositoryResponses<'a> {
    capsule: &'a RepositoryCapsule,
    sources: Vec<&'a [u8]>,
    initial_context: Value,
    tools: Value,
    model: String,
    previous: Option<(Value, Value)>,
    pending: Option<Call>,
    environment_tool: Option<area51::hangar_environment::BundledTool>,
    tool_active: bool,
    reviewed_result_limit: Option<u32>,
    projected_results: u32,
    catalog_review_enabled: bool,
    budget_enabled: bool,
    implementation_only: bool,
    replaced: bool,
    completed_turns: u32,
    previous_request: Option<i64>,
    result_activation: Option<[u8; 16]>,
    disclosed_bytes: usize,
    cutover: Option<super::RepositoryCutoverRecipient>,
    staged_cutover: Option<[u8; 32]>,
    resumed_context: Option<Value>,
    resumed_seal: Option<[u8; 32]>,
}

impl<'a> RepositoryResponses<'a> {
    pub(crate) fn new(
        capsule: &'a RepositoryCapsule,
        entries: &[SourceEntry<'a>],
        model: &str,
    ) -> io::Result<Self> {
        if !valid_model_slug(model) || capsule.brief().contains('\0') {
            return Err(invalid("invalid repository Responses model or brief"));
        }
        let mut ordered = entries.to_vec();
        ordered.sort_unstable_by_key(|(source, _)| source.name());
        if capsule.patch_grant().is_some() {
            if capsule.model_disclosure_bytes().is_none() {
                return Err(invalid(
                    "repository patch inference requires explicit range disclosure",
                ));
            }
            source_bundle::validate_patch_sources(&ordered)?;
        } else if capsule.model_disclosure_bytes().is_some() {
            source_bundle::validate_repository(&ordered)?;
        } else if capsule.output().max_bytes() == area51::repository_capsule::LEGACY_OUTPUT_BYTES {
            source_bundle::validate(&ordered)?;
        } else {
            source_bundle::validate_repository(&ordered)?;
            if ordered
                .iter()
                .any(|(_, bytes)| bytes.len() > MODEL_INPUT_FILE_BYTES)
                || ordered.iter().map(|(_, bytes)| bytes.len()).sum::<usize>()
                    > MODEL_INPUT_BUNDLE_BYTES
            {
                return Err(invalid(
                    "hosted whole-file disclosure exceeds 16 KiB per input or 32 KiB total; no request sent. Use a reviewed excerpt for model context or a compatible guest-only workflow",
                ));
            }
        }
        if entries.len() != capsule.inputs().len() {
            return Err(invalid(
                "repository Responses source count differs from approval",
            ));
        }
        let mut sources = Vec::with_capacity(entries.len());
        let mut files = Vec::with_capacity(entries.len());
        for input in capsule.inputs() {
            let body = entries
                .iter()
                .find_map(|(source, bytes)| (*source == input.source()).then_some(*bytes))
                .ok_or_else(|| invalid("repository Responses source revision is absent"))?;
            if body.contains(&0) || <[u8; 32]>::from(Sha256::digest(body)) != *input.sha256() {
                return Err(invalid(
                    "repository Responses source differs from reviewed bytes",
                ));
            }
            let source = std::str::from_utf8(body)
                .map_err(|_| invalid("repository Responses source is not UTF-8"))?;
            sources.push(body);
            let mut file = json!({
                "path": input.path().as_str(),
                "revision": input.source().revision(),
                "sha256": digest_hex(input.sha256()),
            });
            if capsule.model_disclosure_bytes().is_some() {
                file["bytes"] = body.len().into();
            } else {
                file["contents"] = source.into();
            }
            files.push(file);
        }
        let mut context = json!({
            "brief": capsule.brief(),
            "reviewed_inputs": files,
        });
        if let Some(grant) = capsule.patch_grant() {
            let writes: Vec<_> = grant
                .writes()
                .iter()
                .map(|write| {
                    json!({
                        "path": write.path().as_str(),
                        "base_revision": write.base_revision(),
                        "base_sha256": digest_hex(write.base_sha256()),
                        "output_revision": write.output_revision(),
                    })
                })
                .collect();
            context["reviewed_patch"] = json!({
                "writes":writes,
                "initial_edit_bytes":grant.initial_edit_bytes(),
                "max_edit_bytes":grant.max_edit_bytes(),
                "instructions":"Read the UTF-8 bytes you need before editing. Use prepare_patch once for the complete batch, with byte offsets into original revisions. A prepared receipt is not publication. Call finish after successful preparation."
            });
        } else {
            let output = capsule.output();
            context["reviewed_output"] = json!({
                "path": output.path().as_str(),
                "revision": output.revision(),
                "base_sha256": digest_hex(output.base_sha256()),
            });
        }
        if let Some(total) = capsule.model_disclosure_bytes() {
            context["model_disclosure"] = json!({
                "mode":"explicit-ranges","total_source_bytes":total,"page_bytes":MAX_MODEL_PAGE_BYTES,
                "instructions":"No file contents are included initially. Use read_range with an exact path, revision, byte offset, and length. Requests must end on UTF-8 character boundaries. Repeated reads count against the total.",
            });
        }
        Ok(Self {
            capsule,
            sources,
            initial_context: json!({"role": "user", "content": context.to_string()}),
            tools: repository_tools(capsule),
            model: model.to_owned(),
            previous: None,
            pending: None,
            environment_tool: None,
            tool_active: false,
            reviewed_result_limit: None,
            projected_results: 0,
            catalog_review_enabled: false,
            budget_enabled: false,
            implementation_only: false,
            replaced: false,
            completed_turns: 0,
            previous_request: None,
            result_activation: None,
            disclosed_bytes: 0,
            cutover: None,
            staged_cutover: None,
            resumed_context: None,
            resumed_seal: None,
        })
    }

    pub(crate) fn with_budget(mut self, initial: u64, policy: BudgetPolicy) -> io::Result<Self> {
        let mut context: Value = serde_json::from_str(
            self.initial_context["content"]
                .as_str()
                .ok_or_else(|| invalid("missing repository context"))?,
        )?;
        context["inference_budget"] = json!({
            "initial_confirmed_token_threshold":initial,
            "maximum_total":policy.max_total_tokens,
            "maximum_extension_requests":policy.max_requests,
            "extension_mode":policy.mode.label(),
            "instructions":"Ask for more tokens before using up the active threshold. Explain what remains and why more tokens are needed. Approval does not add requests or tool permissions."
        });
        self.initial_context["content"] = json!(context.to_string());
        self.tools.as_array_mut().ok_or_else(|| invalid("invalid repository tools"))?.push(json!({
            "type":"function", "name":"request_token_budget", "strict":true,
            "description":"Request a higher total token threshold before the current threshold is exhausted. Give a concise justification. The host may refuse.",
            "parameters": {"type":"object", "additionalProperties":false,
                "required":["total_tokens","justification"], "properties":{
                    "total_tokens":{"type":"integer","minimum":1,"maximum":policy.max_total_tokens},
                    "justification":{"type":"string","minLength":1,"maxLength":MAX_JUSTIFICATION_BYTES}
                }}
        }));
        self.budget_enabled = true;
        Ok(self)
    }

    pub(crate) fn with_catalog_review(mut self, enabled: bool) -> io::Result<Self> {
        if enabled {
            self.tools.as_array_mut().ok_or_else(|| invalid("invalid repository tools"))?.push(
                json!({"type":"function","name":"request_catalog_review","strict":true,
                    "description":"Record a missing tool capability for Director review. Supply a short tool key and a task reason. No lookup, fetch, installation or activation can result from this call.",
                    "parameters":{"type":"object","additionalProperties":false,"required":["key","justification"],
                        "properties":{"key":{"type":"string","minLength":1,"maxLength":area51::hangar_environment::MAX_CATALOG_KEY_BYTES},
                            "justification":{"type":"string","minLength":1,"maxLength":area51::hangar_environment::MAX_REASON_BYTES}}}}),
            );
            self.catalog_review_enabled = true;
        }
        Ok(self)
    }

    pub(crate) fn with_environment_tool(
        mut self,
        tool: Option<area51::hangar_environment::BundledTool>,
    ) -> io::Result<Self> {
        if let Some(tool) = tool {
            let opaque = self.capsule.opaque_input();
            if (tool.opaque_only() && opaque.is_none())
                || opaque.is_some_and(|input| !input.permits_tool(tool))
            {
                return Err(invalid("environment tool does not match the opaque input"));
            }
            let tools = self
                .tools
                .as_array_mut()
                .ok_or_else(|| invalid("invalid repository tools"))?;
            tools.push(json!({"type":"function","name":"request_environment_tool","strict":true,
                    "description":"Request activation of the reviewed OCI tool in the existing Hangar. Give a task reason.",
                    "parameters":{"type":"object","additionalProperties":false,"required":["key","justification"],
                       "properties":{"key":{"type":"string","enum":[tool.key()]},
                       "justification":{"type":"string","minLength":1,"maxLength":area51::hangar_environment::MAX_REASON_BYTES}}}}));
            use area51::hangar_environment::BundledTool;
            if let Some(function) = match tool {
                BundledTool::Sha256 => Some("checksum_with_tool"),
                BundledTool::CObject => Some("compile_with_tool"),
                BundledTool::ByteWindow
                | BundledTool::ElfMain
                | BundledTool::ElfMetadata
                | BundledTool::ElfImports => None,
            } {
                tools.push(json!({"type":"function","name": function,"strict":true,
                    "description":"After activation, apply the reviewed tool to one staged input revision inside the guest.",
                    "parameters":{"type":"object","additionalProperties":false,"required":["path","revision"],
                        "properties":{"path":{"type":"string"},"revision":{"type":"integer"}}}}));
            }
            if tool == BundledTool::ByteWindow
                && self
                    .capsule
                    .opaque_input()
                    .and_then(|input| input.window())
                    .is_some()
            {
                tools.push(json!({"type":"function","name":"observe_opaque","strict":true,
                    "description":"After activation, return the single previously approved byte window as hexadecimal. No path, range or command argument is accepted.",
                    "parameters":{"type":"object","additionalProperties":false,"properties":{}}}));
            }
            if let Some(query) = tool.elf_query()
                && self.capsule.opaque_input().is_some()
            {
                tools.push(json!({"type":"function","name":"analyze_opaque_elf","strict":true,
                    "description":format!("After activation, return only the reviewed {} from the exact guest ELF. Bounded untrusted text. No path, script or arguments.", query.result_field()),
                    "parameters":{"type":"object","additionalProperties":false,"properties":{}}}));
            }
            self.environment_tool = Some(tool);
            if tool == area51::hangar_environment::BundledTool::Sha256
                && self.capsule.opaque_input().is_some()
            {
                tools.push(json!({"type":"function","name":"checksum_opaque","strict":true,
                    "description":"Return only the verified SHA-256 of the separately approved guest-only input after tool activation. Its bytes cannot be read by this model.",
                    "parameters":{"type":"object","additionalProperties":false,"properties":{}}}));
            }
        }
        Ok(self)
    }

    pub(super) fn with_cutover(
        mut self,
        policy: Option<super::RepositoryCutoverRecipient>,
    ) -> io::Result<Self> {
        if let Some(policy) = policy {
            let target = digest_hex(&policy.target);
            let tools = self
                .tools
                .as_array_mut()
                .ok_or_else(|| invalid("invalid repository tools"))?;
            tools.extend([
                json!({"type":"function","name":"stage_environment_change","strict":true,
                    "description":"Stage the current reviewed workspace edit and a continuation note for the already approved base image. Staging does not restart the worker. Use no_work only if there is nothing to preserve.",
                    "parameters":{"type":"object","additionalProperties":false,"required":["target","note","no_work"],
                        "properties":{"target":{"type":"string","enum":[target]},
                        "note":{"type":"string","minLength":1,"maxLength":area51::hangar_checkpoint::MAX_CHECKPOINT_NOTE_BYTES},
                        "no_work":{"type":"boolean"}}}}),
                json!({"type":"function","name":"apply_environment_change","strict":true,
                    "description":"Explicitly trigger the approved base change using the exact seal from staging. This retires the current Hangar; there is no further tool call in that Hangar.",
                    "parameters":{"type":"object","additionalProperties":false,"required":["target","seal"],
                        "properties":{"target":{"type":"string","enum":[target]},
                        "seal":{"type":"string","minLength":64,"maxLength":64}}}}),
            ]);
            self.cutover = Some(policy);
        }
        Ok(self)
    }

    pub(crate) fn initial_request(&self) -> io::Result<Vec<u8>> {
        self.render_request(std::slice::from_ref(&self.initial_context), &self.tools)
    }

    pub(super) fn with_implementation_spec(
        mut self,
        spec: Option<&crate::ledger::repository_implementation::ImplementationSpec>,
    ) -> io::Result<Self> {
        if let Some(spec) = spec {
            if spec.assignment != self.capsule.assignment()
                || spec.text.is_empty()
                || <[u8; 32]>::from(Sha256::digest(spec.text.as_bytes())) != spec.digest
            {
                return Err(invalid(
                    "implementation spec differs from its exact recipient",
                ));
            }
            let mut context: Value = serde_json::from_str(
                self.initial_context["content"]
                    .as_str()
                    .ok_or_else(|| invalid("missing implementation context"))?,
            )?;
            if spec.hosted {
                let recipient_bytes = self
                    .capsule
                    .model_disclosure_bytes()
                    .unwrap_or(MODEL_INPUT_FILE_BYTES);
                if spec.text.len() > recipient_bytes {
                    return Err(invalid(
                        "implementation spec exceeds this hosted recipient's approved context byte budget",
                    ));
                }
                if self.capsule.patch_grant().is_some()
                    || self.capsule.opaque_input().is_some()
                    || self.environment_tool.is_some()
                    || self.catalog_review_enabled
                    || self.budget_enabled
                    || self.cutover.is_some()
                {
                    return Err(invalid(
                        "implementation-only context needs a write-only profile",
                    ));
                }
                context = json!({
                    "brief": self.capsule.brief(),
                    "reviewed_output": context["reviewed_output"],
                });
                self.tools
                    .as_array_mut()
                    .ok_or_else(|| invalid("invalid tool schema"))?
                    .retain(|tool| {
                        matches!(tool["name"].as_str(), Some("replace_file" | "finish"))
                    });
                self.sources.clear();
                self.implementation_only = true;
            }
            context["approved_implementation_spec"] = json!({"text":spec.text});
            self.initial_context["content"] = json!(context.to_string());
        }
        Ok(self)
    }

    fn prepare_request(&self) -> io::Result<RepositoryInferenceRequest> {
        let initial = self.initial_request()?;
        let initial_request_sha256 = Sha256::digest(&initial).into();
        let body = if self.previous.is_none() && self.resumed_context.is_none() {
            self.require_no_pending()?;
            initial
        } else {
            self.request()?
        };
        Ok(RepositoryInferenceRequest {
            body,
            initial_request_sha256,
            completed_turns: self.completed_turns,
            previous_request: self.previous_request,
            result_activation: self.result_activation,
            resumed_seal: self.resumed_seal,
        })
    }

    #[cfg(test)]
    pub(crate) fn prepared_request_for_test(&self) -> io::Result<RepositoryInferenceRequest> {
        self.prepare_request()
    }

    #[cfg(test)]
    pub(crate) fn finish_turn_for_test(
        &mut self,
        terminal: &Value,
        request: i64,
        result: RepositoryToolResult<'_>,
    ) -> io::Result<()> {
        self.accept_response(terminal)?;
        self.record_result(request, result)
    }

    fn require_no_pending(&self) -> io::Result<()> {
        if self.pending.is_some() {
            return Err(invalid("repository Responses tool receipt is pending"));
        }
        Ok(())
    }

    fn request(&self) -> io::Result<Vec<u8>> {
        self.require_no_pending()?;
        let mut items = vec![self.initial_context.clone()];
        if let Some(context) = &self.resumed_context {
            items.push(context.clone());
        }
        if let Some((call, result)) = &self.previous {
            items.extend([call.clone(), result.clone()]);
        }
        if let Some(max_results) = self.reviewed_result_limit {
            let mut current_tools = self.tools.clone();
            // Keep the exact initial recipient review stable. Later requests
            // omit already-completed stages from the advertised schema. The
            // broker still validates every call and the independent allowance.
            current_tools
                .as_array_mut()
                .ok_or_else(|| invalid("invalid repository tools"))?
                .retain(|tool| match tool["name"].as_str() {
                    Some("request_environment_tool") => !self.tool_active,
                    Some("analyze_opaque_elf" | "checksum_with_tool" | "compile_with_tool") => {
                        self.tool_active && self.projected_results < max_results
                    }
                    Some("finish") => self.replaced,
                    Some("replace_file") => !self.replaced,
                    _ => true,
                });
            return self.render_request(&items, &current_tools);
        }
        self.render_request(&items, &self.tools)
    }

    fn render_request(&self, items: &[Value], tools: &Value) -> io::Result<Vec<u8>> {
        let body = serde_json::to_vec(&json!({
            "model": self.model,
            "store": false,
            "stream": true,
            "parallel_tool_calls": false,
            "tool_choice": "required",
            "input": items,
            "tools": [{"type": "namespace", "name": WORKSPACE_NAMESPACE,
                "description": "Tools for the reviewed repository assignment.", "tools": tools}],
        }))?;
        if body.len() > request_byte_limit(self.capsule) {
            return Err(invalid(
                "repository Responses request exceeds its byte bound",
            ));
        }
        Ok(body)
    }

    fn accept_response(&mut self, terminal: &Value) -> io::Result<RepositoryAction> {
        if self.pending.is_some() || terminal["status"] != "completed" {
            return Err(invalid(
                "repository Responses turn is incomplete or already pending",
            ));
        }
        let outputs = terminal["output"]
            .as_array()
            .ok_or_else(|| invalid("missing repository Responses output"))?;
        let mut call = None;
        for item in outputs {
            match item["type"].as_str() {
                Some("function_call") if call.is_none() => call = Some(item),
                Some("reasoning" | "message") => {}
                _ => return Err(invalid("unapproved repository Responses output item")),
            }
        }
        let call =
            call.ok_or_else(|| invalid("repository Responses turn ended without a tool call"))?;
        if call["namespace"].as_str() != Some(WORKSPACE_NAMESPACE) {
            return Err(invalid("unapproved repository Responses tool namespace"));
        }
        let id = call["call_id"]
            .as_str()
            .filter(|id| {
                (1..=128).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_graphic())
            })
            .ok_or_else(|| invalid("invalid repository Responses call identifier"))?;
        let name = call["name"]
            .as_str()
            .ok_or_else(|| invalid("missing repository Responses tool name"))?;
        let args = call["arguments"]
            .as_str()
            .filter(|args| {
                args.len() <= request_byte_limit(self.capsule) && args.trim_start().starts_with('{')
            })
            .ok_or_else(|| invalid("invalid repository Responses tool arguments"))?;

        let action = match name {
            "read_file"
                if !self.implementation_only && self.capsule.model_disclosure_bytes().is_none() =>
            {
                let args: ReadArgs = decode_arguments(args)?;
                let path = RepositoryPath::new(&args.path)?;
                if self.source(&path, args.revision).is_none() {
                    return Err(invalid("repository read is outside the exact input grants"));
                }
                RepositoryAction::Read {
                    path,
                    revision: args.revision,
                }
            }
            "read_range"
                if !self.implementation_only && self.capsule.model_disclosure_bytes().is_some() =>
            {
                let args: RangeArgs = decode_arguments(args)?;
                let path = RepositoryPath::new(&args.path)?;
                let remaining =
                    self.capsule.model_disclosure_bytes().unwrap_or(0) - self.disclosed_bytes;
                if !(1..=MAX_MODEL_PAGE_BYTES.min(remaining)).contains(&args.length) {
                    return Err(invalid(
                        "repository model source page exceeds its approved disclosure budget",
                    ));
                }
                let end = args
                    .offset
                    .checked_add(args.length)
                    .ok_or_else(|| invalid("repository source page overflows its bounds"))?;
                let page = self
                    .source(&path, args.revision)
                    .and_then(|bytes| bytes.get(args.offset..end))
                    .filter(|bytes| std::str::from_utf8(bytes).is_ok());
                if page.is_none() {
                    return Err(invalid(
                        "repository source page is outside its approved revision or UTF-8 boundaries",
                    ));
                }
                RepositoryAction::ReadRange {
                    path,
                    revision: args.revision,
                    offset: args.offset,
                    length: args.length,
                }
            }
            "replace_file" if self.capsule.patch_grant().is_none() => {
                let args: ReplaceArgs = decode_arguments(args)?;
                let path = RepositoryPath::new(&args.path)?;
                let output = self.capsule.output();
                if !(1..=output.max_bytes()).contains(&args.contents.len()) {
                    return Err(invalid(
                        "repository replacement exceeds the approved output byte budget",
                    ));
                }
                if self.replaced
                    || &path != output.path()
                    || args.revision != output.revision()
                    || args.base_sha256 != digest_hex(output.base_sha256())
                    || args.contents.contains('\0')
                    || self
                        .capsule
                        .inputs()
                        .iter()
                        .zip(&self.sources)
                        .any(|(input, source)| {
                            input.path() == &path && *source == args.contents.as_bytes()
                        })
                {
                    return Err(invalid(
                        "repository replacement differs from its exact output grant",
                    ));
                }
                RepositoryAction::Replace {
                    path,
                    revision: args.revision,
                    base_sha256: *output.base_sha256(),
                    contents: args.contents.into_bytes(),
                }
            }
            "prepare_patch" if self.capsule.patch_grant().is_some() && !self.replaced => {
                RepositoryAction::PreparePatch(PatchOffer::parse(args, self.capsule)?)
            }
            "finish" if self.replaced => {
                let _: FinishArgs = decode_arguments(args)?;
                RepositoryAction::Complete
            }
            "request_token_budget" if self.budget_enabled => {
                let args: BudgetArgs = decode_arguments(args)?;
                if !(1..=MAX_EXTENSION_TOKENS).contains(&args.total_tokens)
                    || !valid_justification(&args.justification)
                {
                    return Err(invalid("invalid repository token request or justification"));
                }
                RepositoryAction::RequestBudget {
                    total_tokens: args.total_tokens,
                    justification: args.justification,
                }
            }
            "request_environment_tool" if self.environment_tool.is_some() && !self.tool_active => {
                let args: EnvironmentArgs = decode_arguments(args)?;
                let request =
                    area51::hangar_environment::Request::new(&args.key, &args.justification)?;
                if self
                    .environment_tool
                    .is_none_or(|tool| tool.key() != request.catalog_key())
                {
                    return Err(invalid(
                        "repository environment request is outside reviewed tools",
                    ));
                }
                RepositoryAction::RequestEnvironment(request)
            }
            "request_catalog_review" if self.catalog_review_enabled => {
                let args: EnvironmentArgs = decode_arguments(args)?;
                RepositoryAction::RequestCatalogReview(area51::hangar_environment::Request::new(
                    &args.key,
                    &args.justification,
                )?)
            }
            "stage_environment_change"
                if self.resumed_context.is_none() && self.cutover.is_some() =>
            {
                let policy = self.cutover.expect("checked");
                let args: StageEnvironmentArgs = decode_arguments(args)?;
                if args.target != digest_hex(&policy.target)
                    || args.note.is_empty()
                    || args.note.len() > area51::hangar_checkpoint::MAX_CHECKPOINT_NOTE_BYTES
                    || <[u8; 32]>::from(Sha256::digest(args.note.as_bytes())) != policy.note_sha256
                {
                    return Err(invalid(
                        "environment target or continuation note is outside the reviewed recipient policy",
                    ));
                }
                RepositoryAction::StageEnvironment {
                    note: args.note,
                    no_work: args.no_work,
                }
            }
            "apply_environment_change"
                if self.resumed_context.is_none() && self.cutover.is_some() =>
            {
                let args: ApplyEnvironmentArgs = decode_arguments(args)?;
                let seal = self
                    .staged_cutover
                    .filter(|seal| args.seal == digest_hex(seal))
                    .ok_or_else(|| {
                        invalid("environment cutover needs the latest exact staged seal")
                    })?;
                if args.target != digest_hex(&self.cutover.expect("checked").target) {
                    return Err(invalid("environment cutover target is outside its review"));
                }
                RepositoryAction::ApplyEnvironment { seal }
            }
            name @ ("checksum_with_tool" | "compile_with_tool") if self.tool_active => {
                let args: ReadArgs = decode_arguments(args)?;
                let path = RepositoryPath::new(&args.path)?;
                if self.source(&path, args.revision).is_none() {
                    return Err(invalid("repository checksum is outside reviewed inputs"));
                }
                match (name, self.environment_tool) {
                    (
                        "checksum_with_tool",
                        Some(area51::hangar_environment::BundledTool::Sha256),
                    ) => RepositoryAction::ChecksumWithTool {
                        path,
                        revision: args.revision,
                    },
                    (
                        "compile_with_tool",
                        Some(area51::hangar_environment::BundledTool::CObject),
                    ) => RepositoryAction::CompileWithTool {
                        path,
                        revision: args.revision,
                    },
                    _ => return Err(invalid("operation does not match the activated tool")),
                }
            }
            "checksum_opaque"
                if self.tool_active
                    && self.environment_tool
                        == Some(area51::hangar_environment::BundledTool::Sha256)
                    && self.capsule.opaque_input().is_some() =>
            {
                let _: FinishArgs = decode_arguments(args)?;
                RepositoryAction::ChecksumOpaque
            }
            "analyze_opaque_elf"
                if self.tool_active
                    && self
                        .environment_tool
                        .and_then(area51::hangar_environment::BundledTool::elf_query)
                        .is_some()
                    && self
                        .capsule
                        .opaque_input()
                        .is_some_and(|input| input.window().is_none()) =>
            {
                let _: FinishArgs = decode_arguments(args)?;
                RepositoryAction::AnalyzeOpaqueElf
            }
            "observe_opaque"
                if self.tool_active
                    && self.environment_tool
                        == Some(area51::hangar_environment::BundledTool::ByteWindow)
                    && self
                        .capsule
                        .opaque_input()
                        .and_then(|input| input.window())
                        .is_some() =>
            {
                let _: FinishArgs = decode_arguments(args)?;
                RepositoryAction::ObserveOpaque
            }
            "request_environment_tool" if self.tool_active => {
                return Err(invalid("the reviewed tool is already active"));
            }
            "finish" if !self.replaced => {
                return Err(invalid("finish requires a confirmed output write"));
            }
            _ => return Err(invalid("unapproved repository Responses tool or state")),
        };
        let recorded_args = if let RepositoryAction::StageEnvironment { no_work, .. } = &action {
            // The note is a staged artifact. Do not echo it as ordinary
            // tool-call history before the authenticated restore.
            let policy = self.cutover.expect("checked");
            json!({"target":digest_hex(&policy.target),"note":"[sealed]","no_work":no_work})
                .to_string()
        } else {
            args.to_owned()
        };
        self.pending = Some(Call {
            wire: json!({
                "type": "function_call", "namespace": WORKSPACE_NAMESPACE,
                "call_id": id, "name": name, "arguments": recorded_args,
            }),
            action: action.clone(),
        });
        Ok(action)
    }

    fn record_result(&mut self, request: i64, result: RepositoryToolResult<'_>) -> io::Result<()> {
        if request <= 0
            || self
                .previous_request
                .is_some_and(|previous| request <= previous)
        {
            return Err(invalid("invalid or replayed repository request receipt"));
        }
        let pending = self
            .pending
            .as_ref()
            .ok_or_else(|| invalid("repository Responses tool receipt has no call"))?;
        let (content, replaced) = match (&pending.action, result) {
            (RepositoryAction::Read { path, revision }, RepositoryToolResult::Read(bytes))
                if self.source(path, *revision) == Some(bytes) =>
            {
                let source = std::str::from_utf8(bytes)
                    .map_err(|_| invalid("repository read receipt is not UTF-8"))?;
                (
                    json!({"status": "read", "path": path.as_str(), "revision": revision,
                    "contents": source, "sha256": digest_hex(&Sha256::digest(bytes))}),
                    false,
                )
            }
            (
                RepositoryAction::ReadRange {
                    path,
                    revision,
                    offset,
                    length,
                },
                RepositoryToolResult::Read(bytes),
            ) => {
                let expected = self
                    .source(path, *revision)
                    .and_then(|body| body.get(*offset..offset + length));
                if expected != Some(bytes) {
                    return Err(invalid(
                        "repository range receipt differs from its reviewed bytes",
                    ));
                }
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| invalid("repository read receipt is not UTF-8"))?;
                let total = self.capsule.model_disclosure_bytes().unwrap_or(0);
                let used = self
                    .disclosed_bytes
                    .checked_add(bytes.len())
                    .filter(|used| *used <= total)
                    .ok_or_else(|| invalid("repository model disclosure budget exhausted"))?;
                self.disclosed_bytes = used;
                (
                    json!({"status":"read","path":path.as_str(),"revision":revision,
                    "offset":offset,"length":length,"contents":text,"remaining_source_bytes":total-used}),
                    false,
                )
            }
            (RepositoryAction::Replace { contents, .. }, RepositoryToolResult::Replaced) => (
                json!({"status": "replaced", "sha256": digest_hex(&Sha256::digest(contents))}),
                true,
            ),
            (
                RepositoryAction::PreparePatch(offer),
                RepositoryToolResult::PatchPrepared(receipt),
            ) if offer.with_patches(patch_offer_digest)? == receipt.offer_digest() => (
                json!({
                    "status":"quarantined_preparation",
                    "files": receipt.files(),
                    "edit_bytes": receipt.edit_bytes(),
                    "allocated_edit_bytes": receipt.allocated_edit_bytes(),
                    "published":false,
                }),
                true,
            ),
            (
                RepositoryAction::Read { .. }
                | RepositoryAction::ReadRange { .. }
                | RepositoryAction::Replace { .. }
                | RepositoryAction::RequestCatalogReview(_),
                RepositoryToolResult::Denied,
            ) => (json!({"status": "denied"}), false),
            (
                RepositoryAction::RequestBudget { .. },
                RepositoryToolResult::Budget(BudgetDecision::Approved(tokens)),
            ) => (
                json!({"status":"budget_approved","approved_total_tokens":tokens}),
                false,
            ),
            (
                RepositoryAction::RequestBudget { .. },
                RepositoryToolResult::Budget(BudgetDecision::Denied),
            ) => (json!({"status":"budget_denied"}), false),
            (RepositoryAction::RequestEnvironment(_), RepositoryToolResult::ToolActivated) => {
                self.tool_active = true;
                (json!({"status":"tool_activated"}), false)
            }
            (
                RepositoryAction::RequestCatalogReview(_),
                RepositoryToolResult::CatalogReviewRecorded,
            ) => (
                json!({"status":"catalog_review_recorded","authority":"none"}),
                false,
            ),
            (RepositoryAction::ChecksumOpaque, RepositoryToolResult::OpaqueChecksum(digest))
                if self
                    .capsule
                    .opaque_input()
                    .is_some_and(|input| input.sha256() == &digest) =>
            {
                (
                    json!({"status":"verified_opaque_checksum","sha256":digest_hex(&digest)}),
                    false,
                )
            }
            (
                RepositoryAction::AnalyzeOpaqueElf,
                RepositoryToolResult::OpaqueElfAnalysis(bytes),
            ) => {
                let text = area51::hangar_environment::validate_elf_analysis(&bytes)?;
                let query = self
                    .environment_tool
                    .and_then(area51::hangar_environment::BundledTool::elf_query)
                    .ok_or_else(|| invalid("ELF result has no active reviewed query"))?;
                let mut receipt =
                    json!({"status":"reviewed_elf_observation","trust":"untrusted_tool_output"});
                receipt[query.result_field()] = text.into();
                self.projected_results = self.projected_results.saturating_add(1);
                (receipt, false)
            }
            (RepositoryAction::ObserveOpaque, RepositoryToolResult::OpaqueObservation(bytes))
                if self
                    .capsule
                    .opaque_input()
                    .and_then(|input| input.window())
                    .is_some_and(|window| {
                        window.length() == bytes.len()
                            && <[u8; 32]>::from(Sha256::digest(&bytes)) == *window.sha256()
                    }) =>
            {
                (
                    json!({"status":"reviewed_opaque_observation","bytes_hex":digest_hex(&bytes)}),
                    false,
                )
            }
            (
                RepositoryAction::StageEnvironment { .. },
                RepositoryToolResult::CutoverStaged(seal),
            ) => {
                self.staged_cutover = Some(seal);
                (
                    json!({"status":"checkpoint_staged","seal":digest_hex(&seal)}),
                    false,
                )
            }
            (RepositoryAction::ApplyEnvironment { .. }, RepositoryToolResult::CutoverTriggered) => {
                (json!({"status":"cutover_triggered"}), false)
            }
            (
                RepositoryAction::ApplyEnvironment { .. },
                RepositoryToolResult::CutoverNeedsRestage,
            ) => {
                self.staged_cutover = None;
                (
                    json!({"status":"checkpoint_stale","next":"stage_environment_change"}),
                    false,
                )
            }
            (
                RepositoryAction::CompileWithTool { .. },
                RepositoryToolResult::ToolObject { digest, bytes },
            ) if (64..=area51::hangar_environment::MAX_OBJECT_BYTES).contains(&bytes) => (
                json!({"status":"compiled_object","sha256":digest_hex(&digest),"bytes":bytes}),
                false,
            ),
            (
                RepositoryAction::ChecksumWithTool { path, revision },
                RepositoryToolResult::ToolChecksum(digest),
            ) if self
                .source(path, *revision)
                .is_some_and(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)) == digest) =>
            {
                self.projected_results = self.projected_results.saturating_add(1);
                (
                    json!({"status":"verified_checksum","sha256":digest_hex(&digest)}),
                    false,
                )
            }
            _ => {
                return Err(invalid(
                    "repository Responses tool receipt differs from its call",
                ));
            }
        };
        let completed = self
            .completed_turns
            .checked_add(1)
            .ok_or_else(|| invalid("repository Responses turn count overflowed"))?;
        let pending = self
            .pending
            .take()
            .expect("verified pending repository call");
        let output = json!({
            "type": "function_call_output", "call_id": pending.wire["call_id"],
            "output": content.to_string(),
        });
        self.previous = Some((pending.wire, output));
        self.result_activation = None;
        self.replaced |= replaced;
        self.completed_turns = completed;
        self.previous_request = Some(request);
        Ok(())
    }

    fn source(&self, path: &RepositoryPath, revision: u32) -> Option<&'a [u8]> {
        self.capsule
            .inputs()
            .iter()
            .zip(&self.sources)
            .find_map(|(input, bytes)| {
                (input.path() == path && input.source().revision() == revision).then_some(*bytes)
            })
    }
}

pub(crate) struct RepositoryResponsesProvider<'a> {
    transport: ResponsesProvider<'static>,
    loop_state: RepositoryResponses<'a>,
    pending_request: Option<i64>,
}

impl<'a> RepositoryResponsesProvider<'a> {
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    pub(crate) fn resume_after_cutover(
        &mut self,
        state: &Path,
        execution: i64,
        journal: InferenceJournal,
        successor: &crate::ledger::hangar_environment::CutoverSuccessor,
    ) -> crate::Result<()> {
        let seal = successor.seal();
        let note = successor.checkpoint().note();
        let policy = self
            .loop_state
            .cutover
            .ok_or("no reviewed cutover recipient")?;
        if successor.selection().configuration != policy.target
            || <[u8; 32]>::from(Sha256::digest(note.as_bytes())) != policy.note_sha256
            || self.loop_state.staged_cutover != Some(seal)
            || self.loop_state.resumed_context.is_some()
        {
            return Err("successor does not match the model's exact staged handoff".into());
        }
        let subscription = self
            .transport
            .subscription
            .as_mut()
            .expect("repository subscription");
        journal.require_binding(execution, subscription.journal.approval())?;
        journal.require_current()?;
        let request = self.pending_request.ok_or("no confirmed trigger receipt")?;
        self.loop_state
            .record_result(request, RepositoryToolResult::CutoverTriggered)?;
        // Keep accounting and cumulative disclosure, but do not replay
        // the trigger call, result or prior conversation.
        self.loop_state.previous = None;
        self.loop_state.resumed_context = Some(json!({"role":"user","content":json!({
            "status":"environment_restored",
            "target":digest_hex(&policy.target),
            "checkpoint_seal":digest_hex(&seal),
            "continuation_note":note,
        }).to_string()}));
        self.loop_state.resumed_seal = Some(seal);
        self.pending_request = None;
        self.transport.usage = journal.usage()?;
        subscription.journal = journal;
        self.transport.stop_watch = Some((
            crate::ledger::Ledger::open_inference_stop_watch(state)?,
            execution,
        ));
        Ok(())
    }

    pub(crate) fn with_worker_deadline(mut self, deadline: std::time::Instant) -> Self {
        self.transport.repository_deadline = Some(deadline);
        self
    }

    pub(crate) fn subscription(
        route: SubscriptionRoute,
        journal: InferenceJournal,
        credential: SubscriptionCredential,
        capsule: &'a RepositoryCapsule,
        entries: &[SourceEntry<'a>],
    ) -> io::Result<Self> {
        let approval = journal.approval();
        let expected = approval
            .repository_initial_request_sha256()
            .ok_or_else(|| {
                invalid("repository Responses transport requires a repository approval")
            })?;
        let mut state = RepositoryResponses::new(capsule, entries, &approval.model)?
            .with_environment_tool(approval.repository_execution_tool())?
            .with_cutover(approval.repository_cutover())?
            .with_catalog_review(approval.repository_catalog_review())?
            .with_implementation_spec(approval.implementation_spec())?;
        state.reviewed_result_limit = approval
            .repository_tool_result_policy()
            .map(|policy| policy.max_results);
        if let Some(policy) = approval.repository_budget() {
            state = state.with_budget(approval.limits().1, policy)?;
        }
        if capsule.encode()? != approval.capsule_bytes()
            || state.prepare_request()?.initial_request_sha256() != expected
        {
            return Err(invalid(
                "repository Responses staging differs from recipient approval",
            ));
        }
        Ok(Self {
            transport: ResponsesProvider::build_subscription(route, journal, credential, None)?,
            loop_state: state,
            pending_request: None,
        })
    }

    pub(crate) fn with_stop_watch(mut self, state: &Path, execution: i64) -> crate::Result<Self> {
        let subscription = self
            .transport
            .subscription
            .as_ref()
            .expect("repository subscription");
        subscription
            .journal
            .require_binding(execution, subscription.journal.approval())?;
        self.transport = self.transport.with_stop_watch(state, execution)?;
        Ok(self)
    }

    pub(crate) fn turn(
        &mut self,
        emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
    ) -> io::Result<RepositoryAction> {
        if self.transport.stop_watch.is_none() {
            return Err(invalid(
                "repository Responses requires an execution stop watch",
            ));
        }
        let request = self.loop_state.prepare_request()?;
        let (terminal, receipt) = self
            .transport
            .exchange_turn(PreparedTurn::Repository(&request), emit)?;
        let receipt = receipt.ok_or_else(|| invalid("repository turn has no journal receipt"))?;
        let action = self.loop_state.accept_response(&terminal)?;
        self.pending_request = Some(receipt);
        Ok(action)
    }

    pub(crate) fn record_result(&mut self, result: RepositoryToolResult<'_>) -> io::Result<()> {
        self.record_result_with_activation(result, None)
    }

    pub(crate) fn record_result_with_activation(
        &mut self,
        result: RepositoryToolResult<'_>,
        activation: Option<[u8; 16]>,
    ) -> io::Result<()> {
        let request = self
            .pending_request
            .ok_or_else(|| invalid("repository Responses tool result has no completed request"))?;
        self.loop_state.record_result(request, result)?;
        self.loop_state.result_activation = activation;
        if self.loop_state.budget_enabled {
            let subscription = self
                .transport
                .subscription
                .as_ref()
                .expect("repository subscription");
            let current = subscription
                .journal
                .effective_token_limit()
                .map_err(|error| io::Error::other(error.to_string()))?;
            let (_, wire) = self
                .loop_state
                .previous
                .as_mut()
                .expect("verified tool receipt");
            let mut output: Value = serde_json::from_str(
                wire["output"]
                    .as_str()
                    .ok_or_else(|| invalid("invalid tool receipt"))?,
            )?;
            output["budget"] = json!({"confirmed_tokens":self.transport.usage.input.saturating_add(self.transport.usage.output),
                "threshold":current,"requests_remaining":subscription.journal.approval().limits().0.saturating_sub(self.transport.usage.completed_requests)});
            wire["output"] = json!(output.to_string());
        }
        self.pending_request = None;
        Ok(())
    }

    pub(crate) fn request_budget(
        &self,
        total: u64,
        justification: &str,
    ) -> crate::Result<(i64, BudgetDecision)> {
        let receipt = self
            .pending_request
            .ok_or("token request has no confirmed receipt")?;
        let journal = &self
            .transport
            .subscription
            .as_ref()
            .expect("repository subscription")
            .journal;
        Ok((
            receipt,
            journal.request_budget(receipt, total, justification)?,
        ))
    }

    pub(crate) fn budget_decision(&self, request: i64) -> crate::Result<BudgetDecision> {
        self.transport
            .subscription
            .as_ref()
            .expect("repository subscription")
            .journal
            .budget_decision(request)
    }
}

fn decode_arguments<T: DeserializeOwned>(args: &str) -> io::Result<T> {
    serde_json::from_str(args).map_err(|_| invalid("invalid repository Responses argument shape"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
    path: String,
    revision: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeArgs {
    path: String,
    revision: u32,
    offset: usize,
    length: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplaceArgs {
    path: String,
    revision: u32,
    base_sha256: String,
    contents: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetArgs {
    total_tokens: u64,
    justification: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvironmentArgs {
    key: String,
    justification: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageEnvironmentArgs {
    target: String,
    note: String,
    no_work: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyEnvironmentArgs {
    target: String,
    seal: String,
}

fn repository_tools(capsule: &RepositoryCapsule) -> Value {
    let output = capsule.output();
    let paths: Vec<_> = capsule
        .inputs()
        .iter()
        .map(|entry| entry.path().as_str())
        .collect();
    let mut revisions: Vec<_> = capsule
        .inputs()
        .iter()
        .map(|entry| entry.source().revision())
        .collect();
    revisions.sort_unstable();
    revisions.dedup();
    let mut tools = json!([
        {"type": "function", "name": "read_file", "strict": true,
         "description": "Read a staged file at its exact reviewed input revision.",
         "parameters": {"type": "object", "additionalProperties": false,
            "required": ["path", "revision"],
            "properties": {
                "path": {"type": "string", "enum": paths},
                "revision": {"type": "integer", "enum": revisions},
            }}},
        {"type": "function", "name": "replace_file", "strict": true,
         "description": if output.max_bytes() == area51::repository_capsule::LEGACY_OUTPUT_BYTES {
             "Replace the exact granted output once using its reviewed base SHA-256.".to_owned()
         } else {
             format!("Replace the exact granted output once using its base SHA-256. Send the entire valid file, at most {} UTF-8 bytes. Do not truncate or omit the end.", output.max_bytes())
         },
         "parameters": {"type": "object", "additionalProperties": false,
            "required": ["path", "revision", "base_sha256", "contents"],
            "properties": {
                "path": {"type": "string", "enum": [output.path().as_str()]},
                "revision": {"type": "integer", "enum": [output.revision()]},
                "base_sha256": {"type": "string", "enum": [digest_hex(output.base_sha256())]},
                "contents": {"type": "string", "minLength": 1, "maxLength": output.max_bytes()},
            }}},
        {"type": "function", "name": "finish", "strict": true,
         "description": "Complete after a successful replacement.",
         "parameters": {"type": "object", "additionalProperties": false, "properties": {}}},
    ]);
    if capsule.model_disclosure_bytes().is_some() {
        tools[0] = json!({
            "type":"function","name":"read_range","strict":true,
            "description":"Read only the requested UTF-8 byte range of an approved immutable source revision.",
            "parameters":{"type":"object","additionalProperties":false,
                "required":["path","revision","offset","length"],"properties":{
                    "path":{"type":"string","enum":paths},
                    "revision":{"type":"integer","enum":revisions},
                    "offset":{"type":"integer","minimum":0},
                    "length":{"type":"integer","minimum":1,"maximum":MAX_MODEL_PAGE_BYTES}
                }}
        });
    }
    if let Some(grant) = capsule.patch_grant() {
        let writable: Vec<_> = grant.writes().iter().map(|w| w.path().as_str()).collect();
        tools[1] = json!({
            "type":"function","name":"prepare_patch","strict":true,
            "description":"Prepare one atomic patch batch using only the exact reviewed write grants. Byte offsets and expected text refer to original bases. This does not publish.",
            "parameters":{"type":"object","additionalProperties":false,"required":["files"],"properties":{
                "files":{"type":"array","minItems":1,"maxItems":writable.len(),"items":{
                    "type":"object","additionalProperties":false,
                    "required":["path","base_revision","base_sha256","hunks"],"properties":{
                        "path":{"type":"string","enum":writable},
                        "base_revision":{"type":"integer","minimum":1},
                        "base_sha256":{"type":"string","minLength":64,"maxLength":64},
                        "hunks":{"type":"array","minItems":1,"maxItems":MAX_PATCH_HUNKS,"items":{
                            "type":"object","additionalProperties":false,
                            "required":["offset","expected","replacement"],"properties":{
                                "offset":{"type":"integer","minimum":0},
                                "expected":{"type":"string","maxLength":grant.max_edit_bytes()},
                                "replacement":{"type":"string","maxLength":grant.max_edit_bytes()}
                            }
                        }}
                    }
                }}
            }}
        });
        tools[2]["description"] =
            json!("Complete only after a successful atomic patch preparation.");
    }
    tools
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::agent::MAX_ARTIFACT_BYTES;
    use area51::{
        repository_capsule::{RepositoryInput, RepositoryOutput},
        source_bundle::NamedSourceRevision,
    };

    const CONTRACT: &[u8] = b"ordinary reviewed contract";
    const BASE: &[u8] = b"reviewed starter";
    const EDIT: &str = "reviewed output candidate";

    #[test]
    fn patch_transport_grows_with_reviewed_bytes_without_relaxing_legacy() -> crate::Result<()> {
        use area51::repository_capsule::{RepositoryPatchGrant, RepositoryWrite};
        let path = RepositoryPath::new("src/example.rs")?;
        let source = NamedSourceRevision::new("example", 1)?;
        let digest: [u8; 32] = Sha256::digest(b"old").into();
        let capsule = |ceiling| -> io::Result<RepositoryCapsule> {
            RepositoryCapsule::new_patch(
                2,
                RepositoryPatchGrant::new(
                    vec![RepositoryWrite::new(path.clone(), 1, digest, 2)?],
                    32,
                    ceiling,
                )?,
                vec![RepositoryInput::new(path.clone(), source.clone(), digest)],
                "Synthetic exact patch.",
                3,
            )
        };
        let allowed = capsule(area51::repository_patch::MAX_PATCH_EDIT_BYTES)?;
        let narrow = capsule(1024)?;
        let args = json!({"files":[{
            "path":path.as_str(), "base_revision":1, "base_sha256":digest_hex(&digest),
            "hunks":[{"offset":0,"expected":"old","replacement":"\n".repeat(200 * 1024)}],
        }]})
        .to_string();
        let mut event = response("prepare_patch", &args);
        event["usage"] = json!({"input_tokens":1,"output_tokens":1,"total_tokens":2});
        let frame = format!(
            "data: {}\n\n",
            json!({"type":"response.completed","response":event})
        );
        assert!(frame.len() > MAX_EVENT_BYTES);
        let parse =
            |limits| read_repository_response(&mut frame.as_bytes(), true, limits, &mut |_| Ok(()));
        assert!(parse(RepositoryStreamLimits::LEGACY).is_err());
        assert!(parse(RepositoryStreamLimits::for_capsule(&narrow)).is_err());
        let verified = parse(RepositoryStreamLimits::for_capsule(&allowed))?;
        let entries = [(&source, b"old".as_slice())];
        let mut model = RepositoryResponses::new(&allowed, &entries, "gpt-test")?;
        assert!(matches!(
            model.accept_response(&verified)?,
            RepositoryAction::PreparePatch(_)
        ));
        assert!(PatchOffer::parse(&args, &narrow).is_err());
        Ok(())
    }

    #[test]
    fn v5_patch_tool_needs_a_matching_broker_receipt_and_only_discloses_requested_bytes()
    -> crate::Result<()> {
        use area51::{
            protocol,
            repository_capsule::{RepositoryPatchGrant, RepositoryWrite},
            repository_native::{HostRepository, RUN_REPOSITORY_PATCH, run_guest_patch},
        };
        use std::{os::unix::net::UnixStream, time::Duration};

        let visible = "EXACT-VISIBLE-PAGE";
        let hidden = "PATCH-OUTSIDE-RANGE-CANARY";
        let mut large = format!("{visible}\n{hidden}\n").into_bytes();
        large.resize(1024 * 1024, b'x');
        let canonical = [
            ("src/lib.rs", "source", large.as_slice()),
            ("src/tests.rs", "tests", b"existing test".as_slice()),
            ("unrelated.rs", "readonly", b"READ-ONLY-CANARY".as_slice()),
        ];
        let inputs = canonical
            .iter()
            .map(|(path, name, content)| {
                Ok(RepositoryInput::new(
                    RepositoryPath::new(path)?,
                    NamedSourceRevision::new(name, 4)?,
                    Sha256::digest(content).into(),
                ))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let writes = inputs[..2]
            .iter()
            .map(|input| RepositoryWrite::new(input.path().clone(), 4, *input.sha256(), 5))
            .collect::<io::Result<Vec<_>>>()?;
        let capsule = RepositoryCapsule::new_patch(
            81,
            RepositoryPatchGrant::new(writes, 8, 128)?,
            inputs,
            "Alter the approved source and test.",
            visible.len(),
        )?;
        let entries: Vec<_> = capsule
            .inputs()
            .iter()
            .zip(canonical)
            .map(|(input, (_, _, bytes))| (input.source(), bytes))
            .collect();
        let mut model = RepositoryResponses::new(&capsule, &entries, "gpt-test")?;
        let initial = String::from_utf8(model.initial_request()?)?;
        for forbidden in [
            visible,
            hidden,
            "READ-ONLY-CANARY",
            "replace_file",
            "reviewed_output",
        ] {
            assert!(!initial.contains(forbidden), "{forbidden}");
        }
        assert!(initial.contains("prepare_patch"));
        assert!(model.accept_response(&response("finish", "{}")).is_err());

        let offer = |second_path: &str, second_rev, edit: &str| {
            json!({"files": [
            {"path":"src/lib.rs", "base_revision":4, "base_sha256":digest_hex(capsule.inputs()[0].sha256()),
                "hunks":[{"offset":0,"expected":"EXACT","replacement":edit}]},
            {"path":second_path, "base_revision":second_rev,
                "base_sha256":digest_hex(capsule.inputs()[1].sha256()),
                "hunks":[{"offset":0,"expected":"existing","replacement":"revised"}]}
        ]}).to_string()
        };
        for bad in [
            offer("unrelated.rs", 4, "NEW"),
            offer("src/tests.rs", 3, "NEW"),
            offer("src/tests.rs", 4, &"A".repeat(128)),
        ] {
            assert!(
                model
                    .accept_response(&response("prepare_patch", &bad))
                    .is_err()
            );
        }
        let (mut host, mut guest) = UnixStream::pair()?;
        host.set_read_timeout(Some(Duration::from_secs(2)))?;
        let worker = std::thread::spawn(move || {
            protocol::expect(&mut guest, RUN_REPOSITORY_PATCH)?;
            run_guest_patch(&mut guest)
        });
        let mut broker = HostRepository::stage_patch(&mut host, &capsule, &entries)?;
        let read = response(
            "read_range",
            &json!({"path":"src/lib.rs","revision":4,"offset":0,"length":visible.len()})
                .to_string(),
        );
        let page = broker
            .read_range(&RepositoryPath::new("src/lib.rs")?, 4, 0, visible.len())?
            .unwrap();
        model.finish_turn_for_test(&read, 1, RepositoryToolResult::Read(&page))?;
        let with_page = String::from_utf8(model.prepare_request()?.body().to_vec())?;
        assert!(with_page.contains(visible));
        assert!(!with_page.contains(hidden));
        assert!(!with_page.contains("READ-ONLY-CANARY"));

        // Only a receipt of this exact staged offer advances finish. The
        // crossed offer receipt below is genuinely broker-confirmed.
        let expected = offer("src/tests.rs", 4, "NEW");
        let wrong = offer("src/tests.rs", 4, "CROSS");
        let RepositoryAction::PreparePatch(accepted) =
            model.accept_response(&response("prepare_patch", &expected))?
        else {
            panic!("expected patch");
        };
        let receipt = accepted.with_patches(|offer| broker.prepare_patch(offer))?;
        let mut crossed = RepositoryResponses::new(&capsule, &entries, "gpt-test")?;
        crossed.accept_response(&response("prepare_patch", &wrong))?;
        assert!(
            crossed
                .record_result(1, RepositoryToolResult::PatchPrepared(receipt.clone()))
                .is_err()
        );
        assert!(crossed.accept_response(&response("finish", "{}")).is_err());
        model.record_result(2, RepositoryToolResult::PatchPrepared(receipt))?;
        let with_receipt = String::from_utf8(model.prepare_request()?.body().to_vec())?;
        assert!(with_receipt.contains("quarantined_preparation"));
        assert!(!with_receipt.contains(hidden));
        assert!(
            model
                .accept_response(&response("prepare_patch", &expected))
                .is_err()
        );
        assert_eq!(
            model.accept_response(&response("finish", "{}"))?,
            RepositoryAction::Complete
        );
        let confirmed = broker.complete_patch()?;
        assert_eq!(confirmed.candidate().files.len(), 2);
        worker
            .join()
            .map_err(|_| "patch protocol fixture panicked")??;
        check_patch_tls(&capsule, &entries, read, expected)?;
        Ok(())
    }

    fn check_patch_tls(
        capsule: &RepositoryCapsule,
        entries: &[SourceEntry<'_>],
        read: Value,
        expected: String,
    ) -> crate::Result<()> {
        use super::super::{LOCAL_NATIVE_MODEL, RepositoryInferenceReview, SubscriptionApproval};
        use crate::{
            conformance::{POLICY, VerifiedNativeInstallation},
            director,
            director_assignment::repository::render_review,
            ledger::{Ledger, Scope},
            package_release::{InstalledGeneration, ReleasePurpose},
            scratch::ScratchRoot,
            signin,
        };
        use area51::{
            protocol,
            repository_native::{HostRepository, RUN_REPOSITORY_PATCH, run_guest_patch},
        };
        use std::{fs, os::unix::net::UnixStream, sync::Arc, time::Duration};
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        director::report(Some(&state), true)?;
        let director = director::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Exact patch TLS fixture",
            cell: "Review",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let mut staged = entries.to_vec();
        staged.sort_unstable_by_key(|(name, _)| name.name());
        ledger.publish_checkout_sources(scope, &staged)?;
        let names: Vec<_> = staged.iter().map(|(name, _)| (*name).clone()).collect();
        let sources = ledger.reviewable_repository_sources_for(scope, &names, true)?;
        let package = temp.path().join("installation");
        fs::create_dir(&package)?;
        let installation = VerifiedNativeInstallation {
            generation: Arc::new(InstalledGeneration::acquire(&package)?),
            path: package,
            manifest_digest: [8; 32],
            profile: "fixture".into(),
            purpose: ReleasePurpose::Synthetic,
        };
        let rendered = render_review(
            director,
            scope,
            capsule,
            &sources,
            None,
            &installation.manifest_digest,
        )?;
        ledger.approve_repository_assignment(
            director,
            scope,
            capsule,
            &Sha256::digest(rendered).into(),
            None,
        )?;
        let approved = ledger.approved_repository_assignment(director, capsule.assignment())?;
        let mut turn = 0;
        let (route, credential, fixture) =
            signin::synthetic_repository_responses(3, move |body| {
                turn += 1;
                assert!(!body.contains("PATCH-OUTSIDE-RANGE-CANARY"));
                assert!(!body.contains("READ-ONLY-CANARY"));
                let mut payload = match turn {
                    1 => {
                        assert!(!body.contains("EXACT-VISIBLE-PAGE"));
                        read.clone()
                    }
                    2 => {
                        assert!(body.contains("EXACT-VISIBLE-PAGE"));
                        response("prepare_patch", &expected)
                    }
                    3 => {
                        assert!(body.contains("quarantined_preparation"));
                        assert!(!body.contains("EXACT-VISIBLE-PAGE"));
                        response("finish", "{}")
                    }
                    _ => panic!("unexpected replay"),
                };
                payload["usage"] = json!({"input_tokens":11,"output_tokens":7,"total_tokens":18});
                Ok(vec![
                    json!({"type":"response.completed","response":payload}),
                ])
            })?;
        let approval = SubscriptionApproval::repository_fixture(
            capsule,
            &route,
            3,
            8192,
            RepositoryInferenceReview {
                oci_tool: None,
                director,
                assignment_review: approved.review_digest,
                program: scope.program.into(),
                cell: scope.cell.into(),
                package_manifest: installation.manifest_digest,
                policy: POLICY,
                expires_at: None,
                sources: approved.sources.clone(),
            },
        )?;
        ledger.approve_repository_inference(
            director,
            &approved,
            &approval,
            approval.review()?.as_bytes(),
            &installation,
        )?;
        let scratch = ScratchRoot::open_checked(&state, Some(director))?.reserve_inference(
            scope.program,
            false,
            &approval,
        )?;
        let execution = ledger.begin_repository_patch_execution(
            director,
            &approved,
            std::process::id(),
            &scratch,
        )?;
        let (mut host, mut guest) = UnixStream::pair()?;
        host.set_read_timeout(Some(Duration::from_secs(2)))?;
        let worker = std::thread::spawn(move || {
            protocol::expect(&mut guest, RUN_REPOSITORY_PATCH)?;
            run_guest_patch(&mut guest)
        });
        let mut broker = HostRepository::stage_patch(&mut host, capsule, entries)?;
        ledger.acknowledge_repository_staging(director, execution, &approved)?;
        let journal = Ledger::open_for_launch(&state)?.bind_repository_inference(
            execution,
            approval,
            &installation,
        )?;
        let mut provider = RepositoryResponsesProvider::subscription(
            route, journal, credential, capsule, entries,
        )?
        .with_stop_watch(&state, execution)?;
        assert_eq!(provider.loop_state.model, LOCAL_NATIVE_MODEL);
        let RepositoryAction::ReadRange {
            path,
            revision,
            offset,
            length,
        } = provider.turn(&mut |_| Ok(()))?
        else {
            panic!("expected approved page");
        };
        let page = broker
            .read_range(&path, revision, offset, length)?
            .ok_or("broker denied the exact page")?;
        provider.record_result(RepositoryToolResult::Read(&page))?;
        let RepositoryAction::PreparePatch(offer) = provider.turn(&mut |_| Ok(()))? else {
            panic!("expected granted atomic patch");
        };
        let receipt = offer.with_patches(|files| broker.prepare_patch(files))?;
        provider.record_result(RepositoryToolResult::PatchPrepared(receipt))?;
        assert_eq!(provider.turn(&mut |_| Ok(()))?, RepositoryAction::Complete);
        let confirmed = broker.complete_patch()?;
        worker
            .join()
            .map_err(|_| "patch TLS broker fixture panicked")??;
        let _manifest =
            ledger.stage_repository_patch_candidate(director, execution, &confirmed, || true)?;
        assert!(
            ledger
                .published_repository_patch(director, execution)
                .is_err()
        );
        fixture.join().map_err(|_| "patch TLS fixture panicked")??;
        assert_eq!(ledger.inference_usage(execution)?.completed_requests, 3);
        Ok(())
    }

    fn capsule(contract: &[u8], base: &[u8]) -> RepositoryCapsule {
        let contract = RepositoryInput::new(
            RepositoryPath::new("contract.txt").unwrap(),
            NamedSourceRevision::new("contract", 4).unwrap(),
            Sha256::digest(contract).into(),
        );
        let rule = RepositoryInput::new(
            RepositoryPath::new("src/module.rs").unwrap(),
            NamedSourceRevision::new("module", 2).unwrap(),
            Sha256::digest(base).into(),
        );
        let output = RepositoryOutput::new(rule.path().clone(), 6, *rule.sha256()).unwrap();
        RepositoryCapsule::new(1, output, vec![contract, rule], "One reviewed edit.").unwrap()
    }

    fn new(capsule: &RepositoryCapsule) -> RepositoryResponses<'_> {
        RepositoryResponses::new(
            capsule,
            &[
                (capsule.inputs()[1].source(), BASE),
                (capsule.inputs()[0].source(), CONTRACT),
            ],
            "test-approved-model",
        )
        .unwrap()
    }

    fn response(name: &str, args: &str) -> Value {
        json!({
            "status": "completed",
            "output": [{"type": "reasoning"}, {
                "type": "function_call", "namespace": WORKSPACE_NAMESPACE,
                "call_id": "test-call", "name": name, "arguments": args,
            }],
        })
    }

    #[test]
    fn catalog_review_request_is_explicit_and_is_not_an_activation() -> io::Result<()> {
        let capsule = capsule(CONTRACT, BASE);
        let args = r#"{"key":"format.json-formatter","justification":"Format the fixture"}"#;
        let mut off = new(&capsule);
        let mut enabled = new(&capsule).with_catalog_review(true)?;
        assert_ne!(off.initial_request()?, enabled.initial_request()?);
        assert!(
            off.accept_response(&response("request_catalog_review", args))
                .is_err()
        );
        for unsafe_args in [
            r#"{"key":"https://example.test/tool","justification":"Fetch it"}"#,
            r#"{"key":"format.json-formatter","justification":"Try the tool","install":"tool"}"#,
            r#"{"key":"format.json-formatter","justification":"  "}"#,
        ] {
            assert!(
                enabled
                    .accept_response(&response("request_catalog_review", unsafe_args))
                    .is_err()
            );
        }
        assert!(matches!(
            enabled.accept_response(&response("request_catalog_review", args))?,
            RepositoryAction::RequestCatalogReview(_)
        ));
        enabled.record_result(1, RepositoryToolResult::CatalogReviewRecorded)?;
        assert!(!enabled.tool_active);
        assert!(
            enabled
                .accept_response(&response("request_environment_tool", args))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn elf_observation_is_argument_free_and_bounded_after_exact_activation() -> io::Result<()> {
        use area51::{hangar_environment::BundledTool, repository_capsule::OpaqueInput};
        let digest = Sha256::digest(b"private-synthetic").into();
        let grant = OpaqueInput::new(RepositoryPath::new("opaque-fixture.elf")?, digest, 128)?;
        let capsule = capsule(CONTRACT, BASE).with_opaque_input(grant)?;
        let mut model = new(&capsule).with_environment_tool(Some(BundledTool::ElfMain))?;
        model.reviewed_result_limit = Some(1);
        let tools_on_wire = |body: &[u8]| -> io::Result<Vec<String>> {
            let parsed: Value = serde_json::from_slice(body)?;
            Ok(parsed["tools"][0]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tool| tool["name"].as_str().unwrap().to_owned())
                .collect())
        };
        let initial = String::from_utf8(model.initial_request()?).unwrap();
        assert!(!initial.contains("opaque-fixture.elf") && !initial.contains(&digest_hex(&digest)));
        assert!(
            model
                .accept_response(&response("analyze_opaque_elf", "{}"))
                .is_err()
        );
        assert!(
            model
                .accept_response(&response(
                    "request_environment_tool",
                    r#"{"key":"checksum.sha256","justification":"Try another tool"}"#
                ))
                .is_err()
        );
        model.accept_response(&response(
            "request_environment_tool",
            r#"{"key":"inspect.elf-main","justification":"Inspect the assigned ELF"}"#,
        ))?;
        model.record_result(1, RepositoryToolResult::ToolActivated)?;
        let tools = tools_on_wire(model.prepare_request()?.body())?;
        assert!(tools.iter().any(|tool| tool == "analyze_opaque_elf"));
        assert!(
            !tools
                .iter()
                .any(|tool| matches!(tool.as_str(), "request_environment_tool" | "finish"))
        );
        assert!(
            model
                .accept_response(&response("analyze_opaque_elf", r#"{"path":"other.elf"}"#))
                .is_err()
        );
        assert!(
            model
                .accept_response(&response("checksum_opaque", "{}"))
                .is_err()
        );
        assert!(matches!(
            model.accept_response(&response("analyze_opaque_elf", "{}"))?,
            RepositoryAction::AnalyzeOpaqueElf
        ));
        assert!(
            model
                .record_result(
                    2,
                    RepositoryToolResult::OpaqueElfAnalysis(b"\x1b[31m".to_vec())
                )
                .is_err()
        );
        model.record_result(
            2,
            RepositoryToolResult::OpaqueElfAnalysis(b"synthetic observation\n".to_vec()),
        )?;
        let request = model.prepare_request()?;
        let tools = tools_on_wire(request.body())?;
        assert!(tools.iter().any(|tool| tool == "replace_file"));
        assert!(!tools.iter().any(|tool| matches!(
            tool.as_str(),
            "request_environment_tool" | "analyze_opaque_elf" | "finish"
        )));
        assert_eq!(model.initial_request()?, initial.as_bytes());
        assert!(
            request
                .require_environment_result_authority(Some(BundledTool::ElfMain), false)
                .is_err()
        );
        assert!(
            request
                .require_environment_result_authority(Some(BundledTool::ElfImports), true)
                .is_err()
        );
        request.require_environment_result_authority(Some(BundledTool::ElfMain), true)?;
        let mut policy = crate::responses::RepositoryToolResultPolicy {
            tool: BundledTool::ElfMain.key().to_owned(),
            projection: crate::responses::ToolResultProjection::BoundedUtf8TextV1,
            max_bytes: 128,
            max_results: 1,
            expires_at: 100,
        };
        let projected = request
            .environment_result_disclosure(Some(BundledTool::ElfMain), false, Some(&policy))?
            .unwrap();
        assert_eq!(projected.bytes, b"synthetic observation\n".len());
        assert_eq!(
            projected.digest,
            <[u8; 32]>::from(Sha256::digest(b"synthetic observation\n"))
        );
        policy.max_bytes = 8;
        assert!(
            request
                .environment_result_disclosure(Some(BundledTool::ElfMain), false, Some(&policy))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn hosted_checksum_projection_rejects_extra_content_and_crossed_calls() -> io::Result<()> {
        let capsule = capsule(CONTRACT, BASE);
        let mut model = new(&capsule).with_environment_tool(Some(BundledTool::Sha256))?;
        model.accept_response(&response(
            "request_environment_tool",
            r#"{"key":"checksum.sha256","justification":"Check synthetic source"}"#,
        ))?;
        model.record_result(1, RepositoryToolResult::ToolActivated)?;
        let path = capsule.inputs()[0].path().as_str();
        let revision = capsule.inputs()[0].source().revision();
        model.accept_response(&response(
            "checksum_with_tool",
            &json!({"path":path,"revision":revision}).to_string(),
        ))?;
        let checksum: [u8; 32] = *capsule.inputs()[0].sha256();
        model.record_result(2, RepositoryToolResult::ToolChecksum(checksum))?;
        let mut request = model.prepare_request()?;
        request.require_environment_result_authority(Some(BundledTool::Sha256), false)?;
        let mut policy = crate::responses::RepositoryToolResultPolicy {
            tool: BundledTool::Sha256.key().to_owned(),
            projection: crate::responses::ToolResultProjection::VerifiedSha256V1,
            max_bytes: 64,
            max_results: 1,
            expires_at: 100,
        };
        let disclosed = request
            .environment_result_disclosure(Some(BundledTool::Sha256), false, Some(&policy))?
            .unwrap();
        assert_eq!(disclosed.bytes, 64);
        assert_eq!(
            disclosed.digest,
            <[u8; 32]>::from(Sha256::digest(digest_hex(&checksum).as_bytes()))
        );
        policy.max_bytes = 63;
        assert!(
            request
                .environment_result_disclosure(Some(BundledTool::Sha256), false, Some(&policy))
                .is_err()
        );
        policy.max_bytes = 64;
        policy.projection = crate::responses::ToolResultProjection::BoundedUtf8TextV1;
        assert!(
            request
                .environment_result_disclosure(Some(BundledTool::Sha256), false, Some(&policy))
                .is_err()
        );
        assert!(
            request
                .require_environment_result_authority(Some(BundledTool::CObject), false)
                .is_err()
        );
        let mut wire: Value = serde_json::from_slice(request.body())?;
        let output = wire["input"].as_array_mut().unwrap().last_mut().unwrap();
        let mut projection: Value = serde_json::from_str(output["output"].as_str().unwrap())?;
        projection["raw_bytes"] = json!("synthetic-canary");
        output["output"] = json!(projection.to_string());
        request.body = serde_json::to_vec(&wire)?;
        assert!(
            request
                .require_environment_result_authority(Some(BundledTool::Sha256), false)
                .is_err()
        );
        let output = wire["input"].as_array_mut().unwrap().last_mut().unwrap();
        projection.as_object_mut().unwrap().remove("raw_bytes");
        output["output"] = json!(projection.to_string());
        output["call_id"] = json!("crossed-call");
        request.body = serde_json::to_vec(&wire)?;
        assert!(
            request
                .require_environment_result_authority(Some(BundledTool::Sha256), false)
                .is_err()
        );
        let items = wire["input"].as_array_mut().unwrap();
        let mut earlier = items.last().unwrap().clone();
        earlier["call_id"] = json!("test-call");
        *items.last_mut().unwrap() = earlier.clone();
        items.insert(1, earlier);
        request.body = serde_json::to_vec(&wire)?;
        assert!(
            request
                .require_environment_result_authority(Some(BundledTool::Sha256), false)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn opaque_observation_allows_only_the_activated_exact_window() -> io::Result<()> {
        use area51::{hangar_environment::BundledTool, repository_capsule::OpaqueInput};
        let reference = b"HIDDEN\0\xff\x18\x82TRAIL";
        let observation = &reference[6..10];
        let reference_digest = Sha256::digest(reference).into();
        let grant = OpaqueInput::new(
            RepositoryPath::new("private-file.bin")?,
            reference_digest,
            reference.len(),
        )?
        .with_window(6, 4, Sha256::digest(observation).into())?;
        let capsule = capsule(CONTRACT, BASE).with_opaque_input(grant)?;
        let mut model = new(&capsule).with_environment_tool(Some(BundledTool::ByteWindow))?;
        let initial = String::from_utf8(model.initial_request()?).unwrap();
        assert!(
            !initial.contains("private-file.bin")
                && !initial.contains(&digest_hex(&reference_digest))
        );
        assert!(
            model
                .accept_response(&response("observe_opaque", "{}"))
                .is_err()
        );
        model.accept_response(&response(
            "request_environment_tool",
            r#"{"key":"inspect.byte-window","justification":"Read the authorized observation"}"#,
        ))?;
        model.record_result(1, RepositoryToolResult::ToolActivated)?;
        assert!(
            model
                .accept_response(&response("observe_opaque", r#"{"offset":0,"length":10}"#))
                .is_err()
        );
        assert!(
            model
                .accept_response(&response("checksum_opaque", "{}"))
                .is_err()
        );
        assert_eq!(
            model.accept_response(&response("observe_opaque", "{}"))?,
            RepositoryAction::ObserveOpaque
        );
        assert!(
            model
                .record_result(
                    2,
                    RepositoryToolResult::OpaqueObservation(reference.to_vec())
                )
                .is_err()
        );
        assert!(
            model
                .record_result(2, RepositoryToolResult::OpaqueObservation(vec![0; 4]))
                .is_err()
        );
        model.record_result(
            2,
            RepositoryToolResult::OpaqueObservation(observation.to_vec()),
        )?;
        let body = String::from_utf8(model.request()?).unwrap();
        assert!(body.contains("00ff1882") && !body.contains("HIDDEN") && !body.contains("TRAIL"));
        Ok(())
    }

    #[test]
    fn repository_model_cutover_requires_the_reviewed_target_note_and_latest_seal() -> io::Result<()>
    {
        let capsule = capsule(CONTRACT, BASE);
        let note = "Synthetic checkpoint detail that must not be echoed before restore.";
        let policy = super::super::RepositoryCutoverRecipient {
            target: [1; 32],
            note_sha256: Sha256::digest(note.as_bytes()).into(),
        };
        let target = digest_hex(&policy.target);
        let seal = [2; 32];
        let stage = |target: &str, note: &str| {
            response(
                "stage_environment_change",
                &json!({"target":target,"note":note,"no_work":false}).to_string(),
            )
        };
        let apply = |target: &str, seal: [u8; 32]| {
            response(
                "apply_environment_change",
                &json!({"target":target,"seal":digest_hex(&seal)}).to_string(),
            )
        };
        let mut denied = new(&capsule);
        assert!(denied.accept_response(&stage(&target, note)).is_err());
        let mut reviewed = new(&capsule).with_cutover(Some(policy))?;
        assert!(reviewed.accept_response(&apply(&target, seal)).is_err());
        assert!(
            reviewed
                .accept_response(&stage(&digest_hex(&[9; 32]), note))
                .is_err()
        );
        assert!(
            reviewed
                .accept_response(&stage(&target, "changed note"))
                .is_err()
        );
        assert!(matches!(
            reviewed.accept_response(&stage(&target, note))?,
            RepositoryAction::StageEnvironment { no_work: false, .. }
        ));
        reviewed.record_result(1, RepositoryToolResult::CutoverStaged(seal))?;
        let body = reviewed.request()?;
        assert!(!std::str::from_utf8(&body).unwrap().contains(note));
        assert!(reviewed.accept_response(&apply(&target, [3; 32])).is_err());
        assert!(
            reviewed
                .accept_response(&apply(&digest_hex(&[9; 32]), seal))
                .is_err()
        );
        assert_eq!(
            reviewed.accept_response(&apply(&target, seal))?,
            RepositoryAction::ApplyEnvironment { seal }
        );
        Ok(())
    }

    #[test]
    fn repository_sse_distinguishes_line_event_stream_limits_and_exact_eof() {
        fn reject(stream: &str) -> String {
            read_repository_response(
                &mut stream.as_bytes(),
                true,
                RepositoryStreamLimits::LEGACY,
                &mut |_| panic!("uncompleted stream must not emit an action"),
            )
            .unwrap_err()
            .to_string()
        }

        let line = format!(": provider-private-{}\n", "x".repeat(MAX_LINE_BYTES));
        let line_error = reject(&line);
        assert!(line_error.contains("event line limit exceeded"));
        assert!(line_error.contains(&format!("{} bytes observed", MAX_LINE_BYTES + 1)));
        assert!(!line_error.contains("provider-private"));

        let fragment = format!("data: {}\n", "z".repeat(MAX_EVENT_BYTES / 2));
        assert!(reject(&fragment.repeat(2)).contains("assembled event limit exceeded"));

        let bounded_line_bytes = MAX_LINE_BYTES / 2;
        let comment = format!(":{}\n", "z".repeat(bounded_line_bytes - 2));
        assert_eq!(comment.len(), bounded_line_bytes);
        let mut exact_aggregate = comment.repeat(MAX_STREAM_BYTES / bounded_line_bytes);
        let eof = reject(&exact_aggregate);
        assert!(eof.contains("stream ended before completion"));
        assert!(eof.contains(&format!("{} bytes observed", MAX_STREAM_BYTES)));
        exact_aggregate.push(':');
        let aggregate_error = reject(&exact_aggregate);
        assert!(aggregate_error.contains("aggregate stream limit exceeded"));
        assert!(aggregate_error.contains(&format!("{} bytes observed", MAX_STREAM_BYTES + 1)));
        assert!(reject("event: response.completed").contains("stream ended inside an event line"));
    }

    #[test]
    fn repository_sse_projects_only_tool_and_usage_fields_and_hides_provider_error() {
        let private = "provider-private-envelope";
        let metadata = private.repeat((128 * 1024 / private.len()) + 1);
        let mut completed = response("finish", "{}");
        completed["instructions"] = json!(metadata);
        completed["output"][0]["summary"] = json!([{"type": "summary_text", "text": metadata}]);
        completed["output"][1]["provider_only"] = json!(metadata);
        completed["usage"] = json!({"input_tokens": 3, "output_tokens": 2, "total_tokens": 5,
            "input_tokens_details": {"provider_only": private}});
        let earlier = json!({"type": "response.created", "response": {"instructions": metadata}});
        let completed = json!({"type": "response.completed", "response": completed});
        let stream = format!("data: {earlier}\n\ndata: {completed}\n\n");
        let mut emit = |_: ModelEvent<'_>| panic!("metadata must not emit model text");
        let terminal = read_repository_response(
            &mut stream.as_bytes(),
            true,
            RepositoryStreamLimits::LEGACY,
            &mut emit,
        )
        .unwrap();
        assert_eq!(terminal["output"][0], json!({"type": "reasoning"}));
        assert_eq!(terminal["output"][1]["name"], "finish");
        assert_eq!(
            terminal["usage"],
            json!({"input_tokens": 3, "output_tokens": 2, "total_tokens": 5})
        );
        assert!(!terminal.to_string().contains(private));
        let failed = format!("data: {{\"type\":\"error\",\"message\":\"{private}\"}}\n\n");
        let error = read_repository_response(
            &mut failed.as_bytes(),
            true,
            RepositoryStreamLimits::LEGACY,
            &mut emit,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("provider did not complete the turn")
        );
        assert!(!error.to_string().contains(private));

        struct InterruptedBody;
        impl Read for InterruptedBody {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "provider-private-envelope",
                ))
            }
        }
        let partial = &b"data: "[..];
        let mut reader = io::BufReader::new(partial.chain(InterruptedBody));
        let error =
            read_repository_response(&mut reader, true, RepositoryStreamLimits::LEGACY, &mut emit)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(error.to_string().contains("stream read failed (6 bytes"));
        assert!(!error.to_string().contains(private));
    }

    #[test]
    fn repository_approval_binds_external_and_fixture_purposes_separately() {
        use super::super::{RepositoryInferenceReview, SubscriptionApproval};
        use crate::budget_policy::MIN_MODEL_TOKEN_ALLOWANCE;
        use crate::{ledger::ReviewedNamedSource, signin};

        let capsule = capsule(CONTRACT, BASE);
        let review = RepositoryInferenceReview {
            oci_tool: None,
            director: [1; 16],
            assignment_review: [2; 32],
            package_manifest: [3; 32],
            policy: 44,
            program: "Development fixture".into(),
            cell: "Synthetic module".into(),
            expires_at: Some(600),
            sources: capsule
                .inputs()
                .iter()
                .zip([CONTRACT, BASE])
                .map(|(input, bytes)| ReviewedNamedSource {
                    target: input.source().clone(),
                    body: str::from_utf8(bytes).unwrap().into(),
                    digest: *input.sha256(),
                    checkpoint_origin: None,
                })
                .collect(),
        };
        let live = signin::host_inference_route(None);
        let fixture = signin::host_inference_route(Some((32100, b"offline synthetic pin")))
            .with_local_fixture_certificate(b"offline synthetic pin");
        let make = |account| {
            SubscriptionApproval::new_repository(
                &capsule,
                account,
                "test-approved-model",
                &live,
                3,
                MIN_MODEL_TOKEN_ALLOWANCE,
                review.clone(),
            )
            .unwrap()
        };
        let one = make("selected-approval-account");
        let two = make("crossed-account");
        assert_eq!(one.limits(), (3, 8_192));
        for too_small in [4_096, MIN_MODEL_TOKEN_ALLOWANCE - 1] {
            let result = SubscriptionApproval::new_repository(
                &capsule,
                "selected-approval-account",
                "test-approved-model",
                &live,
                3,
                too_small,
                review.clone(),
            );
            assert!(matches!(result, Err(error) if error.to_string().contains("8192")));
        }
        assert_ne!(one.review().unwrap(), two.review().unwrap());
        assert!(
            one.review()
                .unwrap()
                .contains("approved external disclosure")
        );
        assert_eq!(one.capsule_bytes(), capsule.encode().unwrap());
        assert!(
            one.clone()
                .with_protected_issuance([0; 16])
                .review()
                .is_err()
        );
        let request = new(&capsule).prepare_request().unwrap();
        assert_eq!(
            Some(request.initial_request_sha256()),
            one.repository_initial_request_sha256()
        );
        assert!(
            SubscriptionApproval::new_repository(
                &capsule,
                "selected-approval-account",
                "test-approved-model",
                &fixture,
                3,
                MIN_MODEL_TOKEN_ALLOWANCE,
                review.clone()
            )
            .is_err()
        );
        assert!(
            SubscriptionApproval::repository_fixture(&capsule, &live, 3, 4096, review.clone())
                .is_err()
        );
        let local =
            SubscriptionApproval::repository_fixture(&capsule, &fixture, 3, 4096, review).unwrap();
        assert!(
            local
                .review()
                .unwrap()
                .contains("synthetic repository loopback fixture")
        );
        assert_ne!(
            one.repository_initial_request_sha256(),
            local.repository_initial_request_sha256()
        );
    }

    #[test]
    fn repository_driver_streams_large_metadata_and_confirms_usage() -> crate::Result<()> {
        check_repository_stream(false, None, false, false)
    }

    #[test]
    fn repository_driver_rejects_overlong_event_before_accepting_a_tool() -> crate::Result<()> {
        check_repository_stream(true, None, false, false)
    }

    #[test]
    fn repository_auto_budget_is_reviewed_receipted_and_used() -> crate::Result<()> {
        check_repository_stream(
            false,
            Some(crate::budget_policy::BudgetMode::AutoDouble),
            false,
            false,
        )
    }

    #[test]
    fn repository_manual_budget_waits_for_director_and_rejects_replay() -> crate::Result<()> {
        check_repository_stream(
            false,
            Some(crate::budget_policy::BudgetMode::Manual),
            false,
            false,
        )
    }

    #[test]
    fn repository_auto_budget_cannot_bypass_program_token_ceiling() -> crate::Result<()> {
        check_repository_stream(
            false,
            Some(crate::budget_policy::BudgetMode::AutoRange),
            true,
            false,
        )
    }

    #[test]
    fn megabyte_paged_repository_https_discloses_only_the_confirmed_page() -> crate::Result<()> {
        check_repository_stream(false, None, false, true)
    }

    fn check_repository_stream(
        oversized: bool,
        mode: Option<crate::budget_policy::BudgetMode>,
        program_cap: bool,
        paged: bool,
    ) -> crate::Result<()> {
        use super::super::{
            LOCAL_NATIVE_MODEL, RepositoryInferenceReview, SubscriptionApproval, Usage,
        };
        use crate::{
            conformance::{POLICY, VerifiedNativeInstallation},
            director,
            director_assignment::repository::render_review,
            ledger::{Ledger, Scope},
            package_release::{InstalledGeneration, ReleasePurpose},
            scratch::ScratchRoot,
            signin,
        };
        use std::{fs, sync::Arc};

        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let director = director::with_verified_state(&state, false, |_, director| Ok(director))?;
        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Synthetic repo HTTPS fixture",
            cell: "Reviewed",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.create_cell(scope.program, "Sibling")?;
        const PAGE: &str = "approved visible page";
        const HIDDEN: &str = "RANGE-FIXTURE-OUTSIDE-APPROVED-PAGE-22";
        let mut full = Vec::new();
        let contract = if paged {
            full.extend_from_slice(PAGE.as_bytes());
            full.extend_from_slice(HIDDEN.as_bytes());
            full.resize(1024 * 1024, b'x');
            full.as_slice()
        } else {
            CONTRACT
        };
        let capsule = capsule(contract, BASE);
        let capsule = if paged {
            capsule.with_paged_model_disclosure(PAGE.len())?
        } else {
            capsule
        };
        ledger.publish_checkout_sources(
            scope,
            &[
                (capsule.inputs()[0].source(), contract),
                (capsule.inputs()[1].source(), BASE),
            ],
        )?;
        const OUTSIDE: &str = "outside-ledger-body-canary";
        ledger.publish_named_source(
            Scope {
                program: scope.program,
                cell: "Sibling",
            },
            capsule.inputs()[0].source(),
            OUTSIDE,
        )?;
        let names = capsule
            .inputs()
            .iter()
            .map(|input| input.source().clone())
            .collect::<Vec<_>>();
        let sources = ledger.reviewable_repository_sources(scope, &names)?;
        let package = temporary.path().join("installation");
        fs::create_dir(&package)?;
        let installation = VerifiedNativeInstallation {
            generation: Arc::new(InstalledGeneration::acquire(&package)?),
            path: package,
            manifest_digest: [2; 32],
            profile: "fixture".into(),
            purpose: ReleasePurpose::Synthetic,
        };
        let review = render_review(
            director,
            scope,
            &capsule,
            &sources,
            None,
            &installation.manifest_digest,
        )?;
        ledger.approve_repository_assignment(
            director,
            scope,
            &capsule,
            &Sha256::digest(review).into(),
            None,
        )?;
        let approved = ledger.approved_repository_assignment(director, capsule.assignment())?;
        let entries = crate::ledger::source_bundle_entries(&approved.sources);
        let initial_tokens = if mode.is_some() { 30 } else { 100 };
        let policy = mode.map(|mode| BudgetPolicy {
            mode,
            max_total_tokens: 80,
            max_requests: 2,
        });
        let mut expected = RepositoryResponses::new(&capsule, &entries, LOCAL_NATIVE_MODEL)?;
        if let Some(policy) = policy {
            expected = expected.with_budget(initial_tokens, policy)?;
        }
        let expected_first = expected.initial_request()?;
        if program_cap {
            ledger.set_program_inference_token_limit(scope.program, 40)?;
        }
        let expected_output = digest_hex(&Sha256::digest(EDIT));
        let base = digest_hex(capsule.output().base_sha256());
        let mut turn = 0;
        let metadata_bytes = if oversized {
            MAX_LINE_BYTES
        } else {
            128 * 1024 + 4096
        };
        let provider_metadata = "m".repeat(metadata_bytes);
        let expected_requests = if oversized || program_cap {
            1
        } else if mode.is_some() || paged {
            3
        } else {
            2
        };
        let test_timeout_extension = mode == Some(crate::budget_policy::BudgetMode::AutoDouble);
        let (route, credential, fixture) = signin::synthetic_repository_responses(
            expected_requests,
            move |body| {
                turn += 1;
                assert!(!body.contains(OUTSIDE));
                assert!(!body.contains(HIDDEN));
                assert!(!body.contains(provider_metadata.as_str()));
                if turn == 1 {
                    assert_eq!(body.as_bytes(), expected_first);
                }
                if paged && turn == 1 {
                    assert!(!body.contains(PAGE));
                }
                let mut response = if paged && turn == 1 {
                    response(
                        "read_range",
                        &json!({"path":"contract.txt","revision":4,"offset":0,"length":PAGE.len()})
                            .to_string(),
                    )
                } else if mode.is_some() && turn == 1 {
                    response("request_token_budget", &json!({"total_tokens":60,
                        "justification":"The next turns write the reviewed file and confirm completion."}).to_string())
                } else if turn == if mode.is_some() || paged { 2 } else { 1 } {
                    if test_timeout_extension {
                        // This later provider response cannot pass the original two-second request limit.
                        std::thread::sleep(std::time::Duration::from_millis(2_250));
                    }
                    if paged {
                        let request: Value = serde_json::from_str(body)?;
                        let result: Value =
                            serde_json::from_str(request["input"][2]["output"].as_str().unwrap())?;
                        assert_eq!(result["contents"], PAGE);
                        assert_eq!(result["remaining_source_bytes"], 0);
                    }
                    if mode.is_some() {
                        let request: Value = serde_json::from_str(body)?;
                        let result: Value =
                            serde_json::from_str(request["input"][2]["output"].as_str().unwrap())?;
                        assert_eq!(result["status"], "budget_approved");
                        assert_eq!(result["budget"]["confirmed_tokens"], 18);
                        assert_eq!(result["budget"]["threshold"], 60);
                    }
                    response(
                        "replace_file",
                        &json!({
                            "path": "src/module.rs", "revision": 6,
                            "base_sha256": base, "contents": EDIT,
                        })
                        .to_string(),
                    )
                } else {
                    let request: Value = serde_json::from_str(body)?;
                    let result: Value =
                        serde_json::from_str(request["input"][2]["output"].as_str().unwrap())?;
                    assert_eq!(result["sha256"], expected_output);
                    response("finish", "{}")
                };
                response["usage"] =
                    json!({"input_tokens": 11, "output_tokens": 7, "total_tokens": 18});
                // Terminal provider metadata is discarded rather than echoed into the next request.
                response["instructions"] = json!(provider_metadata);
                Ok(vec![
                    json!({"type": "response.completed", "response": response}),
                ])
            },
        )?;
        let mut approval = SubscriptionApproval::repository_fixture(
            &capsule,
            &route,
            if mode.is_some() || paged { 3 } else { 2 },
            initial_tokens,
            RepositoryInferenceReview {
                oci_tool: None,
                director,
                assignment_review: approved.review_digest,
                program: scope.program.into(),
                cell: scope.cell.into(),
                package_manifest: installation.manifest_digest,
                policy: POLICY,
                expires_at: approved.expires_at,
                sources: approved.sources.clone(),
            },
        )?;
        if let Some(policy) = policy {
            approval = approval.with_repository_budget(policy)?;
        }
        if test_timeout_extension {
            approval = approval.with_repository_timing(crate::budget_policy::RepositoryTiming {
                request_seconds: 2,
                worker_seconds: 20,
                after_token_extension_seconds: Some(8),
            })?;
            assert!(
                approval
                    .review()?
                    .contains("timeout after token extension Some(8) seconds")
            );
        }
        ledger.approve_repository_inference(
            director,
            &approved,
            &approval,
            approval.review()?.as_bytes(),
            &installation,
        )?;
        let scratch = ScratchRoot::open_checked(&state, Some(director))?.reserve_inference(
            scope.program,
            false,
            &approval,
        )?;
        let execution =
            ledger.begin_repository_execution(director, &approved, std::process::id(), &scratch)?;
        ledger.acknowledge_repository_staging(director, execution, &approved)?;
        let journal = Ledger::open_for_launch(&state)?.bind_repository_inference(
            execution,
            approval,
            &installation,
        )?;
        let mut provider = RepositoryResponsesProvider::subscription(
            route, journal, credential, &capsule, &entries,
        )?
        .with_stop_watch(&state, execution)?;
        if oversized {
            let error = provider
                .turn(&mut |_| panic!("unexpected streamed action"))
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("Repository Responses event line limit exceeded")
            );
            assert!(!error.to_string().contains("mmmm"));
            fixture
                .join()
                .map_err(|_| "repository loopback server panicked")??;
            assert_eq!(
                ledger.inference_usage(execution)?,
                Usage {
                    input: 0,
                    output: 0,
                    completed_requests: 0,
                    unconfirmed_requests: 1,
                }
            );
            assert!(ledger.repository_artifact(execution).is_err());
            return Ok(());
        }
        if let Some(mode) = mode {
            let RepositoryAction::RequestBudget {
                total_tokens,
                justification,
            } = provider.turn(&mut |_| Ok(()))?
            else {
                panic!("expected an opted-in budget request");
            };
            assert_eq!(total_tokens, 60);
            let (request, decision) = provider.request_budget(total_tokens, &justification)?;
            if mode == crate::budget_policy::BudgetMode::Manual {
                assert_eq!(decision, BudgetDecision::Waiting);
                assert_eq!(ledger.inference_usage(execution)?.completed_requests, 1);
                assert!(ledger.decide_budget_request(request, Some(61)).is_err());
                assert_eq!(provider.budget_decision(request)?, BudgetDecision::Waiting);
                ledger.decide_budget_request(request, Some(60))?;
                assert!(ledger.decide_budget_request(request, Some(59)).is_err());
            } else {
                assert_eq!(decision, BudgetDecision::Approved(60));
                assert!(ledger.decide_budget_request(request, Some(60)).is_err());
            }
            assert!(provider.request_budget(61, "replayed receipt").is_err());
            provider.record_result(RepositoryToolResult::Budget(
                provider.budget_decision(request)?,
            ))?;
            if program_cap {
                assert!(
                    provider
                        .turn(&mut |_| Ok(()))
                        .unwrap_err()
                        .to_string()
                        .contains("Program")
                );
                assert_eq!(ledger.inference_usage(execution)?.completed_requests, 1);
                fixture
                    .join()
                    .map_err(|_| "repository loopback server panicked")??;
                return Ok(());
            }
        }
        if paged {
            assert!(matches!(provider.turn(&mut |_| Ok(()))?,
                RepositoryAction::ReadRange { offset:0, length, .. } if length == PAGE.len()));
            // An altered result must not populate the next HTTP request.
            assert!(
                provider
                    .record_result(RepositoryToolResult::Read(HIDDEN.as_bytes()))
                    .is_err()
            );
            provider.record_result(RepositoryToolResult::Read(PAGE.as_bytes()))?;
            assert!(
                provider
                    .record_result(RepositoryToolResult::Read(PAGE.as_bytes()))
                    .is_err()
            );
        }
        assert!(matches!(
            provider.turn(&mut |_| Ok(()))?,
            RepositoryAction::Replace {contents, ..} if contents == EDIT.as_bytes()
        ));
        provider.record_result(RepositoryToolResult::Replaced)?;
        assert_eq!(provider.turn(&mut |_| Ok(()))?, RepositoryAction::Complete);
        fixture
            .join()
            .map_err(|_| "repository loopback server panicked")??;
        assert_eq!(
            ledger.inference_usage(execution)?,
            Usage {
                input: if mode.is_some() || paged { 33 } else { 22 },
                output: if mode.is_some() || paged { 21 } else { 14 },
                completed_requests: if mode.is_some() || paged { 3 } else { 2 },
                unconfirmed_requests: 0,
            }
        );
        Ok(())
    }

    #[test]
    fn repository_request_binds_exact_material_and_tool_set() {
        let capsule = capsule(CONTRACT, BASE);
        assert!(
            RepositoryResponses::new(
                &capsule,
                &[
                    (capsule.inputs()[0].source(), b"modified"),
                    (capsule.inputs()[1].source(), BASE)
                ],
                "test-approved-model"
            )
            .is_err()
        );
        assert!(
            RepositoryResponses::new(
                &capsule,
                &[(capsule.inputs()[0].source(), CONTRACT)],
                "test-approved-model"
            )
            .is_err()
        );

        let body = new(&capsule).request().unwrap();
        let request: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(request["model"], "test-approved-model");
        assert_eq!(request["store"], false);
        assert_eq!(request["stream"], true);
        assert_eq!(request["parallel_tool_calls"], false);
        let input: Value =
            serde_json::from_str(request["input"][0]["content"].as_str().unwrap()).unwrap();
        assert_eq!(input["brief"], capsule.brief());
        assert_eq!(input["reviewed_inputs"].as_array().unwrap().len(), 2);
        assert_eq!(
            input["reviewed_inputs"][0]["contents"],
            str::from_utf8(CONTRACT).unwrap()
        );
        assert_eq!(
            input["reviewed_inputs"][1]["contents"],
            str::from_utf8(BASE).unwrap()
        );
        assert_eq!(input["reviewed_output"]["revision"], 6);
        let tools = request["tools"][0]["tools"].as_array().unwrap();
        let names: Vec<_> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["read_file", "replace_file", "finish"]);
        assert_eq!(
            tools[1]["parameters"]["properties"]["contents"]["minLength"],
            1
        );

        let large = "\n".repeat(MAX_ARTIFACT_BYTES);
        let capsule = self::capsule(large.as_bytes(), large.as_bytes());
        let entries = [
            (capsule.inputs()[0].source(), large.as_bytes()),
            (capsule.inputs()[1].source(), large.as_bytes()),
        ];
        let oversized =
            RepositoryResponses::new(&capsule, &entries, "test-approved-model").unwrap();
        assert!(oversized.request().is_err());
    }

    #[test]
    fn repository_read_requires_exact_scope_and_verified_result() {
        let capsule = capsule(CONTRACT, BASE);
        let mut native = new(&capsule);
        for args in [
            r#"{"path":"../contract.txt","revision":4}"#,
            r#"{"path":"sibling.rs","revision":4}"#,
            r#"{"path":"contract.txt","revision":2}"#,
            r#"{"path":"contract.txt","path":"different.txt","revision":4}"#,
            r#"{"path":"contract.txt","revision":4,"unexpected":true}"#,
            r#"["contract.txt",4]"#,
        ] {
            assert!(
                native
                    .accept_response(&response("read_file", args))
                    .is_err(),
                "{args}"
            );
        }
        let exact = response("read_file", r#"{"path":"contract.txt","revision":4}"#);
        let mut foreign = exact.clone();
        foreign["output"][1]["namespace"] = json!("archive");
        assert!(native.accept_response(&foreign).is_err());
        let mut parallel = exact.clone();
        parallel["output"]
            .as_array_mut()
            .unwrap()
            .push(exact["output"][1].clone());
        assert!(native.accept_response(&parallel).is_err());
        assert!(
            native
                .accept_response(&response("archive_read", "{}"))
                .is_err()
        );

        assert_eq!(
            native.accept_response(&exact).unwrap(),
            RepositoryAction::Read {
                path: RepositoryPath::new("contract.txt").unwrap(),
                revision: 4
            },
        );
        assert!(
            native
                .record_result(1, RepositoryToolResult::Read(b"substituted"))
                .is_err()
        );
        assert!(native.prepare_request().is_err());
        native
            .record_result(1, RepositoryToolResult::Read(CONTRACT))
            .unwrap();
        let subsequent = native.prepare_request().unwrap();
        let initial = new(&capsule).prepare_request().unwrap();
        assert_eq!(subsequent.completed_turns(), 1);
        assert_eq!(initial.completed_turns(), 0);
        assert_eq!(initial.previous_request(), None);
        assert_eq!(subsequent.previous_request(), Some(1));
        assert_eq!(
            subsequent.initial_request_sha256(),
            initial.initial_request_sha256()
        );
        assert_ne!(subsequent.body(), initial.body());
        let body: Value = serde_json::from_slice(subsequent.body()).unwrap();
        let result: Value =
            serde_json::from_str(body["input"][2]["output"].as_str().unwrap()).unwrap();
        assert_eq!(result["path"], "contract.txt");
        assert_eq!(result["contents"], str::from_utf8(CONTRACT).unwrap());
        assert_eq!(body["input"][2]["call_id"], "test-call");
    }

    #[test]
    fn larger_model_replacement_preserves_escaped_bytes_without_looser_grants() -> io::Result<()> {
        let legacy = capsule(CONTRACT, BASE);
        let previous = legacy.output();
        let limit = 24 * 1024;
        let capsule = RepositoryCapsule::new(
            legacy.assignment(),
            RepositoryOutput::with_max_bytes(
                previous.path().clone(),
                previous.revision(),
                *previous.base_sha256(),
                limit,
            )?,
            legacy.inputs().to_vec(),
            legacy.brief(),
        )?;
        let mut native = new(&capsule);
        let grant = capsule.output();
        let args = |size| {
            json!({
                "path":grant.path().as_str(),"revision":grant.revision(),
                "base_sha256":digest_hex(grant.base_sha256()),"contents":"\n".repeat(size),
            })
            .to_string()
        };
        let oversized = response("replace_file", &args(limit + 1));
        assert!(
            native
                .accept_response(&oversized)
                .unwrap_err()
                .to_string()
                .contains("approved output byte budget")
        );
        assert!(
            new(&legacy)
                .accept_response(&response("replace_file", &args(limit)))
                .is_err()
        );
        assert!(matches!(
            native.accept_response(&response("replace_file", &args(limit)))?,
            RepositoryAction::Replace { contents, .. } if contents == vec![b'\n';limit]
        ));
        native.record_result(1, RepositoryToolResult::Replaced)?;
        let next = native.prepare_request()?;
        assert!(next.body().len() > MAX_SUBSCRIPTION_REQUEST_BYTES);
        assert!(next.body().len() <= request_byte_limit(&capsule));
        assert_eq!(
            native.accept_response(&response("finish", "{}"))?,
            RepositoryAction::Complete
        );
        Ok(())
    }

    #[test]
    fn implementation_only_projects_spec_and_rejects_source_reads() -> io::Result<()> {
        use crate::ledger::repository_implementation::ImplementationSpec;

        let spec_text = "Return 22 for the input 11.";
        for paged in [false, true] {
            let capsule = capsule(CONTRACT, BASE);
            let capsule = if paged {
                capsule.with_paged_model_disclosure(100)?
            } else {
                capsule
            };
            let spec = ImplementationSpec {
                hosted: true,
                clearance: 50,
                assignment: capsule.assignment(),
                source: 25,
                digest: Sha256::digest(spec_text.as_bytes()).into(),
                review: [1; 32],
                expires_at: i64::MAX,
                text: spec_text.into(),
            };
            let mut native = new(&capsule).with_implementation_spec(Some(&spec))?;
            let wire = native.initial_request()?;
            let request: Value = serde_json::from_slice(&wire)?;
            let input: Value =
                serde_json::from_str(request["input"][0]["content"].as_str().unwrap())?;
            assert_eq!(input.as_object().unwrap().len(), 3);
            assert_eq!(input["approved_implementation_spec"]["text"], spec_text);
            assert_eq!(input["brief"], capsule.brief());
            assert!(input["reviewed_output"].is_object());
            assert!(
                !wire
                    .windows(b"contract.txt".len())
                    .any(|p| p == b"contract.txt")
            );
            assert_eq!(request["tools"][0]["tools"][0]["name"], "replace_file");
            assert_eq!(request["tools"][0]["tools"][1]["name"], "finish");
            assert_eq!(request["tools"][0]["tools"].as_array().unwrap().len(), 2);
            for (tool, args) in [
                ("read_file", r#"{"path":"contract.txt","revision":4}"#),
                (
                    "read_range",
                    r#"{"path":"contract.txt","revision":4,"offset":0,"length":3}"#,
                ),
            ] {
                assert!(native.accept_response(&response(tool, args)).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn paged_repository_rejects_crossed_scope_utf8_splits_and_cumulative_overrun() -> io::Result<()>
    {
        let base = "é123456789";
        let capsule = capsule(CONTRACT, base.as_bytes()).with_paged_model_disclosure(5)?;
        assert_eq!(RepositoryCapsule::from_bytes(&capsule.encode()?)?, capsule);
        let entries = [
            (capsule.inputs()[0].source(), CONTRACT),
            (capsule.inputs()[1].source(), base.as_bytes()),
        ];
        let mut native = RepositoryResponses::new(&capsule, &entries, "test-approved-model")?;
        let range = |path: &str, revision, offset, length| {
            response(
                "read_range",
                &json!({
                    "path":path,"revision":revision,"offset":offset,"length":length,
                })
                .to_string(),
            )
        };
        for request in [
            range("sibling.rs", 2, 0, 2),
            range("src/module.rs", 3, 0, 2),
            range("src/module.rs", 2, 1, 1),
            range("src/module.rs", 2, 0, MAX_MODEL_PAGE_BYTES + 1),
            range("src/module.rs", 2, usize::MAX, 3),
            response("read_file", r#"{"path":"src/module.rs","revision":2}"#),
        ] {
            assert!(native.accept_response(&request).is_err());
        }
        let valid = range("src/module.rs", 2, 0, 3);
        assert!(matches!(
            native.accept_response(&valid)?,
            RepositoryAction::ReadRange { length: 3, .. }
        ));
        native.record_result(1, RepositoryToolResult::Read("é1".as_bytes()))?;
        assert!(native.accept_response(&valid).is_err());
        let valid = range("src/module.rs", 2, 3, 2);
        native.accept_response(&valid)?;
        native.record_result(2, RepositoryToolResult::Read(b"23"))?;
        assert!(native.accept_response(&valid).is_err());
        assert_eq!(native.disclosed_bytes, 5);
        Ok(())
    }

    #[test]
    fn a_fully_escaped_page_fits_even_with_a_legacy_sized_output_budget() -> io::Result<()> {
        let body = vec![b'\n'; MAX_MODEL_PAGE_BYTES];
        let capsule = capsule(&body, BASE).with_paged_model_disclosure(body.len())?;
        let entries = [
            (capsule.inputs()[0].source(), body.as_slice()),
            (capsule.inputs()[1].source(), BASE),
        ];
        let mut state = RepositoryResponses::new(&capsule, &entries, "test-approved-model")?;
        state.accept_response(&response(
            "read_range",
            &json!({
                "path":"contract.txt", "revision":4, "offset":0, "length":body.len()
            })
            .to_string(),
        ))?;
        state.record_result(1, RepositoryToolResult::Read(&body))?;
        let outgoing = state.prepare_request()?;
        assert!(outgoing.body().len() > MAX_SUBSCRIPTION_REQUEST_BYTES);
        assert!(outgoing.body().len() <= request_byte_limit(&capsule));
        Ok(())
    }

    #[test]
    fn repository_replacement_and_completion_require_exact_action_state() {
        let capsule = capsule(CONTRACT, BASE);
        let mut native = new(&capsule);
        assert!(native.accept_response(&response("finish", "{}")).is_err());
        let digest = digest_hex(capsule.output().base_sha256());
        let args = |path: &str, revision: u32, base: &str, contents: &str| {
            json!({"path": path, "revision": revision, "base_sha256": base, "contents": contents})
                .to_string()
        };
        for invalid in [
            args("contract.txt", 6, &digest, EDIT),
            args("src/module.rs", 2, &digest, EDIT),
            args("src/module.rs", 6, &"0".repeat(64), EDIT),
            args("src/module.rs", 6, &digest, ""),
            args("src/module.rs", 6, &digest, "invalid\0text"),
            args("src/module.rs", 6, &digest, str::from_utf8(BASE).unwrap()),
            args("src/module.rs", 6, &digest, &"é".repeat(MAX_ARTIFACT_BYTES)),
        ] {
            assert!(
                native
                    .accept_response(&response("replace_file", &invalid))
                    .is_err()
            );
        }
        let valid = response("replace_file", &args("src/module.rs", 6, &digest, EDIT));
        assert!(matches!(
            native.accept_response(&valid).unwrap(),
            RepositoryAction::Replace { .. }
        ));
        native
            .record_result(1, RepositoryToolResult::Denied)
            .unwrap();
        assert!(native.accept_response(&response("finish", "{}")).is_err());
        native.accept_response(&valid).unwrap();
        native
            .record_result(2, RepositoryToolResult::Replaced)
            .unwrap();
        assert!(native.accept_response(&valid).is_err());
        assert!(
            native
                .accept_response(&response("finish", r#"{"extra":"denied"}"#))
                .is_err()
        );
        assert_eq!(
            native.accept_response(&response("finish", "{}")).unwrap(),
            RepositoryAction::Complete
        );
        assert!(native.request().is_err());
    }
}
