//! Exact repository tool context and receipts for the host Responses transport.

use std::{
    io::{self, BufRead, Read},
    path::Path,
};

use area51::{
    agent::{MAX_ARTIFACT_BYTES, ModelEvent},
    repository_capsule::{RepositoryCapsule, RepositoryPath},
    source_bundle::{self, SourceEntry},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    MAX_SUBSCRIPTION_REQUEST_BYTES, PreparedTurn, ResponsesProvider, SubscriptionCredential,
    SubscriptionRoute, WORKSPACE_NAMESPACE, invalid, valid_model_slug,
};
use crate::{ledger::InferenceJournal, package_release::digest_hex};

pub(super) const MAX_LINE_BYTES: usize = 512 * 1024;
pub(super) const MAX_EVENT_BYTES: usize = 512 * 1024;
pub(super) const MAX_STREAM_BYTES: usize = 2 * 1024 * 1024;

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
    emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
) -> io::Result<Value> {
    let mut observed = StreamObservation::default();
    let mut line = Vec::new();
    let mut data = Vec::new();
    loop {
        line.clear();
        let remaining = MAX_STREAM_BYTES - observed.bytes;
        let read = reader
            .take((remaining.min(MAX_LINE_BYTES) + 1) as u64)
            .read_until(b'\n', &mut line);
        observed.bytes += line.len();
        observed.longest_line = observed.longest_line.max(line.len());
        let read = read.map_err(|error| observed.error(error.kind(), "stream read failed"))?;
        if read > remaining {
            return Err(observed.invalid("aggregate stream limit exceeded"));
        }
        if read > MAX_LINE_BYTES {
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
            if data.len() + value.len() + 1 > MAX_EVENT_BYTES {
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
            if delta.delta.len() > MAX_ARTIFACT_BYTES {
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
    Replace {
        path: RepositoryPath,
        revision: u32,
        base_sha256: [u8; 32],
        contents: Vec<u8>,
    },
    Complete,
}

pub(crate) enum RepositoryToolResult<'a> {
    Read(&'a [u8]),
    Replaced,
    Denied,
}

struct Call {
    wire: Value,
    action: RepositoryAction,
}

/// The private constructor binds the initial request and confirmed tool receipts.
pub(crate) struct RepositoryInferenceRequest {
    body: Vec<u8>,
    initial_request_sha256: [u8; 32],
    completed_turns: u32,
    previous_request: Option<i64>,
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
}

pub(crate) struct RepositoryResponses<'a> {
    capsule: &'a RepositoryCapsule,
    sources: Vec<&'a [u8]>,
    initial_context: Value,
    tools: Value,
    model: String,
    previous: Option<(Value, Value)>,
    pending: Option<Call>,
    replaced: bool,
    completed_turns: u32,
    previous_request: Option<i64>,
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
        source_bundle::validate(&ordered)?;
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
            files.push(json!({
                "path": input.path().as_str(),
                "revision": input.source().revision(),
                "sha256": digest_hex(input.sha256()),
                "contents": source,
            }));
        }
        let output = capsule.output();
        let context = json!({
            "brief": capsule.brief(),
            "reviewed_inputs": files,
            "reviewed_output": {
                "path": output.path().as_str(),
                "revision": output.revision(),
                "base_sha256": digest_hex(output.base_sha256()),
            },
        });
        Ok(Self {
            capsule,
            sources,
            initial_context: json!({"role": "user", "content": context.to_string()}),
            tools: repository_tools(capsule),
            model: model.to_owned(),
            previous: None,
            pending: None,
            replaced: false,
            completed_turns: 0,
            previous_request: None,
        })
    }

    pub(crate) fn initial_request(&self) -> io::Result<Vec<u8>> {
        self.render_request(std::slice::from_ref(&self.initial_context))
    }

    fn prepare_request(&self) -> io::Result<RepositoryInferenceRequest> {
        let initial = self.initial_request()?;
        let initial_request_sha256 = Sha256::digest(&initial).into();
        let body = if self.previous.is_none() {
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
        if let Some((call, result)) = &self.previous {
            items.extend([call.clone(), result.clone()]);
        }
        self.render_request(&items)
    }

    fn render_request(&self, items: &[Value]) -> io::Result<Vec<u8>> {
        let body = serde_json::to_vec(&json!({
            "model": self.model,
            "store": false,
            "stream": true,
            "parallel_tool_calls": false,
            "tool_choice": "required",
            "input": items,
            "tools": [{"type": "namespace", "name": WORKSPACE_NAMESPACE,
                "description": "Tools for the reviewed repository assignment.", "tools": self.tools}],
        }))?;
        if body.len() > MAX_SUBSCRIPTION_REQUEST_BYTES {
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
                args.len() <= MAX_SUBSCRIPTION_REQUEST_BYTES && args.trim_start().starts_with('{')
            })
            .ok_or_else(|| invalid("invalid repository Responses tool arguments"))?;

        let action = match name {
            "read_file" => {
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
            "replace_file" => {
                let args: ReplaceArgs = decode_arguments(args)?;
                let path = RepositoryPath::new(&args.path)?;
                let output = self.capsule.output();
                if self.replaced
                    || &path != output.path()
                    || args.revision != output.revision()
                    || args.base_sha256 != digest_hex(output.base_sha256())
                    || !(1..=MAX_ARTIFACT_BYTES).contains(&args.contents.len())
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
            "finish" if self.replaced => {
                let _: FinishArgs = decode_arguments(args)?;
                RepositoryAction::Complete
            }
            _ => return Err(invalid("unapproved repository Responses tool or state")),
        };
        self.pending = Some(Call {
            wire: json!({
                "type": "function_call", "namespace": WORKSPACE_NAMESPACE,
                "call_id": id, "name": name, "arguments": args,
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
            (RepositoryAction::Replace { contents, .. }, RepositoryToolResult::Replaced) => (
                json!({"status": "replaced", "sha256": digest_hex(&Sha256::digest(contents))}),
                true,
            ),
            (
                RepositoryAction::Read { .. } | RepositoryAction::Replace { .. },
                RepositoryToolResult::Denied,
            ) => (json!({"status": "denied"}), false),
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
        let state = RepositoryResponses::new(capsule, entries, &approval.model)?;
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
        let request = self
            .pending_request
            .ok_or_else(|| invalid("repository Responses tool result has no completed request"))?;
        self.loop_state.record_result(request, result)?;
        self.pending_request = None;
        Ok(())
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
struct ReplaceArgs {
    path: String,
    revision: u32,
    base_sha256: String,
    contents: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishArgs {}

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
    json!([
        {"type": "function", "name": "read_file", "strict": true,
         "description": "Read a staged file at its exact reviewed input revision.",
         "parameters": {"type": "object", "additionalProperties": false,
            "required": ["path", "revision"],
            "properties": {
                "path": {"type": "string", "enum": paths},
                "revision": {"type": "integer", "enum": revisions},
            }}},
        {"type": "function", "name": "replace_file", "strict": true,
         "description": "Replace the exact granted output once using its reviewed base SHA-256.",
         "parameters": {"type": "object", "additionalProperties": false,
            "required": ["path", "revision", "base_sha256", "contents"],
            "properties": {
                "path": {"type": "string", "enum": [output.path().as_str()]},
                "revision": {"type": "integer", "enum": [output.revision()]},
                "base_sha256": {"type": "string", "enum": [digest_hex(output.base_sha256())]},
                "contents": {"type": "string", "minLength": 1, "maxLength": MAX_ARTIFACT_BYTES},
            }}},
        {"type": "function", "name": "finish", "strict": true,
         "description": "Complete after a successful replacement.",
         "parameters": {"type": "object", "additionalProperties": false, "properties": {}}},
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::{
        repository_capsule::{RepositoryInput, RepositoryOutput},
        source_bundle::NamedSourceRevision,
    };

    const CONTRACT: &[u8] = b"ordinary reviewed contract";
    const BASE: &[u8] = b"reviewed starter";
    const EDIT: &str = "reviewed output candidate";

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
    fn repository_sse_distinguishes_line_event_stream_limits_and_exact_eof() {
        fn reject(stream: &str) -> String {
            read_repository_response(&mut stream.as_bytes(), true, &mut |_| {
                panic!("uncompleted stream must not emit an action")
            })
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
        let terminal = read_repository_response(&mut stream.as_bytes(), true, &mut emit).unwrap();
        assert_eq!(terminal["output"][0], json!({"type": "reasoning"}));
        assert_eq!(terminal["output"][1]["name"], "finish");
        assert_eq!(
            terminal["usage"],
            json!({"input_tokens": 3, "output_tokens": 2, "total_tokens": 5})
        );
        assert!(!terminal.to_string().contains(private));
        let failed = format!("data: {{\"type\":\"error\",\"message\":\"{private}\"}}\n\n");
        let error = read_repository_response(&mut failed.as_bytes(), true, &mut emit).unwrap_err();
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
        let error = read_repository_response(&mut reader, true, &mut emit).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(error.to_string().contains("stream read failed (6 bytes"));
        assert!(!error.to_string().contains(private));
    }

    #[test]
    fn repository_approval_binds_external_and_fixture_purposes_separately() {
        use super::super::{RepositoryInferenceReview, SubscriptionApproval};
        use crate::{ledger::ReviewedNamedSource, signin};

        let capsule = capsule(CONTRACT, BASE);
        let review = RepositoryInferenceReview {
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
                4096,
                review.clone(),
            )
            .unwrap()
        };
        let one = make("selected-approval-account");
        let two = make("crossed-account");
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
                4096,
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
        check_repository_stream(false)
    }

    #[test]
    fn repository_driver_rejects_overlong_event_before_accepting_a_tool() -> crate::Result<()> {
        check_repository_stream(true)
    }

    fn check_repository_stream(oversized: bool) -> crate::Result<()> {
        use super::super::{
            LOCAL_NATIVE_ACCOUNT, LOCAL_NATIVE_MODEL, RepositoryInferenceReview,
            SubscriptionApproval, Usage,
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
        use zeroize::Zeroizing;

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
        let capsule = capsule(CONTRACT, BASE);
        for (input, bytes) in capsule.inputs().iter().zip([CONTRACT, BASE]) {
            ledger.publish_named_source(scope, input.source(), str::from_utf8(bytes)?)?;
        }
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
        let sources = ledger.reviewable_source_bundle(scope, &names)?;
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
        let expected_first =
            RepositoryResponses::new(&capsule, &entries, LOCAL_NATIVE_MODEL)?.initial_request()?;
        let expected_output = digest_hex(&Sha256::digest(EDIT));
        let base = digest_hex(capsule.output().base_sha256());
        let mut turn = 0;
        let metadata_bytes = if oversized {
            MAX_LINE_BYTES
        } else {
            128 * 1024 + 4096
        };
        let provider_metadata = "m".repeat(metadata_bytes);
        let expected_requests = if oversized { 1 } else { 2 };
        let (route, fixture) =
            signin::synthetic_repository_responses(expected_requests, move |body| {
                turn += 1;
                assert!(!body.contains(OUTSIDE));
                assert!(!body.contains(provider_metadata.as_str()));
                let mut response = if turn == 1 {
                    assert_eq!(body.as_bytes(), expected_first);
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
            })?;
        let approval = SubscriptionApproval::repository_fixture(
            &capsule,
            &route,
            2,
            100,
            RepositoryInferenceReview {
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
        let credential = SubscriptionCredential::new(
            LOCAL_NATIVE_ACCOUNT.into(),
            Zeroizing::new("synthetic-repository-responses".into()),
            u64::MAX,
        );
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
                input: 22,
                output: 14,
                completed_requests: 2,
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
