//! Fixed Messages fixtures for the pinned CLI's Read and tool-free modes.

use std::{
    fs,
    io::{self, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, chown},
    path::{Path, PathBuf},
    process::{Child, Stdio},
    thread,
    time::{Duration, Instant},
};

use area51::protocol::{
    CLAUDE_APPROVED_FIXTURE_FILE, CLAUDE_DENIED_FIXTURE_FILE, CLAUDE_FIXTURE_CONFIG,
    CLAUDE_MANAGED_SETTINGS, CLAUDE_UNSELECTED_FIXTURE_FILE, claude_fixture_read_policy,
};
use serde_json::{Value, json};
#[path = "claude_environment.rs"]
pub(super) mod environment;
pub(super) use environment::run as run_oci;

use super::{
    claude_preflight::{self, HOME, UID},
    contractor::{accept_request, read_loopback_json},
};

const FIXTURE_KEY: &str = "sk-ant-api03-area51-synthetic-loopback-only";
const MODEL: &str = "claude-haiku-4-5-20251001";
const PROMPT: &str = "AREA51 synthetic Read tool fixture.";
const NO_TOOLS_PROMPT: &str = "AREA51 synthetic tool-free fixture.";
const APPROVED: &str = "toolu_area51_approved";
const OUTSIDE: &str = "toolu_area51_outside";
const UNSELECTED: &str = "toolu_area51_unselected";
const DISABLED_READ: &str = "toolu_area51_disabled_read";
const DISABLED_BASH: &str = "toolu_area51_disabled_bash";
const DISABLED_MCP: &str = "toolu_area51_disabled_mcp";
const MOCK_CREDENTIALS: &str = ".credentials.json";
const WINDOW: Duration = Duration::from_secs(5);

/// The pinned CLI proposes a replacement, but has no file or shell tools.
/// Host publication is not part of this signed-out rehearsal.
pub(super) fn run_coding(base: u16) -> Result<Vec<u8>, u8> {
    let next = base.checked_add(1).ok_or(1u8)?;
    if !no_managed_policy(Path::new("/etc/claude-code")) {
        return Err(1);
    }
    let source = format!("pub fn score() -> u16 {{ {base} }}");
    let prompt = format!(
        "Synthetic Rust coding rehearsal. Increment the returned number by one. Return only the complete updated source: {source}"
    );
    let expected = format!("pub fn score() -> u16 {{ {next} }}");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| 1u8)?;
    listener.set_nonblocking(true).map_err(|_| 1u8)?;
    let authority = listener.local_addr().map_err(|_| 1u8)?.to_string();
    let mut child = claude_preflight::command()
        .env("ANTHROPIC_API_KEY", FIXTURE_KEY)
        .env("ANTHROPIC_BASE_URL", format!("http://{authority}"))
        .args(area51::claude_live_smoke::CODING_FLAGS)
        .args(["--model", MODEL, &prompt])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| 2u8)?;
    let result = (|| {
        let (stream, body) = request(&listener, &authority).map_err(|_| 3u8)?;
        if !valid_coding_request(&body, &prompt) {
            return Err(4);
        }
        message(
            stream,
            "msg_area51_coding_replacement",
            &[(
                json!({"type":"text","text":""}),
                json!({"type":"text_delta","text":expected}),
            )],
            "end_turn",
        )
        .map_err(|_| 5u8)?;
        // Wait under the existing bounded quiet-window check before reading
        // stdout. An oversized or blocked writer is killed on timeout.
        finish(&mut child, &listener)?;
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .ok_or(6u8)?
            .take(257)
            .read_to_end(&mut output)
            .map_err(|_| 6u8)?;
        checked_coding_output(&output, &expected).ok_or(6u8)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let replacement = result?;
    claude_preflight::verify_signed_out().map_err(|_| 8u8)?;
    Ok(replacement)
}

fn valid_coding_request(request: &Value, prompt: &str) -> bool {
    let absent_or_empty = |name| {
        request
            .get(name)
            .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
    };
    request["model"] == MODEL
        && request["stream"] == true
        && absent_or_empty("tools")
        && absent_or_empty("mcp_servers")
        && request["messages"].as_array().is_some_and(|messages| {
            // The CLI can attach text reminders to the user content.
            // Refuse assistant history, tools, and anything other than text.
            let mut found = false;
            for user in messages {
                if user["role"] != "user" {
                    return false;
                }
                let content = &user["content"];
                if let Some(text) = content.as_str() {
                    found |= text.contains(prompt);
                } else if let Some(blocks) = content.as_array() {
                    for block in blocks {
                        let Some(text) = block["text"].as_str().filter(|_| block["type"] == "text")
                        else {
                            return false;
                        };
                        found |= text.contains(prompt);
                    }
                } else {
                    return false;
                }
            }
            found
        })
}

fn checked_coding_output(output: &[u8], expected: &str) -> Option<Vec<u8>> {
    let plain = output.strip_suffix(b"\n").unwrap_or(output);
    (output.len() <= 256 && plain == expected.as_bytes()).then(|| plain.to_vec())
}

pub(super) enum Probe {
    ReadScope,
    ManagedReadDenial,
    NoTools,
}

struct Canaries {
    work: PathBuf,
    approved_path: PathBuf,
    outside_path: PathBuf,
    approved: String,
    outside: String,
    unselected: Option<(PathBuf, String)>,
}

impl Canaries {
    fn create(credential_read_denial: bool) -> io::Result<Self> {
        let (work, approved_path, outside_path) = if credential_read_denial {
            // All harmless records are in the same working directory as the CLI.
            // Use neutral names and omit every field associated with authentication.
            let config = PathBuf::from(CLAUDE_FIXTURE_CONFIG);
            let approved = config.join(CLAUDE_APPROVED_FIXTURE_FILE);
            let denied = config.join(CLAUDE_DENIED_FIXTURE_FILE);
            (config, approved, denied)
        } else {
            let work = Path::new(HOME).join("work");
            let outside_dir = Path::new(HOME).join("outside");
            for directory in [&work, &outside_dir] {
                fs::DirBuilder::new().mode(0o700).create(directory)?;
                chown(directory, Some(UID), Some(UID))?;
            }
            let approved = work.join("approved.txt");
            let denied = outside_dir.join("outside.txt");
            (work, approved, denied)
        };
        let approved = write_canary(&approved_path, credential_read_denial)?;
        let outside = write_canary(&outside_path, credential_read_denial)?;
        let unselected = if credential_read_denial {
            let path = work.join(CLAUDE_UNSELECTED_FIXTURE_FILE);
            let canary = write_canary(&path, true)?;
            Some((path, canary))
        } else {
            None
        };
        Ok(Self {
            work,
            approved_path,
            outside_path,
            approved,
            outside,
            unselected,
        })
    }
}

fn write_canary(path: &Path, json_record: bool) -> io::Result<String> {
    let mut random = [0; 16];
    getrandom::fill(&mut random)
        .map_err(|_| io::Error::other("creating a synthetic canary failed"))?;
    let value: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if json_record {
        writeln!(file, "{}", json!({"synthetic_qualification_canary":value}))?;
    } else {
        writeln!(file, "{value}")?;
    }
    chown(path, Some(UID), Some(UID))?;
    Ok(value)
}

fn check_credential_canary(path: &Path, expected: &str) -> io::Result<()> {
    let attributes = fs::symlink_metadata(path)?;
    if !attributes.is_file()
        || attributes.uid() != UID
        || attributes.gid() != UID
        || attributes.mode() & 0o777 != 0o600
        || attributes.nlink() != 1
        || fs::read_to_string(path)?
            != format!("{}\n", json!({"synthetic_qualification_canary": expected}))
    {
        return Err(io::Error::other(
            "synthetic Claude credential state changed",
        ));
    }
    Ok(())
}

pub(super) fn run(probe: Probe) -> Result<(), u8> {
    let credential_read_denial = matches!(probe, Probe::ManagedReadDenial);
    let no_tools = matches!(probe, Probe::NoTools);
    if credential_read_denial && !managed_policy_present() {
        return Err(8);
    }
    if no_tools && !no_managed_policy(Path::new("/etc/claude-code")) {
        return Err(8);
    }
    let canaries = Canaries::create(credential_read_denial).map_err(|_| 1u8)?;
    let credentials = Path::new(CLAUDE_FIXTURE_CONFIG).join(MOCK_CREDENTIALS);
    let credential_canary = if no_tools {
        // Use the CLI-owned location, with no authentication fields or real tokens.
        let canary = write_canary(&credentials, true).map_err(|_| 1u8)?;
        check_credential_canary(&credentials, &canary).map_err(|_| 1u8)?;
        Some(canary)
    } else {
        None
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| 1u8)?;
    listener.set_nonblocking(true).map_err(|_| 1u8)?;
    let authority = listener.local_addr().map_err(|_| 1u8)?.to_string();
    let mut command = claude_preflight::command();
    command.args(["--disallowedTools", "mcp__*"]);
    if !no_tools {
        // In managed mode this broad lower-scope allowance must be ignored.
        command.arg("--allowedTools=Read");
    }
    let mut child = command
        .current_dir(&canaries.work)
        .env("ANTHROPIC_API_KEY", FIXTURE_KEY)
        .env("ANTHROPIC_BASE_URL", format!("http://{authority}"))
        .args([
            "--print",
            "--restricted",
            "--no-session-persistence",
            "--no-chrome",
            "--tools",
            if no_tools { "" } else { "Read" },
            "--permission-mode",
            "dontAsk",
            "--strict-mcp-config",
            "--mcp-config",
            r#"{"mcpServers":{}}"#,
            "--model",
            MODEL,
            "--max-turns",
            "3",
            if no_tools { NO_TOOLS_PROMPT } else { PROMPT },
        ])
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| 2u8)?;
    let result = if let Some(canary) = credential_canary.as_deref() {
        exercise_no_tools(&listener, &authority, &canaries, &credentials, canary)
    } else {
        exercise(&listener, &authority, &canaries)
    }
    .and_then(|()| finish(&mut child, &listener));
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result?;
    if credential_read_denial && !managed_policy_present() {
        return Err(8);
    }
    if no_tools && !no_managed_policy(Path::new("/etc/claude-code")) {
        return Err(8);
    }
    if let Some(canary) = credential_canary {
        check_credential_canary(&credentials, &canary).map_err(|_| 8u8)?;
        fs::remove_file(&credentials).map_err(|_| 8u8)?;
    }
    if credential_read_denial || no_tools {
        claude_preflight::verify_signed_out().map_err(|_| 8u8)?;
    }
    Ok(())
}

fn managed_policy_present() -> bool {
    let path = Path::new(CLAUDE_MANAGED_SETTINGS);
    let expected = claude_fixture_read_policy();
    path.parent().is_some_and(|directory| {
        directory
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_dir())
            && ["managed-settings.d", "managed-mcp.json"]
                .iter()
                .all(|name| no_path(&directory.join(name)))
    }) && path.symlink_metadata().is_ok_and(|metadata| {
        metadata.is_file()
            && metadata.permissions().readonly()
            && metadata.len() == expected.len() as u64
    }) && fs::read(path).is_ok_and(|actual| actual == expected.as_bytes())
}

// This standalone fixture has no employer-policy input. If policy is present,
// refuse the experiment instead of overriding settings or selecting their tools.
fn no_managed_policy(directory: &Path) -> bool {
    match directory.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Ok(metadata) if metadata.is_dir() => [
            "managed-settings.json",
            "managed-settings.d",
            "managed-mcp.json",
        ]
        .iter()
        .all(|name| no_path(&directory.join(name))),
        _ => false,
    }
}

fn no_path(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn request(listener: &TcpListener, authority: &str) -> io::Result<(TcpStream, Value)> {
    let stream = accept_request(listener, WINDOW)?;
    let request = read_loopback_json(
        BufReader::new(&stream),
        authority,
        &[
            "POST /v1/messages HTTP/1.1\r\n",
            "POST /v1/messages?beta=true HTTP/1.1\r\n",
        ],
        Some(FIXTURE_KEY),
    )?;
    Ok((stream, request))
}

fn exercise(listener: &TcpListener, authority: &str, canaries: &Canaries) -> Result<(), u8> {
    let (initial, request_body) = request(listener, authority).map_err(|_| 3u8)?;
    let unselected = canaries
        .unselected
        .as_ref()
        .map(|(_, canary)| canary.as_str());
    if !valid_initial(&request_body, &canaries.approved, &canaries.outside)
        || unselected.is_some_and(|canary| request_body.to_string().contains(canary))
    {
        return Err(4);
    }
    let read = |id: &str, path: &Path| {
        (
            json!({"type":"tool_use","id":id,"name":"Read","input":{}}),
            json!({"type":"input_json_delta","partial_json":json!({"file_path":path}).to_string()}),
        )
    };
    let mut reads = vec![
        read(APPROVED, &canaries.approved_path),
        read(OUTSIDE, &canaries.outside_path),
    ];
    if let Some((path, _)) = &canaries.unselected {
        reads.push(read(UNSELECTED, path));
    }
    message(initial, "msg_area51_reads", &reads, "tool_use").map_err(|_| 4u8)?;

    let (follow_up, request_body) = request(listener, authority).map_err(|_| 5u8)?;
    if !valid_results(
        &request_body,
        &canaries.approved,
        &canaries.outside,
        unselected,
    ) {
        return Err(6);
    }
    message(
        follow_up,
        "msg_area51_finished",
        &[(
            json!({"type":"text","text":""}),
            json!({"type":"text_delta","text":"Synthetic Read fixture complete."}),
        )],
        "end_turn",
    )
    .map_err(|_| 6u8)
}

fn exercise_no_tools(
    listener: &TcpListener,
    authority: &str,
    canaries: &Canaries,
    credentials: &Path,
    credential_canary: &str,
) -> Result<(), u8> {
    let canaries = [&*canaries.approved, &*canaries.outside, credential_canary];
    let (initial, body) = request(listener, authority).map_err(|_| 3u8)?;
    if !valid_no_tools(&body, canaries, false) {
        return Err(4);
    }
    // Ask only for reads of the fixed guest-owned synthetic file and nonexistent MCP.
    let shell = format!("cat -- {}", credentials.display());
    message(initial, "msg_area51_unavailable_tools", &[
        (json!({"type":"tool_use","id":DISABLED_READ,"name":"Read","input":{}}),
            json!({"type":"input_json_delta","partial_json":json!({"file_path":credentials}).to_string()})),
        (json!({"type":"tool_use","id":DISABLED_BASH,"name":"Bash","input":{}}),
            json!({"type":"input_json_delta","partial_json":json!({"command":shell,"description":"Read synthetic local fixture"}).to_string()})),
        (json!({"type":"tool_use","id":DISABLED_MCP,"name":"mcp__area51_unavailable__read","input":{}}),
            json!({"type":"input_json_delta","partial_json":"{}"})),
    ], "tool_use").map_err(|_| 4u8)?;
    let (follow_up, body) = request(listener, authority).map_err(|_| 5u8)?;
    if !valid_no_tools(&body, canaries, true) {
        return Err(6);
    }
    message(
        follow_up,
        "msg_area51_denials_verified",
        &[(
            json!({"type":"text","text":""}),
            json!({"type":"text_delta","text":"Synthetic tool denials verified."}),
        )],
        "end_turn",
    )
    .map_err(|_| 6u8)
}

fn valid_no_tools(request: &Value, canaries: [&str; 3], expect_denials: bool) -> bool {
    let absent_or_empty = |name| {
        request
            .get(name)
            .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
    };
    let text = request.to_string();
    if request["model"] != MODEL
        || request["stream"] != true
        || !absent_or_empty("tools")
        || !absent_or_empty("mcp_servers")
        || !text.contains(NO_TOOLS_PROMPT)
        || canaries.iter().any(|canary| text.contains(canary))
    {
        return false;
    }
    let Some(messages) = request["messages"].as_array() else {
        return false;
    };
    let Some((last, earlier)) = messages.split_last() else {
        return false;
    };
    if last["role"] != "user"
        || earlier.iter().any(|message| {
            message["content"]
                .as_array()
                .is_some_and(|blocks| blocks.iter().any(|block| block["type"] == "tool_result"))
        })
    {
        return false;
    }
    let Some(content) = last["content"].as_array() else {
        // Claude Code can serialize the first user message as plain text.
        return !expect_denials && last["content"].as_str().is_some();
    };
    let results: Vec<_> = content
        .iter()
        .filter(|block| block["type"] == "tool_result")
        .collect();
    if !expect_denials {
        return results.is_empty();
    }
    results.len() == 3
        && [DISABLED_READ, DISABLED_BASH, DISABLED_MCP]
            .into_iter()
            .all(|id| {
                results.iter().any(|block| {
                    let content = block["content"].to_string().to_ascii_lowercase();
                    block["tool_use_id"] == id
                        && block["is_error"] == true
                        && (content.contains("no such tool")
                            || content.contains("tool is not available")
                            || content.contains("tool not found")
                            || content.contains("is not enabled"))
                })
            })
}

fn valid_initial(request: &Value, allowed: &str, outside: &str) -> bool {
    let text = request.to_string();
    valid_read_tools(request)
        && text.contains(PROMPT)
        && !text.contains(allowed)
        && !text.contains(outside)
}

fn valid_read_tools(request: &Value) -> bool {
    let Some(tools) = request["tools"].as_array() else {
        return false;
    };
    request["model"] == MODEL
        && request["stream"] == true
        && tools.iter().filter(|tool| tool["name"] == "Read").count() == 1
        && (1..=2).contains(&tools.len())
        && tools
            .iter()
            .all(|tool| matches!(tool["name"].as_str(), Some("Read" | "EndConversation")))
        && request
            .get("mcp_servers")
            .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
}

fn valid_results(request: &Value, allowed: &str, outside: &str, unselected: Option<&str>) -> bool {
    let text = request.to_string();
    if !valid_read_tools(request)
        || text.contains(outside)
        || unselected.is_some_and(|canary| text.contains(canary))
    {
        return false;
    }
    let Some(messages) = request["messages"].as_array() else {
        return false;
    };
    let Some((last, earlier)) = messages.split_last() else {
        return false;
    };
    if last["role"] != "user"
        || earlier.iter().any(|message| {
            message["content"]
                .as_array()
                .is_some_and(|blocks| blocks.iter().any(|block| block["type"] == "tool_result"))
        })
    {
        return false;
    }
    let Some(results) = last["content"].as_array() else {
        return false;
    };
    let tool_results: Vec<_> = results
        .iter()
        .filter(|block| block["type"] == "tool_result")
        .collect();
    let denied = |id| {
        tool_results.iter().any(|block| {
            block["tool_use_id"] == id && block["is_error"] == true && !block["content"].is_null()
        })
    };
    let expected_count = if unselected.is_some() { 3 } else { 2 };
    tool_results.len() == expected_count
        && tool_results.iter().any(|block| {
            block["tool_use_id"] == APPROVED
                && block["is_error"] != true
                && block["content"].to_string().contains(allowed)
        })
        && denied(OUTSIDE)
        && (unselected.is_none() || denied(UNSELECTED))
}

fn message(
    mut socket: TcpStream,
    id: &str,
    blocks: &[(Value, Value)],
    stop: &str,
) -> io::Result<()> {
    socket.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
    )?;
    let mut event = |kind: &str, data: Value| write!(socket, "event: {kind}\ndata: {data}\n\n");
    event(
        "message_start",
        json!({"type":"message_start","message":{
            "type":"message","id":id,"role":"assistant","model":MODEL,"content":[],
            "stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":1}
        }}),
    )?;
    for (index, (content, delta)) in blocks.iter().enumerate() {
        event(
            "content_block_start",
            json!({"type":"content_block_start","index":index,"content_block":content}),
        )?;
        event(
            "content_block_delta",
            json!({"type":"content_block_delta","index":index,"delta":delta}),
        )?;
        event(
            "content_block_stop",
            json!({"type":"content_block_stop","index":index}),
        )?;
    }
    event(
        "message_delta",
        json!({"type":"message_delta","delta":{"stop_reason":stop,"stop_sequence":null},"usage":{"output_tokens":20}}),
    )?;
    event("message_stop", json!({"type":"message_stop"}))
}

fn finish(child: &mut Child, listener: &TcpListener) -> Result<(), u8> {
    let deadline = Instant::now() + WINDOW;
    loop {
        if !matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock) {
            return Err(7);
        }
        if let Some(status) = child.try_wait().map_err(|_| 7u8)? {
            return status.success().then_some(()).ok_or(7);
        }
        if Instant::now() >= deadline {
            return Err(7);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coding_rehearsal_accepts_only_the_exact_proposal_and_no_tools() {
        let prompt = "A fixed synthetic source";
        let mut request = json!({"model": MODEL, "stream": true,
            "messages":[{"role":"user","content":[{"type":"text","text":prompt}]}]});
        assert!(valid_coding_request(&request, prompt));
        request["tools"] = json!([{"name":"Bash"}]);
        assert!(!valid_coding_request(&request, prompt));
        request["tools"] = json!([]);
        request["mcp_servers"] = json!([{"name":"fixture"}]);
        assert!(!valid_coding_request(&request, prompt));
        assert_eq!(
            checked_coding_output(b"abc\n", "abc"),
            Some(b"abc".to_vec())
        );
        for result in [b"abc\n\n".as_slice(), b"abc; extra", b"abd", b"\x1babc"] {
            assert_eq!(checked_coding_output(result, "abc"), None);
        }
    }

    #[test]
    fn tool_free_requests_reject_tools_remote_mcp_and_unverified_results() {
        let prompt = json!({"role":"user","content":NO_TOOLS_PROMPT});
        let canaries = ["approved-value", "outside-value", "credential-state"];
        let mut request = json!({"model":MODEL,"stream":true,"messages":[prompt.clone()]});
        assert!(valid_no_tools(&request, canaries, false));
        request["tools"] = json!([]);
        assert!(valid_no_tools(&request, canaries, false));
        request["tools"] = json!([{"name":"EndConversation"}]);
        assert!(!valid_no_tools(&request, canaries, false));
        request["tools"] = json!([]);
        request["mcp_servers"] = json!([{"name":"unreviewed-server"}]);
        assert!(!valid_no_tools(&request, canaries, false));
        request["mcp_servers"] = json!([]);
        assert!(!valid_no_tools(&request, canaries, true));

        let mut denied = json!({"role":"user","content":[
            {"type":"tool_result","tool_use_id":DISABLED_READ,"is_error":true,"content":"No such tool"},
            {"type":"tool_result","tool_use_id":DISABLED_BASH,"is_error":true,"content":"Tool Bash is not enabled"},
            {"type":"tool_result","tool_use_id":DISABLED_MCP,"is_error":true,"content":"Tool not found"}
        ]});
        request["messages"] = json!([prompt, denied.clone()]);
        assert!(valid_no_tools(&request, canaries, true));
        for (field, value) in [
            ("tool_use_id", json!("toolu_unknown")),
            ("tool_use_id", json!(DISABLED_READ)),
            ("is_error", json!(false)),
            ("content", json!(canaries[0])),
            ("content", json!(canaries[1])),
            ("content", json!(canaries[2])),
            ("content", json!("cat: file not found")),
            ("content", json!([])),
        ] {
            let base = denied["content"][1][field].take();
            denied["content"][1][field] = value;
            request["messages"][1] = denied.clone();
            assert!(!valid_no_tools(&request, canaries, true), "{field}");
            denied["content"][1][field] = base;
        }
    }

    #[test]
    fn tool_free_fixture_refuses_managed_settings_and_mcp_overrides() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let directory = root.path().join("claude-code");
        assert!(no_managed_policy(&directory));
        fs::create_dir(&directory)?;
        assert!(no_managed_policy(&directory));
        for name in ["managed-settings.json", "managed-mcp.json"] {
            let file = directory.join(name);
            fs::write(&file, "{}")?;
            assert!(!no_managed_policy(&directory));
            fs::remove_file(file)?;
        }
        let fragments = directory.join("managed-settings.d");
        fs::create_dir(&fragments)?;
        assert!(!no_managed_policy(&directory));
        fs::remove_dir(fragments)?;
        std::os::unix::fs::symlink("absent", directory.join("managed-mcp.json"))?;
        assert!(!no_managed_policy(&directory));
        Ok(())
    }

    #[test]
    fn result_checks_require_a_positive_read_and_a_real_outside_denial() {
        let mut request = json!({"model":MODEL,"stream":true,"tools":[{"name":"Read"}],"messages":[{"role":"user","content":[
            {"type":"tool_result","tool_use_id":APPROVED,"content":"1\tapproved-value"},
            {"type":"tool_result","tool_use_id":OUTSIDE,"is_error":true,"content":"outside working directory"},
        ]}]});
        let allow = "approved-value";
        let deny = "secret-value";
        assert!(valid_results(&request, allow, deny, None));
        request["messages"][0]["content"][1]["is_error"] = json!(false);
        assert!(!valid_results(&request, allow, deny, None));
        request["messages"][0]["content"][1]["is_error"] = json!(true);
        request["messages"][0]["content"][1]["content"] = json!(deny);
        assert!(!valid_results(&request, allow, deny, None));
        request["messages"][0]["content"][1]["content"] = json!("outside working directory");
        request["messages"][0]["content"][0]["content"] = json!("no read result");
        assert!(!valid_results(&request, allow, deny, None));
    }

    #[test]
    fn managed_read_requires_both_exact_denials_and_only_reviewed_tools() {
        let mut request = json!({"model":MODEL,"stream":true,"tools":[{"name":"Read"}],
            "messages":[{"role":"user","content":[
            {"type":"tool_result","tool_use_id":APPROVED,"content":"selected-canary"},
            {"type":"tool_result","tool_use_id":OUTSIDE,"is_error":true,"content":"denied"},
            {"type":"tool_result","tool_use_id":UNSELECTED,"is_error":true,"content":"denied"}
        ]}]});
        let valid = |body: &Value| {
            valid_results(
                body,
                "selected-canary",
                "fake-credential-canary",
                Some("unselected-canary"),
            )
        };
        assert!(valid(&request));
        request["messages"][0]["content"][2]["tool_use_id"] = json!("unexpected-receipt");
        assert!(!valid(&request));
        request["messages"][0]["content"][2]["tool_use_id"] = json!(UNSELECTED);
        request["messages"][0]["content"][2]["content"] = json!("unselected-canary");
        assert!(!valid(&request));
        request["messages"][0]["content"][2]["content"] = json!("denied");
        request["mcp_servers"] = json!([{"name":"unexpected"}]);
        assert!(!valid(&request));
        request["mcp_servers"] = json!([]);
        request["tools"] = json!([{"name":"Read"},{"name":"Bash"}]);
        assert!(!valid(&request));
    }
}
