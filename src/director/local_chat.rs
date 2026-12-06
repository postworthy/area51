//! Headless clients use private stdio. They never own the Director terminal.
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::Shutdown,
    os::{
        fd::OwnedFd,
        unix::{net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::assistant::{ChatOutput, MAX_OUTPUT, Thinking, render_delta};
use crate::Result;

const DEADLINE: Duration = Duration::from_secs(90);
const MAX_FRAME: usize = 128 * 1024;
const MAX_WIRE: usize = 2 * 1024 * 1024;
const CODEX_FEATURES: [&str; 7] = [
    "shell_tool",
    "apps",
    "hooks",
    "memories",
    "multi_agent",
    "multi_agent_v2",
    "remote_plugin",
];

fn codex_start(
    mut command: Command,
    cwd: &Path,
    disabled: &[String],
) -> Result<(JsonChild, Vec<String>)> {
    command.args([
        "app-server",
        "--stdio",
        "-c",
        "mcp_servers={}",
        "-c",
        "web_search=\"disabled\"",
    ]);
    for feature in CODEX_FEATURES {
        command.args(["--disable", feature]);
    }
    for name in disabled {
        command.args(["-c", &format!("mcp_servers.{name}.enabled=false")]);
    }
    let mut rpc = codex_connect(command, DEADLINE)?;
    let effective = rpc.call(3, "config/read", json!({"includeLayers":false,"cwd":cwd}))?;
    let config = &effective["config"];
    if config["web_search"] != "disabled"
        || CODEX_FEATURES
            .iter()
            .any(|key| config["features"][key] != false)
    {
        return Err(
            "Codex could not enforce the no-tools chat configuration. No prompt was sent.".into(),
        );
    }
    let servers = config["mcp_servers"]
        .as_object()
        .ok_or("Codex did not report effective MCP settings.")?;
    let mut enabled = Vec::new();
    for (name, server) in servers {
        if server["enabled"] == false {
            continue;
        }
        if name.is_empty()
            || name.len() > 100
            || enabled.len() >= 32
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("Codex reported MCP settings this chat cannot safely disable.".into());
        }
        enabled.push(name.clone());
    }
    Ok((rpc, enabled))
}

fn codex_connect(command: Command, deadline: Duration) -> Result<JsonChild> {
    let mut rpc = JsonChild::spawn(command)?;
    rpc.socket.get_mut().deadline = Instant::now() + deadline;
    rpc.call(
        1,
        "initialize",
        json!({
            "clientInfo":{"name":"area51","title":"AREA51","version":env!("CARGO_PKG_VERSION")},
            "capabilities":{"experimentalApi":true}
        }),
    )?;
    rpc.send(&json!({"method":"initialized"}))?;
    Ok(rpc)
}

fn codex_account(rpc: &mut JsonChild) -> Result<[u8; 32]> {
    let selected = rpc.call(2, "account/read", json!({"refreshToken":false}))?;
    let detail = &selected["account"];
    if detail["type"] != "chatgpt" {
        return Err("Codex did not report a ChatGPT login. No prompt was sent.".into());
    }
    let Some(user) = selected["userId"]
        .as_str()
        .or_else(|| detail["email"].as_str())
        .filter(|s| !s.is_empty())
    else {
        return Err("Codex did not identify the current account. No prompt was sent.".into());
    };
    Ok(Sha256::digest(serde_json::to_vec(&json!([
        user,
        detail["workspaceName"],
        detail["planType"]
    ]))?)
    .into())
}

pub(super) fn codex_binding(mut command: Command) -> Result<[u8; 32]> {
    command.args(["app-server", "--stdio"]);
    codex_account(&mut codex_connect(command, Duration::from_secs(5))?)
}

pub(super) fn codex(
    command: impl Fn() -> Command,
    cwd: &Path,
    instructions: &str,
    prompt: &str,
    account: &mut Option<[u8; 32]>,
    request_thinking: bool,
    output: &mut impl ChatOutput,
) -> Result<String> {
    let (mut rpc, enabled) = codex_start(command(), cwd, &[])?;
    if !enabled.is_empty() {
        drop(rpc);
        let (child, remaining) = codex_start(command(), cwd, &enabled)?;
        if !remaining.is_empty() {
            return Err("Codex could not disable every MCP server. No prompt was sent.".into());
        }
        rpc = child;
    }
    let key = codex_account(&mut rpc)?;
    if account.is_some_and(|prior| prior != key) {
        return Err(
            "Codex account or workspace changed. Use /ai to select it explicitly again.".into(),
        );
    }
    *account = Some(key);

    let started = rpc.call(
        4,
        "thread/start",
        json!({
            "cwd":cwd,"ephemeral":true,"environments":[],"approvalPolicy":"never",
            "sandbox":"read-only","modelProvider":"openai","baseInstructions":instructions,
            "dynamicTools":[]
        }),
    )?;
    if !empty_array(&started["thread"]["environments"])
        || started["thread"]["ephemeral"] != true
        || !empty_array(&started["instructionSources"])
        || started["modelProvider"] != "openai"
        || started["approvalPolicy"] != "never"
        || started["sandbox"]["type"] != "readOnly"
        || started["sandbox"]["networkAccess"] != false
    {
        return Err(
            "Codex did not confirm an ephemeral, environment-free chat. No prompt was sent.".into(),
        );
    }
    let thread = id(&started["thread"]["id"])?;
    let mcp = rpc.call(
        5,
        "mcpServerStatus/list",
        json!({"threadId":thread,"detail":"toolsAndAuthOnly"}),
    )?;
    if !mcp["data"].as_array().is_some_and(|servers| {
        servers.iter().all(|server| {
            server["runtimeStatus"] == "disabled"
                && server["tools"]
                    .as_object()
                    .is_some_and(serde_json::Map::is_empty)
        })
    }) || !mcp["nextCursor"].is_null()
    {
        return Err("Codex reported configured MCP servers. No prompt was sent.".into());
    }
    let mut turn = json!({
        "threadId":thread,"environments":[],
        "input":[{"type":"text","text":prompt,"text_elements":[]}]
    });
    if request_thinking {
        turn["summary"] = json!("auto");
    }
    let turn = rpc.call(6, "turn/start", turn)?;
    let turn_id = id(&turn["turn"]["id"])?;
    let mut answer = String::new();
    let mut thinking = Thinking::default();
    let mut last_item = None::<String>;
    while let Some(frame) = rpc.next()? {
        if frame.get("id").is_some() && frame.get("method").is_some() {
            return Err("Codex requested an operation outside chat. Nothing was approved.".into());
        }
        let method = frame["method"].as_str().unwrap_or_default();
        let p = &frame["params"];
        if matches!(method, "error" | "account/updated") {
            return Err(
                "Codex stopped the turn or changed account state. No fallback was attempted."
                    .into(),
            );
        }
        if p["threadId"] != thread {
            continue;
        }
        if method == "turn/completed" && p["turn"]["id"] == turn_id {
            if p["turn"]["status"] != "completed" || answer.is_empty() {
                return Err(
                    "Codex did not complete a text response. No fallback was attempted.".into(),
                );
            }
            return Ok(answer);
        }
        if p["turnId"] != turn_id {
            continue;
        }
        match method {
            "item/reasoning/summaryTextDelta" => thinking.push(p["delta"].as_str(), output)?,
            "item/agentMessage/delta" => {
                last_item = Some(id(&p["itemId"])?.into());
                append(&mut answer, p["delta"].as_str(), output)?;
            }
            "item/started" | "item/completed" => {
                let item = &p["item"];
                match item["type"].as_str() {
                    Some("agentMessage") => {
                        if method == "item/completed"
                            && Some(id(&item["id"])?) != last_item.as_deref()
                        {
                            append(&mut answer, item["text"].as_str(), output)?;
                        }
                    }
                    Some("userMessage" | "reasoning" | "plan") => {}
                    _ => return Err("Codex reported a tool operation in chat mode.".into()),
                }
            }
            _ => {}
        }
    }
    Err("Codex ended before the turn completed.".into())
}

pub(super) fn claude(
    mut command: Command,
    instructions: &str,
    prompt: &str,
    output: &mut impl ChatOutput,
) -> Result<String> {
    command.args([
        "--print",
        "--restricted",
        "--tools",
        "",
        "--disallowedTools",
        "*",
        "--strict-mcp-config",
        "--mcp-config",
        r#"{"mcpServers":{}}"#,
        "--permission-prompts",
        "none",
        "--no-chrome",
        "--no-session-persistence",
        "--max-turns",
        "1",
        "--verbose",
        "--output-format",
        "stream-json",
        "--include-partial-messages",
        "--system-prompt",
        instructions,
    ]);
    let mut stream = JsonChild::spawn(command)?;
    stream.socket.get_mut().sock.write_all(prompt.as_bytes())?;
    stream.socket.get_ref().sock.shutdown(Shutdown::Write)?;
    let mut initialized = false;
    let mut answer = String::new();
    let mut thinking = Thinking::default();
    while let Some(frame) = stream.next()? {
        match (frame["type"].as_str(), frame["subtype"].as_str()) {
            (Some("system"), Some("init")) => {
                if !empty_array(&frame["tools"]) || !empty_array(&frame["mcp_servers"]) {
                    return Err("Claude Code reported tools or MCP servers in chat mode.".into());
                }
                initialized = true;
            }
            (Some("stream_event"), _) if initialized => {
                let delta = &frame["event"]["delta"];
                if delta["type"] == "text_delta" {
                    append(&mut answer, delta["text"].as_str(), output)?;
                } else if delta["type"] == "thinking_delta" {
                    thinking.push(delta["thinking"].as_str(), output)?;
                }
                if frame["event"]["content_block"]["type"] == "tool_use" {
                    return Err("Claude Code attempted a tool operation in chat mode.".into());
                }
            }
            (Some("assistant"), _)
                if frame["message"]["content"]
                    .as_array()
                    .is_some_and(|blocks| {
                        blocks
                            .iter()
                            .any(|b| b["type"] == "tool_use" || b["type"] == "server_tool_use")
                    }) =>
            {
                return Err("Claude Code attempted a tool operation in chat mode.".into());
            }
            (Some("result"), Some("success")) if initialized && frame["is_error"] == false => {
                if answer.is_empty() {
                    append(&mut answer, frame["result"].as_str(), output)?;
                }
                if answer.is_empty() {
                    break;
                }
                return Ok(answer);
            }
            (Some("result"), _) => break,
            _ => {}
        }
    }
    Err("Claude Code did not complete a text response. Check the CLI sign-in and workspace policy. No fallback was attempted.".into())
}

fn empty_array(value: &Value) -> bool {
    value.as_array().is_some_and(Vec::is_empty)
}

fn id(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= 256)
        .ok_or_else(|| "Assistant client returned an invalid identifier.".into())
}

fn append(answer: &mut String, delta: Option<&str>, output: &mut impl ChatOutput) -> Result<()> {
    let delta = delta.ok_or("Assistant client returned an invalid text frame.")?;
    if answer.len() + delta.len() > MAX_OUTPUT {
        return Err("Assistant output exceeds its bound.".into());
    }
    if delta.is_empty() {
        return Ok(());
    }
    if answer.is_empty() {
        output.answering()?;
    }
    answer.push_str(delta);
    render_delta(delta, output)?;
    Ok(())
}

struct DeadlineSocket {
    sock: UnixStream,
    deadline: Instant,
}

impl Read for DeadlineSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.sock.set_read_timeout(Some(left))?;
        self.sock.read(buf)
    }
}

struct JsonChild {
    child: Child,
    socket: BufReader<DeadlineSocket>,
    bytes: usize,
}

impl JsonChild {
    fn spawn(mut command: Command) -> Result<Self> {
        let (local, peer) = UnixStream::pair()?;
        local.set_write_timeout(Some(Duration::from_secs(5)))?;
        let child = command
            .stdin(Stdio::from(OwnedFd::from(peer.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(peer)))
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        Ok(Self {
            child,
            socket: BufReader::new(DeadlineSocket {
                sock: local,
                deadline: Instant::now() + DEADLINE,
            }),
            bytes: 0,
        })
    }

    fn next(&mut self) -> Result<Option<Value>> {
        let mut row = Vec::new();
        let read = (&mut self.socket)
            .take((MAX_FRAME + 1) as u64)
            .read_until(b'\n', &mut row)
            .map_err(|_| "Assistant client stopped responding.")?;
        if read == 0 {
            return Ok(None);
        }
        self.bytes += read;
        if read > MAX_FRAME || self.bytes > MAX_WIRE || !row.ends_with(b"\n") {
            return Err("Assistant client wire limit exceeded or frame was truncated.".into());
        }
        Ok(Some(
            serde_json::from_slice(&row).map_err(|_| "Assistant client returned invalid JSON.")?,
        ))
    }

    fn send(&mut self, value: &Value) -> Result<()> {
        let mut line = serde_json::to_vec(value)?;
        line.push(b'\n');
        self.socket.get_mut().sock.write_all(&line)?;
        Ok(())
    }

    fn call(&mut self, id: u64, method: &str, params: Value) -> Result<Value> {
        self.send(&json!({"id":id,"method":method,"params":params}))?;
        while let Some(frame) = self.next()? {
            if frame.get("id").is_some() && frame.get("method").is_some() {
                return Err(
                    "Codex requested an operation outside chat. Nothing was approved.".into(),
                );
            }
            if frame["id"] == id {
                return frame.get("result").cloned().ok_or_else(|| {
                    format!("Codex rejected {method}. No fallback was attempted.").into()
                });
            }
        }
        Err(format!("Codex closed the connection during {method}.").into())
    }
}

impl Drop for JsonChild {
    fn drop(&mut self) {
        let _ = self.socket.get_ref().sock.shutdown(Shutdown::Both);
        if matches!(self.child.try_wait(), Ok(None)) {
            // The leader remains our unreaped child, so its process group ID cannot be reused.
            unsafe {
                libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}
