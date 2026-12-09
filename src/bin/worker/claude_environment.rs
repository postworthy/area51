//! App-local MCP surface for reviewed synthetic Claude tool sessions.
//! It has no credential, installer, shell, or filesystem methods.

use sha2::{Digest, Sha256};
use std::{
    io::{self, BufRead as _, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use area51::contractor_tool_result::ProbeKind;
use area51::protocol::{
    CLAUDE_OCI_BRIEF as PROMPT, CONTRACTOR_ENVIRONMENT_REASON, CONTRACTOR_ENVIRONMENT_TOOL,
};
use serde_json::{Value, json};

use super::super::contractor::environment;
use super::super::contractor::{accept_request, read_loopback_json};
use super::{
    FIXTURE_KEY, MODEL, WINDOW, checked_coding_output, claude_preflight, finish, message,
    no_managed_policy, request, valid_coding_request,
};

pub(super) const NAME: &str = "mcp__area51__request_environment_tool";
pub(super) const CALL: &str = "toolu_area51_environment";
const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

/// A retained session keeps the authenticated broker on its transport thread.
/// The MCP listener can submit a single typed request but never gets the FD.
pub(crate) struct ToolMailbox {
    pending: mpsc::Receiver<ToolRequest>,
    spent: bool,
}

pub(super) struct ToolCaller(mpsc::SyncSender<ToolRequest>);

struct ToolRequest {
    request: area51::hangar_environment::Request,
    reply: mpsc::SyncSender<io::Result<String>>,
}

impl ToolMailbox {
    pub(super) fn pair() -> (ToolCaller, Self) {
        let (send, pending) = mpsc::sync_channel(1);
        (
            ToolCaller(send),
            Self {
                pending,
                spent: false,
            },
        )
    }

    pub(crate) fn poll(
        &mut self,
        invoke: impl FnOnce(&area51::hangar_environment::Request) -> io::Result<String>,
    ) -> io::Result<()> {
        let Ok(queued) = self.pending.try_recv() else {
            return Ok(());
        };
        let result = if self.spent {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "retained Claude tool request was already used",
            ))
        } else {
            self.spent = true;
            invoke(&queued.request)
        };
        queued.reply.try_send(result).map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "retained Claude tool request ended before settlement",
            )
        })
    }
}

impl ToolCaller {
    pub(super) fn invoke(
        &self,
        arguments: &Value,
        deadline: Instant,
        probe: ProbeKind,
    ) -> io::Result<String> {
        // Validate before sending anything to the transport thread.
        let request = environment::request_for(arguments, probe)?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        let (reply, receive) = mpsc::sync_channel(1);
        self.0
            .try_send(ToolRequest { request, reply })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "retained Claude tool mailbox unavailable",
                )
            })?;
        receive
            .recv_timeout(remaining)
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
            })?
    }
}

#[derive(Default)]
pub(super) struct Bridge {
    state: State,
    invalid_call: Option<u8>,
    probe: ProbeKind,
}

#[derive(Default, PartialEq, Eq)]
enum State {
    #[default]
    New,
    Initializing,
    Ready,
    Listed,
    Spent,
}

impl Bridge {
    pub(super) fn spent(&self) -> bool {
        self.state == State::Spent
    }

    pub(super) fn dispatch(
        &mut self,
        request: &Value,
        invoke: impl FnOnce(&Value) -> io::Result<String>,
    ) -> io::Result<Option<Value>> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid scoped MCP request");
        let object = request.as_object().ok_or_else(invalid)?;
        if request["jsonrpc"] != "2.0"
            || object
                .keys()
                .any(|key| !matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params"))
        {
            return Err(invalid());
        }
        let method = request["method"].as_str().ok_or_else(invalid)?;
        let id = object.get("id");
        let params = &request["params"];
        if method == "notifications/initialized"
            && self.state == State::Initializing
            && id.is_none()
            && empty_params(params)
        {
            self.state = State::Ready;
            return Ok(None);
        }
        let id = id
            .filter(|id| id.is_u64() || id.as_str().is_some_and(|id| (1..=64).contains(&id.len())))
            .ok_or_else(invalid)?;
        if method == "tools/call" && self.state == State::Listed {
            self.invalid_call = if params["name"] != CONTRACTOR_ENVIRONMENT_TOOL {
                Some(15)
            } else if environment::request_for(&params["arguments"], self.probe).is_err() {
                Some(16)
            } else {
                None
            };
        }
        let response = match method {
            "initialize" if self.state == State::New => {
                let version = params["protocolVersion"].as_str().ok_or_else(invalid)?;
                let version = if VERSIONS.contains(&version) {
                    version
                } else {
                    VERSIONS[0]
                };
                if !params["capabilities"].is_object()
                    || !params["clientInfo"]["name"].is_string()
                    || !params["clientInfo"]["version"].is_string()
                {
                    return Err(invalid());
                }
                self.state = State::Initializing;
                json!({"protocolVersion":version,"capabilities":{"tools":{}},
                    "serverInfo":{"name":"area51","version":"1"}})
            }
            "tools/list" if self.state == State::Ready && empty_params(params) => {
                self.state = State::Listed;
                let mut spec = environment::tool_spec_for(self.probe);
                spec.as_object_mut().ok_or_else(invalid)?.remove("type");
                json!({"tools":[spec]})
            }
            "tools/call" if self.state == State::Listed && self.invalid_call.is_none() => {
                // Once authorization is attempted, this connection cannot retry
                // the operation even if the broker or transport returns an error.
                self.state = State::Spent;
                // The pinned client adds transport metadata to the call.
                // Only the exact name and arguments have any effect here.
                // Never forward metadata, client IDs or progress tokens.
                let request = environment::request_for(&params["arguments"], self.probe)?;
                let receipt = invoke(
                    &json!({"catalog_key":request.catalog_key(),"reason":request.reason()}),
                )?;
                json!({"content":[{"type":"text","text":receipt}],"isError":false})
            }
            "ping"
                if matches!(self.state, State::Ready | State::Listed) && empty_params(params) =>
            {
                json!({})
            }
            _ => {
                return Ok(Some(json!({"jsonrpc":"2.0","id":id,
                "error":{"code":-32601,"message":"Unavailable in the reviewed fixture"}})));
            }
        };
        Ok(Some(json!({"jsonrpc":"2.0","id":id,"result":response})))
    }
}

fn empty_params(params: &Value) -> bool {
    params.is_null() || params.as_object().is_some_and(|params| params.is_empty())
}

pub(super) fn arguments() -> Value {
    json!({"catalog_key":"checksum.sha256","reason":CONTRACTOR_ENVIRONMENT_REASON})
}

fn loopback() -> io::Result<(TcpListener, String)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let authority = listener.local_addr()?.to_string();
    Ok((listener, authority))
}

fn scoped_config(authority: &str) -> Value {
    json!({"mcpServers":{"area51":{"type":"http","url":format!("http://{authority}/mcp")}}})
}

/// This is guest-local. The real CLI still owns TLS and account auth. The
/// listener never gets the tool descriptor and the pinned CLI sees only one
/// configured MCP server alongside an empty built-in tool list.
pub(crate) fn with_retained_tool<T>(
    mut command: Command,
    deadline: Instant,
    probe: ProbeKind,
    run: impl FnOnce(Command, ToolMailbox) -> io::Result<T>,
) -> io::Result<T> {
    let (mcp, authority) = loopback()?;
    command.args([
        "--print",
        "--restricted",
        "--no-session-persistence",
        "--no-chrome",
        "--tools",
        "",
        "--permission-mode",
        "dontAsk",
        "--strict-mcp-config",
        "--mcp-config",
        &scoped_config(&authority).to_string(),
        "--allowedTools",
        NAME,
        "--max-turns",
        "2",
    ]);
    let (caller, mailbox) = ToolMailbox::pair();
    let finished = AtomicBool::new(false);
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            serve_mcp_until_call(
                &mcp,
                &authority,
                |arguments: &Value| caller.invoke(arguments, deadline, probe),
                &mut Bridge {
                    probe,
                    ..Bridge::default()
                },
                deadline,
                || !finished.load(Ordering::Acquire),
            )
        });
        let result = run(command, mailbox);
        finished.store(true, Ordering::Release);
        let served = server
            .join()
            .map_err(|_| io::Error::other("scoped MCP listener stopped"))?;
        let output = result?;
        served?;
        Ok(output)
    })
}

pub(crate) fn run(broker: &mut (impl Read + Write)) -> Result<Vec<u8>, u8> {
    if !no_managed_policy(Path::new("/etc/claude-code")) {
        return Err(1);
    }
    let (messages, authority) = loopback().map_err(|_| 1u8)?;
    let (mcp, mcp_authority) = loopback().map_err(|_| 1u8)?;
    let config = scoped_config(&mcp_authority);
    let mut child = claude_preflight::command()
        .env("ANTHROPIC_API_KEY", FIXTURE_KEY)
        .env("ANTHROPIC_BASE_URL", format!("http://{authority}"))
        .args([
            "--print",
            "--no-session-persistence",
            "--no-chrome",
            "--tools",
            "",
            "--permission-mode",
            "dontAsk",
            "--strict-mcp-config",
            "--mcp-config",
            &config.to_string(),
            "--allowedTools",
            NAME,
            "--max-turns",
            "2",
            "--model",
            MODEL,
            PROMPT,
        ])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| 2u8)?;
    let result = (|| {
        let broker = Mutex::new(broker);
        thread::scope(|scope| {
            let provider = scope.spawn(|| exercise_messages(&messages, &authority));
            let called = serve_mcp(&mcp, &mcp_authority, |arguments| {
                environment::invoke(&broker, arguments)
            });
            let delivered = provider.join().map_err(|_| 3u8)?;
            // Prefer a diagnostic for an unexpected Messages request, if it
            // came through. An MCP error never authorizes the output.
            match (called, delivered) {
                (Ok(()), result) => result,
                (Err(_), Err(5)) => Err(5),
                (Err(13), Err(stage @ 18..=22)) => Err(stage),
                (Err(stage), _) => Err(stage),
            }
        })?;
        finish(&mut child, &messages)?;
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .ok_or(8u8)?
            .take(257)
            .read_to_end(&mut output)
            .map_err(|_| 8u8)?;
        let replacement =
            checked_coding_output(&output, area51::claude_live_smoke::EXPECTED).ok_or(8u8)?;
        claude_preflight::verify_signed_out().map_err(|_| 9u8)?;
        Ok(replacement)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn serve_mcp(
    listener: &TcpListener,
    authority: &str,
    mut call: impl FnMut(&Value) -> io::Result<String>,
) -> Result<(), u8> {
    let mut bridge = Bridge::default();
    let result = serve_mcp_until_call(
        listener,
        authority,
        &mut call,
        &mut bridge,
        Instant::now() + WINDOW + WINDOW,
        || true,
    );
    result.map_err(|_| match bridge.state {
        State::New => 10,
        State::Initializing => 11,
        State::Ready => 12,
        State::Listed => bridge.invalid_call.unwrap_or(13),
        State::Spent => 14,
    })
}

fn serve_mcp_until_call(
    listener: &TcpListener,
    authority: &str,
    mut call: impl FnMut(&Value) -> io::Result<String>,
    bridge: &mut Bridge,
    deadline: Instant,
    active: impl Fn() -> bool,
) -> io::Result<()> {
    for _ in 0..12 {
        let mut stream = loop {
            if !active() || Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            match accept_request(listener, remaining.min(Duration::from_millis(50))) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                opened => break opened?,
            }
        };
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        reader.by_ref().take(128).read_line(&mut line)?;
        if line == "GET /mcp HTTP/1.1\r\n" {
            // No unsolicited notifications or persistent stream.
            stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
            continue;
        }
        let request = read_loopback_json(
            BufReader::new(line.as_bytes().chain(reader)),
            authority,
            &["POST /mcp HTTP/1.1\r\n"],
            None,
        )?;
        match bridge.dispatch(&request, &mut call)? {
            Some(response) => {
                let response = serde_json::to_vec(&response)?;
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                )?;
                stream.write_all(&response)?;
            }
            None => stream.write_all(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?,
        }
        if bridge.spent() {
            return Ok(());
        }
    }
    Err(io::Error::other("scoped MCP request limit reached"))
}

fn exact_tool(body: &Value) -> bool {
    body["tools"].as_array().is_some_and(|tools| {
        tools.len() == 1
            && tools[0]["name"] == NAME
            && tools[0]["input_schema"] == environment::tool_spec()["inputSchema"]
    }) && body
        .get("mcp_servers")
        .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
}

fn checked_receipt(body: &Value) -> bool {
    let digest = Sha256::digest(area51::protocol::CONTRACTOR_ENVIRONMENT_INPUT);
    let receipt = area51::protocol::contractor_environment_receipt(&digest.into());
    let Some(messages) = body["messages"].as_array() else {
        return false;
    };
    let Some(last) = messages.last().filter(|last| last["role"] == "user") else {
        return false;
    };
    let results: Vec<_> = messages
        .iter()
        .filter_map(|message| message["content"].as_array())
        .flatten()
        .filter(|block| block["type"] == "tool_result")
        .collect();
    results.len() == 1
        && last["content"]
            .as_array()
            .is_some_and(|blocks| blocks.contains(results[0]))
        && results[0]["tool_use_id"] == CALL
        && results[0]["is_error"] != true
        && has_receipt_text(&results[0]["content"], &receipt)
}

fn has_receipt_text(content: &Value, receipt: &str) -> bool {
    // Claude may serialize MCP text inside its own presentation wrapper.
    // Only a single carrier of the exact receipt counts. It must be a text
    // result, not JSON metadata or an error. The broker independently
    // verifies the operation and checksum before sending the receipt.
    let carries = |text: &str| {
        let mut positions = text.match_indices(receipt);
        positions.next().is_some_and(|(offset, _)| {
            !text
                .as_bytes()
                .get(offset + receipt.len())
                .is_some_and(u8::is_ascii_hexdigit)
                && positions.next().is_none()
        })
    };
    if let Some(text) = content.as_str() {
        return carries(text);
    }
    content.as_array().is_some_and(|blocks| {
        !blocks.is_empty()
            && blocks
                .iter()
                .all(|block| block["type"] == "text" && block["text"].is_string())
            && blocks
                .iter()
                .filter_map(|block| block["text"].as_str())
                .filter(|text| carries(text))
                .count()
                == 1
            && blocks
                .iter()
                .filter_map(|block| block["text"].as_str())
                .flat_map(|text| text.match_indices(receipt))
                .count()
                == 1
    })
}

fn continuation_failure(body: &Value) -> u8 {
    let Some(result) = body["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|message| message["content"].as_array())
        .flatten()
        .find(|block| block["type"] == "tool_result" && block["tool_use_id"] == CALL)
    else {
        return 18;
    };
    if result["is_error"] != true {
        return 19;
    }
    let content = result["content"].to_string().to_ascii_lowercase();
    if content.contains("permission") || content.contains("not allowed") {
        20
    } else if content.contains("method not found")
        || content.contains("unavailable in the reviewed fixture")
    {
        21
    } else {
        22
    }
}

fn exercise_messages(listener: &TcpListener, authority: &str) -> Result<(), u8> {
    let (initial, mut body) = request(listener, authority).map_err(|_| 3u8)?;
    if !exact_tool(&body) {
        return Err(5);
    }
    body["tools"] = json!([]);
    if !valid_coding_request(&body, PROMPT) {
        return Err(5);
    }
    message(
        initial,
        "msg_area51_tool",
        &[(
            json!({"type":"tool_use","id":CALL,"name":NAME,"input":{}}),
            json!({"type":"input_json_delta","partial_json":arguments().to_string()}),
        )],
        "tool_use",
    )
    .map_err(|_| 6u8)?;
    let (follow_up, body) = request(listener, authority).map_err(|_| 6u8)?;
    if !checked_receipt(&body) {
        return Err(continuation_failure(&body));
    }
    if body["model"] != MODEL || body["stream"] != true || !exact_tool(&body) {
        return Err(7);
    }
    message(
        follow_up,
        "msg_area51_replacement",
        &[(
            json!({"type":"text","text":""}),
            json!({"type":"text_delta","text":area51::claude_live_smoke::EXPECTED}),
        )],
        "end_turn",
    )
    .map_err(|_| 7u8)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_brokers_only_the_first_typed_tool_request() -> io::Result<()> {
        use std::time::Duration;
        let (caller, mut mailbox) = ToolMailbox::pair();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert!(
            caller
                .invoke(
                    &json!({"catalog_key":"checksum.sha256","reason":"test", "command":"no"}),
                    deadline,
                    ProbeKind::Checksum,
                )
                .is_err()
        );
        let args = arguments();
        for index in 0..2 {
            let (reply, receive) = mpsc::sync_channel(1);
            caller
                .0
                .try_send(ToolRequest {
                    request: environment::request_for(&args, ProbeKind::Checksum)?,
                    reply,
                })
                .map_err(io::Error::other)?;
            mailbox.poll(|request| {
                assert_eq!(index, 0, "replay reached the broker");
                assert_eq!(request.catalog_key(), "checksum.sha256");
                Ok("fixed projection".into())
            })?;
            let result = receive.try_recv().map_err(io::Error::other)?;
            if index == 0 {
                assert_eq!(result?, "fixed projection");
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            }
        }
        Ok(())
    }

    #[test]
    fn retained_cli_scope_only_returns_a_receipt_from_the_broker() -> io::Result<()> {
        use std::net::TcpStream;
        let deadline = Instant::now() + Duration::from_secs(3);
        with_retained_tool(
            Command::new("unused-claude"),
            deadline,
            ProbeKind::Checksum,
            |command, mut mailbox| {
                let args: Vec<_> = command
                    .get_args()
                    .map(|arg| arg.to_string_lossy())
                    .collect();
                assert!(args.windows(2).any(|pair| pair == ["--tools", ""]));
                assert!(args.windows(2).any(|pair| pair == ["--allowedTools", NAME]));
                assert!(args.iter().any(|arg| arg == "--restricted"));
                assert!(args.iter().any(|arg| arg == "--strict-mcp-config"));
                let config: Value = serde_json::from_str(
                    &args[args.iter().position(|arg| arg == "--mcp-config").unwrap() + 1],
                )?;
                assert_eq!(config["mcpServers"].as_object().unwrap().len(), 1);
                let authority = config["mcpServers"]["area51"]["url"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("http://")
                    .unwrap()
                    .strip_suffix("/mcp")
                    .unwrap();
                assert!(authority.starts_with("127.0.0.1:"));
                thread::scope(|scope| {
                    let client = scope.spawn(|| -> io::Result<()> {
                    let post = |body: &str| -> io::Result<String> {
                        let mut stream = TcpStream::connect(authority)?;
                        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                        write!(stream, "POST /mcp HTTP/1.1\r\nHost: {authority}\r\nContent-Length: {}\r\n\r\n{body}", body.len())?;
                        let mut response = String::new();
                        stream.read_to_string(&mut response)?;
                        Ok(response)
                    };
                    assert!(post(INIT)?.contains("HTTP/1.1 200"));
                    assert!(post(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)?.contains("HTTP/1.1 202"));
                    assert!(post(&request("tools/list", json!({})).to_string())?.contains(CONTRACTOR_ENVIRONMENT_TOOL));
                    let response = post(&request("tools/call", json!({"name": CONTRACTOR_ENVIRONMENT_TOOL, "arguments": arguments()})).to_string())?;
                    assert!(response.contains("reviewed synthetic projection"));
                    Ok(())
                });
                    let mut count = 0;
                    while !client.is_finished() && Instant::now() < deadline {
                        mailbox.poll(|request| {
                            count += 1;
                            assert_eq!(request.catalog_key(), "checksum.sha256");
                            Ok("reviewed synthetic projection".into())
                        })?;
                        thread::sleep(Duration::from_millis(1));
                    }
                    client
                        .join()
                        .map_err(|_| io::Error::other("test MCP client stopped"))??;
                    assert_eq!(count, 1);
                    Ok(())
                })
            },
        )
    }

    const INIT: &str = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#;

    fn request(method: &str, params: Value) -> Value {
        json!({"jsonrpc":"2.0","id":3,"method":method,"params":params})
    }

    fn deny(_: &Value) -> io::Result<String> {
        panic!("unreviewed operation reached workload broker")
    }

    fn ready() -> io::Result<Bridge> {
        let mut bridge = Bridge::default();
        let response = bridge
            .dispatch(&serde_json::from_str(INIT)?, deny)?
            .unwrap();
        assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
        assert!(
            bridge
                .dispatch(
                    &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                    deny
                )?
                .is_none()
        );
        let response = bridge
            .dispatch(&request("tools/list", json!({})), deny)?
            .unwrap();
        let tools = response["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], CONTRACTOR_ENVIRONMENT_TOOL);
        Ok(bridge)
    }

    #[test]
    fn bridge_limits_discovery_and_executes_one_exact_call() -> io::Result<()> {
        let mut bridge = ready()?;
        for method in [
            "resources/list",
            "sampling/createMessage",
            "prompts/get",
            "tools/list",
        ] {
            assert!(
                bridge.dispatch(&request(method, json!({})), deny)?.unwrap()["error"].is_object()
            );
        }
        let call = |name: &str, arguments: Value| {
            request("tools/call", json!({"name":name,"arguments":arguments}))
        };
        for rejected in [
            call("Bash", arguments()),
            call(
                CONTRACTOR_ENVIRONMENT_TOOL,
                json!({"catalog_key":"checksum.sha256","reason":CONTRACTOR_ENVIRONMENT_REASON,"path":"extra"}),
            ),
        ] {
            assert!(bridge.dispatch(&rejected, deny)?.unwrap()["error"].is_object());
        }
        let mut exact = call(CONTRACTOR_ENVIRONMENT_TOOL, arguments());
        exact["params"]["_meta"] = json!({"progressToken": 9, "identity": 2});
        exact["params"]["execution"] = json!(999);
        let response = bridge
            .dispatch(&exact, |actual| {
                assert_eq!(actual, &arguments());
                Ok("receipt".into())
            })?
            .unwrap();
        assert_eq!(response["result"]["content"][0]["text"], "receipt");
        assert!(bridge.spent());
        assert!(bridge.dispatch(&exact, deny)?.unwrap()["error"].is_object());
        Ok(())
    }

    #[test]
    fn continuation_requires_one_attested_success_not_a_tool_error() {
        let digest = Sha256::digest(area51::protocol::CONTRACTOR_ENVIRONMENT_INPUT);
        let receipt = area51::protocol::contractor_environment_receipt(&digest.into());
        let mut body = json!({"messages":[{"role":"user","content":[{
            "type":"tool_result","tool_use_id":CALL,"is_error":false,
            "content":[{"type":"text","text":receipt}]
        }]}]});
        assert!(checked_receipt(&body));
        assert!(has_receipt_text(
            &json!([{"type":"text","text":format!("[MCP result] {receipt}")}]),
            &receipt
        ));
        assert!(!has_receipt_text(
            &json!([{"type":"text","text":format!("{receipt}a")}]),
            &receipt
        ));
        assert!(!has_receipt_text(
            &json!([{"type":"other","text":receipt}]),
            &receipt
        ));
        assert!(!has_receipt_text(
            &json!(format!("{receipt} {receipt}")),
            &receipt
        ));
        body["messages"][0]["content"][0]["is_error"] = true.into();
        assert!(!checked_receipt(&body));
        body["messages"][0]["content"][0]["is_error"] = false.into();
        let block = body["messages"][0]["content"][0].clone();
        body["messages"][0]["content"]
            .as_array_mut()
            .unwrap()
            .push(block);
        assert!(!checked_receipt(&body));
    }

    #[test]
    fn bridge_never_retries_failed_application() -> io::Result<()> {
        let mut bridge = ready()?;
        let exact = request(
            "tools/call",
            json!({"name":CONTRACTOR_ENVIRONMENT_TOOL,"arguments":arguments()}),
        );
        assert!(
            bridge
                .dispatch(&exact, |_| Err(io::Error::other("broker unavailable")))
                .is_err()
        );
        assert!(bridge.spent());
        assert!(bridge.dispatch(&exact, deny)?.unwrap()["error"].is_object());
        Ok(())
    }

    #[test]
    fn bridge_accepts_a_bounded_model_reason_without_forwarding_rpc_metadata() -> io::Result<()> {
        let mut bridge = ready()?;
        let args = json!({"catalog_key":"checksum.sha256","reason":"Verify the staged input before updating the report"});
        let call = request(
            "tools/call",
            json!({"name":CONTRACTOR_ENVIRONMENT_TOOL,"arguments":args,"_meta":{"execution":999}}),
        );
        let response = bridge
            .dispatch(&call, |actual| {
                assert_eq!(actual, &args);
                Ok("bounded result".into())
            })?
            .unwrap();
        assert_eq!(response["result"]["content"][0]["text"], "bounded result");
        assert!(bridge.spent());
        Ok(())
    }
}
