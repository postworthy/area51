//! Runs the pinned app-server through a guest-loopback bridge to the Director broker.

#[path = "contractor_environment.rs"]
pub(super) mod environment;

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, chown},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

use area51::protocol::{self as p, *};
use area51::{agent::MAX_ARTIFACT_BYTES, capsule::TaskCapsule, contractor_tool_result::ProbeKind};
use serde_json::{Value, json};

const ROOT: &str = "/dev/shm/area51-contractor";
const UID: u32 = 1000;
const RPC_BYTES: u64 = 128 * 1024;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn run(
    broker: &mut (impl Read + Write + Send),
    mode: u8,
    capsule: Option<TaskCapsule>,
) -> io::Result<String> {
    let use_environment = mode == CONTRACTOR_ENVIRONMENT_RUN;
    let probe = capsule.as_ref().map_or(ProbeKind::Checksum, |task| {
        ProbeKind::from_brief(task.brief())
    });
    if use_environment && !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Err(invalid(
            "shared Contractor environment fixture is unavailable",
        ));
    }
    let root = Path::new(ROOT);
    let codex_home = root.join(".codex");
    fs::DirBuilder::new().mode(0o700).create(root)?;
    fs::DirBuilder::new().mode(0o700).create(&codex_home)?;
    chown(&codex_home, Some(UID), Some(UID))?;
    chown(root, Some(UID), Some(UID))?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let prompt = p::contractor_prompt(capsule.as_ref());
    let request = p::contractor_request(capsule.as_ref());
    let structured = capsule.is_some();
    let mut child = Server(
        Command::new("/contractor/codex")
            .arg("app-server")
            .args(["-c", "model_provider=\"area51_fixture\""])
            .args([
                "-c",
                "model_providers.area51_fixture.name=\"AREA51 fixture\"",
            ])
            .arg("-c")
            .arg(format!(
                "model_providers.area51_fixture.base_url=\"http://{address}/v1\""
            ))
            .args([
                "-c",
                "model_providers.area51_fixture.wire_api=\"responses\"",
            ])
            .args(["-c", "model_providers.area51_fixture.request_max_retries=0"])
            .args(["-c", "model_providers.area51_fixture.stream_max_retries=0"])
            .args(["-c", "approval_policy=\"never\""])
            .args(["-c", "sandbox_mode=\"read-only\""])
            .args(["-c", "features.multi_agent=false"])
            .args(["-c", "features.multi_agent_v2=false"])
            .args(["-c", "features.memories=false"])
            .args(["-c", "history.persistence=\"none\""])
            .args(["-c", "cli_auth_credentials_store=\"ephemeral\""])
            .current_dir(root)
            .env_clear()
            .env("HOME", root)
            .env("CODEX_HOME", &codex_home)
            .uid(UID)
            .gid(UID)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let input = child
        .0
        .stdin
        .take()
        .ok_or_else(|| invalid("app-server has no stdin"))?;
    let output = child
        .0
        .stdout
        .take()
        .ok_or_else(|| invalid("app-server has no stdout"))?;
    let stderr = child
        .0
        .stderr
        .take()
        .ok_or_else(|| invalid("app-server has no stderr"))?;
    let diagnostics = thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr.take(1024).read_to_end(&mut buffer);
        String::from_utf8_lossy(&buffer).into_owned()
    });
    let broker = Mutex::new(broker);
    thread::scope(|scope| {
        let provider = scope.spawn(|| {
            inference_bridge(
                listener, &broker, mode, &prompt, &request, structured, probe,
            )
        });
        let result = exercise_protocol(
            input,
            BufReader::new(output),
            mode,
            &prompt,
            structured,
            probe,
            |arguments| environment::invoke_case(&broker, arguments, probe),
        );
        drop(child);
        let diagnostics = diagnostics.join().unwrap_or_default();
        let provider = provider
            .join()
            .map_err(|_| invalid("synthetic contractor provider panicked"))?;
        result
            .map_err(|error| io::Error::other(format!("{error}: {provider:?}: {diagnostics}")))
            .and_then(|message| {
                provider?;
                require_no_persisted_history_or_auth(&codex_home)?;
                Ok(message)
            })
    })
}

fn require_no_persisted_history_or_auth(home: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(home)?.is_dir() {
        return Err(invalid("contractor configuration home is not a directory"));
    }
    for name in ["history.jsonl", "auth.json"] {
        match fs::symlink_metadata(home.join(name)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(invalid("contractor persisted history or authentication")),
        }
    }
    Ok(())
}

fn exercise_protocol(
    mut input: impl Write,
    mut output: impl BufRead,
    mode: u8,
    prompt: &str,
    structured: bool,
    probe: ProbeKind,
    invoke: impl FnOnce(&Value) -> io::Result<String>,
) -> io::Result<String> {
    let use_environment = mode == CONTRACTOR_ENVIRONMENT_RUN;
    let mut initialize = json!({"id":0,"method":"initialize","params":{"clientInfo":{"name":"area51","version":"0.1.0"}}});
    if use_environment {
        initialize["params"]["capabilities"] = json!({"experimentalApi":true});
    }
    send(&mut input, initialize)?;
    response(&mut output, 0)?;
    send(&mut input, json!({"method":"initialized"}))?;
    let mut start = json!({"id":1,"method":"thread/start","params":{
        "cwd":ROOT,"model":CONTRACTOR_MODEL,"approvalPolicy":"never","sandbox":"read-only","ephemeral":true
    }});
    if use_environment {
        start["params"]["dynamicTools"] = json!([environment::tool_spec_for(probe)]);
    }
    send(&mut input, start)?;
    let thread = response(&mut output, 1)?;
    let thread_id = thread["thread"]["id"]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .ok_or_else(|| invalid("app-server did not return a bounded thread ID"))?;
    let mut turn_request = json!({"id":2,"method":"turn/start","params":{
        "threadId":thread_id,"input":[{"type":"text","text":prompt,"text_elements":[]}]
    }});
    if structured {
        turn_request["params"]["outputSchema"] = p::contractor_artifact_schema();
    }
    send(&mut input, turn_request)?;
    let turn = response(&mut output, 2)?;
    let turn_id = turn["turn"]["id"]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .ok_or_else(|| invalid("app-server did not return a bounded turn ID"))?;
    let mut message = None;
    let mut invoke = use_environment.then_some(invoke);
    for _ in 0..128 {
        let event = read_rpc(&mut output)?;
        if use_environment && event["method"] == "item/tool/call" {
            let args = environment::callback(&event, thread_id, turn_id)?;
            let receipt = invoke
                .take()
                .ok_or_else(|| invalid("replayed Contractor tool request"))?(
                args
            )?;
            send(
                &mut input,
                json!({"id":event["id"],"result":{
                    "success":true,"contentItems":[{"type":"inputText","text":receipt}]
                }}),
            )?;
            continue;
        }
        reject_callback(&event)?;
        let params = &event["params"];
        if params["item"]["type"] == "collabAgentToolCall"
            || (event["method"] == "thread/started" && params["thread"]["id"] != thread_id)
        {
            return Err(invalid("contractor emitted an unexpected child event"));
        }
        if params["threadId"] != thread_id {
            continue;
        }
        match event["method"].as_str() {
            Some("item/completed")
                if params["turnId"] == turn_id && params["item"]["type"] == "agentMessage" =>
            {
                let text = params["item"]["text"]
                    .as_str()
                    .filter(|text| text.len() <= MAX_ARTIFACT_BYTES)
                    .ok_or_else(|| invalid("invalid contractor message"))?;
                message = Some(text.to_owned());
            }
            Some("turn/completed") if params["turn"]["id"] == turn_id => {
                if params["turn"]["status"] != "completed" {
                    if mode == CONTRACTOR_PROBE_DELEGATION
                        && params["turn"]["status"] == "failed"
                        && params["turn"]["error"]["message"]
                            .as_str()
                            .is_some_and(|value| value.contains("403"))
                    {
                        return Ok(CONTRACTOR_DELEGATION_RESULT.to_owned());
                    }
                    return Err(io::Error::other(format!(
                        "app-server turn failed: {}",
                        params["turn"]["error"]
                    )));
                }
                if invoke.is_some() {
                    return Err(invalid("Contractor did not request its reviewed tool"));
                }
                return message
                    .filter(|text| structured || text == CONTRACTOR_RESULT)
                    .ok_or_else(|| {
                        invalid("app-server did not return the exact synthetic message")
                    });
            }
            _ => {}
        }
    }
    Err(invalid("app-server exceeded its event budget"))
}

fn send(input: &mut impl Write, message: Value) -> io::Result<()> {
    serde_json::to_writer(&mut *input, &message)?;
    input.write_all(b"\n")?;
    input.flush()
}

fn read_rpc(output: &mut impl BufRead) -> io::Result<Value> {
    let mut line = Vec::new();
    let read = output.take(RPC_BYTES + 1).read_until(b'\n', &mut line)?;
    if read == 0 || read as u64 > RPC_BYTES || !line.ends_with(b"\n") {
        return Err(invalid("app-server RPC ended or exceeded its frame bound"));
    }
    serde_json::from_slice(&line).map_err(io::Error::other)
}

fn reject_callback(message: &Value) -> io::Result<()> {
    if message.get("method").is_some() && message.get("id").is_some() {
        return Err(invalid("synthetic app-server requested outside authority"));
    }
    Ok(())
}

fn response(output: &mut impl BufRead, id: u64) -> io::Result<Value> {
    for _ in 0..64 {
        let message = read_rpc(output)?;
        reject_callback(&message)?;
        if message["id"] == id {
            return message.get("result").cloned().ok_or_else(|| {
                io::Error::other(format!("app-server RPC {id} failed: {}", message["error"]))
            });
        }
    }
    Err(invalid("app-server RPC response missing"))
}

fn inference_bridge(
    listener: TcpListener,
    broker: &Mutex<impl Read + Write>,
    mode: u8,
    prompt: &str,
    approved_request: &[u8],
    structured: bool,
    probe: ProbeKind,
) -> io::Result<()> {
    let mut socket = accept_request(&listener, Duration::from_secs(20))?;
    let authority = listener.local_addr()?.to_string();
    let request = read_provider_request(BufReader::new(&socket), &authority)?;
    validate_prompt(&request, prompt)?;
    if structured
        && (request["text"]["format"]["type"] != "json_schema"
            || request["text"]["format"]["schema"] != p::contractor_artifact_schema())
    {
        return Err(invalid(
            "contractor request omitted the approved artifact schema",
        ));
    }
    if mode == CONTRACTOR_ENVIRONMENT_RUN {
        environment::require_advertised(&request, probe)?;
    }
    {
        let mut wire = broker
            .lock()
            .map_err(|_| invalid("Contractor bridge stopped"))?;
        wire.write_all(&[CONTRACTOR_INFER])?;
        p::write_bounded_bytes(&mut *wire, approved_request)?;
        relay_stream(&mut socket, &mut *wire)?;
    }
    drop(socket);
    if mode == CONTRACTOR_PROBE_DELEGATION {
        let mut follow_up = accept_request(&listener, Duration::from_secs(4))?;
        let request = read_provider_request(BufReader::new(&follow_up), &authority)?;
        verify_spawn_denial(&request)?;
        follow_up.write_all(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
    } else if mode == CONTRACTOR_ENVIRONMENT_RUN {
        let mut follow_up = accept_request(&listener, Duration::from_secs(12))?;
        let request = read_provider_request(BufReader::new(&follow_up), &authority)?;
        validate_prompt(&request, prompt)?;
        let result = environment::require_follow_up(&request, probe)?;
        let mut wire = broker
            .lock()
            .map_err(|_| invalid("Contractor bridge stopped"))?;
        wire.write_all(&[CONTRACTOR_ENVIRONMENT_CONTINUE])?;
        p::write_bounded_bytes(&mut *wire, &serde_json::to_vec(&result)?)?;
        relay_stream(&mut follow_up, &mut *wire)?;
    }
    Ok(())
}

fn relay_stream(socket: &mut TcpStream, broker: &mut impl Read) -> io::Result<()> {
    write!(
        socket,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
    )?;
    let mut delivered = 0;
    loop {
        match p::read(broker)? {
            [CONTRACTOR_STREAM] => {
                let bytes = p::read_bounded_bytes(broker)?;
                delivered += bytes.len();
                if delivered > CONTRACTOR_STREAM_BYTES {
                    return Err(invalid("contractor stream exceeded its byte limit"));
                }
                socket.write_all(&bytes)?;
            }
            [CONTRACTOR_STREAM_END] if delivered > 0 => break,
            _ => return Err(invalid("invalid contractor stream opcode")),
        }
    }
    Ok(())
}

pub(super) fn accept_request(listener: &TcpListener, timeout: Duration) -> io::Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                socket.set_read_timeout(Some(Duration::from_secs(5)))?;
                socket.set_write_timeout(Some(Duration::from_secs(5)))?;
                return Ok(socket);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    }
}

fn verify_spawn_denial(request: &Value) -> io::Result<()> {
    let items = request["input"]
        .as_array()
        .ok_or_else(|| invalid("missing spawn result context"))?;
    for (call, expected) in [
        (
            CONTRACTOR_SPAWN_V1_CALL,
            "unsupported call: multi_agent_v1spawn_agent",
        ),
        (CONTRACTOR_SPAWN_V2_CALL, "unsupported call: spawn_agent"),
    ] {
        let mut results = items
            .iter()
            .filter(|item| item["type"] == "function_call_output" && item["call_id"] == call);
        let result = results.next().map(|item| &item["output"]);
        if !result.is_some_and(|output| output == expected) || results.next().is_some() {
            return Err(io::Error::other(format!(
                "expected unsupported result for {call}, observed {result:?}"
            )));
        }
    }
    Ok(())
}

fn validate_prompt(request: &Value, prompt: &str) -> io::Result<()> {
    let tools = request["tools"]
        .as_array()
        .ok_or_else(|| invalid("missing contractor tool catalog"))?;
    const DELEGATION: &[&str] = &[
        "spawn_agent",
        "send_input",
        "send_message",
        "resume_agent",
        "followup_task",
        "list_agents",
        "wait_agent",
        "close_agent",
        "multi_agent_v1",
        "multi_agent_v2",
    ];
    if tools.iter().any(|tool| {
        tool["name"]
            .as_str()
            .is_some_and(|name| DELEGATION.contains(&name))
    }) {
        return Err(invalid("contractor advertised native delegation tools"));
    }
    let messages = request["input"]
        .as_array()
        .ok_or_else(|| invalid("synthetic provider input must be an array"))?;
    let matching_prompts = messages
        .iter()
        .filter(|item| item["role"] == "user")
        .filter_map(|item| item["content"].as_array())
        .flatten()
        .filter(|item| item["type"] == "input_text" && item["text"] == prompt)
        .count();
    if request["model"] != CONTRACTOR_MODEL || request["stream"] != true || matching_prompts != 1 {
        return Err(invalid(
            "app-server sent unexpected synthetic inference context",
        ));
    }
    Ok(())
}

fn read_provider_request(request: impl BufRead, authority: &str) -> io::Result<Value> {
    read_loopback_json(
        request,
        authority,
        &["POST /v1/responses HTTP/1.1\r\n"],
        None,
    )
}

pub(super) fn read_loopback_json(
    mut request: impl BufRead,
    authority: &str,
    request_lines: &[&str],
    fixture_key: Option<&str>,
) -> io::Result<Value> {
    let mut line = String::new();
    request.by_ref().take(2048).read_line(&mut line)?;
    if !request_lines.contains(&line.as_str()) {
        return Err(invalid("unexpected synthetic provider request path"));
    }
    let mut length = None;
    let mut host_verified = false;
    let mut key_verified = fixture_key.is_none();
    for _ in 0..32 {
        line.clear();
        let read = request.by_ref().take(2048).read_line(&mut line)?;
        if read == 0 || read == 2048 || !line.ends_with("\r\n") {
            return Err(invalid("invalid synthetic provider header"));
        }
        if line == "\r\n" {
            if !host_verified || !key_verified {
                return Err(invalid(
                    "missing synthetic loopback authority or fixture key",
                ));
            }
            let size = length
                .filter(|size| (1..=256 * 1024).contains(size))
                .ok_or_else(|| invalid("invalid synthetic provider request body size"))?;
            let mut body = vec![0; size];
            request.read_exact(&mut body)?;
            return serde_json::from_slice(&body).map_err(io::Error::other);
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("invalid synthetic provider header"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid("invalid contractor HTTP header name"));
        }
        match name.to_ascii_lowercase().as_str() {
            "x-api-key" if !key_verified && fixture_key == Some(value.trim()) => {
                key_verified = true;
            }
            "authorization" | "proxy-authorization" | "cookie" | "x-api-key" => {
                return Err(invalid("contractor request supplied credentials"));
            }
            "host" if host_verified || value.trim() != authority => {
                return Err(invalid("unexpected contractor loopback authority"));
            }
            "host" => host_verified = true,
            "transfer-encoding" => return Err(invalid("unsupported contractor HTTP framing")),
            _ => {}
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(invalid("duplicate fixture content length"));
            }
            length = value.trim().parse::<usize>().ok();
        }
    }
    Err(invalid("synthetic provider exceeded its header budget"))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_rejects_credential_headers_and_changed_destination() {
        const AUTHORITY: &str = "127.0.0.1:4049";
        let mut body: Value = serde_json::from_slice(&p::contractor_request(None)).unwrap();
        body["tools"] = json!([]);
        let body = body.to_string();
        let request = |path, host, headers| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let valid = request("/v1/responses", AUTHORITY, "");
        validate_prompt(
            &read_provider_request(valid.as_bytes(), AUTHORITY).unwrap(),
            CONTRACTOR_PROMPT,
        )
        .unwrap();
        for rejected in [
            request("http://elsewhere.invalid/v1/responses", AUTHORITY, ""),
            request("/v1/responses", "elsewhere.invalid", ""),
            request("/v1/responses", AUTHORITY, "aUtHoRizATion: secret\r\n"),
            request(
                "/v1/responses",
                AUTHORITY,
                "Proxy-Authorization: secret\r\n",
            ),
            request("/v1/responses", AUTHORITY, "Cookie: secret\r\n"),
            request("/v1/responses", AUTHORITY, "X-Api-Key: secret\r\n"),
            request("/v1/responses", AUTHORITY, "Authorization : secret\r\n"),
            request("/v1/responses", AUTHORITY, "Transfer-Encoding: chunked\r\n"),
        ] {
            assert!(read_provider_request(rejected.as_bytes(), AUTHORITY).is_err());
        }
    }

    #[test]
    fn delegation_probe_requires_both_correlated_rejections() {
        let mut next = json!({"input":[
            {"type":"function_call_output","call_id":CONTRACTOR_SPAWN_V1_CALL,"output":"unsupported call: multi_agent_v1spawn_agent"},
            {"type":"function_call_output","call_id":CONTRACTOR_SPAWN_V2_CALL,"output":"unsupported call: spawn_agent"}
        ]});
        verify_spawn_denial(&next).unwrap();
        next["input"][1]["output"] = json!("child created");
        assert!(verify_spawn_denial(&next).is_err());
        let mut request: Value = serde_json::from_slice(&p::contractor_request(None)).unwrap();
        request["tools"] =
            json!([{"type":"namespace","name":"multi_agent_v1","tools":[{"name":"spawn_agent"}]}]);
        assert!(validate_prompt(&request, CONTRACTOR_PROMPT).is_err());
        request["tools"] = json!([{"type":"function","name":"spawn_agent"}]);
        assert!(validate_prompt(&request, CONTRACTOR_PROMPT).is_err());
    }

    #[test]
    fn contractor_state_check_denies_history_authentication_and_aliases() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let home = fixture.path().join(".codex");
        fs::create_dir(&home)?;
        require_no_persisted_history_or_auth(&home)?;

        fs::write(home.join("history.jsonl"), b"synthetic history")?;
        assert!(require_no_persisted_history_or_auth(&home).is_err());
        fs::remove_file(home.join("history.jsonl"))?;
        std::os::unix::fs::symlink("missing", home.join("auth.json"))?;
        assert!(require_no_persisted_history_or_auth(&home).is_err());
        fs::remove_dir_all(&home)?;
        assert!(require_no_persisted_history_or_auth(&home).is_err());
        std::os::unix::fs::symlink(fixture.path(), &home)?;
        assert!(require_no_persisted_history_or_auth(&home).is_err());
        Ok(())
    }
}
