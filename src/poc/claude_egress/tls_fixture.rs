//! Single-use synthetic Messages endpoint to exercise end-to-end TLS.
//! Used only with a host-created loopback listener and fresh test certificate.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    sync::Arc,
    thread::{self, ScopedJoinHandle},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use serde_json::Value;
#[cfg(any(target_os = "linux", test))]
use serde_json::json;

use super::Result;
#[cfg(target_os = "linux")]
use super::{CLAUDE_RELAY_RESULT, NAME};
#[cfg(any(target_os = "linux", test))]
use area51::protocol::claude_relay_prompt;

const WINDOW: Duration = Duration::from_secs(18);
const HEADER_CAP: usize = 16 * 1024;
const BODY_CAP: usize = 128 * 1024;
#[cfg(any(target_os = "linux", test))]
const MODEL: &str = "claude-haiku-4-5-20251001";

pub(super) struct Fixture {
    pub(super) address: SocketAddr,
    pub(super) certificate_pem: String,
    listener: TcpListener,
    config: Arc<ServerConfig>,
}

impl Fixture {
    #[cfg(target_os = "linux")]
    pub(super) fn bind() -> Result<Self> {
        Self::bind_for_name(NAME)
    }

    pub(super) fn bind_for_name(name: &str) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let identity = rcgen::generate_simple_self_signed(vec![name.into()])?;
        let config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
        )?;
        let encoded = STANDARD.encode(identity.cert.der());
        let mut certificate_pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in encoded.as_bytes().chunks(64) {
            certificate_pem.push_str(std::str::from_utf8(line)?);
            certificate_pem.push('\n');
        }
        certificate_pem.push_str("-----END CERTIFICATE-----\n");
        Ok(Self {
            address: listener.local_addr()?,
            certificate_pem,
            listener,
            config: Arc::new(config),
        })
    }

    /// Start only after the host destination gate connects the socket. No
    /// independent endpoint lookup or Internet inference can occur here.
    #[cfg(target_os = "linux")]
    pub(super) fn serve<'s>(
        &self,
        scope: &'s thread::Scope<'s, '_>,
        connection: usize,
        result: String,
    ) -> io::Result<ScopedJoinHandle<'s, std::result::Result<(), String>>> {
        self.serve_once(scope, move |tls| {
            let request = read_request(tls, |path| {
                matches!(path, "/v1/messages" | "/v1/messages?beta=true")
            })?;
            if !matches_request(&request, &claude_relay_prompt(connection)) {
                return Err("unexpected synthetic Claude Messages body".into());
            }
            write_result(tls, &result)?;
            Ok(())
        })
    }

    pub(super) fn serve_login_refusal<'s>(
        &self,
        scope: &'s thread::Scope<'s, '_>,
    ) -> io::Result<ScopedJoinHandle<'s, std::result::Result<(), String>>> {
        self.serve_once(scope, |tls| {
            let request = read_request(tls, |path| path.starts_with('/'))?;
            if request["code"] != area51::protocol::CLAUDE_LOGIN_RELAY_CODE {
                return Err("synthetic login endpoint refused a non-fixture authorization code".into());
            }
            let body = b"{\"error\":\"invalid_grant\"}";
            write!(tls, "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
            tls.write_all(body)?;
            Ok(())
        })
    }

    fn serve_once<'s>(
        &self,
        scope: &'s thread::Scope<'s, '_>,
        respond: impl FnOnce(&mut StreamOwned<ServerConnection, std::net::TcpStream>) -> Result<()>
        + Send
        + 's,
    ) -> io::Result<ScopedJoinHandle<'s, std::result::Result<(), String>>> {
        let accept_deadline = Instant::now() + WINDOW;
        let (socket, peer) = loop {
            match self.listener.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && Instant::now() < accept_deadline =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => return Err(error),
            }
        };
        if !peer.ip().is_loopback() {
            return Err(io::Error::other("synthetic TLS peer is not loopback"));
        }
        let config = self.config.clone();
        thread::Builder::new()
            .name("synthetic-claude-tls".into())
            .spawn_scoped(scope, move || -> std::result::Result<(), String> {
                let serve = || -> Result<()> {
                    // Darwin can inherit nonblocking mode from the listener.
                    // The TLS reader needs the socket deadlines to apply.
                    socket.set_nonblocking(false)?;
                    socket.set_read_timeout(Some(WINDOW))?;
                    socket.set_write_timeout(Some(WINDOW))?;
                    let mut tls = StreamOwned::new(ServerConnection::new(config)?, socket);
                    respond(&mut tls)?;
                    tls.conn.send_close_notify();
                    tls.flush()?;
                    Ok(())
                };
                serve().map_err(|error| error.to_string())
            })
    }
}

#[cfg(target_os = "linux")]
pub(super) fn fresh_result() -> Result<String> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| "synthetic Claude fixture entropy unavailable")?;
    Ok(format!(
        "{CLAUDE_RELAY_RESULT}-{}",
        crate::package_release::digest_hex(&nonce)
    ))
}

fn read_request(stream: &mut impl Read, path_allowed: impl FnOnce(&str) -> bool) -> Result<Value> {
    let deadline = Instant::now() + WINDOW;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= HEADER_CAP || Instant::now() >= deadline {
            return Err("synthetic Claude Messages header limit".into());
        }
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        header.push(byte[0]);
    }
    let mut headers = [httparse::EMPTY_HEADER; 40];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(&header)?.is_complete()
        || request.method != Some("POST")
        || !request.path.is_some_and(path_allowed)
    {
        return Err("unexpected synthetic Claude Messages method or path".into());
    }
    let mut size = None;
    for field in request.headers {
        if field.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("unexpected synthetic request transfer encoding".into());
        }
        if field.name.eq_ignore_ascii_case("content-length")
            && size
                .replace(std::str::from_utf8(field.value)?.parse::<usize>()?)
                .is_some()
        {
            return Err("duplicate synthetic request content length".into());
        }
    }
    let size = size
        .filter(|len| *len > 0 && *len <= BODY_CAP)
        .ok_or("missing or excessive synthetic Claude Messages body length")?;
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(any(target_os = "linux", test))]
fn matches_request(request: &Value, prompt: &str) -> bool {
    request["model"] == MODEL
        && request["stream"] == true
        && request
            .get("tools")
            .is_none_or(|tools| tools.as_array().is_some_and(Vec::is_empty))
        && request["messages"].as_array().is_some_and(|messages| {
            messages.len() == 1
                && messages.first().is_some_and(|message| {
                    if message["role"] != "user" {
                        return false;
                    }
                    match &message["content"] {
                        Value::String(text) => text == prompt,
                        Value::Array(blocks) => blocks
                            .iter()
                            .any(|block| block["type"] == "text" && block["text"] == prompt),
                        _ => false,
                    }
                })
        })
}

#[cfg(target_os = "linux")]
fn write_result(stream: &mut impl Write, result: &str) -> io::Result<()> {
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
    )?;
    let mut event = |kind: &str, data: Value| write!(stream, "event: {kind}\ndata: {data}\n\n");
    event(
        "message_start",
        json!({"type":"message_start","message":{
            "type":"message","id":"msg_area51_synthetic_relay","role":"assistant",
            "model":MODEL,"content":[],"stop_reason":null,"stop_sequence":null,
            "usage":{"input_tokens":10,"output_tokens":1}
        }}),
    )?;
    event(
        "content_block_start",
        json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
    )?;
    event(
        "content_block_delta",
        json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":result}}),
    )?;
    event(
        "content_block_stop",
        json!({"type":"content_block_stop","index":0}),
    )?;
    event(
        "message_delta",
        json!({"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":3}}),
    )?;
    event("message_stop", json!({"type":"message_stop"}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_synthetic_prompt_and_no_tools() {
        let prompt = claude_relay_prompt(0);
        let mut request = json!({
            "model":MODEL,"stream":true,"tools":[],
            "messages":[{"role":"user","content":prompt}]
        });
        assert!(matches_request(&request, &prompt));
        assert!(!matches_request(&request, &claude_relay_prompt(1)));
        request["tools"] = json!([{"name":"Read"}]);
        assert!(!matches_request(&request, &prompt));
        request["tools"] = json!([]);
        request["messages"][0]["content"] = json!("another prompt");
        assert!(!matches_request(&request, &prompt));
    }
}
