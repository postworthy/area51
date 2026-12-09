//! Loopback-only synthetic token endpoint. Its certificate is trusted only by
//! the client created for this fixture, never by the public provider transport.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener},
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use super::oidc::{HttpsClient, REVOCATION_PATH, RevocationClient};
use crate::Result;

const TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN_PATH: &str = "/api/accounts/oauth/token";
const RESPONSES_PATH: &str = "/v1/responses";
pub(super) const MODELS_PATH: &str = "/v1/models";
pub(super) type ServerHandle = JoinHandle<std::result::Result<(), String>>;

pub(super) struct Reply {
    status: &'static str,
    body: Vec<u8>,
    truncated: bool,
    content_type: Option<&'static str>,
    expect_close: bool,
    withhold_headers: bool,
}

impl Reply {
    pub(super) fn json(body: Vec<u8>) -> Self {
        Self {
            status: "200 OK",
            body,
            truncated: false,
            content_type: Some("application/json"),
            expect_close: false,
            withhold_headers: false,
        }
    }

    #[cfg(test)]
    pub(super) fn unauthorized(body: Vec<u8>) -> Self {
        Self {
            status: "401 Unauthorized",
            body,
            truncated: false,
            content_type: Some("application/json"),
            expect_close: false,
            withhold_headers: false,
        }
    }

    pub(super) fn truncated(body: Vec<u8>) -> Self {
        Self {
            status: "200 OK",
            body,
            truncated: true,
            content_type: Some("application/json"),
            expect_close: false,
            withhold_headers: false,
        }
    }

    pub(super) fn bad_request(body: Vec<u8>) -> Self {
        Self {
            status: "400 Bad Request",
            body,
            truncated: false,
            content_type: Some("application/json"),
            expect_close: false,
            withhold_headers: false,
        }
    }

    pub(super) fn unavailable() -> Self {
        Self {
            status: "503 Service Unavailable",
            body: Vec::new(),
            truncated: false,
            content_type: Some("application/json"),
            expect_close: false,
            withhold_headers: false,
        }
    }

    pub(super) fn forbidden(body: Vec<u8>) -> Self {
        Self {
            status: "403 Forbidden",
            ..Self::json(body)
        }
    }

    pub(super) fn events(body: Vec<u8>, expect_close: bool) -> Self {
        Self {
            status: "200 OK",
            body,
            truncated: expect_close,
            content_type: Some("Text/Event-Stream ; charset=UTF-8"),
            expect_close,
            withhold_headers: false,
        }
    }
    pub(super) fn without_content_type(mut self) -> Self {
        self.content_type = None;
        self
    }

    pub(super) fn silent() -> Self {
        Self {
            withhold_headers: true,
            ..Self::events(Vec::new(), true)
        }
    }
}

struct Request {
    body: String,
    authorization: Option<Zeroizing<String>>,
}

pub(super) fn start_responses(
    requests: usize,
    reply: impl FnMut(&str, &str) -> Result<Reply> + Send + 'static,
) -> Result<(crate::responses::SubscriptionRoute, ServerHandle)> {
    let (listener, identity) = bind_fixture()?;
    start_responses_on(listener, identity, requests, TIMEOUT, reply)
}

pub(super) struct PreparedResponses {
    listener: TcpListener,
    identity: rcgen::CertifiedKey<rcgen::KeyPair>,
}

impl PreparedResponses {
    pub(super) fn bind() -> Result<(crate::responses::SubscriptionRoute, Self)> {
        let (listener, identity) = bind_fixture()?;
        let port = listener.local_addr()?.port();
        let cert = identity.cert.der();
        let route =
            super::host_inference_route(Some((port, cert))).with_local_fixture_certificate(cert);
        Ok((route, Self { listener, identity }))
    }

    pub(super) fn start(
        self,
        requests: usize,
        reply: impl FnMut(&str, &str) -> Result<Reply> + Send + 'static,
    ) -> Result<ServerHandle> {
        // Prepared fixture routes may wait for cold guest boot or a reviewed
        // broker operation between calls. Keep each HTTP read/write short.
        let (_, handle) = start_responses_on(
            self.listener,
            self.identity,
            requests,
            Duration::from_secs(45),
            reply,
        )?;
        Ok(handle)
    }
}

#[cfg(test)]
pub(super) fn start_observed_responses(
    reply: impl FnMut(&str, &str) -> Result<Reply> + Send + 'static,
) -> Result<(
    crate::responses::SubscriptionRoute,
    ServerHandle,
    TcpListener,
)> {
    let (listener, identity) = bind_fixture()?;
    let observer = listener.try_clone()?;
    let (route, handle) = start_responses_on(listener, identity, 1, TIMEOUT, reply)?;
    Ok((route, handle, observer))
}

fn start_responses_on(
    listener: TcpListener,
    identity: rcgen::CertifiedKey<rcgen::KeyPair>,
    requests: usize,
    accept_timeout: Duration,
    mut reply: impl FnMut(&str, &str) -> Result<Reply> + Send + 'static,
) -> Result<(crate::responses::SubscriptionRoute, ServerHandle)> {
    let (port, cert, handle) = start_bound(
        listener,
        identity,
        RESPONSES_PATH,
        requests,
        accept_timeout,
        move |request| {
            let authorization = request
                .authorization
                .ok_or("synthetic Responses request lacks bearer authorization")?;
            reply(&request.body, &authorization)
        },
    )?;
    Ok((super::host_inference_route(Some((port, &cert))), handle))
}

pub(super) fn start_models(
    requests: usize,
    mut reply: impl FnMut(&str) -> Result<Reply> + Send + 'static,
) -> Result<(String, ureq::Agent, ServerHandle)> {
    let (port, cert, handle) = start_on(MODELS_PATH, requests, move |request| {
        let authorization = request
            .authorization
            .ok_or("synthetic catalog lacks authorization")?;
        reply(&authorization)
    })?;
    use ureq::tls::{Certificate, RootCerts};
    let roots = RootCerts::new_with_certs(&[Certificate::from_der(&cert).to_owned()]);
    Ok((
        format!("https://127.0.0.1:{port}{MODELS_PATH}"),
        super::oidc::https_agent(roots),
        handle,
    ))
}

pub(super) fn start(
    reply: impl FnOnce(&str) -> Result<Reply> + Send + 'static,
) -> Result<(HttpsClient, ServerHandle)> {
    let mut reply = Some(reply);
    let (port, cert, handle) = start_on(TOKEN_PATH, 1, move |request| {
        reply
            .take()
            .ok_or("unexpected repeated synthetic request")?(&request.body)
    })?;
    Ok((HttpsClient::fixture(port, &cert), handle))
}

pub(super) fn start_revocation(
    discovery: &[u8],
    requests: usize,
    mut reply: impl FnMut(&str) -> Result<Reply> + Send + 'static,
) -> Result<(RevocationClient, ServerHandle)> {
    let (port, cert, handle) = start_on(REVOCATION_PATH, requests, move |request| {
        reply(&request.body)
    })?;
    Ok((RevocationClient::fixture(port, &cert, discovery)?, handle))
}

fn bind_fixture() -> Result<(TcpListener, rcgen::CertifiedKey<rcgen::KeyPair>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    Ok((listener, identity))
}

/// Keep the loopback socket open without servicing it. The caller verifies
/// that no TCP connection arrived, even if a client never tried to send TLS.
pub(crate) fn no_dispatch_responses() -> Result<(crate::responses::SubscriptionRoute, TcpListener)>
{
    let (listener, identity) = bind_fixture()?;
    let port = listener.local_addr()?.port();
    let route = super::host_inference_route(Some((port, identity.cert.der())));
    Ok((route, listener))
}

fn start_on(
    path: &'static str,
    requests: usize,
    reply: impl FnMut(Request) -> Result<Reply> + Send + 'static,
) -> Result<(u16, Vec<u8>, ServerHandle)> {
    let (listener, identity) = bind_fixture()?;
    start_bound(listener, identity, path, requests, TIMEOUT, reply)
}

fn start_bound(
    listener: TcpListener,
    rcgen::CertifiedKey { cert, signing_key }: rcgen::CertifiedKey<rcgen::KeyPair>,
    path: &'static str,
    requests: usize,
    accept_timeout: Duration,
    mut reply: impl FnMut(Request) -> Result<Reply> + Send + 'static,
) -> Result<(u16, Vec<u8>, ServerHandle)> {
    let port = listener.local_addr()?.port();
    let server = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
    )?;
    let server = Arc::new(server);
    let handle = thread::spawn(move || {
        for _ in 0..requests {
            serve(&listener, server.clone(), path, accept_timeout, &mut reply)
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    });
    Ok((port, cert.der().to_vec(), handle))
}

fn serve(
    listener: &TcpListener,
    server: Arc<ServerConfig>,
    path: &str,
    accept_timeout: Duration,
    reply: impl FnOnce(Request) -> Result<Reply>,
) -> Result<()> {
    let deadline = Instant::now() + accept_timeout;
    let socket = loop {
        match listener.accept() {
            Ok((socket, peer)) if peer.ip().is_loopback() => break socket,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            _ => return Err("synthetic TLS server could not accept a loopback client".into()),
        }
    };
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let mut stream = StreamOwned::new(ServerConnection::new(server)?, socket);
    let request = read_request(&mut stream, Instant::now() + TIMEOUT, path)?;
    let reply = reply(request)?;
    if !reply.withhold_headers {
        write!(stream, "HTTP/1.1 {}\r\n", reply.status)?;
        if let Some(content_type) = reply.content_type {
            write!(stream, "Content-Type: {content_type}\r\n")?;
        }
        write!(
            stream,
            "Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reply.body.len() + usize::from(reply.truncated)
        )?;
        stream.write_all(&reply.body)?;
    }
    if reply.expect_close {
        stream.flush()?;
        return match stream.read(&mut [0; 1]) {
            Ok(0) => Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) =>
            {
                Ok(())
            }
            _ => Err("cancelled HTTPS response did not close the transport".into()),
        };
    }
    stream.conn.send_close_notify();
    stream.flush()?;
    Ok(())
}

fn read_request(stream: &mut impl Read, deadline: Instant, path: &str) -> Result<Request> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() == 8192 || Instant::now() >= deadline {
            return Err("synthetic token request header limit exceeded".into());
        }
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        header.push(byte[0]);
    }
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(&header)?.is_complete()
        || request.method != Some(if path == MODELS_PATH { "GET" } else { "POST" })
        || request.path != Some(path)
    {
        return Err("synthetic HTTPS endpoint received an unexpected method or path".into());
    }
    let mut length = None;
    let mut content_type = None;
    let mut authorization = None;
    for field in request.headers {
        if field.name.eq_ignore_ascii_case("content-length")
            && length.replace(field.value).is_some()
        {
            return Err("duplicate synthetic token request length".into());
        }
        if field.name.eq_ignore_ascii_case("content-type")
            && content_type.replace(field.value).is_some()
        {
            return Err("duplicate synthetic token request Content-Type".into());
        }
        if field.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("unexpected transfer encoding on synthetic token request".into());
        }
        if field.name.eq_ignore_ascii_case("authorization")
            && authorization.replace(field.value).is_some()
        {
            return Err("duplicate synthetic authorization header".into());
        }
    }
    let authorization = authorization
        .map(|header| std::str::from_utf8(header).map(|header| Zeroizing::new(header.to_owned())))
        .transpose()?;
    if path == MODELS_PATH {
        if length.is_some_and(|field| field != b"0") || content_type.is_some() {
            return Err("synthetic model catalog received a request body".into());
        }
        return Ok(Request {
            body: String::new(),
            authorization,
        });
    }
    let responses = path == RESPONSES_PATH;
    let expected_type: &[u8] = if responses {
        b"application/json"
    } else {
        b"application/x-www-form-urlencoded"
    };
    if content_type != Some(expected_type) || responses != authorization.is_some() {
        return Err("unexpected synthetic request content type or authorization".into());
    }
    let size: usize =
        std::str::from_utf8(length.ok_or("synthetic token request lacks length")?)?.parse()?;
    if size == 0 || size > if responses { 16 * 1024 } else { 8192 } {
        return Err("synthetic token request body exceeds limits".into());
    }
    let mut body = vec![0; size];
    stream.read_exact(&mut body)?;
    Ok(Request {
        body: String::from_utf8(body)?,
        authorization,
    })
}
