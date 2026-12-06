//! Synthetic exercises of host-owned CONNECT and TLS destination checks.
//!
//! The fixture dials only an operator-owned listener. It never resolves a guest
//! name and provides no public network transport or live authorization.

use std::{
    io::{self, Cursor, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use area51::{
    capsule::{SourceFile, SourceRevision, TaskCapsule},
    protocol::{self as p, *},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, pki_types::ServerName, server::Acceptor,
};

use super::{
    ManagedPayload, Result, ReviewedWorkerLaunch, Runtime, launch_managed,
    register_managed_execution, start_fixture_worker,
};
use crate::{
    conformance, director,
    ledger::{AssignmentGrants, DirectorExecutionOutcome, Ledger, Scope},
    scratch::ScratchRoot,
};

#[cfg(target_os = "linux")]
use crate::krun;
use std::thread;

mod attended;
mod destinations;
mod direct_terminal;
#[cfg(target_os = "linux")]
mod joined_terminal;
#[cfg(target_os = "linux")]
mod login_help;
mod organization;
#[cfg(target_os = "linux")]
mod post_login;
#[cfg(target_os = "linux")]
mod post_login_policy;
mod relay;
#[cfg(target_os = "linux")]
mod terminal;
mod tls_fixture;

#[cfg(target_os = "linux")]
pub(crate) use joined_terminal::managed_login_terminal;
#[cfg(target_os = "linux")]
pub(crate) use login_help::{managed_login_help, managed_login_opener, managed_login_prompt};
#[cfg(target_os = "linux")]
pub(crate) use post_login::managed_post_login;
#[cfg(target_os = "linux")]
pub(crate) use terminal::managed_terminal_probe;

const NAME: &str = CLAUDE_EGRESS_FIXTURE_NAME;
const AUTHORITY: &str = "claude-fixture.invalid:443";
const CONNECT: &[u8] =
    b"CONNECT claude-fixture.invalid:443 HTTP/1.1\r\nHost: claude-fixture.invalid:443\r\n\r\n";
const IO_LIMIT: Duration = Duration::from_secs(3);

pub(crate) use attended::{
    ApprovedClaudeLaunch, AttendedPurpose, forget_retained, preview as attended_login_preview,
    preview_retained, probe_browser_handoff, probe_doctor, probe_idle, probe_volume,
    run as attended_login, run_approved_assignment, run_retained,
};
pub(crate) use direct_terminal::probe as managed_direct_terminal_fixture;

pub(crate) fn login_settings(org: &str) -> Result<Vec<u8>> {
    Ok(organization::ReviewedOrganizationPolicy::new(org)?
        .staged_bytes()
        .to_vec())
}

pub(crate) fn preview_login_route(organization: &str, output: &mut impl Write) -> Result<()> {
    let policy = organization::ReviewedOrganizationPolicy::new(organization)?;
    let route = destinations::ReviewedLoginDestinations::new(&policy)?;
    output.write_all(route.manifest_bytes())?;
    Ok(())
}

fn allowed_connect(bytes: &[u8], authority: &str) -> bool {
    if bytes.len() > 1024 {
        return false;
    }
    let mut headers = [httparse::EMPTY_HEADER; 8];
    let mut request = httparse::Request::new(&mut headers);
    if !matches!(request.parse(bytes), Ok(httparse::Status::Complete(end)) if end == bytes.len())
        || request.method != Some("CONNECT")
        || request.path != Some(authority)
        || request.version != Some(1)
    {
        return false;
    }
    let mut host = None;
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("host") {
            if host.replace(header.value).is_some() {
                return false;
            }
        } else if !header.name.eq_ignore_ascii_case("proxy-connection")
            && !header.name.eq_ignore_ascii_case("user-agent")
        {
            return false;
        }
    }
    host == Some(authority.as_bytes())
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (prefix, rest) = input.split_at_checked(size)?;
    *input = rest;
    Some(prefix)
}

fn vector<'a>(input: &mut &'a [u8], wide: bool) -> Option<&'a [u8]> {
    let size = if wide {
        usize::from(u16::from_be_bytes(take(input, 2)?.try_into().ok()?))
    } else {
        usize::from(*take(input, 1)?.first()?)
    };
    take(input, size)
}

fn visible_client_hello(mut record: &[u8]) -> Option<()> {
    // One bounded, complete record is sufficient for the pinned fixture.
    // Encrypted ClientHello is refused because the gate requires the actual name.
    if record.len() > 4096 || !record.starts_with(&[22, 3]) {
        return None;
    }
    take(&mut record, 3)?;
    let mut hello = vector(&mut record, true)?;
    if !record.is_empty() || take(&mut hello, 1)? != [1] {
        return None;
    }
    let [high, middle, low] = <[u8; 3]>::try_from(take(&mut hello, 3)?).ok()?;
    if hello.len() != u32::from_be_bytes([0, high, middle, low]) as usize {
        return None;
    }
    take(&mut hello, 34)?;
    vector(&mut hello, false)?; // session ID
    vector(&mut hello, true)?; // cipher suites
    vector(&mut hello, false)?; // compression methods
    let mut extensions = vector(&mut hello, true)?;
    if !hello.is_empty() {
        return None;
    }
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        if kind == [0xfe, 0x0d] {
            return None;
        }
        vector(&mut extensions, true)?;
    }
    Some(())
}

fn allowed_hello(bytes: &[u8], name: &str) -> bool {
    if visible_client_hello(bytes).is_none() {
        return false;
    }
    let mut parser = Acceptor::default();
    parser.read_tls(&mut Cursor::new(bytes)).ok() == Some(bytes.len())
        && matches!(parser.accept(), Ok(Some(hello)) if hello.client_hello().server_name() == Some(name))
}

fn open_reviewed(
    header: &[u8],
    hello: &[u8],
    destination: SocketAddr,
    current: &impl Fn() -> Result<()>,
) -> Result<Option<TcpStream>> {
    if !allowed_connect(header, AUTHORITY) || !allowed_hello(hello, NAME) {
        return Ok(None);
    }
    current()?;
    // The address is held by the host. No guest authority or DNS result can change it.
    let mut stream = TcpStream::connect_timeout(&destination, IO_LIMIT)?;
    stream.set_write_timeout(Some(IO_LIMIT))?;
    stream.set_read_timeout(Some(IO_LIMIT))?;
    current()?;
    stream.write_all(hello)?;
    Ok(Some(stream))
}

fn verify_round_trip(
    listener: &TcpListener,
    proxy: &mut TcpStream,
    hello: &[u8],
) -> Result<Vec<u8>> {
    let mut observed = observed_hello(listener, proxy.local_addr()?, hello)?;
    observed.write_all(CLAUDE_EGRESS_CANARY)?;
    approved_reply(proxy, &|| Ok(()))
}

fn observation_time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "TLS offer observation timed out"))
}

fn observed_hello(
    listener: &TcpListener,
    expected_peer: SocketAddr,
    hello: &[u8],
) -> Result<TcpStream> {
    // The listener stays nonblocking so the negative network tests can check
    // immediately for an unexpected dial. The approved connection gets a
    // bounded wait and must be the connection opened by this fixture.
    let deadline = Instant::now() + IO_LIMIT;
    let (mut observed, peer) = loop {
        let remaining = observation_time_left(deadline)?;
        match listener.accept() {
            Ok(connection) => break connection,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return egress_fixture_stage("accept approved TLS peer", Err(error)),
        }
    };
    if peer != expected_peer {
        return Err("the selected endpoint accepted an unexpected TLS peer".into());
    }
    // Accepted descriptor flags can differ across platforms. Do not inherit
    // the listener's I/O mode and assume a read timeout makes it blocking.
    egress_fixture_stage("set TLS peer blocking", observed.set_nonblocking(false))?;
    let mut bytes = vec![0; hello.len()];
    let mut read = 0;
    while read != bytes.len() {
        egress_fixture_stage(
            "set approved TLS read timeout",
            observed.set_read_timeout(Some(observation_time_left(deadline)?)),
        )?;
        match observed.read(&mut bytes[read..]) {
            Ok(0) => {
                return Err("the selected endpoint closed before the complete TLS offer".into());
            }
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return egress_fixture_stage("read approved TLS bytes", Err(error)),
        }
    }
    if bytes != hello {
        return Err("the selected endpoint received changed TLS bytes".into());
    }
    egress_fixture_stage(
        "set TLS peer timeout",
        observed.set_read_timeout(Some(IO_LIMIT)),
    )?;
    Ok(observed)
}

fn approved_reply(proxy: &mut TcpStream, current: &impl Fn() -> Result<()>) -> Result<Vec<u8>> {
    current()?;
    let mut response = vec![0; CLAUDE_EGRESS_CANARY.len()];
    proxy.read_exact(&mut response)?;
    current()?;
    Ok(response)
}

pub(super) fn cli_proxy_probe(broker: &mut (impl Read + Write)) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    broker.write_all(&[CLAUDE_PROXY_PREFLIGHT])?;
    let request = p::read_bounded_bytes(broker)?;
    let hello = p::read_bounded_bytes(broker)?;
    let Some(mut stream) = open_reviewed(&request, &hello, listener.local_addr()?, &|| Ok(()))?
    else {
        return Err(
            "unmodified Claude proxy request did not match the synthetic destination gate".into(),
        );
    };
    let receipt = verify_round_trip(&listener, &mut stream, &hello)?;
    broker.write_all(&[CLAUDE_EGRESS_ACCEPTED])?;
    p::write_bounded_bytes(broker, &receipt)?;
    if p::read::<2>(broker)? != [REPLY, CLAUDE_EGRESS_ACCEPTED] {
        return Err("Claude proxy fixture did not verify cleanup".into());
    }
    println!(
        "Unmodified Claude Code sent the reviewed HTTPS CONNECT and TLS name through its configured proxy."
    );
    Ok(())
}

fn client_hello(name: &str, send_sni: bool) -> Result<Vec<u8>> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth();
    config.enable_sni = send_sni;
    let mut client =
        ClientConnection::new(Arc::new(config), ServerName::try_from(name.to_owned())?)?;
    let mut bytes = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut bytes)?;
    }
    Ok(bytes)
}

pub(crate) fn guest_probe(bundle: &Path, worker: &Path) -> Result<()> {
    let mut guest = start_fixture_worker(bundle, worker)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let destination = listener.local_addr()?;
    let stream = guest
        .broker
        .as_mut()
        .ok_or("missing synthetic guest broker")?;
    let hello = client_hello(NAME, true)?;
    let other_hello = client_hello("alternate-fixture.invalid", true)?;
    let no_sni = client_hello(NAME, false)?;
    let denied_header = b"CONNECT alternate-fixture.invalid:443 HTTP/1.1\r\nHost: alternate-fixture.invalid:443\r\n\r\n";
    let cases = [
        (
            "other CONNECT authority",
            denied_header.as_slice(),
            hello.as_slice(),
            false,
        ),
        (
            "mismatched ClientHello name",
            CONNECT,
            other_hello.as_slice(),
            false,
        ),
        (
            "missing ClientHello name",
            CONNECT,
            no_sni.as_slice(),
            false,
        ),
        (
            "approved authority and ClientHello name",
            CONNECT,
            hello.as_slice(),
            true,
        ),
    ];
    for (label, header, hello, expected) in cases {
        stream.write_all(&[CLAUDE_EGRESS_PROBE])?;
        p::write_bounded_bytes(stream, header)?;
        p::write_bounded_bytes(stream, hello)?;
        let request = p::read_bounded_bytes(stream)?;
        let received = p::read_bounded_bytes(stream)?;
        let opened = open_reviewed(&request, &received, destination, &|| Ok(()))?;
        if opened.is_some() != expected {
            return Err(format!("unexpected destination admission for {label}").into());
        }
        let receipt = match opened {
            Some(mut proxy) => {
                let response = verify_round_trip(&listener, &mut proxy, hello)?;
                stream.write_all(&[CLAUDE_EGRESS_ACCEPTED])?;
                p::write_bounded_bytes(stream, &response)?;
                CLAUDE_EGRESS_ACCEPTED
            }
            None => {
                if !matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                {
                    return Err("a refused request nevertheless connected".into());
                }
                stream.write_all(&[CLAUDE_EGRESS_DENIED])?;
                CLAUDE_EGRESS_DENIED
            }
        };
        if p::read::<2>(stream)? != [REPLY, receipt] {
            return Err("wrong synthetic egress receipt".into());
        }
        println!("Synthetic host egress gate passed: {label}.");
    }
    guest.stop("Claude egress fixture")?;
    Ok(())
}

fn require_egress_time(now: Instant, deadline: Instant) -> io::Result<()> {
    if now >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "guest egress lease expired",
        ));
    }
    Ok(())
}

fn managed_authority(
    ledger: &Ledger,
    execution: i64,
    deadline: Instant,
) -> impl Fn() -> Result<()> + '_ {
    move || {
        require_egress_time(Instant::now(), deadline)?;
        ledger.require_active_execution(execution)?;
        Ok(())
    }
}

fn egress_fixture_stage<T>(
    stage: &'static str,
    result: std::result::Result<T, impl std::fmt::Display>,
) -> Result<T> {
    result.map_err(|error| format!("managed egress fixture {stage}: {error}").into())
}

fn exercise_managed(
    broker: &mut (impl Read + Write),
    ledger: &mut Ledger,
    execution: i64,
) -> Result<()> {
    let listener = egress_fixture_stage("bind", TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
    egress_fixture_stage("listener mode", listener.set_nonblocking(true))?;
    let hello = egress_fixture_stage("prepare TLS offer", client_hello(NAME, true))?;
    egress_fixture_stage("send probe", broker.write_all(&[CLAUDE_EGRESS_PROBE]))?;
    egress_fixture_stage(
        "send CONNECT fixture",
        p::write_bounded_bytes(broker, CONNECT),
    )?;
    egress_fixture_stage("send TLS fixture", p::write_bounded_bytes(broker, &hello))?;
    let request = egress_fixture_stage("read CONNECT from broker", p::read_bounded_bytes(broker))?;
    let received = egress_fixture_stage("read TLS from broker", p::read_bounded_bytes(broker))?;
    let address = egress_fixture_stage("listener address", listener.local_addr())?;
    let now = Instant::now();
    let expired = open_reviewed(
        &request,
        &received,
        address,
        &managed_authority(ledger, execution, now),
    )
    .err()
    .ok_or("expired egress lease did not fail closed")?;
    if expired
        .downcast_ref::<io::Error>()
        .is_none_or(|err| err.kind() != io::ErrorKind::PermissionDenied)
        || !matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    {
        return Err("expired managed egress opened its endpoint".into());
    }

    let deadline = now + IO_LIMIT;
    let mut connection = egress_fixture_stage(
        "open reviewed connection",
        open_reviewed(
            &request,
            &received,
            address,
            &managed_authority(ledger, execution, deadline),
        ),
    )?
    .ok_or("reviewed managed destination did not open")?;
    let mut observed = egress_fixture_stage(
        "observe approved TLS offer",
        observed_hello(&listener, connection.local_addr()?, &hello),
    )?;
    egress_fixture_stage("commit revocation", ledger.request_director_stop(execution))?;
    egress_fixture_stage(
        "write synthetic canary",
        observed.write_all(CLAUDE_EGRESS_CANARY),
    )?;
    let denied = approved_reply(
        &mut connection,
        &managed_authority(ledger, execution, deadline),
    )
    .err()
    .ok_or("revoked egress forwarded a reply")?;
    if denied
        .downcast_ref::<io::Error>()
        .is_none_or(|err| err.kind() != io::ErrorKind::PermissionDenied)
    {
        return egress_fixture_stage("check revoked read", Err(denied));
    }
    egress_fixture_stage(
        "shut down revoked socket",
        connection.shutdown(Shutdown::Both),
    )?;
    drop(connection);
    match observed.read(&mut [0]) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        _ => {
            return Err("the approved endpoint remained connected after managed revocation".into());
        }
    }
    egress_fixture_stage(
        "tell guest denial",
        broker.write_all(&[CLAUDE_EGRESS_DENIED]),
    )?;
    if egress_fixture_stage("read guest denial receipt", p::read::<2>(broker))?
        != [REPLY, CLAUDE_EGRESS_DENIED]
    {
        return Err("managed guest did not acknowledge egress denial".into());
    }
    Ok(())
}

pub(crate) fn managed_probe() -> Result<()> {
    run_managed_probe(
        ManagedPayload::Plain,
        "Managed Claude egress fixture",
        false,
        exercise_managed,
    )?;
    println!(
        "Managed egress passed: expiry prevented a dial, revocation closed the approved socket, and no response reached the guest."
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn managed_cli_probe(files: krun::ClaudePreflightFiles<'_>) -> Result<()> {
    run_managed_probe(
        ManagedPayload::ClaudeRelay(files),
        "Managed Claude proxy relay",
        true,
        |broker, ledger, execution| {
            use std::os::unix::net::UnixStream;
            fn exchange(
                broker: &mut UnixStream,
                ledger: &mut Ledger,
                execution: i64,
            ) -> Result<()> {
                broker.set_read_timeout(Some(Duration::from_secs(18)))?;
                broker.write_all(&[CLAUDE_PREFLIGHT])?;
                if p::read::<1>(broker)? != [REPLY] {
                    return Err("managed Claude CLI did not pass its signed-out preflight".into());
                }
                let fixture = tls_fixture::Fixture::bind()?;
                let deadline = Instant::now() + Duration::from_secs(18);
                let authority = managed_authority(ledger, execution, deadline);
                let broker = &mut relay::GuardedBroker::new(broker, &authority)?;
                broker.write_all(&[CLAUDE_PROXY_RELAY])?;
                p::write_bounded_bytes(broker, fixture.certificate_pem.as_bytes())?;
                let mut budget = relay::Budget::default();
                let (mut up, mut down) = (0, 0);
                for connection in 0..CLAUDE_RELAY_CONNECTIONS {
                    let request = p::read_bounded_bytes(broker)?;
                    let hello = p::read_bounded_bytes(broker)?;
                    budget.account(hello.len())?;
                    let upstream = open_reviewed(&request, &hello, fixture.address, &authority)?
                        .ok_or(
                            "managed Claude CLI did not request the exact fixture TLS destination",
                        )?;
                    let expected = tls_fixture::fresh_result()?;
                    let (sent, received) = thread::scope(|scope| -> Result<_> {
                        broker.write_all(&[CLAUDE_EGRESS_ACCEPTED])?;
                        let server = fixture.serve(scope, connection, expected.clone())?;
                        let traffic = relay::run(broker, &upstream, &mut budget, &authority);
                        let served = server
                            .join()
                            .map_err(|_| "synthetic Claude TLS server panicked")?;
                        let traffic = traffic?;
                        served?;
                        Ok(traffic)
                    })?;
                    if sent == 0 || received == 0 {
                        return Err(
                            "synthetic Claude relay did not deliver bytes in both directions"
                                .into(),
                        );
                    }
                    p::expect(broker, CLAUDE_RELAY_VERIFIED)?;
                    let observed = p::read_bounded_bytes(broker)?;
                    authority()?;
                    if observed != expected.as_bytes() {
                        return Err("synthetic Claude CLI completion receipt differed from the exact response".into());
                    }
                    up += sent + hello.len();
                    down += received;
                }
                println!(
                    "Managed Claude proxy relay passed: {CLAUDE_RELAY_CONNECTIONS} separately reviewed TLS Messages requests and exact CLI completion receipts in one guest ({up} outbound, {down} inbound encrypted bytes)."
                );
                Ok(())
            }
            let result = exchange(broker, ledger, execution);
            ledger.request_director_stop(execution)?;
            result
        },
    )
}

/// Join the CLI-owned login PTY to a single approved loopback TLS refusal.
/// There is no Director input, browser launch, real provider dial or task.
pub(crate) fn managed_login_relay_fixture(
    source: &crate::contractor_import::ClaudeSource,
    joined_terminal: bool,
) -> Result<()> {
    const HOST: &str = "platform.claude.com";
    const CONNECT_AUTHORITY: &str = "platform.claude.com:443";
    let policy = organization::ReviewedOrganizationPolicy::new(CLAUDE_TERMINAL_ORG)?;
    let route = destinations::ReviewedLoginDestinations::new(&policy)?;
    let mut terminal = joined_terminal
        .then(direct_terminal::synthetic_terminal)
        .transpose()?;
    let (mut operator, vmm_terminal) = match terminal.as_mut() {
        Some((operator, terminal)) => (Some(operator), Some(&*terminal)),
        None => (None, None),
    };
    policy.verify_staged(CLAUDE_TERMINAL_POLICY)?;
    let mut digest = sha2::Sha256::new();
    use sha2::Digest;
    digest.update(b"AREA51 synthetic Claude login relay refusal only\0");
    digest.update([u8::from(joined_terminal)]);
    digest.update(route.manifest_bytes());
    run_reviewed_probe(
        ManagedPayload::ImportedClaudeLoginFixture(source, vmm_terminal),
        "Synthetic Claude login terminal and relay",
        true,
        "Task-free login relay with a fixed synthetic authorization refusal.",
        digest.finalize().into(),
        |broker, ledger, execution| {
            let result = (|| -> Result<()> {
                let current =
                    managed_authority(ledger, execution, Instant::now() + Duration::from_secs(20));
                let tls = tls_fixture::Fixture::bind_for_name(HOST)?;
                let mut link = relay::GuardedBroker::new(broker, &current)?;
                link.write_all(&[if joined_terminal {
                    CLAUDE_JOINED_LOGIN_FIXTURE
                } else {
                    CLAUDE_LOGIN_RELAY_FIXTURE
                }])?;
                p::write_bounded_bytes(&mut link, policy.staged_bytes())?;
                require_phase(&mut link)?;
                policy.verify_staged(&p::read_bounded_bytes(&mut link)?)?;
                link.write_all(&[REPLY])?;
                p::write_bounded_bytes(&mut link, tls.certificate_pem.as_bytes())?;
                require_phase(&mut link)?;
                if let Some(terminal) = operator.as_deref_mut() {
                    direct_terminal::expect_terminal(
                        terminal,
                        CLAUDE_JOINED_LOGIN_READY,
                        &current,
                    )?;
                    terminal.write_all(CLAUDE_LOGIN_RELAY_CODE.as_bytes())?;
                    terminal.write_all(b"\n")?;
                }
                let header = p::read_bounded_bytes(&mut link)?;
                let hello = p::read_bounded_bytes(&mut link)?;
                if !allowed_connect(&header, CONNECT_AUTHORITY) || !allowed_hello(&hello, HOST) {
                    return Err(
                        "synthetic Claude login refused an unreviewed CONNECT or TLS name".into(),
                    );
                }
                current()?;
                let mut peer = egress_fixture_stage(
                    "connect login fixture",
                    TcpStream::connect_timeout(&tls.address, IO_LIMIT),
                )?;
                peer.set_nonblocking(false)?;
                peer.set_write_timeout(Some(IO_LIMIT))?;
                current()?;
                peer.write_all(&hello)?;
                thread::scope(|scope| -> Result<()> {
                    let server = egress_fixture_stage(
                        "accept login fixture TLS socket",
                        tls.serve_login_refusal(scope),
                    )?;
                    let mut budget = relay::Budget::default();
                    budget.account(hello.len())?;
                    link.write_all(&[CLAUDE_EGRESS_ACCEPTED])?;
                    let traffic = relay::run(&mut link, &peer, &mut budget, &current);
                    let served = server
                        .join()
                        .map_err(|_| "synthetic login endpoint panicked")?;
                    egress_fixture_stage("serve login fixture TLS refusal", served)?;
                    let (up, down) =
                        egress_fixture_stage("relay login fixture TLS refusal", traffic)?;
                    if up == 0 || down == 0 {
                        return Err(
                            "synthetic login relay did not carry traffic in both directions".into(),
                        );
                    }
                    Ok(())
                })?;
                require_phase(&mut link)?;
                p::expect(&mut link, 0)?;
                if let Some(terminal) = operator.as_deref_mut() {
                    direct_terminal::expect_terminal(terminal, CLAUDE_JOINED_LOGIN_DONE, &current)?;
                }
                current()
            })();
            ledger.request_director_stop(execution)?;
            result
        },
    )?;
    println!(
        "Claude login relay rehearsal passed: CLI-owned PTY, exact loopback TLS refusal, signed-out verification, and guest teardown. No browser, account, or task."
    );
    if joined_terminal {
        println!(
            "The synthetic code reached the CLI through its dedicated terminal port, not through the control broker."
        );
    }
    Ok(())
}

fn require_phase(broker: &mut impl Read) -> Result<()> {
    match p::read::<1>(broker)? {
        [REPLY] => Ok(()),
        [CONTRACTOR_FAILED] => {
            let [stage] = p::read::<1>(broker)?;
            let detail = match stage {
                40 => "inert opener directory did not verify",
                41 => "private opener receipt setup failed",
                42 => "no verified inert opener invocation arrived",
                43 => "inert opener peer or fixed receipt did not verify",
                44 => "guest denied inspection of the opener peer executable",
                45 => "fixed inert opener lookup failed",
                46 => "inert opener type, ownership, or mode did not verify",
                47 => "inert opener link count did not verify",
                48 => "verified opener received an unsupported invocation name",
                49 => "verified opener received an unsupported argument count",
                50 => "verified opener received an incomplete or invalid authorization query",
                51 => "verified opener received an unexpected browser origin",
                52 => "verified opener received an unexpected authorization path",
                53 => "fixed authorization path without a query marker",
                54 => "fixed authorization path followed by a fragment",
                55 => "slash after the fixed authorization path",
                56 => "different path in the OAuth family",
                57 => "path in the login family",
                58 => "origin root without an authorization path",
                59 => "percent-encoded structural separator in the path",
                60 => "noncanonical literal separator in the path",
                61 => "pinned CLI manual paste prompt was not observed",
                70 => "synthetic TLS trust or listener setup failed",
                71 => "synthetic CLI nonce was not available inside the guest",
                72 => "fixed synthetic input did not reach the CLI terminal",
                73 => "synthetic login HTTPS relay did not complete",
                74 => "dedicated terminal did not complete its exact synthetic input or receipt",
                _ => {
                    return Err(
                        format!("offline Claude login rehearsal failed at phase {stage}").into(),
                    );
                }
            };
            Err(format!("offline Claude login rehearsal failed at phase {stage} ({detail})").into())
        }
        _ => Err("offline Claude login returned an invalid phase receipt".into()),
    }
}

fn run_managed_probe(
    payload: ManagedPayload<'_>,
    label: &str,
    expanded: bool,
    exercise: impl FnOnce(&mut std::os::unix::net::UnixStream, &mut Ledger, i64) -> Result<()>,
) -> Result<()> {
    run_reviewed_probe(
        payload,
        label,
        expanded,
        "Verify the fixed synthetic approved-destination connection.",
        [1; 32],
        exercise,
    )
}

fn run_reviewed_probe(
    payload: ManagedPayload<'_>,
    label: &str,
    expanded: bool,
    brief: &str,
    review_digest: [u8; 32],
    exercise: impl FnOnce(&mut std::os::unix::net::UnixStream, &mut Ledger, i64) -> Result<()>,
) -> Result<()> {
    run_reviewed_probe_with(
        payload,
        label,
        expanded,
        |_, _| {
            Ok((
                TaskCapsule::new(
                    117,
                    SourceRevision {
                        file: SourceFile::Clamp,
                        revision: 1,
                    },
                    brief,
                )?,
                review_digest,
                AssignmentGrants::default(),
            ))
        },
        |broker, ledger, execution, _| exercise(broker, ledger, execution),
    )
}

fn run_reviewed_probe_with<T>(
    payload: ManagedPayload<'_>,
    label: &str,
    expanded: bool,
    prepare: impl FnOnce(&Path, [u8; 16]) -> Result<(TaskCapsule, [u8; 32], AssignmentGrants)>,
    exercise: impl FnOnce(&mut std::os::unix::net::UnixStream, &mut Ledger, i64, &Path) -> Result<T>,
) -> Result<T> {
    let installation = conformance::installed_native()?;
    let temporary = egress_fixture_directory()?;
    let state = temporary.path().join("state");
    director::report(Some(&state), true)?;
    let (state, director, mut ledger, capsule, scope) =
        director::with_verified_state(&state, true, |state, director| {
            let mut ledger = Ledger::create_or_open(state)?;
            let scope = Scope {
                program: "Synthetic managed egress",
                cell: "Contractor",
            };
            ledger.create_program(scope.program)?;
            ledger.create_cell(scope.program, scope.cell)?;
            let (capsule, review_digest, grants) = prepare(state, director)?;
            ledger.approve_director_assignment(&capsule, scope, &review_digest, grants)?;
            Ok((state.to_path_buf(), director, ledger, capsule, scope))
        })?;
    // Scratch provisioning takes its own exclusive state lease.
    let (runtime, worker) = Runtime::managed(&installation)?;
    let scratch = ScratchRoot::open_checked(&state, Some(director))?;
    let metered = matches!(payload, ManagedPayload::AttendedClaudeLogin(..));
    let mut guest = launch_managed(
        &runtime,
        &worker,
        payload,
        label,
        Some(ReviewedWorkerLaunch {
            ledger: &ledger,
            assignment: capsule.assignment(),
            parent: None,
            qualification: None,
        }),
        || scratch.create_for_program(scope.program, expanded),
    )?;
    let execution = register_managed_execution(&mut guest, &mut ledger, &capsule, scope, None)?;
    let test = guest
        .broker
        .as_mut()
        .ok_or_else(|| "missing managed egress broker".into())
        .and_then(|broker| exercise(broker, &mut ledger, execution, &state));
    if metered && let Ok(usage) = guest.process.usage() {
        println!("{label}: host VMM CPU before teardown {:?}.", usage.cpu);
    }
    let reaped = guest.reap(label)?;
    let (outcome, _) =
        ledger.settle_director_execution(execution, &capsule, None, None, None, || false)?;
    guest.directory.close()?;
    let result = test?;
    reaped.require_ordinary_stop(label)?;
    if outcome != DirectorExecutionOutcome::Stopped {
        return Err("managed egress fixture did not keep its revoked outcome".into());
    }
    Ok(result)
}

fn egress_fixture_directory() -> io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;

    // Synthetic runs append private worker paths and Unix sockets. On macOS,
    // the ambient per-user temp path can exhaust the socket path limit.
    tempfile::Builder::new()
        .prefix("a51e-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(Path::new("/tmp").canonicalize()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_egress_uses_a_short_private_root() -> Result<()> {
        use std::os::unix::{fs::PermissionsExt, net::SocketAddr};

        let temporary = egress_fixture_directory()?;
        let root = temporary.path();
        assert_eq!(
            root.parent(),
            Some(Path::new("/tmp").canonicalize()?.as_path())
        );
        assert_eq!(root.metadata()?.permissions().mode() & 0o077, 0);
        SocketAddr::from_pathname(root.join("state/run/a51-worker.XXXXXX/b"))?;
        Ok(())
    }

    #[test]
    fn managed_egress_fixture_errors_identify_the_io_stage() {
        let failure = egress_fixture_stage(
            "read CONNECT from broker",
            Err::<(), _>(io::Error::new(
                io::ErrorKind::WouldBlock,
                "synthetic read timeout",
            )),
        )
        .unwrap_err();
        assert_eq!(
            failure.to_string(),
            "managed egress fixture read CONNECT from broker: synthetic read timeout"
        );
        assert_eq!(
            egress_fixture_stage("bind", Ok::<_, io::Error>(7)).unwrap(),
            7
        );
    }

    #[test]
    fn approved_tls_observation_waits_for_exact_peer_and_split_bytes() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut sender = TcpStream::connect(listener.local_addr()?)?;
        let peer = sender.local_addr()?;
        let hello = b"exact synthetic TLS offer";
        sender.write_all(&hello[..5])?;
        std::thread::scope(|scope| -> Result<()> {
            let writer = scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                sender.write_all(&hello[5..])
            });
            let observed = observed_hello(&listener, peer, hello)?;
            assert_eq!(observed.peer_addr()?, peer);
            writer.join().expect("synthetic TLS writer")?;
            Ok(())
        })?;
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let crossed = TcpStream::connect(listener.local_addr()?)?;
        let wrong_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        assert_eq!(
            observed_hello(&listener, wrong_peer, hello)
                .unwrap_err()
                .to_string(),
            "the selected endpoint accepted an unexpected TLS peer",
        );
        drop(crossed);
        Ok(())
    }

    #[test]
    fn connect_requires_one_exact_authority_and_no_forwarding_headers() {
        assert!(allowed_connect(CONNECT, AUTHORITY));
        let good = std::str::from_utf8(CONNECT).unwrap();
        for bad in [
            good.replace("CONNECT", "GET"),
            good.replace(":443", ":80"),
            good.replace(
                "claude-fixture.invalid",
                "claude-fixture.invalid.attacker.invalid",
            ),
            good.replace(AUTHORITY, "127.0.0.1:443"),
            good.replace("\r\n\r\n", "\r\nHost: claude-fixture.invalid:443\r\n\r\n"),
            good.replace("\r\n\r\n", "\r\nContent-Length: 0\r\n\r\n"),
            format!("{good}trailing"),
        ] {
            assert!(!allowed_connect(bad.as_bytes(), AUTHORITY), "{bad:?}");
        }
    }

    #[test]
    fn hello_requires_visible_matching_name_and_exact_bounded_record() -> Result<()> {
        let valid = client_hello(NAME, true)?;
        assert!(allowed_hello(&valid, NAME));
        assert!(!allowed_hello(&valid, "alternate-fixture.invalid"));
        assert!(!allowed_hello(&client_hello(NAME, false)?, NAME));
        assert!(!allowed_hello(&valid[..valid.len() - 1], NAME));
        assert!(!allowed_hello(&[valid.as_slice(), b"tail"].concat(), NAME));
        assert!(!allowed_hello(&vec![0; 4097], NAME));
        // Rewrite the first extension tag to ECH without changing any lengths.
        let mut remainder = &valid[9 + 34..];
        vector(&mut remainder, false).unwrap();
        vector(&mut remainder, true).unwrap();
        vector(&mut remainder, false).unwrap();
        let index = valid.len() - remainder.len() + 2;
        let mut ech = valid.clone();
        ech[index..index + 2].copy_from_slice(&[0xfe, 0x0d]);
        assert!(visible_client_hello(&ech).is_none());
        Ok(())
    }
}
