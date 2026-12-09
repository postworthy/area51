//! Exercise the pinned CLI's proxy with synthetic fixtures and no account.

use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    os::unix::fs::OpenOptionsExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use area51::protocol::{self as p, *};

use super::{claude_preflight, contractor::accept_request};

const TIME_LIMIT: Duration = Duration::from_secs(5);
const RELAY_LIMIT: Duration = Duration::from_secs(18);
const TICK: Duration = Duration::from_millis(5);
const FIXTURE_CA: &str = "/dev/shm/area51-claude-relay-ca.pem";

fn proxy_listener() -> io::Result<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn proxy_command(listener: &TcpListener, prompt: &str, relay: bool) -> io::Result<Command> {
    let mut command = claude_preflight::command();
    if relay {
        command.env("NODE_EXTRA_CA_CERTS", FIXTURE_CA).args([
            "--output-format",
            "text",
            "--permission-mode",
            "dontAsk",
            "--disallowedTools",
            "mcp__*",
        ]);
    }
    command
        .env("HTTPS_PROXY", format!("http://{}", listener.local_addr()?))
        .env(
            "ANTHROPIC_BASE_URL",
            format!("https://{CLAUDE_EGRESS_FIXTURE_NAME}"),
        )
        .env(
            "ANTHROPIC_API_KEY",
            "sk-ant-api03-area51-synthetic-proxy-only",
        )
        .args([
            "--print",
            "--restricted",
            "--no-session-persistence",
            "--no-chrome",
            "--tools",
            "",
            "--strict-mcp-config",
            "--mcp-config",
            r#"{"mcpServers":{}}"#,
            "--model",
            "claude-haiku-4-5-20251001",
            "--max-turns",
            "1",
            prompt,
        ]);
    Ok(command)
}

pub(super) fn capture(broker: &mut (impl Read + Write)) -> io::Result<()> {
    let listener = proxy_listener()?;
    let mut child = proxy_command(&listener, "Synthetic connection qualification.", false)?
        .stdout(Stdio::null())
        .spawn()?;
    let result = (|| -> io::Result<()> {
        let _client = forward_handshake(&listener, broker)?;
        if p::read_bounded_bytes(broker)? != CLAUDE_EGRESS_CANARY {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    })();
    let _ = child.kill();
    child.wait()?;
    result?;
    claude_preflight::verify_signed_out()
}

pub(super) fn install_fixture_ca(broker: &mut impl Read) -> io::Result<()> {
    let ca = p::read_bounded_bytes(broker)?;
    if !ca.starts_with(b"-----BEGIN CERTIFICATE-----\n") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(FIXTURE_CA)?
        .write_all(&ca)
}

pub(super) fn relay(broker: &mut (impl Read + Write)) -> io::Result<()> {
    install_fixture_ca(broker)?;

    let deadline = Instant::now() + RELAY_LIMIT;
    let mut bytes = 0;
    for connection in 0..CLAUDE_RELAY_CONNECTIONS {
        let output = relay_connection(broker, connection, deadline, &mut bytes)?;
        claude_preflight::verify_signed_out()?;
        broker.write_all(&[CLAUDE_RELAY_VERIFIED])?;
        p::write_bounded_bytes(broker, output.as_bytes())?;
    }
    Ok(())
}

pub(super) fn login_fixture_proxy() -> io::Result<TcpListener> {
    proxy_listener()
}

pub(super) fn attended_connection<B: Read + Write>(
    client: TcpStream,
    broker: &mut B,
    deadline: Instant,
    bytes: &mut usize,
    finished: &std::sync::atomic::AtomicBool,
    mut poll_tool: impl FnMut(&mut B) -> io::Result<()>,
) -> io::Result<()> {
    broker.write_all(&[CLAUDE_ATTENDED_CONNECT])?;
    let mut client = handshake(client, broker)?;
    client.set_nonblocking(true)?;
    let mut buffer = [0; CLAUDE_RELAY_FRAME_LIMIT];
    loop {
        require_current(deadline)?;
        // A local MCP call can arrive while the encrypted provider socket
        // stays open. The same worker thread keeps ownership of the broker.
        poll_tool(broker)?;
        require_current(deadline)?;
        let count = match client.read(&mut buffer) {
            Ok(0) => {
                broker.write_all(&[CLAUDE_ATTENDED_CLOSE])?;
                return Ok(());
            }
            Ok(count) => count,
            Err(error) if retryable(&error) => 0,
            Err(error) => return Err(error),
        };
        account_bytes(bytes, count)?;
        p::write_claude_relay_step(broker, &buffer[..count])?;
        match p::read::<1>(broker)?[0] {
            CLAUDE_RELAY_END => return Ok(()),
            CLAUDE_RELAY_STEP => {
                let payload = p::read_claude_relay_step(broker)?;
                account_bytes(bytes, payload.len())?;
                write_local(&mut client, &payload, deadline)?;
                if count == 0 && payload.is_empty() {
                    if finished.load(std::sync::atomic::Ordering::Acquire) {
                        broker.write_all(&[CLAUDE_ATTENDED_CLOSE])?;
                        return Ok(());
                    }
                    thread::sleep(TICK);
                }
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

pub(super) fn login_fixture_ca() -> &'static str {
    FIXTURE_CA
}

pub(super) fn relay_login_fixture(
    listener: &TcpListener,
    broker: &mut (impl Read + Write),
    deadline: Instant,
) -> io::Result<()> {
    let mut client = forward_handshake(listener, broker)?;
    client.set_nonblocking(true)?;
    relay_steps(broker, &mut client, deadline, &mut 0)
}

fn relay_connection(
    broker: &mut (impl Read + Write),
    connection: usize,
    deadline: Instant,
    bytes: &mut usize,
) -> io::Result<String> {
    require_current(deadline)?;
    let listener = proxy_listener()?;
    let mut child = proxy_command(&listener, &claude_relay_prompt(connection), true)?
        .stdout(Stdio::piped())
        .spawn()?;
    let result = (|| {
        let mut client = forward_handshake(&listener, broker)?;
        drop(listener);
        client.set_write_timeout(Some(TIME_LIMIT))?;
        client.set_nonblocking(true)?;
        relay_steps(broker, &mut client, deadline, bytes)?;
        client.shutdown(Shutdown::Write)?;
        drop(client);
        while child.try_wait()?.is_none() {
            require_current(deadline)?;
            thread::sleep(TICK);
        }
        let mut output = String::new();
        child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("Claude proxy fixture stdout was missing"))?
            .take(1025)
            .read_to_string(&mut output)?;
        verified_output(child.wait()?.success(), &output)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn verified_output(success: bool, output: &str) -> io::Result<String> {
    let reply = output.trim();
    let nonce = reply
        .strip_prefix(CLAUDE_RELAY_RESULT)
        .and_then(|tail| tail.strip_prefix('-'));
    if !success
        || output.len() > 1024
        || !nonce.is_some_and(|value| {
            value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    {
        return Err(io::Error::other("Claude proxy fixture did not complete"));
    }
    Ok(reply.to_owned())
}

fn forward_handshake(
    listener: &TcpListener,
    broker: &mut (impl Read + Write),
) -> io::Result<TcpStream> {
    handshake(accept_request(listener, TIME_LIMIT)?, broker)
}

fn handshake(mut client: TcpStream, broker: &mut (impl Read + Write)) -> io::Result<TcpStream> {
    client.set_read_timeout(Some(TIME_LIMIT))?;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        header.push(p::read::<1>(&mut client)?[0]);
    }
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    let prefix = p::read::<5>(&mut client)?;
    let payload = usize::from(u16::from_be_bytes([prefix[3], prefix[4]]));
    if prefix[0] != 22 || payload == 0 || payload + prefix.len() > 4096 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hello = prefix.to_vec();
    hello.resize(prefix.len() + payload, 0);
    client.read_exact(&mut hello[prefix.len()..])?;
    p::write_bounded_bytes(broker, &header)?;
    p::write_bounded_bytes(broker, &hello)?;
    p::expect(broker, CLAUDE_EGRESS_ACCEPTED)?;
    Ok(client)
}

fn relay_steps(
    broker: &mut (impl Read + Write),
    client: &mut TcpStream,
    deadline: Instant,
    bytes: &mut usize,
) -> io::Result<()> {
    let mut buffer = [0; CLAUDE_RELAY_FRAME_LIMIT];
    loop {
        require_current(deadline)?;
        let count = match client.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if retryable(&error) => 0,
            Err(error) => return Err(error),
        };
        account_bytes(bytes, count)?;
        p::write_claude_relay_step(broker, &buffer[..count])?;
        match p::read::<1>(broker)?[0] {
            CLAUDE_RELAY_END => return Ok(()),
            CLAUDE_RELAY_STEP => {
                let response = p::read_claude_relay_step(broker)?;
                account_bytes(bytes, response.len())?;
                write_local(client, &response, deadline)?;
                if count == 0 && response.is_empty() {
                    thread::sleep(TICK);
                }
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

fn write_local(client: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        require_current(deadline)?;
        match client.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if retryable(&error) => thread::sleep(TICK),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn require_current(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Claude fixture relay exceeded its deadline",
        ));
    }
    Ok(())
}

fn account_bytes(total: &mut usize, count: usize) -> io::Result<()> {
    if count > CLAUDE_RELAY_TOTAL_LIMIT - *total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Claude fixture relay exceeded its byte allowance",
        ));
    }
    *total += count;
    Ok(())
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_requires_success_and_only_a_nonce_bearing_result() {
        let receipt = format!("{CLAUDE_RELAY_RESULT}-0123456789abcdef0123456789abcdef");
        assert_eq!(
            verified_output(true, &format!("{receipt}\n")).unwrap(),
            receipt
        );
        assert!(verified_output(false, &receipt).is_err());
        assert!(verified_output(true, CLAUDE_RELAY_RESULT).is_err());
        assert!(verified_output(true, &format!("other\n{receipt}")).is_err());
    }

    #[test]
    fn fixture_byte_budget_does_not_reset_between_connections() {
        let mut total = CLAUDE_RELAY_TOTAL_LIMIT - 1;
        assert!(account_bytes(&mut total, 1).is_ok());
        assert!(account_bytes(&mut total, 1).is_err());
    }
}
