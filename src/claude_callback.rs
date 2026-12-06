//! One-shot opaque byte transport for the official CLI's loopback callback.
//! No OAuth response fields are parsed here. The CLI owns state and code exchange.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    thread,
    time::Duration,
};

const CHUNK: usize = 4096;
const LIMIT: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Redirect {
    Loopback(u16),
    Manual,
}

/// Inspect only the CLI's outbound authorization URL. The callback itself
/// never goes through this parser.
pub fn redirect(url: &str) -> Option<Redirect> {
    let (_, query) = url.split_once('?')?;
    let mut fields = query
        .split('&')
        .filter_map(|field| field.strip_prefix("redirect_uri="));
    let encoded = fields.next()?;
    if fields.next().is_some() || encoded.len() > 192 {
        return None;
    }
    let mut chars = encoded.bytes();
    let mut value = Vec::with_capacity(encoded.len());
    while let Some(b) = chars.next() {
        value.push(if b == b'%' {
            let hi = (chars.next()? as char).to_digit(16)?;
            let lo = (chars.next()? as char).to_digit(16)?;
            ((hi << 4) | lo) as u8
        } else {
            b
        });
    }
    let value = std::str::from_utf8(&value).ok()?;
    if value == "https://platform.claude.com/oauth/code/callback" {
        return Some(Redirect::Manual);
    }
    let number = value
        .strip_prefix("http://localhost:")?
        .strip_suffix("/callback")?;
    let port: u16 = number.parse().ok()?;
    (port >= 1024 && number == port.to_string()).then_some(Redirect::Loopback(port))
}

/// The channel has a read and write half and uses zero-length frames for EOF
/// because virtio-console ports do not expose a socket half-close.
pub fn relay(
    browser_or_cli: &TcpStream,
    mut from_channel: impl Read + Send,
    mut to_channel: impl Write + Send,
    active: impl Fn() -> bool + Sync,
) -> io::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    browser_or_cli.set_nonblocking(true)?;
    let failed = AtomicBool::new(false);
    let active = || !failed.load(Ordering::Acquire) && active();
    thread::scope(|scope| {
        let up = scope.spawn(|| {
            let result = send(&mut &*browser_or_cli, &mut to_channel, &active);
            if result.is_err() {
                failed.store(true, Ordering::Release);
            }
            result
        });
        let down = receive(&mut from_channel, &mut &*browser_or_cli, &active);
        if down.is_err() {
            failed.store(true, Ordering::Release);
        }
        let _ = browser_or_cli.shutdown(Shutdown::Write);
        let up = up
            .join()
            .map_err(|_| io::Error::other("callback relay stopped"))?;
        down.and(up)
    })
}

fn send(
    source: &mut impl Read,
    channel: &mut impl Write,
    active: &impl Fn() -> bool,
) -> io::Result<()> {
    let mut bytes = [0; CHUNK];
    let mut total = 0;
    loop {
        let size = retry(active, || source.read(&mut bytes))?;
        total += size;
        if total > LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        write(channel, &(size as u16).to_be_bytes(), active)?;
        if size == 0 {
            return Ok(());
        }
        write(channel, &bytes[..size], active)?;
    }
}

fn receive(
    channel: &mut impl Read,
    destination: &mut impl Write,
    active: &impl Fn() -> bool,
) -> io::Result<()> {
    let mut bytes = [0; CHUNK];
    let mut total = 0;
    loop {
        let mut header = [0; 2];
        read(channel, &mut header, active)?;
        let size = u16::from_be_bytes(header) as usize;
        total += size;
        if size > CHUNK || total > LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if size == 0 {
            return Ok(());
        }
        read(channel, &mut bytes[..size], active)?;
        write(destination, &bytes[..size], active)?;
    }
}

fn read(
    source: &mut impl Read,
    mut bytes: &mut [u8],
    active: &impl Fn() -> bool,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let n = retry(active, || source.read(bytes))?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        bytes = &mut bytes[n..];
    }
    Ok(())
}

fn write(
    destination: &mut impl Write,
    mut bytes: &[u8],
    active: &impl Fn() -> bool,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let n = retry(active, || destination.write(bytes))?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

pub fn retry<T>(
    active: &impl Fn() -> bool,
    mut operation: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    while active() {
        match operation() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            result => return result,
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pinned_callback_shapes_are_allowed() {
        let auth = "https://claude.ai/oauth/authorize?redirect_uri=";
        assert_eq!(
            redirect(&format!("{auth}http%3A%2F%2Flocalhost%3A54813%2Fcallback")),
            Some(Redirect::Loopback(54813))
        );
        assert_eq!(
            redirect(&format!(
                "{auth}https%3A%2F%2Fplatform.claude.com%2Foauth%2Fcode%2Fcallback"
            )),
            Some(Redirect::Manual)
        );
        for value in [
            "http://localhost:80/callback",
            "http://localhost:65536/callback",
            "http://localhost:54813/callback?extra",
            "http://localhost:54813/callback%00",
            "http://localhost:54813/not-the-callback",
            "http://user@localhost:54813/callback",
            "http://localhost.example:54813/callback",
            "http://192.168.1.2:54813/callback",
            "http://localhost:54813/callback&redirect_uri=http://localhost:55555/callback",
        ] {
            assert_eq!(redirect(&format!("{auth}{value}")), None, "{value}");
        }
    }

    #[test]
    fn opaque_request_and_reply_survive_both_halves() -> io::Result<()> {
        use std::{net::TcpListener, os::unix::net::UnixStream, time::Instant};
        let browser_listener = TcpListener::bind(("127.0.0.1", 0))?;
        let mut browser = TcpStream::connect(browser_listener.local_addr()?)?;
        let (host, _) = browser_listener.accept()?;
        let cli_listener = TcpListener::bind(("127.0.0.1", 0))?;
        let guest = TcpStream::connect(cli_listener.local_addr()?)?;
        let (mut cli, _) = cli_listener.accept()?;
        let (left, right) = UnixStream::pair()?;
        left.set_nonblocking(true)?;
        right.set_nonblocking(true)?;
        browser.set_read_timeout(Some(Duration::from_secs(2)))?;
        cli.set_read_timeout(Some(Duration::from_secs(2)))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        thread::scope(|scope| -> io::Result<()> {
            let a = scope.spawn(|| relay(&host, &left, &left, || Instant::now() < deadline));
            let b = scope.spawn(|| relay(&guest, &right, &right, || Instant::now() < deadline));
            browser.write_all(b"synthetic opaque request")?;
            // Browser keeps its write side open when the server responds.
            let mut input = [0; 24];
            cli.read_exact(&mut input)?;
            assert_eq!(&input, b"synthetic opaque request");
            cli.write_all(b"synthetic opaque reply")?;
            cli.shutdown(Shutdown::Write)?;
            let mut reply = Vec::new();
            browser.read_to_end(&mut reply)?;
            browser.shutdown(Shutdown::Write)?;
            assert_eq!(&reply, b"synthetic opaque reply");
            a.join().unwrap()?;
            b.join().unwrap()
        })
    }
}
