//! Bind a live response from a separately selected deployment authority to one probe.

use std::{
    io::{self, Write},
    num::NonZeroU64,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    path::Path,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use super::lifecycle::ClockSample;
use crate::{Result, package_release};

const LIFETIME_SECONDS: u64 = 120;
const MAX_RESPONSE: usize = 256;
const SIGNING_CONTEXT: &[u8] = b"AREA51 deployment authority response v1\0";

pub(crate) mod issuer;

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Challenge<'a> {
    purpose: &'a str,
    nonce: String,
    deployment_sha256: &'a str,
    network_scope_sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    disclosure_sha256: Option<&'a str>,
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    operation: Option<Operation<'a>>,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Operation<'a> {
    pub(super) boundary: &'a str,
    pub(super) payload_sha256: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Response {
    epoch: NonZeroU64,
    signature: String,
}

pub(super) struct CurrentResponse {
    pub(super) epoch: NonZeroU64,
    issued: ClockSample,
}

pub(crate) enum Channel {
    Stdio,
    Connected(UnixStream),
}

impl Channel {
    pub(crate) fn inherited(descriptor: RawFd) -> Result<Self> {
        if descriptor < 3 {
            return Err("authority channel requires a separate inherited descriptor".into());
        }
        // SAFETY: fcntl duplicates the caller-supplied descriptor and sets close-on-exec.
        let duplicate = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: fcntl returned a newly owned live descriptor.
        let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(duplicate) });
        let mut socket_type: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&socket_type) as libc::socklen_t;
        // SAFETY: the socket option writes at most the supplied initialized buffer size.
        let result = unsafe {
            libc::getsockopt(
                duplicate,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&raw mut socket_type).cast(),
                &raw mut size,
            )
        };
        if result != 0 || socket_type != libc::SOCK_STREAM {
            return Err("authority channel must be a connected Unix stream".into());
        }
        stream
            .peer_addr()
            .map_err(|_| "authority channel must be a connected Unix stream")?;
        // SAFETY: protect the explicitly supplied original descriptor from subsequent execs too.
        if unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // The supervisor transfers this endpoint. Nonblocking mode prevents a
        // competing read or a stalled peer from taking over the operation deadline.
        stream.set_nonblocking(true)?;
        Ok(Self::Connected(stream))
    }

    fn exchange(&mut self, challenge: &[u8], deadline: Instant) -> Result<Vec<u8>> {
        match self {
            Self::Stdio => {
                {
                    let mut output = std::io::stdout().lock();
                    output.write_all(challenge)?;
                    output.flush()?;
                }
                let input = io::stdin();
                let _input_lock = input.lock();
                Ok(read_response(input.as_fd(), deadline)?)
            }
            Self::Connected(stream) => {
                if Instant::now() >= deadline {
                    return Err("deployment authority challenge timed out".into());
                }
                stream.write_all(challenge)?;
                Ok(read_response(stream.as_fd(), deadline)?)
            }
        }
    }
}

impl CurrentResponse {
    pub(super) fn require_current(&self) -> Result<()> {
        self.issued
            .require_current(ClockSample::current()?, LIFETIME_SECONDS)
    }
}

pub(crate) fn probe(key: &Path, deployment: &str, network_scope: &str) -> Result<()> {
    let key = package_release::trusted_public(key)?;
    let response = query(
        &key,
        deployment,
        network_scope,
        None,
        None,
        &mut Channel::Stdio,
    )?;
    println!(
        "Deployment authority probe verified epoch {}. Protected operation remains disabled.",
        response.epoch,
    );
    Ok(())
}

pub(super) fn query(
    key: &[u8; 32],
    deployment: &str,
    network_scope: &str,
    disclosure: Option<&str>,
    operation: Option<Operation<'_>>,
    channel: &mut Channel,
) -> Result<CurrentResponse> {
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce)
        .map_err(|_| "deployment authority challenge entropy unavailable")?;
    let issued = ClockSample::current()?;
    let deadline = Instant::now() + Duration::from_secs(LIFETIME_SECONDS);
    let challenge = challenge(&nonce, deployment, network_scope, disclosure, operation)?;
    let line = channel.exchange(&challenge, deadline)?;
    let response = CurrentResponse {
        epoch: verify(key, &challenge, &line)?,
        issued,
    };
    response.require_current()?;
    Ok(response)
}

fn read_response(input: BorrowedFd<'_>, deadline: Instant) -> io::Result<Vec<u8>> {
    read_line(input, deadline, MAX_RESPONSE)
}

fn read_line(input: BorrowedFd<'_>, deadline: Instant, limit: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut ready = libc::pollfd {
        fd: input.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while line.len() < limit {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "deployment authority response timed out",
            ));
        }
        let timeout = i32::try_from(remaining.as_micros().div_ceil(1000)).unwrap_or(i32::MAX);
        // SAFETY: the poll record is initialized and the borrowed descriptor remains open.
        let status = unsafe { libc::poll(&raw mut ready, 1, timeout) };
        if status < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if status == 0 {
            continue;
        }
        if ready.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(io::Error::other(
                "deployment authority channel is unavailable",
            ));
        }
        // Only the selected response line belongs to this exchange. Keep later bytes
        // in the channel for its next consumer and avoid buffered stdin reads.
        let mut byte = 0u8;
        // SAFETY: poll reported the descriptor ready or closed. The byte pointer is
        // writable, and the caller holds exclusive stdin access or owns the test stream.
        let count = unsafe { libc::read(input.as_raw_fd(), (&raw mut byte).cast(), 1) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(error);
        }
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "deployment authority closed before its response was complete",
            ));
        }
        line.push(byte);
        if byte == b'\n' {
            return Ok(line);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "deployment authority response exceeds its size limit",
    ))
}

fn challenge(
    nonce: &[u8; 32],
    deployment: &str,
    network_scope: &str,
    disclosure: Option<&str>,
    operation: Option<Operation<'_>>,
) -> Result<Vec<u8>> {
    if operation.is_some() && disclosure.is_none() {
        return Err("protected authority operation requires an exact disclosure".into());
    }
    if [deployment, network_scope]
        .into_iter()
        .chain(disclosure)
        .chain(operation.as_ref().map(|operation| operation.payload_sha256))
        .any(|digest| !lowercase_hex(digest, 64))
    {
        return Err(
            "deployment, network scope and disclosure require lowercase SHA-256 digests".into(),
        );
    }
    let mut bytes = serde_json::to_vec(&Challenge {
        purpose: if disclosure.is_some() {
            "protected-native-disclosure-review-v1"
        } else {
            "deployment-authority-probe-v1"
        },
        nonce: package_release::digest_hex(nonce),
        deployment_sha256: deployment,
        network_scope_sha256: network_scope,
        disclosure_sha256: disclosure,
        operation,
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn lowercase_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn signing_bytes(challenge: &[u8], epoch: NonZeroU64) -> Vec<u8> {
    [SIGNING_CONTEXT, challenge, format!("{epoch}\n").as_bytes()].concat()
}

fn verify(key: &[u8; 32], challenge: &[u8], line: &[u8]) -> Result<NonZeroU64> {
    if line.len() > MAX_RESPONSE || !line.ends_with(b"\n") {
        return Err("missing or oversized deployment authority response".into());
    }
    let response: Response =
        serde_json::from_slice(line).map_err(|_| "invalid deployment authority response")?;
    if !lowercase_hex(&response.signature, 128) {
        return Err("invalid deployment authority signature encoding".into());
    }
    let mut signature = [0; 64];
    for (index, byte) in signature.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&response.signature[index * 2..index * 2 + 2], 16)?;
    }
    package_release::verify_detached(key, &signing_bytes(challenge, response.epoch), &signature)
        .map_err(|_| "deployment authority signature does not match this challenge")?;
    Ok(response.epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn authority_channel_denies_silence_partial_response_close_and_oversize() -> Result<()> {
        use std::os::unix::net::UnixStream;

        let (input, mut authority) = UnixStream::pair()?;
        let read = || read_response(input.as_fd(), Instant::now() + Duration::from_millis(100));
        assert_eq!(read().unwrap_err().kind(), io::ErrorKind::TimedOut);
        authority.write_all(b"partial")?;
        assert_eq!(read().unwrap_err().kind(), io::ErrorKind::TimedOut);
        authority.write_all(b"first\nsecond\n")?;
        assert_eq!(read()?, b"first\n");
        assert_eq!(read()?, b"second\n");
        authority.write_all(&[b'a'; MAX_RESPONSE])?;
        assert_eq!(read().unwrap_err().kind(), io::ErrorKind::InvalidData);
        drop(authority);
        assert_eq!(read().unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        Ok(())
    }

    #[test]
    fn authority_requires_fresh_exact_challenge_and_separately_selected_key() -> Result<()> {
        let key = Ed25519KeyPair::generate().map_err(|_| "test key generation failed")?;
        let other_key = Ed25519KeyPair::generate().map_err(|_| "test key generation failed")?;
        let deployment = "a".repeat(64);
        let network = "b".repeat(64);
        let disclosure = "c".repeat(64);
        let operation = |boundary, payload_sha256| {
            Some(Operation {
                boundary,
                payload_sha256,
            })
        };
        let request = challenge(
            &[1; 32],
            &deployment,
            &network,
            Some(&disclosure),
            operation("publication", &deployment),
        )?;
        let epoch = NonZeroU64::new(42).unwrap();
        let signature =
            package_release::digest_hex(key.sign(&signing_bytes(&request, epoch)).as_ref());
        let response = format!("{{\"epoch\":42,\"signature\":\"{signature}\"}}\n");
        let public = key.public_key().as_ref().try_into()?;
        assert_eq!(verify(public, &request, response.as_bytes())?, epoch);

        let other_public = other_key.public_key().as_ref().try_into()?;
        assert!(verify(other_public, &request, response.as_bytes()).is_err());
        for crossed in [
            challenge(
                &[2; 32],
                &deployment,
                &network,
                Some(&disclosure),
                operation("publication", &deployment),
            )?,
            challenge(
                &[1; 32],
                &network,
                &network,
                Some(&disclosure),
                operation("publication", &deployment),
            )?,
            challenge(
                &[1; 32],
                &deployment,
                &deployment,
                Some(&disclosure),
                operation("publication", &deployment),
            )?,
            challenge(
                &[1; 32],
                &deployment,
                &network,
                Some(&deployment),
                operation("publication", &deployment),
            )?,
            challenge(
                &[1; 32],
                &deployment,
                &network,
                Some(&disclosure),
                operation("inference", &deployment),
            )?,
            challenge(
                &[1; 32],
                &deployment,
                &network,
                Some(&disclosure),
                operation("publication", &network),
            )?,
            challenge(&[1; 32], &deployment, &network, None, None)?,
        ] {
            assert!(verify(public, &crossed, response.as_bytes()).is_err());
        }
        assert!(
            challenge(
                &[1; 32],
                &deployment,
                &network,
                None,
                operation("publication", &deployment)
            )
            .is_err()
        );
        for malformed in [
            response.replace("\"epoch\":42", "\"epoch\":43"),
            response.replace("\"epoch\":42", "\"epoch\":0"),
            response.trim_end().to_string(),
            "x".repeat(MAX_RESPONSE + 1),
        ] {
            assert!(verify(public, &request, malformed.as_bytes()).is_err());
        }
        let issued = ClockSample::current()?;
        assert!(issued.require_current(issued, LIFETIME_SECONDS).is_ok());
        assert!(issued.require_current(issued, 0).is_err());
        assert!(
            issued
                .require_current(issued.simulate_suspend(), LIFETIME_SECONDS)
                .is_err()
        );
        Ok(())
    }
}
