//! Guest-only repository Clearance exchange over the authenticated broker.

use std::io::{self, Read, Write};

use crate::{protocol, repository_native};

pub const RUN_REPOSITORY_CLEARANCE: u8 = 91;
pub const MAX_PAYLOAD_BYTES: usize = 1024;
const OFFER: u8 = 1;
const RECEIPT: u8 = 2;

/// Run only the approved input check and one payload echo. There is no write,
/// inference, or continuation operation in this guest session.
pub fn run_guest(stream: &mut (impl Read + Write)) -> io::Result<()> {
    protocol::expect(stream, repository_native::RUN_REPOSITORY_CHECK)?;
    repository_native::run_guest_read_only(stream)?;
    receive_and_echo(stream)
}

fn receive_and_echo(stream: &mut (impl Read + Write)) -> io::Result<()> {
    let (approval, execution, payload) = read_frame(stream, OFFER)?;
    write_frame(stream, RECEIPT, approval, execution, &payload)
}

/// Send one already reserved offer and verify the independent guest reply
/// before returning exact bytes for the Director ledger acknowledgement.
pub fn exchange(
    stream: &mut (impl Read + Write),
    approval: i64,
    execution: i64,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    write_frame(stream, OFFER, approval, execution, payload)?;
    let (approved, received_by, echoed) = read_frame(stream, RECEIPT)?;
    if approved != approval || received_by != execution || echoed != payload {
        return Err(invalid(
            "repository Clearance receipt differs from the exact offer",
        ));
    }
    Ok(echoed)
}

fn validate(approval: i64, execution: i64, payload: &[u8]) -> io::Result<()> {
    if approval <= 0
        || execution <= 0
        || !(1..=MAX_PAYLOAD_BYTES).contains(&payload.len())
        || payload.contains(&0)
        || std::str::from_utf8(payload).is_err()
    {
        return Err(invalid("invalid repository Clearance frame"));
    }
    Ok(())
}

fn write_frame(
    stream: &mut impl Write,
    tag: u8,
    approval: i64,
    execution: i64,
    payload: &[u8],
) -> io::Result<()> {
    validate(approval, execution, payload)?;
    stream.write_all(&[tag])?;
    stream.write_all(&approval.to_be_bytes())?;
    stream.write_all(&execution.to_be_bytes())?;
    stream.write_all(&(payload.len() as u16).to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_frame(stream: &mut impl Read, tag: u8) -> io::Result<(i64, i64, Vec<u8>)> {
    protocol::expect(stream, tag)?;
    let approval = i64::from_be_bytes(protocol::read(stream)?);
    let execution = i64::from_be_bytes(protocol::read(stream)?);
    let length = usize::from(u16::from_be_bytes(protocol::read(stream)?));
    if !(1..=MAX_PAYLOAD_BYTES).contains(&length) {
        return Err(invalid("repository Clearance frame exceeds its byte bound"));
    }
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload)?;
    validate(approval, execution, &payload)?;
    Ok((approval, execution, payload))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::{os::unix::net::UnixStream, time::Duration};

    use super::*;

    const PAYLOAD: &[u8] = b"const CLUE: u32 = 51;\n";

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    #[test]
    fn repository_clearance_receipt_follows_one_complete_read_only_session() -> io::Result<()> {
        use sha2::{Digest, Sha256};

        use crate::{
            repository_capsule::{
                RepositoryCapsule, RepositoryInput, RepositoryOutput, RepositoryPath,
            },
            repository_native::HostRepository,
            source_bundle::NamedSourceRevision,
        };

        let (mut host, mut guest) = UnixStream::pair()?;
        for stream in [&host, &guest] {
            stream.set_read_timeout(Some(Duration::from_secs(1)))?;
            stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        }
        let path = RepositoryPath::new("src/main.rs")?;
        let inspected = b"fn main() {}\n";
        let digest = Sha256::digest(inspected).into();
        let reviewed = RepositoryCapsule::new(
            1,
            RepositoryOutput::new(path.clone(), 2, digest)?,
            vec![RepositoryInput::new(
                path.clone(),
                NamedSourceRevision::new("main.rs", 1)?,
                digest,
            )],
            "Check the reviewed source before receiving a single clarification.",
        )?;
        let entries = [(reviewed.inputs()[0].source(), inspected.as_slice())];
        std::thread::scope(|threads| -> io::Result<()> {
            let worker = threads.spawn(move || -> io::Result<()> {
                protocol::expect(&mut guest, RUN_REPOSITORY_CLEARANCE)?;
                run_guest(&mut guest)?;
                // The Clearance handler returns after its one receipt.
                protocol::expect(&mut guest, 0xff)
            });
            let exchange_result = (|| -> io::Result<()> {
                host.write_all(&[RUN_REPOSITORY_CLEARANCE])?;
                let mut session = HostRepository::stage_read_only(&mut host, &reviewed, &entries)?;
                assert_eq!(
                    session.read(&path, 1)?.as_deref(),
                    Some(inspected.as_slice())
                );
                assert!(!session.replace(&path, 2, &digest, PAYLOAD)?);
                session.finish_check()?;
                assert_eq!(exchange(&mut host, 1, 2, PAYLOAD)?, PAYLOAD);
                host.write_all(&[0xff])
            })();
            drop(host);
            let peer_result = worker.join().expect("synthetic repository Clearance peer");
            exchange_result?;
            peer_result
        })
    }

    #[test]
    fn repository_clearance_receipt_requires_exact_payload_and_recipient() -> io::Result<()> {
        for (approval, execution, reply, allowed) in [
            (1, 2, PAYLOAD, true),
            (3, 2, PAYLOAD, false),
            (1, 3, PAYLOAD, false),
            (1, 2, b"changed".as_slice(), false),
        ] {
            let (mut host, mut guest) = UnixStream::pair()?;
            host.set_read_timeout(Some(Duration::from_secs(1)))?;
            guest.set_read_timeout(Some(Duration::from_secs(1)))?;
            std::thread::scope(|threads| -> io::Result<()> {
                let worker = threads.spawn(move || -> io::Result<()> {
                    if allowed {
                        receive_and_echo(&mut guest)?;
                    } else {
                        assert_eq!(read_frame(&mut guest, OFFER)?, (1, 2, PAYLOAD.to_vec()));
                        write_frame(&mut guest, RECEIPT, approval, execution, reply)?;
                    }
                    Ok(())
                });
                let result = exchange(&mut host, 1, 2, PAYLOAD);
                worker.join().expect("synthetic guest echo peer")?;
                if allowed {
                    assert_eq!(result?, PAYLOAD);
                } else {
                    assert!(result.is_err());
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn repository_clearance_receipt_denies_unbounded_and_invalid_text() -> io::Result<()> {
        for payload in [
            b"".as_slice(),
            &[0],
            &[0xff],
            &[b'a'; MAX_PAYLOAD_BYTES + 1],
        ] {
            let mut frame = Vec::new();
            assert!(write_frame(&mut frame, OFFER, 1, 2, payload).is_err());
            assert!(frame.is_empty());
        }
        let mut frame = Vec::new();
        write_frame(&mut frame, OFFER, 1, 2, PAYLOAD)?;
        for end in 0..frame.len() {
            assert!(read_frame(&mut &frame[..end], OFFER).is_err());
        }
        frame[17..19].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(read_frame(&mut frame.as_slice(), OFFER).is_err());
        Ok(())
    }
}
