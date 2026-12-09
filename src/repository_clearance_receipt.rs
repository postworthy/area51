//! Guest-only repository Clearance exchange over the authenticated broker.

use std::io::{self, Read, Write};

use crate::{protocol, repository_native};

pub const RUN_REPOSITORY_CLEARANCE: u8 = 91;
pub const MAX_PAYLOAD_BYTES: usize = 1024;
pub const DEFAULT_SCALABLE_PAYLOAD_BYTES: usize = 32 * 1024;
pub const MAX_SCALABLE_PAYLOAD_BYTES: usize = 256 * 1024;
const CHUNK_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Encoding {
    Legacy,
    Scalable,
}

impl Encoding {
    fn tag(self, receipt: bool) -> u8 {
        match (self, receipt) {
            (Self::Legacy, false) => 1,
            (Self::Legacy, true) => 2,
            (Self::Scalable, false) => 3,
            (Self::Scalable, true) => 4,
        }
    }

    fn max_bytes(self) -> usize {
        match self {
            Self::Legacy => MAX_PAYLOAD_BYTES,
            Self::Scalable => MAX_SCALABLE_PAYLOAD_BYTES,
        }
    }
}

/// Run only the approved input check and one payload echo. There is no write,
/// inference, or continuation operation in this guest session.
pub fn run_guest(stream: &mut (impl Read + Write)) -> io::Result<()> {
    protocol::expect(stream, repository_native::RUN_REPOSITORY_CHECK)?;
    repository_native::run_guest_read_only(stream)?;
    receive_and_echo(stream)
}

fn receive_and_echo(stream: &mut (impl Read + Write)) -> io::Result<()> {
    let [tag] = protocol::read(stream)?;
    let encoding = match tag {
        1 => Encoding::Legacy,
        3 => Encoding::Scalable,
        _ => return Err(invalid("unknown repository Clearance offer format")),
    };
    let (approval, execution, payload) = read_body(stream, encoding, None)?;
    write_frame(stream, encoding, true, approval, execution, &payload)
}

/// Send one already reserved offer and verify the independent guest reply
/// before returning exact bytes for the Director ledger acknowledgement.
pub fn exchange(
    stream: &mut (impl Read + Write),
    encoding: Encoding,
    approval: i64,
    execution: i64,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    write_frame(stream, encoding, false, approval, execution, payload)?;
    protocol::expect(stream, encoding.tag(true))?;
    let (approved, received_by, echoed) = read_body(stream, encoding, Some(payload.len()))?;
    if approved != approval || received_by != execution || echoed != payload {
        return Err(invalid(
            "repository Clearance receipt differs from the exact offer",
        ));
    }
    Ok(echoed)
}

fn validate(encoding: Encoding, approval: i64, execution: i64, payload: &[u8]) -> io::Result<()> {
    if approval <= 0
        || execution <= 0
        || !(1..=encoding.max_bytes()).contains(&payload.len())
        || payload.contains(&0)
        || std::str::from_utf8(payload).is_err()
    {
        return Err(invalid("invalid repository Clearance frame"));
    }
    Ok(())
}

fn write_frame(
    stream: &mut impl Write,
    encoding: Encoding,
    receipt: bool,
    approval: i64,
    execution: i64,
    payload: &[u8],
) -> io::Result<()> {
    validate(encoding, approval, execution, payload)?;
    stream.write_all(&[encoding.tag(receipt)])?;
    stream.write_all(&approval.to_be_bytes())?;
    stream.write_all(&execution.to_be_bytes())?;
    match encoding {
        Encoding::Legacy => stream.write_all(&(payload.len() as u16).to_be_bytes())?,
        Encoding::Scalable => stream.write_all(&(payload.len() as u32).to_be_bytes())?,
    }
    for chunk in payload.chunks(CHUNK_BYTES) {
        stream.write_all(chunk)?;
    }
    stream.flush()
}

fn read_body(
    stream: &mut impl Read,
    encoding: Encoding,
    expected_length: Option<usize>,
) -> io::Result<(i64, i64, Vec<u8>)> {
    let approval = i64::from_be_bytes(protocol::read(stream)?);
    let execution = i64::from_be_bytes(protocol::read(stream)?);
    let length = match encoding {
        Encoding::Legacy => usize::from(u16::from_be_bytes(protocol::read(stream)?)),
        Encoding::Scalable => u32::from_be_bytes(protocol::read(stream)?) as usize,
    };
    if approval <= 0
        || execution <= 0
        || !(1..=encoding.max_bytes()).contains(&length)
        || expected_length.is_some_and(|expected| expected != length)
    {
        return Err(invalid(
            "repository Clearance frame has an invalid length or identity",
        ));
    }
    let mut payload = vec![0; length];
    for chunk in payload.chunks_mut(CHUNK_BYTES) {
        stream.read_exact(chunk)?;
    }
    validate(encoding, approval, execution, &payload)?;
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
                assert_eq!(
                    exchange(&mut host, Encoding::Legacy, 1, 2, PAYLOAD)?,
                    PAYLOAD
                );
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
                        protocol::expect(&mut guest, Encoding::Legacy.tag(false))?;
                        assert_eq!(
                            read_body(&mut guest, Encoding::Legacy, None)?,
                            (1, 2, PAYLOAD.to_vec())
                        );
                        write_frame(
                            &mut guest,
                            Encoding::Legacy,
                            true,
                            approval,
                            execution,
                            reply,
                        )?;
                    }
                    Ok(())
                });
                let result = exchange(&mut host, Encoding::Legacy, 1, 2, PAYLOAD);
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
    fn scalable_receipts_support_bounded_full_payload_and_keep_v1_bytes() -> io::Result<()> {
        let mut v1 = Vec::new();
        write_frame(&mut v1, Encoding::Legacy, false, 1, 2, PAYLOAD)?;
        let mut expected = vec![1];
        expected.extend(1i64.to_be_bytes());
        expected.extend(2i64.to_be_bytes());
        expected.extend((PAYLOAD.len() as u16).to_be_bytes());
        expected.extend(PAYLOAD);
        assert_eq!(v1, expected);

        let payload = vec![b'a'; MAX_SCALABLE_PAYLOAD_BYTES];
        let (mut host, mut guest) = UnixStream::pair()?;
        for stream in [&host, &guest] {
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        }
        std::thread::scope(|threads| -> io::Result<()> {
            let worker = threads.spawn(move || receive_and_echo(&mut guest));
            assert_eq!(
                exchange(&mut host, Encoding::Scalable, 1, 2, &payload)?,
                payload
            );
            worker.join().expect("v2 echo peer")?;
            Ok(())
        })
    }

    #[test]
    fn scalable_wire_rejects_mismatched_or_oversize_frames() -> io::Result<()> {
        let payload = vec![b'x'; 2931];
        for (encoding, approval, execution, echoed) in [
            (Encoding::Legacy, 1, 2, b"old offer".as_slice()),
            (Encoding::Scalable, 7, 2, payload.as_slice()),
            (Encoding::Scalable, 1, 7, payload.as_slice()),
            (Encoding::Scalable, 1, 2, b"truncated".as_slice()),
        ] {
            let (mut host, mut guest) = UnixStream::pair()?;
            std::thread::scope(|threads| -> io::Result<()> {
                let worker = threads.spawn(move || -> io::Result<()> {
                    protocol::expect(&mut guest, Encoding::Scalable.tag(false))?;
                    read_body(&mut guest, Encoding::Scalable, None)?;
                    write_frame(&mut guest, encoding, true, approval, execution, echoed)
                });
                assert!(exchange(&mut host, Encoding::Scalable, 1, 2, &payload).is_err());
                worker.join().expect("negative echo peer")?;
                Ok(())
            })?;
        }
        let mut invalid = Vec::new();
        invalid.extend(1i64.to_be_bytes());
        invalid.extend(2i64.to_be_bytes());
        invalid.extend(((MAX_SCALABLE_PAYLOAD_BYTES + 1) as u32).to_be_bytes());
        invalid.push(b'Z');
        let mut remaining = invalid.as_slice();
        assert!(read_body(&mut remaining, Encoding::Scalable, None).is_err());
        assert_eq!(remaining, b"Z", "reject the length before reading payload");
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
            assert!(write_frame(&mut frame, Encoding::Legacy, false, 1, 2, payload).is_err());
            assert!(frame.is_empty());
        }
        let mut frame = Vec::new();
        write_frame(&mut frame, Encoding::Legacy, false, 1, 2, PAYLOAD)?;
        for end in 1..frame.len() {
            assert!(read_body(&mut &frame[1..end], Encoding::Legacy, None).is_err());
        }
        frame[17..19].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(read_body(&mut &frame[1..], Encoding::Legacy, None).is_err());
        Ok(())
    }
}
