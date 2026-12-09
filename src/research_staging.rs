//! One bounded Research ingress. The receipt never includes the reference bytes.

use std::io::{self, Read, Write};

use sha2::{Digest, Sha256};

use crate::protocol;

pub const STAGE_RESEARCH_REFERENCE: u8 = 0x99;
pub const MIN_REFERENCE_BYTES: usize = 64;
pub const MAX_REFERENCE_BYTES: usize = 8 * 1024 * 1024;
const READ_ONLY_RECEIPT: u8 = 1;

pub fn exchange(
    broker: &mut (impl Read + Write),
    body: &[u8],
    approved_digest: [u8; 32],
) -> io::Result<()> {
    send(broker, body, approved_digest, STAGE_RESEARCH_REFERENCE)
}

pub fn observe(
    broker: &mut (impl Read + Write),
    body: &[u8],
    approved_digest: [u8; 32],
    probe: &crate::research_observation::Probe,
) -> io::Result<crate::research_observation::ProbeOutcome> {
    send(
        broker,
        body,
        approved_digest,
        crate::research_observation::OBSERVE_RESEARCH_REFERENCE,
    )?;
    probe.exchange(broker)
}

pub fn observe_oci(
    broker: &mut (impl Read + Write),
    body: &[u8],
    approved_digest: [u8; 32],
    probe: &crate::research_observation::Probe,
) -> io::Result<crate::research_observation::ProbeOutcome> {
    send(
        broker,
        body,
        approved_digest,
        crate::clean_room_wire::OBSERVE_OCI_REFERENCE,
    )?;
    probe.exchange(broker)
}

pub fn observe_provisioned(
    broker: &mut (impl Read + Write),
    body: &[u8],
    approved_digest: [u8; 32],
    probe: &crate::research_observation::Probe,
    packages: &[Vec<u8>],
    analysis: Option<crate::research_observation::BinaryAnalysis>,
) -> io::Result<crate::research_observation::ProbeOutcome> {
    validate_input(body, approved_digest)?;
    if let Some(query) = analysis {
        broker.write_all(&[
            crate::clean_room_wire::ANALYZE_PROVISIONED_REFERENCE,
            query as u8,
        ])?;
    } else {
        broker.write_all(&[crate::clean_room_wire::OBSERVE_PROVISIONED_REFERENCE])?;
    }
    crate::research_packages::exchange(broker, packages)?;
    // The guest is already in the one-shot provisioned Research mode.
    send_body(broker, body, approved_digest)?;
    if analysis.is_some() {
        probe.exchange_analysis(broker)
    } else {
        probe.exchange(broker)
    }
}

fn send(
    broker: &mut (impl Read + Write),
    body: &[u8],
    approved_digest: [u8; 32],
    mode: u8,
) -> io::Result<()> {
    validate_input(body, approved_digest)?;
    broker.write_all(&[mode])?;
    send_body(broker, body, approved_digest)
}

fn send_body(
    broker: &mut (impl Read + Write),
    body: &[u8],
    approved_digest: [u8; 32],
) -> io::Result<()> {
    let length = (body.len() as u32).to_be_bytes();
    broker.write_all(&length)?;
    broker.write_all(&approved_digest)?;
    broker.write_all(body)?;
    broker.flush()?;
    protocol::expect(broker, READ_ONLY_RECEIPT)?;
    if protocol::read::<4>(broker)? != length || protocol::read::<32>(broker)? != approved_digest {
        return Err(invalid("Research guest receipt differs from its grant"));
    }
    Ok(())
}

fn validate_input(body: &[u8], approved_digest: [u8; 32]) -> io::Result<()> {
    check_length(body.len())?;
    if <[u8; 32]>::from(Sha256::digest(body)) != approved_digest {
        return Err(invalid("Research staging input differs from its grant"));
    }
    Ok(())
}

/// The guest must measure the staged file as its unprivileged principal, not
/// echo the caller's metadata. A failed check sends no receipt.
pub fn receive(
    broker: &mut (impl Read + Write),
    stage_and_measure: impl FnOnce(&[u8]) -> io::Result<(usize, [u8; 32])>,
) -> io::Result<()> {
    let length = u32::from_be_bytes(protocol::read(broker)?) as usize;
    check_length(length)?;
    let digest = protocol::read::<32>(broker)?;
    let mut body = vec![0; length];
    broker.read_exact(&mut body)?;
    if <[u8; 32]>::from(Sha256::digest(&body)) != digest {
        return Err(invalid("Research frame digest mismatch"));
    }
    if stage_and_measure(&body)? != (length, digest) {
        return Err(invalid("Research file differs from the received frame"));
    }
    broker.write_all(&[READ_ONLY_RECEIPT])?;
    broker.write_all(&(length as u32).to_be_bytes())?;
    broker.write_all(&digest)?;
    broker.flush()
}

fn check_length(length: usize) -> io::Result<()> {
    if !(MIN_REFERENCE_BYTES..=MAX_REFERENCE_BYTES).contains(&length) {
        return Err(invalid("Research reference exceeds its framing bounds"));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::{io::Cursor, os::unix::net::UnixStream, time::Duration};

    use super::*;

    #[test]
    fn overlimit_and_altered_frames_are_denied_before_staging() {
        let mut oversized = Cursor::new(((MAX_REFERENCE_BYTES + 1) as u32).to_be_bytes());
        assert!(receive(&mut oversized, |_| panic!("unexpected staging")).is_err());
        assert_eq!(oversized.position(), 4);
        let mut altered = (MIN_REFERENCE_BYTES as u32).to_be_bytes().to_vec();
        altered.resize(4 + 32 + MIN_REFERENCE_BYTES, 0);
        let mut altered = Cursor::new(altered);
        assert!(receive(&mut altered, |_| panic!("unexpected staging")).is_err());
        assert_eq!(altered.position(), altered.get_ref().len() as u64);
        let mut untouched = Cursor::new(Vec::new());
        assert!(exchange(&mut untouched, &[0; MIN_REFERENCE_BYTES], [0; 32]).is_err());
        assert!(untouched.get_ref().is_empty());
    }

    #[test]
    fn exchange_requires_the_independently_measured_receipt() -> io::Result<()> {
        let body = [0xa6; MIN_REFERENCE_BYTES];
        let digest = Sha256::digest(body).into();
        for returned_digest in [digest, [0xff; 32]] {
            let (mut host, mut guest) = UnixStream::pair()?;
            host.set_read_timeout(Some(Duration::from_secs(1)))?;
            guest.set_read_timeout(Some(Duration::from_secs(1)))?;
            std::thread::scope(|threads| -> io::Result<()> {
                let guest = threads.spawn(move || -> io::Result<()> {
                    protocol::expect(&mut guest, STAGE_RESEARCH_REFERENCE)?;
                    receive(&mut guest, |data| {
                        assert_eq!(data, body);
                        Ok((data.len(), returned_digest))
                    })
                });
                assert_eq!(
                    exchange(&mut host, &body, digest).is_ok(),
                    returned_digest == digest,
                );
                assert_eq!(guest.join().unwrap().is_ok(), returned_digest == digest);
                Ok(())
            })?;
        }
        Ok(())
    }
}
