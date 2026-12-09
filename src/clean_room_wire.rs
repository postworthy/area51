//! An Implementation ingress carries one approved UTF-8 spec and nothing else.

use std::io::{self, Read, Write};

use sha2::{Digest, Sha256};

use crate::protocol;

pub const IMPLEMENTATION_SPEC: u8 = 0x9b;
pub const MAX_SPEC_BYTES: usize = 8192;
pub const VERIFY_REPLACEMENT: u8 = 0x9c;
pub const PROBE_OCI_BASE: u8 = 0x9d;
pub const OBSERVE_OCI_REFERENCE: u8 = 0x9e;
pub const OBSERVE_PROVISIONED_REFERENCE: u8 = 0x9f;
pub const ANALYZE_PROVISIONED_REFERENCE: u8 = 0xa0;
pub const MAX_VERIFY_CASES: usize = 16;
pub const MAX_RESEARCH_RECEIPTS: usize = 16;
pub const COMPILED: u8 = 1;
pub const COMPILE_REJECTED: u8 = 2;
const VERIFIED: u8 = 1;

pub fn validate(spec: &[u8]) -> io::Result<&str> {
    if spec.is_empty() || spec.len() > MAX_SPEC_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let text = std::str::from_utf8(spec).map_err(|_| io::ErrorKind::InvalidData)?;
    if text.trim().is_empty()
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

pub fn send(broker: &mut (impl Read + Write), spec: &[u8]) -> io::Result<()> {
    validate(spec)?;
    broker.write_all(&[IMPLEMENTATION_SPEC])?;
    broker.write_all(&(spec.len() as u16).to_be_bytes())?;
    broker.write_all(spec)?;
    broker.flush()?;
    protocol::expect(broker, VERIFIED)?;
    if protocol::read::<32>(broker)? != <[u8; 32]>::from(Sha256::digest(spec)) {
        return Err(io::Error::other(
            "Implementation guest spec receipt did not match",
        ));
    }
    Ok(())
}

pub fn receive(
    broker: &mut (impl Read + Write),
    stage: impl FnOnce(&[u8]) -> io::Result<[u8; 32]>,
) -> io::Result<()> {
    let length = u16::from_be_bytes(protocol::read(broker)?) as usize;
    if !(1..=MAX_SPEC_BYTES).contains(&length) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut spec = vec![0; length];
    broker.read_exact(&mut spec)?;
    validate(&spec)?;
    let seen = stage(&spec)?;
    if seen != <[u8; 32]>::from(Sha256::digest(&spec)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    broker.write_all(&[VERIFIED])?;
    broker.write_all(&seen)?;
    broker.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_text_before_staging() {
        for malformed in [&b"\0"[..], &b"\xff"[..], &b"   "[..]] {
            let mut frame = (malformed.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(malformed);
            assert!(receive(&mut io::Cursor::new(frame), |_| panic!("invalid delivery")).is_err());
        }
        assert!(validate(&[b'a'; MAX_SPEC_BYTES + 1]).is_err());
    }
}
