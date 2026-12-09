//! Bounded ingress for a Director-reviewed, exact offline Debian package set.
//! Paths and operator justification are not sent to the guest.

use std::io::{self, Read, Write};

use sha2::{Digest, Sha256};

use crate::protocol;

// These are transport ceilings, not an entitlement. Each reviewed invocation
// still pins the complete package set and requires a separate launch review.
pub const MAX_PACKAGES: usize = 128;
pub const MAX_PACKAGE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: usize = 96 * 1024 * 1024;
pub const INSTALL_OVERLAY_MIB: u16 = 512;
pub const MAX_INSTALL_SECONDS: u16 = 40;
pub const BUILD_PACKAGE_BASE: u8 = 0xac;
const INSTALLED: u8 = 1;
const READY: u8 = 2;

pub fn ready(broker: &mut impl Write) -> io::Result<()> {
    broker.write_all(&[READY])?;
    broker.flush()
}

pub fn reject(broker: &mut impl Write, phase: u8, code: i32) -> io::Result<()> {
    broker.write_all(&[0, phase])?;
    broker.write_all(&code.to_be_bytes())?;
    broker.flush()
}

fn expect(broker: &mut impl Read, wanted: u8) -> io::Result<()> {
    match protocol::read::<1>(broker)?[0] {
        frame if frame == wanted => Ok(()),
        0 => {
            let [phase] = protocol::read(broker)?;
            let code = i32::from_be_bytes(protocol::read(broker)?);
            Err(io::Error::other(format!(
                "offline APT guest rejected phase {phase} (code {code})"
            )))
        }
        _ => Err(invalid()),
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid reviewed offline Debian package set",
    )
}

pub fn exchange(broker: &mut (impl Read + Write), packages: &[Vec<u8>]) -> io::Result<()> {
    if !(1..=MAX_PACKAGES).contains(&packages.len())
        || packages
            .iter()
            .try_fold(0usize, |sum, data| {
                (data.starts_with(b"!<arch>\n") && data.len() <= MAX_PACKAGE_BYTES)
                    .then(|| sum.checked_add(data.len()))
                    .flatten()
            })
            .is_none_or(|total| total > MAX_TOTAL_BYTES)
    {
        return Err(invalid());
    }
    broker.flush()?;
    expect(broker, READY)?;
    let mut set = Sha256::new();
    broker.write_all(&[packages.len() as u8])?;
    for data in packages {
        let digest: [u8; 32] = Sha256::digest(data).into();
        broker.write_all(&(data.len() as u32).to_be_bytes())?;
        broker.write_all(&digest)?;
        broker.write_all(data)?;
        set.update(digest);
    }
    broker.flush()?;
    expect(broker, INSTALLED)?;
    if protocol::read::<32>(broker)? != <[u8; 32]>::from(set.finalize()) {
        return Err(invalid());
    }
    Ok(())
}

pub fn receive(
    broker: &mut (impl Read + Write),
    mut stage: impl FnMut(usize, &[u8]) -> io::Result<()>,
    install: impl FnOnce(usize) -> io::Result<()>,
) -> io::Result<()> {
    let [count] = protocol::read(broker)?;
    if !(1..=MAX_PACKAGES).contains(&usize::from(count)) {
        return Err(invalid());
    }
    let mut set = Sha256::new();
    let mut total = 0usize;
    for i in 0..usize::from(count) {
        let length = u32::from_be_bytes(protocol::read(broker)?) as usize;
        total = total.checked_add(length).ok_or_else(invalid)?;
        if !(8..=MAX_PACKAGE_BYTES).contains(&length) || total > MAX_TOTAL_BYTES {
            return Err(invalid());
        }
        let digest = protocol::read::<32>(broker)?;
        let mut data = vec![0u8; length];
        broker.read_exact(&mut data)?;
        if !data.starts_with(b"!<arch>\n") || digest != <[u8; 32]>::from(Sha256::digest(&data)) {
            return Err(invalid());
        }
        stage(i, &data)?;
        set.update(digest);
    }
    install(usize::from(count))?;
    broker.write_all(&[INSTALLED])?;
    broker.write_all(&set.finalize())?;
    broker.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn altered_or_oversize_payload_does_not_invoke_installer() {
        for length in [8, MAX_PACKAGE_BYTES + 1] {
            let mut frame = vec![1];
            frame.extend((length as u32).to_be_bytes());
            frame.extend([0; 32]);
            frame.extend(b"!<arch>\n");
            assert!(receive(&mut io::Cursor::new(frame), |_, _| panic!(), |_| panic!()).is_err());
        }
    }

    #[test]
    fn truncated_package_set_and_failed_seal_never_acknowledge_installation() -> io::Result<()> {
        let body = b"!<arch>\nsynthetic package bytes";
        let mut frame = vec![2];
        frame.extend((body.len() as u32).to_be_bytes());
        frame.extend(Sha256::digest(body));
        frame.extend(body);
        let boundary = frame.len() as u64;
        let mut wire = io::Cursor::new(frame.clone());
        let mut staged = 0;
        assert!(
            receive(
                &mut wire,
                |index, bytes| {
                    assert_eq!(index, 0);
                    assert_eq!(bytes, body);
                    staged += 1;
                    Ok(())
                },
                |_| panic!("incomplete set must not reach the installer")
            )
            .is_err()
        );
        assert_eq!(staged, 1);
        assert_eq!(wire.position(), boundary);
        assert_eq!(wire.into_inner(), frame);

        frame[0] = 1;
        let mut wire = io::Cursor::new(frame.clone());
        let mut attempted_seal = false;
        assert!(
            receive(
                &mut wire,
                |_, _| Ok(()),
                |count| {
                    assert_eq!(count, 1);
                    attempted_seal = true;
                    Err(io::Error::other("synthetic seal failure"))
                }
            )
            .is_err()
        );
        assert!(attempted_seal);
        assert_eq!(wire.into_inner(), frame);
        Ok(())
    }
}
