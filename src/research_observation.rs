//! Bounded CLI observations. No command, path, environment, shell, or model route
//! is expressible in this protocol. Outputs remain Director-only evidence.

use std::io::{self, Read, Write};

use crate::protocol;
use sha2::{Digest, Sha256};

pub const OBSERVE_RESEARCH_REFERENCE: u8 = 0x9a;
pub const MAX_ARGUMENTS: usize = 8;
pub const MAX_ARGUMENT_BYTES: usize = 256;
pub const MAX_STDIN_BYTES: usize = 8193;
pub const MAX_INVOCATION_REQUEST_BYTES: usize =
    2 + MAX_ARGUMENTS * (2 + MAX_ARGUMENT_BYTES) + 2 + MAX_STDIN_BYTES;
pub const MAX_OUTPUT_BYTES: usize = 4096;
pub const MAX_WALL_SECONDS: u64 = 2;
pub const ANALYSIS_WALL_SECONDS: u64 = 10;
pub const ANALYSIS_OUTPUT_BYTES: usize = 16 * 1024;

pub const DEBIAN_X86_64_INTERPRETER: &[u8] = b"/lib64/ld-linux-x86-64.so.2";

/// The reviewed dynamic profile uses only the guest's ordered OCI root and
/// its conventional loader, never a caller-specified interpreter or host path.
pub fn require_debian_invocation(body: &[u8]) -> io::Result<()> {
    if elf_interpreter(body)? != Some(DEBIAN_X86_64_INTERPRETER) {
        return Err(invalid(
            "Debian Research requires the reviewed x86-64 glibc ELF interpreter",
        ));
    }
    Ok(())
}

// This is narrow format admission, not a trust assessment or ELF loader.
pub fn validate_reference(body: &[u8]) -> io::Result<()> {
    use crate::research_staging::{MAX_REFERENCE_BYTES, MIN_REFERENCE_BYTES};
    if !(MIN_REFERENCE_BYTES..=MAX_REFERENCE_BYTES).contains(&body.len())
        || !body.starts_with(b"\x7fELF\x02\x01\x01")
        || !matches!(&body[16..18], [2, 0] | [3, 0])
        || body[18..20] != [62, 0]
        || body[20..24] != [1, 0, 0, 0]
        || body[52..54] != [MIN_REFERENCE_BYTES as u8, 0]
    {
        return Err(invalid(
            "Research reference must fit the reviewed Linux x86-64 ELF input profile",
        ));
    }
    Ok(())
}

/// Read only the bounded program header table of an already staged ELF.
pub fn elf_interpreter(body: &[u8]) -> io::Result<Option<&[u8]>> {
    use crate::research_staging::MIN_REFERENCE_BYTES;
    validate_reference(body)?;
    const PROGRAM_HEADER_BYTES: usize = 56;
    const PT_LOAD: [u8; 4] = 1u32.to_le_bytes();
    const PT_INTERP: [u8; 4] = 3u32.to_le_bytes();
    let unsupported =
        || invalid("Research observation requires a bounded ELF program header table");
    let offset = usize::try_from(u64::from_le_bytes(
        body[32..40].try_into().expect("fixed header width"),
    ))
    .map_err(|_| unsupported())?;
    let entry_size = usize::from(u16::from_le_bytes(
        body[54..56].try_into().expect("fixed header width"),
    ));
    let count = usize::from(u16::from_le_bytes(
        body[56..58].try_into().expect("fixed header width"),
    ));
    // Extended numbering requires section metadata, outside this profile.
    if entry_size != PROGRAM_HEADER_BYTES
        || !(1..usize::from(u16::MAX)).contains(&count)
        || offset < MIN_REFERENCE_BYTES
    {
        return Err(unsupported());
    }
    let end = offset
        .checked_add(count * entry_size)
        .ok_or_else(unsupported)?;
    let headers = body.get(offset..end).ok_or_else(unsupported)?;
    let mut loadable = false;
    let mut interpreter = None;
    for entry in headers.chunks_exact(PROGRAM_HEADER_BYTES) {
        if entry[..4] == PT_INTERP {
            let start = usize::try_from(u64::from_le_bytes(
                entry[8..16].try_into().expect("fixed header width"),
            ))
            .map_err(|_| unsupported())?;
            let len = usize::try_from(u64::from_le_bytes(
                entry[32..40].try_into().expect("fixed header width"),
            ))
            .map_err(|_| unsupported())?;
            if interpreter.is_some() || !(2..=256).contains(&len) {
                return Err(invalid(
                    "Research reference has an invalid ELF interpreter header",
                ));
            }
            interpreter = Some(
                body.get(start..start.checked_add(len).ok_or_else(unsupported)?)
                    .and_then(|path| path.strip_suffix(&[0]))
                    .filter(|path| !path.contains(&0))
                    .ok_or_else(|| {
                        invalid("Research reference has an invalid ELF interpreter path")
                    })?,
            );
        }
        loadable |= entry[..4] == PT_LOAD;
    }
    if !loadable {
        return Err(invalid(
            "Research observation requires a loadable ELF segment",
        ));
    }
    Ok(interpreter)
}

/// Fixed read-only queries. No r2 command strings cross the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"),
    derive(serde::Deserialize, serde::Serialize),
    serde(rename_all = "kebab-case")
)]
#[repr(u8)]
pub enum BinaryAnalysis {
    Metadata = 1,
    Imports = 2,
    MainDecompile = 3,
}

impl BinaryAnalysis {
    pub const fn command(self) -> &'static str {
        match self {
            Self::Metadata => "iIj",
            Self::Imports => "iiq",
            Self::MainDecompile => "aa;pdg @ main",
        }
    }

    pub const fn result_field(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Imports => "imports",
            Self::MainDecompile => "pseudocode",
        }
    }

    pub fn decode(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::Metadata),
            2 => Ok(Self::Imports),
            3 => Ok(Self::MainDecompile),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
const REQUEST: u8 = 1;
const RESULT: u8 = 2;
const REJECTED: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    args: Vec<String>,
    stdin: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Observation {
    pub code: u8,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Rejection {
    OutputLimit = 1,
    Deadline = 2,
    AbnormalExit = 3,
    RuntimeMissing = 4,
    RuntimeDenied = 5,
}

pub type ProbeOutcome = Result<Observation, Rejection>;

impl Rejection {
    pub fn report(self, broker: &mut impl Write) -> io::Result<()> {
        broker.write_all(&[REJECTED, self as u8])?;
        broker.flush()
    }

    pub fn into_error(self) -> io::Error {
        match self {
            Self::OutputLimit => invalid("Research program exceeded its output cap"),
            Self::Deadline => io::Error::new(io::ErrorKind::TimedOut, "Research probe timed out"),
            Self::AbnormalExit => invalid("Research program exited abnormally"),
            Self::RuntimeMissing => {
                invalid("provisioned Research runtime could not find its executable or loader")
            }
            Self::RuntimeDenied => {
                invalid("provisioned Research runtime denied its executable or setup")
            }
        }
    }
}

impl Probe {
    pub fn new(args: Vec<String>, stdin: Vec<u8>) -> io::Result<Self> {
        if args.len() > MAX_ARGUMENTS
            || args
                .iter()
                .any(|arg| arg.len() > MAX_ARGUMENT_BYTES || arg.chars().any(char::is_control))
            || stdin.len() > MAX_STDIN_BYTES
        {
            return Err(invalid("invalid Research probe arguments or input size"));
        }
        Ok(Self { args, stdin })
    }

    pub fn args(&self) -> &[String] {
        &self.args
    }

    pub fn stdin(&self) -> &[u8] {
        &self.stdin
    }

    /// Bind the exact argv boundaries and stdin. This is an input fingerprint,
    /// not a grant to invoke the staged executable or disclose its output.
    pub fn invocation_digest(&self) -> io::Result<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(b"area51-bounded-argv-stdin-v1\0");
        let mut encoded = Vec::new();
        self.write_request(&mut encoded)?;
        hasher.update(encoded);
        Ok(hasher.finalize().into())
    }

    pub fn exchange(&self, broker: &mut (impl Read + Write)) -> io::Result<ProbeOutcome> {
        self.exchange_bounded(broker, MAX_OUTPUT_BYTES)
    }

    pub fn exchange_analysis(&self, broker: &mut (impl Read + Write)) -> io::Result<ProbeOutcome> {
        self.exchange_bounded(broker, ANALYSIS_OUTPUT_BYTES)
    }

    fn exchange_bounded(
        &self,
        broker: &mut (impl Read + Write),
        limit: usize,
    ) -> io::Result<ProbeOutcome> {
        self.write_request(broker)?;
        broker.flush()?;
        read_outcome(broker, limit)
    }

    pub(crate) fn write_request(&self, broker: &mut impl Write) -> io::Result<()> {
        broker.write_all(&[REQUEST, self.args.len() as u8])?;
        for arg in &self.args {
            write_bytes(broker, arg.as_bytes(), MAX_ARGUMENT_BYTES)?;
        }
        write_bytes(broker, &self.stdin, MAX_STDIN_BYTES)
    }

    pub fn receive(broker: &mut impl Read) -> io::Result<Self> {
        protocol::expect(broker, REQUEST)?;
        let nargs = usize::from(protocol::read::<1>(broker)?[0]);
        if nargs > MAX_ARGUMENTS {
            return Err(invalid("Research argument count exceeds its bound"));
        }
        let mut args = Vec::with_capacity(nargs);
        for _ in 0..nargs {
            args.push(
                String::from_utf8(read_bytes(broker, MAX_ARGUMENT_BYTES)?)
                    .map_err(|_| invalid("Research arguments must be UTF-8"))?,
            );
        }
        Self::new(args, read_bytes(broker, MAX_STDIN_BYTES)?)
    }
}

pub(crate) fn read_invocation_outcome(broker: &mut impl Read) -> io::Result<ProbeOutcome> {
    read_outcome(broker, MAX_OUTPUT_BYTES)
}

pub fn encode_invocation_outcome(outcome: &ProbeOutcome) -> io::Result<Vec<u8>> {
    let mut encoded = Vec::new();
    match outcome {
        Ok(observation) => observation.return_to_director(&mut encoded)?,
        Err(reason) => reason.report(&mut encoded)?,
    }
    Ok(encoded)
}

pub fn decode_invocation_outcome(encoded: &[u8]) -> io::Result<ProbeOutcome> {
    let mut remaining = encoded;
    let outcome = read_invocation_outcome(&mut remaining)?;
    if !remaining.is_empty() {
        return Err(invalid("opaque invocation result has trailing bytes"));
    }
    Ok(outcome)
}

fn read_outcome(broker: &mut impl Read, limit: usize) -> io::Result<ProbeOutcome> {
    match protocol::read(broker)? {
        [REJECTED, 1] => Ok(Err(Rejection::OutputLimit)),
        [REJECTED, 2] => Ok(Err(Rejection::Deadline)),
        [REJECTED, 3] => Ok(Err(Rejection::AbnormalExit)),
        [REJECTED, 4] => Ok(Err(Rejection::RuntimeMissing)),
        [REJECTED, 5] => Ok(Err(Rejection::RuntimeDenied)),
        [RESULT, code] => Ok(Ok(Observation {
            code,
            stdout: read_bytes(broker, limit)?,
            stderr: read_bytes(broker, limit)?,
        })),
        _ => Err(invalid("unknown Research observation result")),
    }
}

impl Observation {
    pub fn return_to_director(&self, broker: &mut impl Write) -> io::Result<()> {
        self.return_bounded(broker, MAX_OUTPUT_BYTES)
    }

    pub fn return_analysis(&self, broker: &mut impl Write) -> io::Result<()> {
        self.return_bounded(broker, ANALYSIS_OUTPUT_BYTES)
    }

    fn return_bounded(&self, broker: &mut impl Write, limit: usize) -> io::Result<()> {
        if self.stdout.len() > limit || self.stderr.len() > limit {
            return Err(invalid("Research observation exceeds output bound"));
        }
        broker.write_all(&[RESULT, self.code])?;
        write_bytes(broker, &self.stdout, limit)?;
        write_bytes(broker, &self.stderr, limit)?;
        broker.flush()
    }
}

fn write_bytes(stream: &mut impl Write, bytes: &[u8], maximum: usize) -> io::Result<()> {
    if bytes.len() > maximum {
        return Err(invalid("Research observation frame exceeds its bound"));
    }
    stream.write_all(&(bytes.len() as u16).to_be_bytes())?;
    stream.write_all(bytes)
}

fn read_bytes(stream: &mut impl Read, maximum: usize) -> io::Result<Vec<u8>> {
    let length = usize::from(u16::from_be_bytes(protocol::read(stream)?));
    if length > maximum {
        return Err(invalid("Research observation frame exceeds its bound"));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::{io::Cursor, os::unix::net::UnixStream, time::Duration};

    use super::*;

    #[test]
    fn invocation_digest_binds_argument_and_binary_input_boundaries() -> io::Result<()> {
        let probe = Probe::new(vec!["a".into(), "bc".into()], vec![0, 0xff])?;
        let mut wire = Vec::new();
        probe.write_request(&mut wire)?;
        let received = Probe::receive(&mut Cursor::new(&wire))?;
        let expected = probe.invocation_digest()?;
        assert_eq!(received.invocation_digest()?, expected);
        for other in [
            Probe::new(vec!["ab".into(), "c".into()], vec![0, 0xff])?,
            Probe::new(vec!["bc".into(), "a".into()], vec![0, 0xff])?,
            Probe::new(vec!["a".into(), "bc".into(), "".into()], vec![0, 0xff])?,
            Probe::new(vec!["a".into(), "bc".into()], vec![0xff, 0])?,
        ] {
            assert_ne!(other.invocation_digest()?, expected);
        }
        Ok(())
    }

    #[test]
    fn analysis_frames_have_a_distinct_bound() -> io::Result<()> {
        let normal_cap_plus_one = Observation {
            code: 0,
            stdout: vec![b'x'; MAX_OUTPUT_BYTES + 1],
            stderr: Vec::new(),
        };
        assert!(
            normal_cap_plus_one
                .return_to_director(&mut Vec::new())
                .is_err()
        );
        let mut encoded = Vec::new();
        normal_cap_plus_one.return_analysis(&mut encoded)?;
        assert_eq!(
            read_bytes(&mut Cursor::new(&encoded[2..]), ANALYSIS_OUTPUT_BYTES)?.len(),
            MAX_OUTPUT_BYTES + 1
        );
        assert!(read_bytes(&mut Cursor::new(&encoded[2..]), MAX_OUTPUT_BYTES).is_err());
        assert!(BinaryAnalysis::decode(0).is_err());
        assert!(BinaryAnalysis::decode(4).is_err());
        Ok(())
    }

    #[test]
    fn observes_data_without_interpreting_arguments_and_bounds_both_outputs() -> io::Result<()> {
        let (mut host, mut guest) = UnixStream::pair()?;
        host.set_read_timeout(Some(Duration::from_secs(1)))?;
        guest.set_read_timeout(Some(Duration::from_secs(1)))?;
        let probe = Probe::new(vec!["one space ; literal".into()], vec![0xff])?;
        std::thread::scope(|threads| -> io::Result<()> {
            let handle = threads.spawn(|| -> io::Result<()> {
                assert_eq!(Probe::receive(&mut guest)?, probe);
                let mut output = Observation {
                    code: 2,
                    stdout: vec![0; MAX_OUTPUT_BYTES + 1],
                    stderr: vec![],
                };
                assert!(output.return_to_director(&mut Vec::new()).is_err());
                std::mem::swap(&mut output.stdout, &mut output.stderr);
                assert!(output.return_to_director(&mut Vec::new()).is_err());
                output.stderr = b"example".to_vec();
                output.return_to_director(&mut guest)
            });
            assert_eq!(probe.exchange(&mut host)?.unwrap().stderr, b"example");
            handle.join().unwrap()
        })?;
        assert!(Probe::receive(&mut Cursor::new([REQUEST, 255])).is_err());
        assert!(Probe::new(vec!["control\0byte".into()], Vec::new()).is_err());
        Ok(())
    }
}
