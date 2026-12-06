//! Bounded Director-reviewed invocations and guest observations for Assembly.
//!
//! A case contains arguments for an executable selected by the Assembly
//! recipe. It names no command or path and never interprets arguments as shell
//! text. This codec carries observations. Only the Director checks their digest
//! against the separately reviewed expected output.

use std::{
    fmt,
    io::{self, Read, Write},
};

use crate::protocol;

const VERSION: u8 = 1;
const PLAN: u8 = 1;
const OBSERVATION: u8 = 2;
const STDERR_MUST_BE_EMPTY: u8 = 0;
const ABNORMAL_EXIT: u16 = 256;

pub const MAX_ORACLE_CASES: usize = 8;
pub const MAX_ORACLE_ARGUMENTS: usize = 8;
pub const MAX_ORACLE_ARGUMENT_BYTES: usize = 256;
pub const MAX_ORACLE_STDIN_BYTES: usize = 4096;
pub const MAX_ORACLE_STDOUT_BYTES: usize = 4096;

/// Includes the version, frame kind, and two-byte body length.
pub const MAX_ORACLE_PLAN_BYTES: usize = 32 * 1024;
const PLAN_HEADER_BYTES: usize = 4;
const CASE_HEADER_BYTES: usize = 1 + 2 + 2 + 32 + 1 + 1;

#[derive(Clone, Eq, PartialEq)]
pub struct OracleCase {
    argv: Vec<String>,
    stdin: Vec<u8>,
    stdout_len: usize,
    stdout_sha256: [u8; 32],
    exit_code: u8,
}

impl fmt::Debug for OracleCase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OracleCase")
            .field("argument_count", &self.argv.len())
            .field("stdin_len", &self.stdin.len())
            .field("stdout_len", &self.stdout_len)
            .field("exit_code", &self.exit_code)
            .finish_non_exhaustive()
    }
}

impl OracleCase {
    pub fn new(
        argv: Vec<String>,
        stdin: Vec<u8>,
        stdout_len: usize,
        stdout_sha256: [u8; 32],
        exit_code: u8,
    ) -> io::Result<Self> {
        if argv.len() > MAX_ORACLE_ARGUMENTS
            || argv
                .iter()
                .any(|arg| arg.len() > MAX_ORACLE_ARGUMENT_BYTES || arg.as_bytes().contains(&0))
        {
            return Err(invalid("invalid bounded UTF-8 Oracle arguments"));
        }
        if stdin.len() > MAX_ORACLE_STDIN_BYTES || stdout_len > MAX_ORACLE_STDOUT_BYTES {
            return Err(invalid("Oracle stdin or expected stdout exceeds its bound"));
        }
        Ok(Self {
            argv,
            stdin,
            stdout_len,
            stdout_sha256,
            exit_code,
        })
    }

    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    pub fn stdin(&self) -> &[u8] {
        &self.stdin
    }

    pub fn stdout_len(&self) -> usize {
        self.stdout_len
    }

    pub fn stdout_sha256(&self) -> &[u8; 32] {
        &self.stdout_sha256
    }

    pub fn exit_code(&self) -> u8 {
        self.exit_code
    }

    /// This profile requires empty stderr. An abnormal exit never matches.
    pub fn check_shape(&self, observation: &OracleObservation) -> io::Result<()> {
        if observation.exit_code != Some(self.exit_code)
            || !observation.stderr_empty
            || observation.stdout.len() != self.stdout_len
        {
            return Err(invalid(
                "Oracle observation differs in exit, stderr, or stdout size",
            ));
        }
        Ok(())
    }

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    pub fn verify_observation(&self, observation: &OracleObservation) -> io::Result<()> {
        use sha2::{Digest, Sha256};

        self.check_shape(observation)?;
        if <[u8; 32]>::from(Sha256::digest(&observation.stdout)) != self.stdout_sha256 {
            return Err(invalid("Oracle observation stdout digest differs"));
        }
        Ok(())
    }

    fn encoded_len(&self) -> usize {
        CASE_HEADER_BYTES
            + self.stdin.len()
            + self.argv.iter().map(|arg| 2 + arg.len()).sum::<usize>()
    }

    fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&[self.argv.len() as u8])?;
        for arg in &self.argv {
            write_length(stream, arg.len())?;
            stream.write_all(arg.as_bytes())?;
        }
        write_length(stream, self.stdin.len())?;
        stream.write_all(&self.stdin)?;
        write_length(stream, self.stdout_len)?;
        stream.write_all(&self.stdout_sha256)?;
        stream.write_all(&[self.exit_code, STDERR_MUST_BE_EMPTY])
    }

    fn read(stream: &mut impl Read) -> io::Result<Self> {
        let [argument_count] = protocol::read(stream)?;
        let argument_count = usize::from(argument_count);
        if argument_count > MAX_ORACLE_ARGUMENTS {
            return Err(invalid("Oracle argument count exceeds its bound"));
        }
        let mut argv = Vec::with_capacity(argument_count);
        for _ in 0..argument_count {
            let bytes = read_bytes(stream, MAX_ORACLE_ARGUMENT_BYTES)?;
            argv.push(
                String::from_utf8(bytes).map_err(|_| invalid("invalid Oracle argument UTF-8"))?,
            );
        }
        let stdin = read_bytes(stream, MAX_ORACLE_STDIN_BYTES)?;
        let stdout_len = read_length(stream)?;
        if stdout_len > MAX_ORACLE_STDOUT_BYTES {
            return Err(invalid("Oracle expected stdout exceeds its bound"));
        }
        let stdout_sha256 = protocol::read(stream)?;
        let [exit_code, stderr_rule] = protocol::read(stream)?;
        if stderr_rule != STDERR_MUST_BE_EMPTY {
            return Err(invalid("unsupported Oracle stderr rule"));
        }
        Self::new(argv, stdin, stdout_len, stdout_sha256, exit_code)
    }
}

/// The ordered acceptance cases for one reviewed executable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OraclePlan(Vec<OracleCase>);

impl OraclePlan {
    pub fn new(cases: Vec<OracleCase>) -> io::Result<Self> {
        if !(1..=MAX_ORACLE_CASES).contains(&cases.len()) {
            return Err(invalid("Oracle case count is outside its bound"));
        }
        let plan = Self(cases);
        if PLAN_HEADER_BYTES + plan.body_len() > MAX_ORACLE_PLAN_BYTES {
            return Err(invalid("Oracle plan exceeds its byte bound"));
        }
        Ok(plan)
    }

    pub fn cases(&self) -> &[OracleCase] {
        &self.0
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&[VERSION, PLAN])?;
        write_length(stream, self.body_len())?;
        stream.write_all(&[self.0.len() as u8])?;
        for case in &self.0 {
            case.write(stream)?;
        }
        Ok(())
    }

    /// Read one plan, leaving the next broker frame untouched.
    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        if protocol::read::<2>(stream)? != [VERSION, PLAN] {
            return Err(invalid("unsupported Oracle plan frame"));
        }
        let raw = read_bytes(stream, MAX_ORACLE_PLAN_BYTES - PLAN_HEADER_BYTES)?;
        let mut body = raw.as_slice();
        let [count] = protocol::read(&mut body)?;
        let count = usize::from(count);
        if !(1..=MAX_ORACLE_CASES).contains(&count) {
            return Err(invalid("Oracle case count is outside its bound"));
        }
        let mut cases = Vec::with_capacity(count);
        for _ in 0..count {
            cases.push(OracleCase::read(&mut body)?);
        }
        if !body.is_empty() {
            return Err(invalid("Oracle plan body has trailing bytes"));
        }
        Self::new(cases)
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(PLAN_HEADER_BYTES + self.body_len());
        self.write(&mut bytes)?;
        Ok(bytes)
    }

    pub fn from_bytes(mut bytes: &[u8]) -> io::Result<Self> {
        let plan = Self::read(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(invalid("Oracle plan has trailing bytes"));
        }
        Ok(plan)
    }

    fn body_len(&self) -> usize {
        1 + self.0.iter().map(OracleCase::encoded_len).sum::<usize>()
    }
}

/// One trusted guest supervisor's process observation. Stderr bytes are never
/// carried across the broker. A missing normal exit code records abnormal exit.
#[derive(Clone, Eq, PartialEq)]
pub struct OracleObservation {
    exit_code: Option<u8>,
    stdout: Vec<u8>,
    stderr_empty: bool,
}

impl fmt::Debug for OracleObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OracleObservation")
            .field("exit_code", &self.exit_code)
            .field("stdout_len", &self.stdout.len())
            .field("stderr_empty", &self.stderr_empty)
            .finish_non_exhaustive()
    }
}

impl OracleObservation {
    pub fn new(exit_code: Option<u8>, stdout: Vec<u8>, stderr_empty: bool) -> io::Result<Self> {
        if stdout.len() > MAX_ORACLE_STDOUT_BYTES {
            return Err(invalid("Oracle observed stdout exceeds its bound"));
        }
        Ok(Self {
            exit_code,
            stdout,
            stderr_empty,
        })
    }

    pub fn exit_code(&self) -> Option<u8> {
        self.exit_code
    }

    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    pub fn stderr_empty(&self) -> bool {
        self.stderr_empty
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&[VERSION, OBSERVATION])?;
        let exit = self.exit_code.map_or(ABNORMAL_EXIT, u16::from);
        stream.write_all(&exit.to_be_bytes())?;
        stream.write_all(&[u8::from(!self.stderr_empty)])?;
        write_length(stream, self.stdout.len())?;
        stream.write_all(&self.stdout)
    }

    /// Read one observation, leaving the next broker frame untouched.
    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        if protocol::read::<2>(stream)? != [VERSION, OBSERVATION] {
            return Err(invalid("unsupported Oracle observation frame"));
        }
        let exit = u16::from_be_bytes(protocol::read(stream)?);
        let exit_code = if exit == ABNORMAL_EXIT {
            None
        } else {
            Some(u8::try_from(exit).map_err(|_| invalid("invalid Oracle exit encoding"))?)
        };
        let stderr_empty = match protocol::read::<1>(stream)? {
            [0] => true,
            [1] => false,
            _ => return Err(invalid("invalid Oracle stderr observation")),
        };
        let stdout = read_bytes(stream, MAX_ORACLE_STDOUT_BYTES)?;
        Self::new(exit_code, stdout, stderr_empty)
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write(&mut bytes)?;
        Ok(bytes)
    }

    pub fn from_bytes(mut bytes: &[u8]) -> io::Result<Self> {
        let observation = Self::read(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(invalid("Oracle observation has trailing bytes"));
        }
        Ok(observation)
    }
}

fn read_length(stream: &mut impl Read) -> io::Result<usize> {
    Ok(usize::from(u16::from_be_bytes(protocol::read(stream)?)))
}

fn write_length(stream: &mut impl Write, length: usize) -> io::Result<()> {
    let length = u16::try_from(length).map_err(|_| invalid("Oracle length cannot be encoded"))?;
    stream.write_all(&length.to_be_bytes())
}

fn read_bytes(stream: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
    let len = read_length(stream)?;
    if len > max {
        return Err(invalid("Oracle field exceeds its byte bound"));
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_is_canonical_bounded_and_preserves_literal_arguments() -> io::Result<()> {
        let literal = " spaces ; $literal && π ";
        let case = OracleCase::new(vec!["".into(), literal.into()], vec![0, 255], 0, [3; 32], 7)?;
        let plan = OraclePlan::new(vec![case])?;
        let encoded = plan.encode()?;
        assert_eq!(encoded.len(), PLAN_HEADER_BYTES + plan.body_len());
        let actual = OraclePlan::from_bytes(&encoded)?;
        assert_eq!(actual, plan);
        let case = &actual.cases()[0];
        assert_eq!(case.argv(), &["", literal]);
        assert_eq!(case.stdin(), &[0, 255]);
        assert_eq!(
            (case.exit_code(), case.stdout_len(), case.stdout_sha256()),
            (7, 0, &[3; 32])
        );
        for end in 0..encoded.len() {
            assert!(OraclePlan::from_bytes(&encoded[..end]).is_err());
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(OraclePlan::from_bytes(&trailing).is_err());
        let mut stream = trailing.as_slice();
        assert_eq!(OraclePlan::read(&mut stream)?, plan);
        assert_eq!(stream, &[0]);

        let changed_len = (plan.body_len() as u16 + 1).to_be_bytes();
        trailing[2..4].copy_from_slice(&changed_len);
        assert!(OraclePlan::from_bytes(&trailing).is_err());
        for (index, value) in [(0, 2), (1, OBSERVATION), (4, 0), (4, 9), (5, 9)] {
            let mut crossed = encoded.clone();
            crossed[index] = value;
            assert!(OraclePlan::from_bytes(&crossed).is_err());
        }
        let mut forbidden = encoded.clone();
        // Index 10 is the first byte of the second argument after one empty argument.
        for value in [0, 255] {
            forbidden[10] = value;
            assert!(OraclePlan::from_bytes(&forbidden).is_err());
        }
        let mut forbidden_rule = encoded;
        *forbidden_rule.last_mut().unwrap() = 1;
        assert!(OraclePlan::from_bytes(&forbidden_rule).is_err());
        Ok(())
    }

    #[test]
    fn plan_enforces_argument_individual_and_aggregate_byte_bounds() -> io::Result<()> {
        for args in [
            vec!["\0".into()],
            vec!["a".repeat(MAX_ORACLE_ARGUMENT_BYTES + 1)],
            vec!["".into(); MAX_ORACLE_ARGUMENTS + 1],
        ] {
            assert!(OracleCase::new(args, vec![], 0, [0; 32], 0).is_err());
        }
        assert!(
            OracleCase::new(vec![], vec![0; MAX_ORACLE_STDIN_BYTES + 1], 0, [0; 32], 0).is_err()
        );
        assert!(OracleCase::new(vec![], vec![], MAX_ORACLE_STDOUT_BYTES + 1, [0; 32], 0).is_err());
        assert!(OraclePlan::new(vec![]).is_err());
        let bounded = OracleCase::new(
            vec!["a".repeat(MAX_ORACLE_ARGUMENT_BYTES); MAX_ORACLE_ARGUMENTS],
            vec![0; MAX_ORACLE_STDIN_BYTES],
            MAX_ORACLE_STDOUT_BYTES,
            [1; 32],
            0,
        )?;
        assert!(OraclePlan::new(vec![bounded.clone(); 8]).is_err());
        let plan = OraclePlan::new(vec![bounded; 5])?;
        assert_eq!(OraclePlan::from_bytes(&plan.encode()?)?, plan);
        let [high, low] = ((MAX_ORACLE_PLAN_BYTES - PLAN_HEADER_BYTES + 1) as u16).to_be_bytes();
        let oversized = [VERSION, PLAN, high, low];
        assert_eq!(
            OraclePlan::from_bytes(&oversized).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        Ok(())
    }

    #[test]
    fn observation_reports_bounded_process_evidence_with_no_stderr_bytes() -> io::Result<()> {
        let observation = OracleObservation::new(Some(255), vec![0, 255], true)?;
        let bytes = observation.encode()?;
        assert_eq!(OracleObservation::from_bytes(&bytes)?, observation);
        assert_eq!(observation.exit_code(), Some(255));
        assert_eq!(observation.stdout(), &[0, 255]);
        assert!(observation.stderr_empty());
        for end in 0..bytes.len() {
            assert!(OracleObservation::from_bytes(&bytes[..end]).is_err());
        }
        let abnormal = OracleObservation::new(None, vec![], false)?;
        let mut combined = bytes.clone();
        combined.extend(abnormal.encode()?);
        assert!(OracleObservation::from_bytes(&combined).is_err());
        let mut stream = combined.as_slice();
        assert_eq!(OracleObservation::read(&mut stream)?, observation);
        assert_eq!(OracleObservation::read(&mut stream)?, abnormal);
        assert!(stream.is_empty());
        for (index, value) in [(1, PLAN), (2, 2), (4, 2), (5, 255)] {
            let mut malformed = bytes.clone();
            malformed[index] = value;
            assert_eq!(
                OracleObservation::from_bytes(&malformed)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(
            OracleObservation::new(Some(0), vec![0; MAX_ORACLE_STDOUT_BYTES + 1], true).is_err()
        );
        Ok(())
    }

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    #[test]
    fn director_verifies_exact_output_digest_and_denies_abnormal_or_crossed_results()
    -> io::Result<()> {
        use sha2::{Digest, Sha256};

        let expected = OracleCase::new(vec![], vec![], 3, Sha256::digest(b"yes").into(), 0)?;
        let stdout = b"yes".to_vec();
        expected.verify_observation(&OracleObservation::new(Some(0), stdout.clone(), true)?)?;
        for denied in [
            OracleObservation::new(None, stdout.clone(), true)?,
            OracleObservation::new(Some(1), stdout.clone(), true)?,
            OracleObservation::new(Some(0), stdout.clone(), false)?,
            OracleObservation::new(Some(0), b"yet".to_vec(), true)?,
            OracleObservation::new(Some(0), b"yes\n".to_vec(), true)?,
        ] {
            assert!(expected.verify_observation(&denied).is_err());
        }
        let empty = OracleCase::new(vec![], vec![], 0, Sha256::digest([]).into(), 0)?;
        empty.verify_observation(&OracleObservation::new(Some(0), vec![], true)?)?;
        assert!(
            empty
                .verify_observation(&OracleObservation::new(Some(0), vec![0], true)?)
                .is_err()
        );
        Ok(())
    }
}
