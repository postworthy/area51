//! Canonical named inputs carried by the managed source bundle protocol.

use std::io::{self, Read, Write};

use crate::{agent::MAX_ARTIFACT_BYTES, protocol};

pub const MAX_BUNDLE_FILES: usize = 4;
pub const MAX_CHECKOUT_FILES: usize = 32;
pub const MAX_REPOSITORY_SOURCE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CHECKOUT_STAGED_BYTES: usize = 8 * 1024 * 1024;
const MAX_NAME_BYTES: usize = 64;
pub const MAX_SOURCE_SEARCH_LITERAL: usize = 128;
pub const MAX_SOURCE_SEARCH_MATCHES: usize = 16;

#[derive(Debug, Eq, PartialEq)]
pub struct SourceMatches {
    pub lines: Vec<usize>,
    pub truncated: bool,
}

pub fn valid_search_literal(literal: &str) -> bool {
    !literal.trim().is_empty()
        && literal.len() <= MAX_SOURCE_SEARCH_LITERAL
        && !literal.chars().any(char::is_control)
}

pub fn search_literal_lines(body: &[u8], literal: &str) -> Option<SourceMatches> {
    if !valid_search_literal(literal) || body.len() > MAX_ARTIFACT_BYTES {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let mut matches = text
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.contains(literal).then_some(index + 1));
    let lines = matches.by_ref().take(MAX_SOURCE_SEARCH_MATCHES).collect();
    Some(SourceMatches {
        lines,
        truncated: matches.next().is_some(),
    })
}
pub const MAX_BUNDLE_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NamedSourceRevision {
    name: String,
    revision: u32,
}

impl NamedSourceRevision {
    pub fn new(name: &str, revision: u32) -> io::Result<Self> {
        let alphanumeric = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        let bytes = name.as_bytes();
        if bytes.len() > MAX_NAME_BYTES
            || !bytes.first().is_some_and(alphanumeric)
            || !bytes.last().is_some_and(alphanumeric)
            || !bytes
                .iter()
                .all(|byte| alphanumeric(byte) || matches!(byte, b'.' | b'_' | b'-'))
            || name.contains("..")
            || revision == 0
        {
            return Err(invalid("invalid canonical source bundle name or revision"));
        }
        Ok(Self {
            name: name.into(),
            revision,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn revision(&self) -> u32 {
        self.revision
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&[self.name.len() as u8])?;
        stream.write_all(self.name.as_bytes())?;
        stream.write_all(&self.revision.to_be_bytes())
    }

    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        let [length] = protocol::read(stream)?;
        if !(1..=MAX_NAME_BYTES).contains(&usize::from(length)) {
            return Err(invalid("source bundle name exceeds its byte bound"));
        }
        let mut name = [0; MAX_NAME_BYTES];
        let bytes = &mut name[..usize::from(length)];
        stream.read_exact(bytes)?;
        let name = std::str::from_utf8(bytes).map_err(|_| invalid("invalid source bundle name"))?;
        let revision = u32::from_be_bytes(protocol::read(stream)?);
        Self::new(name, revision)
    }
}

pub type SourceEntry<'a> = (&'a NamedSourceRevision, &'a [u8]);

pub fn validate(entries: &[SourceEntry<'_>]) -> io::Result<()> {
    if !(1..=MAX_BUNDLE_FILES).contains(&entries.len()) {
        return Err(invalid("source bundle must contain one to four files"));
    }
    validate_material(entries, MAX_ARTIFACT_BYTES, MAX_BUNDLE_BYTES)
}

/// Checkout publication is not a worker grant. An operator can prepare more
/// named revisions for separate Assignments than one broker bundle can carry.
pub fn validate_checkout(entries: &[SourceEntry<'_>]) -> io::Result<()> {
    if !(1..=MAX_CHECKOUT_FILES).contains(&entries.len()) {
        return Err(invalid("checkout exceeds its publication file ceiling"));
    }
    validate_material(
        entries,
        MAX_REPOSITORY_SOURCE_BYTES,
        MAX_CHECKOUT_STAGED_BYTES,
    )
}

pub fn validate_repository(entries: &[SourceEntry<'_>]) -> io::Result<()> {
    if !(1..=MAX_BUNDLE_FILES).contains(&entries.len()) {
        return Err(invalid(
            "repository Assignment requires one to four granted input paths",
        ));
    }
    validate_material(
        entries,
        MAX_REPOSITORY_SOURCE_BYTES,
        MAX_CHECKOUT_STAGED_BYTES,
    )
}

pub fn validate_patch_sources(entries: &[SourceEntry<'_>]) -> io::Result<()> {
    if !(1..=crate::repository_capsule::MAX_PATCH_INPUTS).contains(&entries.len()) {
        return Err(invalid("atomic patch source count exceeds its bound"));
    }
    validate_material(
        entries,
        MAX_REPOSITORY_SOURCE_BYTES,
        MAX_CHECKOUT_STAGED_BYTES,
    )
}

fn validate_material(
    entries: &[SourceEntry<'_>],
    file_bytes: usize,
    max_bytes: usize,
) -> io::Result<()> {
    if entries
        .windows(2)
        .any(|pair| pair[0].0.name() >= pair[1].0.name())
    {
        return Err(invalid("source bundle names must be unique and ordered"));
    }
    if entries
        .iter()
        .any(|entry| !(1..=file_bytes).contains(&entry.1.len()))
        || entries.iter().map(|entry| entry.1.len()).sum::<usize>() > max_bytes
    {
        return Err(invalid("source bundle exceeds its source byte bounds"));
    }
    Ok(())
}

pub fn write(stream: &mut impl Write, entries: &[SourceEntry<'_>]) -> io::Result<()> {
    validate(entries)?;
    stream.write_all(&[entries.len() as u8])?;
    for (target, body) in entries {
        target.write(stream)?;
        protocol::write_bounded_bytes(stream, body)?;
    }
    Ok(())
}

pub fn read(stream: &mut impl Read) -> io::Result<Vec<(NamedSourceRevision, Vec<u8>)>> {
    let [count] = protocol::read(stream)?;
    if !(1..=MAX_BUNDLE_FILES).contains(&usize::from(count)) {
        return Err(invalid("source bundle must contain one to four files"));
    }
    let mut entries = Vec::with_capacity(count.into());
    for _ in 0..count {
        entries.push((
            NamedSourceRevision::read(stream)?,
            protocol::read_bounded_bytes(stream)?,
        ));
    }
    validate(
        &entries
            .iter()
            .map(|(target, body)| (target, body.as_slice()))
            .collect::<Vec<_>>(),
    )?;
    Ok(entries)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[test]
fn literal_line_matches_are_case_sensitive_bounded_and_report_truncation() {
    assert_eq!(
        search_literal_lines(b"canary\r\nCANARY\ncanary canary\n", "canary"),
        Some(SourceMatches {
            lines: vec![1, 3],
            truncated: false
        }),
    );
    assert_eq!(
        search_literal_lines(b"one\ntwo\n", "absent"),
        Some(SourceMatches {
            lines: vec![],
            truncated: false
        }),
    );
    assert_eq!(
        search_literal_lines(&b"match\n".repeat(17), "match"),
        Some(SourceMatches {
            lines: (1..=16).collect(),
            truncated: true
        }),
    );
    for literal in ["\r", "\u{7f}", " ", ""] {
        assert_eq!(search_literal_lines(b"match", literal), None);
    }
    assert_eq!(search_literal_lines(b"\xff", "match"), None);
}
