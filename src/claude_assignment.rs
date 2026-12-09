//! Bounded, single-file inputs and inert result transport for a reviewed Claude assignment.

use std::io::{self, Cursor, Read, Write};

use sha2::{Digest, Sha256};

use crate::{
    agent::MAX_ARTIFACT_BYTES,
    capsule::{SourceRevision, TaskCapsule},
    protocol,
};

const VERSION: u8 = 1;
pub const MAX_CLAUDE_ASSIGNMENT_BRIEF_BYTES: usize = 1000;
pub const MAX_CLAUDE_ASSIGNMENT_OUTPUT_BYTES: usize = MAX_ARTIFACT_BYTES - 32;

pub struct ClaudeAssignment {
    capsule: TaskCapsule,
    source: Box<str>,
}

impl ClaudeAssignment {
    pub fn new(capsule: &TaskCapsule, source: &str) -> io::Result<Self> {
        if !valid_text(capsule.brief())
            || capsule.brief().len() > MAX_CLAUDE_ASSIGNMENT_BRIEF_BYTES
            || !valid_text(source)
            || 16 + capsule.brief().len() + source.len() > MAX_ARTIFACT_BYTES
        {
            return Err(invalid("Claude Assignment exceeds its text or wire scope"));
        }

        Ok(Self {
            capsule: TaskCapsule::new(capsule.assignment(), capsule.grant(), capsule.brief())?,
            source: source.into(),
        })
    }

    pub fn assignment(&self) -> u32 {
        self.capsule.assignment()
    }

    pub fn brief(&self) -> &str {
        self.capsule.brief()
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn filename(&self) -> &'static str {
        self.grant().file.filename()
    }

    pub fn grant(&self) -> SourceRevision {
        self.capsule.grant()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![VERSION];
        self.capsule
            .write(&mut bytes)
            .expect("Vec encodes the validated task capsule");
        bytes
            .write_all(&(self.source.len() as u32).to_be_bytes())
            .expect("Vec appends source length");
        bytes.extend_from_slice(self.source.as_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(invalid("oversized Claude Assignment frame"));
        }

        let mut stream = Cursor::new(bytes);
        protocol::expect(&mut stream, VERSION)?;
        let capsule = TaskCapsule::read(&mut stream)?;
        let length = u32::from_be_bytes(protocol::read(&mut stream)?) as usize;
        if length != bytes.len().saturating_sub(stream.position() as usize) {
            return Err(invalid("incorrect Claude Assignment source length"));
        }
        let mut source = vec![0; length];
        stream.read_exact(&mut source)?;
        let source = std::str::from_utf8(&source)
            .map_err(|_| invalid("invalid UTF-8 in Claude Assignment source"))?;
        Self::new(&capsule, source)
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"AREA51 Claude Assignment version 1\0");
        hash.update(self.encode());
        hash.finalize().into()
    }

    pub fn prompt(&self) -> String {
        self.render_prompt("No explanation, Markdown, or tool use.")
    }

    pub fn retained_checksum_prompt(&self) -> io::Result<String> {
        if !matches!(
            self.brief(),
            protocol::CLAUDE_RETAINED_CHECKSUM_BRIEF | crate::contractor_elf_fixture::BRIEF
        ) {
            return Err(invalid(
                "not an exact reviewed synthetic Contractor tool instruction",
            ));
        }
        Ok(self
            .render_prompt("Use only the specified AREA51 MCP tool. No explanation or Markdown."))
    }

    fn render_prompt(&self, restrictions: &str) -> String {
        format!(
            "AREA51 reviewed single-file Rust assignment. Return only the complete replacement source for {name}, revision {revision}. {restrictions} Work only from the instruction and file below.\n\nInstruction ({brief_bytes} bytes):\n{brief}\n\nApproved file {name} ({source_bytes} bytes):\n{source}",
            name = self.filename(),
            revision = self.grant().revision,
            brief = self.brief(),
            source = self.source(),
            brief_bytes = self.brief().len(),
            source_bytes = self.source().len(),
        )
    }

    /// Serializes a content-only proposal, with no paths or execution controls.
    pub fn encode_result(&self, output: &[u8]) -> io::Result<Vec<u8>> {
        let output = normalize_artifact(output)?;
        let mut bytes = Vec::with_capacity(self.digest().len() + output.len());
        bytes.extend_from_slice(&self.digest());
        bytes.extend_from_slice(output.as_bytes());
        Ok(bytes)
    }

    pub fn decode_result(&self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(invalid("oversized Claude Assignment result"));
        }
        let output = bytes
            .strip_prefix(&self.digest())
            .ok_or_else(|| invalid("Claude result does not bind the exact Assignment"))?;
        if normalize_artifact(output)?.as_bytes() != output {
            return Err(invalid("noncanonical Claude Assignment result"));
        }
        Ok(output.to_vec())
    }
}

fn valid_text(text: &str) -> bool {
    !text.trim().is_empty()
        && !text
            .chars()
            .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
}

fn normalize_artifact(output: &[u8]) -> io::Result<&str> {
    let text =
        std::str::from_utf8(output).map_err(|_| invalid("invalid UTF-8 in Claude artifact"))?;
    let text = text.trim_end_matches('\n');
    let text = if let Some(wrapped) = text.strip_prefix("```rust\n") {
        wrapped
            .strip_suffix("\n```")
            .ok_or_else(|| invalid("incomplete Claude artifact fence"))?
    } else {
        text
    };
    let text = text.trim_end_matches('\n');
    if text.len() > MAX_CLAUDE_ASSIGNMENT_OUTPUT_BYTES
        || !valid_text(text)
        || text
            .lines()
            .any(|line| line.trim_start().starts_with("```"))
    {
        return Err(invalid("Claude artifact is not bounded plain source"));
    }
    Ok(text)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::SourceFile;

    fn capsule(id: u32, revision: u32) -> TaskCapsule {
        TaskCapsule::new(
            id,
            SourceRevision {
                file: SourceFile::Clamp,
                revision,
            },
            "Replace TODO.",
        )
        .unwrap()
    }

    #[test]
    fn accepts_one_exact_source_and_binds_output_to_both_assignment_and_revision() -> io::Result<()>
    {
        let task = ClaudeAssignment::new(&capsule(8, 2), "pub fn clamp() { todo!() }")?;
        let decoded = ClaudeAssignment::decode(&task.encode())?;
        assert_eq!(decoded.digest(), task.digest());
        assert_eq!(decoded.source(), task.source());
        assert_eq!(decoded.filename(), "clamp.rs");
        assert!(decoded.prompt().contains("Approved file clamp.rs"));
        let result = decoded.encode_result(b"```rust\npub fn clamp() {}\n```\n")?;
        assert_eq!(task.decode_result(&result)?, b"pub fn clamp() {}");
        for wrong in [
            ClaudeAssignment::new(&capsule(7, 2), task.source())?,
            ClaudeAssignment::new(&capsule(8, 3), task.source())?,
            ClaudeAssignment::new(&capsule(8, 2), "different source")?,
        ] {
            assert!(wrong.decode_result(&result).is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_oversized_malformed_and_noncanonical_frames() -> io::Result<()> {
        let task = ClaudeAssignment::new(&capsule(8, 2), "synthetic source")?;
        let exact = task.encode();
        let mut trailing = exact.clone();
        trailing.push(b'\n');
        assert!(ClaudeAssignment::decode(&trailing).is_err());
        assert!(ClaudeAssignment::decode(&exact[..exact.len() - 1]).is_err());
        assert!(ClaudeAssignment::new(&capsule(8, 2), &"x".repeat(4096)).is_err());
        assert!(task.encode_result(b"fake\0path").is_err());
        assert!(task.encode_result(&vec![b'a'; MAX_ARTIFACT_BYTES]).is_err());
        let mut result = task.encode_result(b"valid source")?;
        result.push(b'\n');
        assert!(task.decode_result(&result).is_err());
        Ok(())
    }

    #[test]
    fn checksum_prompt_is_separate_and_does_not_disclose_the_checksum_input() -> io::Result<()> {
        let regular = ClaudeAssignment::new(&capsule(8, 2), "synthetic source")?;
        assert!(regular.retained_checksum_prompt().is_err());
        let reviewed =
            TaskCapsule::new(8, regular.grant(), protocol::CLAUDE_RETAINED_CHECKSUM_BRIEF)?;
        let task = ClaudeAssignment::new(&reviewed, regular.source())?;
        let prompt = task.retained_checksum_prompt()?;
        assert!(prompt.contains("Use only the specified AREA51 MCP tool"));
        assert!(
            !prompt
                .as_bytes()
                .windows(protocol::CONTRACTOR_ENVIRONMENT_INPUT.len())
                .any(|bytes| bytes == protocol::CONTRACTOR_ENVIRONMENT_INPUT)
        );
        assert!(
            task.prompt()
                .contains("No explanation, Markdown, or tool use")
        );
        Ok(())
    }
}
