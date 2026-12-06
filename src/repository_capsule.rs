//! Versioned, exact repository grants independent of the legacy component wire.

use std::{
    fmt,
    io::{self, Read, Write},
};

use crate::{
    protocol,
    source_bundle::{MAX_BUNDLE_FILES, NamedSourceRevision},
};

const DISCRIMINATOR: [u8; 4] = [0; 4]; // Assignment zero is invalid in the legacy capsule.
const VERSION: u8 = 1;
const MAX_PATH_BYTES: usize = 1024;
const MAX_COMPONENT_BYTES: usize = 255;
const MAX_BRIEF_BYTES: usize = 4096;

/// A canonical lexical selector, with no authority to resolve paths on its own.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RepositoryPath(String);

impl RepositoryPath {
    pub fn new(path: &str) -> io::Result<Self> {
        if path.len() > MAX_PATH_BYTES
            || path.split('/').any(|component| {
                component.is_empty()
                    || component.len() > MAX_COMPONENT_BYTES
                    || component.starts_with('.')
                    || !component.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    })
            })
        {
            return Err(invalid("invalid canonical checkout-relative file path"));
        }
        Ok(Self(path.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&(self.0.len() as u16).to_be_bytes())?;
        stream.write_all(self.0.as_bytes())
    }

    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        let length = usize::from(u16::from_be_bytes(protocol::read(stream)?));
        if !(1..=MAX_PATH_BYTES).contains(&length) {
            return Err(invalid(
                "checkout-relative file path exceeds its byte bound",
            ));
        }
        let mut buffer = [0; MAX_PATH_BYTES];
        let bytes = &mut buffer[..length];
        stream.read_exact(bytes)?;
        Self::new(std::str::from_utf8(bytes).map_err(|_| invalid("invalid path UTF-8"))?)
    }

    fn conflicts_with(&self, other: &Self) -> bool {
        // File selectors cannot differ only in ASCII case or name a descendant
        // of another file selector, including on a case-insensitive checkout.
        let file_or_descendant = |file: &str, candidate: &str| {
            candidate
                .get(..file.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(file))
                && (candidate.len() == file.len()
                    || candidate.as_bytes().get(file.len()) == Some(&b'/'))
        };
        file_or_descendant(&self.0, &other.0) || file_or_descendant(&other.0, &self.0)
    }
}

impl fmt::Display for RepositoryPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryOutput {
    path: RepositoryPath,
    revision: u32,
    base_sha256: [u8; 32],
}

impl RepositoryOutput {
    pub fn new(path: RepositoryPath, revision: u32, base_sha256: [u8; 32]) -> io::Result<Self> {
        if revision == 0 {
            return Err(invalid("repository output revision must be positive"));
        }
        Ok(Self {
            path,
            revision,
            base_sha256,
        })
    }

    pub fn path(&self) -> &RepositoryPath {
        &self.path
    }

    pub fn revision(&self) -> u32 {
        self.revision
    }

    pub fn base_sha256(&self) -> &[u8; 32] {
        &self.base_sha256
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryInput {
    path: RepositoryPath,
    source: NamedSourceRevision,
    sha256: [u8; 32],
}

impl RepositoryInput {
    pub fn new(path: RepositoryPath, source: NamedSourceRevision, sha256: [u8; 32]) -> Self {
        Self {
            path,
            source,
            sha256,
        }
    }

    pub fn path(&self) -> &RepositoryPath {
        &self.path
    }

    pub fn source(&self) -> &NamedSourceRevision {
        &self.source
    }

    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryCapsule {
    assignment: u32,
    output: RepositoryOutput,
    inputs: Vec<RepositoryInput>,
    brief: Box<str>,
}

impl RepositoryCapsule {
    // The named source selector has a one-byte name length and four-byte revision.
    pub const MAX_ENCODED_BYTES: usize = 4
        + 1
        + 4
        + 2
        + MAX_PATH_BYTES
        + 4
        + 32
        + 1
        + MAX_BUNDLE_FILES * (2 + MAX_PATH_BYTES + 1 + u8::MAX as usize + 4 + 32)
        + 2
        + MAX_BRIEF_BYTES;

    pub fn new(
        assignment: u32,
        output: RepositoryOutput,
        inputs: Vec<RepositoryInput>,
        brief: &str,
    ) -> io::Result<Self> {
        if assignment == 0 || !(1..=MAX_BRIEF_BYTES).contains(&brief.len()) {
            return Err(invalid("invalid repository Assignment or brief"));
        }
        if !(1..=MAX_BUNDLE_FILES).contains(&inputs.len()) {
            return Err(invalid(
                "repository Assignment requires a bounded input list",
            ));
        }
        if inputs.windows(2).any(|pair| pair[0].path >= pair[1].path) {
            return Err(invalid(
                "repository inputs must be unique and ordered by path",
            ));
        }
        for (index, input) in inputs.iter().enumerate() {
            if inputs[..index].iter().any(|earlier| {
                input.path.conflicts_with(&earlier.path)
                    || input.source.name() == earlier.source.name()
            }) {
                return Err(invalid("repository input path or source name collides"));
            }
        }
        if !inputs
            .iter()
            .any(|input| input.path == output.path && input.sha256 == output.base_sha256)
        {
            return Err(invalid(
                "repository output has no exact reviewed base input",
            ));
        }
        Ok(Self {
            assignment,
            output,
            inputs,
            brief: brief.into(),
        })
    }

    pub fn assignment(&self) -> u32 {
        self.assignment
    }

    pub fn output(&self) -> &RepositoryOutput {
        &self.output
    }

    pub fn inputs(&self) -> &[RepositoryInput] {
        &self.inputs
    }

    pub fn brief(&self) -> &str {
        &self.brief
    }

    /// Includes unknown repository versions, which must fail closed at decode.
    pub fn has_discriminator(bytes: &[u8]) -> bool {
        bytes.starts_with(&DISCRIMINATOR)
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write(&mut bytes)?;
        Ok(bytes)
    }

    pub fn from_bytes(mut bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > Self::MAX_ENCODED_BYTES {
            return Err(invalid("repository capsule exceeds its byte bound"));
        }
        let capsule = Self::read(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(invalid("repository capsule has trailing bytes"));
        }
        Ok(capsule)
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&DISCRIMINATOR)?;
        stream.write_all(&[VERSION])?;
        stream.write_all(&self.assignment.to_be_bytes())?;
        self.output.path.write(stream)?;
        stream.write_all(&self.output.revision.to_be_bytes())?;
        stream.write_all(&self.output.base_sha256)?;
        stream.write_all(&[self.inputs.len() as u8])?;
        for input in &self.inputs {
            input.path.write(stream)?;
            input.source.write(stream)?;
            stream.write_all(&input.sha256)?;
        }
        stream.write_all(&(self.brief.len() as u16).to_be_bytes())?;
        stream.write_all(self.brief.as_bytes())
    }

    /// Consume exactly one capsule and leave following protocol frames unread.
    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        if protocol::read::<4>(stream)? != DISCRIMINATOR
            || protocol::read::<1>(stream)? != [VERSION]
        {
            return Err(invalid("unsupported repository capsule encoding"));
        }
        let assignment = u32::from_be_bytes(protocol::read(stream)?);
        let output = RepositoryOutput::new(
            RepositoryPath::read(stream)?,
            u32::from_be_bytes(protocol::read(stream)?),
            protocol::read(stream)?,
        )?;
        let [count] = protocol::read(stream)?;
        let count = usize::from(count);
        if !(1..=MAX_BUNDLE_FILES).contains(&count) {
            return Err(invalid("repository capsule input count exceeds its bound"));
        }
        let mut inputs = Vec::with_capacity(count);
        for _ in 0..count {
            inputs.push(RepositoryInput::new(
                RepositoryPath::read(stream)?,
                NamedSourceRevision::read(stream)?,
                protocol::read(stream)?,
            ));
        }
        let length = usize::from(u16::from_be_bytes(protocol::read(stream)?));
        if !(1..=MAX_BRIEF_BYTES).contains(&length) {
            return Err(invalid("repository brief exceeds its byte bound"));
        }
        let mut brief = vec![0; length];
        stream.read_exact(&mut brief)?;
        Self::new(
            assignment,
            output,
            inputs,
            std::str::from_utf8(&brief).map_err(|_| invalid("invalid repository brief UTF-8"))?,
        )
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::{SourceFile, SourceRevision, TaskCapsule};

    const BASE: [u8; 32] = [1; 32];
    const CONTRACT: [u8; 32] = [2; 32];

    fn input(path: &str, name: &str, sha256: [u8; 32]) -> RepositoryInput {
        RepositoryInput::new(
            RepositoryPath::new(path).unwrap(),
            NamedSourceRevision::new(name, 3).unwrap(),
            sha256,
        )
    }

    fn output(path: &str, sha256: [u8; 32]) -> RepositoryOutput {
        RepositoryOutput::new(RepositoryPath::new(path).unwrap(), 4, sha256).unwrap()
    }

    fn fixture() -> RepositoryCapsule {
        RepositoryCapsule::new(
            12,
            output("src/rules.rs", BASE),
            vec![
                input("src/Contract.rs", "contract.rs", CONTRACT),
                input("src/rules.rs", "rules-base.rs", BASE),
            ],
            "Read the exact contract, then update the reviewed rules.",
        )
        .unwrap()
    }

    #[test]
    fn repository_path_preserves_exact_spelling_and_rejects_alias_components() {
        assert_eq!(
            RepositoryPath::new("src/Model_V1.2.rs").unwrap().as_str(),
            "src/Model_V1.2.rs"
        );
        for path in [
            "",
            "/src/main.rs",
            "src//main.rs",
            "src/main.rs/",
            "./main.rs",
            "src/../main.rs",
            "src/.git/config",
            "src/.draft",
            "src\\main.rs",
            "src/main\n.rs",
            "src/with space.rs",
            "src/café.rs",
        ] {
            assert!(RepositoryPath::new(path).is_err(), "accepted {path:?}");
        }
        assert!(RepositoryPath::new(&"a".repeat(MAX_COMPONENT_BYTES + 1)).is_err());
        let component = "x".repeat(MAX_COMPONENT_BYTES);
        let prefix = [&*component; 4].join("/");
        assert!(RepositoryPath::new(&format!("{prefix}/x")).is_err());
    }

    #[test]
    fn repository_capsule_requires_existing_exact_base_and_unique_inputs() {
        let base = input("src/rules.rs", "base.rs", BASE);
        let result = output("src/rules.rs", BASE);
        for inputs in [
            vec![],
            vec![input("src/another.rs", "other.rs", BASE)],
            vec![input("src/rules.rs", "base.rs", CONTRACT)],
            vec![input("src/Rules.rs", "base.rs", BASE)],
            vec![base.clone(), base.clone()],
            vec![input("src/Rules.rs", "other.rs", BASE), base.clone()],
            vec![base.clone(), input("src/rules.rs/child", "child.rs", BASE)],
            vec![input("src/aaa.rs", "base.rs", BASE), base.clone()],
            vec![base, input("src/aaa.rs", "other.rs", BASE)],
        ] {
            assert!(RepositoryCapsule::new(12, result.clone(), inputs, "Brief").is_err());
        }
        assert!(RepositoryOutput::new(result.path, 0, BASE).is_err());
    }

    #[test]
    fn repository_capsule_round_trip_is_versioned_and_separate_from_legacy() -> io::Result<()> {
        let capsule = fixture();
        let encoded = capsule.encode()?;
        assert!(encoded.len() <= RepositoryCapsule::MAX_ENCODED_BYTES);
        assert!(RepositoryCapsule::has_discriminator(&encoded));
        assert_eq!(&encoded[..5], &[0, 0, 0, 0, 1]);
        assert_eq!(RepositoryCapsule::from_bytes(&encoded)?, capsule);
        assert!(TaskCapsule::read(&mut encoded.as_slice()).is_err());

        let legacy = TaskCapsule::new(
            12,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "Legacy fixture",
        )?;
        let mut legacy_bytes = Vec::new();
        legacy.write(&mut legacy_bytes)?;
        assert!(!RepositoryCapsule::has_discriminator(&legacy_bytes));
        assert!(RepositoryCapsule::from_bytes(&legacy_bytes).is_err());

        let mut with_tail = encoded.clone();
        with_tail.extend_from_slice(b"next frame");
        let mut reader = with_tail.as_slice();
        assert_eq!(RepositoryCapsule::read(&mut reader)?, capsule);
        assert_eq!(reader, b"next frame");
        assert!(RepositoryCapsule::from_bytes(&with_tail).is_err());

        let mut unsupported = encoded;
        unsupported[4] = 2;
        assert!(RepositoryCapsule::has_discriminator(&unsupported));
        assert!(RepositoryCapsule::from_bytes(&unsupported).is_err());
        Ok(())
    }

    #[test]
    fn repository_capsule_refuses_truncation_and_overlong_fields() -> io::Result<()> {
        let capsule = fixture();
        let encoded = capsule.encode()?;
        for end in 0..encoded.len() {
            assert!(RepositoryCapsule::from_bytes(&encoded[..end]).is_err());
        }
        let mut bad_path_length = encoded.clone();
        bad_path_length[9..11].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(RepositoryCapsule::from_bytes(&bad_path_length).is_err());
        let count_offset = 11 + capsule.output.path.as_str().len() + 4 + 32;
        let mut bad_count = encoded;
        bad_count[count_offset] = u8::MAX;
        assert!(RepositoryCapsule::from_bytes(&bad_count).is_err());
        Ok(())
    }
}
