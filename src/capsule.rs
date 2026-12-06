//! An immutable, validated assignment and its exact synthetic file grant.

use crate::protocol;
use std::{
    fmt,
    io::{self, Read, Write},
};

const MAX_BRIEF_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SourceFile {
    Clamp = 1,
    Invert = 2,
    Severity = 3,
}

impl SourceFile {
    pub fn from_filename(name: &str) -> Option<Self> {
        [Self::Clamp, Self::Invert, Self::Severity]
            .into_iter()
            .find(|file| file.filename() == name)
    }

    pub fn filename(self) -> &'static str {
        match self {
            Self::Clamp => "clamp.rs",
            Self::Invert => "invert.rs",
            Self::Severity => "severity.rs",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceRevision {
    pub file: SourceFile,
    pub revision: u32,
}

impl SourceRevision {
    pub fn write(self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&[self.file as u8])?;
        stream.write_all(&self.revision.to_be_bytes())
    }

    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        let file = match protocol::read::<1>(stream)? {
            [1] => SourceFile::Clamp,
            [2] => SourceFile::Invert,
            [3] => SourceFile::Severity,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let revision = u32::from_be_bytes(protocol::read(stream)?);
        Ok(Self { file, revision })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct TaskCapsule {
    assignment: u32,
    grant: SourceRevision,
    brief: Box<str>,
}

impl TaskCapsule {
    /// Assignment, file identifier, revision, brief length, and maximum brief.
    pub const MAX_ENCODED_BYTES: usize = 4 + 1 + 4 + 2 + MAX_BRIEF_BYTES;

    pub fn new(assignment: u32, grant: SourceRevision, brief: &str) -> io::Result<Self> {
        if assignment == 0
            || grant.revision == 0
            || brief.is_empty()
            || brief.len() > MAX_BRIEF_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid task capsule",
            ));
        }
        Ok(Self {
            assignment,
            grant,
            brief: brief.into(),
        })
    }

    pub fn grant(&self) -> SourceRevision {
        self.grant
    }

    pub fn assignment(&self) -> u32 {
        self.assignment
    }

    pub fn brief(&self) -> &str {
        &self.brief
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&self.assignment.to_be_bytes())?;
        self.grant.write(stream)?;
        stream.write_all(&(self.brief.len() as u16).to_be_bytes())?;
        stream.write_all(self.brief.as_bytes())
    }

    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        let assignment = u32::from_be_bytes(protocol::read(stream)?);
        let grant = SourceRevision::read(stream)?;
        let len = usize::from(u16::from_be_bytes(protocol::read(stream)?));
        if len > MAX_BRIEF_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut brief = vec![0; len];
        stream.read_exact(&mut brief)?;
        Self::new(
            assignment,
            grant,
            std::str::from_utf8(&brief).map_err(|_| io::ErrorKind::InvalidData)?,
        )
    }
}

impl fmt::Display for TaskCapsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Assignment {} | write {} at revision {} | synthetic provider\n  Model brief {:?}",
            self.assignment,
            self.grant.file.filename(),
            self.grant.revision,
            self.brief,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_round_trips_and_carries_only_the_selected_brief() {
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )
        .unwrap();
        let other = TaskCapsule::new(
            2,
            SourceRevision {
                file: SourceFile::Invert,
                revision: 5,
            },
            "other assignment contents",
        )
        .unwrap();
        let mut bytes = Vec::new();
        capsule.write(&mut bytes).unwrap();
        let decoded = TaskCapsule::read(&mut bytes.as_slice()).unwrap();
        assert_eq!(decoded, capsule);
        assert_ne!(decoded, other);
        assert!(
            !bytes
                .windows(other.brief().len())
                .any(|window| window == other.brief().as_bytes())
        );
    }
}
