//! Bounded workspace-only material for a Hangar transition. There are no
//! records for runtime credentials, symlinks, directories or process state.
//! Opaque file bytes can still be confidential. Inputs come from a
//! broker-verified workspace, never a host path lookup.

use std::io::{self, Cursor, Read, Write};

use sha2::{Digest, Sha256};

use crate::{
    hangar_environment::{Hash, Requester, Scope},
    protocol,
    repository_capsule::RepositoryPath,
    source_bundle::{MAX_CHECKOUT_STAGED_BYTES, MAX_REPOSITORY_SOURCE_BYTES},
};

pub const MAX_CHECKPOINT_FILES: usize = 32;
pub const MAX_CHECKPOINT_NOTE_BYTES: usize = 4096;
pub const MAX_CHECKPOINT_BYTES: usize = MAX_CHECKOUT_STAGED_BYTES + 40 * 1024;
const FORMAT: &[u8; 8] = b"A51HCP1\0";

/// Already observed through an authenticated broker and checked against its
/// write authority. An empty byte body is a valid regular empty file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedFile {
    pub path: RepositoryPath,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    files: Vec<StagedFile>,
}

impl Workspace {
    pub fn capture(mut files: Vec<StagedFile>) -> io::Result<Self> {
        if files.len() > MAX_CHECKPOINT_FILES {
            return Err(invalid("too many staged checkpoint files"));
        }
        files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let mut total = 0;
        for (i, file) in files.iter().enumerate() {
            if file.bytes.len() > MAX_REPOSITORY_SOURCE_BYTES
                || files[..i]
                    .iter()
                    .any(|prior| prior.path.conflicts_with(&file.path))
            {
                return Err(invalid(
                    "checkpoint file is oversized or collides with another path",
                ));
            }
            total += file.bytes.len();
            if total > MAX_CHECKOUT_STAGED_BYTES {
                return Err(invalid("checkpoint workspace exceeds its byte bound"));
            }
        }
        Ok(Self { files })
    }

    pub fn files(&self) -> &[StagedFile] {
        &self.files
    }

    /// Canonically identify the contents while excluding the worker's note.
    /// Compare this with a fresh observation under the adapter's write lock.
    pub fn fingerprint(&self) -> Hash {
        let mut h = Sha256::new();
        h.update(b"AREA51 hangar workspace v1\0");
        h.update((self.files.len() as u16).to_be_bytes());
        for file in &self.files {
            let path = file.path.as_str().as_bytes();
            h.update((path.len() as u16).to_be_bytes());
            h.update(path);
            h.update((file.bytes.len() as u32).to_be_bytes());
            h.update(&file.bytes);
        }
        h.finalize().into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    workspace: Workspace,
    note: String,
    no_work: bool,
}

impl Checkpoint {
    pub fn stage(workspace: Workspace, note: &str, explicit_no_work: bool) -> io::Result<Self> {
        // Empty checkpoint is distinct from an explicit no-work handoff.
        if workspace.files().is_empty() != explicit_no_work
            || note.trim().is_empty()
            || note.len() > MAX_CHECKPOINT_NOTE_BYTES
            || note
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
        {
            return Err(invalid(
                "checkpoint needs staged files or explicit no-work and a bounded continuation note",
            ));
        }
        Ok(Self {
            workspace,
            note: note.into(),
            no_work: explicit_no_work,
        })
    }

    pub fn workspace(&self) -> &Workspace {
        &self.workspace
    }

    pub fn note(&self) -> &str {
        &self.note
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        out.write_all(FORMAT)?;
        out.write_all(&[u8::from(self.no_work)])?;
        out.write_all(&(self.note.len() as u16).to_be_bytes())?;
        out.write_all(self.note.as_bytes())?;
        out.write_all(&(self.workspace.files.len() as u16).to_be_bytes())?;
        for file in &self.workspace.files {
            file.path.write(&mut out)?;
            out.write_all(&(file.bytes.len() as u32).to_be_bytes())?;
            out.write_all(&file.bytes)?;
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(invalid("checkpoint exceeds its encoded byte bound"));
        }
        let mut input = Cursor::new(bytes);
        if &protocol::read::<8>(&mut input)? != FORMAT {
            return Err(invalid("invalid checkpoint wire format"));
        }
        let no_work = match protocol::read::<1>(&mut input)? {
            [0] => false,
            [1] => true,
            _ => return Err(invalid("invalid checkpoint flag")),
        };
        let note_len = u16::from_be_bytes(protocol::read(&mut input)?) as usize;
        if !(1..=MAX_CHECKPOINT_NOTE_BYTES).contains(&note_len) {
            return Err(invalid("invalid checkpoint note length"));
        }
        let mut note = vec![0; note_len];
        input.read_exact(&mut note)?;
        let note =
            std::str::from_utf8(&note).map_err(|_| invalid("checkpoint note is not UTF-8"))?;
        let count = u16::from_be_bytes(protocol::read(&mut input)?) as usize;
        if count > MAX_CHECKPOINT_FILES {
            return Err(invalid("invalid checkpoint file count"));
        }
        let mut files = Vec::with_capacity(count);
        let mut total = 0;
        for _ in 0..count {
            let path = RepositoryPath::read(&mut input)?;
            let len = u32::from_be_bytes(protocol::read(&mut input)?) as usize;
            if len > MAX_REPOSITORY_SOURCE_BYTES {
                return Err(invalid("invalid checkpoint file length"));
            }
            total += len;
            if total > MAX_CHECKOUT_STAGED_BYTES {
                return Err(invalid("checkpoint exceeds its total file byte bound"));
            }
            let mut body = vec![0; len];
            input.read_exact(&mut body)?;
            files.push(StagedFile { path, bytes: body });
        }
        let checkpoint = Self::stage(Workspace::capture(files)?, note, no_work)?;
        // Require canonical file order and reject appended/ambiguous data.
        if checkpoint.encode()?.as_slice() != bytes {
            return Err(invalid("non-canonical checkpoint encoding"));
        }
        Ok(checkpoint)
    }
}

pub fn seal(
    scope: Scope,
    request: [u8; 16],
    review: Hash,
    sequence: u32,
    checkpoint: &Checkpoint,
) -> io::Result<Hash> {
    let mut h = Sha256::new();
    h.update(b"AREA51 hangar cutover checkpoint v1\0");
    h.update(scope.director);
    h.update(scope.assignment.to_be_bytes());
    h.update(scope.execution.to_be_bytes());
    h.update([match scope.requester {
        Requester::Worker => 1,
        Requester::Director => 2,
    }]);
    h.update(request);
    h.update(review);
    h.update(sequence.to_be_bytes());
    h.update(checkpoint.encode()?);
    Ok(h.finalize().into())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, bytes: &[u8]) -> StagedFile {
        StagedFile {
            path: RepositoryPath::new(path).unwrap(),
            bytes: bytes.to_vec(),
        }
    }

    #[test]
    fn workspace_is_canonical_and_note_does_not_hide_later_mutation() -> io::Result<()> {
        let start = Workspace::capture(vec![file("b", b"second"), file("a", b"first")])?;
        let staged = Checkpoint::stage(start.clone(), "Continue here", false)?;
        let same = Workspace::capture(vec![file("a", b"first"), file("b", b"second")])?;
        assert_eq!(same.fingerprint(), start.fingerprint());
        let changed = Workspace::capture(vec![file("a", b"edited"), file("b", b"second")])?;
        assert_ne!(changed.fingerprint(), start.fingerprint());
        let mut encoded = staged.encode()?;
        assert_eq!(Checkpoint::decode(&encoded)?, staged);
        encoded.push(0);
        assert!(Checkpoint::decode(&encoded).is_err());
        Ok(())
    }

    #[test]
    fn checkpoint_denies_ambiguous_paths_and_accidental_empty_stage() -> io::Result<()> {
        for path in [
            "/absolute",
            "../escape",
            "src/.git/config",
            "src//alias",
            "src\\name",
        ] {
            assert!(RepositoryPath::new(path).is_err());
        }
        assert!(Workspace::capture(vec![file("LOG", b"a"), file("log", b"b")]).is_err());
        assert!(Workspace::capture(vec![file("src", b"a"), file("src/child", b"b")]).is_err());
        let empty = Workspace::capture(vec![])?;
        assert!(Checkpoint::stage(empty.clone(), "note", false).is_err());
        assert!(Checkpoint::stage(empty.clone(), "", true).is_err());
        let no_work = Checkpoint::stage(empty, "No files changed; restart at setup.", true)?;
        assert_eq!(Checkpoint::decode(&no_work.encode()?)?, no_work);
        let file_is_empty = Workspace::capture(vec![file("empty", b"")])?;
        assert!(Checkpoint::stage(file_is_empty.clone(), "note", true).is_err());
        assert!(Checkpoint::stage(file_is_empty, "note", false).is_ok());
        Ok(())
    }
}
