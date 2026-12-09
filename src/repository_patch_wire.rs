//! Bounded encoding for the atomic repository patch broker. This module deals
//! with in-memory candidates only. A receipt is not verification or publication.
use std::io::{self, Read, Write};

use sha2::{Digest, Sha256};

use crate::{
    protocol,
    repository_capsule::{
        MAX_PATCH_INPUTS, RepositoryCapsule, RepositoryPatchGrant, RepositoryPath,
    },
    repository_patch::{
        FilePatch, MAX_PATCH_HUNKS, PatchBase, PatchHunk, PreparedPatch, prepare_atomic,
    },
};

struct OwnedHunk {
    offset: usize,
    expected: String,
    replacement: String,
}

struct OwnedPatch {
    path: RepositoryPath,
    revision: u32,
    digest: [u8; 32],
    hunks: Vec<OwnedHunk>,
}

pub(crate) fn prepare(
    capsule: &RepositoryCapsule,
    sources: &[impl AsRef<[u8]>],
    patches: &[FilePatch<'_>],
) -> io::Result<PreparedPatch> {
    let grant = capsule
        .patch_grant()
        .ok_or_else(|| invalid("missing atomic patch grant"))?;
    let bases = grant
        .writes()
        .iter()
        .map(|write| {
            let (index, _) = capsule
                .inputs()
                .iter()
                .enumerate()
                .find(|(_, input)| input.path() == write.path())
                .ok_or_else(|| invalid("atomic patch is missing its exact staged base"))?;
            let bytes = sources
                .get(index)
                .ok_or_else(|| invalid("atomic patch base was not staged"))?;
            Ok(PatchBase {
                path: write.path(),
                revision: write.base_revision(),
                digest: *write.base_sha256(),
                bytes: bytes.as_ref(),
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    prepare_atomic(
        &bases,
        patches,
        grant.initial_edit_bytes(),
        grant.max_edit_bytes(),
    )
}

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
pub(crate) fn write_offer(stream: &mut impl Write, patches: &[FilePatch<'_>]) -> io::Result<()> {
    stream
        .write_all(&[u8::try_from(patches.len()).map_err(|_| invalid("too many patch files"))?])?;
    for patch in patches {
        patch.path.write(stream)?;
        stream.write_all(&patch.base_revision.to_be_bytes())?;
        stream.write_all(&patch.base_digest)?;
        stream.write_all(
            &u16::try_from(patch.hunks.len())
                .map_err(|_| invalid("too many patch hunks"))?
                .to_be_bytes(),
        )?;
        for hunk in patch.hunks {
            put_usize(stream, hunk.offset)?;
            for data in [hunk.expected.as_bytes(), hunk.replacement.as_bytes()] {
                put_usize(stream, data.len())?;
                stream.write_all(data)?;
            }
        }
    }
    stream.flush()
}

pub(crate) fn receive_offer(
    stream: &mut impl Read,
    capsule: &RepositoryCapsule,
    sources: &[impl AsRef<[u8]>],
) -> io::Result<PreparedPatch> {
    let [count] = protocol::read(stream)?;
    let count = usize::from(count);
    let grant = capsule
        .patch_grant()
        .ok_or_else(|| invalid("missing atomic patch grant"))?;
    if !(1..=MAX_PATCH_INPUTS.min(grant.writes().len())).contains(&count) {
        return Err(invalid("atomic patch file count exceeds its grant"));
    }
    let mut bytes_left = grant.max_edit_bytes();
    let mut hunks_left = MAX_PATCH_HUNKS;
    let mut owned = Vec::with_capacity(count);
    for _ in 0..count {
        let path = RepositoryPath::read(stream)?;
        let revision = u32::from_be_bytes(protocol::read(stream)?);
        let digest = protocol::read(stream)?;
        if !grant.writes().iter().any(|write| {
            write.path() == &path
                && write.base_revision() == revision
                && write.base_sha256() == &digest
        }) {
            return Err(invalid(
                "atomic patch offer does not name an exact write grant",
            ));
        }
        let count = usize::from(u16::from_be_bytes(protocol::read(stream)?));
        if !(1..=hunks_left).contains(&count) {
            return Err(invalid("atomic patch hunk count exceeds its bound"));
        }
        hunks_left -= count;
        let mut hunks = Vec::with_capacity(count);
        for _ in 0..count {
            let offset = u32::from_be_bytes(protocol::read(stream)?) as usize;
            let expected = read_text(stream, &mut bytes_left)?;
            let replacement = read_text(stream, &mut bytes_left)?;
            hunks.push(OwnedHunk {
                offset,
                expected,
                replacement,
            });
        }
        owned.push(OwnedPatch {
            path,
            revision,
            digest,
            hunks,
        });
    }
    let hunks: Vec<Vec<_>> = owned
        .iter()
        .map(|patch| {
            patch
                .hunks
                .iter()
                .map(|hunk| PatchHunk {
                    offset: hunk.offset,
                    expected: &hunk.expected,
                    replacement: &hunk.replacement,
                })
                .collect()
        })
        .collect();
    let patches: Vec<_> = owned
        .iter()
        .zip(&hunks)
        .map(|(patch, hunks)| FilePatch {
            path: &patch.path,
            base_revision: patch.revision,
            base_digest: patch.digest,
            hunks,
        })
        .collect();
    prepare(capsule, sources, &patches)
}

fn put_usize(stream: &mut impl Write, value: usize) -> io::Result<()> {
    stream.write_all(
        &u32::try_from(value)
            .map_err(|_| invalid("atomic patch field overflows"))?
            .to_be_bytes(),
    )
}

fn read_text(stream: &mut impl Read, remaining: &mut usize) -> io::Result<String> {
    let length = u32::from_be_bytes(protocol::read(stream)?) as usize;
    if length > *remaining {
        return Err(invalid("atomic patch edit bytes exceed their grant"));
    }
    *remaining -= length;
    let mut raw = vec![0; length];
    stream.read_exact(&mut raw)?;
    String::from_utf8(raw).map_err(|_| invalid("atomic patch hunk is not UTF-8"))
}

/// Canonically encode all candidate digests, revisions and sizes. The trusted
/// broker independently prepares the same candidate before comparing this.
pub(crate) fn receipt(grant: &RepositoryPatchGrant, patch: &PreparedPatch) -> io::Result<Vec<u8>> {
    let mut out =
        vec![u8::try_from(patch.files.len()).map_err(|_| invalid("too many patch receipts"))?];
    put_usize(&mut out, patch.edit_bytes)?;
    put_usize(&mut out, patch.allocated_edit_bytes)?;
    for file in &patch.files {
        let write = grant
            .writes()
            .iter()
            .find(|write| write.path() == &file.path)
            .ok_or_else(|| invalid("receipt contains a file outside write grants"))?;
        file.path.write(&mut out)?;
        out.write_all(&write.output_revision().to_be_bytes())?;
        put_usize(&mut out, file.bytes.len())?;
        out.write_all(&Sha256::digest(&file.bytes))?;
    }
    Ok(out)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
