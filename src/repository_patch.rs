//! Prepare an all-or-nothing edit against exact reviewed file revisions.
//! This module does not read a checkout, execute code, or publish artifacts.

use std::io;

use sha2::{Digest, Sha256};

use crate::{
    elastic_budget::ElasticBudget,
    repository_capsule::RepositoryPath,
    source_bundle::{MAX_CHECKOUT_STAGED_BYTES, MAX_REPOSITORY_SOURCE_BYTES},
};

pub const MAX_PATCH_PATHS: usize = 64;
pub const MAX_PATCH_HUNKS: usize = 256;
pub const MAX_PATCH_EDIT_BYTES: usize = 512 * 1024;

pub struct PatchBase<'a> {
    pub path: &'a RepositoryPath,
    pub revision: u32,
    pub digest: [u8; 32],
    pub bytes: &'a [u8],
}

pub struct FilePatch<'a> {
    pub path: &'a RepositoryPath,
    pub base_revision: u32,
    pub base_digest: [u8; 32],
    /// Byte offsets refer to the original base, not intermediate results.
    pub hunks: &'a [PatchHunk<'a>],
}

pub struct PatchHunk<'a> {
    pub offset: usize,
    pub expected: &'a str,
    pub replacement: &'a str,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PreparedPatch {
    pub files: Vec<PatchedFile>,
    pub edit_bytes: usize,
    pub allocated_edit_bytes: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PatchedFile {
    pub path: RepositoryPath,
    pub bytes: Vec<u8>,
}

pub fn prepare_atomic(
    bases: &[PatchBase<'_>],
    patches: &[FilePatch<'_>],
    initial_edit_bytes: usize,
    approved_edit_bytes: usize,
) -> io::Result<PreparedPatch> {
    let mut budget = ElasticBudget::new(
        initial_edit_bytes,
        approved_edit_bytes,
        MAX_PATCH_EDIT_BYTES,
    )?;
    if !(1..=MAX_PATCH_PATHS).contains(&patches.len())
        || !(1..=MAX_PATCH_PATHS).contains(&bases.len())
        || patches.len() > bases.len()
        || bases.iter().enumerate().any(|(i, base)| {
            bases[..i]
                .iter()
                .any(|prior| base.path.conflicts_with(prior.path))
        })
    {
        return Err(invalid("invalid or colliding repository patch paths"));
    }
    // Validate every selected base, hunk and aggregate before materializing
    // any candidate. There is intentionally no per-file commit callback.
    let mut plans = Vec::with_capacity(patches.len());
    let (mut hunks, mut edit_bytes, mut final_bytes) = (0usize, 0usize, 0usize);
    for (index, patch) in patches.iter().enumerate() {
        if patches[..index]
            .iter()
            .any(|prior| patch.path.conflicts_with(prior.path))
        {
            return Err(invalid("duplicate or colliding repository patch path"));
        }
        let base = bases
            .iter()
            .find(|base| base.path == patch.path)
            .ok_or_else(|| invalid("repository patch path is outside the write grant"))?;
        if patch.base_revision == 0
            || patch.base_revision != base.revision
            || patch.base_digest != base.digest
            || base.bytes.len() > MAX_REPOSITORY_SOURCE_BYTES
            || <[u8; 32]>::from(Sha256::digest(base.bytes)) != base.digest
            || base.bytes.contains(&0)
        {
            return Err(invalid(
                "repository patch base differs from its reviewed revision",
            ));
        }
        let text = std::str::from_utf8(base.bytes)
            .map_err(|_| invalid("repository patch base is not UTF-8"))?;
        hunks = hunks
            .checked_add(patch.hunks.len())
            .filter(|total| !patch.hunks.is_empty() && *total <= MAX_PATCH_HUNKS)
            .ok_or_else(|| invalid("repository patch hunk count exceeds its limit"))?;
        let mut previous = None;
        let mut size = text.len();
        for hunk in patch.hunks {
            let end = hunk
                .offset
                .checked_add(hunk.expected.len())
                .ok_or_else(|| invalid("repository patch range overflows"))?;
            if previous.is_some_and(|(offset, end)| hunk.offset <= offset || hunk.offset < end)
                || text.get(hunk.offset..end) != Some(hunk.expected)
                || hunk.expected == hunk.replacement
                || hunk.replacement.contains('\0')
            {
                return Err(invalid(
                    "repository patch hunk overlaps or does not match its exact base",
                ));
            }
            edit_bytes = edit_bytes
                .checked_add(hunk.expected.len())
                .and_then(|bytes| bytes.checked_add(hunk.replacement.len()))
                .ok_or_else(|| invalid("repository patch byte count overflows"))?;
            budget.reserve(edit_bytes)?;
            size = size
                .checked_sub(hunk.expected.len())
                .and_then(|remaining| remaining.checked_add(hunk.replacement.len()))
                .ok_or_else(|| invalid("repository patch final size overflows"))?;
            previous = Some((hunk.offset, end));
        }
        final_bytes = final_bytes
            .checked_add(size)
            .filter(|bytes| {
                *bytes <= MAX_CHECKOUT_STAGED_BYTES && size <= MAX_REPOSITORY_SOURCE_BYTES
            })
            .ok_or_else(|| {
                invalid("repository patch final bytes exceed the file or batch limit")
            })?;
        plans.push((patch, text.as_bytes(), size));
    }
    let mut files = Vec::with_capacity(plans.len());
    for (patch, base, size) in plans {
        let mut bytes = Vec::with_capacity(size);
        let mut offset = 0;
        for hunk in patch.hunks {
            bytes.extend_from_slice(&base[offset..hunk.offset]);
            bytes.extend_from_slice(hunk.replacement.as_bytes());
            offset = hunk.offset + hunk.expected.len();
        }
        bytes.extend_from_slice(&base[offset..]);
        files.push(PatchedFile {
            path: patch.path.clone(),
            bytes,
        });
    }
    Ok(PreparedPatch {
        files,
        edit_bytes,
        allocated_edit_bytes: budget.active(),
    })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepares_large_source_and_test_together_or_rejects_the_entire_batch() -> io::Result<()> {
        let source = RepositoryPath::new("src/parser.rs")?;
        let tests = RepositoryPath::new("tests/parser.rs")?;
        let mut payload = b"const MATCH: bool = false;\n//".to_vec();
        payload.resize(1024 * 1024, b'x');
        let test = b"fn test() {}";
        let bases = [
            PatchBase {
                path: &source,
                revision: 7,
                digest: Sha256::digest(&payload).into(),
                bytes: &payload,
            },
            PatchBase {
                path: &tests,
                revision: 8,
                digest: Sha256::digest(test).into(),
                bytes: test,
            },
        ];
        let source_hunks = [PatchHunk {
            offset: 20,
            expected: "false",
            replacement: "true",
        }];
        let test_hunks = [PatchHunk {
            offset: 11,
            expected: "",
            replacement: "assert!(super::MATCH);",
        }];
        let mut writes = [
            FilePatch {
                path: &source,
                base_revision: 7,
                base_digest: bases[0].digest,
                hunks: &source_hunks,
            },
            FilePatch {
                path: &tests,
                base_revision: 7,
                base_digest: bases[1].digest,
                hunks: &test_hunks,
            },
        ];
        assert!(prepare_atomic(&bases, &writes, 16, 128).is_err());
        writes[1].base_revision = 8;
        let output = prepare_atomic(&bases, &writes, 16, 128)?;
        assert!(
            output.files[0]
                .bytes
                .starts_with(b"const MATCH: bool = true;")
        );
        assert_eq!(output.files[1].bytes, b"fn test() {assert!(super::MATCH);}");
        assert!(output.edit_bytes < 64);
        assert!(output.allocated_edit_bytes > 16);
        assert!(prepare_atomic(&bases, &writes, 16, 16).is_err());
        let sibling = RepositoryPath::new("tests/private.rs")?;
        writes[1].path = &sibling;
        assert!(prepare_atomic(&bases, &writes, 128, 128).is_err());
        Ok(())
    }
}
