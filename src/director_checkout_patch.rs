//! Inert review of an exact, single-file checkout replacement.

use std::io;

#[cfg(test)]
use area51::agent::MAX_ARTIFACT_BYTES;
use area51::repository_capsule::RepositoryOutput;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    director_checkout::{Checkout, escape_json_for_terminal},
    package_release::digest_hex,
};

const FORMAT: &str = "area51-repository-replacement-v1";

#[derive(Serialize)]
struct ReplacementReview<'a> {
    format: &'static str,
    path: &'a str,
    revision: u32,
    base_sha256: String,
    replacement_sha256: String,
    old_contents: &'a str,
    new_contents: &'a str,
}

/// Renders a full replacement for Director inspection. The caller supplies a
/// reviewed output grant and the digest of its completed artifact.
pub(crate) fn preview(
    checkout: &Checkout,
    output: &RepositoryOutput,
    replacement: &[u8],
    expected_replacement_sha256: &[u8; 32],
) -> io::Result<Vec<u8>> {
    if !(1..=output.max_bytes()).contains(&replacement.len()) {
        return Err(invalid("checkout replacement exceeds its byte limit"));
    }
    let new_contents = std::str::from_utf8(replacement)
        .ok()
        .filter(|text| !text.contains('\0'))
        .ok_or_else(|| invalid("checkout replacement must be UTF-8 text without NUL bytes"))?;
    let replacement_sha256: [u8; 32] = Sha256::digest(replacement).into();
    if &replacement_sha256 != expected_replacement_sha256 {
        return Err(invalid(
            "checkout replacement differs from the completed artifact digest",
        ));
    }

    let path = output.path().as_str();
    let base = checkout.read(path, area51::source_bundle::MAX_REPOSITORY_SOURCE_BYTES)?;
    let base_sha256: [u8; 32] = Sha256::digest(&base).into();
    if &base_sha256 != output.base_sha256() {
        return Err(invalid(
            "checkout base differs from the reviewed output digest",
        ));
    }
    if base == replacement {
        return Err(invalid(
            "checkout replacement is identical to the reviewed base",
        ));
    }
    let old_contents = std::str::from_utf8(&base).map_err(io::Error::other)?;
    let json = serde_json::to_string_pretty(&ReplacementReview {
        format: FORMAT,
        path,
        revision: output.revision(),
        base_sha256: digest_hex(&base_sha256),
        replacement_sha256: digest_hex(&replacement_sha256),
        old_contents,
        new_contents,
    })?;

    let mut record = escape_json_for_terminal(&json);
    record.push('\n');
    Ok(record.into_bytes())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use area51::repository_capsule::RepositoryPath;

    use super::*;

    #[test]
    fn checkout_replacement_preview_preserves_exact_text_in_a_deterministic_inert_record()
    -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        fs::create_dir(temp.path().join("src"))?;
        let file = temp.path().join("src/main.rs");
        let base = "// café\r\n// no final newline";
        let replacement = "// \u{202e} 🧩\x1b[2J\x7f\r\nfn main() {}\n";
        fs::write(&file, base)?;
        let checkout = Checkout::open(temp.path())?;
        let output = RepositoryOutput::new(
            RepositoryPath::new("src/main.rs")?,
            3,
            Sha256::digest(base).into(),
        )?;
        let digest = Sha256::digest(replacement).into();

        let rendered = preview(&checkout, &output, replacement.as_bytes(), &digest)?;
        assert_eq!(
            rendered,
            preview(&checkout, &output, replacement.as_bytes(), &digest)?
        );
        assert!(
            rendered
                .iter()
                .all(|byte| *byte == b'\n' || (b' '..=b'~').contains(byte))
        );
        assert!(rendered.ends_with(b"}\n"));
        let record: serde_json::Value = serde_json::from_slice(&rendered)?;
        assert_eq!(record["format"], FORMAT);
        assert_eq!(record["path"], "src/main.rs");
        assert_eq!(record["revision"], 3);
        assert_eq!(record["base_sha256"], digest_hex(output.base_sha256()));
        assert_eq!(record["replacement_sha256"], digest_hex(&digest));
        assert_eq!(record["old_contents"], base);
        assert_eq!(record["new_contents"], replacement);
        assert_eq!(fs::read(file)?, base.as_bytes());
        Ok(())
    }

    #[test]
    fn checkout_replacement_preview_rejects_unreviewed_bytes_and_linked_paths() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("source.txt");
        let base = b"before\n";
        fs::write(&file, base)?;
        let checkout = Checkout::open(temp.path())?;
        let output = RepositoryOutput::new(
            RepositoryPath::new("source.txt")?,
            1,
            Sha256::digest(base).into(),
        )?;
        let replacement = b"after";
        let digest = Sha256::digest(replacement).into();
        assert!(preview(&checkout, &output, replacement, &[0; 32]).is_err());
        let oversized = vec![b'a'; MAX_ARTIFACT_BYTES + 1];
        for invalid in [base.as_slice(), b"\xff", b"interior\0nul", &oversized] {
            assert!(preview(&checkout, &output, invalid, &Sha256::digest(invalid).into()).is_err());
        }
        fs::write(&file, b"changed")?;
        assert!(preview(&checkout, &output, replacement, &digest).is_err());
        let sibling = temp.path().join("sibling.txt");
        fs::rename(&file, &sibling)?;
        fs::write(&sibling, base)?;
        symlink(&sibling, &file)?;
        assert!(preview(&checkout, &output, replacement, &digest).is_err());
        assert_eq!(fs::read(sibling)?, base);
        Ok(())
    }
}
