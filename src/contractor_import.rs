//! Optional synthetic Contractor payload, kept outside the signed installation.

use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

use crate::{Result, conformance, krun};

pub(crate) enum CodexSource {
    Packaged(PathBuf),
    Imported(File),
}

pub(crate) struct ClaudeSource {
    pub(crate) binary: File,
    pub(crate) loader: File,
}

fn cache_path(installation: &conformance::VerifiedNativeInstallation) -> Result<PathBuf> {
    installation.generation.require_current()?;
    Ok(installation
        .path
        .parent()
        .ok_or("installation has no private parent")?
        .join(format!(
            ".area51-codex-{}-{}-linux-musl",
            krun::CODEX_VERSION,
            std::env::consts::ARCH
        )))
}

fn open(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

pub(crate) fn installed(
    installation: &conformance::VerifiedNativeInstallation,
) -> Result<(CodexSource, [u8; 32])> {
    let path = cache_path(installation)?;
    let file = match open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err("No Codex Contractor payload. Run area51 contractor import <pinned Linux Codex executable>.".into());
        }
        Err(error) => return Err(error.into()),
    };
    krun::check_imported_codex_file(&file)?;
    let digest = hash_and_copy(&file, std::io::sink())?;
    installation.generation.require_current()?;
    Ok((CodexSource::Imported(file), digest))
}

pub(crate) fn import(source: &Path) -> Result<()> {
    let installation = conformance::installed_native()?;
    let destination = cache_path(&installation)?;
    // Resolve a user-supplied symlink (common for CLI installations). Only
    // the exact bytes of the pinned guest executable can be published.
    let input = open(&source.canonicalize()?)?;
    publish(&input, &destination, || {
        installation.generation.require_current()
    })?;
    println!(
        "Imported pinned Codex {} for {} Linux guests. No account was used.",
        krun::CODEX_VERSION,
        std::env::consts::ARCH
    );
    println!("Run area51 doctor --managed codex to check readiness.");
    Ok(())
}

const CLAUDE_FILES: [&str; 2] = ["claude", "musl-loader"];

fn claude_cache(installation: &conformance::VerifiedNativeInstallation) -> Result<PathBuf> {
    installation.generation.require_current()?;
    Ok(installation
        .path
        .parent()
        .ok_or("installation has no private parent")?
        .join(format!(
            ".area51-claude-{}-{}-linux-musl",
            area51::protocol::CLAUDE_PREFLIGHT_VERSION,
            std::env::consts::ARCH
        )))
}

pub(crate) fn import_claude(binary: &Path, loader: &Path) -> Result<()> {
    let installation = conformance::installed_native()?;
    let destination = claude_cache(&installation)?;
    let parent = destination.parent().ok_or("Claude cache has no parent")?;
    let stage = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    for ((input, name), pin) in [binary, loader]
        .into_iter()
        .zip(CLAUDE_FILES)
        .zip(krun::claude_preflight_pins())
    {
        let input = open(&input.canonicalize()?)?;
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(stage.path().join(name))?;
        verify_claude(&input, &mut output, pin)?;
        output.set_permissions(Permissions::from_mode(0o400))?;
        output.sync_all()?;
    }
    File::open(stage.path())?.sync_all()?;
    installation.generation.require_current()?;
    match fs::rename(stage.path(), &destination) {
        Ok(()) => File::open(parent)?.sync_all()?,
        Err(error) if matches!(error.raw_os_error(), Some(libc::EEXIST | libc::ENOTEMPTY)) => {
            // An identical intact import is already ready. Never replace one
            // part of a pair or allow silent fallback to a damaged import.
            installed_claude(&installation)?;
        }
        Err(error) => return Err(error.into()),
    }
    println!(
        "Imported pinned Claude Code {} and its Linux musl loader. No account was used.",
        area51::protocol::CLAUDE_PREFLIGHT_VERSION
    );
    println!("Run area51 doctor --managed claude and area51 contractor smoke claude.");
    Ok(())
}

pub(crate) fn installed_claude(
    installation: &conformance::VerifiedNativeInstallation,
) -> Result<ClaudeSource> {
    let path = claude_cache(installation)?;
    let stat = match fs::symlink_metadata(&path) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err("No Claude Contractor payload. Run area51 contractor import claude <pinned-linux-claude> <pinned-musl-loader>.".into());
        }
        Err(error) => return Err(error.into()),
    };
    // SAFETY: the call only queries the process identity.
    if !stat.is_dir() || stat.mode() & 0o7777 != 0o700 || stat.uid() != unsafe { libc::geteuid() } {
        return Err("Claude cache must be an owned private directory".into());
    }
    let binary = open(&path.join(CLAUDE_FILES[0]))?;
    let loader = open(&path.join(CLAUDE_FILES[1]))?;
    for (file, pin) in [&binary, &loader]
        .into_iter()
        .zip(krun::claude_preflight_pins())
    {
        krun::check_imported_payload_file(file, pin.0)?;
        verify_claude(file, std::io::sink(), pin)?;
    }
    installation.generation.require_current()?;
    Ok(ClaudeSource { binary, loader })
}

fn verify_claude(file: &File, output: impl Write, (size, hash): (u64, &str)) -> Result<()> {
    if file.metadata()?.len() != size
        || crate::package_release::digest_hex(&measure_and_copy(file, output, size)?) != hash
        || file.metadata()?.len() != size
    {
        return Err("Claude executable or loader differs from the pinned Linux musl release for this guest architecture".into());
    }
    Ok(())
}

fn hash_and_copy(file: &File, output: impl Write) -> Result<[u8; 32]> {
    let digest = measure_and_copy(file, output, krun::MAX_CODEX_BYTES)?;
    krun::require_pinned_codex(&digest)?;
    Ok(digest)
}

fn measure_and_copy(file: &File, mut output: impl Write, max_bytes: u64) -> Result<[u8; 32]> {
    use std::os::unix::fs::FileExt;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes {
        return Err("Contractor import requires a bounded regular file".into());
    }
    let mut buffer = [0; 64 * 1024];
    let mut offset = 0;
    let mut hash = Sha256::new();
    while offset < meta.len() {
        let size = (meta.len() - offset).min(buffer.len() as u64) as usize;
        file.read_exact_at(&mut buffer[..size], offset)?;
        hash.update(&buffer[..size]);
        output.write_all(&buffer[..size])?;
        offset += size as u64;
    }
    if file.metadata()?.len() != meta.len() {
        return Err("Contractor source size changed during verification".into());
    }
    Ok(hash.finalize().into())
}

fn publish(input: &File, path: &Path, check_generation: impl FnOnce() -> Result<()>) -> Result<()> {
    let parent = path.parent().ok_or("Codex cache has no parent")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    hash_and_copy(input, &mut staged)?;
    staged
        .as_file()
        .set_permissions(Permissions::from_mode(0o400))?;
    staged.as_file().sync_all()?;
    check_generation()?;
    match staged.persist_noclobber(path) {
        Ok(_) => {}
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let unchanged = open(path).ok().is_some_and(|file| {
                krun::check_imported_codex_file(&file).is_ok()
                    && hash_and_copy(&file, std::io::sink()).is_ok()
            });
            if unchanged {
                return Ok(());
            }
            error.file.persist(path)?;
        }
        Err(error) => return Err(error.into()),
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_pins_check_size_and_digest_independently() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("fixture");
        fs::write(&path, b"abc")?;
        let file = File::open(path)?;
        let expected = crate::package_release::digest_hex(&Sha256::digest(b"abc"));
        let mut staged = Vec::new();
        verify_claude(&file, &mut staged, (3, &expected))?;
        assert_eq!(staged, b"abc");
        assert!(verify_claude(&file, std::io::sink(), (4, &expected)).is_err());
        let wrong = crate::package_release::digest_hex(&Sha256::digest(b"def"));
        assert!(verify_claude(&file, std::io::sink(), (3, &wrong)).is_err());
        Ok(())
    }

    #[test]
    fn cached_descriptor_must_be_read_only_private_and_single_linked() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("cached");
        std::fs::write(&path, b"descriptor validation fixture")?;
        assert!(krun::check_imported_codex_file(&open(&path)?).is_err());
        std::fs::set_permissions(&path, Permissions::from_mode(0o400))?;
        let file = open(&path)?;
        krun::check_imported_codex_file(&file)?;
        assert!(krun::check_imported_codex_file(&File::open(&path)?).is_err());
        std::fs::hard_link(&path, dir.path().join("another-link"))?;
        assert!(krun::check_imported_codex_file(&file).is_err());
        Ok(())
    }

    #[test]
    fn wrong_binary_never_replaces_existing_payload_or_leaves_staging() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let old = dir.path().join("cached");
        let candidate = dir.path().join("candidate");
        std::fs::write(&old, b"previous file")?;
        std::fs::write(&candidate, b"not the pinned Codex")?;
        assert!(
            publish(&File::open(candidate)?, &old, || panic!(
                "invalid bytes passed"
            ))
            .is_err()
        );
        assert_eq!(std::fs::read(old)?, b"previous file");
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }
}
