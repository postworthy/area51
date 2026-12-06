//! Director-owned lease and readiness for a CLI-owned raw guest volume.
//! The Director never mounts or reads the authentication filesystem.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use crate::{Result, krun};

const TEMPLATE: &[u8] = include_bytes!("assets/claude-volume.ext2");

pub(crate) struct VolumeLease {
    directory: PathBuf,
    pub(crate) disk: File,
    recovery: PathBuf,
}

impl VolumeLease {
    pub(crate) fn open(state: &Path, org: &str, enroll: bool) -> Result<Self> {
        let (directory, disk_path, recovery) = paths(state, org)?;
        if enroll {
            match fs::DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => File::open(state)?.sync_all()?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        check_directory(&directory)?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        if enroll {
            options.create_new(true);
        }
        let mut disk = options.open(&disk_path)?;
        lock(&disk)?;
        if enroll {
            let dirty = create_marker(&recovery)?;
            dirty.sync_all()?;
            File::open(&directory)?.sync_all()?;
            disk.write_all(TEMPLATE)?;
            disk.sync_all()?;
        } else {
            krun::check_claude_disk(&disk)?;
            match create_marker(&recovery) {
                Ok(dirty) => dirty.sync_all()?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    return Err("the retained Claude profile has an unverified shutdown or login failure; forget it and enroll again".into());
                }
                Err(error) => return Err(error.into()),
            }
            File::open(&directory)?.sync_all()?;
        }
        krun::check_claude_disk(&disk)?;
        Ok(Self {
            directory,
            disk,
            recovery,
        })
    }

    pub(crate) fn finalize(&self) -> Result<()> {
        // Called only after a guest receipt and ordinary audited teardown.
        self.disk.sync_all()?;
        fs::remove_file(&self.recovery)?;
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}

pub(crate) fn forget(state: &Path, org: &str) -> Result<()> {
    let (directory, disk, recovery) = paths(state, org)?;
    check_directory(&directory)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&disk)?;
    lock(&file)?;
    let info = file.metadata()?;
    if !info.is_file() || info.nlink() != 1 || info.uid() != effective_uid() {
        return Err("refusing to remove an unexpected Claude profile file".into());
    }
    if let Err(error) = fs::remove_file(&recovery)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error.into());
    }
    fs::remove_file(disk)?;
    fs::remove_dir(directory)?;
    File::open(state)?.sync_all()?;
    Ok(())
}

fn paths(state: &Path, org: &str) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let uuid = uuid::Uuid::parse_str(org)?;
    if uuid.to_string() != org {
        return Err("Claude profile requires the canonical organization UUID".into());
    }
    let directory = state.join(format!("claude-profile-{uuid}"));
    Ok((
        directory.clone(),
        directory.join("profile.raw"),
        directory.join("recovery-required"),
    ))
}

fn check_directory(path: &Path) -> Result<()> {
    let info = path.symlink_metadata()?;
    if !info.is_dir() || info.uid() != effective_uid() || info.mode() & 0o7777 != 0o700 {
        return Err("Claude profile requires a nonsymlink owner-only directory".into());
    }
    Ok(())
}

fn effective_uid() -> u32 {
    // SAFETY: no arguments or side effects.
    unsafe { libc::geteuid() }
}

fn lock(disk: &File) -> Result<()> {
    // SAFETY: the supplied descriptor stays live for the entire operation.
    if unsafe { libc::flock(disk.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("another operation holds the Claude profile disk".into());
    }
    Ok(())
}

fn create_marker(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_excludes_concurrency_and_requires_verified_cleanup() -> Result<()> {
        let state = tempfile::tempdir()?;
        let org = "4618b16c-47b0-4928-a323-f06bdfb074f5";
        let lease = VolumeLease::open(state.path(), org, true)?;
        assert!(VolumeLease::open(state.path(), org, false).is_err());
        assert!(forget(state.path(), org).is_err());
        lease.finalize()?;
        drop(lease);
        let reuse = VolumeLease::open(state.path(), org, false)?;
        drop(reuse);
        assert!(VolumeLease::open(state.path(), org, false).is_err());
        forget(state.path(), org)?;
        assert!(VolumeLease::open(state.path(), org, false).is_err());
        Ok(())
    }
}
