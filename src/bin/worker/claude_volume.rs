//! The official Linux CLI's dedicated private profile, never a work filesystem.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{
        DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown,
    },
    path::Path,
};

const ROOT: &str = "/dev/shm/area51-claude-volume";
const DEVICE: &str = "/dev/vda";

pub(super) struct ProfileVolume {
    bound: bool,
    mounted: bool,
}
const BASELINE: &str = ".claude.json";
const LOGIN: &str = ".credentials.json";

impl ProfileVolume {
    pub(super) fn mount() -> io::Result<Self> {
        let device = fs::symlink_metadata(DEVICE)?;
        if !device.file_type().is_block_device() || device.uid() != 0 || device.mode() & 0o077 != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fs::DirBuilder::new().mode(0o700).create(ROOT)?;
        // SAFETY: fixed NUL-terminated guest device and private mount point.
        if unsafe {
            libc::mount(
                c"/dev/vda".as_ptr(),
                c"/dev/shm/area51-claude-volume".as_ptr(),
                c"ext4".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let volume = Self {
            bound: false,
            mounted: true,
        };
        let root = fs::symlink_metadata(ROOT)?;
        if !root.is_dir() || root.uid() != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fs::set_permissions(ROOT, fs::Permissions::from_mode(0o700))?;
        Ok(volume)
    }

    pub(super) fn bind_config(&mut self) -> io::Result<()> {
        let cli = Path::new(ROOT).join("official");
        let uid = super::claude_preflight::UID;
        match fs::DirBuilder::new().mode(0o700).create(&cli) {
            Ok(()) => {
                chown(&cli, Some(uid), Some(uid))?;
                fs::set_permissions(&cli, fs::Permissions::from_mode(0o700))?;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let metadata = cli.symlink_metadata()?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let home = super::claude_preflight::HOME;
        let config = area51::protocol::CLAUDE_FIXTURE_CONFIG;
        fs::DirBuilder::new().mode(0o700).create(home)?;
        chown(home, Some(uid), Some(uid))?;
        fs::DirBuilder::new().mode(0o700).create(config)?;
        // SAFETY: paths are fixed guest mounts. No host path or credential bytes are passed.
        if unsafe {
            libc::mount(
                c"/dev/shm/area51-claude-volume/official".as_ptr(),
                c"/dev/shm/area51-claude/config".as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.bound = true;
        Ok(())
    }

    pub(super) fn snapshot_baseline(&self) -> io::Result<Option<Vec<u8>>> {
        self.validate_login_file()?;
        let config = Path::new(area51::protocol::CLAUDE_FIXTURE_CONFIG);
        for entry in config.read_dir()? {
            let name = entry?.file_name();
            if name != LOGIN && name != BASELINE {
                return Err(io::Error::other(
                    "Claude profile contains unexpected retained state",
                ));
            }
        }
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(config.join(BASELINE))
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != super::claude_preflight::UID {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        (&mut file).take(128 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 128 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(bytes))
    }

    fn validate_login_file(&self) -> io::Result<()> {
        // Metadata only. AREA51 never opens or reads the official credential file.
        let info = Path::new(area51::protocol::CLAUDE_FIXTURE_CONFIG)
            .join(LOGIN)
            .symlink_metadata()?;
        if !info.is_file()
            || info.nlink() != 1
            || info.uid() != super::claude_preflight::UID
            || info.mode() & 0o7777 != 0o600
            || !(1..=64 * 1024).contains(&info.len())
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub(super) fn finish(mut self, restore: Option<Option<Vec<u8>>>) -> io::Result<()> {
        if self.bound {
            self.validate_login_file()?;
            let config = Path::new(area51::protocol::CLAUDE_FIXTURE_CONFIG);
            for entry in config.read_dir()? {
                let entry = entry?;
                let name = entry.file_name();
                if name == LOGIN || (name == BASELINE && restore.is_none()) {
                    continue;
                }
                if entry.file_type()?.is_dir() {
                    fs::remove_dir_all(entry.path())?;
                } else {
                    fs::remove_file(entry.path())?;
                }
            }
            if let Some(Some(bytes)) = restore {
                let path = config.join(BASELINE);
                let mut file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)?;
                file.write_all(&bytes)?;
                chown(
                    &path,
                    Some(super::claude_preflight::UID),
                    Some(super::claude_preflight::UID),
                )?;
                file.sync_all()?;
            }
            // In enrollment, accept only the task-free, bounded official baseline.
            self.snapshot_baseline()?;
            File::open(config)?.sync_all()?;
            // SAFETY: fixed mount created and tracked by this guard.
            if unsafe { libc::umount(c"/dev/shm/area51-claude/config".as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            self.bound = false;
        }
        File::open(ROOT)?.sync_all()?;
        // SAFETY: fixed mount created and tracked by this guard.
        if unsafe { libc::umount(c"/dev/shm/area51-claude-volume".as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.mounted = false;
        Ok(())
    }

    pub(super) fn probe(mut self, broker: &mut (impl Read + Write)) -> io::Result<()> {
        use area51::protocol as p;
        let [mode] = p::read::<1>(broker)?;
        let value = p::read::<32>(broker)?;
        let file = Path::new(ROOT).join("synthetic-account-volume-probe");
        const SCRATCH: &str = "/dev/shm/area51-volume-scratch-probe";
        if Path::new(SCRATCH).symlink_metadata().is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let baseline = b"{\"fixture\":\"task-free-account-baseline\"}";
        self.bind_config()?;
        let config = Path::new(p::CLAUDE_FIXTURE_CONFIG);
        let create = |name: &str, bytes: &[u8]| -> io::Result<()> {
            let path = config.join(name);
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(bytes)?;
            chown(
                &path,
                Some(super::claude_preflight::UID),
                Some(super::claude_preflight::UID),
            )
        };
        let restore = if mode == 1 {
            let mut fp = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(file)?;
            fp.write_all(&value)?;
            fp.sync_all()?;
            File::create_new(SCRATCH)?.write_all(b"never persistent")?;
            create(LOGIN, &value)?;
            create(BASELINE, baseline)?;
            create("fixture-obsolete-history", b"never persistent")?;
            None
        } else if matches!(mode, 2 | 3) {
            let mut fp = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(file)?;
            if fp.metadata()?.len() != value.len() as u64 || p::read::<32>(&mut fp)? != value {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let saved = self.snapshot_baseline()?;
            if saved.as_deref() != Some(baseline.as_slice())
                || fs::read(config.join(LOGIN))? != value
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if mode == 2 {
                fs::remove_file(config.join(BASELINE))?;
                create(BASELINE, b"synthetic workspace trust and conversation data")?;
                create("fixture-session-history", b"never persistent")?;
                File::create_new(SCRATCH)?.write_all(b"never persistent")?;
            }
            Some(saved)
        } else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        self.finish(restore)
    }
}

impl Drop for ProfileVolume {
    fn drop(&mut self) {
        // SAFETY: only fixed guest-private mount points are removed.
        unsafe {
            if self.bound {
                libc::umount(c"/dev/shm/area51-claude/config".as_ptr());
            }
            if self.mounted {
                libc::umount(c"/dev/shm/area51-claude-volume".as_ptr());
            }
        }
    }
}
