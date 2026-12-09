//! Fixed offline Debian installation inside an isolated guest.
//! Package ingress finishes and the root freezes before the caller can
//! admit any Assignment context. Nothing here acquires network resources.
use std::{
    ffi::{CStr, CString, OsStr},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, symlink},
        process::CommandExt,
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use area51::research_packages;

use super::oci_backing::mount_oci_base;

pub(super) const PROVISIONED_ROOT: &CStr = c"/dev/shm/area51-apt-root";
pub(super) const PROVISIONED_STAGE: &CStr = c"/dev/shm/area51-apt-root/tmp";
const BUILDER_ROOT: &CStr = c"/dev/shm/area51-package-copy";

fn guest_path(path: &'static CStr) -> &'static Path {
    Path::new(OsStr::from_bytes(path.to_bytes()))
}

/// A dedicated one-shot VM. The only attached block device is a private
/// copy, never the catalog backing that an Assignment can launch.
pub(super) fn build_package_base(broker: &mut (impl Read + Write)) -> io::Result<()> {
    let mut phase = 1;
    let result = (|| {
        let node = fs::symlink_metadata("/dev/vda")?;
        let disk = File::open("/dev/vda")?;
        let mut readonly = 1_i32;
        // SAFETY: BLKROGET writes one int to this live stack slot.
        if !node.file_type().is_block_device()
            || node.uid() != 0
            || node.mode() & 0o077 != 0
            || unsafe { libc::ioctl(disk.as_raw_fd(), 0x125e, &mut readonly) } != 0
            || readonly != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no exclusive writable package copy",
            ));
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(guest_path(BUILDER_ROOT))?;
        // SAFETY: mount only the fixed guest block node, raw ext4, with
        // setuid and devices disabled on the filesystem itself.
        if unsafe {
            libc::mount(
                c"/dev/vda".as_ptr(),
                BUILDER_ROOT.as_ptr(),
                c"ext4".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                c"noload".as_ptr().cast(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        phase = 2;
        install_offline(broker, BUILDER_ROOT, &mut phase, |phase| {
            *phase = 5;
            seal_package_copy()
        })
    })();
    if let Err(error) = result {
        return research_packages::reject(broker, phase, error.raw_os_error().unwrap_or_default());
    }
    Ok(())
}

fn seal_package_copy() -> io::Result<()> {
    let root = guest_path(BUILDER_ROOT);
    if !fs::symlink_metadata(root.join("dev"))?.is_dir() {
        return Err(io::Error::other(
            "package copy lost its private device directory",
        ));
    }
    for name in ["null", "zero", "urandom"] {
        let path = root.join("dev").join(name);
        let node = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: detach only the private fixed installer bind mounts.
        if unsafe { libc::umount2(node.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        fs::remove_file(path)?;
    }
    let tmp = root.join("tmp");
    if !fs::symlink_metadata(&tmp)?.is_dir() {
        return Err(io::Error::other(
            "package copy lost its private staging directory",
        ));
    }
    fs::remove_dir_all(tmp.join(".area51-apt-methods"))?;
    fs::remove_dir_all(tmp.join(".area51-debs"))?;
    fs::remove_file(tmp.join(".area51-apt.conf"))?;
    let mount = File::open(root)?;
    // SAFETY: syncfs acts on the open handle to the private output mount.
    if unsafe { libc::syncfs(mount.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    drop(mount);
    // Do not lazy-detach: open files or a live installer child may make
    // this fail. The host must reap the whole VM before hashing the copy.
    if unsafe { libc::umount2(BUILDER_ROOT.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The completion callback prepares private scratch, not packages or
/// task inputs. This returns before any reference can enter the guest.
pub(super) fn install_overlay(
    broker: &mut (impl Read + Write),
    phase: &mut u8,
    finalize: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    mount_oci_base()?;
    *phase = 2;
    mount_provisioned_root()?;
    install_offline(broker, PROVISIONED_ROOT, phase, |phase| {
        *phase = 5;
        freeze_provisioned_root()?;
        *phase = 6;
        finalize()
    })
}

/// Install the byte-exact set under a caller-selected fixed guest root.
/// The receipt is sent only after the supplied sealing step succeeds.
fn install_offline(
    broker: &mut (impl Read + Write),
    root: &'static CStr,
    phase: &mut u8,
    seal: impl FnOnce(&mut u8) -> io::Result<()>,
) -> io::Result<()> {
    let tmp = guest_path(root).join("tmp");
    if !fs::symlink_metadata(&tmp)?.is_dir() {
        return Err(io::Error::other(
            "offline installation needs a real guest /tmp directory",
        ));
    }
    let packages = tmp.join(".area51-debs");
    fs::DirBuilder::new().mode(0o755).create(&packages)?;
    research_packages::ready(broker)?;
    *phase = 3;
    research_packages::receive(
        broker,
        |index, data| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o444)
                .open(packages.join(format!("{index}.deb")))?;
            file.write_all(data)
        },
        |count| {
            *phase = 4;
            apt_install(root, count)?;
            seal(phase)
        },
    )
}

fn freeze_provisioned_root() -> io::Result<()> {
    // SAFETY: apt's direct process has exited and this only remounts the
    // fixed guest overlay. A read-only remount is not evidence of descendant
    // teardown. The shared provisioner must reap the VM before task staging.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            PROVISIONED_ROOT.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn mount_provisioned_root() -> io::Result<()> {
    const SCRATCH: &CStr = c"/dev/shm/area51-apt-upper";
    fs::DirBuilder::new()
        .mode(0o700)
        .create(guest_path(SCRATCH))?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(guest_path(PROVISIONED_ROOT))?;
    let overlay = CString::new(format!(
        "mode=0700,size={}m",
        area51::research_packages::INSTALL_OVERLAY_MIB
    ))?;
    // SAFETY: all mounts target fixed guest-only paths. Their capacity is
    // bounded; the immutable ext4 remains a read-only lower layer.
    if unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            SCRATCH.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            overlay.as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // Overlayfs presents the upper root's mode at /. The outer scratch
    // parent is private, but the chroot itself must be traversable by UID 1000.
    for (name, mode) in [("upper", 0o755), ("work", 0o700)] {
        fs::DirBuilder::new()
            .mode(mode)
            .create(guest_path(SCRATCH).join(name))?;
    }
    // SAFETY: the overlay lowerdir is the fixed verified mounted image.
    if unsafe {
        libc::mount(
            c"overlay".as_ptr(), PROVISIONED_ROOT.as_ptr(), c"overlay".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"lowerdir=/dev/shm/area51-oci-base,upperdir=/dev/shm/area51-apt-upper/upper,workdir=/dev/shm/area51-apt-upper/work,redirect_dir=nofollow,metacopy=off,index=off"
                .as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if !fs::symlink_metadata(guest_path(PROVISIONED_STAGE))?.is_dir() {
        return Err(io::Error::other(
            "provisioned Debian base requires a real /tmp directory",
        ));
    }
    Ok(())
}

fn apt_install(root: &'static CStr, count: usize) -> io::Result<()> {
    let stage = guest_path(root).join("tmp");
    let methods = stage.join(".area51-apt-methods");
    fs::DirBuilder::new().mode(0o755).create(&methods)?;
    for method in ["file", "copy", "store"] {
        symlink(
            format!("/usr/lib/apt/methods/{method}"),
            methods.join(method),
        )?;
    }
    let config = stage.join(".area51-apt.conf");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(config)?;
    file.write_all(
        br#"
Dir::Etc::Parts "-";
Dir::Etc::Main "-";
Dir::Etc::SourceList "/dev/null";
Dir::Etc::SourceParts "-";
Dir::Bin::Methods "/tmp/.area51-apt-methods";
APT::Install-Recommends "false";
Dpkg::Use-Pty "false";
"#,
    )?;
    drop(file);

    for dev in [c"null", c"zero", c"urandom"] {
        let parent = guest_path(root).join("dev");
        if !fs::symlink_metadata(&parent)?.is_dir() {
            return Err(io::Error::other(
                "provisioned Debian base requires a real /dev directory",
            ));
        }
        let target = parent.join(OsStr::from_bytes(dev.to_bytes()));
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .open(&target)?;
        let from = CString::new(format!("/dev/{}", dev.to_str().unwrap()))?;
        let to = CString::new(target.as_os_str().as_bytes())?;
        // SAFETY: only these fixed non-broker guest devices enter the chroot.
        if unsafe {
            libc::mount(
                from.as_ptr(),
                to.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let mut apt = Command::new("/usr/bin/apt-get");
    apt.env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("APT_CONFIG", "/tmp/.area51-apt.conf")
        .args([
            "--assume-yes",
            "--no-remove",
            "--no-install-recommends",
            "install",
        ])
        .args((0..count).map(|index| format!("/tmp/.area51-debs/{index}.deb")))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // SAFETY: only child changes root and capability ceiling. Preserve the
    // small permission set dpkg needs, not chroot, mount, ptrace or devices.
    unsafe {
        apt.pre_exec(move || {
            if libc::chroot(root.as_ptr()) != 0
                || libc::chdir(c"/".as_ptr()) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            for cap in 0..=40 {
                // CHOWN, DAC_OVERRIDE, FOWNER, FSETID, SETGID, SETUID.
                if !matches!(cap, 0 | 1 | 3 | 4 | 6 | 7)
                    && libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let until = Instant::now()
        + Duration::from_secs(u64::from(area51::research_packages::MAX_INSTALL_SECONDS));
    let mut child = apt.spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(-status.code().unwrap_or(1)))
            };
        }
        if Instant::now() >= until {
            let _ = child.kill();
            child.wait()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "offline APT deadline",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}
