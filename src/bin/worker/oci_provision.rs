//! Offline OCI materialization in a disposable, task-free Hangar.

use area51::{
    oci_provision_wire::{self as wire, *},
    protocol,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, chown},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const WORK: &str = "/dev/shm/area51-oci-base/workspace";
const UID: u32 = 1001;

pub(super) fn materialize(broker: &mut (impl Read + Write)) -> io::Result<()> {
    let objects = wire::read_plan(broker)?;
    workspace()?;
    let layout = Path::new(WORK).join("layout");
    for dir in [
        layout.clone(),
        layout.join("blobs"),
        layout.join("blobs/sha256"),
    ] {
        fs::create_dir(&dir)?;
        chown(dir, Some(UID), Some(UID))?;
    }
    let mut expanded = 0u64;
    for object in objects {
        let relative = object.relative_path();
        let staged = layout.join(&relative);
        {
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&staged)?;
            wire::copy_verified(broker, &mut output, object.bytes, object.digest)?;
        }
        chown(&staged, Some(UID), Some(UID))?;
        if let Entry::Blob(Some(layer)) = object.entry {
            let sandbox_path = PathBuf::from("/workspace/layout").join(relative);
            expanded += verify_layer(layer, &staged, &sandbox_path, MAX_EXPANDED - expanded)?;
        }
    }
    run(
        builder("/usr/bin/umoci").env("GOMAXPROCS", "2").args([
            "unpack",
            "--rootless",
            "--image",
            "/workspace/layout:area51-selected",
            "/workspace/bundle",
        ]),
        "OCI unpacker",
    )?;
    let expected = wire::output_size(expanded);
    run(
        builder("/usr/sbin/mke2fs")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-O",
                "^has_journal",
                "-E",
                "root_owner=0:0,lazy_itable_init=0",
                "-d",
                "/workspace/bundle/rootfs",
                "/workspace/output.ext4",
            ])
            .arg(format!("{}M", expected / MIB)),
        "OCI filesystem builder",
    )?;
    let path = Path::new(WORK).join("output.ext4");
    let mut disk = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    let meta = disk.metadata()?;
    if !meta.is_file() || meta.len() != expected {
        return Err(io::Error::other(
            "guest did not produce the bounded OCI disk",
        ));
    }
    let (_, digest) = digest_reader(&mut disk, expected)?;
    use io::Seek as _;
    disk.rewind()?;
    broker.write_all(&[MATERIALIZED_OCI])?;
    broker.write_all(&expanded.to_be_bytes())?;
    broker.write_all(&expected.to_be_bytes())?;
    broker.write_all(&digest)?;
    wire::copy_verified(&mut disk, broker, expected, digest)
}

fn workspace() -> io::Result<()> {
    // SAFETY: only fixed mount points in the dedicated provisioning guest.
    // All input and output are anonymous guest RAM, not host mounts.
    unsafe {
        if libc::mount(
            c"tmpfs".as_ptr(),
            c"/dev/shm/area51-oci-base/workspace".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
            c"mode=0700,uid=1001,gid=1001,size=640m".as_ptr().cast(),
        ) != 0
            || libc::mount(
                c"proc".as_ptr(),
                c"/dev/shm/area51-oci-base/proc".as_ptr(),
                c"proc".as_ptr(),
                libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_RDONLY,
                std::ptr::null(),
            ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn builder(exe: &str) -> Command {
    let mut cmd = Command::new(exe);
    cmd.env_clear()
        .env("LC_ALL", "C")
        .env("HOME", "/workspace")
        .env("TMPDIR", "/workspace")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: child-only fixed privilege and root transition. No worker
    // state or credentials enter this dedicated provisioning VM.
    unsafe {
        cmd.pre_exec(|| {
            let limit = |resource, max| {
                libc::setrlimit(
                    resource,
                    &libc::rlimit {
                        rlim_cur: max,
                        rlim_max: max,
                    },
                )
            };
            if libc::chroot(super::oci_backing::OCI_ROOT.as_ptr()) != 0
                || libc::chdir(c"/workspace".as_ptr()) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(UID, UID, UID) != 0
                || libc::setresuid(UID, UID, UID) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                || limit(libc::RLIMIT_CORE, 0) != 0
                || limit(libc::RLIMIT_NPROC, 64) != 0
                || limit(libc::RLIMIT_CPU, 45) != 0
                || limit(libc::RLIMIT_FSIZE, MAX_DISK) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd
}

fn run(cmd: &mut Command, stage: &'static str) -> io::Result<()> {
    let status = cmd.status()?;
    if !status.success() {
        return Err(io::Error::other(format!("{stage} failed: {status}")));
    }
    Ok(())
}

fn verify_layer(layer: Layer, file: &Path, sandbox: &Path, remaining: u64) -> io::Result<u64> {
    let (program, expected) = match layer {
        Layer::Tar(expected) => {
            let (bytes, digest) = digest_reader(File::open(file)?, remaining)?;
            return verify_digest(expected, digest, bytes);
        }
        Layer::Gzip(expected) => ("/usr/bin/gzip", expected),
        Layer::Zstd(expected) => ("/usr/bin/zstd", expected),
    };
    let mut child = builder(program)
        .args(["-dc", "--"])
        .arg(sandbox)
        .stdout(Stdio::piped())
        .spawn()?;
    let output = digest_reader(
        child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing decoder stdout"))?,
        remaining,
    );
    if output.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let (bytes, digest) = output?;
    if !status.success() {
        return Err(io::Error::other("OCI decoder failed"));
    }
    verify_digest(expected, digest, bytes)
}

fn verify_digest(expected: Hash, actual: Hash, bytes: u64) -> io::Result<u64> {
    if expected != actual {
        return Err(io::Error::other(
            "decoded layer differs from its OCI config digest",
        ));
    }
    Ok(bytes)
}

fn digest_reader(input: impl Read, max: u64) -> io::Result<(u64, Hash)> {
    let mut hash = Sha256::new();
    let mut bounded = input.take(max + 1);
    let mut bytes = 0;
    let mut block = [0; 64 * 1024];
    loop {
        let count = bounded.read(&mut block)?;
        if count == 0 {
            break;
        }
        hash.update(&block[..count]);
        bytes += count as u64;
    }
    if bytes > max {
        return Err(io::Error::other(
            "OCI provisioning checksum input exceeds its bound",
        ));
    }
    Ok((bytes, hash.finalize().into()))
}
