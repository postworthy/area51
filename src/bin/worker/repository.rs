//! Compile and test reviewed, bounded Rust sources inside a fresh Linux guest.
//!
//! A program controls its own exit status and output. The harness summary is
//! ordinary test evidence only. Independent acceptance needs a Director oracle.

use area51::{
    repository_assembly::RepositoryAssembly, repository_capsule::RepositoryPath,
    repository_oracle::OracleObservation,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const RUN_TIMEOUT: Duration = Duration::from_secs(30);

const TEST_UID: u32 = 1000;
const WORKSPACE: &str = "/workspace";
const INPUTS: &str = "/workspace/repository-input";
const OUTPUT: &str = "/workspace/repository-output";
const TEST_BINARY: &str = "/workspace/repository-output/repository-tests";
const MAX_DIAGNOSTIC_BYTES: usize = 3000;
const MAX_TEST_REPORT_BYTES: usize = 64 * 1024;

pub(super) fn run_reviewed_rust_tests(
    plan: &RepositoryAssembly,
    prepare_workspace: impl FnOnce() -> io::Result<&'static str>,
) -> io::Result<()> {
    if plan.oracle_case().is_some() {
        return Err(invalid("an Oracle plan cannot use the Rust test recipe"));
    }
    let deadline = Instant::now() + RUN_TIMEOUT;
    compile_repository(plan, prepare_workspace, deadline, true)?;
    let mut tests = guest_command(TEST_BINARY);
    tests.args(["--test-threads=1", "--format=terse"]);
    let report = "/workspace/repository-tests.log";
    run_phase(tests, "repository tests", report, deadline)?;
    let mut output = Vec::new();
    File::open(report)?
        .take((MAX_TEST_REPORT_BYTES + 1) as u64)
        .read_to_end(&mut output)?;
    if output.len() > MAX_TEST_REPORT_BYTES || !has_passing_tests(&output) {
        return Err(invalid(
            "repository test suite did not report any passing tests",
        ));
    }
    Ok(())
}

pub(super) fn run_reviewed_rust_oracle(
    plan: &RepositoryAssembly,
    prepare_workspace: impl FnOnce() -> io::Result<&'static str>,
) -> io::Result<OracleObservation> {
    let case = plan
        .oracle_case()
        .ok_or_else(|| invalid("missing reviewed Oracle case"))?;
    let deadline = Instant::now() + RUN_TIMEOUT;
    let executable = compile_repository(plan, prepare_workspace, deadline, false)?;
    super::repository_oracle::run_reviewed_oracle_case(&executable, case, deadline)
}

fn compile_repository(
    plan: &RepositoryAssembly,
    prepare_workspace: impl FnOnce() -> io::Result<&'static str>,
    deadline: Instant,
    test_harness: bool,
) -> io::Result<File> {
    // Only the guest worker can invoke this mount callback. The expanded
    // compiler VM also has an independent host-enforced teardown deadline.
    let triple = prepare_workspace()?;
    if !matches!(
        triple,
        "aarch64-unknown-linux-musl" | "x86_64-unknown-linux-musl"
    ) {
        return Err(invalid("repository test compiler target is unavailable"));
    }
    chown(WORKSPACE, Some(0), Some(0))?;
    set_mode(Path::new(WORKSPACE), 0o755)?;
    let inputs = Path::new(INPUTS);
    materialize_sources(inputs, plan.files())?;
    fs::create_dir(OUTPUT)?;
    chown(OUTPUT, Some(TEST_UID), Some(TEST_UID))?;
    set_mode(Path::new(OUTPUT), 0o700)?;

    let linker = format!("linker=/compiler/lib/rustlib/{triple}/bin/rust-lld");
    let mut compile = guest_command("/compiler/bin/rustc");
    compile.env("LD_LIBRARY_PATH", "/compiler/lib:/lib");
    compile.args([
        "--edition=2024",
        "--sysroot",
        "/workspace/sysroot",
        "--target",
        triple,
    ]);
    if test_harness {
        compile.arg("--test");
    } else {
        compile.args(["--crate-type=bin", "-C", "target-feature=+crt-static"]);
    }
    compile
        .args([
            "--crate-name",
            "area51_reviewed_repository",
            "-C",
            &linker,
            "-C",
            "linker-flavor=ld.lld",
            "-o",
            TEST_BINARY,
        ])
        .arg(inputs.join(plan.entry().as_str()));
    run_phase(
        compile,
        "rustc",
        "/workspace/repository-compiler.log",
        deadline,
    )?;

    let executable = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(TEST_BINARY)?;
    let binary = executable.metadata()?;
    if !binary.is_file()
        || binary.nlink() != 1
        || binary.uid() != TEST_UID
        || binary.mode() & 0o111 == 0
    {
        return Err(invalid(
            "repository compiler did not produce a plain test executable",
        ));
    }
    Ok(executable)
}

// The root and all parents are newly created on a private guest tmpfs before
// the unprivileged compiler can run. The validated lexical paths stay inside it.
fn materialize_sources(root: &Path, files: &[(RepositoryPath, Vec<u8>)]) -> io::Result<()> {
    fs::create_dir(root)?;
    set_mode(root, 0o755)?;
    for (relative, bytes) in files {
        let path = root.join(relative.as_str());
        let parent = path
            .parent()
            .ok_or_else(|| invalid("missing source directory"))?;
        fs::create_dir_all(parent)?;
        for directory in parent.ancestors().take_while(|path| path.starts_with(root)) {
            set_mode(directory, 0o755)?;
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .open(&path)?
            .write_all(bytes)?;
        set_mode(&path, 0o444)?;
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn guest_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(INPUTS)
        .env_clear()
        .uid(TEST_UID)
        .gid(TEST_UID)
        .process_group(0)
        .env("HOME", OUTPUT)
        .env("TMPDIR", OUTPUT)
        .stdin(Stdio::null());
    restrict_guest_exec(&mut command);
    command
}

fn restrict_guest_exec(command: &mut Command) {
    // SAFETY: the closure uses only async-signal-safe syscalls and reads errno
    // on failure. CLOEXEC keeps Rust's exec-error descriptor usable until exec
    // while ensuring the test can't inherit the worker's broker descriptor.
    unsafe {
        command.pre_exec(|| {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            let zero: libc::c_ulong = 0;
            let enabled: libc::c_ulong = 1;
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, enabled, zero, zero, zero) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn run_phase(mut command: Command, label: &str, report: &str, deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    let logs = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(report)?;
    let status = wait_for_child(
        command.stdout(logs.try_clone()?).stderr(logs).spawn()?,
        deadline,
    )?;
    if status.success() {
        return Ok(());
    }
    let mut diagnostic = Vec::new();
    File::open(report)?
        .take(MAX_DIAGNOSTIC_BYTES as u64)
        .read_to_end(&mut diagnostic)?;
    Err(io::Error::other(format!(
        "{label} {status}: {:?}",
        String::from_utf8_lossy(&diagnostic)
    )))
}

fn wait_for_child(mut child: Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        let error = match child.try_wait() {
            Ok(Some(status)) if Instant::now() < deadline => return Ok(status),
            Ok(Some(_)) => return Err(timed_out()),
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            Ok(None) => timed_out(),
            Err(error) => error,
        };
        // SAFETY: the unreaped child owns the process group created on spawn.
        // A negative PID selects that group; the child PID cannot be recycled
        // until wait reaps it. The host tears down the whole VM independently.
        unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
        let _ = child.kill();
        child.wait()?;
        return Err(error);
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "repository test deadline exceeded")
}

fn has_passing_tests(report: &[u8]) -> bool {
    std::str::from_utf8(report)
        .ok()
        .and_then(|text| text.lines().rev().find(|line| !line.is_empty()))
        .and_then(|summary| summary.strip_prefix("test result: ok. "))
        .and_then(|result| result.split_once(" passed; "))
        .and_then(|(count, _)| count.parse::<u32>().ok())
        .is_some_and(|count| count > 0)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_test_sources_are_read_only() -> io::Result<()> {
        let entry = RepositoryPath::new("src/main.rs")?;
        let peer = RepositoryPath::new("src/rules.rs")?;
        let files = [
            (entry.clone(), b"mod rules;".to_vec()),
            (peer.clone(), b"pub struct Rules;".to_vec()),
        ];
        let directory = tempfile::tempdir()?;
        let inputs = directory.path().join("input");
        materialize_sources(&inputs, &files)?;
        assert_eq!(fs::read(inputs.join(entry.as_str()))?, files[0].1);
        assert_eq!(fs::read(inputs.join(peer.as_str()))?, files[1].1);
        assert_eq!(
            fs::metadata(inputs.join(entry.as_str()))?.mode() & 0o777,
            0o444
        );
        assert!(materialize_sources(&inputs, &files).is_err());
        Ok(())
    }

    #[test]
    fn repository_test_report_requires_a_passing_harness_result() {
        assert!(has_passing_tests(
            b"running 1 test\n.\ntest result: ok. 1 passed; 0 failed; 0 ignored\n\n"
        ));
        assert!(!has_passing_tests(
            b"test result: ok. 0 passed; 0 failed; 0 ignored\n"
        ));
        assert!(!has_passing_tests(
            b"test result: FAILED. 1 passed; 1 failed; 0 ignored\n"
        ));
        assert!(!has_passing_tests(b"running 1 test\n"));
    }

    #[test]
    fn repository_test_deadline_reaps_the_child() -> io::Result<()> {
        let child = Command::new("/bin/sleep")
            .arg("10")
            .process_group(0)
            .spawn()?;
        assert_eq!(
            wait_for_child(child, Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        Ok(())
    }

    #[test]
    fn repository_test_exec_cannot_inherit_an_extra_descriptor() -> io::Result<()> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let file = tempfile::tempfile()?;
        // SAFETY: the source is an open, owned file. A successful fcntl
        // returns a separate descriptor with close-on-exec intentionally off.
        let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 64) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fcntl returned a fresh descriptor, uniquely owned here.
        let sentinel = unsafe { OwnedFd::from_raw_fd(raw) };
        let path = format!("/proc/self/fd/{}", sentinel.as_raw_fd());
        assert!(
            Command::new("/usr/bin/test")
                .args(["-e", &path])
                .status()?
                .success()
        );
        let mut command = Command::new("/usr/bin/test");
        restrict_guest_exec(&mut command);
        assert!(command.args(["!", "-e", &path]).status()?.success());
        Ok(())
    }
}
