//! Synthetic Director terminal. The child has no task, provider or transcript.

use area51::claude_assignment::ClaudeAssignment;
use area51::claude_callback::{self as callback, Redirect};
use area51::claude_live_smoke as coding;
use area51::claude_policy_diagnostic::{self as policy_diagnostic, ManagedSettings};
use area51::protocol::{
    self as p, CLAUDE_FIXTURE_CONFIG, CLAUDE_LOGIN_HELP_LIMIT, CLAUDE_LOGIN_TERMINAL_FINISH,
    CLAUDE_MANAGED_SETTINGS, CLAUDE_TERMINAL_INPUT, CLAUDE_TERMINAL_OUTPUT, CLAUDE_TERMINAL_POLICY,
    CONTRACTOR_FAILED, REPLY,
};
use std::{
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(5);
const STATUS_LIMIT: usize = 4096;
const PROMPT_LIMIT: usize = 4096;
const OFFLINE_PATH: &str = "/area51-offline/no-browser-path";
const OPENER_DIR: &str = "/login-probe";
const OPENER: &str = "/login-probe/xdg-open";
const OPENER_RECEIPT_DIR: &str = "/dev/shm/area51-login-opener";
const OPENER_RECEIPT: &str = "/dev/shm/area51-login-opener/receipt";
const OPENER_PROOF: u8 = 0x51;
const OPENER_SYNTHETIC_NONCE: u8 = 0x52;
const OPENER_ATTENDED_BROWSER: u8 = 0x53;
const OPENER_UNEXPECTED_ARGV0: u8 = 48;
const OPENER_UNEXPECTED_ARITY: u8 = 49;
const OPENER_BAD_QUERY: u8 = 50;
const OPENER_BAD_ORIGIN: u8 = 51;
const OPENER_BAD_PATH: u8 = 52;
const OPENER_NO_QUERY_DELIMITER: u8 = 53;
const OPENER_FRAGMENT_DELIMITER: u8 = 54;
const OPENER_TRAILING_SLASH: u8 = 55;
const OPENER_OAUTH_FAMILY: u8 = 56;
const OPENER_LOGIN_FAMILY: u8 = 57;
const OPENER_ROOT_PATH: u8 = 58;
const OPENER_ENCODED_SEPARATOR: u8 = 59;
const OPENER_LITERAL_SEPARATOR: u8 = 60;
const CLAUDE_AUTH_ORIGINS: [&[u8]; 2] = [b"https://claude.ai/", b"https://claude.com/"];
const CLAUDE_AUTH_PATH: &[u8] = b"oauth/authorize?";
pub(super) const TERMINAL_CHILD: &str = "--synthetic-claude-terminal";
const CLI_UID: u32 = super::claude_preflight::UID;
type FixtureResult = Result<(), (u8, io::Error)>;

enum Probe {
    Terminal,
    LoginHelp,
    LoginPrompt,
    LoginOpener,
    LoginTerminal,
}

fn at(stage: u8) -> impl FnOnce(io::Error) -> (u8, io::Error) {
    move |error| (stage, error)
}

pub(super) fn run(broker: &mut (impl Read + Write + AsRawFd)) -> io::Result<()> {
    run_operation(broker, Probe::Terminal)
}

pub(super) fn run_login_help(broker: &mut (impl Read + Write + AsRawFd)) -> io::Result<()> {
    run_operation(broker, Probe::LoginHelp)
}

pub(super) fn run_login_prompt(broker: &mut (impl Read + Write + AsRawFd)) -> io::Result<()> {
    run_operation(broker, Probe::LoginPrompt)
}

pub(super) fn run_login_opener(broker: &mut (impl Read + Write + AsRawFd)) -> io::Result<()> {
    run_operation(broker, Probe::LoginOpener)
}

pub(super) fn run_login_terminal(broker: &mut (impl Read + Write + AsRawFd)) -> io::Result<()> {
    run_operation(broker, Probe::LoginTerminal)
}

pub(super) fn direct_terminal_fixture(broker: &mut impl Write) -> Result<(), u8> {
    opener_image().map_err(|_| 1u8)?;
    read_settings().map_err(|_| 2u8)?;
    let deadline = Instant::now() + TIMEOUT;
    let mut port = open_operator_port(deadline)?;
    let mut link = DeadlineIo {
        inner: &mut port,
        deadline,
    };
    broker.write_all(&[REPLY, 1]).map_err(|_| 7u8)?;
    let mut input = [0; p::CLAUDE_DIRECT_TERMINAL_INPUT.len()];
    link.read_exact(&mut input).map_err(|_| 8u8)?;
    if input != p::CLAUDE_DIRECT_TERMINAL_INPUT {
        return Err(8);
    }
    link.write_all(p::CLAUDE_DIRECT_TERMINAL_OUTPUT)
        .map_err(|_| 9u8)
}

/// Task-free attended login. The terminal is never forwarded through the
/// process that handles the control channel or the host egress relay.
pub(super) fn attended_login(broker: &mut (impl Read + Write + AsRawFd)) -> io::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let deadline = Instant::now() + Duration::from_secs(p::CLAUDE_ATTENDED_SECONDS - 12);
    let fd = broker.as_raw_fd();
    let flags = set_nonblocking(fd)?;
    let mut broker = DeadlineIo {
        inner: broker,
        deadline,
    };
    let mut awaiting_result = false;
    let mut failure = 1u8;
    let result = (|| {
        verify_no_browser()?;
        let settings = read_settings_bytes()?;
        let policy: serde_json::Value = serde_json::from_slice(&settings)?;
        let org = policy["forceLoginOrgUUID"][0]
            .as_str()
            .ok_or(io::ErrorKind::InvalidData)?;
        if org == p::CLAUDE_TERMINAL_ORG
            || policy["forceLoginMethod"] != "claudeai"
            || policy["forceRemoteSettingsRefresh"] != true
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        p::write_bounded_bytes(&mut broker, &settings)?;
        p::expect(&mut broker, REPLY)?;
        awaiting_result = true;
        let browser_mode = match p::read::<1>(&mut broker)? {
            [mode @ 0..=7] => mode,
            [
                mode @ (p::CLAUDE_ATTENDED_RETAINED_ASSIGNMENT_MODE
                | p::CLAUDE_ATTENDED_RETAINED_CHECKSUM_MODE),
            ] => {
                let checksum = mode == p::CLAUDE_ATTENDED_RETAINED_CHECKSUM_MODE;
                failure = 13;
                if checksum {
                    super::oci_backing::mount_retained_oci_base()?;
                }
                let mut volume = super::claude_volume::ProfileVolume::mount()?;
                volume.bind_config()?;
                let baseline = volume.snapshot_baseline()?;
                return retained_assignment(
                    &mut broker,
                    deadline,
                    org,
                    volume,
                    baseline,
                    checksum,
                    &mut failure,
                );
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if browser_mode == 4 {
            failure = 13;
            let volume = super::claude_volume::ProfileVolume::mount()?;
            volume.probe(&mut broker)?;
            broker.write_all(&[REPLY])?;
            let _ = p::read::<1>(&mut broker);
            return Ok(());
        }
        let enroll = matches!(browser_mode, 5 | 7);
        let reuse = browser_mode == 6;
        failure = 13;
        let mut volume = (enroll || reuse)
            .then(super::claude_volume::ProfileVolume::mount)
            .transpose()?;
        if let Some(volume) = volume.as_mut() {
            volume.bind_config()?;
        } else {
            prepare_login_home()?;
        }
        let baseline = if reuse {
            Some(
                volume
                    .as_ref()
                    .ok_or(io::ErrorKind::InvalidData)?
                    .snapshot_baseline()?,
            )
        } else {
            None
        };
        failure = 1;
        let browser = matches!(browser_mode, 1 | 2 | 5);
        let opener = if browser {
            let image = opener_image().map_err(|(_, error)| error)?;
            Some((OpenerReceipt::new()?, image))
        } else {
            None
        };
        if browser_mode == 3 {
            verify_login_signed_out(deadline)?;
            let result = diagnose_managed_settings(&mut broker, deadline, false)?;
            verify_login_signed_out(deadline)?;
            broker.write_all(&[p::CLAUDE_ATTENDED_POLICY_RESULT, result as u8])?;
            let _ = p::read::<1>(&mut broker);
            return Ok(());
        }
        if !reuse {
            let mut operator = open_operator_port(deadline)
                .map_err(|_| io::Error::other("dedicated operator terminal not available"))?;
            let mut callback_port = open_private_port("area51-callback", deadline)
                .map_err(|_| io::Error::other("dedicated callback channel not available"))?;
            let listener = super::claude_proxy::login_fixture_proxy()?;
            let (mut master, slave) = open_pty()?;
            set_prompt_window(&slave)?;
            let mut command = super::claude_preflight::command();
            command
                .args(["auth", "login", "--claudeai"])
                .env("PATH", if browser { OPENER_DIR } else { OFFLINE_PATH })
                .env("TERM", "dumb")
                .env("NO_COLOR", "1")
                .env("HTTPS_PROXY", format!("http://{}", listener.local_addr()?));
            if browser {
                command
                    .env("BROWSER", OPENER)
                    .env("AREA51_ATTENDED_CLAUDE_BROWSER", "1");
            }
            let mut child = spawn_on_pty(command, slave)?;
            failure = 2;
            let redirect = if let Some((receipt, image)) = opener {
                failure = 8;
                match attended_browser_handoff(
                    receipt,
                    image,
                    &mut master,
                    &mut operator,
                    &mut broker,
                ) {
                    Ok(redirect) => redirect,
                    Err(error) => {
                        let _ = stop_prompt_session(&mut child, deadline);
                        return Err(error);
                    }
                }
            } else {
                None
            };
            if browser_mode == 2 {
                // No egress in a synthetic callback probe. Keep the helper alive
                // for the host's audited stop even if the CLI rejects the request
                // and exits immediately.
                let active = || Instant::now() < deadline;
                let port = redirect.ok_or(io::ErrorKind::InvalidData)?;
                forward_callback(&mut callback_port, port, &active)?;
                let _ = p::read::<1>(&mut broker);
                return Ok(());
            }
            failure = 2;
            let shutdown = AtomicBool::new(false);
            let terminal_closed = AtomicBool::new(false);
            let result = thread::scope(|scope| -> io::Result<()> {
                let callback_shutdown = &shutdown;
                let callback = redirect.map(|port| {
                    scope.spawn(move || {
                        let active = || {
                            !callback_shutdown.load(Ordering::Acquire) && Instant::now() < deadline
                        };
                        forward_callback(&mut callback_port, port, &active)
                    })
                });
                let terminal = scope.spawn(|| {
                    let output = pump_operator(&mut operator, &mut master, || {
                        !shutdown.load(Ordering::Acquire) && Instant::now() < deadline
                    });
                    terminal_closed.store(true, Ordering::Release);
                    output
                });
                let relayed = (|| {
                    let mut count = 0;
                    let mut bytes = 0;
                    while child.try_wait()?.is_none() {
                        if Instant::now() >= deadline {
                            failure = 3;
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                        if terminal_closed.load(Ordering::Acquire) {
                            if child.try_wait()?.is_some() {
                                break;
                            }
                            failure = 4;
                            return Err(io::Error::other("operator terminal disconnected"));
                        }
                        match listener.accept() {
                            Ok((client, peer))
                                if peer.ip().is_loopback()
                                    && count < p::CLAUDE_ATTENDED_LOGIN_CONNECTIONS =>
                            {
                                count += 1;
                                failure = 5;
                                super::claude_proxy::attended_connection(
                                    client,
                                    &mut broker,
                                    deadline,
                                    &mut bytes,
                                    &terminal_closed,
                                    |_| Ok(()),
                                )?;
                                failure = 2;
                            }
                            Ok(_) => {
                                failure = 9;
                                return Err(io::ErrorKind::PermissionDenied.into());
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(50));
                            }
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                            Err(error) => {
                                failure = 10;
                                return Err(error);
                            }
                        }
                    }
                    if count == 0 || !child.wait()?.success() {
                        failure = 6;
                        return Err(io::Error::other("Claude did not complete its native login"));
                    }
                    Ok(())
                })();
                shutdown.store(true, Ordering::Release);
                let _ = terminal.join();
                if let Some(callback) = callback {
                    let _ = callback.join();
                }
                relayed
            });
            if result.is_err() {
                let _ = stop_prompt_session(&mut child, deadline);
            }
            result?;
        }
        failure = 7;
        verify_reviewed_work_org(deadline, org)?;
        if enroll {
            failure = 13;
            volume
                .take()
                .ok_or(io::ErrorKind::InvalidData)?
                .finish(None)?;
        }
        broker.write_all(&[p::CLAUDE_ATTENDED_DONE])?;
        // The login-only path stops here. A separately reviewed diagnostic
        // may run in this guest, with no Assignment or reusable export.
        if let Ok([p::CLAUDE_ATTENDED_DIAGNOSE_POLICY]) = p::read::<1>(&mut broker) {
            failure = 11;
            let result = diagnose_managed_settings(&mut broker, deadline, true)?;
            broker.write_all(&[p::CLAUDE_ATTENDED_POLICY_RESULT, result as u8])?;
            if let Ok([p::CLAUDE_ATTENDED_RUN_CODING]) = p::read::<1>(&mut broker) {
                failure = 12;
                if result != ManagedSettings::NotConfigured {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let artifact = live_coding_smoke(&mut broker, deadline)?;
                if reuse {
                    failure = 13;
                    volume
                        .take()
                        .ok_or(io::ErrorKind::InvalidData)?
                        .finish(baseline)?;
                }
                broker.write_all(&[p::CLAUDE_ATTENDED_CODING_RESULT])?;
                p::write_bounded_bytes(&mut broker, &artifact)?;
                let _ = p::read::<1>(&mut broker);
            }
        }
        Ok(())
    })();
    if result.is_err() && awaiting_result {
        // Only fixed diagnostics cross the control channel. Do not include
        // CLI output, URLs, browser codes or the account status payload.
        broker.deadline = Instant::now() + Duration::from_millis(100);
        let _ = broker.write_all(&[p::CLAUDE_ATTENDED_FAILED, failure]);
    }
    // SAFETY: the borrowed, live descriptor is still exclusive to this branch.
    let restored = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    result?;
    if restored == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn verify_reviewed_work_org(deadline: Instant, org: &str) -> io::Result<()> {
    let (status, state) = checked_login_status(deadline)?;
    if !status.success()
        || state["loggedIn"] != true
        || state["authMethod"] != "claude.ai"
        || state["orgId"] != org
    {
        return Err(io::Error::other(
            "Claude guest did not report the reviewed organization",
        ));
    }
    Ok(())
}

fn retained_assignment(
    broker: &mut (impl Read + Write),
    deadline: Instant,
    org: &str,
    volume: super::claude_volume::ProfileVolume,
    baseline: Option<Vec<u8>>,
    checksum: bool,
    failure: &mut u8,
) -> io::Result<()> {
    let result = (|| -> io::Result<Vec<u8>> {
        *failure = 7;
        verify_reviewed_work_org(deadline, org)?;
        broker.write_all(&[p::CLAUDE_ATTENDED_DONE])?;
        *failure = 11;
        p::expect(broker, p::CLAUDE_ATTENDED_DIAGNOSE_POLICY)?;
        let settings = diagnose_managed_settings(broker, deadline, true)?;
        broker.write_all(&[p::CLAUDE_ATTENDED_POLICY_RESULT, settings as u8])?;
        // Preserve the existing managed-settings admission decision. A denied
        // policy result must clean up without waiting for an assignment frame.
        if settings != ManagedSettings::NotConfigured {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        *failure = 12;
        p::expect(broker, p::CLAUDE_ATTENDED_RUN_ASSIGNMENT)?;
        let request = p::read_bounded_bytes(broker)?;
        let assignment = ClaudeAssignment::decode(&request)?;
        run_exact_assignment(broker, deadline, &assignment, checksum)
    })();

    // Do this even when policy, decoding or model output was rejected. No
    // success or clean denial receipt can escape before a verified unmount.
    let operation_failure = *failure;
    *failure = 13;
    volume.finish(Some(baseline))?;
    *failure = operation_failure;
    send_clean_assignment_result(broker, result, operation_failure)?;
    // Leave the managed worker alive for host-confirmed teardown. An I/O
    // disconnect here cannot invalidate an already verified profile cleanup.
    let _ = p::read::<1>(broker);
    Ok(())
}

// Call only after the private volume has been cleaned and unmounted.
fn send_clean_assignment_result(
    broker: &mut impl Write,
    result: io::Result<Vec<u8>>,
    operation_failure: u8,
) -> io::Result<()> {
    broker.write_all(&[p::CLAUDE_ATTENDED_PROFILE_CLEANED])?;
    match result {
        Ok(result) => {
            broker.write_all(&[p::CLAUDE_ATTENDED_ASSIGNMENT_RESULT])?;
            p::write_bounded_bytes(broker, &result)
        }
        Err(_) => broker.write_all(&[p::CLAUDE_ATTENDED_FAILED, operation_failure]),
    }
}

fn run_exact_assignment(
    broker: &mut (impl Read + Write),
    login_deadline: Instant,
    assignment: &ClaudeAssignment,
    checksum: bool,
) -> io::Result<Vec<u8>> {
    use super::claude_read_scope::environment;
    let seconds = if checksum {
        p::CLAUDE_ATTENDED_CHECKSUM_SECONDS
    } else {
        40
    };
    let deadline = login_deadline.min(Instant::now() + Duration::from_secs(seconds));
    let prompt = if checksum {
        assignment.retained_checksum_prompt()?
    } else {
        assignment.prompt()
    };
    let scratch = AssignmentScratch::stage(assignment.filename(), assignment.source().as_bytes())?;
    broker.write_all(&[p::CLAUDE_ATTENDED_ASSIGNMENT_ACK])?;
    broker.write_all(&assignment.digest())?;
    let mut command = super::claude_preflight::command();
    command
        .current_dir(AssignmentScratch::DIRECTORY)
        .env("ENABLE_CLAUDEAI_MCP_SERVERS", "false")
        .args(["--max-budget-usd", coding::BUDGET_USD]);
    let (status, connections, output) = if checksum {
        let probe = area51::contractor_tool_result::ProbeKind::from_brief(assignment.brief());
        environment::with_retained_tool(command, deadline, probe, |mut command, mut mailbox| {
            command.arg(&prompt);
            capture_reviewed_cli_with_tool(command, broker, deadline, true, 4096, |wire| {
                mailbox.poll(|request| {
                    super::contractor::environment::activate_case(wire, request, probe)
                })
            })
        })?
    } else {
        command.args(coding::CODING_FLAGS).arg(&prompt);
        capture_reviewed_cli(command, broker, deadline, true, 4096)?
    };
    drop(scratch);
    if !status.success() || connections == 0 {
        return Err(io::Error::other(
            "Claude Code did not complete the reviewed assignment",
        ));
    }
    assignment.encode_result(&output)
}

struct AssignmentScratch {
    path: PathBuf,
}

impl AssignmentScratch {
    const DIRECTORY: &str = "/dev/shm/area51-claude-retained-assignment";

    fn stage(filename: &'static str, source: &[u8]) -> io::Result<Self> {
        if Path::new(filename).file_name() != Some(std::ffi::OsStr::new(filename)) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        DirBuilder::new().mode(0o700).create(Self::DIRECTORY)?;
        let scratch = Self {
            path: Path::new(Self::DIRECTORY).join(filename),
        };
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&scratch.path)?;
        output.write_all(source)?;
        output.set_permissions(Permissions::from_mode(0o444))?;
        drop(output);
        fs::set_permissions(Self::DIRECTORY, Permissions::from_mode(0o555))?;
        check_directory(Path::new(Self::DIRECTORY))?;
        let input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&scratch.path)?;
        let metadata = input.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o7777 != 0o444
            || metadata.nlink() != 1
            || metadata.len() != source.len() as u64
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut staged = Vec::new();
        input
            .take((source.len() + 1) as u64)
            .read_to_end(&mut staged)?;
        if staged != source {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(scratch)
    }
}

impl Drop for AssignmentScratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(Self::DIRECTORY);
    }
}

fn diagnose_managed_settings(
    broker: &mut (impl Read + Write),
    login_deadline: Instant,
    live: bool,
) -> io::Result<ManagedSettings> {
    let deadline = login_deadline.min(Instant::now() + Duration::from_secs(25));
    let cache_path = Path::new(CLAUDE_FIXTURE_CONFIG).join("remote-settings.json");
    let cache_was_absent = matches!(
        cache_path.symlink_metadata(),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    );
    let mut command = super::claude_preflight::command();
    command.arg("doctor");
    let (status, connections, output) =
        capture_reviewed_cli(command, broker, deadline, live, 32 * 1024)?;
    if !status.success() {
        return Err(io::Error::other("Claude doctor failed"));
    }
    let result = policy_diagnostic::classify(&output);
    let new_cache = cache_was_absent
        && cache_path.symlink_metadata().is_ok_and(|info| {
            info.is_file()
                && info.uid() == CLI_UID
                && info.nlink() == 1
                && (1..=128 * 1024).contains(&info.len())
        });
    Ok(
        if result == ManagedSettings::Loaded && new_cache && connections > 0 {
            ManagedSettings::LoadedWithNewCache
        } else {
            result
        },
    )
}

fn live_coding_smoke(
    broker: &mut (impl Read + Write),
    login_deadline: Instant,
) -> io::Result<Vec<u8>> {
    let deadline = login_deadline.min(Instant::now() + Duration::from_secs(40));
    let directory = "/dev/shm/area51-claude-synthetic-coding";
    DirBuilder::new().mode(0o755).create(directory)?;
    let path = Path::new(directory).join("score.rs");
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o444)
        .open(&path)?
        .write_all(coding::SOURCE.as_bytes())?;
    let source = fs::read_to_string(&path)?;
    if source != coding::SOURCE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let prompt = format!(
        "AREA51 synthetic coding smoke. {}\n\nscore.rs:\n{source}",
        coding::INSTRUCTION
    );
    let mut command = super::claude_preflight::command();
    command
        .current_dir(directory)
        .env("ENABLE_CLAUDEAI_MCP_SERVERS", "false")
        .args(coding::CODING_FLAGS)
        .args(["--max-budget-usd", coding::BUDGET_USD, &prompt]);
    let (status, connections, output) =
        capture_reviewed_cli(command, broker, deadline, true, 4096)?;
    if !status.success() || connections == 0 {
        return Err(io::Error::other(
            "Claude Code did not complete the reviewed coding turn",
        ));
    }
    coding::validate_artifact(&output)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::Error::other("coding output did not match the exact synthetic artifact"))
}

fn capture_reviewed_cli<B: Read + Write>(
    command: Command,
    broker: &mut B,
    deadline: Instant,
    live: bool,
    output_limit: usize,
) -> io::Result<(ExitStatus, usize, Vec<u8>)> {
    capture_reviewed_cli_with_tool(command, broker, deadline, live, output_limit, |_| Ok(()))
}

fn capture_reviewed_cli_with_tool<B: Read + Write>(
    mut command: Command,
    broker: &mut B,
    deadline: Instant,
    live: bool,
    output_limit: usize,
    mut poll_tool: impl FnMut(&mut B) -> io::Result<()>,
) -> io::Result<(ExitStatus, usize, Vec<u8>)> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let proxy = live
        .then(super::claude_proxy::login_fixture_proxy)
        .transpose()?;
    command
        .env("PATH", OFFLINE_PATH)
        .env("TERM", "dumb")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped());
    if let Some(proxy) = &proxy {
        command.env("HTTPS_PROXY", format!("http://{}", proxy.local_addr()?));
    }
    isolate_child(&mut command, false);
    let mut child = command.spawn()?;
    let finished = AtomicBool::new(false);
    let result = (|| -> io::Result<_> {
        let mut output = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        set_nonblocking(output.as_raw_fd())?;
        thread::scope(|scope| -> io::Result<_> {
            let capture = scope.spawn(|| {
                let result = collect_output(
                    &mut DeadlineIo {
                        inner: &mut output,
                        deadline,
                    },
                    output_limit,
                    false,
                );
                finished.store(true, Ordering::Release);
                result
            });
            let transport = (|| -> io::Result<_> {
                let mut connections = 0;
                let mut bytes = 0;
                while child.try_wait()?.is_none() {
                    if Instant::now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    poll_tool(broker)?;
                    if let Some(proxy) = &proxy {
                        match proxy.accept() {
                            Ok((socket, peer))
                                if peer.ip().is_loopback()
                                    && connections < p::CLAUDE_ATTENDED_POLICY_CONNECTIONS =>
                            {
                                connections += 1;
                                super::claude_proxy::attended_connection(
                                    socket,
                                    broker,
                                    deadline,
                                    &mut bytes,
                                    &finished,
                                    &mut poll_tool,
                                )?;
                            }
                            Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                                ) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Ok((child.wait()?, connections))
            })();
            if transport.is_err() {
                let _ = child.kill();
            }
            let output = capture
                .join()
                .map_err(|_| io::Error::other("policy diagnostic stopped"))??;
            transport.map(|(status, connections)| (status, connections, output))
        })
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn forward_callback(
    channel: &mut File,
    port: u16,
    active: &(impl Fn() -> bool + Sync),
) -> io::Result<()> {
    let mut begin = [0; 1];
    if callback::retry(active, || channel.read(&mut begin))? != 1 || begin != [REPLY] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let cli = [
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
    ]
    .into_iter()
    .find_map(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(250)).ok());
    let ready = if cli.is_some() {
        REPLY
    } else {
        p::CLAUDE_ATTENDED_FAILED
    };
    if callback::retry(active, || channel.write(&[ready]))? != 1 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    callback::relay(
        &cli.ok_or(io::ErrorKind::ConnectionRefused)?,
        &*channel,
        &*channel,
        active,
    )
}

fn attended_browser_handoff(
    receipt: OpenerReceipt,
    image: (u64, u64),
    master: &mut File,
    operator: &mut File,
    broker: &mut (impl Read + Write),
) -> io::Result<Option<u16>> {
    let mut prefix = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut peer = receipt
        .accept_verified(master, image, deadline, Some(&mut prefix))
        .ok();
    let candidate = peer.as_mut().and_then(|stream| {
        let mut guarded = DeadlineIo {
            inner: stream,
            deadline,
        };
        p::expect(&mut guarded, OPENER_ATTENDED_BROWSER).ok()?;
        guarded.write_all(&[OPENER_ATTENDED_BROWSER]).ok()?;
        let candidate = p::read_bounded_bytes(&mut guarded).ok()?;
        opener_browser_candidate(&candidate).then_some(candidate)
    });
    // The URL is transient and comes from the pinned helper, not the
    // terminal stream. Early CLI output goes only to the operator port.
    p::write_bounded_bytes(broker, candidate.as_deref().unwrap_or_default())?;
    let opened = p::read::<1>(broker)? == [REPLY] && candidate.is_some();
    if let Some(peer) = &mut peer {
        let mut link = DeadlineIo {
            inner: peer,
            deadline: Instant::now() + Duration::from_secs(1),
        };
        let _ = link.write_all(&[if opened { REPLY } else { 0 }]);
    }
    let mut port = DeadlineIo {
        inner: operator,
        deadline: Instant::now() + Duration::from_secs(2),
    };
    if let Err(error) = port.write_all(&prefix)
        && (!opened || error.kind() != io::ErrorKind::TimedOut)
    {
        return Err(error);
    }
    if !opened {
        port.write_all(b"\r\nBrowser did not open automatically. Use the Claude sign-in link in this terminal.\r\n")?;
    }
    Ok(if opened {
        candidate.as_deref().and_then(|bytes| {
            match callback::redirect(std::str::from_utf8(bytes).ok()?) {
                Some(Redirect::Loopback(port)) => Some(port),
                _ => None,
            }
        })
    } else {
        None
    })
}

fn pump_operator(operator: &mut File, cli: &mut File, active: impl Fn() -> bool) -> io::Result<()> {
    fn hop(
        source: &mut File,
        destination: &mut File,
        active: &impl Fn() -> bool,
    ) -> io::Result<bool> {
        let mut bytes = [0; 1024];
        let mut pending = match source.read(&mut bytes) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => &bytes[..count],
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        while !pending.is_empty() && active() {
            match destination.write(pending) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => pending = &pending[count..],
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }
    while active() {
        let input = hop(operator, cli, &active)?;
        let output = hop(cli, operator, &active)?;
        if !input && !output {
            thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(())
}

fn open_operator_port(deadline: Instant) -> Result<File, u8> {
    open_private_port("area51-operator", deadline)
}

fn open_private_port(name: &str, deadline: Instant) -> Result<File, u8> {
    let path = loop {
        if let Some(port) = super::guest::named_virtio_port(name).map_err(|_| 3u8)? {
            break port;
        }
        if Instant::now() >= deadline {
            return Err(4);
        }
        thread::sleep(Duration::from_millis(5));
    };
    let metadata = fs::symlink_metadata(&path).map_err(|_| 5u8)?;
    if !metadata.file_type().is_char_device() || metadata.uid() != 0 {
        return Err(5);
    }
    fs::set_permissions(&path, Permissions::from_mode(0o600)).map_err(|_| 6u8)?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| 6u8)
}

pub(super) fn run_login_relay_fixture(
    broker: &mut (impl Read + Write + AsRawFd),
    joined_terminal: bool,
) -> io::Result<()> {
    use super::claude_proxy;
    let deadline = Instant::now() + Duration::from_secs(16);
    let fd = broker.as_raw_fd();
    let flags = set_nonblocking(fd)?;
    let mut link = DeadlineIo {
        inner: broker,
        deadline,
    };
    let result = (|| -> FixtureResult {
        review_login_launch(&mut link)?;
        verify_no_browser().map_err(at(17))?;
        let opener = opener_image()?;
        let receipt = OpenerReceipt::new().map_err(at(41))?;
        claude_proxy::install_fixture_ca(&mut link).map_err(at(70))?;
        let listener = claude_proxy::login_fixture_proxy().map_err(at(70))?;
        let (mut master, slave) = open_pty().map_err(at(3))?;
        set_prompt_window(&slave).map_err(at(3))?;
        let mut operator = joined_terminal
            .then(|| open_operator_port(deadline))
            .transpose()
            .map_err(|_| (74, io::Error::other("dedicated login port unavailable")))?;
        let mut command = super::claude_preflight::command();
        command
            .args(["auth", "login", "--claudeai"])
            .env("PATH", OPENER_DIR)
            .env("BROWSER", OPENER)
            .env("AREA51_SYNTHETIC_CLAUDE_NONCE", "1")
            .env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .env(
                "HTTPS_PROXY",
                format!("http://{}", listener.local_addr().map_err(at(70))?),
            )
            .env("NODE_EXTRA_CA_CERTS", claude_proxy::login_fixture_ca());
        let mut child = spawn_on_pty(command, slave).map_err(at(4))?;
        let exchanged = (|| -> FixtureResult {
            let mut prefix = Vec::new();
            let state = receipt.synthetic_nonce(
                &mut master,
                opener,
                Instant::now() + Duration::from_secs(5),
                &mut prefix,
            )?;
            let mut tty = DeadlineIo {
                inner: &mut master,
                deadline: Instant::now() + Duration::from_secs(5),
            };
            // The CLI can print its prompt before or after starting the opener.
            observe_manual_prompt(&mut io::Cursor::new(prefix).chain(&mut tty))?;
            link.write_all(&[REPLY]).map_err(at(10))?;
            let input = if let Some(port) = &mut operator {
                let mut port = DeadlineIo {
                    inner: port,
                    deadline,
                };
                port.write_all(p::CLAUDE_JOINED_LOGIN_READY)
                    .map_err(at(74))?;
                let mut bytes = [0; p::CLAUDE_LOGIN_RELAY_CODE.len() + 1];
                port.read_exact(&mut bytes).map_err(at(74))?;
                joined_fixture_code(&bytes).map_err(at(74))?
            } else {
                p::CLAUDE_LOGIN_RELAY_CODE
            };
            write!(tty, "{input}#{state}\r").map_err(at(72))?;
            claude_proxy::relay_login_fixture(&listener, &mut link, deadline).map_err(at(73))
        })();
        let stopped = stop_prompt_session(&mut child, deadline).map_err(at(16));
        drop(master);
        exchanged?;
        stopped?;
        verify_login_signed_out(deadline).map_err(at(13))?;
        if let Some(port) = &mut operator {
            DeadlineIo {
                inner: port,
                deadline,
            }
            .write_all(p::CLAUDE_JOINED_LOGIN_DONE)
            .map_err(at(74))?;
        }
        link.write_all(&[REPLY, 0]).map_err(at(10))
    })();
    if let Err((stage, _)) = &result {
        link.deadline = Instant::now() + Duration::from_millis(100);
        let _ = link.write_all(&[CONTRACTOR_FAILED, *stage]);
    }
    // SAFETY: the exclusively borrowed broker still owns this descriptor.
    let restored = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    result.map_err(|(_, error)| error)?;
    if restored == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn joined_fixture_code(bytes: &[u8]) -> io::Result<&'static str> {
    let code = bytes
        .strip_suffix(b"\n")
        .ok_or(io::ErrorKind::InvalidData)?;
    if code != p::CLAUDE_LOGIN_RELAY_CODE.as_bytes() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(p::CLAUDE_LOGIN_RELAY_CODE)
}

// This is only used with a fake code and a host loopback refusal. The CLI's
// generated nonce stays in the guest, never in a log or terminal receipt.
fn fixture_oauth_state(url: &[u8]) -> Option<&str> {
    if url.len() > PROMPT_LIMIT
        || !CLAUDE_AUTH_ORIGINS
            .iter()
            .any(|origin| url.starts_with(origin))
    {
        return None;
    }
    let (_, query) = std::str::from_utf8(url).ok()?.split_once('?')?;
    let mut entries = query
        .split('&')
        .filter_map(|entry| entry.strip_prefix("state="));
    let value = entries.next()?;
    (entries.next().is_none() && valid_fixture_nonce(value)).then_some(value)
}

fn valid_fixture_nonce(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn run_operation(broker: &mut (impl Read + Write + AsRawFd), probe: Probe) -> io::Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    let fd = broker.as_raw_fd();
    let flags = set_nonblocking(fd)?;
    let mut broker = DeadlineIo {
        inner: broker,
        deadline,
    };
    let result = match probe {
        Probe::Terminal => run_fixture(&mut broker, deadline),
        Probe::LoginHelp => login_help(&mut broker, deadline),
        Probe::LoginPrompt => login_prompt(&mut broker, deadline, false),
        Probe::LoginOpener => login_opener(&mut broker, deadline),
        Probe::LoginTerminal => login_prompt(&mut broker, deadline, true),
    };
    let retry = if let Err((stage, _)) = &result {
        // A short independent bound leaves time to report an expired fixture.
        broker.deadline = Instant::now() + Duration::from_millis(100);
        broker.write_all(&[CONTRACTOR_FAILED, *stage]).is_ok()
            && matches!(
                probe,
                Probe::LoginHelp | Probe::LoginPrompt | Probe::LoginOpener | Probe::LoginTerminal
            )
            && *stage == 2
    } else {
        false
    };
    // SAFETY: the broker is still live and exclusively borrowed.
    let restored = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    if !retry {
        result.map_err(|(_, error)| error)?;
    }
    if restored == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn set_nonblocking(fd: RawFd) -> io::Result<libc::c_int> {
    // SAFETY: callers supply a live broker or owned pipe descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
}

fn run_fixture(broker: &mut (impl Read + Write), deadline: Instant) -> FixtureResult {
    let staged = read_reviewed_settings(broker)?;
    let (mut master, slave) = open_pty().map_err(at(3))?;
    let mut child = spawn_child(slave).map_err(at(4))?;
    let result = exchange(broker, &staged, &mut master, &mut child, deadline);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn read_reviewed_settings(broker: &mut impl Read) -> Result<Vec<u8>, (u8, io::Error)> {
    let settings = p::read_bounded_bytes(broker).map_err(at(1))?;
    expect_policy(&settings).map_err(at(2))?;
    read_settings().map_err(at(2))
}

fn review_login_launch(broker: &mut (impl Read + Write)) -> FixtureResult {
    let staged = read_reviewed_settings(broker)?;
    broker.write_all(&[REPLY]).map_err(at(5))?;
    p::write_bounded_bytes(broker, &staged).map_err(at(5))?;
    p::expect(broker, REPLY).map_err(at(6))?;
    prepare_login_home().map_err(at(11))
}

fn login_help(broker: &mut (impl Read + Write), deadline: Instant) -> FixtureResult {
    review_login_launch(broker)?;

    let (mut master, slave) = open_pty().map_err(at(3))?;
    let mut command = super::claude_preflight::command();
    command.args(["auth", "login", "--help"]);
    let mut child = spawn_on_pty(command, slave).map_err(at(4))?;
    let help = bounded_pty_output(&mut master, deadline);
    let (help, status) = finish_child(&mut child, help, deadline).map_err(at(8))?;
    if !status.success() {
        return Err((9, io::Error::other("pinned Claude Code login help failed")));
    }
    let help = validate_login_help(&help).map_err(at(12))?;
    verify_login_signed_out(deadline).map_err(at(13))?;

    broker.write_all(&[REPLY]).map_err(at(10))?;
    p::write_bounded_bytes(broker, help).map_err(at(10))?;
    broker.write_all(&[REPLY, 0]).map_err(at(10))
}

fn login_prompt(
    broker: &mut DeadlineIo<'_, impl Read + Write + AsRawFd>,
    deadline: Instant,
    director_wait: bool,
) -> FixtureResult {
    review_login_launch(broker)?;
    verify_no_browser().map_err(at(17))?;
    let (mut master, slave) = open_pty().map_err(at(3))?;
    set_prompt_window(&slave).map_err(at(3))?;
    let mut command = super::claude_preflight::command();
    command
        .args(["auth", "login", "--claudeai"])
        .env("PATH", OFFLINE_PATH)
        .env("TERM", "dumb")
        .env("NO_COLOR", "1");
    let mut child = spawn_on_pty(command, slave).map_err(at(4))?;
    // Never write to this PTY. Reserve the Director's synthetic local input
    // window and still leave time for termination and the signed-out check.
    let prompt_deadline = deadline
        - if director_wait {
            Duration::from_millis(2800)
        } else {
            Duration::from_secs(1)
        };
    let observed = observe_manual_prompt(&mut DeadlineIo {
        inner: &mut master,
        deadline: prompt_deadline,
    })
    .and_then(|()| {
        if director_wait {
            broker.write_all(&[REPLY]).map_err(at(10))?;
            wait_terminal_finish(
                broker.inner,
                &mut master,
                deadline - Duration::from_millis(600),
            )?;
        }
        Ok(())
    });
    let stopped_in_flight = stop_prompt_session(&mut child, deadline).map_err(at(16))?;
    drop(master);
    observed?;
    if !stopped_in_flight {
        return Err((
            16,
            io::Error::other("login prompt child was not killed in flight"),
        ));
    }
    verify_login_signed_out(deadline).map_err(at(13))?;
    // Send only the fixed receipt. The prompt never leaves the guest.
    broker.write_all(&[REPLY, 0]).map_err(at(10))
}

fn wait_terminal_finish(
    broker: &mut impl Read,
    master: &mut impl Read,
    deadline: Instant,
) -> FixtureResult {
    const DISCARD_LIMIT: usize = 64 * 1024;
    let mut discarded = 0;
    let mut buffer = [0u8; 512];
    let mut command = [0u8];
    // Both live descriptors are already nonblocking. Interleave draining the
    // PTY with the one-byte acknowledgement; no operator bytes go to the PTY.
    while Instant::now() < deadline {
        match broker.read(&mut command) {
            Ok(1) if command == [CLAUDE_LOGIN_TERMINAL_FINISH] => return Ok(()),
            Ok(_) => {
                return Err((
                    62,
                    io::Error::other(
                        "Director terminal proof aborted or received an invalid finish",
                    ),
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err((62, error)),
        }
        match master.read(&mut buffer) {
            Ok(0) => {
                return Err((
                    63,
                    io::Error::other("offline Claude terminal closed before Director finish"),
                ));
            }
            Ok(length) => {
                discarded += length;
                if discarded > DISCARD_LIMIT {
                    return Err((
                        63,
                        io::Error::other("offline Claude terminal exceeded discard limit"),
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err((63, error)),
        }
    }
    Err((
        62,
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Director terminal finish deadline expired",
        ),
    ))
}

fn login_opener(broker: &mut (impl Read + Write), deadline: Instant) -> FixtureResult {
    review_login_launch(broker)?;
    verify_no_browser().map_err(at(17))?;
    let expected = opener_image()?;
    let receipt = OpenerReceipt::new().map_err(at(41))?;
    let (mut master, slave) = open_pty().map_err(at(3))?;
    set_prompt_window(&slave).map_err(at(3))?;
    let mut command = super::claude_preflight::command();
    command
        .args(["auth", "login", "--claudeai"])
        .env("PATH", OPENER_DIR)
        .env("BROWSER", OPENER)
        .env("TERM", "dumb")
        .env("NO_COLOR", "1");
    let mut child = spawn_on_pty(command, slave).map_err(at(4))?;
    let observed =
        receipt.await_invocation(&mut master, expected, deadline - Duration::from_secs(1));
    let stopped_in_flight = stop_prompt_session(&mut child, deadline).map_err(at(16))?;
    drop(master);
    observed?;
    if !stopped_in_flight {
        return Err((
            16,
            io::Error::other("login opener CLI was not killed in flight"),
        ));
    }
    verify_login_signed_out(deadline).map_err(at(13))?;
    broker.write_all(&[REPLY, 0]).map_err(at(10))
}

fn opener_image() -> Result<(u64, u64), (u8, io::Error)> {
    check_directory(Path::new(OPENER_DIR)).map_err(at(40))?;
    // The dedicated, immutable overlay builder creates exactly this entry.
    // Verify its fixed lookup, not directory enumeration from the guest VFS.
    let metadata = fs::symlink_metadata(OPENER).map_err(at(45))?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.gid() != 0
        || metadata.mode() & 0o7777 != 0o555
    {
        return Err((
            46,
            io::Error::other("untrusted login opener image properties"),
        ));
    }
    if metadata.nlink() != 1 {
        return Err((
            47,
            io::Error::other("untrusted login opener image link count"),
        ));
    }
    Ok((metadata.dev(), metadata.ino()))
}

struct OpenerReceipt {
    listener: Option<UnixListener>,
}

impl OpenerReceipt {
    fn new() -> io::Result<Self> {
        // A fresh root-owned directory is private until the socket is bound.
        DirBuilder::new().mode(0o700).create(OPENER_RECEIPT_DIR)?;
        let mut receipt = Self { listener: None };
        let listener = UnixListener::bind(OPENER_RECEIPT)?;
        listener.set_nonblocking(true)?;
        fs::set_permissions(OPENER_RECEIPT, Permissions::from_mode(0o200))?;
        chown(OPENER_RECEIPT, Some(CLI_UID), Some(CLI_UID))?;
        fs::set_permissions(OPENER_RECEIPT_DIR, Permissions::from_mode(0o711))?;
        receipt.listener = Some(listener);
        Ok(receipt)
    }

    fn accept_verified(
        mut self,
        master: &mut File,
        expected: (u64, u64),
        deadline: Instant,
        mut prefix: Option<&mut Vec<u8>>,
    ) -> Result<UnixStream, (u8, io::Error)> {
        const DISCARD_LIMIT: usize = 64 * 1024;
        let listener = self
            .listener
            .take()
            .ok_or_else(|| (41, io::Error::other("missing opener receipt listener")))?;
        let mut discarded = 0;
        let mut buffer = [0u8; 512];
        let peer = loop {
            if Instant::now() >= deadline {
                return Err((42, io::Error::other("no verified inert opener invocation")));
            }
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err((42, error)),
            }
            match master.read(&mut buffer) {
                Ok(0) => return Err((42, io::Error::other("opener CLI terminal closed"))),
                Ok(count) => {
                    if let Some(bytes) = &mut prefix {
                        if bytes.len() + count > PROMPT_LIMIT {
                            return Err((
                                15,
                                io::Error::other("offline login prompt exceeded its bound"),
                            ));
                        }
                        bytes.extend_from_slice(&buffer[..count]);
                    }
                    discarded += count;
                    if discarded > DISCARD_LIMIT {
                        return Err((
                            15,
                            io::Error::other("opener CLI terminal exceeded discard limit"),
                        ));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err((42, error)),
            }
        };
        // No second proof can be submitted, even if this one is invalid.
        fs::remove_file(OPENER_RECEIPT).map_err(at(43))?;
        drop(listener);
        peer.set_nonblocking(true).map_err(at(43))?;
        verify_opener_peer(&peer, expected).map_err(|error| {
            let stage = if error.kind() == io::ErrorKind::PermissionDenied {
                44
            } else {
                43
            };
            (stage, error)
        })?;
        Ok(peer)
    }

    fn synthetic_nonce(
        self,
        master: &mut File,
        expected: (u64, u64),
        deadline: Instant,
        prefix: &mut Vec<u8>,
    ) -> Result<String, (u8, io::Error)> {
        // Unlike the offline observer, the refusal fixture needs the CLI's
        // ephemeral challenge state to accompany its compiled-in fake code.
        // The authenticated opener never returns the URL or an auth code.
        let mut peer = self.accept_verified(master, expected, deadline, Some(prefix))?;
        let mut link = DeadlineIo {
            inner: &mut peer,
            deadline,
        };
        p::expect(&mut link, OPENER_SYNTHETIC_NONCE).map_err(at(71))?;
        link.write_all(&[OPENER_SYNTHETIC_NONCE]).map_err(at(71))?;
        let mut raw = [0; 128];
        let [count] = p::read::<1>(&mut link).map_err(at(71))?;
        let nonce = raw
            .get_mut(..usize::from(count))
            .ok_or((71, io::ErrorKind::InvalidData.into()))?;
        link.read_exact(nonce).map_err(at(71))?;
        let nonce =
            std::str::from_utf8(nonce).map_err(|_| (71, io::ErrorKind::InvalidData.into()))?;
        if !valid_fixture_nonce(nonce) {
            return Err((71, io::ErrorKind::InvalidData.into()));
        }
        Ok(nonce.into())
    }

    fn await_invocation(
        self,
        master: &mut File,
        expected: (u64, u64),
        deadline: Instant,
    ) -> FixtureResult {
        let mut peer = self.accept_verified(master, expected, deadline, None)?;
        let mut peer = DeadlineIo {
            inner: &mut peer,
            deadline,
        };
        let [status] = p::read::<1>(&mut peer).map_err(at(43))?;
        let result = match status {
            OPENER_PROOF => Ok(()),
            OPENER_UNEXPECTED_ARGV0 => Err((
                status,
                io::Error::other("pinned opener used an unexpected argv0 form"),
            )),
            OPENER_UNEXPECTED_ARITY => Err((
                status,
                io::Error::other("pinned opener received unexpected argument arity"),
            )),
            OPENER_BAD_QUERY => Err((
                status,
                io::Error::other("pinned opener received an unrecognized query shape"),
            )),
            OPENER_BAD_ORIGIN => Err((
                status,
                io::Error::other("pinned opener received an unapproved origin"),
            )),
            OPENER_BAD_PATH => Err((
                status,
                io::Error::other("pinned opener received an unapproved authorize path"),
            )),
            OPENER_NO_QUERY_DELIMITER
            | OPENER_FRAGMENT_DELIMITER
            | OPENER_TRAILING_SLASH
            | OPENER_OAUTH_FAMILY
            | OPENER_LOGIN_FAMILY
            | OPENER_ROOT_PATH
            | OPENER_ENCODED_SEPARATOR
            | OPENER_LITERAL_SEPARATOR => Err((
                status,
                io::Error::other("pinned opener rejected an authorize route category"),
            )),
            _ => return Err((43, io::Error::other("pinned opener sent an unknown status"))),
        };
        peer.write_all(&[OPENER_PROOF]).map_err(at(43))?;
        result
    }
}

impl Drop for OpenerReceipt {
    fn drop(&mut self) {
        let _ = fs::remove_file(OPENER_RECEIPT);
        let _ = fs::remove_dir(OPENER_RECEIPT_DIR);
    }
}

fn verify_opener_peer(stream: &UnixStream, expected: (u64, u64)) -> io::Result<()> {
    let mut credentials = MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt initializes the credential buffer for this live socket.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 || length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::other("unable to identify inert opener peer"));
    }
    // SAFETY: the successful syscall returned a full ucred.
    let credentials = unsafe { credentials.assume_init() };
    if credentials.uid != CLI_UID || credentials.gid != CLI_UID || credentials.pid <= 0 {
        return Err(io::Error::other(
            "inert opener peer has unexpected credentials",
        ));
    }
    let executable = fs::metadata(format!("/proc/{}/exe", credentials.pid))?;
    if (executable.dev(), executable.ino()) != expected {
        return Err(io::Error::other(
            "inert opener peer did not execute the pinned image",
        ));
    }
    Ok(())
}

pub(super) fn opener_dispatch(mut args: impl Iterator<Item = OsString>) -> Option<io::Result<()>> {
    let argv0 = args.next()?;
    let expected_argv0 = argv0.as_os_str() == OPENER || argv0.as_os_str() == "xdg-open";
    match std::env::current_exe() {
        Ok(real) if real == Path::new(OPENER) => {}
        _ if expected_argv0 => return Some(Err(io::ErrorKind::PermissionDenied.into())),
        _ => return None,
    }
    Some((|| {
        opener_image().map_err(|(_, error)| error)?;
        // SAFETY: identity functions only query the current process.
        if unsafe { libc::getuid() } != CLI_UID || unsafe { libc::getgid() } != CLI_UID {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        verify_no_extra_descriptors()?;
        let synthetic = std::env::var_os("AREA51_SYNTHETIC_CLAUDE_NONCE").as_deref()
            == Some(std::ffi::OsStr::new("1"));
        let attended = std::env::var_os("AREA51_ATTENDED_CLAUDE_BROWSER").as_deref()
            == Some(std::ffi::OsStr::new("1"));
        let mut receipt = UnixStream::connect(OPENER_RECEIPT)?;
        let timeout = Duration::from_millis(500);
        receipt.set_read_timeout(Some(timeout))?;
        receipt.set_write_timeout(Some(timeout))?;
        if attended && !synthetic {
            if !expected_argv0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let url = args.next().ok_or(io::ErrorKind::InvalidInput)?;
            if args.next().is_some() || !opener_browser_candidate(url.as_os_str().as_bytes()) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            receipt.set_read_timeout(Some(Duration::from_secs(6)))?;
            receipt.write_all(&[OPENER_ATTENDED_BROWSER])?;
            p::expect(&mut receipt, OPENER_ATTENDED_BROWSER)?;
            p::write_bounded_bytes(&mut receipt, url.as_os_str().as_bytes())?;
            return p::expect(&mut receipt, REPLY);
        }
        if synthetic {
            if !expected_argv0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let url = args.next().ok_or(io::ErrorKind::InvalidInput)?;
            if args.next().is_some() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let nonce = fixture_oauth_state(url.as_os_str().as_bytes())
                .ok_or(io::ErrorKind::InvalidInput)?;
            receipt.write_all(&[OPENER_SYNTHETIC_NONCE])?;
            p::expect(&mut receipt, OPENER_SYNTHETIC_NONCE)?;
            receipt.write_all(&[nonce.len() as u8])?;
            receipt.write_all(nonce.as_bytes())?;
            return Ok(());
        }
        let status = opener_status(expected_argv0, args);
        receipt.write_all(&[status])?;
        p::expect(&mut receipt, OPENER_PROOF)?;
        if status != OPENER_PROOF {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    })())
}

fn opener_browser_candidate(bytes: &[u8]) -> bool {
    let Some(route) = CLAUDE_AUTH_ORIGINS
        .iter()
        .find_map(|origin| bytes.strip_prefix(*origin))
    else {
        return false;
    };
    !route.is_empty()
        && bytes.len() <= p::CLAUDE_BROWSER_URL_LIMIT
        && bytes
            .iter()
            .all(|b| b.is_ascii_graphic() && !b"\\#".contains(b))
}

fn opener_status(expected_argv0: bool, mut args: impl Iterator<Item = OsString>) -> u8 {
    if !expected_argv0 {
        return OPENER_UNEXPECTED_ARGV0;
    }
    let Some(url) = args.next() else {
        return OPENER_UNEXPECTED_ARITY;
    };
    if args.next().is_some() {
        return OPENER_UNEXPECTED_ARITY;
    }
    let url = url.as_os_str().as_bytes();
    if opener_arg(url) {
        OPENER_PROOF
    } else if authorize_suffix(url).is_some() {
        OPENER_BAD_QUERY
    } else if let Some(route) = CLAUDE_AUTH_ORIGINS
        .iter()
        .find_map(|origin| url.strip_prefix(*origin))
    {
        opener_route_status(route)
    } else {
        OPENER_BAD_ORIGIN
    }
}

fn opener_route_status(route: &[u8]) -> u8 {
    // Categorize only punctuation and fixed route prefixes. Never decode a
    // URI or inspect the body of a nonallowlisted query or fragment.
    if route.len() > PROMPT_LIMIT {
        return OPENER_BAD_PATH;
    }
    if let Some(after) = route.strip_prefix(b"oauth/authorize") {
        match after.first() {
            None => return OPENER_NO_QUERY_DELIMITER,
            Some(b'#') => return OPENER_FRAGMENT_DELIMITER,
            Some(b'/') => return OPENER_TRAILING_SLASH,
            _ => {}
        }
    }
    let path = route
        .split(|byte| matches!(*byte, b'?' | b'#'))
        .next()
        .unwrap_or(route);
    if path.is_empty() {
        return OPENER_ROOT_PATH;
    }
    if path.windows(3).any(|window| {
        [b"%2f", b"%3f", b"%23", b"%5c"]
            .iter()
            .any(|marker| window.eq_ignore_ascii_case(*marker))
    }) {
        return OPENER_ENCODED_SEPARATOR;
    }
    if path.starts_with(b"/") || path.contains(&b'\\') || contains_fixed(path, b"//") {
        return OPENER_LITERAL_SEPARATOR;
    }
    if path == b"oauth" || path.starts_with(b"oauth/") {
        OPENER_OAUTH_FAMILY
    } else if path == b"login" || path.starts_with(b"login/") {
        OPENER_LOGIN_FAMILY
    } else {
        OPENER_BAD_PATH
    }
}

fn opener_arg(url: &[u8]) -> bool {
    url.len() <= PROMPT_LIMIT
        && approved_handoff(url)
        && authorize_suffix(url).is_some_and(|query| {
            query.split(|&byte| byte == b'&').all(|pair| {
                pair.iter()
                    .position(|&byte| byte == b'=')
                    .is_some_and(|equal| {
                        equal > 0
                            && equal + 1 < pair.len()
                            && pair[..equal].iter().all(|&byte| {
                                byte.is_ascii_alphanumeric() || b"-._~%".contains(&byte)
                            })
                    })
            })
        })
}

fn verify_no_browser() -> io::Result<()> {
    // The signed fixture overlay contains no browser, opener, shell or desktop
    // channel. An absent PATH also prevents the CLI's normal PATH lookup.
    for path in [
        OFFLINE_PATH,
        "/bin/sh",
        "/usr/bin/xdg-open",
        "/usr/bin/gio",
        "/usr/bin/sensible-browser",
        "/run/dbus/system_bus_socket",
    ] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(io::Error::other(
                    "offline login fixture includes a browser route",
                ));
            }
        }
    }
    Ok(())
}

fn stop_prompt_session(child: &mut Child, deadline: Instant) -> io::Result<bool> {
    use std::os::unix::process::ExitStatusExt;

    let group = i32::try_from(child.id()).map_err(io::Error::other)?;
    // SAFETY: spawn_on_pty makes the child the leader of an independent
    // session, and the group's leader PID is still held by this unreaped child.
    let killed = unsafe { libc::kill(-group, libc::SIGKILL) } == 0;
    if !killed {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            let _ = child.kill();
            let _ = wait_for_status(child, deadline);
            return Err(error);
        }
    }
    let status = wait_for_status(child, deadline)?;
    Ok(killed && status.signal() == Some(libc::SIGKILL))
}

// This is an offline observation of the pinned CLI's UI, not a grant or a
// provider contract. No part of the URL or query is examined or forwarded.
fn observe_manual_prompt(input: &mut impl Read) -> FixtureResult {
    read_manual_prompt(input).map(|_| ())
}

fn read_manual_prompt(input: &mut impl Read) -> Result<Vec<u8>, (u8, io::Error)> {
    const MARKER: &[u8] = b"Paste code here if prompted";
    let mut output = Vec::with_capacity(PROMPT_LIMIT);
    let mut chunk = [0; 256];
    loop {
        let length = match input.read(&mut chunk) {
            Ok(0) | Err(_) => {
                return Err((
                    61,
                    io::Error::other("offline manual paste prompt not observed"),
                ));
            }
            Ok(length) => length,
        };
        if output.len() + length > PROMPT_LIMIT {
            return Err((
                15,
                io::Error::other("offline login prompt exceeded its bound"),
            ));
        }
        output.extend_from_slice(&chunk[..length]);
        if visible_prompt_line(&output, MARKER) {
            return Ok(output);
        }
    }
}

// Match a visible line only. Terminal control strings may carry arbitrary URL
// data including a copy of the marker. Drop those strings, including partial
// strings at the end of a read. Never replay them into a Director terminal.
fn visible_prompt_line(output: &[u8], marker: &[u8]) -> bool {
    enum State {
        Visible,
        Escape,
        Csi,
        String { bell: bool },
        StringEscape { bell: bool },
    }

    use State::*;
    let mut state = Visible;
    let mut seen = 0;
    let mut matching = true;
    for &byte in output {
        state = match state {
            Visible => {
                match byte {
                    b'\x1b' => {
                        state = Escape;
                        continue;
                    }
                    0x9b => {
                        state = Csi;
                        continue;
                    }
                    0x90 | 0x98 | 0x9d..=0x9f => {
                        state = String { bell: byte == 0x9d };
                        continue;
                    }
                    b'\r' | b'\n' => {
                        // LF starts a new line. A cursor-returned fragment is
                        // not evidence unless followed by a real line break.
                        if matching && seen == marker.len() {
                            return true;
                        }
                        if byte == b'\n' {
                            seen = 0;
                            matching = true;
                        } else {
                            matching = false;
                        }
                    }
                    b' ' | b'\t' if matching && seen == 0 => {}
                    _ if matching && marker.get(seen) == Some(&byte) => seen += 1,
                    b' ' | b':' | b'>' if matching && seen == marker.len() => return true,
                    _ => matching = false,
                }
                Visible
            }
            Escape => match byte {
                b'[' => Csi,
                b']' => String { bell: true },
                b'P' | b'X' | b'^' | b'_' => String { bell: false },
                _ => {
                    matching = false;
                    Visible
                }
            },
            Csi if (0x40..=0x7e).contains(&byte) => {
                if byte != b'm' {
                    matching = false;
                }
                Visible
            }
            Csi => Csi,
            String { .. } | StringEscape { .. } if byte == 0x9c => Visible,
            String { bell: true } if byte == b'\x07' => Visible,
            String { bell } if byte == b'\x1b' => StringEscape { bell },
            String { bell } => String { bell },
            StringEscape { .. } if byte == b'\\' => Visible,
            StringEscape { bell: true } if byte == b'\x07' => Visible,
            StringEscape { bell } if byte == b'\x1b' => StringEscape { bell },
            StringEscape { bell } => String { bell },
        };
    }
    false
}

fn authorize_suffix(token: &[u8]) -> Option<&[u8]> {
    CLAUDE_AUTH_ORIGINS
        .iter()
        .find_map(|origin| token.strip_prefix(*origin)?.strip_prefix(CLAUDE_AUTH_PATH))
}

fn approved_handoff(token: &[u8]) -> bool {
    // Recognize the exact origin/path but never parse, store or expose OAuth
    // fields. A fragment, quotes, control bytes or unbounded tokens do not pass.
    authorize_suffix(token)
        .is_some_and(|query| query.contains(&b'=') && query.iter().all(approved_query_byte))
}

fn approved_query_byte(byte: &u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~%+=&/:?@!$()*;,".contains(byte)
}

fn contains_fixed(output: &[u8], marker: &[u8]) -> bool {
    output.windows(marker.len()).any(|window| window == marker)
}

fn prepare_login_home() -> io::Result<()> {
    for path in [super::claude_preflight::HOME, CLAUDE_FIXTURE_CONFIG] {
        // Fresh guest tmpfs only. Existing files, directories and symlinks fail.
        DirBuilder::new().mode(0o700).create(path)?;
        fs::set_permissions(path, Permissions::from_mode(0o700))?;
        chown(path, Some(CLI_UID), Some(CLI_UID))?;
    }
    Ok(())
}

fn verify_login_signed_out(deadline: Instant) -> io::Result<()> {
    let (status, state) = checked_login_status(deadline)?;
    if status.code() != Some(1) || state["loggedIn"] != false || state["authMethod"] != "none" {
        return Err(io::Error::other("Claude did not remain signed out"));
    }
    match Path::new(CLAUDE_FIXTURE_CONFIG)
        .join(".credentials.json")
        .symlink_metadata()
    {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other("Claude guest created a credential file")),
    }
}

fn checked_login_status(deadline: Instant) -> io::Result<(ExitStatus, serde_json::Value)> {
    let mut command = super::claude_preflight::command();
    command.args(["auth", "status"]).stdout(Stdio::piped());
    isolate_child(&mut command, false);
    let mut child = command.spawn()?;
    let observed = (|| {
        let mut pipe = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing Claude auth status pipe"))?;
        set_nonblocking(pipe.as_raw_fd())?;
        collect_output(
            &mut DeadlineIo {
                inner: &mut pipe,
                deadline,
            },
            STATUS_LIMIT,
            false,
        )
    })();
    let (bytes, status) = finish_child(&mut child, observed, deadline)?;
    let state: serde_json::Value = serde_json::from_slice(&bytes)?;
    if state["configDirectory"] != CLAUDE_FIXTURE_CONFIG {
        return Err(io::Error::other(
            "pinned Claude Code reported a different guest configuration",
        ));
    }
    Ok((status, state))
}

fn bounded_pty_output(master: &mut File, deadline: Instant) -> io::Result<Vec<u8>> {
    collect_output(
        &mut DeadlineIo {
            inner: master,
            deadline,
        },
        CLAUDE_LOGIN_HELP_LIMIT,
        true,
    )
}

fn collect_output(reader: &mut impl Read, limit: usize, pty: bool) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut chunk = [0; 512];
    loop {
        let length = match reader.read(&mut chunk) {
            Ok(0) => return Ok(output),
            Ok(length) => length,
            Err(error) if pty && error.raw_os_error() == Some(libc::EIO) => return Ok(output),
            Err(error) => return Err(error),
        };
        if output.len() + length > limit {
            return Err(io::Error::other(
                "pinned Claude diagnostic exceeded its output bound",
            ));
        }
        output.extend_from_slice(&chunk[..length]);
    }
}

fn finish_child<T>(
    child: &mut Child,
    observed: io::Result<T>,
    deadline: Instant,
) -> io::Result<(T, ExitStatus)> {
    let result =
        observed.and_then(|value| wait_for_status(child, deadline).map(|status| (value, status)));
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn validate_login_help(raw: &[u8]) -> io::Result<&[u8]> {
    // This release restores cursor visibility on PTY exit. Drop that exact
    // suffix once and reject all other terminal control bytes at the wire.
    let bytes = raw.strip_suffix(b"\x1b[?25h").unwrap_or(raw);
    let help = std::str::from_utf8(bytes).map_err(io::Error::other)?;
    let names = ["--claudeai", "--console", "--email", "--sso", "--help"];
    if raw.len() > CLAUDE_LOGIN_HELP_LIMIT
        || !bytes
            .iter()
            .all(|byte| matches!(byte, b' '..=b'~' | b'\n' | b'\t'))
        || !help.starts_with("Usage: claude auth login [options]\n")
        || !names.iter().all(|name| {
            help.lines().any(|line| {
                line.split_ascii_whitespace()
                    .take(2)
                    .any(|word| word == *name)
            })
        })
    {
        return Err(io::Error::other("unexpected pinned Claude Code login help"));
    }
    Ok(bytes)
}

fn exchange(
    broker: &mut (impl Read + Write),
    staged: &[u8],
    master: &mut File,
    child: &mut Child,
    deadline: Instant,
) -> FixtureResult {
    broker.write_all(&[REPLY]).map_err(at(5))?;
    p::write_bounded_bytes(broker, staged).map_err(at(5))?;
    let input = p::read_bounded_bytes(broker).map_err(at(6))?;
    expect_input(&input).map_err(at(6))?;
    DeadlineIo {
        inner: master,
        deadline,
    }
    .write_all(&input)
    .map_err(at(7))?;
    drain_terminal(master, deadline).map_err(at(8))?;
    wait_for_exit(child, deadline).map_err(at(9))?;
    broker.write_all(&[REPLY]).map_err(at(10))?;
    p::write_bounded_bytes(broker, CLAUDE_TERMINAL_OUTPUT).map_err(at(10))?;
    broker.write_all(&[REPLY, 0]).map_err(at(10))
}

fn expect_policy(bytes: &[u8]) -> io::Result<()> {
    if bytes != CLAUDE_TERMINAL_POLICY {
        return Err(io::Error::other(
            "synthetic managed settings differ from the fixed fixture",
        ));
    }
    Ok(())
}

fn check_directory(path: &Path) -> io::Result<()> {
    let attributes = fs::symlink_metadata(path)?;
    if !attributes.is_dir() || attributes.uid() != 0 || attributes.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "synthetic managed settings directory is not root-controlled",
        ));
    }
    Ok(())
}

pub(super) fn read_settings() -> io::Result<Vec<u8>> {
    let bytes = read_settings_bytes()?;
    expect_policy(&bytes)?;
    Ok(bytes)
}

fn read_settings_bytes() -> io::Result<Vec<u8>> {
    for directory in ["/", "/etc", "/etc/claude-code"] {
        check_directory(Path::new(directory))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(CLAUDE_MANAGED_SETTINGS)?;
    let attributes = file.metadata()?;
    if !attributes.is_file()
        || attributes.uid() != 0
        || attributes.mode() & 0o7777 != 0o444
        || attributes.nlink() != 1
    {
        return Err(io::Error::other(
            "synthetic managed settings must be root-owned mode 0444",
        ));
    }
    let mut bytes = Vec::new();
    let maximum = area51::agent::MAX_ARTIFACT_BYTES;
    file.take((maximum + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn open_pty() -> io::Result<(File, File)> {
    // The guest owns its fresh devpts instance. Host unit tests use the OS
    // entry point instead: Linux can expose a distinct /dev/ptmx device while
    // leaving /dev/pts/ptmx mode 000, or make it a host-managed symlink.
    #[cfg(not(test))]
    let (path, nofollow) = ("/dev/pts/ptmx", libc::O_NOFOLLOW);
    #[cfg(test)]
    let (path, nofollow) = ("/dev/ptmx", 0);
    let master = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | nofollow | libc::O_NONBLOCK)
        .open(path)?;
    // SAFETY: the kernel opens the slave paired with this live PTY master.
    let raw_slave = unsafe {
        if libc::unlockpt(master.as_raw_fd()) == -1 {
            return Err(io::Error::last_os_error());
        }
        libc::ioctl(
            master.as_raw_fd(),
            libc::TIOCGPTPEER,
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if raw_slave < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: TIOCGPTPEER returned one new owned descriptor.
    let slave = unsafe { File::from_raw_fd(raw_slave) };
    let mut attributes = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: initialize the attributes before modifying them and preserve the
    // supplied slave, with raw mode disabling echo and output conversion.
    unsafe {
        if libc::tcgetattr(slave.as_raw_fd(), attributes.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut attributes = attributes.assume_init();
        libc::cfmakeraw(&mut attributes);
        if libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &attributes) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((master, slave))
}

fn set_prompt_window(slave: &File) -> io::Result<()> {
    let window = libc::winsize {
        ws_row: 32,
        ws_col: 512,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: ioctl reads one initialized winsize on an owned PTY descriptor.
    if unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ, &window) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn spawn_child(slave: File) -> io::Result<Child> {
    let mut command = Command::new("/worker");
    command
        .arg(TERMINAL_CHILD)
        .env_clear()
        .current_dir("/")
        .uid(CLI_UID)
        .gid(CLI_UID);
    spawn_on_pty(command, slave)
}

fn spawn_on_pty(mut command: Command, slave: File) -> io::Result<Child> {
    command
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave));
    isolate_child(&mut command, true);
    command.spawn()
}

fn isolate_child(command: &mut Command, tty: bool) {
    // SAFETY: after fork, use only process-local syscalls. CLOEXEC leaves Rust's
    // spawn-error pipe open until exec and removes every non-terminal fd at exec.
    unsafe {
        command.pre_exec(move || {
            if (tty
                && (libc::setsid() == -1
                    || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0) == -1))
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub(super) fn child() -> io::Result<()> {
    // SAFETY: all identity operations query the current process and its PTY.
    let expected_identity = unsafe {
        libc::getuid() == CLI_UID
            && libc::geteuid() == CLI_UID
            && libc::getgid() == CLI_UID
            && libc::getegid() == CLI_UID
            && libc::getgroups(0, std::ptr::null_mut()) == 0
            && libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1
            && libc::tcgetsid(libc::STDIN_FILENO) == libc::getpid()
    };
    if !expected_identity
        || !io::IsTerminal::is_terminal(&io::stdout())
        || !io::IsTerminal::is_terminal(&io::stderr())
    {
        return Err(io::Error::other(
            "unexpected synthetic terminal identity or descriptors",
        ));
    }
    verify_no_extra_descriptors()?;
    read_settings()?;
    match OpenOptions::new().write(true).open(CLAUDE_MANAGED_SETTINGS) {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
            ) => {}
        _ => {
            return Err(io::Error::other(
                "synthetic terminal user can write managed settings",
            ));
        }
    }
    let mut input = [0; CLAUDE_TERMINAL_INPUT.len()];
    io::stdin().read_exact(&mut input)?;
    expect_input(&input)?;
    let mut output = io::stdout().lock();
    output.write_all(CLAUDE_TERMINAL_OUTPUT)?;
    output.flush()
}

pub(super) fn verify_no_extra_descriptors() -> io::Result<()> {
    // Enumerate first so the iterator's own fd is closed before checking fds.
    let descriptors = fs::read_dir("/proc/self/fd")?
        .map(|entry| {
            entry?
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
                .ok_or_else(|| io::Error::other("invalid terminal descriptor number"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    for descriptor in descriptors.into_iter().filter(|&fd| fd > 2) {
        // SAFETY: F_GETFD only queries the descriptor in the current process.
        if unsafe { libc::fcntl(descriptor, libc::F_GETFD) } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
        {
            return Err(io::Error::other(
                "synthetic terminal child inherited an extra descriptor",
            ));
        }
    }
    Ok(())
}

fn expect_input(input: &[u8]) -> io::Result<()> {
    if input != CLAUDE_TERMINAL_INPUT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn drain_terminal(master: &mut File, deadline: Instant) -> io::Result<()> {
    let mut received = 0;
    let mut chunk = [0; 64];
    let mut master = DeadlineIo {
        inner: master,
        deadline,
    };
    loop {
        let length = match master.read(&mut chunk) {
            Ok(0) => break,
            Ok(length) => length,
            Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
            Err(error) => return Err(error),
        };
        if CLAUDE_TERMINAL_OUTPUT.get(received..received + length) != Some(&chunk[..length]) {
            return Err(io::Error::other(
                "synthetic terminal returned unexpected output",
            ));
        }
        received += length;
    }
    if received != CLAUDE_TERMINAL_OUTPUT.len() {
        return Err(io::Error::other(
            "synthetic terminal acknowledgement was truncated",
        ));
    }
    Ok(())
}

fn wait_for_exit(child: &mut Child, deadline: Instant) -> io::Result<()> {
    wait_for_status(child, deadline)?
        .success()
        .then_some(())
        .ok_or_else(|| io::Error::other("synthetic terminal child failed"))
}

pub(super) fn wait_for_status(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) struct DeadlineIo<'a, T> {
    inner: &'a mut T,
    deadline: Instant,
}

impl<'a, T> DeadlineIo<'a, T> {
    pub(super) fn new(inner: &'a mut T, deadline: Instant) -> Self {
        Self { inner, deadline }
    }
}

impl<T: AsRawFd> DeadlineIo<'_, T> {
    fn retry<R>(
        &mut self,
        events: libc::c_short,
        mut operation: impl FnMut(&mut T) -> io::Result<R>,
    ) -> io::Result<R> {
        loop {
            if Instant::now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match operation(self.inner) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let remaining = self.deadline.saturating_duration_since(Instant::now());
                    let mut descriptor = libc::pollfd {
                        fd: self.inner.as_raw_fd(),
                        events,
                        revents: 0,
                    };
                    // SAFETY: poll receives one valid writable descriptor entry.
                    let result = unsafe {
                        libc::poll(
                            &mut descriptor,
                            1,
                            remaining.as_millis().max(1) as libc::c_int,
                        )
                    };
                    if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
                    {
                        return Err(io::Error::last_os_error());
                    }
                }
                result => return result,
            }
        }
    }
}

impl<T: Read + AsRawFd> Read for DeadlineIo<'_, T> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.retry(libc::POLLIN, |inner| inner.read(buffer))
    }
}

impl<T: Write + AsRawFd> Write for DeadlineIo<'_, T> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.retry(libc::POLLOUT, |inner| inner.write(buffer))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.retry(libc::POLLOUT, Write::flush)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joined_terminal_rejects_anything_except_the_exact_fake_code() {
        let input = format!("{}\n", p::CLAUDE_LOGIN_RELAY_CODE);
        assert_eq!(
            joined_fixture_code(input.as_bytes()).unwrap(),
            p::CLAUDE_LOGIN_RELAY_CODE
        );
        for invalid in [
            b"123456\n".as_slice(),
            p::CLAUDE_LOGIN_RELAY_CODE.as_bytes(),
            b"\n",
        ] {
            assert!(joined_fixture_code(invalid).is_err());
        }
    }
    use std::os::unix::net::UnixStream;

    #[test]
    fn accepts_only_fixed_input_and_policy() {
        assert!(expect_input(CLAUDE_TERMINAL_INPUT).is_ok());
        assert!(expect_input(b"unknown command\n").is_err());
        assert!(expect_policy(CLAUDE_TERMINAL_POLICY).is_ok());
        assert!(expect_policy(br##"{"fixture":true}"##).is_err());
        assert!(expect_policy(b"[]").is_err());
        assert!(expect_policy(b"{not json}").is_err());
    }

    #[test]
    fn quiet_channel_hit_its_deadline() -> io::Result<()> {
        let (mut stream, _quiet) = UnixStream::pair()?;
        stream.set_nonblocking(true)?;
        let mut stream = DeadlineIo {
            inner: &mut stream,
            deadline: Instant::now() + Duration::from_millis(20),
        };
        let mut buffer = [0];
        assert_eq!(
            stream.read_exact(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        Ok(())
    }

    #[test]
    fn malformed_review_emits_only_the_scoped_failure_and_restores_blocking_mode() -> io::Result<()>
    {
        for (request, stage) in [(&[0, 0][..], 1), (&[0, 1, b'x'][..], 2)] {
            let (mut host, mut guest) = UnixStream::pair()?;
            host.set_read_timeout(Some(Duration::from_secs(1)))?;
            host.write_all(request)?;
            assert!(run(&mut guest).is_err());
            assert_eq!(p::read::<2>(&mut host)?, [CONTRACTOR_FAILED, stage]);
            // SAFETY: F_GETFL only reads the live test descriptor's status.
            let flags = unsafe { libc::fcntl(guest.as_raw_fd(), libc::F_GETFL) };
            assert_ne!(flags, -1);
            assert_eq!(flags & libc::O_NONBLOCK, 0);
        }
        Ok(())
    }

    #[test]
    fn wrong_login_review_allows_a_fresh_request() -> io::Result<()> {
        let (mut host, mut guest) = UnixStream::pair()?;
        host.set_read_timeout(Some(Duration::from_secs(1)))?;
        for _ in 0..2 {
            p::write_bounded_bytes(&mut host, b"{}").unwrap();
            run_login_help(&mut guest)?;
            assert_eq!(p::read::<2>(&mut host)?, [CONTRACTOR_FAILED, 2]);
            p::write_bounded_bytes(&mut host, b"{}").unwrap();
            run_login_prompt(&mut guest)?;
            assert_eq!(p::read::<2>(&mut host)?, [CONTRACTOR_FAILED, 2]);
            p::write_bounded_bytes(&mut host, b"{}").unwrap();
            run_login_opener(&mut guest)?;
            assert_eq!(p::read::<2>(&mut host)?, [CONTRACTOR_FAILED, 2]);
            p::write_bounded_bytes(&mut host, b"{}").unwrap();
            run_login_terminal(&mut guest)?;
            assert_eq!(p::read::<2>(&mut host)?, [CONTRACTOR_FAILED, 2]);
        }
        Ok(())
    }

    #[test]
    fn director_terminal_accepts_only_the_fixed_finish_and_bounds_pty_drain() -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut no_output = io::empty();
        assert!(
            wait_terminal_finish(
                &mut &[CLAUDE_LOGIN_TERMINAL_FINISH][..],
                &mut no_output,
                deadline
            )
            .is_ok()
        );
        for control in [&[][..], &[REPLY][..], b"synthetic user input\n"] {
            assert_eq!(
                wait_terminal_finish(&mut &control[..], &mut no_output, deadline)
                    .unwrap_err()
                    .0,
                62
            );
        }
        let (mut broker, _host) = UnixStream::pair()?;
        broker.set_nonblocking(true)?;
        assert_eq!(
            wait_terminal_finish(&mut broker, &mut no_output, deadline)
                .unwrap_err()
                .0,
            63
        );
        assert_eq!(
            wait_terminal_finish(&mut broker, &mut io::repeat(b'x'), deadline)
                .unwrap_err()
                .0,
            63
        );
        let (mut terminal, _child) = UnixStream::pair()?;
        terminal.set_nonblocking(true)?;
        let expired = wait_terminal_finish(
            &mut broker,
            &mut terminal,
            Instant::now() + Duration::from_millis(20),
        )
        .unwrap_err();
        assert_eq!(expired.0, 62);
        assert_eq!(expired.1.kind(), io::ErrorKind::TimedOut);
        Ok(())
    }

    #[test]
    fn inert_opener_accepts_only_one_bounded_authorize_argument() {
        let valid =
            "https://claude.ai/oauth/authorize?fixture=synthetic&next=http%3A%2F%2Fexample.invalid";
        assert!(opener_arg(valid.as_bytes()));
        assert_eq!(
            opener_status(true, [valid].map(OsString::from).into_iter()),
            OPENER_PROOF
        );
        assert_eq!(
            opener_status(false, [valid].map(OsString::from).into_iter()),
            OPENER_UNEXPECTED_ARGV0
        );
        assert_eq!(
            opener_status(true, std::iter::empty()),
            OPENER_UNEXPECTED_ARITY
        );
        assert_eq!(
            opener_status(true, [valid, "extra"].map(OsString::from).into_iter()),
            OPENER_UNEXPECTED_ARITY
        );
        assert_eq!(
            opener_status(
                true,
                ["https://claude.ai/oauth/authorize?fixture="]
                    .map(OsString::from)
                    .into_iter()
            ),
            OPENER_BAD_QUERY
        );
        assert_eq!(
            opener_status(
                true,
                ["https://claude.ai/elsewhere?fixture=synthetic"]
                    .map(OsString::from)
                    .into_iter()
            ),
            OPENER_BAD_PATH
        );
        assert_eq!(
            opener_status(
                true,
                ["https://claude.ai.invalid/oauth/authorize?fixture=synthetic"]
                    .map(OsString::from)
                    .into_iter()
            ),
            OPENER_BAD_ORIGIN
        );
        assert!(
            opener_dispatch(
                [OPENER, valid, "unexpected"]
                    .map(OsString::from)
                    .into_iter()
            )
            .unwrap()
            .is_err()
        );
        assert!(
            opener_dispatch([OPENER].map(OsString::from).into_iter())
                .unwrap()
                .is_err()
        );
        assert!(
            opener_dispatch(["xdg-open", valid].map(OsString::from).into_iter())
                .unwrap()
                .is_err()
        );
        for candidate in [
            "https://claude.ai.example.invalid/oauth/authorize?fixture=synthetic",
            "https://claude.ai/oauth/authorize?fixture=synthetic&",
            "https://claude.ai/oauth/authorize?fixture=",
            "https://claude.ai/oauth/authorize?=synthetic",
            "https://claude.ai/oauth/authorize?fixture=synthetic#extra",
            "https://claude.ai/oauth/authorize?fixture=synthetic\n",
        ] {
            assert!(!opener_arg(candidate.as_bytes()));
        }
        assert!(!opener_arg(
            format!("{valid}{}", "x".repeat(PROMPT_LIMIT)).as_bytes()
        ));
    }

    #[test]
    fn inert_opener_route_diagnostic_does_not_widen_admission() {
        for (route, status) in [
            ("oauth/authorize", OPENER_NO_QUERY_DELIMITER),
            ("oauth/authorize#fixture", OPENER_FRAGMENT_DELIMITER),
            ("oauth/authorize/?fixture=synthetic", OPENER_TRAILING_SLASH),
            ("oauth/secondary?fixture=synthetic", OPENER_OAUTH_FAMILY),
            ("login/callback?fixture=synthetic", OPENER_LOGIN_FAMILY),
            ("?fixture=synthetic", OPENER_ROOT_PATH),
            (
                "oauth/authorize%3Ffixture=synthetic",
                OPENER_ENCODED_SEPARATOR,
            ),
            (
                "oauth%2fauthorize?fixture=synthetic",
                OPENER_ENCODED_SEPARATOR,
            ),
            (
                "oauth/secondary?fixture=synthetic%3Fencoded",
                OPENER_OAUTH_FAMILY,
            ),
            (
                "/oauth/authorize?fixture=synthetic",
                OPENER_LITERAL_SEPARATOR,
            ),
            (
                "oauth\\authorize?fixture=synthetic",
                OPENER_LITERAL_SEPARATOR,
            ),
            ("elsewhere?fixture=synthetic", OPENER_BAD_PATH),
        ] {
            let argument = format!("https://claude.ai/{route}");
            assert!(!opener_arg(argument.as_bytes()));
            assert_eq!(
                opener_status(true, [OsString::from(argument)].into_iter()),
                status
            );
        }
    }

    #[test]
    fn manual_prompt_is_path_independent_and_not_osc_payload() {
        let mut fragments = io::Read::chain(
            b"\x1b]8;;https://example.invalid/unrelated?canary=synthetic\x07link\x1b]8;;\x07\r\n  \x1b[1mPaste code ".as_slice(),
            b"here if prompted\x1b[0m: ".as_slice(),
        );
        observe_manual_prompt(&mut fragments).expect("visible manual handoff");
        for input in [
            b"".as_slice(),
            b"Paste code here if prompted",
            b"not a prompt: Paste code here if prompted:",
            b"\x1b]8;;https://example.invalid/path?Paste code here if prompted: synthetic\x07link",
            b"\x1b]8;;https://example.invalid/path\nPaste code here if prompted:",
            b"\x1bP\nPaste code here if prompted:\x1b\\",
            b"\x1b^\nPaste code here if prompted:\x1b\\",
            b"\x1b[2JPaste code here if prompted:",
        ] {
            let (stage, error) = observe_manual_prompt(&mut &input[..]).unwrap_err();
            assert_eq!(stage, 61);
            assert_eq!(
                error.to_string(),
                "offline manual paste prompt not observed"
            );
        }
        let mut too_long = io::repeat(b'x').take((PROMPT_LIMIT + 1) as u64);
        assert_eq!(observe_manual_prompt(&mut too_long).unwrap_err().0, 15);
    }

    #[test]
    fn help_must_be_plain_bounded_login_usage() {
        let help = b"Usage: claude auth login [options]\n  --claudeai\n  --console\n  --email\n  --sso\n  -h, --help\n";
        assert_eq!(validate_login_help(help).expect("plain help"), help);
        let mut extra = help.to_vec();
        extra.extend_from_slice(b"\x1b[?25h");
        assert_eq!(validate_login_help(&extra).expect("PTY help"), help);
        extra.extend_from_slice(b"\x1b[?25h");
        assert!(validate_login_help(&extra).is_err());
        extra.truncate(help.len());
        extra.extend_from_slice(b"\x1b[0m");
        assert!(validate_login_help(&extra).is_err());
        let missing = b"Usage: claude auth login [options]\n  --claudeai\n  --console\n  --sso\n  -h, --help\n";
        assert!(validate_login_help(missing).is_err());
        extra.resize(CLAUDE_LOGIN_HELP_LIMIT + 1, b'x');
        assert!(validate_login_help(&extra).is_err());
        assert!(collect_output(&mut &extra[..], CLAUDE_LOGIN_HELP_LIMIT, false).is_err());
    }

    #[test]
    fn pty_has_no_input_echo_or_newline_rewriting() -> io::Result<()> {
        let (mut master, mut slave) = open_pty()?;
        let deadline = Instant::now() + TIMEOUT;
        DeadlineIo {
            inner: &mut master,
            deadline,
        }
        .write_all(CLAUDE_TERMINAL_INPUT)?;
        let mut input = [0; CLAUDE_TERMINAL_INPUT.len()];
        slave.read_exact(&mut input)?;
        assert_eq!(input, CLAUDE_TERMINAL_INPUT);
        slave.write_all(CLAUDE_TERMINAL_OUTPUT)?;
        drop(slave);
        drain_terminal(&mut master, deadline)
    }

    #[test]
    fn prompt_window_is_explicit_and_visible_to_terminal() -> io::Result<()> {
        let (master, slave) = open_pty()?;
        set_prompt_window(&slave)?;
        let mut window = MaybeUninit::<libc::winsize>::uninit();
        // SAFETY: ioctl writes one winsize on success to valid storage.
        let result =
            unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGWINSZ, window.as_mut_ptr()) };
        assert_eq!(result, 0);
        // SAFETY: the preceding successful ioctl initialized window.
        let window = unsafe { window.assume_init() };
        assert_eq!((window.ws_row, window.ws_col), (32, 512));
        Ok(())
    }

    #[test]
    fn synthetic_relay_state_is_bounded_and_never_accepts_a_partial_nonce() {
        assert_eq!(
            fixture_oauth_state(b"https://claude.ai/?x=y&state=abcd-EFGH_01234567&x=z"),
            Some("abcd-EFGH_01234567")
        );
        for input in [
            b"https://claude.ai/?state=short&x=z".as_slice(),
            b"https://claude.ai/?state=abcd-EFGH_01234567&state=0123456789ABCDEF",
            b"https://claude.ai/?notstate=abcd-EFGH_01234567&x=z",
        ] {
            assert_eq!(fixture_oauth_state(input), None);
        }
    }
}
#[test]
fn retained_failure_receipt_contains_only_cleaned_and_fixed_failure_stage() -> io::Result<()> {
    let mut wire = Vec::new();
    send_clean_assignment_result(
        &mut wire,
        Err(io::Error::other("synthetic private detail")),
        12,
    )?;
    assert_eq!(
        wire,
        [
            p::CLAUDE_ATTENDED_PROFILE_CLEANED,
            p::CLAUDE_ATTENDED_FAILED,
            12
        ]
    );
    wire.clear();
    let result = b"synthetic inert result";
    send_clean_assignment_result(&mut wire, Ok(result.to_vec()), 12)?;
    assert_eq!(
        &wire[..2],
        &[
            p::CLAUDE_ATTENDED_PROFILE_CLEANED,
            p::CLAUDE_ATTENDED_ASSIGNMENT_RESULT
        ]
    );
    assert_eq!(p::read_bounded_bytes(&mut &wire[2..])?, result);
    Ok(())
}
