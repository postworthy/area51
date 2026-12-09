//! Attended login and reviewed retained-profile execution. TLS terminates in the vendor CLI.
use std::{
    cell::{Cell, RefCell},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::OpenOptionsExt, net::UnixStream},
    },
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use area51::{
    capsule::TaskCapsule,
    claude_assignment::ClaudeAssignment,
    claude_callback::{self as callback, Redirect},
    claude_live_smoke as coding,
    claude_policy_diagnostic::ManagedSettings,
    contractor_tool_result::ProbeKind,
    hangar_environment::{Requester, Scope as ToolScope},
    protocol::{self as p, *},
};
use sha2::{Digest, Sha256};

use super::{
    ManagedPayload, Result, allowed_connect, allowed_hello, managed_authority,
    organization::ReviewedOrganizationPolicy, relay, run_reviewed_probe,
};

use crate::{
    claude_account_volume::VolumeLease,
    conformance::VerifiedNativeInstallation,
    contractor_import::ClaudeSource,
    director::VerifiedStateLease,
    ledger::{
        ClaudeRecipientClaim, DirectorExecutionOutcome, Ledger, ReviewedSource, Scope,
        claude_tool::ClaudeToolReview,
    },
    oci_catalog::{self, AuthorizedDisk},
    poc::{
        ReviewedWorkerLaunch, Runtime, contractor_environment,
        isolation::OciBacking,
        launch_managed_with_oci, register_managed_execution,
        repository_environment::{AppliedTool, ToolActivation},
        with_broker_stop_watch,
    },
    scratch::ScratchRoot,
};

const ROUTES: [&str; 2] = [CLAUDE_ATTENDED_REFRESH_AUTHORITY, "api.anthropic.com:443"];
const WINDOW_SECONDS: u64 = CLAUDE_ATTENDED_SECONDS - 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionKind {
    Live,
    LivePolicy,
    LiveCoding,
    EnrollProfile,
    ReuseProfile,
    ReuseAssignment,
    DoctorProbe,
    BrowserProbe,
    IdleProbe,
    VolumeProbe([u8; 32], u8),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttendedPurpose {
    Login,
    Policy,
    Coding,
}

#[derive(Default)]
struct Observation {
    settings: Option<ManagedSettings>,
    artifact: Option<Vec<u8>>,
    profile_cleaned: bool,
}

fn plan(org: &str, purpose: AttendedPurpose) -> Result<(ReviewedOrganizationPolicy, Vec<u8>)> {
    let policy = ReviewedOrganizationPolicy::new(org)?;
    if org == CLAUDE_TERMINAL_ORG {
        return Err("the synthetic organization cannot use live sign-in".into());
    }
    let mut review = serde_json::json!({
        "purpose": "area51-attended-claude-login-v3",
        "organization": org,
        "local_policy_sha256": crate::package_release::digest_hex(&Sha256::digest(policy.staged_bytes())),
        "claude_code_version": CLAUDE_PREFLIGHT_VERSION,
        "guest_tls_destinations": ROUTES,
        "browser": {
            "behavior": if cfg!(target_os = "macos") { "Open the verified sign-in URL in the Mac default browser" } else { "Show the official CLI link for the operator" },
            "automatic_open_origins": ["https://claude.ai", "https://claude.com"],
            "callback": "One opaque connection on the CLI-selected localhost port, forwarded to the matching guest loopback port. No callback parsing, token exchange, storage, or logging by AREA51.",
        },
        "deadline_seconds": WINDOW_SECONDS,
        "connections": CLAUDE_ATTENDED_LOGIN_CONNECTIONS,
        "task_data": false,
        "retains_guest_account": false,
        "effective_employer_policy_verified": false,
    });
    if purpose != AttendedPurpose::Login {
        review["purpose"] = serde_json::json!("area51-attended-claude-policy-diagnostic-v1");
        review["after_verified_sign_in"] = serde_json::json!({
            "command": "claude doctor",
            "allowed_tls_authorities": ["api.anthropic.com:443"],
            "max_additional_connections": CLAUDE_ATTENDED_POLICY_CONNECTIONS,
            "max_seconds": 25,
            "output": "Fixed status only. No configuration, credentials, or raw diagnostic output leaves the guest.",
            "grants_coding_authority": false,
        });
    }
    if purpose == AttendedPurpose::Coding {
        review["purpose"] = serde_json::json!("area51-attended-claude-synthetic-coding-v1");
        review["synthetic_coding"] = serde_json::json!({
            "requires": "exact verified organization and no server-managed settings configured in this guest",
            "source_file": "score.rs",
            "source": coding::SOURCE,
            "instruction": coding::INSTRUCTION,
            "model": "organization-configured default",
            "allowed_tls_authorities": ["api.anthropic.com:443"],
            "max_additional_connections": CLAUDE_ATTENDED_POLICY_CONNECTIONS,
            "max_seconds": 40,
            "max_turns": 1,
            "cli_budget_usd": coding::BUDGET_USD,
            "cli_budget_is_provider_hard_cap": false,
            "tools": [],
            "project_data": false,
            "execute_generated_code": false,
            "exact_artifact": coding::EXPECTED,
        });
    }
    Ok((policy, serde_json::to_vec_pretty(&review)?))
}

pub(crate) fn preview(org: &str, out: &mut impl Write, purpose: AttendedPurpose) -> Result<()> {
    let (_, body) = plan(org, purpose)?;
    out.write_all(&body)?;
    writeln!(
        out,
        "\nReview SHA-256: {}",
        crate::package_release::digest_hex(&Sha256::digest(body))
    )?;
    Ok(())
}

pub(crate) fn run(org: &str, review_hex: &str, purpose: AttendedPurpose) -> Result<()> {
    let (policy, body) = plan(org, purpose)?;
    let digest: [u8; 32] = Sha256::digest(body).into();
    if crate::package_release::digest_hex(&digest) != review_hex {
        return Err("attended login needs the SHA-256 from the exact reviewed live preview".into());
    }
    let installation = crate::conformance::installed_native()?;
    let source = crate::contractor_import::installed_claude(&installation)?;
    let mut terminal = Terminal::open()?;
    writeln!(
        terminal.file,
        "Opening task-free Claude Code sign-in in a disposable guest. Complete the official browser flow with the reviewed work organization. This test retains no login.\r"
    )?;
    let observed = run_session(
        org,
        &policy,
        digest,
        &source,
        &terminal.file,
        match purpose {
            AttendedPurpose::Login => SessionKind::Live,
            AttendedPurpose::Policy => SessionKind::LivePolicy,
            AttendedPurpose::Coding => SessionKind::LiveCoding,
        },
        None,
    )?;
    drop(terminal);
    println!(
        "Claude Code reported sign-in to the reviewed organization inside the disposable guest. Guest stopped and its login was not retained."
    );
    if let Some(observed) = observed.settings {
        println!("Managed settings observation: {}.", observed.claim());
    }
    if let Some(artifact) = observed.artifact {
        let artifact = std::str::from_utf8(&artifact)?;
        println!(
            "Verified one live synthetic Claude Code artifact. No generated code was executed."
        );
        println!(
            "score.rs | SHA-256 {}",
            crate::package_release::digest_hex(&Sha256::digest(artifact))
        );
        println!("{artifact}");
    }
    println!(
        "This run does not attest to every effective setting or enable general live Assignments."
    );
    Ok(())
}

fn retained_plan(
    state: &std::path::Path,
    identity: [u8; 16],
    org: &str,
    enroll: bool,
) -> Result<Vec<u8>> {
    let (_, ordinary_review) = plan(
        org,
        if enroll {
            AttendedPurpose::Login
        } else {
            AttendedPurpose::Coding
        },
    )?;
    let mut review: serde_json::Value = serde_json::from_slice(&ordinary_review)?;
    review["purpose"] = serde_json::json!(if enroll {
        "area51-claude-retained-enroll-v1"
    } else {
        "area51-claude-retained-synthetic-coding-v1"
    });
    review["retains_guest_account"] = serde_json::json!(true);
    review["director_state"] =
        serde_json::json!(state.to_str().ok_or("Director state path must be UTF-8")?);
    review["director_identity"] = serde_json::json!(crate::package_release::digest_hex(&identity));
    review["storage"] = serde_json::json!(
        "exclusive raw CLI profile volume, owner-only on host; no work or transcript retained"
    );
    review["opens_browser"] = serde_json::json!(enroll);
    if !enroll {
        review
            .as_object_mut()
            .ok_or("retained review must be an object")?
            .remove("browser");
        review["guest_tls_destinations"] = serde_json::json!(["api.anthropic.com:443"]);
    }
    Ok(serde_json::to_vec_pretty(&review)?)
}

pub(crate) fn preview_retained(
    state: &std::path::Path,
    org: &str,
    enroll: bool,
    out: &mut impl Write,
) -> Result<()> {
    crate::director::with_verified_state(state, false, |state, identity| {
        let review = retained_plan(state, identity, org, enroll)?;
        out.write_all(&review)?;
        writeln!(
            out,
            "\nReview SHA-256: {}",
            crate::package_release::digest_hex(&Sha256::digest(review))
        )?;
        Ok(())
    })
}

pub(crate) fn run_retained(
    state: &std::path::Path,
    org: &str,
    digest: &str,
    enroll: bool,
) -> Result<()> {
    crate::director::with_verified_state(state, false, |state, identity| {
        let review = retained_plan(state, identity, org, enroll)?;
        let expected: [u8; 32] = Sha256::digest(review).into();
        if crate::package_release::digest_hex(&expected) != digest {
            return Err(
                "retained Claude run needs the exact reviewed state, organization and mode".into(),
            );
        }
        let policy = ReviewedOrganizationPolicy::new(org)?;
        let installation = crate::conformance::installed_native()?;
        let source = crate::contractor_import::installed_claude(&installation)?;
        let terminal = enroll.then(Terminal::open).transpose()?;
        let sink = (!enroll).then(|| TerminalBridge::start(None)).transpose()?;
        let terminal_file = if let Some(terminal) = &terminal {
            &terminal.file
        } else {
            &sink.as_ref().ok_or("missing private terminal sink")?.slave
        };
        let volume = crate::claude_account_volume::VolumeLease::open(state, org, enroll)?;
        let observed = run_session(
            org,
            &policy,
            expected,
            &source,
            terminal_file,
            if enroll {
                SessionKind::EnrollProfile
            } else {
                SessionKind::ReuseProfile
            },
            Some(&volume.disk),
        )?;
        if !enroll && observed.artifact.is_none() {
            return Err("retained Claude run did not deliver its exact synthetic artifact".into());
        }
        volume.finalize()?;
        drop(terminal);
        if let Some(artifact) = observed.artifact {
            println!(
                "Verified the retained Claude login in a fresh guest without browser sign-in."
            );
            println!(
                "Verified synthetic score.rs | SHA-256 {}",
                crate::package_release::digest_hex(&Sha256::digest(&artifact))
            );
            println!("{}", std::str::from_utf8(&artifact)?);
        } else {
            println!(
                "Enrolled the verified work organization in its private CLI-owned volume. The login guest stopped."
            );
        }
        Ok(())
    })
}

pub(crate) struct ApprovedClaudeLaunch<'a> {
    pub(crate) state: &'a std::path::Path,
    pub(crate) director: [u8; 16],
    pub(crate) ledger: &'a mut Ledger,
    pub(crate) scope: Scope<&'a str>,
    pub(crate) capsule: &'a TaskCapsule,
    pub(crate) review: &'a [u8; 32],
    pub(crate) installation: &'a VerifiedNativeInstallation,
    pub(crate) source: &'a ClaudeSource,
    pub(crate) assignment: &'a ClaudeAssignment,
    pub(crate) source_grant: &'a ReviewedSource,
    pub(crate) org: &'a str,
    pub(crate) volume: VolumeLease,
    pub(crate) claim: ClaudeRecipientClaim,
    pub(crate) checksum: Option<ClaudeToolReview>,
}

pub(crate) struct ClaudeAssignmentReceipt {
    pub(crate) execution: i64,
    pub(crate) artifact_digest: [u8; 32],
}

fn require_launch_director(
    state: &std::path::Path,
    director: [u8; 16],
) -> Result<VerifiedStateLease> {
    let lease = VerifiedStateLease::acquire(state, false)?;
    if lease.identity != director {
        return Err("retained Claude launch Director changed".into());
    }
    Ok(lease)
}

pub(crate) fn run_approved_assignment(
    launch: ApprovedClaudeLaunch<'_>,
) -> Result<ClaudeAssignmentReceipt> {
    const LABEL: &str = "Retained Claude Assignment";
    let ApprovedClaudeLaunch {
        state,
        director,
        ledger,
        scope,
        capsule,
        review,
        installation,
        source,
        assignment,
        source_grant,
        org,
        volume,
        claim,
        checksum,
    } = launch;
    if org == CLAUDE_TERMINAL_ORG
        || assignment.assignment() != capsule.assignment()
        || assignment.grant() != capsule.grant()
        || assignment.brief() != capsule.brief()
        || source_grant.target != capsule.grant()
        || assignment.source() != source_grant.body
    {
        return Err(
            "retained Claude launch differs from the approved Assignment and source grant".into(),
        );
    }
    let policy = ReviewedOrganizationPolicy::new(org)?;
    ledger.require_director_contractor(capsule.assignment(), review)?;
    ledger.require_assignment_current(capsule.assignment())?;
    let scratch = ScratchRoot::open_checked(state, Some(director))?;
    let (runtime, worker) = Runtime::managed(installation)?;
    let directory = scratch.create_for_program(scope.program, true)?;
    let state_lease = require_launch_director(state, director)?;
    let reviewed_image = checksum
        .map(|tool| -> Result<AuthorizedDisk<'_>> {
            if tool.director != director
                || tool.assignment != capsule.assignment()
                || tool.recipient != *review
                || tool.tool != ProbeKind::from_brief(capsule.brief()).tool()
            {
                return Err("Claude tool recipient differs from the retained launch".into());
            }
            assignment.retained_checksum_prompt()?;
            ledger.require_claude_tool_release(tool)?;
            ledger.require_contractor_oci(capsule.assignment(), review, tool.catalog)?;
            oci_catalog::authorize(&state_lease, scope, tool.catalog)
        })
        .transpose()?;
    let sink = TerminalBridge::start(None)?;
    let (host_callback, guest_callback) = UnixStream::pair()?;
    let mut guest = launch_managed_with_oci(
        &runtime,
        &worker,
        ManagedPayload::AttendedClaudeLogin(
            source,
            &sink.slave,
            &guest_callback,
            Some(&volume.disk),
            org,
        ),
        LABEL,
        Some(ReviewedWorkerLaunch {
            ledger,
            assignment: capsule.assignment(),
            parent: None,
            qualification: None,
        }),
        reviewed_image.as_ref().map(|image| OciBacking {
            disk: &image.backing,
            pin: image.pin,
            provisioned: false,
            package_builder: false,
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            catalog_reviewed: true,
        }),
        || Ok(directory),
    )?;
    let execution = register_managed_execution(&mut guest, ledger, capsule, scope, None)?;
    // A Director stop needs an exclusive lease. Keep no state lock across the
    // provider exchange or the guest reap.
    drop(state_lease);
    eprintln!("Started retained Claude execution {execution}.");
    let mut observed = Observation::default();
    let result = (|| {
        claim.bind(ledger, execution)?;
        let broker = guest
            .broker
            .as_mut()
            .ok_or("missing retained Claude broker")?;
        with_broker_stop_watch(state, execution, broker, |broker| {
            SessionExchange {
                policy: &policy,
                terminal: &sink.slave,
                bridge: None,
                foreground_required: false,
                host_callback: &host_callback,
                kind: SessionKind::ReuseAssignment,
                approved: Some(ApprovedExchange {
                    task: assignment,
                    source: source_grant,
                    state,
                    director,
                    checksum: checksum.zip(reviewed_image.as_ref()),
                }),
            }
            .run(broker, ledger, execution, &mut observed)
        })
    })();
    let reaped = guest.reap(LABEL)?;
    let publication = require_launch_director(state, director);
    let clean = if observed.profile_cleaned && reaped.allows_publication() {
        match &publication {
            Ok(_) => volume.finalize(),
            Err(_) => Err("retained Claude profile Director identity changed".into()),
        }
    } else {
        Err("retained Claude profile cleanup or ordinary guest reap was not verified".into())
    };
    let contents = observed
        .artifact
        .as_deref()
        .filter(|_| result.is_ok() && clean.is_ok() && publication.is_ok());
    let (terminal, _) =
        ledger.settle_director_execution(execution, capsule, contents, None, None, || {
            clean.is_ok()
                && reaped.allows_publication()
                && publication
                    .as_ref()
                    .is_ok_and(|lease| lease.require_current().is_ok())
        })?;
    guest.directory.close()?;
    result?;
    clean?;
    if terminal != DirectorExecutionOutcome::Completed {
        return Err(format!(
            "retained Claude execution {execution} ended {}",
            terminal.name()
        )
        .into());
    }
    let artifact_digest =
        Sha256::digest(contents.ok_or("completed retained Claude artifact missing")?).into();
    Ok(ClaudeAssignmentReceipt {
        execution,
        artifact_digest,
    })
}

pub(crate) fn forget_retained(state: &std::path::Path, org: &str) -> Result<()> {
    crate::director::with_verified_state(state, false, |state, _| {
        crate::claude_account_volume::forget(state, org)
    })?;
    println!(
        "Removed the local retained Claude profile. This does not revoke the session at Anthropic."
    );
    Ok(())
}

pub(crate) fn probe_browser_handoff() -> Result<()> {
    let org = "4618b16c-47b0-4928-a323-f06bdfb074f5";
    let policy = ReviewedOrganizationPolicy::new(org)?;
    let installation = crate::conformance::installed_native()?;
    let source = crate::contractor_import::installed_claude(&installation)?;
    let sink = TerminalBridge::start(None)?;
    run_session(
        org,
        &policy,
        Sha256::digest(b"AREA51 no-browser handoff fixture only").into(),
        &source,
        &sink.slave,
        SessionKind::BrowserProbe,
        None,
    )?;
    println!(
        "Claude browser handoff rehearsal passed: a synthetic localhost request reached the pinned CLI in the guest and its response came back. No browser or provider connection was opened."
    );
    Ok(())
}

pub(crate) fn probe_idle() -> Result<()> {
    let org = "4618b16c-47b0-4928-a323-f06bdfb074f5";
    let policy = ReviewedOrganizationPolicy::new(org)?;
    let installation = crate::conformance::installed_native()?;
    let source = crate::contractor_import::installed_claude(&installation)?;
    let terminal = Terminal::open()?;
    run_session(
        org,
        &policy,
        Sha256::digest(b"AREA51 attended wait rehearsal only").into(),
        &source,
        &terminal.file,
        SessionKind::IdleProbe,
        None,
    )?;
    drop(terminal);
    println!(
        "Attended login accepted a synthetic callback after 45 seconds with no browser, provider, or account access."
    );
    Ok(())
}

pub(crate) fn probe_doctor() -> Result<()> {
    let org = "4618b16c-47b0-4928-a323-f06bdfb074f5";
    let policy = ReviewedOrganizationPolicy::new(org)?;
    let installation = crate::conformance::installed_native()?;
    let source = crate::contractor_import::installed_claude(&installation)?;
    let sink = TerminalBridge::start(None)?;
    let result = run_session(
        org,
        &policy,
        Sha256::digest(b"AREA51 signed-out Claude doctor fixture").into(),
        &source,
        &sink.slave,
        SessionKind::DoctorProbe,
        None,
    )?
    .settings
    .ok_or("missing signed-out doctor observation")?;
    if matches!(
        result,
        ManagedSettings::Loaded | ManagedSettings::LoadedWithNewCache
    ) {
        return Err("signed-out diagnostic unexpectedly reported loaded remote settings".into());
    }
    println!(
        "Offline Claude doctor completed: {}. No provider, account, or task used.",
        result.claim()
    );
    Ok(())
}

pub(crate) fn probe_volume() -> Result<()> {
    let org = "4618b16c-47b0-4928-a323-f06bdfb074f5";
    let policy = ReviewedOrganizationPolicy::new(org)?;
    let installation = crate::conformance::installed_native()?;
    let source = crate::contractor_import::installed_claude(&installation)?;
    let sink = TerminalBridge::start(None)?;
    let folder = tempfile::Builder::new()
        .prefix("a51cv-")
        .tempdir_in("/tmp")?;
    let path = folder.path().join("profile.ext2");
    let mut disk = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    disk.write_all(include_bytes!("../../assets/claude-volume.ext2"))?;
    disk.sync_all()?;
    let mut canary = [0u8; 32];
    getrandom::fill(&mut canary).map_err(|_| "private volume fixture entropy unavailable")?;
    for mode in [1, 2, 3] {
        run_session(
            org,
            &policy,
            Sha256::digest([mode]).into(),
            &source,
            &sink.slave,
            SessionKind::VolumeProbe(canary, mode),
            Some(&disk),
        )?;
    }
    println!(
        "Private volume persisted across three fresh guests; scratch and synthetic history did not. No account or provider was used."
    );
    Ok(())
}

fn run_session(
    org: &str,
    policy: &ReviewedOrganizationPolicy,
    digest: [u8; 32],
    source: &crate::contractor_import::ClaudeSource,
    terminal: &File,
    kind: SessionKind,
    disk: Option<&File>,
) -> Result<Observation> {
    let live = matches!(
        kind,
        SessionKind::Live
            | SessionKind::LivePolicy
            | SessionKind::LiveCoding
            | SessionKind::EnrollProfile
            | SessionKind::ReuseProfile
    );
    let foreground_required =
        (live && kind != SessionKind::ReuseProfile) || kind == SessionKind::IdleProbe;
    let mut observed = Observation::default();
    // libkrun only receives a private PTY. Its console threads never poll
    // the operator's controlling terminal directly.
    let bridge = foreground_required
        .then(|| TerminalBridge::start(Some(terminal)))
        .transpose()?;
    let guest_terminal = bridge.as_ref().map_or(terminal, |bridge| &bridge.slave);
    let (host_callback, guest_callback) = UnixStream::pair()?;
    host_callback.set_nonblocking(true)?;
    run_reviewed_probe(
        ManagedPayload::AttendedClaudeLogin(source, guest_terminal, &guest_callback, disk, org),
        "Attended task-free Claude login",
        true,
        if live && disk.is_some() {
            "Synthetic retained-account verification only. No Program or Cell data."
        } else {
            "Operator sign-in qualification only. No Assignment data or retained account."
        },
        digest,
        |broker, ledger, execution| {
            let result = SessionExchange {
                policy,
                terminal,
                bridge: bridge.as_ref(),
                foreground_required,
                host_callback: &host_callback,
                kind,
                approved: None,
            }
            .run(broker, ledger, execution, &mut observed);
            ledger.request_director_stop(execution)?;
            result
        },
    )?;
    Ok(observed)
}

struct ApprovedExchange<'a> {
    task: &'a ClaudeAssignment,
    source: &'a ReviewedSource,
    state: &'a std::path::Path,
    director: [u8; 16],
    checksum: Option<(ClaudeToolReview, &'a AuthorizedDisk<'a>)>,
}

struct SessionExchange<'a> {
    policy: &'a ReviewedOrganizationPolicy,
    terminal: &'a File,
    bridge: Option<&'a TerminalBridge>,
    foreground_required: bool,
    host_callback: &'a UnixStream,
    kind: SessionKind,
    approved: Option<ApprovedExchange<'a>>,
}

impl SessionExchange<'_> {
    fn run(
        &self,
        broker: &mut UnixStream,
        ledger: &Ledger,
        execution: i64,
        observed: &mut Observation,
    ) -> Result<()> {
        let Self {
            policy,
            terminal,
            bridge,
            foreground_required,
            host_callback,
            kind,
            approved,
        } = self;
        let kind = *kind;
        let live = matches!(
            kind,
            SessionKind::Live
                | SessionKind::LivePolicy
                | SessionKind::LiveCoding
                | SessionKind::EnrollProfile
                | SessionKind::ReuseProfile
                | SessionKind::ReuseAssignment
        );
        let authority = managed_authority(
            ledger,
            execution,
            Instant::now() + Duration::from_secs(WINDOW_SECONDS),
        );
        let task_deadline = Cell::new(None);
        let applied: RefCell<Option<AppliedTool<'_>>> = RefCell::new(None);
        let checksum = approved.as_ref().and_then(|a| a.checksum);
        let probe = approved.as_ref().map_or(ProbeKind::Checksum, |value| {
            ProbeKind::from_brief(value.task.brief())
        });
        let current = || {
            if let Some(approved) = approved {
                let authority = require_launch_director(approved.state, approved.director)?;
                if task_deadline.get().is_some_and(|end| Instant::now() >= end) {
                    return Err("retained Claude task exceeded its reviewed deadline".into());
                }
                if let Some((review, _)) = checksum {
                    ledger.require_claude_tool_release(review)?;
                    if let Some(tool) = applied.borrow().as_ref() {
                        tool.require_use(&authority)?;
                    }
                }
            }
            if bridge.as_ref().is_some_and(|bridge| !bridge.active())
                || (*foreground_required && !foreground(terminal.as_raw_fd()))
            {
                return Err("operator terminal is no longer in the foreground".into());
            }
            authority()
        };
        let broker_fd = broker.as_raw_fd();
        let mut link = relay::GuardedBroker::new(broker, &current)?;
        link.write_all(&[CLAUDE_ATTENDED_LOGIN])?;
        policy.verify_staged(&p::read_bounded_bytes(&mut link)?)?;
        link.write_all(&[REPLY])?;
        if let SessionKind::VolumeProbe(marker, mode) = kind {
            link.write_all(&[4, mode])?;
            link.write_all(&marker)?;
            match p::read::<1>(&mut link)?[0] {
                REPLY => return current(),
                CLAUDE_ATTENDED_FAILED => {
                    return Err(format!(
                        "private volume guest error stage {}",
                        p::read::<1>(&mut link)?[0]
                    )
                    .into());
                }
                _ => {
                    return Err("the guest did not complete the synthetic volume operation".into());
                }
            }
        }
        let browser = !matches!(
            kind,
            SessionKind::DoctorProbe | SessionKind::ReuseProfile | SessionKind::ReuseAssignment
        ) && (cfg!(target_os = "macos") || !live);
        link.write_all(&[match kind {
            SessionKind::DoctorProbe => 3,
            SessionKind::EnrollProfile => {
                if browser {
                    5
                } else {
                    7
                }
            }
            SessionKind::ReuseProfile => 6,
            SessionKind::ReuseAssignment if checksum.is_some() => {
                CLAUDE_ATTENDED_RETAINED_CHECKSUM_MODE
            }
            SessionKind::ReuseAssignment => CLAUDE_ATTENDED_RETAINED_ASSIGNMENT_MODE,
            SessionKind::BrowserProbe | SessionKind::IdleProbe => 2,
            _ => u8::from(browser),
        }])?;
        let mut _forwarder = None;
        if browser {
            let candidate = p::read_bounded_bytes(&mut link)?;
            let url = checked_browser_url(&candidate)
                .ok_or("pinned Claude did not provide a validated sign-in link")?;
            let redirect =
                callback::redirect(url).ok_or("pinned Claude requested an unsupported callback")?;
            let Redirect::Loopback(port) = redirect else {
                return Err("Claude requested a manual sign-in link rather than localhost; automatic callback is unavailable".into());
            };
            current()?;
            // Bind before opening the browser. If either loopback address
            // is busy, do not send a browser to an unrelated listener.
            _forwarder = Some(Forwarder::start(port, host_callback.try_clone()?)?);
            if !live {
                link.write_all(&[REPLY])?;
                if kind == SessionKind::IdleProbe {
                    observe_idle(broker_fd, &current)?;
                }
                verify_synthetic_callback(port).map_err(|error| {
                    let stage = _forwarder
                        .as_ref()
                        .map_or(0, |forwarder| forwarder.stage.load(Ordering::Acquire));
                    format!("localhost callback proof failed at transport stage {stage}: {error}")
                })?;
                return current();
            }
            let opened = open_browser(url, &current)?;
            current()?;
            link.write_all(&[if opened { REPLY } else { 0 }])?;
            if opened {
                eprintln!(
                    "Claude browser launch accepted. Waiting up to five minutes for the localhost callback."
                );
            }
        }
        let mut budget = relay::Budget::default();
        let mut attempt = 0;
        let mut diagnostic = kind == SessionKind::DoctorProbe;
        let mut coding_phase = false;
        let mut assignment_acknowledged = false;
        let mut denied_policy = None;
        let mut route_denied = false;
        let mut refresh_used = false;
        let mut tool_spent = false;
        loop {
            let message = p::read::<1>(&mut link)?[0];
            if route_denied
                && !matches!(
                    message,
                    CLAUDE_ATTENDED_FAILED | CLAUDE_ATTENDED_PROFILE_CLEANED
                )
            {
                return Err("retained Claude continued after a denied network route".into());
            }
            if observed.profile_cleaned
                && !matches!(
                    message,
                    CLAUDE_ATTENDED_FAILED | CLAUDE_ATTENDED_ASSIGNMENT_RESULT
                )
            {
                return Err("retained Claude guest continued after profile cleanup".into());
            }
            match message {
                CLAUDE_ATTENDED_DONE
                    if !diagnostic
                        && !coding_phase
                        && observed.settings.is_none()
                        && matches!(
                            kind,
                            SessionKind::LivePolicy
                                | SessionKind::LiveCoding
                                | SessionKind::ReuseProfile
                                | SessionKind::ReuseAssignment
                        ) =>
                {
                    current()?;
                    if let Some((review, _)) = checksum {
                        // The trusted worker only reaches DONE in this mode
                        // after mounting both disks and verifying the work org.
                        ledger.acknowledge_contractor_oci_mount(execution, review.catalog)?;
                    }
                    drop(_forwarder.take());
                    eprintln!("Claude guest sign-in verified. Checking employer-managed settings.");
                    link.write_all(&[CLAUDE_ATTENDED_DIAGNOSE_POLICY])?;
                    diagnostic = true;
                    attempt = 0;
                    budget = relay::Budget::default();
                }
                CLAUDE_ATTENDED_DONE if approved.is_none() && !diagnostic && !coding_phase => {
                    return current();
                }
                CLAUDE_ATTENDED_POLICY_RESULT if diagnostic => {
                    let status = ManagedSettings::from_wire(p::read::<1>(&mut link)?[0])
                        .ok_or("invalid managed settings diagnostic status")?;
                    if status == ManagedSettings::LoadedWithNewCache && attempt == 0 {
                        return Err(
                            "fresh settings claimed without a reviewed diagnostic connection"
                                .into(),
                        );
                    }
                    observed.settings = Some(status);
                    current()?;
                    if !matches!(
                        kind,
                        SessionKind::LiveCoding
                            | SessionKind::ReuseProfile
                            | SessionKind::ReuseAssignment
                    ) {
                        return Ok(());
                    }
                    if status != ManagedSettings::NotConfigured {
                        if approved.is_some() {
                            denied_policy = Some(status);
                            diagnostic = false;
                            continue;
                        }
                        return Err(format!(
                            "synthetic coding was not launched: {}",
                            status.claim()
                        )
                        .into());
                    }
                    if let Some(approved) = approved {
                        let limit = if checksum.is_some() {
                            CLAUDE_ATTENDED_CHECKSUM_SECONDS
                        } else {
                            40
                        };
                        task_deadline.set(Some(Instant::now() + Duration::from_secs(limit)));
                        current()?;
                        ledger.reserve_director_source(execution, approved.source)?;
                        link.write_all(&[CLAUDE_ATTENDED_RUN_ASSIGNMENT])?;
                        p::write_bounded_bytes(&mut link, &approved.task.encode())?;
                    } else {
                        link.write_all(&[CLAUDE_ATTENDED_RUN_CODING])?;
                    }
                    diagnostic = false;
                    coding_phase = true;
                    attempt = 0;
                    budget = relay::Budget::default();
                    if approved.is_none() {
                        eprintln!("Starting one reviewed synthetic coding turn in the same guest.");
                    }
                }
                CLAUDE_ATTENDED_ASSIGNMENT_ACK
                    if coding_phase && !assignment_acknowledged && attempt == 0 =>
                {
                    let approved = approved
                        .as_ref()
                        .ok_or("unexpected retained Assignment receipt")?;
                    if p::read::<32>(&mut link)? != approved.task.digest() {
                        return Err(
                            "retained Claude guest did not acknowledge the exact Assignment".into(),
                        );
                    }
                    current()?;
                    ledger.acknowledge(execution)?;
                    ledger.acknowledge_director_source(execution)?;
                    assignment_acknowledged = true;
                }
                CLAUDE_ATTENDED_PROFILE_CLEANED if approved.is_some() => {
                    current()?;
                    observed.profile_cleaned = true;
                }
                CLAUDE_ATTENDED_ASSIGNMENT_RESULT
                    if coding_phase
                        && assignment_acknowledged
                        && observed.profile_cleaned
                        && attempt > 0 =>
                {
                    let approved = approved
                        .as_ref()
                        .ok_or("unexpected retained Assignment result")?;
                    let bytes = p::read_bounded_bytes(&mut link)?;
                    let artifact = approved.task.decode_result(&bytes)?;
                    if checksum.is_some() {
                        let source = match probe {
                            ProbeKind::Checksum => format!(
                                "pub const REVIEWED_SHA256: &str = \"{}\";",
                                crate::package_release::digest_hex(&probe.input_sha256())
                            ),
                            ProbeKind::ElfHeader => {
                                area51::contractor_elf_fixture::ARTIFACT.to_owned()
                            }
                        };
                        if applied.borrow().is_none() || artifact != source.as_bytes() {
                            return Err("retained Claude did not return the independently verified tool artifact".into());
                        }
                    }
                    observed.artifact = Some(artifact);
                    return current();
                }
                CLAUDE_ATTENDED_CODING_RESULT
                    if approved.is_none() && coding_phase && attempt > 0 =>
                {
                    let artifact = p::read_bounded_bytes(&mut link)?;
                    if artifact != coding::EXPECTED.as_bytes() {
                        return Err(
                            "guest artifact was not the exact reviewed synthetic result".into()
                        );
                    }
                    observed.artifact = Some(artifact);
                    return current();
                }
                CLAUDE_ATTENDED_FAILED => {
                    let stage = p::read::<1>(&mut link)?[0];
                    if route_denied {
                        return Err(
                            "retained Claude requested a route outside its approved phase".into(),
                        );
                    }
                    if let Some(status) = denied_policy {
                        return Err(format!(
                            "retained Claude task was not launched: {}",
                            status.claim()
                        )
                        .into());
                    }
                    let detail = match stage {
                        1 => "the guest could not prepare its reviewed terminal",
                        2 => "the guest login process failed",
                        3 => "the guest login expired",
                        4 => "the dedicated terminal disconnected",
                        5 => "the guest TLS relay failed",
                        6 => "Claude did not complete its native login",
                        7 => "Claude did not verify the reviewed work organization",
                        8 => "the guest could not complete the browser handoff",
                        9 => "the guest exceeded its approved provider connection scope",
                        10 => "the guest could not accept a provider connection",
                        11 => "the guest managed-settings diagnostic failed",
                        12 => "Claude Code did not produce the verified synthetic artifact",
                        13 => {
                            "the guest could not safely open or commit its private Claude profile"
                        }
                        _ => "the guest rejected the login",
                    };
                    let callback = _forwarder.as_ref().map_or("not enabled", |forwarder| {
                        match forwarder.stage.load(Ordering::Acquire) {
                            1 => "browser connected but guest not confirmed",
                            2 => "connected to Claude Code in the guest",
                            3 => "guest listener unavailable",
                            _ => "no browser request received",
                        }
                    });
                    return Err(format!(
                        "{detail} (callback: {callback}, prior TLS connections: {attempt})"
                    )
                    .into());
                }
                CLAUDE_ATTENDED_CONNECT
                    if live
                        && denied_policy.is_none()
                        && (approved.is_none() || !coding_phase || assignment_acknowledged)
                        && attempt
                            < if diagnostic || coding_phase {
                                CLAUDE_ATTENDED_POLICY_CONNECTIONS
                            } else {
                                CLAUDE_ATTENDED_LOGIN_CONNECTIONS
                            } =>
                {
                    attempt += 1;
                    let connect = p::read_bounded_bytes(&mut link)?;
                    let hello = p::read_bounded_bytes(&mut link)?;
                    let restricted = diagnostic
                        || coding_phase
                        || matches!(
                            kind,
                            SessionKind::ReuseProfile | SessionKind::ReuseAssignment
                        );
                    let pre_task_refresh = checksum.is_some()
                        && diagnostic
                        && !coding_phase
                        && !assignment_acknowledged;
                    let route = route_for(&connect, &hello).filter(|route| {
                        phase_route_allowed(route, restricted, pre_task_refresh, refresh_used)
                    });
                    let Some(route) = route else {
                        if approved.is_some() {
                            // No DNS or socket was opened. Let the trusted worker
                            // clean and unmount its private profile after denial.
                            link.write_all(&[CLAUDE_EGRESS_DENIED])?;
                            route_denied = true;
                            continue;
                        }
                        return Err(
                            "Claude Code requested a route outside its reviewed phase".into()
                        );
                    };
                    if pre_task_refresh && route == CLAUDE_ATTENDED_REFRESH_AUTHORITY {
                        refresh_used = true;
                        eprintln!(
                            "Admitted one reviewed task-free Claude account refresh before policy admission."
                        );
                    }
                    // The guest cannot provide a peer address or add a
                    // destination. Reject every non-public DNS result
                    // before opening a socket and use the chosen IP once.
                    let peer = resolve(route)?;
                    current()?;
                    let mut socket = TcpStream::connect_timeout(&peer, Duration::from_secs(3))?;
                    socket.set_nonblocking(false)?;
                    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
                    current()?;
                    budget.account(hello.len())?;
                    socket.write_all(&hello)?;
                    link.write_all(&[CLAUDE_EGRESS_ACCEPTED])?;
                    if let (Some(approved), Some((review, image)), true) =
                        (approved, checksum, coding_phase && assignment_acknowledged)
                    {
                        relay::run_attended_with_tool(
                            &mut link,
                            &socket,
                            &mut budget,
                            &current,
                            &mut tool_spent,
                            &mut |link| {
                                let request =
                                    contractor_environment::read_request_body_for(link, probe)?;
                                let authority =
                                    require_launch_director(approved.state, approved.director)?;
                                ledger.require_claude_tool_release(review)?;
                                ledger.require_contractor_oci_mount(execution, review.catalog)?;
                                let deadline = task_deadline
                                    .get()
                                    .ok_or("retained Claude tool has no deadline")?;
                                let binding = ToolActivation {
                                    scope: ToolScope {
                                        assignment: review.assignment,
                                        director: review.director,
                                        execution: execution.try_into()?,
                                        requester: Requester::Worker,
                                    },
                                    policy: review.recipient,
                                    expires_at: Some(review.expires_at),
                                };
                                let tool = match probe {
                                    ProbeKind::Checksum => {
                                        let held =
                                            contractor_environment::activate_with_director_on(
                                                link, authority, image, binding, &request, deadline,
                                            )?;
                                        let authority = require_launch_director(
                                            approved.state,
                                            approved.director,
                                        )?;
                                        held.release_to_claude(
                                            &authority, ledger, review, execution, link,
                                        )?
                                    }
                                    ProbeKind::ElfHeader => {
                                        let held =
                                            contractor_environment::activate_elf_with_director(
                                                link, authority, image, binding, &request, deadline,
                                            )?;
                                        let authority = require_launch_director(
                                            approved.state,
                                            approved.director,
                                        )?;
                                        held.release_to_claude(
                                            &authority, ledger, review, execution, link,
                                        )?
                                    }
                                };
                                applied.replace(Some(tool));
                                Ok(())
                            },
                        )?;
                    } else {
                        relay::run_attended(&mut link, &socket, &mut budget, &current)?;
                    }
                }
                CLAUDE_ATTENDED_CONNECT => {
                    return Err("attended Claude connection allowance exhausted".into());
                }
                _ => return Err("unexpected attended Claude login message".into()),
            }
        }
    }
}

struct TerminalBridge {
    slave: File,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl TerminalBridge {
    fn start(terminal: Option<&File>) -> io::Result<Self> {
        let (mut master, slave) = super::direct_terminal::synthetic_terminal()?;
        let mut terminal = terminal.map(File::try_clone).transpose()?;
        let stop = Arc::new(AtomicBool::new(false));
        let running = Arc::clone(&stop);
        let deadline = Instant::now() + Duration::from_secs(CLAUDE_ATTENDED_SECONDS);
        let worker = thread::spawn(move || {
            let active = || !running.load(Ordering::Acquire) && Instant::now() < deadline;
            let result = (|| -> io::Result<()> {
                while active() {
                    let (input, output) = if let Some(terminal) = terminal.as_mut() {
                        (
                            terminal_hop(terminal, &mut master, &active)?,
                            terminal_hop(&mut master, terminal, &active)?,
                        )
                    } else {
                        (false, terminal_hop(&mut master, &mut io::sink(), &active)?)
                    };
                    if !input && !output {
                        thread::sleep(Duration::from_millis(30));
                    }
                }
                Ok(())
            })();
            let _ = result; // Never log raw terminal data.
            running.store(true, Ordering::Release);
        });
        Ok(Self {
            slave,
            stop,
            worker: Some(worker),
        })
    }

    fn active(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
    }
}

impl Drop for TerminalBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn terminal_hop(
    source: &mut File,
    destination: &mut impl Write,
    active: &impl Fn() -> bool,
) -> io::Result<bool> {
    let mut bytes = [0; 1024];
    let size = match source.read(&mut bytes) {
        Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
        Ok(size) => size,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    let mut pending = &bytes[..size];
    while !pending.is_empty() {
        let n = callback::retry(active, || destination.write(pending))?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        pending = &pending[n..];
    }
    Ok(true)
}

struct Forwarder {
    stage: Arc<AtomicU8>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Forwarder {
    fn start(port: u16, mut channel: UnixStream) -> io::Result<Self> {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let v6 = match TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
            Ok(listener) => Some(listener),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
                ) =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        v4.set_nonblocking(true)?;
        if let Some(v6) = &v6 {
            v6.set_nonblocking(true)?;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stage = Arc::new(AtomicU8::new(0));
        let progress = Arc::clone(&stage);
        let running = Arc::clone(&stop);
        let deadline = Instant::now() + Duration::from_secs(WINDOW_SECONDS);
        let worker = thread::spawn(move || {
            let active = || !running.load(Ordering::Acquire) && Instant::now() < deadline;
            let accepted = wait_for_browser(&v4, v6.as_ref(), &active);
            // The CLI callback is one-shot. Close both listening sockets
            // immediately, leaving only the selected browser connection.
            drop((v4, v6));
            if let Ok(tcp) = accepted
                && callback::retry(&active, || channel.write(&[REPLY])).is_ok_and(|n| n == 1)
            {
                progress.store(1, Ordering::Release);
                let mut ready = [0; 1];
                if callback::retry(&active, || channel.read(&mut ready)).is_ok_and(|n| n == 1)
                    && ready == [REPLY]
                {
                    progress.store(2, Ordering::Release);
                    let _ = callback::relay(&tcp, &channel, &channel, active);
                } else if ready == [CLAUDE_ATTENDED_FAILED] {
                    progress.store(3, Ordering::Release);
                }
            }
        });
        Ok(Self {
            stage,
            stop,
            worker: Some(worker),
        })
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn wait_for_browser(
    v4: &TcpListener,
    v6: Option<&TcpListener>,
    active: &impl Fn() -> bool,
) -> io::Result<TcpStream> {
    let mut pending = Vec::<TcpStream>::new();
    callback::retry(active, || {
        for listener in std::iter::once(v4).chain(v6) {
            match listener.accept() {
                Ok((tcp, peer)) if peer.ip().is_loopback() => {
                    tcp.set_nonblocking(true)?;
                    if pending.len() == 4 {
                        pending.remove(0);
                    }
                    pending.push(tcp);
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        // Browsers can preconnect or race IPv4 and IPv6. Don't spend the
        // one-shot callback on an empty connection. Do not consume any bytes.
        let mut index = 0;
        while index < pending.len() {
            match pending[index].peek(&mut [0; 1]) {
                Ok(0) => {
                    pending.swap_remove(index);
                }
                Ok(_) => return Ok(pending.swap_remove(index)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => index += 1,
                Err(_) => {
                    pending.swap_remove(index);
                }
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    })
}

fn verify_synthetic_callback(port: u16) -> Result<()> {
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let _preconnect = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2))?;
    let mut browser = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2))?;
    browser.set_read_timeout(Some(Duration::from_secs(4)))?;
    browser.set_write_timeout(Some(Duration::from_secs(2)))?;
    // Intentionally wrong state. The native CLI must reject it locally
    // before any token exchange. No provider relay is active in this probe.
    write!(
        browser,
        "GET /callback?code=fixture&state=invalid HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
    )?;
    let mut prefix = [0; 12];
    browser
        .read_exact(&mut prefix)
        .map_err(|e| format!("timed loopback proof could not read Claude's response: {e}"))?;
    if !matches!(&prefix, b"HTTP/1.1 400" | b"HTTP/1.1 403" | b"HTTP/1.1 404") {
        return Err("Claude did not reject the synthetic callback".into());
    }
    Ok(())
}

fn observe_idle(fd: libc::c_int, current: &impl Fn() -> Result<()>) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline {
        current()?;
        let mut interest = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized pollfd for the current live broker.
        match unsafe { libc::poll(&raw mut interest, 1, 200) } {
            0 => {}
            -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            -1 => return Err(io::Error::last_os_error().into()),
            _ => {
                return Err(
                    "Claude idle rehearsal saw unexpected broker traffic or guest exit".into(),
                );
            }
        }
    }
    current()
}

fn checked_browser_url(bytes: &[u8]) -> Option<&str> {
    if bytes.len() > CLAUDE_BROWSER_URL_LIMIT {
        return None;
    }
    let url = std::str::from_utf8(bytes).ok()?;
    if !super::destinations::permits_browser_origin(url) {
        return None;
    }
    let (_, query) = url.split_once('?')?;
    let mut names = std::collections::BTreeSet::new();
    let (mut response, mut challenge, mut state, mut client) = (false, false, false, false);
    for field in query.split('&') {
        let (name, value) = field.split_once('=')?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !names.insert(name)
        {
            return None;
        }
        match name {
            "response_type" => response = value == "code",
            "code_challenge" => challenge = is_pkce_value(value),
            "state" => state = is_pkce_value(value),
            "client_id" => client = !value.is_empty(),
            // Claude's login link can have a boolean manual code hint.
            // It must not contain a returned authorization code.
            "code" if value != "true" => return None,
            "access_token" | "id_token" | "refresh_token" | "code_verifier" | "session_token" => {
                return None;
            }
            _ => {}
        }
    }
    (response && challenge && state && client).then_some(url)
}

fn is_pkce_value(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

#[cfg(target_os = "macos")]
fn open_browser(url: &str, current: &impl Fn() -> Result<()>) -> Result<bool> {
    use std::process::{Command, Stdio};
    current()?;
    let mut child = Command::new("/usr/bin/open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let result = (|| -> Result<bool> {
        loop {
            current()?;
            if let Some(status) = child.try_wait()? {
                return Ok(status.success());
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    if !matches!(result, Ok(true)) {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(not(target_os = "macos"))]
fn open_browser(_: &str, _: &impl Fn() -> Result<()>) -> Result<bool> {
    Ok(false)
}

fn route_for(connect: &[u8], hello: &[u8]) -> Option<&'static str> {
    ROUTES.into_iter().find(|route| {
        allowed_connect(connect, route)
            && allowed_hello(hello, route.strip_suffix(":443").expect("explicit port"))
    })
}

fn phase_route_allowed(
    route: &str,
    restricted: bool,
    task_free_refresh: bool,
    refresh_spent: bool,
) -> bool {
    match route {
        "api.anthropic.com:443" => true,
        CLAUDE_ATTENDED_REFRESH_AUTHORITY => !restricted || (task_free_refresh && !refresh_spent),
        _ => false,
    }
}

fn resolve(route: &str) -> Result<SocketAddr> {
    let mut peers = route.to_socket_addrs()?;
    let first = peers
        .next()
        .filter(|addr| public_ip(addr.ip()))
        .ok_or("reviewed Claude destination yielded no usable public address")?;
    if peers.any(|addr| !public_ip(addr.ip())) {
        return Err("reviewed Claude destination yielded a non-public address".into());
    }
    Ok(first)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0 | 2)
                    | (192, 168, _)
                    | (198, 18..=19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            )
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (a & 0xe000) == 0x2000 && (a, b) != (0x2001, 0xdb8)
        }
    }
}

struct Terminal {
    file: File,
    original: libc::termios,
}

impl Terminal {
    fn open() -> Result<Self> {
        if !io::IsTerminal::is_terminal(&io::stdin()) || !io::IsTerminal::is_terminal(&io::stdout())
        {
            return Err("attended Claude login needs a foreground terminal, not a pipe".into());
        }
        let mut name = [0; 1024];
        // SAFETY: ttyname_r writes a NUL-terminated name into this live buffer
        // on success. Opening the concrete terminal keeps a separate file
        // description and avoids forwarding the indirect /dev/tty device.
        let error = unsafe { libc::ttyname_r(libc::STDIN_FILENO, name.as_mut_ptr(), name.len()) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error).into());
        }
        let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(std::ffi::OsStr::from_bytes(name.to_bytes()))?;
        let fd = file.as_raw_fd();
        if !foreground(fd) {
            return Err("attended Claude login must own its controlling terminal".into());
        }
        let mut original = MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr initializes the live output value on success.
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let original = unsafe { original.assume_init() };
        let mut raw = original;
        // SAFETY: this changes only the selected foreground tty attributes.
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const raw) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self { file, original })
    }
}

fn foreground(fd: libc::c_int) -> bool {
    // SAFETY: these calls only query terminal and process group identity.
    unsafe { libc::tcgetpgrp(fd) == libc::getpgrp() }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        if foreground(self.file.as_raw_fd()) {
            // SAFETY: restore only the selected terminal with its saved settings.
            unsafe {
                libc::tcsetattr(
                    self.file.as_raw_fd(),
                    libc::TCSAFLUSH,
                    &raw const self.original,
                )
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignment_blocks_managed_policy_and_records_only_exact_staging_acknowledgement()
    -> Result<()> {
        use crate::ledger::AssignmentGrants;
        use area51::capsule::{SourceFile, SourceRevision};

        for (status, exact_ack) in [
            (ManagedSettings::Loaded, false),
            (ManagedSettings::NotConfigured, false),
            (ManagedSettings::NotConfigured, true),
        ] {
            let temp = tempfile::tempdir()?;
            let state = temp.path().join("state");
            crate::director::report(Some(&state), true)?;
            let state = VerifiedStateLease::acquire(&state, false)?;
            let mut ledger = Ledger::create_or_open(&state.path)?;
            let scope = Scope {
                program: "Synthetic",
                cell: "Test",
            };
            ledger.create_program(scope.program)?;
            ledger.create_cell(scope.program, scope.cell)?;
            let target = SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            };
            let capsule = TaskCapsule::new(117, target, "Echo harmless synthetic source.")?;
            ledger.publish_source(scope, target, "pub const SYNTHETIC: i32 = 1;")?;
            let source = ledger.reviewable_source(scope, target)?;
            ledger.approve_director_assignment(
                &capsule,
                scope,
                &[4; 32],
                AssignmentGrants {
                    source_input: Some(&source),
                    ..Default::default()
                },
            )?;
            let execution = ledger.begin_director_execution(
                &capsule,
                scope,
                std::process::id(),
                "a51-claude00",
                None,
            )?;
            let task = ClaudeAssignment::new(&capsule, &source.body)?;
            let task_digest = task.digest();
            let staged = task.encode();
            let policy = ReviewedOrganizationPolicy::new("4618b16c-47b0-4928-a323-f06bdfb074f5")?;
            let policy_bytes = policy.staged_bytes().to_vec();
            let (mut broker, mut guest) = UnixStream::pair()?;
            let (_callback_guest, callback_host) = UnixStream::pair()?;
            let terminal = File::open("/dev/null")?;
            let mut observed = Observation::default();
            thread::scope(|thread| -> Result<()> {
                guest.set_read_timeout(Some(Duration::from_secs(2)))?;
                let simulated = thread.spawn(move || -> io::Result<()> {
                    p::expect(&mut guest, CLAUDE_ATTENDED_LOGIN)?;
                    p::write_bounded_bytes(&mut guest, &policy_bytes)?;
                    p::expect(&mut guest, REPLY)?;
                    p::expect(&mut guest, CLAUDE_ATTENDED_RETAINED_ASSIGNMENT_MODE)?;
                    guest.write_all(&[CLAUDE_ATTENDED_DONE])?;
                    p::expect(&mut guest, CLAUDE_ATTENDED_DIAGNOSE_POLICY)?;
                    guest.write_all(&[CLAUDE_ATTENDED_POLICY_RESULT, status as u8])?;
                    if status == ManagedSettings::NotConfigured {
                        p::expect(&mut guest, CLAUDE_ATTENDED_RUN_ASSIGNMENT)?;
                        assert_eq!(p::read_bounded_bytes(&mut guest)?, staged);
                        guest.write_all(&[CLAUDE_ATTENDED_ASSIGNMENT_ACK])?;
                        guest.write_all(if exact_ack { &task_digest } else { &[0; 32] })?;
                        if !exact_ack {
                            return Ok(());
                        }
                    }
                    guest.write_all(&[CLAUDE_ATTENDED_PROFILE_CLEANED, CLAUDE_ATTENDED_FAILED, 12])
                });
                let result = SessionExchange {
                    policy: &policy,
                    terminal: &terminal,
                    bridge: None,
                    foreground_required: false,
                    host_callback: &callback_host,
                    kind: SessionKind::ReuseAssignment,
                    approved: Some(ApprovedExchange {
                        task: &task,
                        source: &source,
                        state: &state.path,
                        director: state.identity,
                        checksum: None,
                    }),
                }
                .run(&mut broker, &ledger, execution, &mut observed);
                simulated
                    .join()
                    .map_err(|_| "simulated Claude guest panicked")??;
                assert!(result.is_err());
                Ok(())
            })?;
            assert_eq!(
                observed.profile_cleaned,
                status == ManagedSettings::Loaded || exact_ack
            );
            assert!(observed.artifact.is_none());
            let disclosed = ledger.source_disclosure(execution)?;
            assert_eq!(
                disclosed.as_ref().map(|(_, acknowledged)| *acknowledged),
                (status == ManagedSettings::NotConfigured).then_some(exact_ack)
            );
        }
        Ok(())
    }

    #[test]
    fn browser_handoff_accepts_initiation_only_on_the_exact_vendor_origins() {
        let query = "code=true&client_id=fixture&response_type=code&code_challenge=synthetic-code-challenge_0123456789&state=fixture-login-state_012345";
        for origin in ["https://claude.ai", "https://claude.com"] {
            let url = format!("{origin}/oauth/authorize?{query}");
            assert_eq!(checked_browser_url(url.as_bytes()), Some(url.as_str()));
        }
        for bad in [
            format!("https://claude.ai.evil.invalid/oauth/authorize?{query}"),
            format!("http://claude.ai/oauth/authorize?{query}"),
            format!("https://claude.ai:443/oauth/authorize?{query}"),
            format!("https://claude.ai@evil.invalid/oauth/authorize?{query}"),
            format!("https://claude.ai/oauth/authorize?{query}#fragment"),
            format!("https://claude.ai/oauth/authorize?{query}&access_token=fixture"),
            format!("https://claude.ai/oauth/authorize?{query}&%63ode=fixture"),
            format!(
                "https://claude.ai/oauth/authorize?{}",
                query.replace("code=true", "code=returned-code")
            ),
            format!(
                "https://claude.ai/oauth/authorize?{}",
                query.replace("response_type=code&", "")
            ),
        ] {
            assert_eq!(checked_browser_url(bad.as_bytes()), None);
        }
    }

    #[test]
    fn attended_plan_binds_exact_org_and_omits_task_and_credential_custody() {
        let org = "4618b16c-47b0-4928-a323-f06bdfb074f5";
        let (_, first) = plan(org, AttendedPurpose::Login).unwrap();
        let (_, second) = plan(
            "6a89a8c9-ced8-4512-94e1-eab0e4b88563",
            AttendedPurpose::Login,
        )
        .unwrap();
        assert_ne!(first, second);
        assert!(plan(CLAUDE_TERMINAL_ORG, AttendedPurpose::Login).is_err());
        let value: serde_json::Value = serde_json::from_slice(&first).unwrap();
        assert_eq!(value["organization"], org);
        assert_eq!(value["task_data"], false);
        assert_eq!(value["retains_guest_account"], false);
        assert_eq!(value["guest_tls_destinations"], serde_json::json!(ROUTES));
    }

    #[test]
    fn synthetic_coding_has_its_own_review_and_exact_data() {
        let org = "4618b16c-47b0-4928-a323-f06bdfb074f5";
        let (_, login) = plan(org, AttendedPurpose::Login).unwrap();
        let (_, policy) = plan(org, AttendedPurpose::Policy).unwrap();
        let (_, coding) = plan(org, AttendedPurpose::Coding).unwrap();
        assert_ne!(Sha256::digest(&coding), Sha256::digest(&login));
        assert_ne!(Sha256::digest(&coding), Sha256::digest(&policy));
        let body: serde_json::Value = serde_json::from_slice(&coding).unwrap();
        assert_eq!(body["synthetic_coding"]["source"], coding::SOURCE);
        assert_eq!(body["synthetic_coding"]["instruction"], coding::INSTRUCTION);
        assert_eq!(body["synthetic_coding"]["project_data"], false);
        assert_eq!(body["synthetic_coding"]["max_turns"], 1);
        assert_eq!(body["synthetic_coding"]["tools"], serde_json::json!([]));
        assert_eq!(body["retains_guest_account"], false);
    }

    #[test]
    fn retained_refresh_is_single_and_never_allowed_in_coding() {
        let refresh = CLAUDE_ATTENDED_REFRESH_AUTHORITY;
        assert!(phase_route_allowed(refresh, true, true, false));
        assert!(!phase_route_allowed(refresh, true, true, true));
        assert!(!phase_route_allowed(refresh, true, false, false));
        assert!(phase_route_allowed(
            "api.anthropic.com:443",
            true,
            false,
            true
        ));
        for other in [
            "claude.ai:443",
            "platform.claude.com:444",
            "mcp-proxy.anthropic.com:443",
        ] {
            assert!(!phase_route_allowed(other, true, true, false));
        }
    }

    #[test]
    fn provider_peer_rejects_internal_and_mapped_addresses() {
        for ip in [
            "127.0.0.1",
            "192.168.1.2",
            "169.254.169.254",
            "100.64.1.2",
            "::1",
            "fc00::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_ip("8.8.8.8".parse().unwrap()));
        assert!(public_ip("2606:4700::1".parse().unwrap()));
    }
}
