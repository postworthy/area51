//! Runtime bindings and installed conformance evidence.

use std::{
    env,
    ffi::{CStr, OsStr},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result, director, host, krun,
    package_release::{self, InstalledGeneration, ReleasePurpose},
    poc,
};

pub(crate) mod activation;
pub(crate) mod authority;
pub(crate) mod deployment;
#[cfg(any(target_os = "macos", test))]
mod helper_entitlements;
pub(crate) mod lifecycle;
use lifecycle::ClockSample;

const SCHEMA: u32 = 5;
pub(crate) const POLICY: u32 = 11;
const MAX_AGE_SECONDS: u64 = 24 * 60 * 60;
const MAX_RECORD_BYTES: u64 = 16 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const GUEST_IPV4_CHECK: &str = "managed-guest-ipv4-loopback-and-main-route-boundary-v1";
const GUEST_IPV6_CHECK: &str = "managed-guest-ipv6-loopback-and-route-boundary-v1";
const GUEST_UDP_ROUTE_LOOKUP_CHECK: &str = "managed-guest-fixed-udp-route-lookup-denial-v1";
const GUEST_MANAGEMENT_DEVICES_CHECK: &str = "managed-guest-management-devices-and-broker-v1";
const VMM_RSS_ADMISSION_CHECK: &str = "managed-vmm-rss-at-broker-admission-v1";
const NATIVE_VMM_RSS_DENIAL_CHECK: &str = "managed-native-vmm-live-rss-denial-v1";
const NATIVE_VMM_RSS_WATCHDOG_CHECK: &str = "managed-native-vmm-rss-watchdog-cutoff-v1";
const EXPANDED_VMM_RSS_WATCHDOG_CHECK: &str = "managed-expanded-vmm-rss-watchdog-cutoff-v1";
const EXPANDED_PROFILE_CREDENTIAL_CHECK: &str = "managed-expanded-profile-credential-boundary-v1";
#[cfg(target_os = "macos")]
const HELPER_ENTITLEMENTS_CHECK: &str = "macos-signed-helper-exact-entitlements-v1";
#[cfg(target_os = "linux")]
const KERNEL_ENFORCEMENT_CHECK: &str = "linux-managed-kernel-enforcement-prerequisites-v1";
#[cfg(target_os = "linux")]
const LINUX_VIRTIO_BROKER_CHECK: &str = "linux-managed-guest-virtio-broker-open-denial-v1";
const PASSED_CHECKS: &[&str] = &[
    "runtime-preflight-v1",
    "managed-native-worker-and-host-authority-smoke-v6",
    "managed-native-sibling-guest-canary-v1",
    "managed-native-vmm-resource-observation-v1",
    "managed-director-exit-and-lease-recovery-v6",
    "managed-native-credential-boundary-v7",
    "managed-native-host-shared-memory-boundary-v1",
    "managed-native-host-system-v-shared-memory-v1",
    GUEST_IPV6_CHECK,
    GUEST_IPV4_CHECK,
    GUEST_UDP_ROUTE_LOOKUP_CHECK,
    GUEST_MANAGEMENT_DEVICES_CHECK,
    VMM_RSS_ADMISSION_CHECK,
    NATIVE_VMM_RSS_DENIAL_CHECK,
    NATIVE_VMM_RSS_WATCHDOG_CHECK,
    "managed-native-post-receipt-reciprocal-sibling-canary-v1",
    #[cfg(target_os = "macos")]
    "macos-managed-native-broker-after-idle-v1",
    #[cfg(target_os = "macos")]
    "macos-managed-native-sampled-vmm-cpu-cutoff-v1",
    #[cfg(target_os = "macos")]
    HELPER_ENTITLEMENTS_CHECK,
    #[cfg(target_os = "linux")]
    KERNEL_ENFORCEMENT_CHECK,
    #[cfg(target_os = "linux")]
    LINUX_VIRTIO_BROKER_CHECK,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ProfileKind {
    Native,
    Codex,
    Assembly,
}

const HANDOFF_PROFILES: [ProfileKind; 3] = [
    ProfileKind::Native,
    ProfileKind::Codex,
    ProfileKind::Assembly,
];

impl ProfileKind {
    pub(crate) fn parse(value: &OsStr) -> Result<Self> {
        match value.to_str() {
            Some("native") => Ok(Self::Native),
            Some("codex") => Ok(Self::Codex),
            Some("assembly") => Ok(Self::Assembly),
            _ => Err("conformance profile must be native, codex or assembly".into()),
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::Native => "conformance.json",
            Self::Codex => "conformance-codex.json",
            Self::Assembly => "conformance-assembly.json",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Codex => "codex",
            Self::Assembly => "assembly",
        }
    }

    fn checks(self) -> &'static [&'static str] {
        match self {
            Self::Native => PASSED_CHECKS,
            Self::Codex => &[
                "managed-codex-host-and-guest-boundary-v1",
                GUEST_IPV6_CHECK,
                GUEST_IPV4_CHECK,
                GUEST_UDP_ROUTE_LOOKUP_CHECK,
                GUEST_MANAGEMENT_DEVICES_CHECK,
                VMM_RSS_ADMISSION_CHECK,
                EXPANDED_VMM_RSS_WATCHDOG_CHECK,
                EXPANDED_PROFILE_CREDENTIAL_CHECK,
                "managed-codex-crossed-artifact-denial-v1",
                "managed-native-codex-reciprocal-private-canary-v1",
                "managed-codex-structured-artifact-and-reap-v1",
                #[cfg(target_os = "macos")]
                "macos-managed-codex-configured-sampled-vmm-cpu-cutoff-v2",
                #[cfg(target_os = "macos")]
                HELPER_ENTITLEMENTS_CHECK,
                #[cfg(target_os = "linux")]
                KERNEL_ENFORCEMENT_CHECK,
                #[cfg(target_os = "linux")]
                LINUX_VIRTIO_BROKER_CHECK,
            ],
            Self::Assembly => &[
                "managed-assembly-host-and-guest-boundary-v1",
                GUEST_IPV6_CHECK,
                GUEST_IPV4_CHECK,
                GUEST_UDP_ROUTE_LOOKUP_CHECK,
                GUEST_MANAGEMENT_DEVICES_CHECK,
                VMM_RSS_ADMISSION_CHECK,
                EXPANDED_VMM_RSS_WATCHDOG_CHECK,
                EXPANDED_PROFILE_CREDENTIAL_CHECK,
                "managed-native-assembly-reciprocal-private-canary-v1",
                "managed-assembly-exact-overlay-and-staging-v1",
                "managed-assembly-five-cases-and-reap-v1",
                #[cfg(target_os = "macos")]
                "macos-managed-assembly-configured-sampled-vmm-cpu-cutoff-v2",
                #[cfg(target_os = "macos")]
                HELPER_ENTITLEMENTS_CHECK,
                #[cfg(target_os = "linux")]
                KERNEL_ENFORCEMENT_CHECK,
                #[cfg(target_os = "linux")]
                LINUX_VIRTIO_BROKER_CHECK,
            ],
        }
    }
}

#[cfg(target_os = "macos")]
const MANAGED_FILES: &[&str] = &[
    "area51-vmm.app/Contents/Info.plist",
    "area51-vmm.app/Contents/MacOS/area51-vmm",
    "area51-vmm.app/Contents/_CodeSignature/CodeResources",
    "area51-vmm.app/Contents/Resources/area51-worker",
    "area51-vmm.app/Contents/Frameworks/libkrun.1.19.8.dylib",
    "area51-vmm.app/Contents/Frameworks/libkrunfw.5.6.2.dylib",
];
#[cfg(target_os = "linux")]
const MANAGED_FILES: &[&str] = &[];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Host {
    os: String,
    arch: String,
    product_version: String,
    kernel_release: String,
    kernel_build: String,
    boot_session: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    host: Host,
    backend: String,
    installation: PathBuf,
    package_manifest: [u8; 32],
    executable: [u8; 32],
    runtime: [u8; 32],
    firmware: [u8; 32],
    guest_worker: [u8; 32],
    managed_files: Vec<[u8; 32]>,
    profile: Profile,
    payload_digest: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Profile {
    name: String,
    vcpus: u8,
    memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_rss_admission_kib: Option<u32>,
    filesystem: String,
    network: String,
    broker_port: Option<u32>,
    time_limit: String,
    host_confinement: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Scope {
    SyntheticOnly,
    NativeQualificationCandidate,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    schema: u32,
    policy: u32,
    scope: Scope,
    kind: ProfileKind,
    director: [u8; 16],
    collected_at: u64,
    #[serde(default)]
    clock_sample: Option<ClockSample>,
    binding: Binding,
    passed_checks: Vec<String>,
}

const NATIVE_CANDIDATE_RECORD: &str = "conformance-native-qualification-candidate.json";

pub(crate) fn record(state: &Path, kind: ProfileKind) -> Result<()> {
    record_profile(state, kind, Scope::SyntheticOnly, kind.file())
}

pub(crate) fn record_native_candidate(state: &Path) -> Result<()> {
    record_profile(
        state,
        ProfileKind::Native,
        Scope::NativeQualificationCandidate,
        NATIVE_CANDIDATE_RECORD,
    )
}

fn record_profile(state: &Path, kind: ProfileKind, scope: Scope, filename: &str) -> Result<()> {
    let (approved_state, approved_identity) =
        director::with_verified_state(state, false, |directory, identity| {
            Ok((directory.to_owned(), identity))
        })?;
    let started = ClockSample::current()?;
    let (binding, installation) = Binding::verified_profile(kind)?;
    check_host_prerequisites()?;

    // The recovery checks terminate a fixture Director. Use separate, newly
    // initialized state so recovery cannot encounter the operator's live runs.
    let fixture = tempfile::Builder::new()
        .prefix("a51c-")
        .tempdir_in("/tmp")?;
    let fixture_state = fixture.path().join("state");
    director::report(Some(&fixture_state), true)?;
    match kind {
        ProfileKind::Native => {
            let bundle = binding.installation.join("runtime");
            let worker = binding.installation.join("area51-worker");
            poc::test_shared_memory_boundary(&bundle, &worker, &fixture_state)?;
            poc::check_runtime(&bundle)?;
            poc::managed_run(&bundle, &worker, &fixture_state)?;
            poc::test_scratch_recovery(&fixture_state, &bundle, &worker)?;
            poc::test_credential_boundary(&bundle, &worker, &fixture_state)?;
        }
        ProfileKind::Codex => crate::director_assignment::contractor::conformance_probe(
            &fixture_state,
            &installation,
        )?,
        ProfileKind::Assembly => {
            poc::managed_assembly_conformance(
                &fixture_state,
                &installation,
                &verify_installed_assembly_compiler(&installation)?,
            )?;
        }
    }
    let scratch = crate::scratch::ScratchRoot::open(&fixture_state)?;
    if scratch.recover()? != crate::scratch::Recovery::default() {
        return Err("conformance left a managed scratch lease or directory".into());
    }
    fixture.close()?;

    director::with_verified_state(state, true, |directory, identity| {
        if (directory, identity) != (approved_state.as_path(), approved_identity) {
            return Err("Director identity or state changed during conformance collection".into());
        }
        let current = Binding::in_generation(&installation.generation)?;
        let verified = verify_native_binding(&current, Arc::clone(&installation.generation))?;
        if current.with_profile(kind, &verified)? != binding {
            return Err("installation or host changed during conformance collection".into());
        }
        check_host_prerequisites()?;
        let clock_sample = ClockSample::current()?;
        started.require_current(clock_sample, MAX_AGE_SECONDS)?;
        let evidence = Evidence {
            schema: SCHEMA,
            policy: POLICY,
            scope,
            kind,
            director: identity,
            collected_at: clock_sample.epoch_seconds(),
            clock_sample: Some(clock_sample),
            binding,
            passed_checks: kind
                .checks()
                .iter()
                .map(|&check| check.to_owned())
                .collect(),
        };
        let mut staged = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(staged.as_file_mut(), &evidence)?;
        staged.write_all(b"\n")?;
        staged.as_file().sync_all()?;
        staged.persist(directory.join(filename))?;
        File::open(directory)?.sync_all()?;
        match evidence.scope {
            Scope::SyntheticOnly => println!(
                "Recorded {} synthetic conformance. Protected operation remains disabled.",
                kind.label()
            ),
            Scope::NativeQualificationCandidate => println!(
                "Recorded Native qualification candidate checks. Protected operation remains disabled."
            ),
        }
        Ok(())
    })
}

pub(crate) fn inspect(state: &Path, kind: ProfileKind, admission: bool) -> Result<()> {
    director::with_verified_state(state, false, |directory, identity| {
        let (evidence, _) = read_evidence(directory, kind)?;
        check_record(&evidence, kind, identity, epoch_seconds()?)?;
        let (native, generation) = Binding::current()?;
        let current = if admission && kind == ProfileKind::Native {
            native
        } else {
            let installation = verify_native_binding(&native, Arc::clone(&generation))?;
            native.with_profile(kind, &installation)?
        };
        check_binding(&evidence, &current)?;
        if admission && kind == ProfileKind::Native {
            verify_native_binding(&current, Arc::clone(&generation))?;
        }
        check_host_prerequisites()?;
        check_lifecycle(&evidence)?;
        match evidence.scope {
            Scope::SyntheticOnly if admission => Err(
                "protected admission denied: current evidence qualifies only the synthetic profile"
                    .into(),
            ),
            Scope::SyntheticOnly => {
                println!("Current {} conformance | synthetic only", kind.label());
                for check in evidence.passed_checks {
                    println!("Passed {check}");
                }
                Ok(())
            }
            Scope::NativeQualificationCandidate => {
                Err("qualification candidate evidence never authorizes protected operation".into())
            }
        }
    })
}

fn read_evidence(directory: &Path, kind: ProfileKind) -> Result<(Evidence, [u8; 32])> {
    read_evidence_file(directory, kind.file(), Scope::SyntheticOnly)
}

fn read_evidence_file(
    directory: &Path,
    filename: &str,
    scope: Scope,
) -> Result<(Evidence, [u8; 32])> {
    let file = director::open_record(&directory.join(filename))?
        .ok_or("conformance evidence missing for selected profile")?;
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(
            "protected admission denied: conformance evidence exceeds its size limit".into(),
        );
    }
    let evidence: Evidence = serde_json::from_slice(&bytes)
        .map_err(|_| "protected admission denied: malformed or unsupported conformance evidence")?;
    if evidence.scope != scope {
        return Err("conformance evidence has a different purpose".into());
    }
    Ok((evidence, Sha256::digest(&bytes).into()))
}

pub(crate) fn native_candidate_evidence(
    directory: &Path,
    identity: [u8; 16],
    installation: &VerifiedNativeInstallation,
) -> Result<(Host, ProfileReview)> {
    let (evidence, digest) = read_evidence_file(
        directory,
        NATIVE_CANDIDATE_RECORD,
        Scope::NativeQualificationCandidate,
    )?;
    check_record(&evidence, ProfileKind::Native, identity, epoch_seconds()?)?;
    let current = Binding::in_generation(&installation.generation)?;
    check_binding(&evidence, &current)?;
    verify_native_binding(&current, Arc::clone(&installation.generation))?;
    check_host_prerequisites()?;
    check_lifecycle(&evidence)?;
    Ok((
        current.host,
        ProfileReview {
            kind: evidence.kind,
            collected_at: evidence.collected_at,
            evidence_sha256: crate::package_release::digest_hex(&digest),
            configuration: evidence.binding.profile,
            passed_checks: evidence.passed_checks,
        },
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileReview {
    kind: ProfileKind,
    collected_at: u64,
    evidence_sha256: String,
    configuration: Profile,
    passed_checks: Vec<String>,
}

pub(crate) fn handoff_evidence(
    directory: &Path,
    identity: [u8; 16],
) -> Result<(VerifiedNativeInstallation, Host, Vec<ProfileReview>)> {
    let evidence = HANDOFF_PROFILES
        .into_iter()
        .map(|kind| {
            let (evidence, digest) = read_evidence(directory, kind)?;
            check_record(&evidence, kind, identity, epoch_seconds()?)?;
            Ok((evidence, digest))
        })
        .collect::<Result<Vec<_>>>()?;
    let (native, generation) = Binding::current()?;
    let installation = verify_native_binding(&native, generation)?;
    check_host_prerequisites()?;
    let mut profiles = Vec::new();
    for (evidence, digest) in evidence {
        let current = native.clone().with_profile(evidence.kind, &installation)?;
        check_binding(&evidence, &current)?;
        check_lifecycle(&evidence)?;
        profiles.push(ProfileReview {
            kind: evidence.kind,
            collected_at: evidence.collected_at,
            evidence_sha256: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
            configuration: evidence.binding.profile,
            passed_checks: evidence.passed_checks,
        });
    }
    Ok((installation, native.host, profiles))
}

pub(crate) fn check_handoff_evidence(
    directory: &Path,
    identity: [u8; 16],
    profiles: &[ProfileReview],
) -> Result<()> {
    check_host_prerequisites()?;
    for profile in profiles {
        let (latest, digest) = read_evidence(directory, profile.kind)?;
        check_record(&latest, profile.kind, identity, epoch_seconds()?)?;
        if crate::package_release::digest_hex(&digest) != profile.evidence_sha256 {
            return Err("conformance evidence changed during handoff verification".into());
        }
        check_lifecycle(&latest)?;
    }
    Ok(())
}

pub(crate) fn check_archived_handoff_evidence(
    directory: &Path,
    profiles: &[ProfileReview],
    host: &Host,
    installation: &Path,
    director: &str,
    policy: u32,
    inventory_sha256: &str,
) -> Result<()> {
    if profiles.len() != HANDOFF_PROFILES.len() {
        return Err("archived handoff requires exactly native, codex and assembly profiles".into());
    }
    for (profile, kind) in profiles.iter().zip(HANDOFF_PROFILES) {
        if profile.kind != kind {
            return Err(
                "archived handoff requires exactly native, codex and assembly profiles".into(),
            );
        }
        let label = kind.label();
        let bytes = crate::package_release::read_bounded(
            &directory.join(kind.file()),
            usize::try_from(MAX_RECORD_BYTES)?,
        )
        .map_err(|error| format!("cannot read archived {label} conformance evidence: {error}"))?;
        if crate::package_release::digest_hex(&Sha256::digest(&bytes)) != profile.evidence_sha256 {
            return Err(
                format!("archived {label} conformance digest differs from signed handoff").into(),
            );
        }
        let evidence: Evidence = serde_json::from_slice(&bytes)
            .map_err(|_| format!("malformed archived {label} conformance evidence"))?;
        if evidence.schema != SCHEMA
            || evidence.scope != Scope::SyntheticOnly
            || evidence.policy != policy
            || evidence.kind != kind
            || crate::package_release::digest_hex(&evidence.director) != director
            || evidence.collected_at != profile.collected_at
            || evidence.binding.host != *host
            || evidence.binding.installation != installation
            || crate::package_release::digest_hex(&evidence.binding.package_manifest)
                != inventory_sha256
            || evidence.binding.profile != profile.configuration
            || evidence.passed_checks != profile.passed_checks
        {
            return Err(format!(
                "archived {label} conformance binding differs from signed handoff"
            )
            .into());
        }
    }
    Ok(())
}

pub(crate) struct VerifiedNativeInstallation {
    pub(crate) generation: Arc<InstalledGeneration>,
    pub(crate) path: PathBuf,
    pub(crate) manifest_digest: [u8; 32],
    pub(crate) profile: String,
    pub(crate) purpose: ReleasePurpose,
}

pub(crate) fn installed_native() -> Result<VerifiedNativeInstallation> {
    let (binding, generation) = Binding::current()?;
    verify_native_binding(&binding, generation)
}

pub(crate) fn inspect_protected_runtime(publisher: &Path, reviewed_metadata: &str) -> Result<()> {
    installed_protected_native(publisher, reviewed_metadata)?;
    println!(
        "Verified protected publisher inventory and Native runtime files. Protected operation remains disabled."
    );
    Ok(())
}

pub(crate) fn installed_protected_native(
    publisher: &Path,
    reviewed_metadata: &str,
) -> Result<VerifiedNativeInstallation> {
    let publisher = package_release::trusted_public(publisher)?;
    let (binding, generation) = protected_runtime_binding(&publisher, reviewed_metadata)?;
    Ok(VerifiedNativeInstallation {
        generation,
        path: binding.installation,
        manifest_digest: binding.package_manifest,
        profile: binding.profile.name,
        purpose: ReleasePurpose::Protected,
    })
}

fn protected_runtime_binding(
    publisher: &[u8; 32],
    reviewed_metadata: &str,
) -> Result<(Binding, Arc<InstalledGeneration>)> {
    let (binding, generation) = Binding::current()?;
    let release =
        package_release::verify_protected_installation(&generation, publisher, reviewed_metadata)?;
    if release.inventory_sha256 != package_release::digest_hex(&binding.package_manifest) {
        return Err("protected publisher inventory differs from the Native runtime binding".into());
    }
    verify_native_files(&binding, &generation, ReleasePurpose::Protected)?;
    Ok((binding, generation))
}

pub(crate) fn doctor_managed(kind: ProfileKind) -> Result<()> {
    println!("Protected operation disabled. Protected conformance is incomplete.");
    let (binding, installation) = Binding::verified_profile(kind)?;
    check_host_prerequisites()?;
    installation.generation.require_current()?;
    println!(
        "Managed {} preflight passed | {} | policy {}",
        kind.label(),
        binding.backend,
        POLICY
    );
    println!("Installed profile and host prerequisites verified. VM boot has not been checked.");
    if kind == ProfileKind::Codex
        && binding
            .profile
            .host_confinement
            .contains("imported read-only descriptor")
    {
        println!("Codex payload source: verified operator import.");
    }
    Ok(())
}

pub(crate) fn doctor_claude() -> Result<()> {
    let installation = installed_native()?;
    crate::contractor_import::installed_claude(&installation)?;
    check_host_prerequisites()?;
    installation.generation.require_current()?;
    println!(
        "Claude runtime ready for synthetic smoke | pinned Claude Code {} Linux musl | operator import",
        area51::protocol::CLAUDE_PREFLIGHT_VERSION
    );
    println!("Account ready: no. Live sign-in and protected Assignments are disabled.");
    println!("Run area51 contractor smoke claude to verify guest boot and isolation.");
    Ok(())
}

pub(crate) fn installed_contractor(
    installation: &VerifiedNativeInstallation,
) -> Result<(crate::contractor_import::CodexSource, [u8; 32])> {
    installation.generation.require_current()?;
    if installation.purpose != ReleasePurpose::Synthetic {
        return Err("Codex Contractor is not admitted under the protected profile".into());
    }
    let directory = if cfg!(target_os = "macos") {
        "area51-vmm.app/Contents/Resources"
    } else {
        "runtime"
    };
    let relative = format!("{directory}/codex-{}", crate::krun::CODEX_VERSION);
    let payload = installation.path.join(&relative);
    let path = installation.path.join("PACKAGE-MANIFEST");
    let mut manifest = String::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_string(&mut manifest)?;
    let entry = format!("file ./{relative} ");
    let mut matches = manifest
        .lines()
        .filter_map(|line| line.strip_prefix(&entry));
    if manifest.len() as u64 > MAX_MANIFEST_BYTES
        || <[u8; 32]>::from(Sha256::digest(&manifest)) != installation.manifest_digest
    {
        return Err("installed Codex payload differs from the reviewed package manifest".into());
    }
    if let Some(entry) = matches.next() {
        let digest = digest_regular_file(&payload, krun::MAX_CODEX_BYTES)?;
        if entry.split_ascii_whitespace().nth(1)
            != Some(package_release::digest_hex(&digest).as_str())
            || matches.next().is_some()
        {
            return Err(
                "installed Codex payload differs from the reviewed package manifest".into(),
            );
        }
        krun::require_pinned_codex(&digest)?;
        return Ok((
            crate::contractor_import::CodexSource::Packaged(payload),
            digest,
        ));
    }
    match std::fs::symlink_metadata(&payload) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
        Ok(_) => return Err("unlisted Codex payload in the installed package".into()),
    }
    crate::contractor_import::installed(installation)
}

pub(crate) fn verify_managed_installation(
    bundle: &Path,
    worker: &Path,
) -> Result<VerifiedNativeInstallation> {
    let (binding, generation) = Binding::current()?;
    if bundle.canonicalize()? != binding.installation.join("runtime")
        || worker.canonicalize()? != binding.installation.join("area51-worker")
    {
        return Err("managed workers require the installed native runtime and guest worker".into());
    }
    verify_native_binding(&binding, generation)
}

fn verify_native_binding(
    binding: &Binding,
    generation: Arc<InstalledGeneration>,
) -> Result<VerifiedNativeInstallation> {
    verify_native_files(binding, &generation, ReleasePurpose::Synthetic)?;
    Ok(VerifiedNativeInstallation {
        generation,
        path: binding.installation.clone(),
        manifest_digest: binding.package_manifest,
        profile: binding.profile.name.clone(),
        purpose: ReleasePurpose::Synthetic,
    })
}

fn verify_native_files(
    binding: &Binding,
    generation: &InstalledGeneration,
    purpose: ReleasePurpose,
) -> Result<()> {
    if binding.installation != generation.path() {
        return Err("Native runtime binding belongs to a different installation".into());
    }
    binding.verify_manifest_entries(purpose)?;
    #[cfg(target_os = "macos")]
    helper_entitlements::verify(&binding.installation.join("area51-vmm.app"))?;
    generation.require_current()
}

fn check_record(
    evidence: &Evidence,
    kind: ProfileKind,
    identity: [u8; 16],
    now: u64,
) -> Result<()> {
    if evidence.schema != SCHEMA || evidence.policy != POLICY {
        return Err("protected admission denied: conformance schema or policy differs".into());
    }
    if evidence.kind != kind {
        return Err("conformance evidence belongs to a different execution profile".into());
    }
    if evidence.director != identity {
        return Err("protected admission denied: conformance belongs to another Director".into());
    }
    let Some(age) = now.checked_sub(evidence.collected_at) else {
        return Err("protected admission denied: conformance timestamp is in the future".into());
    };
    if age >= MAX_AGE_SECONDS {
        return Err("protected admission denied: conformance evidence is stale".into());
    }
    if evidence.passed_checks != kind.checks() {
        return Err("protected admission denied: required synthetic checks are missing".into());
    }
    Ok(())
}

fn check_binding(evidence: &Evidence, current: &Binding) -> Result<()> {
    if evidence.binding.host.boot_session != current.host.boot_session {
        return Err("protected admission denied: host boot session differs".into());
    }
    if evidence.binding.payload_digest != current.payload_digest {
        return Err("conformance payload digest differs from the verified installation".into());
    }
    if &evidence.binding != current {
        return Err(
            "protected admission denied: installed runtime, host, or execution profile differs"
                .into(),
        );
    }
    Ok(())
}

pub(crate) fn check_host_prerequisites() -> Result<()> {
    #[cfg(target_os = "linux")]
    crate::confinement::check_kernel_enforcement()?;
    host::probe()
}

fn check_lifecycle(evidence: &Evidence) -> Result<()> {
    let recorded = evidence
        .clock_sample
        .ok_or("protected admission denied: conformance clock sample is missing")?;
    if recorded.epoch_seconds() != evidence.collected_at {
        return Err(
            "protected admission denied: wall timestamp differs from the clock sample".into(),
        );
    }
    recorded.require_current(ClockSample::current()?, MAX_AGE_SECONDS)
}

impl Binding {
    fn verified_profile(kind: ProfileKind) -> Result<(Self, VerifiedNativeInstallation)> {
        let (binding, generation) = Self::current()?;
        let installation = verify_native_binding(&binding, generation)?;
        Ok((binding.with_profile(kind, &installation)?, installation))
    }

    fn with_profile(
        mut self,
        kind: ProfileKind,
        installation: &VerifiedNativeInstallation,
    ) -> Result<Self> {
        let (name, payload) = match kind {
            ProfileKind::Native => return Ok(self),
            ProfileKind::Codex => {
                let (source, digest) = installed_contractor(installation)?;
                if matches!(source, crate::contractor_import::CodexSource::Imported(_)) {
                    self.profile
                        .host_confinement
                        .push_str("; pinned payload from imported read-only descriptor");
                }
                ("synthetic-managed-codex-libkrun-v1", digest)
            }
            ProfileKind::Assembly => (
                "synthetic-managed-assembly-libkrun-v1",
                verify_installed_assembly_compiler(installation)?.overlay_digest,
            ),
        };
        self.profile.name = name.into();
        self.profile.memory_mib = krun::COMPILER_MEMORY_MIB;
        self.profile.host_rss_admission_kib = Some(poc::managed_vmm_rss_admission_kib(true));
        self.profile.time_limit = poc::large_guest_time_limit();
        self.profile.host_confinement.push_str(match kind {
            ProfileKind::Native => "",
            ProfileKind::Codex => "; verified pinned Codex payload read access",
            ProfileKind::Assembly => "; verified compiler subtree read access",
        });
        self.payload_digest = Some(payload);
        Ok(self)
    }

    fn verify_manifest_entries(&self, purpose: ReleasePurpose) -> Result<()> {
        let path = self.installation.join("PACKAGE-MANIFEST");
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let mut manifest = String::new();
        file.take(MAX_MANIFEST_BYTES + 1)
            .read_to_string(&mut manifest)?;
        if manifest.len() as u64 > MAX_MANIFEST_BYTES
            || manifest.split_once('\n').map(|(header, _)| header)
                != Some(purpose.inventory_header())
            || <[u8; 32]>::from(Sha256::digest(&manifest)) != self.package_manifest
        {
            return Err(match purpose {
                ReleasePurpose::Synthetic => {
                    "managed workers require a current, unchanged v2 package manifest"
                }
                ReleasePurpose::Protected => {
                    "protected Native runtime requires the authenticated, unchanged package manifest"
                }
            }.into());
        }
        let runtime = poc::Runtime::from_directory(&self.installation.join("runtime"))?;
        let library = runtime
            .library
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("runtime filename is invalid")?;
        let firmware = runtime
            .firmware
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("firmware filename is invalid")?;
        let core = [
            ("./area51".to_owned(), self.executable),
            ("./area51-worker".to_owned(), self.guest_worker),
            (format!("./runtime/{library}"), self.runtime),
            (format!("./runtime/{firmware}"), self.firmware),
        ];
        let managed = MANAGED_FILES
            .iter()
            .zip(&self.managed_files)
            .map(|(path, digest)| (format!("./{path}"), *digest));
        for (path, digest) in core.into_iter().chain(managed) {
            let expected: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            let mut matches = manifest.lines().filter_map(|line| {
                let mut fields = line.split_ascii_whitespace();
                if fields.next()? == "file" && fields.next()? == path {
                    fields.nth(1)
                } else {
                    None
                }
            });
            if matches.next() != Some(expected.as_str()) || matches.next().is_some() {
                return Err(format!(
                    "installed core component differs from its package manifest: {path}"
                )
                .into());
            }
        }
        Ok(())
    }

    fn current() -> Result<(Self, Arc<InstalledGeneration>)> {
        let executable = env::current_exe()?.canonicalize()?;
        let installation = executable
            .parent()
            .ok_or("cannot locate AREA51 installation")?;
        let generation = Arc::new(InstalledGeneration::acquire(installation)?);
        let binding = Self::in_generation(&generation)?;
        Ok((binding, generation))
    }

    fn in_generation(generation: &InstalledGeneration) -> Result<Self> {
        generation.require_current()?;
        let installation = generation.path();
        let executable = env::current_exe()?.canonicalize()?;
        if executable.parent() != Some(installation) {
            return Err(
                "AREA51 executable changed installation during runtime verification".into(),
            );
        }
        let manifest = installation.join("PACKAGE-MANIFEST");
        let package_manifest = digest_file(&manifest)?;
        let runtime = poc::Runtime::from_directory(&installation.join("runtime"))?;
        let managed_files = MANAGED_FILES
            .iter()
            .map(|path| digest_file(&installation.join(path)))
            .collect::<Result<_>>()?;
        Ok(Self {
            host: Host::current()?,
            backend: "libkrun-1.19.8/libkrunfw-5.6.2".into(),
            installation: installation.to_owned(),
            package_manifest,
            executable: digest_file(&executable)?,
            runtime: digest_file(&runtime.library)?,
            firmware: digest_file(&runtime.firmware)?,
            guest_worker: digest_file(&installation.join("area51-worker"))?,
            managed_files,
            payload_digest: None,
            profile: Profile {
                name: "synthetic-managed-native-libkrun-v3".into(),
                vcpus: krun::CPUS,
                memory_mib: krun::MEMORY_MIB,
                host_rss_admission_kib: Some(poc::managed_vmm_rss_admission_kib(false)),
                filesystem: "read-only NullFs overlay and private tmpfs".into(),
                network: if cfg!(target_os = "linux") {
                    "no NIC, TSI or vsock; one inherited virtio-console broker port"
                } else {
                    "no NIC or TSI, one mapped broker vsock port"
                }.into(),
                broker_port: cfg!(target_os = "macos").then_some(area51::protocol::BROKER_PORT),
                time_limit: poc::native_time_limit(),
                host_confinement: if cfg!(target_os = "macos") {
                    "ARM64 App Sandbox and Hypervisor entitlements only, private broker relay"
                } else {
                    "Landlock filesystem, TCP, abstract Unix and signal scope; seccomp denies socket creation, connect, cross-process inspection, descriptor duplication and System V shared memory"
                }
                .into(),
            },
        })
    }
}

pub(crate) fn assembly_compiler_relative() -> &'static str {
    if cfg!(target_os = "macos") {
        "area51-vmm.app/Contents/Resources/compiler-1.96.0"
    } else {
        "runtime/compiler-1.96.0"
    }
}

pub(crate) struct VerifiedAssemblyCompiler {
    pub(crate) path: PathBuf,
    pub(crate) overlay_digest: [u8; 32],
}

pub(crate) fn verify_installed_assembly_compiler(
    installation: &VerifiedNativeInstallation,
) -> Result<VerifiedAssemblyCompiler> {
    installation.generation.require_current()?;
    let compiler = assembly_compiler_relative();
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(installation.path.join("PACKAGE-MANIFEST"))?;
    let mut manifest = String::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_string(&mut manifest)?;
    if manifest.len() as u64 > MAX_MANIFEST_BYTES
        || <[u8; 32]>::from(Sha256::digest(&manifest)) != installation.manifest_digest
    {
        return Err("Assembly package manifest changed during verification".into());
    }
    let mut expected = std::collections::BTreeMap::new();
    let prefix = format!("./{compiler}");
    for line in manifest.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(kind @ ("directory" | "file")) = fields.next() else {
            continue;
        };
        let Some(path) = fields.next() else {
            continue;
        };
        let Some(suffix) = path.strip_prefix(&prefix) else {
            continue;
        };
        if !suffix.is_empty() && !suffix.starts_with('/') {
            continue;
        }
        let mode = fields.next().ok_or("missing Assembly package entry mode")?;
        let mode = u32::from_str_radix(mode, 8)?;
        let digest = fields.next();
        if fields.next().is_some()
            || (kind == "file") != digest.is_some()
            || expected.insert(&path[2..], (mode, digest)).is_some()
            || expected.len() > krun::MAX_COMPILER_ENTRIES + 1
        {
            return Err("invalid Assembly compiler inventory".into());
        }
    }
    if !expected.contains_key(compiler) {
        return Err("installed package does not include the synthetic Assembly compiler".into());
    }
    let root = installation.path.join(compiler);
    let mut pending = vec![root.clone()];
    let mut inventory = Vec::new();
    let mut budget = krun::CompilerByteBudget::new();
    while let Some(path) = pending.pop() {
        let key = path
            .strip_prefix(&installation.path)?
            .to_str()
            .ok_or("invalid Assembly compiler entry path")?;
        let (mode, digest) = expected
            .remove(key)
            .ok_or("unexpected installed Assembly compiler entry")?;
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.mode() & 0o7777 != mode || mode & 0o7022 != 0 {
            return Err("installed Assembly compiler entry permissions differ".into());
        }
        let relative = path.strip_prefix(&root)?;
        match digest {
            Some(expected) if metadata.is_file() && metadata.nlink() == 1 => {
                let remaining = budget.remaining(relative);
                let digest = digest_regular_file(&path, *remaining)
                    .map_err(|error| format!("Assembly overlay entry {:?}: {error}", relative))?;
                *remaining = remaining
                    .checked_sub(metadata.len())
                    .ok_or("Assembly compiler exceeds the byte limit")?;
                let actual: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
                if actual != expected {
                    return Err(
                        "installed Assembly compiler file differs from its package manifest".into(),
                    );
                }
                inventory.push((
                    relative.as_os_str().as_encoded_bytes().to_vec(),
                    krun::compiler_overlay_file_mode(mode),
                    Some(digest),
                ));
            }
            None if metadata.is_dir() => {
                if !relative.as_os_str().is_empty() {
                    inventory.push((
                        relative.as_os_str().as_encoded_bytes().to_vec(),
                        0o040755,
                        None,
                    ));
                }
                for entry in std::fs::read_dir(&path)? {
                    if pending.len() >= expected.len() {
                        return Err("unexpected installed Assembly compiler entry".into());
                    }
                    pending.push(entry?.path());
                }
            }
            _ => return Err("installed Assembly compiler entry has an unexpected type".into()),
        }
    }
    if !expected.is_empty() {
        return Err("installed Assembly compiler inventory is incomplete".into());
    }
    Ok(VerifiedAssemblyCompiler {
        path: root,
        overlay_digest: krun::compiler_inventory_digest(inventory),
    })
}

impl Host {
    pub(crate) fn matches_release_platform(&self, platform: &str) -> bool {
        matches!(
            (self.os.as_str(), self.arch.as_str(), platform),
            ("linux", "x86_64", "linux-x86_64") | ("macos", "aarch64", "macos-arm64")
        )
    }

    fn current() -> Result<Self> {
        let mut name = std::mem::MaybeUninit::<libc::utsname>::uninit();
        // SAFETY: uname writes exactly one utsname to the provided pointer on success.
        if unsafe { libc::uname(name.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful uname initialized the structure and NUL-terminated both fields.
        let (kernel_release, kernel_build) = unsafe {
            let name = name.assume_init();
            (
                CStr::from_ptr(name.release.as_ptr()).to_str()?.to_owned(),
                CStr::from_ptr(name.version.as_ptr()).to_str()?.to_owned(),
            )
        };
        let (product_version, boot_session) = host_version_and_boot()?;
        Ok(Self {
            os: env::consts::OS.into(),
            arch: env::consts::ARCH.into(),
            product_version,
            kernel_release,
            kernel_build,
            boot_session,
        })
    }
}

#[cfg(target_os = "linux")]
fn host_version_and_boot() -> Result<(String, String)> {
    let release = std::fs::read_to_string("/etc/os-release")?;
    let version = |key: &str| {
        release
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|value| value.trim_matches('"'))
            .filter(|value| !value.is_empty())
            .ok_or("host OS release metadata is missing")
    };
    let product = format!("{} {}", version("ID=")?, version("VERSION_ID=")?);
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    if boot.trim().is_empty() {
        return Err("host boot identifier is missing".into());
    }
    Ok((product, boot.trim().to_owned()))
}

#[cfg(target_os = "macos")]
fn host_version_and_boot() -> Result<(String, String)> {
    fn sysctl_text(name: &CStr) -> Result<String> {
        let mut bytes = [0_u8; 64];
        let mut length = bytes.len();
        // SAFETY: fixed-name read-only sysctl with a buffer of the advertised length.
        let status = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                bytes.as_mut_ptr().cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let text = CStr::from_bytes_with_nul(bytes.get(..length).ok_or("oversized host value")?)?
            .to_str()?;
        if text.is_empty() {
            return Err("missing host version or boot identifier".into());
        }
        Ok(text.to_owned())
    }
    Ok((
        sysctl_text(c"kern.osproductversion")?,
        sysctl_text(c"kern.bootsessionuuid")?,
    ))
}

fn digest_file(path: &Path) -> Result<[u8; 32]> {
    digest_regular_file(path, 128 * 1024 * 1024)
}

fn digest_regular_file(path: &Path, max_bytes: u64) -> Result<[u8; 32]> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("cannot verify installed {}: {error}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.mode() & 0o022 != 0 {
        return Err(
            "conformance requires bounded regular files without group or public write access"
                .into(),
        );
    }
    if metadata.len() > max_bytes {
        return Err(format!(
            "verified file is {} bytes but only {max_bytes} bytes remain in its reviewed byte bound",
            metadata.len(),
        )
        .into());
    }
    let mut digest = Sha256::new();
    let mut file = file.take(metadata.len() + 1);
    let mut buffer = [0; 64 * 1024];
    let mut bytes_read = 0;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        bytes_read += read as u64;
        digest.update(&buffer[..read]);
    }
    if bytes_read != metadata.len() {
        return Err("installed file changed while collecting conformance hashes".into());
    }
    Ok(digest.finalize().into())
}

fn epoch_seconds() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn archived_profile_without_rss_admission_preserves_original_bytes() -> Result<()> {
        let original = concat!(
            r#"{"name":"legacy","vcpus":1,"memory_mib":128,"filesystem":"fixture","network":"fixture","broker_port":null,"#,
            r#""time_limit":"fixture","host_confinement":"fixture"}"#,
        );
        let mut profile: Profile = serde_json::from_str(original)?;
        assert_eq!(profile.host_rss_admission_kib, None);
        assert_eq!(serde_json::to_string(&profile)?, original);
        profile.host_rss_admission_kib = Some(poc::managed_vmm_rss_admission_kib(false));
        let inspected: Profile = serde_json::from_str(&serde_json::to_string(&profile)?)?;
        assert_eq!(inspected, profile);
        assert_ne!(profile, serde_json::from_str(original)?);
        Ok(())
    }

    #[test]
    fn assembly_compiler_inventory_requires_exact_entries_and_contents() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let prefix = temporary.path().join("prefix");
        let relative = assembly_compiler_relative();
        let compiler = prefix.join(relative);
        fs::create_dir_all(&compiler)?;
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o700))?;
        let component = compiler.join("fixture");
        fs::write(&component, b"original")?;
        fs::set_permissions(&component, fs::Permissions::from_mode(0o600))?;
        let digest: String = Sha256::digest(b"original")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let manifest =
            format!("directory ./{relative} 700\nfile ./{relative}/fixture 600 {digest}\n");
        fs::write(prefix.join("PACKAGE-MANIFEST"), &manifest)?;
        let installation = VerifiedNativeInstallation {
            generation: Arc::new(InstalledGeneration::acquire(&prefix)?),
            path: prefix,
            manifest_digest: Sha256::digest(manifest).into(),
            profile: String::new(),
            purpose: ReleasePurpose::Synthetic,
        };
        verify_installed_assembly_compiler(&installation)?;
        fs::write(&component, b"replaced")?;
        assert!(verify_installed_assembly_compiler(&installation).is_err());
        fs::write(&component, b"original")?;
        fs::File::create(compiler.join("unexpected"))?;
        assert!(verify_installed_assembly_compiler(&installation).is_err());
        fs::remove_file(compiler.join("unexpected"))?;
        fs::remove_file(component)?;
        assert!(verify_installed_assembly_compiler(&installation).is_err());
        Ok(())
    }
}
