//! Typed Research inputs deliberately separate from model-visible text sources.

use std::{
    ffi::OsStr,
    fs,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use area51::{
    research_observation::{self, elf_interpreter, validate_reference},
    research_staging,
    source_bundle::NamedSourceRevision,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    director::{organization_name, with_verified_state},
    director_assignment::read_file,
    ledger::{Ledger, Scope},
    package_release::digest_hex,
};

pub(crate) use research_staging::MAX_REFERENCE_BYTES as MAX_RESEARCH_REFERENCE_BYTES;
const MAX_REFERENCE_TTL_SECONDS: i64 = 24 * 60 * 60;
const MAX_REFERENCE_REVIEW_BYTES: usize = 8192;
const MAX_OBSERVATION_PLAN_BYTES: usize = 96 * 1024;
pub(crate) const STATIC_ARCHIVES: [&str; 2] = [
    "0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f",
    "c553b2d0402d0568140934397e8f13ef9596aee56a760dba5bea88248c2a6305",
];

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod clearance;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod spec;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod verification;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    program: String,
    cell: String,
    name: String,
    revision: u32,
    assignment: u32,
    expires_at: i64,
}

/// This binding is constructed by the control plane, never by a worker.
#[derive(Clone, Copy)]
pub(crate) struct ReferenceBinding<'a> {
    pub(crate) director: [u8; 16],
    pub(crate) scope: Scope<&'a str>,
    pub(crate) reference: &'a NamedSourceRevision,
    pub(crate) assignment: u32,
    pub(crate) expires_at: i64,
    pub(crate) digest: [u8; 32],
}

#[derive(Serialize)]
struct Review<'a> {
    version: u8,
    kind: &'static str,
    format: &'static str,
    director: String,
    program: &'a str,
    cell: &'a str,
    name: &'a str,
    revision: u32,
    assignment: u32,
    expires_at: i64,
    sha256: String,
    bytes: usize,
}

pub(crate) fn current_seconds() -> Result<i64> {
    Ok(i64::try_from(jsonwebtoken::get_current_timestamp())?)
}

// Probe only the current host execution context. This is not conformance
// evidence, and the managed launcher must still enforce every guest check.
fn require_launch_host() -> Result<()> {
    crate::host::probe()
        .map_err(|err| format!("clean-room guest unavailable in this process: {err}").into())
}

impl ReferenceBinding<'_> {
    pub(crate) fn validate_time(&self, now: i64) -> Result<()> {
        if self.assignment == 0
            || self.expires_at <= now
            || self.expires_at > now.saturating_add(MAX_REFERENCE_TTL_SECONDS)
        {
            return Err(
                "Research reference requires an Assignment and expiry within 24 hours".into(),
            );
        }
        Ok(())
    }

    pub(crate) fn review(&self, body: &[u8]) -> Result<Vec<u8>> {
        if <[u8; 32]>::from(Sha256::digest(body)) != self.digest {
            return Err("Research reference bytes differ from their reviewed digest".into());
        }
        validate_reference(body)?;
        let mut preview = serde_json::to_vec_pretty(&Review {
            version: 1,
            kind: "read-only Research reference; no execution or inference disclosure authority",
            format: "Linux x86-64 ELF",
            director: digest_hex(&self.director),
            program: self.scope.program,
            cell: self.scope.cell,
            name: self.reference.name(),
            revision: self.reference.revision(),
            assignment: self.assignment,
            expires_at: self.expires_at,
            sha256: digest_hex(&self.digest),
            bytes: body.len(),
        })?;
        preview.push(b'\n');
        Ok(preview)
    }
}

// Admission and read-only staging need only identity and a narrow format
// check. Observation is stricter: its fresh root has no ELF interpreter.
// Inspect the already authenticated bytes, never the caller's original path.
fn require_static_observation_profile(body: &[u8]) -> Result<()> {
    if elf_interpreter(body)?.is_some() {
        return Err("Research observation does not support executables requiring an ELF interpreter in the static profile".into());
    }
    Ok(())
}

fn read_reference(path: &Path) -> Result<Vec<u8>> {
    let current = fs::symlink_metadata(path)?;
    if !current.is_file() {
        return Err(
            "Research reference requires a regular file, not links or special files".into(),
        );
    }
    // The shared bounded reader checks O_NOFOLLOW, link count, and stable
    // metadata on the opened descriptor. Approval verifies the actual bytes.
    let body = read_file(path, MAX_RESEARCH_REFERENCE_BYTES)?;
    validate_reference(&body)?;
    Ok(body)
}

pub(crate) fn review(
    state: &Path,
    draft: &Path,
    input: &Path,
    exact_preview: Option<&Path>,
) -> Result<()> {
    let draft: Draft = serde_json::from_slice(&read_file(draft, MAX_REFERENCE_REVIEW_BYTES)?)?;
    let scope = Scope {
        program: organization_name(OsStr::new(&draft.program))?,
        cell: organization_name(OsStr::new(&draft.cell))?,
    };
    let reference = NamedSourceRevision::new(&draft.name, draft.revision)?;
    with_verified_state(state, exact_preview.is_some(), |state, director| {
        let ledger = if exact_preview.is_some() {
            Ledger::open_for_launch(state)?
        } else {
            Ledger::open_director_read_only(state)?
        };
        ledger.require_cell(scope)?;
        let body = read_reference(input)?;
        let binding = ReferenceBinding {
            director,
            scope,
            reference: &reference,
            assignment: draft.assignment,
            expires_at: draft.expires_at,
            digest: Sha256::digest(&body).into(),
        };
        binding.validate_time(current_seconds()?)?;
        if let Some(reviewed) = exact_preview {
            let preview = read_file(reviewed, MAX_REFERENCE_REVIEW_BYTES)?;
            ledger.approve_research_reference(binding, &body, &preview)?;
            println!(
                "Stored exact Research reference revision {}. No binary was launched or disclosed.",
                reference.revision()
            );
        } else {
            io::stdout().lock().write_all(&binding.review(&body)?)?;
        }
        Ok(())
    })
}

fn with_staged_reference<T>(
    state: &Path,
    draft: &Path,
    exact_preview: &Path,
    action: impl FnOnce(&Path, ReferenceBinding<'_>, &[u8]) -> Result<T>,
) -> Result<T> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("Research staging is only available on Linux x86-64".into());
    }
    #[derive(Deserialize)]
    struct ReviewedDigest {
        sha256: String,
    }
    let draft: Draft = serde_json::from_slice(&read_file(draft, MAX_REFERENCE_REVIEW_BYTES)?)?;
    let preview = read_file(exact_preview, MAX_REFERENCE_REVIEW_BYTES)?;
    // The digest is just a lookup key here. The ledger reconstitutes and checks
    // the whole canonical approval, including the Director identity and draft.
    let key: ReviewedDigest = serde_json::from_slice(&preview)?;
    let mut digest = [0; 32];
    if key.sha256.len() != 64 || !key.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid Research reference review digest".into());
    }
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key.sha256[index * 2..index * 2 + 2], 16)?;
    }
    let scope = Scope {
        program: organization_name(OsStr::new(&draft.program))?,
        cell: organization_name(OsStr::new(&draft.cell))?,
    };
    let reference = NamedSourceRevision::new(&draft.name, draft.revision)?;
    let authority = crate::director::VerifiedStateLease::acquire(state, false)?;
    let state = authority.path.clone();
    let binding = ReferenceBinding {
        director: authority.identity,
        scope,
        reference: &reference,
        assignment: draft.assignment,
        expires_at: draft.expires_at,
        digest,
    };
    // Crossed, changed and stale reviews cannot provision a guest.
    let body =
        Ledger::open_director_read_only(&state)?.research_staging_input(binding, &preview)?;
    drop(authority);
    action(&state, binding, &body)
}

pub(crate) fn stage(state: &Path, draft: &Path, exact_preview: &Path) -> Result<()> {
    with_staged_reference(state, draft, exact_preview, |state, binding, body| {
        crate::poc::stage_research_reference(state, binding, body)?;
        println!(
            "Research Assignment {} staged {} read-only bytes | SHA-256 {}. Guest removed.",
            binding.assignment,
            body.len(),
            digest_hex(&binding.digest)
        );
        Ok(())
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn package_policy(
    state: &Path,
    draft: &Path,
    reference: &Path,
    policy: &Path,
    exact: Option<&Path>,
) -> Result<()> {
    with_staged_reference(state, draft, reference, |state, binding, _| {
        crate::research_apt::review(
            state,
            crate::research_apt::Subject::Reference(binding),
            policy,
            exact,
            &mut io::stdout().lock(),
        )
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn package_request(
    state: &Path,
    draft: &Path,
    reference: &Path,
    policy: &str,
    request: &Path,
) -> Result<()> {
    with_staged_reference(state, draft, reference, |state, binding, _| {
        crate::research_apt::acquire(
            state,
            crate::research_apt::Subject::Reference(binding),
            policy,
            request,
            &mut io::stdout().lock(),
        )
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeDraft {
    request: u64,
    args: Vec<String>,
    stdin: Vec<u8>,
    #[serde(default)]
    runtime: Option<InvocationRuntime>,
    #[serde(default)]
    provision: Option<ProvisionDraft>,
    #[serde(default)]
    package_receipt: Option<String>,
    #[serde(default)]
    analysis: Option<research_observation::BinaryAnalysis>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionDraft {
    policy: String,
    justification: String,
    archives: Vec<PackageDraft>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageDraft {
    path: std::path::PathBuf,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProvisionReview {
    policy: String,
    justification: String,
    archives: Vec<PackagePin>,
    max_install_seconds: u16,
    install_overlay_mib: u16,
    guest_memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acquisition: Option<Acquisition>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Acquisition {
    receipt_sha256: String,
    policy_sha256: String,
    release_sha256: String,
    packages: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PackagePin {
    sha256: String,
    bytes: usize,
}

impl ProvisionDraft {
    fn check(self) -> Result<(ProvisionReview, Vec<Vec<u8>>)> {
        use area51::research_packages::{MAX_PACKAGE_BYTES, MAX_PACKAGES, MAX_TOTAL_BYTES};
        if self.policy != "director-pinned-offline-v1"
            || self.justification.trim().is_empty()
            || self.justification.len() > 512
            || self.justification.chars().any(char::is_control)
            || !(1..=MAX_PACKAGES).contains(&self.archives.len())
        {
            return Err("Research package request requires the supported offline policy, a bounded justification and archives".into());
        }
        let mut total = 0;
        let mut pins = Vec::<PackagePin>::new();
        let mut packages = Vec::new();
        for archive in self.archives {
            if !archive.path.is_absolute()
                || !crate::package_release::valid_digest(&archive.sha256)
                || pins.iter().any(|prior| prior.sha256 == archive.sha256)
            {
                return Err(
                    "Research package set requires absolute paths and unique exact SHA-256 pins"
                        .into(),
                );
            }
            let bytes = read_file(&archive.path, MAX_PACKAGE_BYTES)?;
            total += bytes.len();
            if total > MAX_TOTAL_BYTES
                || !bytes.starts_with(b"!<arch>\n")
                || digest_hex(&Sha256::digest(&bytes)) != archive.sha256
            {
                return Err(
                    "Research package archive differs from its pin or exceeds its bounds".into(),
                );
            }
            pins.push(PackagePin {
                sha256: archive.sha256,
                bytes: bytes.len(),
            });
            packages.push(bytes);
        }
        Ok((
            ProvisionReview {
                policy: self.policy,
                justification: self.justification,
                archives: pins,
                max_install_seconds: area51::research_packages::MAX_INSTALL_SECONDS,
                install_overlay_mib: area51::research_packages::INSTALL_OVERLAY_MIB,
                guest_memory_mib: crate::krun::guest_memory_mib(true),
                acquisition: None,
            },
            packages,
        ))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum InvocationRuntime {
    DebianStableSlim,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ObservationReceipt {
    version: u8,
    review_sha256: String,
    args: Vec<String>,
    stdin: Vec<u8>,
    exit_code: u8,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    analysis: Option<research_observation::BinaryAnalysis>,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime: Option<crate::oci_default::ResearchRuntime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provision: Option<ProvisionReview>,
}

#[derive(Serialize)]
struct ProbeReview<'a> {
    version: u8,
    action: &'static str,
    request: u64,
    reference_review: serde_json::Value,
    args: &'a [String],
    stdin: &'a [u8],
    max_wall_seconds: u64,
    max_bytes_per_output: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    analysis: Option<research_observation::BinaryAnalysis>,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    runtime: Option<&'a crate::oci_default::ResearchRuntime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provision: Option<&'a ProvisionReview>,
}

pub(crate) fn observe(
    state: &Path,
    draft: &Path,
    reference_review: &Path,
    plan: &Path,
    run: Option<(&Path, &Path)>,
) -> Result<()> {
    observe_inner(state, draft, reference_review, plan, run, false)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn observe_prepared(
    state: &Path,
    draft: &Path,
    reference_review: &Path,
    plan: &Path,
    run: Option<(&Path, &Path)>,
) -> Result<()> {
    observe_inner(state, draft, reference_review, plan, run, true)
}

fn observe_inner(
    state: &Path,
    draft: &Path,
    reference_review: &Path,
    plan: &Path,
    run: Option<(&Path, &Path)>,
    prepared: bool,
) -> Result<()> {
    let input: ProbeDraft = serde_json::from_slice(&read_file(plan, MAX_OBSERVATION_PLAN_BYTES)?)?;
    if input.request == 0 {
        return Err("Research observation requires a nonzero request number".into());
    }
    if input.analysis.is_some()
        && (!prepared
            || !input.args.is_empty()
            || !input.stdin.is_empty()
            || !cfg!(all(target_os = "linux", target_arch = "x86_64")))
    {
        return Err(
            "binary analysis requires a prepared Linux x86-64 probe without arguments or stdin"
                .into(),
        );
    }
    let probe = research_observation::Probe::new(input.args, input.stdin)?;
    with_staged_reference(state, draft, reference_review, |state, binding, body| {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let runtime = if input.analysis.is_some()
            || input.runtime.is_some()
            || (prepared && elf_interpreter(body)?.is_some())
        {
            if input.analysis.is_none() {
                research_observation::require_debian_invocation(body)?;
            }
            if prepared
                && run.is_none()
                && crate::oci_default::research_base_needs_check(state, binding.director)?
            {
                let result = std::process::Command::new(std::env::current_exe()?)
                    .args(["poc", "oci-default-run"])
                    .arg(state)
                    .args([binding.scope.program, binding.scope.cell])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .status()?;
                if !result.success() {
                    return Err(
                        "could not prepare the verified Debian runtime for this Research preview"
                            .into(),
                    );
                }
            }
            Some(crate::oci_default::research_snapshot(
                state,
                binding.director,
                binding.scope,
            )?)
        } else {
            require_static_observation_profile(body)?;
            None
        };
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            if prepared || input.runtime.is_some() {
                return Err("Debian Research is supported only on synthetic Linux x86-64".into());
            }
            require_static_observation_profile(body)?;
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let has_runtime = runtime.is_some();
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        let has_runtime = false;
        if (input.provision.is_some() || input.package_receipt.is_some()) && !has_runtime {
            return Err(
                "Research package installation requires the reviewed Debian runtime".into(),
            );
        }
        let provision = match (input.provision, input.package_receipt) {
            (None, None) => None,
            (Some(draft), None) => Some(draft.check()?),
            (Some(_), Some(_)) => {
                return Err(
                    "select a signed acquisition receipt or local pinned archives, not both".into(),
                );
            }
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            (None, Some(_)) => {
                return Err("Debian acquisition is not available on this host".into());
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            (None, Some(id)) => {
                let (receipt, packages) = crate::research_apt::load(
                    state,
                    crate::research_apt::Subject::Reference(binding),
                    &id,
                )?;
                let review = ProvisionReview {
                    policy: crate::research_apt::PROFILE.to_owned(),
                    justification: receipt.justification,
                    archives: receipt
                        .packages
                        .iter()
                        .map(|p| PackagePin {
                            sha256: p.sha256.clone(),
                            bytes: p.bytes,
                        })
                        .collect(),
                    max_install_seconds: area51::research_packages::MAX_INSTALL_SECONDS,
                    install_overlay_mib: area51::research_packages::INSTALL_OVERLAY_MIB,
                    guest_memory_mib: crate::krun::guest_memory_mib(true),
                    acquisition: Some(Acquisition {
                        receipt_sha256: id,
                        policy_sha256: receipt.policy_sha256,
                        release_sha256: receipt.release_sha256,
                        packages: receipt.packages.into_iter().map(|p| p.archive).collect(),
                    }),
                };
                Some((review, packages))
            }
        };
        if input.analysis.is_some() {
            // Exact official 6.2.6 tool artifacts. No host plugin discovery.
            let required = STATIC_ARCHIVES;
            if !provision.as_ref().is_some_and(|(r, _)| {
                r.archives.len() == required.len()
                    && required
                        .iter()
                        .all(|id| r.archives.iter().any(|p| p.sha256 == *id))
            }) {
                return Err(
                    "binary analysis requires the reviewed radare2 and r2ghidra 6.2.6 packages"
                        .into(),
                );
            }
        }
        let mut preview = serde_json::to_vec_pretty(&ProbeReview {
            version: 1,
            action: if input.analysis.is_some() {
                "one fixed read-only binary analysis in a fresh Research guest; Director-only output"
            } else {
                "one ordinary CLI invocation in a fresh Research guest; Director-only output"
            },
            request: input.request,
            reference_review: serde_json::from_slice(&binding.review(body)?)?,
            args: probe.args(),
            stdin: probe.stdin(),
            max_wall_seconds: if input.analysis.is_some() {
                research_observation::ANALYSIS_WALL_SECONDS
            } else {
                research_observation::MAX_WALL_SECONDS
            },
            max_bytes_per_output: if input.analysis.is_some() {
                research_observation::ANALYSIS_OUTPUT_BYTES
            } else {
                research_observation::MAX_OUTPUT_BYTES
            },
            analysis: input.analysis,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            runtime: runtime.as_ref(),
            provision: provision.as_ref().map(|(review, _)| review),
        })?;
        preview.push(b'\n');
        let Some((exact, destination)) = run else {
            io::stdout().lock().write_all(&preview)?;
            return Ok(());
        };
        if read_file(exact, MAX_OBSERVATION_PLAN_BYTES)? != preview {
            return Err("Research invocation differs from its exact Director review".into());
        }
        require_launch_host()?;
        let id = Sha256::digest(&preview).into();
        // Do not consume an authorization when the output cannot safely be
        // created. An empty file after failure is not a successful receipt.
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(destination)?;
        {
            let lease = crate::director::VerifiedStateLease::acquire(state, true)?;
            if lease.identity != binding.director {
                return Err("Research observation crossed Director state".into());
            }
            Ledger::open_for_launch(state)?.consume_research_observation(binding, id)?;
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let observed = if let Some(runtime) = &runtime {
            crate::poc::observe_oci_reference(
                state,
                binding,
                body,
                &probe,
                runtime,
                provision
                    .as_ref()
                    .map(|(_, bytes)| (bytes.as_slice(), input.analysis)),
                provision
                    .as_ref()
                    .and_then(|(review, _)| review.acquisition.as_ref())
                    .map(|acquisition| acquisition.policy_sha256.as_str()),
            )?
        } else {
            crate::poc::observe_research_reference(state, binding, body, &probe)?
        };
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        let observed = crate::poc::observe_research_reference(state, binding, body, &probe)?;
        let receipt = serde_json::to_vec(&ObservationReceipt {
            version: 1,
            review_sha256: digest_hex(&id),
            args: probe.args().to_owned(),
            stdin: probe.stdin().to_owned(),
            exit_code: observed.code,
            stdout: observed.stdout,
            stderr: observed.stderr,
            analysis: input.analysis,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            runtime,
            provision: provision.map(|(review, _)| review),
        })?;
        output.write_all(&receipt)?;
        output.sync_all()?;
        let lease = crate::director::VerifiedStateLease::acquire(state, true)?;
        if lease.identity != binding.director {
            return Err("Research receipt crossed Director state".into());
        }
        Ledger::open_for_launch(state)?.record_research_observation(
            binding,
            id,
            Sha256::digest(&receipt).into(),
        )?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_distinguishes_staging_from_the_static_execution_profile() {
        let mut body = [0u8; 64 + 2 * 56];
        body[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        body[16..24].copy_from_slice(&[3, 0, 62, 0, 1, 0, 0, 0]);
        body[32] = 64;
        body[52] = 64;
        body[54] = 56;
        body[56] = 2;
        body[64] = 1; // PT_LOAD
        assert!(require_static_observation_profile(&body).is_ok());
        assert!(research_observation::require_debian_invocation(&body).is_err());

        body[120] = 3; // PT_INTERP, including for position-independent executables
        assert!(validate_reference(&body).is_ok());
        assert!(
            require_static_observation_profile(&body)
                .unwrap_err()
                .to_string()
                .contains("ELF interpreter")
        );
        assert!(require_static_observation_profile(&body[..120]).is_err());
        let mut dynamic = body.to_vec();
        let path = b"/lib64/ld-linux-x86-64.so.2\0";
        dynamic[128..136].copy_from_slice(&(body.len() as u64).to_le_bytes());
        dynamic[152..160].copy_from_slice(&(path.len() as u64).to_le_bytes());
        dynamic.extend_from_slice(path);
        assert_eq!(
            elf_interpreter(&dynamic).unwrap(),
            Some(&path[..path.len() - 1])
        );
        assert!(require_static_observation_profile(&dynamic).is_err());
        assert!(research_observation::require_debian_invocation(&dynamic).is_ok());
        dynamic[body.len() + 1] = b'X';
        assert!(research_observation::require_debian_invocation(&dynamic).is_err());
        *dynamic.last_mut().unwrap() = b'X';
        assert!(elf_interpreter(&dynamic).is_err());

        body[120] = 0;
        body[64] = 0;
        assert!(
            require_static_observation_profile(&body)
                .unwrap_err()
                .to_string()
                .contains("loadable ELF segment")
        );
        body[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(require_static_observation_profile(&body).is_err());
        body[32..40].copy_from_slice(&64u64.to_le_bytes());
        body[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(require_static_observation_profile(&body).is_err());
    }

    #[test]
    fn binary_input_denies_links_wrong_format_and_oversized_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("fixture");
        fs::write(&path, "plain text")?;
        assert!(read_reference(&path).is_err());
        let mut body = [0u8; 64];
        body[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        body[16..24].copy_from_slice(&[2, 0, 62, 0, 1, 0, 0, 0]);
        body[52] = 64;
        fs::write(&path, body)?;
        assert_eq!(read_reference(&path)?, body);
        let symlink = temp.path().join("symlink");
        std::os::unix::fs::symlink(&path, &symlink)?;
        assert!(read_reference(&symlink).is_err());
        let alias = temp.path().join("hardlink");
        fs::hard_link(&path, &alias)?;
        assert!(read_reference(&path).is_err());
        fs::remove_file(alias)?;
        let mut wrong_arch = body;
        wrong_arch[18] = 183;
        fs::write(&path, wrong_arch)?;
        assert!(read_reference(&path).is_err());
        fs::write(&path, body)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_len((MAX_RESEARCH_REFERENCE_BYTES + 1) as u64)?;
        assert!(read_reference(&path).is_err());
        Ok(())
    }
}
