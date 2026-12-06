//! Read-only verification of a protected Native deployment review.

use std::{
    ffi::OsString,
    io::{self, Write},
    num::NonZeroU64,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::{
    Binding, ClockSample, MAX_AGE_SECONDS, MAX_RECORD_BYTES, PASSED_CHECKS, POLICY,
    VerifiedNativeInstallation, activation, authority, check_host_prerequisites,
    protected_runtime_binding,
};
use crate::{Result, director, ledger::Ledger, package_release};

mod network_scope;
pub(crate) mod rehearsal;

const REVIEW_CONTEXT: &[u8] = b"AREA51 protected Native deployment review v1\0";
const PROTECTED_CHECKS: &[&str] = &[
    "protected-native-runtime-and-resource-isolation-v1",
    "protected-director-broker-and-credential-custody-v1",
    "protected-network-change-and-restore-epoch-v1",
    "protected-admission-revocation-and-outage-v1",
];

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ReviewPurpose {
    ProtectedNativeDeploymentV1,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum QualificationPurpose {
    ProtectedNativeConformanceV1,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeploymentReview {
    purpose: ReviewPurpose,
    policy: u32,
    state: PathBuf,
    director: [u8; 16],
    service_uid: u32,
    publisher_key_sha256: String,
    reviewer_key_sha256: String,
    release_metadata_sha256: String,
    qualification_sha256: String,
    network_scope_sha256: String,
    epoch: NonZeroU64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Qualification {
    purpose: QualificationPurpose,
    policy: u32,
    native_binding_sha256: String,
    clock: ClockSample,
    passed: Vec<String>,
}

#[derive(Serialize)]
struct QualificationInput<'a> {
    purpose: &'static str,
    policy: u32,
    native_binding_sha256: String,
    clock: ClockSample,
    network_scope_sha256: String,
    required_checks: Vec<&'a str>,
}

pub(crate) fn qualification_input(publisher: &Path, reviewed_release: &str) -> Result<()> {
    let publisher = package_release::trusted_public(publisher)?;
    let (binding, generation) = protected_runtime_binding(&publisher, reviewed_release)?;
    check_host_prerequisites()?;
    let input = QualificationInput {
        purpose: "protected-native-qualification-input-v1",
        policy: POLICY,
        native_binding_sha256: binding_digest(&binding)?,
        clock: ClockSample::current()?,
        network_scope_sha256: network_scope::current()?,
        required_checks: PASSED_CHECKS
            .iter()
            .chain(PROTECTED_CHECKS)
            .copied()
            .collect(),
    };
    generation.require_current()?;
    io::stdout().lock().write_all(&encode(&input)?)?;
    Ok(())
}

pub(crate) fn preview(args: &[OsString]) -> Result<()> {
    let [
        state,
        publisher,
        reviewer,
        release,
        qualification,
        network_scope,
        epoch,
    ] = args
    else {
        return Err("protected deployment preview requires state, both role keys, the reviewed release and qualification, network scope and epoch".into());
    };
    let publisher = package_release::trusted_public(Path::new(publisher))?;
    let reviewer = package_release::trusted_public(Path::new(reviewer))?;
    if publisher == reviewer {
        return Err("protected deployment requires separate publisher and reviewer keys".into());
    }
    let release = release.to_str().ok_or("invalid reviewed release digest")?;
    let network_scope = network_scope
        .to_str()
        .filter(|value| package_release::valid_digest(value))
        .ok_or("expected a lowercase SHA-256 network scope digest")?;
    let epoch = epoch.to_str().ok_or("invalid authority epoch")?.parse()?;
    let bytes = package_release::read_bounded(Path::new(qualification), MAX_RECORD_BYTES as usize)?;
    let evidence: Qualification = decode(&bytes)?;
    director::with_verified_state(Path::new(state), false, |directory, identity| {
        Ledger::open_director_read_only(directory)?;
        let (binding, generation) = protected_runtime_binding(&publisher, release)?;
        check_host_prerequisites()?;
        check_qualification(&evidence, &binding, ClockSample::current()?)?;
        if network_scope::current()? != network_scope {
            return Err("protected deployment network scope differs from the current host".into());
        }
        let review = DeploymentReview {
            purpose: ReviewPurpose::ProtectedNativeDeploymentV1,
            policy: POLICY,
            state: directory.to_owned(),
            director: identity,
            service_uid: std::fs::metadata(directory)?.uid(),
            publisher_key_sha256: digest(&publisher),
            reviewer_key_sha256: digest(&reviewer),
            release_metadata_sha256: release.to_owned(),
            qualification_sha256: digest(&bytes),
            network_scope_sha256: network_scope.to_owned(),
            epoch,
        };
        generation.require_current()?;
        io::stdout().lock().write_all(&encode(&review)?)?;
        Ok(())
    })
}

pub(crate) struct Exchange {
    pub(crate) disclosure: Option<activation::Disclosure>,
    pub(crate) channel: authority::Channel,
}

pub(crate) mod run;

struct ReviewedDeployment {
    publisher: [u8; 32],
    reviewer: [u8; 32],
    review: DeploymentReview,
    qualification: Qualification,
    digest: String,
}

struct DeploymentObservation {
    installation: VerifiedNativeInstallation,
    activation: Option<activation::VerifiedActivation>,
}

impl ReviewedDeployment {
    fn require_current_network_scope(&self) -> Result<()> {
        require_network_scope(&self.review.network_scope_sha256)
    }

    fn open(
        publisher: &Path,
        reviewer: &Path,
        review: &Path,
        signature: &Path,
        qualification: &Path,
    ) -> Result<Self> {
        let publisher = package_release::trusted_public(publisher)?;
        let reviewer = package_release::trusted_public(reviewer)?;
        if publisher == reviewer {
            return Err(
                "protected deployment requires separate publisher and reviewer keys".into(),
            );
        }
        let review_bytes = package_release::read_bounded(review, MAX_RECORD_BYTES as usize)?;
        let signature = package_release::read_signature(signature)?;
        let evidence = package_release::read_bounded(qualification, MAX_RECORD_BYTES as usize)?;
        let review = verify_review(&publisher, &reviewer, &review_bytes, &signature, &evidence)?;
        Ok(Self {
            publisher,
            reviewer,
            review,
            qualification: decode(&evidence)?,
            digest: digest(&review_bytes),
        })
    }

    fn observe(
        &self,
        state: &Path,
        disclosure: Option<&activation::Disclosure>,
    ) -> Result<DeploymentObservation> {
        director::with_verified_state(state, false, |directory, identity| {
            let ledger = Ledger::open_director_read_only(directory)?;
            if directory != self.review.state
                || identity != self.review.director
                || std::fs::metadata(directory)?.uid() != self.review.service_uid
            {
                return Err("protected deployment review differs from the current Director or service identity".into());
            }
            let (binding, generation) =
                protected_runtime_binding(&self.publisher, &self.review.release_metadata_sha256)?;
            check_host_prerequisites()?;
            check_qualification(&self.qualification, &binding, ClockSample::current()?)?;
            self.require_current_network_scope()?;
            let activation = disclosure
                .map(|disclosure| {
                    activation::require_current(
                        &ledger,
                        directory,
                        identity,
                        disclosure,
                        &self.digest,
                    )
                })
                .transpose()?;
            generation.require_current()?;
            Ok(DeploymentObservation {
                installation: VerifiedNativeInstallation {
                    generation,
                    path: binding.installation,
                    manifest_digest: binding.package_manifest,
                    profile: binding.profile.name,
                    purpose: package_release::ReleasePurpose::Protected,
                },
                activation,
            })
        })
    }

    fn confirm(
        &self,
        state: &Path,
        disclosure: Option<&activation::Disclosure>,
        channel: &mut authority::Channel,
        operation: Option<authority::Operation<'_>>,
    ) -> Result<(DeploymentObservation, authority::CurrentResponse)> {
        // Release local locks for the external exchange, then reacquire and
        // recheck the complete deployment before returning the final lease.
        let activation = self.observe(state, disclosure)?.activation;
        let response = authority::query(
            &self.reviewer,
            &self.digest,
            &self.review.network_scope_sha256,
            activation
                .as_ref()
                .map(|activation| activation.disclosure_sha256.as_str()),
            operation,
            channel,
        )?;
        if response.epoch != self.review.epoch {
            return Err(
                "protected deployment authority epoch differs from the signed review".into(),
            );
        }
        let observed = self.observe(state, disclosure)?;
        if observed.activation != activation {
            return Err(
                "protected Director activation changed during the authority exchange".into(),
            );
        }
        response.require_current()?;
        require_live_channel(channel)?;
        Ok((observed, response))
    }
}

/// Between signed response exchanges the inherited stream must be open and idle.
fn require_live_channel(channel: &authority::Channel) -> Result<()> {
    let authority::Channel::Connected(stream) = channel else {
        // A stdio diagnostic can consume a single response from a pipe.
        return Ok(());
    };
    let mut ready = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the record is initialized, the live stream owns the descriptor,
    // and a zero timeout prevents waiting or consuming bytes.
    let status = unsafe { libc::poll(&raw mut ready, 1, 0) };
    if status < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if status != 0 {
        return Err("protected deployment authority channel closed or sent unexpected data".into());
    }
    Ok(())
}

pub(crate) fn inspect(
    state: &Path,
    publisher: &Path,
    reviewer: &Path,
    review: &Path,
    signature: &Path,
    qualification: &Path,
    mut exchange: Exchange,
) -> Result<()> {
    let deployment =
        ReviewedDeployment::open(publisher, reviewer, review, signature, qualification)?;
    let (observed, response) = deployment.confirm(
        state,
        exchange.disclosure.as_ref(),
        &mut exchange.channel,
        None,
    )?;
    observed.installation.generation.require_current()?;
    if observed.installation.purpose != package_release::ReleasePurpose::Protected {
        return Err("protected deployment requires a protected installation".into());
    }
    response.require_current()?;
    println!(
        "Verified the protected Native deployment review and authority epoch {}. Protected operation remains disabled.",
        response.epoch,
    );
    if observed.activation.is_some() {
        println!("Verified exact protected Director activation for the selected disclosure.");
    }
    Ok(())
}

fn verify_review(
    publisher: &[u8; 32],
    reviewer: &[u8; 32],
    bytes: &[u8],
    signature: &[u8],
    evidence: &[u8],
) -> Result<DeploymentReview> {
    package_release::verify_detached(reviewer, &[REVIEW_CONTEXT, bytes].concat(), signature)
        .map_err(|_| "invalid protected deployment reviewer signature")?;
    let review: DeploymentReview = decode(bytes)?;
    if review.policy != POLICY
        || review.publisher_key_sha256 != digest(publisher)
        || review.reviewer_key_sha256 != digest(reviewer)
        || review.qualification_sha256 != digest(evidence)
    {
        return Err(
            "protected deployment review differs from the selected keys, policy or qualification"
                .into(),
        );
    }
    Ok(review)
}

fn check_qualification(
    qualification: &Qualification,
    binding: &Binding,
    clock: ClockSample,
) -> Result<()> {
    if qualification.policy != POLICY
        || qualification.native_binding_sha256 != binding_digest(binding)?
        || !qualification
            .passed
            .iter()
            .map(String::as_str)
            .eq(PASSED_CHECKS.iter().chain(PROTECTED_CHECKS).copied())
    {
        return Err("required protected Native conformance is missing or differs".into());
    }
    qualification.clock.require_current(clock, MAX_AGE_SECONDS)
}

fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let document: T = serde_json::from_slice(bytes)
        .map_err(|_| "invalid protected deployment document or purpose")?;
    if encode(&document)? != bytes {
        return Err("protected deployment document is noncanonical".into());
    }
    Ok(document)
}

fn encode(document: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(document)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn binding_digest(binding: &Binding) -> Result<String> {
    Ok(digest(&serde_json::to_vec(binding)?))
}

fn digest(bytes: &[u8]) -> String {
    package_release::digest_hex(&Sha256::digest(bytes))
}

fn require_network_scope(reviewed: &str) -> Result<()> {
    if network_scope::current()? != reviewed {
        return Err("protected deployment network scope differs from the current host".into());
    }
    Ok(())
}

#[cfg(test)]
mod channel_tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use std::{
        io::{BufRead, BufReader},
        net::Shutdown,
        os::unix::net::UnixStream,
        sync::mpsc,
        thread,
    };

    #[test]
    fn protected_deployment_denies_a_different_network_scope() -> Result<()> {
        let current = network_scope::current()?;
        require_network_scope(&current)?;
        let changed = if current.starts_with('0') { '1' } else { '0' };
        let stale = format!("{changed}{}", &current[1..]);
        assert!(require_network_scope(&stale).is_err());
        Ok(())
    }

    #[test]
    fn signed_protected_authority_must_still_be_connected_at_the_boundary() -> Result<()> {
        let key =
            Ed25519KeyPair::generate().map_err(|_| "fixture authority key generation failed")?;
        let public: [u8; 32] = key.public_key().as_ref().try_into()?;
        let (runtime, signer) = UnixStream::pair()?;
        let mut channel = authority::Channel::Connected(runtime);
        let (disconnect, wait) = mpsc::channel::<()>();
        let signer = thread::spawn(move || -> io::Result<()> {
            let mut signer = BufReader::new(signer);
            let mut challenge = Vec::new();
            signer.read_until(b'\n', &mut challenge)?;
            let epoch = NonZeroU64::MIN;
            let signature = key.sign(&authority::signing_bytes(&challenge, epoch));
            writeln!(
                signer.get_mut(),
                "{{\"epoch\":{epoch},\"signature\":\"{}\"}}",
                package_release::digest_hex(signature.as_ref()),
            )?;
            let _ = wait.recv();
            signer.get_ref().shutdown(Shutdown::Write)
        });
        let receipt = authority::query(
            &public,
            &"01".repeat(32),
            &"02".repeat(32),
            Some(&"03".repeat(32)),
            Some(authority::Operation {
                boundary: "publication",
                payload_sha256: &"04".repeat(32),
            }),
            &mut channel,
        )?;
        receipt.require_current()?;
        require_live_channel(&channel)?;
        disconnect.send(())?;
        signer.join().expect("fixture authority thread")?;
        // Clock freshness alone cannot authorize publication after disconnect.
        receipt.require_current()?;
        assert!(require_live_channel(&channel).is_err());
        Ok(())
    }

    #[test]
    fn protected_authority_rejects_unsolicited_frames_and_peer_eof() -> Result<()> {
        let (runtime, mut signer) = UnixStream::pair()?;
        let channel = authority::Channel::Connected(runtime);
        require_live_channel(&channel)?;
        signer.write_all(b"unsolicited authority frame\n")?;
        assert!(require_live_channel(&channel).is_err());

        let (runtime, signer) = UnixStream::pair()?;
        let channel = authority::Channel::Connected(runtime);
        signer.shutdown(Shutdown::Write)?;
        assert!(require_live_channel(&channel).is_err());
        require_live_channel(&authority::Channel::Stdio)
    }
}
