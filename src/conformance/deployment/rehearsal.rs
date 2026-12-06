//! Fixed synthetic exercise of the protected Native runtime boundaries.

use std::{
    cell::RefCell,
    collections::BTreeSet,
    io::{BufRead, BufReader, Read, Write},
    num::NonZeroU64,
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::Path,
    sync::Arc,
    thread,
    time::Duration,
};

use area51::capsule::TaskCapsule;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::{VerifiedNativeInstallation, installed_protected_native},
    director::{self, VerifiedStateLease},
    ledger::{DirectorExecutionOutcome, Ledger, Scope},
    package_release::ReleasePurpose,
    poc::{
        CLAMP_SOURCE,
        managed_inference::{ManagedInferenceRun, ManagedRunGate, PublicationLease},
        native_qualification_capsule,
    },
    responses::{ManagedInferenceReview, SubscriptionApproval, Usage},
    scratch::{Recovery, ScratchRoot},
    signin,
};

use super::{POLICY, authority, digest, network_scope};

const CALLS: usize = 3;
const STAGES: [&str; CALLS + 2] = [
    "worker-start",
    "inference",
    "inference",
    "inference",
    "publication",
];
const EPOCH: NonZeroU64 = NonZeroU64::MIN;
const MAX_CHALLENGE_BYTES: u64 = 1024;
const SCOPE: Scope<&str> = Scope {
    program: "Synthetic Protected Rehearsal",
    cell: "Native",
};

pub(crate) fn run(publisher: &Path, reviewed_release: &str) -> Result<()> {
    let installation = installed_protected_native(publisher, reviewed_release)?;
    super::check_host_prerequisites()?;
    let temporary = tempfile::Builder::new()
        .prefix("a51pr-")
        .tempdir_in("/tmp")?;
    let state = temporary.path().join("state");
    director::report(Some(&state), true)?;
    let capsule = native_qualification_capsule()?;
    let artifact_sha256 = <[u8; 32]>::from(Sha256::digest(CLAMP_SOURCE));
    let (route, fixture) = signin::prepare_local_native_responses(
        &capsule,
        std::str::from_utf8(CLAMP_SOURCE)?.to_owned(),
    )?;
    let (identity, approval, inference) =
        director::with_verified_state(&state, true, |path, identity| {
            let mut ledger = Ledger::create_or_open(path)?;
            ledger.create_program(SCOPE.program)?;
            ledger.create_cell(SCOPE.program, SCOPE.cell)?;
            let mut context = Vec::new();
            capsule.write(&mut context)?;
            let mut hash = Sha256::new();
            hash.update(b"AREA51 synthetic protected Native rehearsal assignment v1\0");
            hash.update(identity);
            hash.update(installation.manifest_digest);
            hash.update(context);
            let assignment_review = hash.finalize().into();
            ledger.approve_director_assignment(
                &capsule,
                SCOPE,
                &assignment_review,
                Default::default(),
            )?;
            let approval = SubscriptionApproval::protected_rehearsal(
                &capsule,
                &route,
                artifact_sha256,
                ManagedInferenceReview {
                    director: identity,
                    assignment_review,
                    package_manifest: installation.manifest_digest,
                    policy: POLICY,
                    replace_output: false,
                    component_check: None,
                    archive: None,
                    named_sources: Vec::new(),
                    search_named_source: false,
                },
            )?;
            let inference =
                ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
            if ledger
                .protected_native_recipient_review(inference, &capsule, None)
                .is_ok()
            {
                return Err("deployed protected admission accepted a rehearsal recipient".into());
            }
            Ok((identity, approval, inference))
        })?;
    let review = approval.review()?;
    let scope = SignerScope {
        deployment: digest(
            &[
                b"AREA51 synthetic protected Native rehearsal deployment v1\0".as_slice(),
                reviewed_release.as_bytes(),
                &identity,
            ]
            .concat(),
        ),
        network: network_scope::current()?,
        disclosure: digest(
            &[
                b"AREA51 synthetic protected Native rehearsal disclosure v1\0".as_slice(),
                &identity,
                &inference.to_be_bytes(),
                review.as_bytes(),
            ]
            .concat(),
        ),
        launch: digest(review.as_bytes()),
        publication: crate::package_release::digest_hex(&artifact_sha256),
    };
    let key =
        Ed25519KeyPair::generate().map_err(|_| "synthetic authority key generation failed")?;
    let public = key.public_key().as_ref().try_into()?;
    let (client, signer_endpoint) = UnixStream::pair()?;
    let authority = authority::Channel::inherited(client.as_raw_fd())?;
    drop(client);
    let gate = RehearsalGate {
        state: &state,
        identity,
        capsule: &capsule,
        installation: &installation,
        inference,
        review: review.as_bytes(),
        artifact_sha256,
        scope: &scope,
        public,
        authority: RefCell::new(authority),
        pending: RefCell::new(None),
    };
    let signer_scope = scope.clone();
    let signer = thread::Builder::new().spawn(move || {
        sign_rehearsal(signer_endpoint, &key, &signer_scope).map_err(|error| error.to_string())
    })?;
    let mut server = None;
    let result = ManagedInferenceRun {
        state: &state,
        installation: &installation,
        capsule: &capsule,
        scope: SCOPE,
        source_bundle: &[],
    }
    .run_protected(
        route,
        approval,
        || {
            // Only the guarded load step starts the loopback provider and its sentinel.
            let (credential, handle) = fixture.start()?;
            server = Some(handle);
            Ok(credential)
        },
        &gate,
    );
    drop(gate);
    let signed = signer
        .join()
        .map_err(|_| "synthetic Native rehearsal signer panicked")?;
    let provider = server
        .map(|handle| {
            handle
                .join()
                .map_err(|_| "synthetic Native rehearsal provider panicked")
        })
        .transpose()?;
    let (execution, terminal, usage) = result?;
    signed?;
    provider.ok_or("synthetic Native rehearsal provider did not start")??;

    let ledger = Ledger::open_director_read_only(&state)?;
    if terminal != DirectorExecutionOutcome::Completed
        || usage
            != (Usage {
                input: 30,
                output: 12,
                completed_requests: 3,
                unconfirmed_requests: 0,
            })
        || ledger.inference_usage(execution)? != usage
        || ledger.artifact(execution)?.contents != CLAMP_SOURCE
    {
        return Err(
            "protected Native rehearsal did not confirm three calls and the exact artifact".into(),
        );
    }
    if ScratchRoot::open_checked(&state, Some(identity))?.recover()? != Recovery::default() {
        return Err("protected Native rehearsal did not leave empty managed scratch".into());
    }
    drop(ledger);
    temporary.close()?;
    println!(
        "Synthetic protected Native rehearsal passed with three confirmed requests, the exact artifact and clean worker teardown. Protected qualification remains separate."
    );
    Ok(())
}

#[derive(Clone)]
struct SignerScope {
    deployment: String,
    network: String,
    disclosure: String,
    launch: String,
    publication: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Launch,
    Inference(i64),
    Publication(i64),
}

impl Phase {
    fn boundary(&self) -> &'static str {
        match self {
            Self::Launch => "worker-start",
            Self::Inference(_) => "inference",
            Self::Publication(_) => "publication",
        }
    }

    fn execution(&self) -> Option<i64> {
        match self {
            Self::Launch => None,
            Self::Inference(execution) | Self::Publication(execution) => Some(*execution),
        }
    }
}

struct RehearsalGate<'a> {
    state: &'a Path,
    identity: [u8; 16],
    capsule: &'a TaskCapsule,
    installation: &'a VerifiedNativeInstallation,
    inference: i64,
    review: &'a [u8],
    artifact_sha256: [u8; 32],
    scope: &'a SignerScope,
    public: [u8; 32],
    authority: RefCell<authority::Channel>,
    pending: RefCell<Option<(Phase, authority::CurrentResponse)>>,
}

impl RehearsalGate<'_> {
    fn verify_local(&self, lease: &VerifiedStateLease, execution: Option<i64>) -> Result<()> {
        lease.require_current()?;
        let ledger = Ledger::open_director_read_only(&lease.path)?;
        if lease.identity != self.identity
            || ledger.native_recipient_review(self.inference, self.capsule, execution)?
                != self.review
        {
            return Err(
                "synthetic Native rehearsal lost its exact Director recipient binding".into(),
            );
        }
        if network_scope::current()? != self.scope.network {
            return Err("synthetic Native rehearsal network observation changed".into());
        }
        self.installation.generation.require_current()
    }

    fn authorize(&self, phase: Phase, payload_sha256: &str) -> Result<()> {
        let lease = VerifiedStateLease::acquire(self.state, false)?;
        self.verify_local(&lease, phase.execution())?;
        drop(lease);
        if self.pending.borrow().is_some() {
            return Err("synthetic Native authority response is still pending".into());
        }
        let response = authority::query(
            &self.public,
            &self.scope.deployment,
            &self.scope.network,
            Some(&self.scope.disclosure),
            Some(authority::Operation {
                boundary: phase.boundary(),
                payload_sha256,
            }),
            &mut self.authority.borrow_mut(),
        )?;
        if response.epoch != EPOCH {
            return Err("synthetic Native authority epoch differs".into());
        }
        *self.pending.borrow_mut() = Some((phase, response));
        Ok(())
    }

    fn lease(&self, expected: &str) -> Result<Box<dyn PublicationLease + '_>> {
        let (phase, response) = self
            .pending
            .borrow_mut()
            .take()
            .ok_or("synthetic Native rehearsal requires an authority response")?;
        if phase.boundary() != expected {
            return Err("synthetic Native authority response crossed operation stages".into());
        }
        let director = VerifiedStateLease::acquire(self.state, false)?;
        self.verify_local(&director, phase.execution())?;
        response.require_current()?;
        Ok(Box::new(RehearsalLease {
            gate: self,
            director,
            phase,
            response,
            _generation: Arc::clone(&self.installation.generation),
        }))
    }
}

impl ManagedRunGate for RehearsalGate<'_> {
    fn is_rehearsal(&self) -> bool {
        true
    }

    fn authorize_launch(
        &self,
        installation: &VerifiedNativeInstallation,
        capsule: &TaskCapsule,
        approval: &SubscriptionApproval,
    ) -> Result<()> {
        if installation.purpose != ReleasePurpose::Protected
            || !Arc::ptr_eq(&installation.generation, &self.installation.generation)
            || capsule != self.capsule
            || !approval.is_protected_rehearsal()
            || approval.review()?.as_bytes() != self.review
        {
            return Err("synthetic Native rehearsal launch differs from the fixed review".into());
        }
        self.authorize(Phase::Launch, &self.scope.launch)
    }

    fn launch_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
        self.lease("worker-start")
    }

    fn authorize_disclosure(&self, execution: i64, request: &[u8]) -> Result<()> {
        self.authorize(Phase::Inference(execution), &digest(request))
    }

    fn disclosure_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
        self.lease("inference")
    }

    fn authorize_publication(&self, execution: i64, artifact_sha256: [u8; 32]) -> Result<()> {
        if artifact_sha256 != self.artifact_sha256 {
            return Err("synthetic Native rehearsal artifact differs from the fixed bytes".into());
        }
        self.authorize(Phase::Publication(execution), &self.scope.publication)
    }

    fn publication_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
        self.lease("publication")
    }
}

struct RehearsalLease<'a> {
    gate: &'a RehearsalGate<'a>,
    director: VerifiedStateLease,
    phase: Phase,
    response: authority::CurrentResponse,
    _generation: Arc<crate::package_release::InstalledGeneration>,
}

impl PublicationLease for RehearsalLease<'_> {
    fn require_guest_staging(&self, execution: i64) -> Result<()> {
        if self.phase != Phase::Launch {
            return Err("synthetic Native guest staging requires the launch lease".into());
        }
        self.gate.verify_local(&self.director, Some(execution))?;
        self.response.require_current()
    }

    fn require_current(&self) -> bool {
        self.response.require_current().is_ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    purpose: String,
    nonce: String,
    deployment_sha256: String,
    network_scope_sha256: String,
    disclosure_sha256: String,
    operation: ChallengeOperation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeOperation {
    boundary: String,
    payload_sha256: String,
}

#[derive(Default)]
struct Transcript {
    nonces: BTreeSet<String>,
    inference: BTreeSet<String>,
}

impl Transcript {
    fn check(&mut self, bytes: &[u8], scope: &SignerScope, stage: &str) -> Result<()> {
        let challenge: Challenge = serde_json::from_slice(bytes)?;
        let payload = &challenge.operation.payload_sha256;
        if challenge.purpose != "protected-native-disclosure-review-v1"
            || challenge.deployment_sha256 != scope.deployment
            || challenge.network_scope_sha256 != scope.network
            || challenge.disclosure_sha256 != scope.disclosure
            || challenge.operation.boundary != stage
            || !crate::package_release::valid_digest(payload)
            || !crate::package_release::valid_digest(&challenge.nonce)
            || self.nonces.contains(&challenge.nonce)
            || match stage {
                "worker-start" => payload != &scope.launch,
                "publication" => payload != &scope.publication,
                "inference" => self.inference.contains(payload),
                _ => true,
            }
        {
            return Err("synthetic Native signer refused a crossed or replayed challenge".into());
        }
        self.nonces.insert(challenge.nonce);
        if stage == "inference" {
            self.inference.insert(challenge.operation.payload_sha256);
        }
        Ok(())
    }
}

fn sign_rehearsal(stream: UnixStream, signer: &Ed25519KeyPair, scope: &SignerScope) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut client = BufReader::new(stream);
    let mut transcript = Transcript::default();
    for stage in STAGES {
        let mut bytes = Vec::new();
        (&mut client)
            .take(MAX_CHALLENGE_BYTES + 1)
            .read_until(b'\n', &mut bytes)?;
        if bytes.len() as u64 > MAX_CHALLENGE_BYTES || !bytes.ends_with(b"\n") {
            return Err(
                "synthetic Native signer received an oversized or incomplete challenge".into(),
            );
        }
        transcript.check(&bytes, scope, stage)?;
        let signature = signer.sign(&authority::signing_bytes(&bytes, EPOCH));
        writeln!(
            client.get_mut(),
            "{{\"epoch\":{EPOCH},\"signature\":\"{}\"}}",
            crate::package_release::digest_hex(signature.as_ref()),
        )?;
    }
    let mut trailing = [0];
    if client.read(&mut trailing)? != 0 || transcript.inference.len() != CALLS {
        return Err("synthetic Native signer did not observe the exact operation sequence".into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn synthetic_authority_checks_exact_stages_and_rejects_replays() -> Result<()> {
    let scope = SignerScope {
        deployment: digest(b"synthetic protected declaration"),
        network: digest(b"synthetic network observation"),
        disclosure: digest(b"synthetic briefing selection"),
        launch: digest(b"synthetic reviewed launch"),
        publication: digest(CLAMP_SOURCE),
    };
    let mut transcript = Transcript::default();
    let frame = |nonce, boundary, payload: &str| -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&serde_json::json!({
            "purpose":"protected-native-disclosure-review-v1",
            "nonce":digest(&[nonce]),
            "deployment_sha256":scope.deployment,
            "network_scope_sha256":scope.network,
            "disclosure_sha256":scope.disclosure,
            "operation": {"boundary":boundary,"payload_sha256":payload}
        }))?)
    };
    assert!(
        transcript
            .check(
                &frame(1, "publication", &scope.launch)?,
                &scope,
                "worker-start"
            )
            .is_err()
    );
    let launch = frame(1, "worker-start", &scope.launch)?;
    transcript.check(&launch, &scope, "worker-start")?;
    assert!(transcript.check(&launch, &scope, "worker-start").is_err());
    for nonce in [2, 3, 4] {
        let body = digest(&[nonce]);
        transcript.check(&frame(nonce, "inference", &body)?, &scope, "inference")?;
        assert!(
            transcript
                .check(
                    &frame(nonce + 100, "inference", &body)?,
                    &scope,
                    "inference"
                )
                .is_err()
        );
    }
    assert!(
        transcript
            .check(
                &frame(5, "publication", &scope.launch)?,
                &scope,
                "publication"
            )
            .is_err()
    );
    transcript.check(
        &frame(5, "publication", &scope.publication)?,
        &scope,
        "publication",
    )?;
    assert_eq!(transcript.nonces.len(), STAGES.len());
    assert_eq!(transcript.inference.len(), CALLS);

    let key = Ed25519KeyPair::generate().map_err(|_| "synthetic test key generation failed")?;
    let public = key.public_key().as_ref().try_into()?;
    let (client, signer) = UnixStream::pair()?;
    let mut channel = authority::Channel::inherited(client.as_raw_fd())?;
    drop(client);
    thread::scope(|threads| -> Result<()> {
        let scope_ref = &scope;
        let signer = threads.spawn(move || {
            sign_rehearsal(signer, &key, scope_ref).map_err(|error| error.to_string())
        });
        let exchange = (|| -> Result<()> {
            let payloads = [
                scope.launch.clone(),
                digest(b"first request"),
                digest(b"second request"),
                digest(b"third request"),
                scope.publication.clone(),
            ];
            for (boundary, payload) in STAGES.into_iter().zip(&payloads) {
                let response = authority::query(
                    &public,
                    &scope.deployment,
                    &scope.network,
                    Some(&scope.disclosure),
                    Some(authority::Operation {
                        boundary,
                        payload_sha256: payload,
                    }),
                    &mut channel,
                )?;
                assert_eq!(response.epoch, EPOCH);
            }
            Ok(())
        })();
        drop(channel);
        let signed = signer.join().map_err(|_| "synthetic signer panicked")?;
        exchange?;
        signed?;
        Ok(())
    })?;
    Ok(())
}
