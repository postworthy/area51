//! Director-side Responses transport and bounded event normalization.

pub(crate) mod contractor_tool;
pub(crate) mod repository;
pub(crate) use repository::RepositoryInferenceRequest;

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use crate::{
    budget_policy::{MIN_MODEL_TOKEN_ALLOWANCE, RepositoryTiming, require_live_minimum},
    ledger::{InferenceJournal, Ledger, ReviewedArchive, ReviewedNamedSource},
    poc::managed_inference::ManagedRunGate,
};
use area51::{
    agent::{
        ComponentCheck, MAX_ARTIFACT_BYTES, MAX_OUTPUT_EXCERPT_BYTES, MAX_OUTPUT_EXCERPT_LINES,
        ModelEvent, ModelInput, ModelProvider, OutputLineRange, ToolResult, WorkspaceInventory,
    },
    capsule::{SourceFile, SourceRevision, TaskCapsule},
    protocol::{
        self as p, ArchiveRef, CONTRACTOR_INFER, CONTRACTOR_RESULT, CONTRACTOR_SPAWN_V1_CALL,
        CONTRACTOR_SPAWN_V2_CALL, CONTRACTOR_STREAM, CONTRACTOR_STREAM_BYTES,
        CONTRACTOR_STREAM_END,
    },
    repository_capsule::RepositoryCapsule,
    source_bundle::{self, NamedSourceRevision},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAX_EVENT_BYTES: usize = 32 * 1024;
const MAX_STREAM_BYTES: u64 = 128 * 1024;
const MAX_ERROR_BODY_BYTES: u64 = 8 * 1024;
const MAX_OUTPUT_TOKENS: u64 = MIN_MODEL_TOKEN_ALLOWANCE;
const MODEL: &str = "area51-synthetic-model";
pub(crate) const WORKSPACE_NAMESPACE: &str = "workspace";
const MAX_SUBSCRIPTION_REQUEST_BYTES: usize = 16 * 1024;
pub(crate) const OPENAI_RESPONSES_ENDPOINT: &str = "https://api.openai.com/v1/responses";
pub(crate) const LIVE_REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
pub(crate) const LOCAL_NATIVE_ACCOUNT: &str = "area51-local-synthetic-fixture";
pub(crate) const LOCAL_NATIVE_MODEL: &str = "area51-local-deterministic";

pub(crate) struct SubscriptionCredential {
    account: String,
    token: Zeroizing<String>,
    expires_at: u64,
}

impl SubscriptionCredential {
    pub(crate) fn new(account: String, token: Zeroizing<String>, expires_at: u64) -> Self {
        Self {
            account,
            token,
            expires_at,
        }
    }

    pub(crate) fn authorization_header(&self) -> io::Result<ureq::http::HeaderValue> {
        let authorization = Zeroizing::new(format!("Bearer {}", self.token.as_str()));
        let mut header = ureq::http::HeaderValue::from_str(&authorization)
            .map_err(|_| invalid("invalid subscription authorization header"))?;
        header.set_sensitive(true);
        Ok(header)
    }
}

pub(crate) fn valid_model_slug(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 128
        && model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[derive(Clone)]
pub(crate) struct SubscriptionRoute {
    endpoint: String,
    config: ureq::config::Config,
    local_fixture_certificate: Option<[u8; 32]>,
}

impl SubscriptionRoute {
    pub(crate) fn new(endpoint: String, config: ureq::config::Config) -> Self {
        Self {
            endpoint,
            config,
            local_fixture_certificate: None,
        }
    }

    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub(crate) fn with_local_fixture_certificate(mut self, cert: &[u8]) -> Self {
        self.local_fixture_certificate = Some(Sha256::digest(cert).into());
        self
    }
}

#[derive(Clone)]
pub(crate) struct SubscriptionApproval {
    capsule: Vec<u8>,
    account: String,
    model: String,
    destination: String,
    requests: u32,
    confirmed_tokens: u64,
    managed: Option<ManagedInferenceReview>,
    protected_native: bool,
    protected_issuance: Option<[u8; 16]>,
    protected_rehearsal: bool,
    capture_checkpoint: bool,
    contractor: Option<ContractorInferenceReview>,
    local_fixture: Option<LocalFixtureReview>,
    repository: Option<RepositoryBinding>,
}

#[derive(Clone)]
struct LocalFixtureReview {
    certificate_sha256: [u8; 32],
    output_sha256: [u8; 32],
}

#[derive(Clone)]
struct RepositoryBinding {
    reviewed: RepositoryInferenceReview,
    initial_request_sha256: [u8; 32],
    fixture_certificate_sha256: Option<[u8; 32]>,
    budget: Option<crate::budget_policy::BudgetPolicy>,
    timing: Option<RepositoryTiming>,
    cutover: Option<RepositoryCutoverRecipient>,
    implementation: Option<crate::ledger::repository_implementation::ImplementationSpec>,
    catalog_review: bool,
    tool_result: Option<RepositoryToolResultPolicy>,
}

impl RepositoryBinding {
    fn tool(&self) -> Option<area51::hangar_environment::BundledTool> {
        selected_repository_tool(self.reviewed.oci_tool, self.tool_result.as_ref())
    }
}

fn selected_repository_tool(
    fixed: Option<area51::hangar_environment::BundledTool>,
    result: Option<&RepositoryToolResultPolicy>,
) -> Option<area51::hangar_environment::BundledTool> {
    fixed.or_else(|| {
        result
            .and_then(|policy| area51::hangar_environment::BundledTool::from_key(&policy.tool).ok())
    })
}

/// Result disclosure is independent of tool activation. The exact recipient
/// manifest binds this decision to the scope, account, model and destination.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepositoryToolResultPolicy {
    pub(crate) tool: String,
    pub(crate) projection: ToolResultProjection,
    pub(crate) max_bytes: usize,
    pub(crate) max_results: u32,
    pub(crate) expires_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ToolResultProjection {
    BoundedUtf8TextV1,
    VerifiedSha256V1,
}

impl RepositoryToolResultPolicy {
    fn validate(
        &self,
        capsule: &RepositoryCapsule,
        review: &RepositoryInferenceReview,
    ) -> io::Result<()> {
        use area51::hangar_environment::{BundledTool, ELF_ANALYSIS_BYTES};
        let tool = BundledTool::from_key(&self.tool)?;
        let compatible_projection = match self.projection {
            ToolResultProjection::BoundedUtf8TextV1 => {
                cfg!(all(target_os = "linux", target_arch = "x86_64"))
                    && tool.elf_query().is_some()
                    && capsule
                        .opaque_input()
                        .is_some_and(|input| input.permits_tool(tool))
                    && (1..=ELF_ANALYSIS_BYTES).contains(&self.max_bytes)
            }
            ToolResultProjection::VerifiedSha256V1 => {
                tool == BundledTool::Sha256
                    && capsule.opaque_input().is_none()
                    && (1..=64).contains(&self.max_bytes)
            }
        };
        let matching_tool = review.oci_tool == Some(tool)
            || (review.oci_tool.is_none()
                && self.projection == ToolResultProjection::VerifiedSha256V1);
        if !compatible_projection
            || !matching_tool
            || !(1..=8).contains(&self.max_results)
            || self.expires_at <= 0
            || review.expires_at.is_some_and(|end| self.expires_at > end)
        {
            return Err(invalid(
                "result disclosure does not fit the exact reviewed bounded tool, input, or expiry",
            ));
        }
        Ok(())
    }
}

/// Until external continuation disclosures are qualified, an exact note
/// commitment can authorize only the reviewed synthetic loopback recipient.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RepositoryCutoverRecipient {
    pub(crate) target: [u8; 32],
    pub(crate) note_sha256: [u8; 32],
}

#[derive(Clone)]
pub(crate) struct RepositoryInferenceReview {
    pub(crate) director: [u8; 16],
    pub(crate) assignment_review: [u8; 32],
    pub(crate) package_manifest: [u8; 32],
    pub(crate) policy: u32,
    pub(crate) program: String,
    pub(crate) cell: String,
    pub(crate) expires_at: Option<i64>,
    pub(crate) sources: Vec<ReviewedNamedSource>,
    pub(crate) oci_tool: Option<area51::hangar_environment::BundledTool>,
}

#[derive(Clone)]
pub(crate) struct ContractorInferenceReview {
    pub(crate) review_digest: [u8; 32],
    pub(crate) payload_digest: [u8; 32],
    request: Vec<u8>,
    checksum: Option<contractor_tool::ContractorChecksumReview>,
}
#[derive(Clone)]
pub(crate) struct ManagedInferenceReview {
    pub(crate) director: [u8; 16],
    pub(crate) assignment_review: [u8; 32],
    pub(crate) package_manifest: [u8; 32],
    pub(crate) policy: u32,
    pub(crate) replace_output: bool,
    pub(crate) component_check: Option<ComponentCheck>,
    pub(crate) archive: Option<ReviewedArchive>,
    pub(crate) named_sources: Vec<ReviewedNamedSource>,
    pub(crate) search_named_source: bool,
}

impl SubscriptionApproval {
    pub(crate) fn new(
        capsule: &TaskCapsule,
        account: &str,
        model: &str,
        destination: &str,
        requests: u32,
        confirmed_tokens: u64,
    ) -> io::Result<Self> {
        if account.is_empty() || !valid_model_slug(model) || requests == 0 || confirmed_tokens == 0
        {
            return Err(invalid("invalid subscription response approval"));
        }
        let mut approved = Vec::new();
        capsule.write(&mut approved)?;
        Ok(Self {
            capsule: approved,
            account: account.to_owned(),
            model: model.to_owned(),
            destination: destination.to_owned(),
            requests,
            confirmed_tokens,
            managed: None,
            protected_native: false,
            protected_issuance: None,
            protected_rehearsal: false,
            capture_checkpoint: false,
            contractor: None,
            local_fixture: None,
            repository: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_repository(
        capsule: &RepositoryCapsule,
        account: &str,
        model: &str,
        route: &SubscriptionRoute,
        requests: u32,
        confirmed_tokens: u64,
        review: RepositoryInferenceReview,
    ) -> io::Result<Self> {
        Self::new_repository_with_tool_result_policy(
            capsule,
            account,
            model,
            route,
            requests,
            confirmed_tokens,
            review,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_repository_with_tool_result_policy(
        capsule: &RepositoryCapsule,
        account: &str,
        model: &str,
        route: &SubscriptionRoute,
        requests: u32,
        confirmed_tokens: u64,
        review: RepositoryInferenceReview,
        tool_result: Option<RepositoryToolResultPolicy>,
    ) -> io::Result<Self> {
        if route.endpoint() != OPENAI_RESPONSES_ENDPOINT
            || route.local_fixture_certificate.is_some()
            || account == LOCAL_NATIVE_ACCOUNT
            || model == LOCAL_NATIVE_MODEL
        {
            return Err(invalid(
                "repository live approval requires the official Responses route",
            ));
        }
        require_live_minimum(confirmed_tokens)?;
        Self::repository_approval(
            capsule,
            account,
            model,
            route,
            requests,
            confirmed_tokens,
            review,
            tool_result,
        )?
        .with_repository_timing(RepositoryTiming::default())
    }

    pub(crate) fn repository_fixture(
        capsule: &RepositoryCapsule,
        route: &SubscriptionRoute,
        requests: u32,
        confirmed_tokens: u64,
        review: RepositoryInferenceReview,
    ) -> io::Result<Self> {
        Self::repository_fixture_with_tool_result_policy(
            capsule,
            route,
            requests,
            confirmed_tokens,
            review,
            None,
        )
    }

    pub(crate) fn repository_fixture_with_tool_result_policy(
        capsule: &RepositoryCapsule,
        route: &SubscriptionRoute,
        requests: u32,
        confirmed_tokens: u64,
        review: RepositoryInferenceReview,
        tool_result: Option<RepositoryToolResultPolicy>,
    ) -> io::Result<Self> {
        let port = route
            .endpoint()
            .strip_prefix("https://127.0.0.1:")
            .and_then(|suffix| suffix.strip_suffix("/v1/responses"))
            .and_then(|port| port.parse::<u16>().ok());
        if port.is_none_or(|port| port == 0) || route.local_fixture_certificate.is_none() {
            return Err(invalid(
                "repository fixture approval requires pinned loopback TLS",
            ));
        }
        Self::repository_approval(
            capsule,
            LOCAL_NATIVE_ACCOUNT,
            LOCAL_NATIVE_MODEL,
            route,
            requests,
            confirmed_tokens,
            review,
            tool_result,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn repository_approval(
        capsule: &RepositoryCapsule,
        account: &str,
        model: &str,
        route: &SubscriptionRoute,
        requests: u32,
        confirmed_tokens: u64,
        review: RepositoryInferenceReview,
        tool_result: Option<RepositoryToolResultPolicy>,
    ) -> io::Result<Self> {
        if let Some(policy) = &tool_result {
            policy.validate(capsule, &review)?;
        }
        if let Some(input) = capsule.opaque_input()
            && ((route.local_fixture_certificate.is_none() && tool_result.is_none())
                || !review.oci_tool.is_some_and(|tool| input.permits_tool(tool)))
        {
            return Err(invalid(
                "opaque inspection requires a pinned loopback recipient or exact bounded result disclosure",
            ));
        }
        if account.is_empty()
            || requests < 2
            || confirmed_tokens == 0
            || review.program.is_empty()
            || review.cell.is_empty()
            || review.expires_at.is_some_and(|expiry| expiry <= 0)
            || review.sources.iter().any(|source| {
                source.checkpoint_origin.is_some()
                    || <[u8; 32]>::from(Sha256::digest(source.body.as_bytes())) != source.digest
            })
            || route.config.max_redirects() != 0
            || route.config.proxy().is_some()
        {
            return Err(invalid("invalid repository recipient, grants, or limits"));
        }
        let entries = crate::ledger::source_bundle_entries(&review.sources);
        let initial_request = repository::RepositoryResponses::new(capsule, &entries, model)?
            .with_environment_tool(selected_repository_tool(
                review.oci_tool,
                tool_result.as_ref(),
            ))?
            .initial_request()?;
        Ok(Self {
            capsule: capsule.encode()?,
            account: account.to_owned(),
            model: model.to_owned(),
            destination: route.endpoint.clone(),
            requests,
            confirmed_tokens,
            managed: None,
            protected_native: false,
            protected_issuance: None,
            protected_rehearsal: false,
            capture_checkpoint: false,
            contractor: None,
            local_fixture: None,
            repository: Some(RepositoryBinding {
                reviewed: review,
                initial_request_sha256: Sha256::digest(initial_request).into(),
                fixture_certificate_sha256: route.local_fixture_certificate,
                budget: None,
                timing: None,
                cutover: None,
                implementation: None,
                catalog_review: false,
                tool_result,
            }),
        })
    }

    pub(crate) fn repository_review(&self) -> Option<&RepositoryInferenceReview> {
        self.repository.as_ref().map(|binding| &binding.reviewed)
    }

    pub(crate) fn repository_catalog_review(&self) -> bool {
        self.repository
            .as_ref()
            .is_some_and(|binding| binding.catalog_review)
    }

    pub(crate) fn with_repository_catalog_review(mut self) -> io::Result<Self> {
        let binding = self
            .repository
            .as_mut()
            .ok_or_else(|| invalid("catalog suggestions require a repository recipient"))?;
        if binding.implementation.is_some() || binding.cutover.is_some() {
            return Err(invalid(
                "catalog suggestions are not enabled for these specialized runs",
            ));
        }
        let capsule = RepositoryCapsule::from_bytes(&self.capsule)?;
        let entries = crate::ledger::source_bundle_entries(&binding.reviewed.sources);
        let mut state = repository::RepositoryResponses::new(&capsule, &entries, &self.model)?
            .with_environment_tool(binding.tool())?
            .with_catalog_review(true)?;
        if let Some(budget) = binding.budget {
            state = state.with_budget(self.confirmed_tokens, budget)?;
        }
        binding.initial_request_sha256 = Sha256::digest(state.initial_request()?).into();
        binding.catalog_review = true;
        Ok(self)
    }

    pub(crate) fn repository_cutover(&self) -> Option<RepositoryCutoverRecipient> {
        self.repository.as_ref().and_then(|binding| binding.cutover)
    }

    pub(crate) fn repository_recipient_is_pinned_loopback(&self) -> bool {
        self.repository
            .as_ref()
            .is_some_and(|binding| binding.fixture_certificate_sha256.is_some())
    }

    pub(crate) fn repository_tool_result_policy(&self) -> Option<&RepositoryToolResultPolicy> {
        self.repository
            .as_ref()
            .and_then(|binding| binding.tool_result.as_ref())
    }

    pub(crate) fn repository_execution_tool(
        &self,
    ) -> Option<area51::hangar_environment::BundledTool> {
        self.repository.as_ref().and_then(RepositoryBinding::tool)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn matches_repository_fixture(&self, route: &SubscriptionRoute) -> bool {
        self.account == LOCAL_NATIVE_ACCOUNT
            && self.model == LOCAL_NATIVE_MODEL
            && self.destination == route.endpoint()
            && self.repository.as_ref().is_some_and(|binding| {
                binding.fixture_certificate_sha256.is_some()
                    && binding.fixture_certificate_sha256 == route.local_fixture_certificate
            })
    }

    pub(crate) fn implementation_spec(
        &self,
    ) -> Option<&crate::ledger::repository_implementation::ImplementationSpec> {
        self.repository
            .as_ref()
            .and_then(|binding| binding.implementation.as_ref())
    }

    pub(crate) fn with_implementation_spec(
        mut self,
        spec: crate::ledger::repository_implementation::ImplementationSpec,
    ) -> io::Result<Self> {
        let binding = self
            .repository
            .as_mut()
            .ok_or_else(|| invalid("implementation needs a repository recipient review"))?;
        let capsule = RepositoryCapsule::from_bytes(&self.capsule)?;
        let exact_recipient = if spec.hosted {
            binding.fixture_certificate_sha256.is_none()
                && self.destination == OPENAI_RESPONSES_ENDPOINT
        } else {
            binding.fixture_certificate_sha256.is_some()
        };
        if !exact_recipient
            || binding.cutover.is_some()
            || binding.budget.is_some()
            || binding.catalog_review
            || binding.tool_result.is_some()
            || binding.reviewed.oci_tool.is_some()
            || capsule.assignment() != spec.assignment
            || capsule.opaque_input().is_some()
            || capsule.patch_grant().is_some()
        {
            return Err(invalid(
                "implementation release does not permit this recipient or tool profile",
            ));
        }
        let entries = crate::ledger::source_bundle_entries(&binding.reviewed.sources);
        let state = repository::RepositoryResponses::new(&capsule, &entries, &self.model)?
            .with_implementation_spec(Some(&spec))?;
        binding.initial_request_sha256 = Sha256::digest(state.initial_request()?).into();
        binding.implementation = Some(spec);
        Ok(self)
    }

    pub(crate) fn with_repository_cutover(
        mut self,
        policy: RepositoryCutoverRecipient,
    ) -> io::Result<Self> {
        let binding = self
            .repository
            .as_mut()
            .ok_or_else(|| invalid("cutover requires a reviewed repository recipient"))?;
        let capsule = RepositoryCapsule::from_bytes(&self.capsule)?;
        capsule.require_single_output()?;
        if binding.fixture_certificate_sha256.is_none()
            || binding.reviewed.oci_tool.is_some()
            || binding.implementation.is_some()
            || binding.catalog_review
        {
            return Err(invalid(
                "cutover note disclosure requires its pinned local fixture and no active added tool",
            ));
        }
        binding.cutover = Some(policy);
        let entries = crate::ledger::source_bundle_entries(&binding.reviewed.sources);
        let mut state = repository::RepositoryResponses::new(&capsule, &entries, &self.model)?
            .with_cutover(Some(policy))?;
        if let Some(budget) = binding.budget {
            state = state.with_budget(self.confirmed_tokens, budget)?;
        }
        binding.initial_request_sha256 = Sha256::digest(state.initial_request()?).into();
        Ok(self)
    }

    pub(crate) fn with_repository_budget(
        mut self,
        budget: crate::budget_policy::BudgetPolicy,
    ) -> io::Result<Self> {
        let budget = budget.validate(self.confirmed_tokens)?;
        let binding = self
            .repository
            .as_mut()
            .ok_or_else(|| invalid("budget extensions require a repository recipient"))?;
        let capsule = RepositoryCapsule::from_bytes(&self.capsule)?;
        if binding.implementation.is_some() {
            return Err(invalid(
                "implementation fixture uses its fixed reviewed budget",
            ));
        }
        let entries = crate::ledger::source_bundle_entries(&binding.reviewed.sources);
        let request = repository::RepositoryResponses::new(&capsule, &entries, &self.model)?
            .with_environment_tool(binding.tool())?
            .with_cutover(binding.cutover)?
            .with_catalog_review(binding.catalog_review)?
            .with_budget(self.confirmed_tokens, budget)?
            .initial_request()?;
        binding.initial_request_sha256 = Sha256::digest(request).into();
        binding.budget = Some(budget);
        Ok(self)
    }

    pub(crate) fn repository_budget(&self) -> Option<crate::budget_policy::BudgetPolicy> {
        self.repository.as_ref().and_then(|binding| binding.budget)
    }

    pub(crate) fn with_repository_timing(mut self, timing: RepositoryTiming) -> io::Result<Self> {
        let timing = timing.validate(self.repository_budget().is_some())?;
        self.repository
            .as_mut()
            .ok_or_else(|| invalid("timing policy requires repository inference"))?
            .timing = Some(timing);
        Ok(self)
    }

    pub(crate) fn repository_timing(&self) -> Option<RepositoryTiming> {
        self.repository.as_ref().and_then(|binding| binding.timing)
    }

    pub(crate) fn repository_initial_request_sha256(&self) -> Option<[u8; 32]> {
        self.repository
            .as_ref()
            .map(|binding| binding.initial_request_sha256)
    }

    pub(crate) fn local_fixture(
        capsule: &TaskCapsule,
        route: &SubscriptionRoute,
        output_sha256: [u8; 32],
        managed: ManagedInferenceReview,
    ) -> io::Result<Self> {
        let loopback_port = route
            .endpoint()
            .strip_prefix("https://127.0.0.1:")
            .and_then(|suffix| suffix.strip_suffix("/v1/responses"))
            .and_then(|port| port.parse::<u16>().ok());
        if loopback_port.is_none_or(|port| port == 0)
            || managed.archive.is_some()
            || !managed.named_sources.is_empty()
            || managed.search_named_source
            || managed.replace_output
            || managed.component_check.is_some()
        {
            return Err(invalid(
                "local fixture requires a loopback recipient and plain Native approval",
            ));
        }
        let certificate_sha256 = route
            .local_fixture_certificate
            .ok_or_else(|| invalid("local fixture requires a pinned certificate"))?;
        let mut approval = Self::new(
            capsule,
            LOCAL_NATIVE_ACCOUNT,
            LOCAL_NATIVE_MODEL,
            route.endpoint(),
            3,
            42,
        )?
        .with_managed_review(managed);
        approval.local_fixture = Some(LocalFixtureReview {
            certificate_sha256,
            output_sha256,
        });
        Ok(approval)
    }

    pub(crate) fn local_fixture_output(&self) -> Option<[u8; 32]> {
        self.local_fixture
            .as_ref()
            .map(|review| review.output_sha256)
    }

    pub(crate) fn capsule_bytes(&self) -> &[u8] {
        &self.capsule
    }

    pub(crate) fn limits(&self) -> (u32, u64) {
        (self.requests, self.confirmed_tokens)
    }

    pub(crate) fn repository_queue_account_key(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"AREA51 repository account scheduling v1\0");
        hash.update(self.account.as_bytes());
        hash.finalize().into()
    }

    pub(crate) fn cost_rate_recipient(&self) -> (&str, &str, &str) {
        (&self.account, &self.model, &self.destination)
    }

    pub(crate) fn with_managed_review(mut self, managed: ManagedInferenceReview) -> Self {
        self.managed = Some(managed);
        self
    }

    pub(crate) fn with_protected_native_review(mut self, managed: ManagedInferenceReview) -> Self {
        self.managed = Some(managed);
        self.protected_native = true;
        self
    }

    pub(crate) fn protected_rehearsal(
        capsule: &TaskCapsule,
        route: &SubscriptionRoute,
        output_sha256: [u8; 32],
        managed: ManagedInferenceReview,
    ) -> io::Result<Self> {
        let mut approval = Self::local_fixture(capsule, route, output_sha256, managed)?;
        approval.protected_native = true;
        approval.protected_rehearsal = true;
        Ok(approval)
    }

    pub(crate) fn is_protected_rehearsal(&self) -> bool {
        self.protected_rehearsal
    }

    pub(crate) fn with_protected_issuance(mut self, issuance: [u8; 16]) -> Self {
        self.protected_issuance = Some(issuance);
        self
    }

    pub(crate) fn reviewed_protected_issuance(review: &[u8]) -> io::Result<[u8; 16]> {
        let text = std::str::from_utf8(review).map_err(io::Error::other)?;
        let mut issuances = text
            .lines()
            .filter_map(|line| line.strip_prefix("Protected inference issuance "));
        let rendered = issuances
            .next()
            .ok_or_else(|| invalid("protected inference review has no issuance"))?;
        if issuances.next().is_some()
            || rendered.len() != 32
            || !rendered
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid("invalid protected inference issuance"));
        }
        let mut issuance = [0; 16];
        for (byte, digits) in issuance.iter_mut().zip(rendered.as_bytes().chunks_exact(2)) {
            let digits = std::str::from_utf8(digits).map_err(io::Error::other)?;
            *byte = u8::from_str_radix(digits, 16).map_err(io::Error::other)?;
        }
        Ok(issuance)
    }

    pub(crate) fn is_protected_native(&self) -> bool {
        self.protected_native
    }

    pub(crate) fn managed_review(&self) -> Option<&ManagedInferenceReview> {
        self.managed.as_ref()
    }

    pub(crate) fn with_contractor(
        self,
        review_digest: [u8; 32],
        payload_digest: [u8; 32],
        capsule: &TaskCapsule,
    ) -> io::Result<Self> {
        self.with_contractor_review(review_digest, payload_digest, capsule, None)
    }

    pub(crate) fn with_contractor_checksum(
        self,
        review_digest: [u8; 32],
        payload_digest: [u8; 32],
        capsule: &TaskCapsule,
        checksum: contractor_tool::ContractorChecksumReview,
    ) -> io::Result<Self> {
        self.with_contractor_review(review_digest, payload_digest, capsule, Some(checksum))
    }

    fn with_contractor_review(
        mut self,
        review_digest: [u8; 32],
        payload_digest: [u8; 32],
        capsule: &TaskCapsule,
        checksum: Option<contractor_tool::ContractorChecksumReview>,
    ) -> io::Result<Self> {
        let mut capsule_bytes = Vec::new();
        capsule.write(&mut capsule_bytes)?;
        if self.protected_native
            || capsule_bytes != self.capsule
            || !self.managed.as_ref().is_some_and(|review| {
                !review.replace_output
                    && review.component_check.is_none()
                    && review.archive.is_none()
                    && review.named_sources.is_empty()
                    && !review.search_named_source
            })
        {
            return Err(invalid(
                "Contractor inference requires the exact capsule and artifact-only grants",
            ));
        }
        let mut request: Value = serde_json::from_slice(&p::contractor_request(Some(capsule)))?;
        request["model"] = json!(self.model);
        let request = serde_json::to_vec(&request)?;
        let request = if let Some(policy) = &checksum {
            if self.destination != OPENAI_RESPONSES_ENDPOINT || self.requests != 2 {
                return Err(invalid(
                    "Contractor checksum review requires the exact two-request OpenAI route",
                ));
            }
            if policy.probe
                != area51::contractor_tool_result::ProbeKind::from_brief(capsule.brief())
            {
                return Err(invalid(
                    "Contractor result kind differs from the reviewed Assignment",
                ));
            }
            policy.initial_request(&request)?
        } else if self.requests == 1 {
            request
        } else {
            return Err(invalid(
                "invalid managed Contractor inference request count",
            ));
        };
        if request.len() > MAX_SUBSCRIPTION_REQUEST_BYTES {
            return Err(invalid("invalid managed Contractor inference review"));
        }
        self.contractor = Some(ContractorInferenceReview {
            review_digest,
            payload_digest,
            request,
            checksum,
        });
        Ok(self)
    }

    pub(crate) fn contractor(&self) -> Option<&ContractorInferenceReview> {
        self.contractor.as_ref()
    }

    pub(crate) fn contractor_request(&self) -> Option<&[u8]> {
        self.contractor().map(|review| review.request.as_slice())
    }

    pub(crate) fn contractor_checksum(&self) -> Option<&contractor_tool::ContractorChecksumReview> {
        self.contractor()?.checksum.as_ref()
    }

    pub(crate) fn archive(&self) -> Option<&ReviewedArchive> {
        self.managed.as_ref()?.archive.as_ref()
    }

    pub(crate) fn named_sources(&self) -> &[ReviewedNamedSource] {
        self.managed
            .as_ref()
            .map_or(&[], |review| &review.named_sources)
    }

    pub(crate) fn search_named_source(&self) -> bool {
        self.managed
            .as_ref()
            .is_some_and(|review| review.search_named_source)
    }

    pub(crate) fn replace_output(&self) -> bool {
        self.managed
            .as_ref()
            .is_some_and(|review| review.replace_output)
    }

    pub(crate) fn component_check(&self) -> Option<ComponentCheck> {
        self.managed.as_ref()?.component_check
    }

    pub(crate) fn with_checkpoint_capture(mut self) -> io::Result<Self> {
        self.capture_checkpoint = true;
        self.validate_checkpoint_capture()?;
        Ok(self)
    }

    pub(crate) fn capture_checkpoint(&self) -> bool {
        self.capture_checkpoint
    }

    pub(crate) fn validate_checkpoint_capture(&self) -> io::Result<()> {
        if self.capture_checkpoint
            && (self.protected_native
                || self.contractor.is_some()
                || self.managed.as_ref().is_none_or(|managed| {
                    managed.replace_output
                        || managed.component_check.is_some()
                        || managed.archive.is_some()
                        || !managed.named_sources.is_empty()
                        || managed.search_named_source
                }))
        {
            return Err(invalid(
                "checkpoint capture requires a plain managed synthetic Native review",
            ));
        }
        Ok(())
    }

    pub(crate) fn review(&self) -> io::Result<String> {
        if let Some(repository) = &self.repository {
            return self.render_repository_review(repository);
        }
        self.validate_checkpoint_capture()?;
        if self.protected_issuance.is_some() && !self.protected_native {
            return Err(invalid(
                "inference issuance requires protected Native intent",
            ));
        }
        if self.protected_native
            && (self.managed.is_none()
                || self.local_fixture.is_some() != self.protected_rehearsal
                || self.contractor.is_some())
        {
            return Err(invalid(
                "protected Native review cannot carry fixture or Contractor authority",
            ));
        }
        let capsule = TaskCapsule::read(&mut self.capsule.as_slice())?;
        let mut review = format!(
            "Subscription Responses approval v2\nAssignment {} | {} revision {}\nBrief {:?}\nAccount {:?}\nModel {:?}\nDestination {:?}\nRequests {} | confirmed token threshold {}\nRequest bytes {} | stream bytes {} | event bytes {}\nRequest timeout {} seconds\n{}",
            capsule.assignment(),
            capsule.grant().file.filename(),
            capsule.grant().revision,
            capsule.brief(),
            self.account,
            self.model,
            self.destination,
            self.requests,
            self.confirmed_tokens,
            MAX_SUBSCRIPTION_REQUEST_BYTES,
            MAX_STREAM_BYTES,
            MAX_EVENT_BYTES,
            if self.destination == OPENAI_RESPONSES_ENDPOINT {
                LIVE_REQUEST_TIMEOUT.as_secs()
            } else {
                5
            },
            if self.destination == OPENAI_RESPONSES_ENDPOINT {
                "The threshold is local. OpenAI subscription Responses cannot enforce a provider-side token or cost cap.\n"
            } else {
                ""
            },
        );
        if let Some(local) = &self.local_fixture {
            review.push_str(&format!(
                "Local fixture TLS certificate SHA-256 {}\nLocal deterministic fixture output SHA-256 {}\n",
                crate::package_release::digest_hex(&local.certificate_sha256),
                crate::package_release::digest_hex(&local.output_sha256),
            ));
        }
        if let Some(managed) = &self.managed {
            let hex = |bytes: &[u8]| {
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            };
            let runtime = if self.protected_rehearsal {
                "Managed synthetic protected Native rehearsal"
            } else if self.protected_native {
                "Managed protected native worker"
            } else if self.contractor.is_some() {
                "Managed synthetic Codex Contractor"
            } else {
                "Managed synthetic native worker"
            };
            review.push_str(&format!(
                "{runtime}\nDirector {}\nAssignment review SHA-256 {}\nPackage manifest SHA-256 {}\nPolicy {}\n",
                hex(&managed.director), hex(&managed.assignment_review), hex(&managed.package_manifest), managed.policy,
            ));
            if let Some(issuance) = self.protected_issuance {
                review.push_str(&format!(
                    "Protected inference issuance {}\n",
                    crate::package_release::digest_hex(&issuance),
                ));
            }
            if let Some(contractor) = &self.contractor {
                review.push_str(&format!(
                    "Contractor review SHA-256 {}\nContractor payload SHA-256 {}\nExact outbound request {}\n",
                    hex(&contractor.review_digest), hex(&contractor.payload_digest),
                    std::str::from_utf8(&contractor.request).map_err(io::Error::other)?,
                ));
                if let Some(checksum) = &contractor.checksum {
                    review.push_str(&checksum.review_line());
                }
                return Ok(review);
            }
            review.push_str("Tools workspace.write_file and workspace.finish\n");
            if self.capture_checkpoint {
                review.push_str("Finish seals the verified output checkpoint after guest teardown. Restore requires a separate exact Director approval. No artifact is published.\n");
            }
            if let Some(archive) = &managed.archive {
                review.push_str(&format!(
                    "Tool workspace.archive_read | Archive revision {}@{}\n  Exact Markdown {:?}\n",
                    archive.reference.page, archive.reference.revision, archive.markdown,
                ));
            }
            if managed.replace_output {
                review.push_str(&format!(
                    "Tool workspace.replace_file | {file}@{revision} | exact current bytes | maximum {MAX_ARTIFACT_BYTES} bytes\nTool workspace.read_output | {file}@{revision} | exact verified current bytes and SHA-256\nTool workspace.patch_output | {file}@{revision} | exact base SHA-256 and one unique text match | maximum {MAX_ARTIFACT_BYTES} output bytes\n",
                    file = capsule.grant().file.filename(), revision = capsule.grant().revision
                ));
            }
            if managed.replace_output {
                review.push_str(&format!(
                    "Tool workspace.read_output_lines | {}@{} | current verified output only | optional exact base SHA-256 | at most {MAX_OUTPUT_EXCERPT_LINES} lines and {MAX_OUTPUT_EXCERPT_BYTES} bytes\n",
                    capsule.grant().file.filename(), capsule.grant().revision,
                ));
            }
            if let Some(check) = managed.component_check {
                review.push_str(&format!(
                    "Tool workspace.check_component | {}@{} | {} | pass or fail only\n",
                    capsule.grant().file.filename(),
                    capsule.grant().revision,
                    check.name()
                ));
            }
            if !managed.named_sources.is_empty() {
                review.push_str("Tool workspace.list_workspace | exact reviewed named-source selectors and confirmed granted output selector | metadata only\n");
            }
            if managed.search_named_source {
                review.push_str("Tool workspace.search_named_source | reviewed named sources only | case-sensitive literal | up to 16 matching line numbers, no source text\n");
            }
            for source in &managed.named_sources {
                review.push_str(&format!(
                    "Tool workspace.named_source_read | {}@{} | SHA-256 {}\n  Exact source {:?}\n",
                    source.target.name(),
                    source.target.revision(),
                    hex(&source.digest),
                    source.body,
                ));
                if let Some(origin) = source.checkpoint_origin {
                    review.push_str(&format!("  Origin checkpoint execution {origin}\n"));
                }
            }
        }
        Ok(review)
    }

    fn render_repository_review(&self, binding: &RepositoryBinding) -> io::Result<String> {
        if self.managed.is_some()
            || self.protected_native
            || self.protected_issuance.is_some()
            || self.protected_rehearsal
            || self.capture_checkpoint
            || self.contractor.is_some()
            || self.local_fixture.is_some()
        {
            return Err(invalid(
                "repository approval cannot carry another runtime purpose",
            ));
        }
        let capsule = RepositoryCapsule::from_bytes(&self.capsule)?;
        let reviewed = &binding.reviewed;
        let entries = crate::ledger::source_bundle_entries(&reviewed.sources);
        let mut state = repository::RepositoryResponses::new(&capsule, &entries, &self.model)?
            .with_environment_tool(binding.tool())?
            .with_cutover(binding.cutover)?
            .with_catalog_review(binding.catalog_review)?
            .with_implementation_spec(binding.implementation.as_ref())?;
        let mut policy_line = binding.timing.map_or_else(String::new, |policy| {
            format!("Inference timeout {} seconds per request | worker wall timeout {} seconds | timeout after token extension {:?} seconds\n",
                policy.request_seconds, policy.worker_seconds, policy.after_token_extension_seconds)
        });
        if let Some(budget) = binding.budget {
            state = state.with_budget(self.confirmed_tokens, budget)?;
            policy_line.push_str(&format!(
                "Token extensions {} | maximum total {} | maximum extension requests {}\n",
                budget.mode.label(),
                budget.max_total_tokens,
                budget.max_requests
            ));
        }
        if let Some(cutover) = binding.cutover {
            policy_line.push_str(&format!(
                "Reviewed OCI target {} | exact continuation note SHA-256 {} | loopback only; note may be sent only after verified restore. No previous transcript is inherited.\n",
                crate::package_release::digest_hex(&cutover.target),
                crate::package_release::digest_hex(&cutover.note_sha256),
            ));
        }
        if binding.catalog_review {
            policy_line.push_str("Tool catalog suggestions are review only. They do not prepare, fetch, install or activate anything.\n");
        }
        if let Some(spec) = binding.implementation.as_ref() {
            policy_line.push_str(&format!("Exact implementation spec release SHA-256 {} from Clearance {} | payload SHA-256 {}\n",
                crate::package_release::digest_hex(&spec.review),spec.clearance,crate::package_release::digest_hex(&spec.digest)));
        }
        let request_limit = repository::request_byte_limit(&capsule);
        let initial = state.initial_request()?;
        let initial_text = std::str::from_utf8(&initial)
            .map_err(|_| invalid("repository initial request is not UTF-8"))?;
        let purpose = if binding.fixture_certificate_sha256.is_some() {
            "Managed synthetic repository loopback fixture"
        } else {
            "Managed synthetic repository approved external disclosure"
        };
        if let Some(input) = capsule.opaque_input() {
            if let Some(policy) = &binding.tool_result {
                policy_line.push_str(&format!(
                    "Opaque input remains guest-only. Reviewed tool result disclosure: {}\nOnly the exact reviewed bounded text projection from the current activation may be sent. No original bytes or hex window.\n",
                    serde_json::to_string(policy)?
                ));
            } else if let Some(window) = input.window() {
                policy_line.push_str(&format!("Opaque input: guest-only bytes. This pinned loopback recipient may receive only the approved hexadecimal window at offset {} with {} bytes and verified SHA-256 {}. The initial context has no opaque name, digest or bytes.\n", window.offset(), window.length(), crate::package_release::digest_hex(window.sha256())));
            } else {
                policy_line.push_str("Opaque input: guest-only bytes. This pinned loopback recipient may receive only the verified SHA-256 observation. The initial model context has no opaque name, digest or bytes.\n");
            }
        } else if let Some(policy) = &binding.tool_result {
            policy_line.push_str(&format!(
                "Reviewed tool result disclosure: {}\nOnly the exact reviewed checksum projection from the current activation may be sent.\n",
                serde_json::to_string(policy)?
            ));
            if reviewed.oci_tool.is_none() {
                policy_line.push_str("Tool activation additionally requires a separate exact Director approval within the running Hangar. This recipient policy alone cannot activate the tool.\n");
            }
        }
        let repository::RepositoryStreamLimits {
            line: line_limit,
            event: event_limit,
            stream: stream_limit,
        } = repository::RepositoryStreamLimits::for_capsule(&capsule);
        let hex = crate::package_release::digest_hex;
        Ok(format!(
            "Subscription Responses repository approval v1\n{purpose}\nAssignment {} | Program {:?} | Cell {:?}\nDirector {}\nAssignment review SHA-256 {}\nPackage manifest SHA-256 {}\nPolicy {} | Assignment expiry {:?}\nCapsule SHA-256 {}\nAccount {:?}\nModel {:?}\nDestination {:?}\nFixture TLS certificate SHA-256 {:?}\nRequests {} | confirmed token threshold {}\n{policy_line}Request bytes {request_limit} | stream bytes {stream_limit} | line bytes {line_limit} | event bytes {event_limit}\nThe threshold is local. The provider can consume more than the threshold in one response.\nInitial request SHA-256 {}\nExact initial request {:?}\nLater requests preserve the reviewed context and add at most the immediately preceding confirmed tool call and its verified result.\n",
            capsule.assignment(),
            reviewed.program,
            reviewed.cell,
            hex(&reviewed.director),
            hex(&reviewed.assignment_review),
            hex(&reviewed.package_manifest),
            reviewed.policy,
            reviewed.expires_at,
            hex(&Sha256::digest(&self.capsule)),
            self.account,
            self.model,
            self.destination,
            binding
                .fixture_certificate_sha256
                .map(|digest| hex(&digest)),
            self.requests,
            self.confirmed_tokens,
            hex(&binding.initial_request_sha256),
            initial_text,
        ))
    }
}

struct Subscription {
    journal: InferenceJournal,
    credential: SubscriptionCredential,
}

enum PreparedTurn<'a> {
    Legacy {
        body: &'a [u8],
        previous_result: Option<&'a ToolResult>,
    },
    Repository(&'a RepositoryInferenceRequest),
}

impl PreparedTurn<'_> {
    fn body(&self) -> &[u8] {
        match self {
            Self::Legacy { body, .. } => body,
            Self::Repository(request) => request.body(),
        }
    }

    fn reserve(&self, journal: &mut InferenceJournal) -> crate::Result<i64> {
        match self {
            Self::Repository(prepared) => journal.begin_repository_request(prepared),
            Self::Legacy {
                body,
                previous_result,
            } => match previous_result {
                Some(ToolResult::Archive(bytes)) => journal.begin_archive_request(body, bytes),
                Some(ToolResult::NamedSource(target, bytes)) => {
                    journal.begin_named_source_request(body, target, bytes)
                }
                Some(ToolResult::NamedSourceMatches(target, _)) => {
                    journal.begin_named_source_match_request(body, target)
                }
                _ => journal.begin_request(body),
            },
        }
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    pub completed_requests: u32,
    pub unconfirmed_requests: u32,
}

pub struct ResponsesProvider<'gate> {
    config: ureq::config::Config,
    endpoint: String,
    subscription: Option<Subscription>,
    stop_watch: Option<(Ledger, i64)>,
    disclosure_gate: Option<(i64, &'gate dyn ManagedRunGate)>,
    repository_deadline: Option<Instant>,
    last_call: Option<Value>,
    pub usage: Usage,
}

impl<'gate> ResponsesProvider<'gate> {
    fn component_check(&self) -> Option<ComponentCheck> {
        self.subscription
            .as_ref()?
            .journal
            .approval()
            .component_check()
    }
    fn replace_output(&self) -> bool {
        self.subscription
            .as_ref()
            .is_some_and(|sub| sub.journal.approval().replace_output())
    }
    fn search_named_source(&self) -> bool {
        self.subscription
            .as_ref()
            .is_some_and(|sub| sub.journal.approval().search_named_source())
    }

    fn named_sources(&self) -> &[ReviewedNamedSource] {
        self.subscription.as_ref().map_or(&[], |subscription| {
            subscription.journal.approval().named_sources()
        })
    }

    fn archive(&self) -> Option<&ReviewedArchive> {
        self.subscription.as_ref()?.journal.approval().archive()
    }

    pub fn localhost(address: SocketAddr) -> io::Result<Self> {
        if !address.ip().is_loopback() {
            return Err(invalid("synthetic Responses endpoint must use loopback"));
        }
        let config = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(3)))
            .build();
        Ok(Self {
            config,
            endpoint: format!("http://{address}/v1/responses"),
            subscription: None,
            stop_watch: None,
            disclosure_gate: None,
            repository_deadline: None,
            last_call: None,
            usage: Usage::default(),
        })
    }

    pub(crate) fn subscription(
        route: SubscriptionRoute,
        journal: InferenceJournal,
        credential: SubscriptionCredential,
    ) -> io::Result<Self> {
        if journal.approval().repository_review().is_some() {
            return Err(invalid(
                "legacy Responses transport cannot use a repository approval",
            ));
        }
        Self::build_subscription(route, journal, credential, None)
    }

    pub(crate) fn protected_subscription(
        route: SubscriptionRoute,
        journal: InferenceJournal,
        credential: SubscriptionCredential,
        execution: i64,
        gate: &'gate dyn ManagedRunGate,
    ) -> io::Result<Self> {
        journal.require_binding(execution, journal.approval())?;
        Self::build_subscription(route, journal, credential, Some((execution, gate)))
    }

    fn build_subscription(
        route: SubscriptionRoute,
        journal: InferenceJournal,
        credential: SubscriptionCredential,
        disclosure_gate: Option<(i64, &'gate dyn ManagedRunGate)>,
    ) -> io::Result<Self> {
        let approval = journal.approval();
        if approval.is_protected_native() != disclosure_gate.is_some() {
            return Err(invalid(
                "protected Native review and disclosure gate must be selected together",
            ));
        }
        if let Some((_, gate)) = disclosure_gate
            && approval.is_protected_rehearsal() != gate.is_rehearsal()
        {
            return Err(invalid(
                "protected rehearsal provider requires a synthetic rehearsal gate",
            ));
        }
        if (disclosure_gate.is_some() || approval.repository.is_some())
            && (route.config.max_redirects() != 0 || route.config.proxy().is_some())
        {
            return Err(invalid(
                "reviewed Native transport requires a direct nonredirecting route",
            ));
        }
        if approval.contractor().is_some() {
            return Err(invalid("native inference cannot use a Contractor review"));
        }
        if route.endpoint != approval.destination || credential.account != approval.account {
            return Err(invalid(
                "subscription account or destination does not match approval",
            ));
        }
        let expected_fixture_certificate = approval
            .local_fixture
            .as_ref()
            .map(|review| review.certificate_sha256)
            .or_else(|| {
                approval
                    .repository
                    .as_ref()
                    .and_then(|review| review.fixture_certificate_sha256)
            });
        if expected_fixture_certificate != route.local_fixture_certificate {
            return Err(invalid(
                "local fixture TLS certificate does not match approval",
            ));
        }
        if credential.token.is_empty()
            || credential.token.len() > 16 * 1024
            || !credential.token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(invalid("invalid subscription access token"));
        }
        let usage = journal
            .usage()
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok(Self {
            config: route.config,
            endpoint: route.endpoint,
            subscription: Some(Subscription {
                journal,
                credential,
            }),
            stop_watch: None,
            disclosure_gate,
            repository_deadline: None,
            last_call: None,
            usage,
        })
    }

    pub(crate) fn with_stop_watch(mut self, state: &Path, execution: i64) -> crate::Result<Self> {
        self.stop_watch = Some((Ledger::open_inference_stop_watch(state)?, execution));
        Ok(self)
    }

    fn request(&self, input: ModelInput<'_>) -> io::Result<Value> {
        if let Some(subscription) = &self.subscription {
            let approval = subscription.journal.approval();
            let mut selected = Vec::new();
            input.capsule.write(&mut selected)?;
            if approval.repository.is_some() || selected != approval.capsule {
                return Err(invalid("subscription capsule does not match approval"));
            }
        }
        let grant = input.capsule.grant();
        let mut items = vec![json!({
            "role": "user",
            "content": format!("{}\nFile grant: {} revision {}.", input.capsule.brief(), grant.file.filename(), grant.revision)
        })];
        match (&self.last_call, input.previous_result) {
            (None, None) => {}
            (Some(call), Some(result)) => {
                let output = match result {
                    ToolResult::Denied => json!({"status":"denied"}),
                    ToolResult::ComponentChecked(passed)
                        if call["name"] == "check_component"
                            && self.component_check().is_some() =>
                    {
                        json!({"status":if *passed { "passed" } else { "failed" }})
                    }
                    ToolResult::Written(bytes)
                        if call["name"] == "write_file"
                            || (call["name"] == "replace_file" && self.replace_output()) =>
                    {
                        let args: Value = serde_json::from_str(
                            call["arguments"]
                                .as_str()
                                .ok_or_else(|| invalid("missing source write arguments"))?,
                        )?;
                        let contents = source_contents(&args, "contents")?;
                        if bytes != contents.as_bytes() {
                            return Err(invalid("source receipt differs from the requested bytes"));
                        }
                        json!({"status":"written","contents":contents})
                    }
                    ToolResult::Written(bytes)
                        if call["name"] == "patch_output" && self.replace_output() =>
                    {
                        let arguments: Value = serde_json::from_str(
                            call["arguments"]
                                .as_str()
                                .ok_or_else(|| invalid("missing patch output selector"))?,
                        )?;
                        if output_selector(&arguments)? != grant {
                            return Err(invalid(
                                "patched output differs from the approved revision",
                            ));
                        }
                        let contents = std::str::from_utf8(bytes)
                            .map_err(|_| invalid("patched output is not UTF-8"))?;
                        json!({"status":"patched","contents":contents,"sha256":crate::package_release::digest_hex(&Sha256::digest(bytes))})
                    }
                    ToolResult::Archive(bytes) if call["name"] == "archive_read" => {
                        let archive = self.archive()
                            .filter(|archive| bytes == archive.markdown.as_bytes())
                            .ok_or_else(|| invalid("Archive result does not match the approved inference recipient and revision"))?;
                        json!({"status":"read","markdown":archive.markdown})
                    }
                    ToolResult::Output(target, bytes)
                        if call["name"] == "read_output" && self.replace_output() =>
                    {
                        let arguments: Value = serde_json::from_str(
                            call["arguments"]
                                .as_str()
                                .ok_or_else(|| invalid("missing output selector"))?,
                        )?;
                        if output_selector(&arguments)? != *target || *target != grant {
                            return Err(invalid(
                                "output read result differs from the approved revision",
                            ));
                        }
                        let contents = std::str::from_utf8(bytes)
                            .map_err(|_| invalid("reviewed output is not UTF-8"))?;
                        json!({"status":"read","file":target.file.filename(),"revision":target.revision,"contents":contents,"sha256":crate::package_release::digest_hex(&Sha256::digest(bytes))})
                    }
                    ToolResult::OutputLines(target, excerpt)
                        if call["name"] == "read_output_lines" && self.replace_output() =>
                    {
                        let arguments: Value = serde_json::from_str(
                            call["arguments"]
                                .as_str()
                                .ok_or_else(|| invalid("missing output line selector"))?,
                        )?;
                        let (selected, range) = output_line_range(&arguments)
                            .ok_or_else(|| invalid("invalid output line selector"))?;
                        if selected != *target || *target != grant || !range.accepts(excerpt) {
                            return Err(invalid(
                                "output line result differs from the approved read",
                            ));
                        }
                        json!({
                            "status": "read", "file":target.file.filename(), "revision":target.revision,
                            "contents":excerpt.contents, "first_line":excerpt.first_line,
                            "last_line":excerpt.last_line, "total_lines":excerpt.total_lines,
                            "sha256":crate::package_release::digest_hex(&excerpt.sha256),
                        })
                    }
                    ToolResult::NamedSource(target, bytes)
                        if call["name"] == "named_source_read" =>
                    {
                        let arguments: Value = serde_json::from_str(
                            call["arguments"]
                                .as_str()
                                .ok_or_else(|| invalid("missing named source selector"))?,
                        )?;
                        if &named_source_selector(&arguments)? != target {
                            return Err(invalid(
                                "named source result differs from the requested revision",
                            ));
                        }
                        let source = self.named_sources().iter()
                            .find(|source| &source.target == target && source.body.as_bytes() == bytes)
                            .ok_or_else(|| invalid("named source result does not match the approved inference recipient and revision"))?;
                        json!({"status":"read","file":target.name(),"revision":target.revision(),"contents":source.body})
                    }
                    ToolResult::NamedSourceMatches(target, reported)
                        if call["name"] == "search_named_source" && self.search_named_source() =>
                    {
                        let args: Value =
                            serde_json::from_str(call["arguments"].as_str().ok_or_else(|| {
                                invalid("missing named source search arguments")
                            })?)?;
                        let (selected, literal) = named_source_search_arguments(&args)
                            .ok_or_else(|| invalid("invalid named source search arguments"))?;
                        let source = self
                            .named_sources()
                            .iter()
                            .find(|source| source.target == selected)
                            .filter(|source| &source.target == target)
                            .ok_or_else(|| {
                                invalid(
                                    "named source search result differs from the reviewed revision",
                                )
                            })?;
                        if source_bundle::search_literal_lines(source.body.as_bytes(), literal)
                            .as_ref()
                            != Some(reported)
                        {
                            return Err(invalid(
                                "named source search result differs from the reviewed source and literal",
                            ));
                        }
                        json!({"status":"matches","file":target.name(),"revision":target.revision(),"lines":reported.lines,"truncated":reported.truncated})
                    }
                    ToolResult::Workspace(inventory) if call["name"] == "list_workspace" => {
                        recipient_workspace_inventory(inventory, self.named_sources(), grant)?
                    }
                    ToolResult::CommissionAccepted
                    | ToolResult::ComponentChecked(_)
                    | ToolResult::Written(_)
                    | ToolResult::Source(_)
                    | ToolResult::Output(..)
                    | ToolResult::OutputLines(..)
                    | ToolResult::NamedSource(..)
                    | ToolResult::NamedSourceMatches(..)
                    | ToolResult::Workspace(_)
                    | ToolResult::Archive(_)
                    | ToolResult::ArchiveMatches(_)
                    | ToolResult::Clearance(_)
                    | ToolResult::AssemblyFeedback(_)
                    | ToolResult::InformationRequestRecorded => {
                        return Err(invalid("unexpected Responses tool result"));
                    }
                };
                items.push(call.clone());
                items.push(json!({
                    "type":"function_call_output",
                    "call_id":call["call_id"],
                    "output":output.to_string()
                }));
            }
            _ => return Err(invalid("Responses tool history is inconsistent")),
        }
        let mut request = json!({
            "model": self.subscription.as_ref().map_or(MODEL, |subscription| &subscription.journal.approval().model),
            "store": false,
            "stream": true,
            "parallel_tool_calls": false,
            "tool_choice": "required",
            "input": items,
            "tools": [
                {"type":"function","name":"write_file","description":"Write the granted source revision.","strict":true,
                    "parameters":{"type":"object","additionalProperties":false,"required":["file","revision","contents"],
                        "properties":{"file":{"type":"string"},"revision":{"type":"integer"},"contents":{"type":"string"}}}},
                {"type":"function","name":"finish","description":"Complete the assignment.","strict":true,
                    "parameters":{"type":"object","properties":{},"additionalProperties":false}}
            ]
        });
        if self.subscription.is_none() {
            request["max_output_tokens"] = json!(MAX_OUTPUT_TOKENS);
        } else {
            let mut tools = std::mem::take(&mut request["tools"]);
            if let Some(archive) = self.archive() {
                tools.as_array_mut().expect("constructed tool array").push(json!({
                    "type":"function","name":"archive_read","strict":true,
                    "description":format!("Read the reviewed Archive revision {}@{}.",
                        archive.reference.page, archive.reference.revision),
                    "parameters":{"type":"object","additionalProperties":false,"required":["page","revision"],
                        "properties":{"page":{"type":"integer"},"revision":{"type":"integer"}}}
                }));
            }
            if !self.named_sources().is_empty() {
                let selectors = self
                    .named_sources()
                    .iter()
                    .map(|source| format!("{}@{}", source.target.name(), source.target.revision()))
                    .collect::<Vec<_>>()
                    .join(", ");
                tools.as_array_mut().expect("constructed tool array").push(json!({
                    "type":"function","name":"named_source_read","strict":true,
                    "description":format!("Read a reviewed named source revision. Approved: {selectors}."),
                    "parameters":{"type":"object","additionalProperties":false,"required":["file","revision"],
                        "properties":{"file":{"type":"string"},"revision":{"type":"integer"}}}
                }));
                if self.search_named_source() {
                    tools.as_array_mut().expect("constructed tool array").push(json!({
                        "type":"function","name":"search_named_source","strict":true,
                        "description":format!("Find matching line numbers for a case-sensitive literal in one reviewed named source. Approved: {selectors}."),
                        "parameters":{"type":"object","additionalProperties":false,"required":["file","revision","literal"],
                            "properties":{"file":{"type":"string"},"revision":{"type":"integer"},"literal":{"type":"string"}}}
                    }));
                }
                tools.as_array_mut().expect("constructed tool array").push(json!({
                    "type":"function","name":"list_workspace","strict":true,
                    "description":"List reviewed named input revisions and the granted output revision once confirmed.",
                    "parameters":{"type":"object","properties":{},"additionalProperties":false}
                }));
            }
            if self.replace_output() {
                tools.as_array_mut().expect("constructed tool array").push(json!({
                    "type":"function","name":"replace_file","description":"Replace the granted output using its exact current contents.","strict":true,
                    "parameters":{"type":"object","additionalProperties":false,"required":["file","revision","previous","contents"],
                        "properties":{"file":{"type":"string"},"revision":{"type":"integer"},"previous":{"type":"string"},"contents":{"type":"string"}}}
                }));
            }
            if let Some(check) = self.component_check() {
                tools
                    .as_array_mut()
                    .expect("constructed tool array")
                    .push(component_tool(check, grant));
            }
            if self.replace_output() {
                tools.as_array_mut().expect("constructed tool array").push(json!({
                    "type":"function","name":"read_output","strict":true,
                    "description":"Read the current verified bytes and SHA-256 of the granted output after writing it.",
                    "parameters":{"type":"object","additionalProperties":false,"required":["file","revision"],
                        "properties":{"file":{"type":"string"},"revision":{"type":"integer"}}}
                }));
                tools.as_array_mut().expect("constructed tool array").push(json!({
                    "type":"function","name":"patch_output","strict":true,
                    "description":"Replace one unique exact text match in the granted output. Use the current SHA-256 from read_output or a successful patch output.",
                    "parameters":{"type":"object","additionalProperties":false,
                        "required":["file","revision","base_sha256","find","replacement"],
                        "properties":{"file":{"type":"string"},"revision":{"type":"integer"},"base_sha256":{"type":"string"},"find":{"type":"string"},"replacement":{"type":"string"}}}
                }));
                tools.as_array_mut().expect("constructed tool array").push(json!({
                    "type":"function","name":"read_output_lines","strict":true,
                    "description":"Read complete lines from the verified output. Pass null as base_sha256 to obtain the current output hash. Continue from the last returned line when the byte bound limits the excerpt.",
                    "parameters":{"type":"object","additionalProperties":false,
                        "required":["file","revision","first_line","line_count","base_sha256"],
                        "properties":{
                            "file":{"type":"string","enum":[grant.file.filename()]},
                            "revision":{"type":"integer","enum":[grant.revision]},
                            "first_line":{"type":"integer","minimum":1,"maximum":MAX_ARTIFACT_BYTES},
                            "line_count":{"type":"integer","minimum":1,"maximum":MAX_OUTPUT_EXCERPT_LINES},
                            "base_sha256":{"type":["string","null"]}
                        }}
                }));
            }
            request["tools"] = json!([{"type":"namespace", "name":WORKSPACE_NAMESPACE,
                "description":"Tools for the approved workspace assignment.", "tools":tools}]);
        }
        Ok(request)
    }
}

impl ResponsesProvider<'_> {
    fn exchange_turn(
        &mut self,
        prepared: PreparedTurn<'_>,
        emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
    ) -> io::Result<(Value, Option<i64>)> {
        let body = prepared.body();
        let mut stream_limits = repository::RepositoryStreamLimits::LEGACY;
        if let Some(subscription) = &self.subscription {
            let approval = subscription.journal.approval();
            if approval.repository.is_some() != matches!(prepared, PreparedTurn::Repository(_)) {
                return Err(invalid("Responses request purpose differs from approval"));
            }
            let request_limit = if matches!(prepared, PreparedTurn::Repository(_)) {
                let capsule = RepositoryCapsule::from_bytes(&approval.capsule)?;
                stream_limits = repository::RepositoryStreamLimits::for_capsule(&capsule);
                repository::request_byte_limit(&capsule)
            } else {
                MAX_SUBSCRIPTION_REQUEST_BYTES
            };
            if body.len() > request_limit {
                return Err(invalid("subscription request body exceeded its limit"));
            }
            if jsonwebtoken::get_current_timestamp() >= subscription.credential.expires_at {
                return Err(invalid("subscription credential is expired"));
            }
            if self
                .usage
                .completed_requests
                .saturating_add(self.usage.unconfirmed_requests)
                >= approval.requests
                || self.usage.input.saturating_add(self.usage.output)
                    >= subscription
                        .journal
                        .effective_token_limit()
                        .map_err(|error| io::Error::other(error.to_string()))?
                || self.usage.unconfirmed_requests != 0
            {
                return Err(invalid(
                    "subscription request budget exhausted or usage unconfirmed",
                ));
            }
        } else if matches!(prepared, PreparedTurn::Repository(_)) {
            return Err(invalid(
                "repository Responses requires an exact subscription approval",
            ));
        }
        // A request owns its transport. When the stream or callback fails, no
        // pooled connection from this request survives the return.
        let agent: ureq::Agent = self.config.clone().into();
        let request = agent.post(&self.endpoint);
        let request = if let Some(sub) = &self.subscription
            && let Some(timing) = sub.journal.approval().repository_timing()
        {
            let effective = sub
                .journal
                .effective_token_limit()
                .map_err(|error| io::Error::other(error.to_string()))?;
            let raised = effective > sub.journal.approval().confirmed_tokens;
            let mut timeout = Duration::from_secs(u64::from(timing.request_seconds(raised)));
            if let Some(deadline) = self.repository_deadline {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|duration| !duration.is_zero())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "repository worker wall time exhausted",
                        )
                    })?;
                timeout = timeout.min(remaining);
            }
            request.config().timeout_global(Some(timeout)).build()
        } else {
            request
        };
        let mut request = request
            .header("Content-Type", "application/json")
            .header("Accept", "text/event-stream");
        if let Some(sub) = &self.subscription {
            request = request.header("Authorization", sub.credential.authorization_header()?);
        }
        let receipt = self
            .subscription
            .as_mut()
            .map(|sub| prepared.reserve(&mut sub.journal))
            .transpose()
            .map_err(|error| io::Error::other(error.to_string()))?;
        self.usage.unconfirmed_requests += 1;
        if let Some(sub) = &self.subscription {
            sub.journal.require_current()?;
        }
        let receive = || {
            if self
                .repository_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "repository worker wall deadline elapsed before dispatch",
                ));
            }
            let disclosure_lease = if let Some((execution, gate)) = self.disclosure_gate {
                gate.authorize_disclosure(execution, body)
                    .map_err(|error| {
                        io::Error::new(io::ErrorKind::PermissionDenied, error.to_string())
                    })?;
                let lease = gate.disclosure_lease().map_err(|error| {
                    io::Error::new(io::ErrorKind::PermissionDenied, error.to_string())
                })?;
                Some(lease)
            } else {
                None
            };
            // A local journal decision can wait on a writer. Recheck immediately before dispatch.
            if let Some(subscription) = &self.subscription {
                subscription.journal.require_current()?;
                if jsonwebtoken::get_current_timestamp() >= subscription.credential.expires_at {
                    return Err(invalid("subscription access token expired before dispatch"));
                }
            }
            if let Some(lease) = &disclosure_lease {
                lease.require_inference_dispatch().map_err(|error| {
                    io::Error::new(io::ErrorKind::PermissionDenied, error.to_string())
                })?;
            }
            let mut reply = request
                .send(body)
                .map_err(|_| io::Error::other("Responses transport failed"))?;
            drop(disclosure_lease);
            let status = reply.status().as_u16();
            if status != 200 {
                let request_id = reply
                    .headers()
                    .get("x-request-id")
                    .and_then(|header| header.to_str().ok())
                    .filter(|id| {
                        id.starts_with("req_")
                            && (5..=80).contains(&id.len())
                            && id
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    })
                    .map(str::to_owned);
                return Err(responses_rejection(
                    status,
                    request_id.as_deref(),
                    reply.body_mut().as_reader(),
                ));
            }
            let content_type = response_media_type(reply.headers());
            let missing_type =
                self.subscription.is_some() && !reply.headers().contains_key("Content-Type");
            if content_type != "text/event-stream" && !missing_type {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "Responses returned HTTP 200 with {content_type} instead of an event stream"
                    ),
                ));
            }
            match prepared {
                PreparedTurn::Repository(_) => repository::read_repository_response(
                    &mut BufReader::new(reply.body_mut().as_reader()),
                    missing_type,
                    stream_limits,
                    emit,
                ),
                PreparedTurn::Legacy { .. } => read_response(
                    &mut BufReader::new(reply.body_mut().as_reader().take(MAX_STREAM_BYTES)),
                    missing_type,
                    emit,
                ),
            }
        };
        let terminal = match &mut self.stop_watch {
            Some((ledger, execution)) => receive_until_stopped(ledger, *execution, agent, receive),
            None => receive(),
        }?;
        let input = token_count(&terminal, "input_tokens")?;
        let output = token_count(&terminal, "output_tokens")?;
        if input.checked_add(output) != Some(token_count(&terminal, "total_tokens")?) {
            return Err(invalid("Responses usage totals differ"));
        }
        if let (Some(subscription), Some(receipt)) = (&self.subscription, receipt) {
            self.usage = subscription
                .journal
                .confirm(receipt, input, output)
                .map_err(|error| io::Error::other(error.to_string()))?;
        } else {
            self.usage.input = self
                .usage
                .input
                .checked_add(input)
                .ok_or_else(|| invalid("input usage overflow"))?;
            self.usage.output = self
                .usage
                .output
                .checked_add(output)
                .ok_or_else(|| invalid("output usage overflow"))?;
            self.usage.completed_requests += 1;
            self.usage.unconfirmed_requests -= 1;
        }
        if let Some(subscription) = &self.subscription
            && self.usage.input.saturating_add(self.usage.output)
                > subscription
                    .journal
                    .effective_token_limit()
                    .map_err(|error| io::Error::other(error.to_string()))?
        {
            return Err(invalid(
                "subscription usage exceeded its confirmed token budget",
            ));
        }
        if self.subscription.is_none() && output > MAX_OUTPUT_TOKENS {
            return Err(invalid("Responses output exceeded its token budget"));
        }
        Ok((terminal, receipt))
    }
}

impl ModelProvider for ResponsesProvider<'_> {
    fn stream(
        &mut self,
        input: ModelInput<'_>,
        emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        let previous_result = input.previous_result;
        let grant = input.capsule.grant();
        let body = serde_json::to_vec(&self.request(input)?)?;
        let (terminal, _) = self.exchange_turn(
            PreparedTurn::Legacy {
                body: &body,
                previous_result,
            },
            emit,
        )?;
        let (call, action) = normalized_call(
            &terminal,
            self.subscription.is_some(),
            self.archive().is_some(),
            self.named_sources(),
            self.replace_output(),
            self.search_named_source(),
            self.component_check().map(|check| (check, grant)),
        )?;
        emit(action.to_event())?;
        self.last_call = Some(call);
        Ok(())
    }
}

fn receive_until_stopped<T>(
    ledger: &mut Ledger,
    execution: i64,
    agent: ureq::Agent,
    receive: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    ledger.with_execution_stop_watch(execution, move || agent.shutdown(), receive)
}

enum Action {
    Write(SourceRevision, String),
    Replace(SourceRevision, String, String),
    PatchOutput {
        target: SourceRevision,
        base_digest: [u8; 32],
        find: String,
        replacement: String,
    },
    CheckComponent(ComponentCheck, SourceRevision),
    ReadArchive(ArchiveRef),
    ReadNamedSource(NamedSourceRevision),
    SearchNamedSource(NamedSourceRevision, String),
    ReadOutput(SourceRevision),
    ReadOutputLines(SourceRevision, OutputLineRange),
    ListWorkspace,
    DenyTool,
    Finish,
}

impl Action {
    fn to_event(&self) -> ModelEvent<'_> {
        match self {
            Self::Write(target, contents) => ModelEvent::WriteFile {
                target: *target,
                contents: contents.as_bytes(),
            },
            Self::Replace(target, previous, contents) => ModelEvent::ReplaceFile {
                target: *target,
                previous: previous.as_bytes(),
                contents: contents.as_bytes(),
            },
            Self::PatchOutput {
                target,
                base_digest,
                find,
                replacement,
            } => ModelEvent::PatchOutput {
                target: *target,
                base_digest: *base_digest,
                find,
                replacement,
            },
            Self::CheckComponent(check, target) => ModelEvent::CheckComponent(*check, *target),
            Self::Finish => ModelEvent::Complete,
            Self::ReadArchive(reference) => ModelEvent::ReadArchive(*reference),
            Self::ReadNamedSource(target) => ModelEvent::ReadBundleSource(target),
            Self::SearchNamedSource(target, literal) => {
                ModelEvent::SearchNamedSource(target, literal)
            }
            Self::ReadOutput(target) => ModelEvent::ReadOutput(*target),
            Self::ReadOutputLines(target, range) => ModelEvent::ReadOutputLines(*target, *range),
            Self::ListWorkspace => ModelEvent::ListWorkspace,
            Self::DenyTool => ModelEvent::DenyTool,
        }
    }
}

fn recipient_workspace_inventory(
    inventory: &WorkspaceInventory,
    reviewed: &[ReviewedNamedSource],
    grant: SourceRevision,
) -> io::Result<Value> {
    if reviewed.is_empty() || inventory.output.is_some_and(|target| target != grant) {
        return Err(invalid(
            "workspace inventory differs from its reviewed assignment",
        ));
    }
    let inputs = reviewed
        .iter()
        .map(|source| {
            let target = &source.target;
            if !inventory.named_sources.contains(target) {
                return Err(invalid(
                    "workspace inventory lacks a reviewed named revision",
                ));
            }
            Ok(json!({"file":target.name(),"revision":target.revision()}))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut result = json!({"status":"listed","inputs":inputs});
    if let Some(target) = inventory.output {
        result["output"] = json!({"file":target.file.filename(),"revision":target.revision});
    }
    Ok(result)
}

fn named_source_selector(arguments: &Value) -> io::Result<NamedSourceRevision> {
    let file = arguments["file"]
        .as_str()
        .ok_or_else(|| invalid("invalid named source file"))?;
    let revision = arguments["revision"]
        .as_u64()
        .and_then(|revision| u32::try_from(revision).ok())
        .ok_or_else(|| invalid("invalid named source revision"))?;
    NamedSourceRevision::new(file, revision)
}

fn output_selector(parsed: &Value) -> io::Result<SourceRevision> {
    let file = match parsed["file"].as_str() {
        Some("clamp.rs") => SourceFile::Clamp,
        Some("invert.rs") => SourceFile::Invert,
        Some("severity.rs") => SourceFile::Severity,
        _ => return Err(invalid("unknown Responses source file")),
    };
    let revision = parsed["revision"]
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid("invalid Responses source revision"))?;
    Ok(SourceRevision { file, revision })
}

fn source_contents<'a>(parsed: &'a Value, field: &str) -> io::Result<&'a str> {
    parsed[field]
        .as_str()
        .filter(|contents| (1..=MAX_ARTIFACT_BYTES).contains(&contents.len()))
        .ok_or_else(|| invalid("invalid Responses source contents"))
}

fn output_digest(value: &Value) -> Option<[u8; 32]> {
    let hex = value.as_str()?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut base_digest = [0; 32];
    for (index, byte) in base_digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(base_digest)
}

fn output_line_range(arguments: &Value) -> Option<(SourceRevision, OutputLineRange)> {
    if arguments.as_object()?.len() != 5 {
        return None;
    }
    let base_sha256 = match arguments.get("base_sha256")? {
        Value::Null => None,
        value => Some(output_digest(value)?),
    };
    let range = OutputLineRange {
        first_line: arguments["first_line"].as_u64()?.try_into().ok()?,
        line_count: arguments["line_count"].as_u64()?.try_into().ok()?,
        base_sha256,
    };
    range
        .is_valid()
        .then_some((output_selector(arguments).ok()?, range))
}

fn output_patch(arguments: &Value) -> Option<Action> {
    let base_digest = output_digest(&arguments["base_sha256"])?;
    let find = source_contents(arguments, "find").ok()?.to_owned();
    let replacement = arguments["replacement"].as_str()?;
    if replacement.len() > MAX_ARTIFACT_BYTES {
        return None;
    }
    Some(Action::PatchOutput {
        target: output_selector(arguments).ok()?,
        base_digest,
        find,
        replacement: replacement.to_owned(),
    })
}

fn component_tool(check: ComponentCheck, grant: SourceRevision) -> Value {
    // Preserve the canonical Clamp tool schema for existing approvals.
    let mut properties = json!({"file":{"type":"string"}, "revision":{"type":"integer"}});
    if check == ComponentCheck::RustcTypecheck {
        properties["file"]["enum"] = json!([grant.file.filename()]);
        properties["revision"]["enum"] = json!([grant.revision]);
    }
    json!({
        "type":"function","name":"check_component","strict":true,
        "description":format!("Check the current output against {}.", check.name()),
        "parameters":{"type":"object","additionalProperties":false,"required":["file","revision"],
            "properties":properties}
    })
}

fn named_source_search_arguments(parsed: &Value) -> Option<(NamedSourceRevision, &str)> {
    let literal = parsed["literal"]
        .as_str()
        .filter(|literal| source_bundle::valid_search_literal(literal))?;
    Some((named_source_selector(parsed).ok()?, literal))
}

fn normalized_call(
    response: &Value,
    namespaced: bool,
    archive_enabled: bool,
    named_sources: &[ReviewedNamedSource],
    replace_output: bool,
    search_named_source: bool,
    component_check: Option<(ComponentCheck, SourceRevision)>,
) -> io::Result<(Value, Action)> {
    let outputs = response["output"]
        .as_array()
        .ok_or_else(|| invalid("missing Responses output"))?;
    let mut calls = outputs
        .iter()
        .filter(|item| item["type"] == "function_call");
    let call = calls
        .next()
        .ok_or_else(|| invalid("Responses turn ended without a tool call"))?;
    if calls.next().is_some() {
        return Err(invalid("parallel Responses tool calls are unavailable"));
    }
    if namespaced && call["namespace"].as_str() != Some(WORKSPACE_NAMESPACE) {
        return Err(invalid("unapproved Responses tool namespace"));
    }
    let call_id = call["call_id"]
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= 128)
        .ok_or_else(|| invalid("invalid Responses call identifier"))?;
    let name = call["name"]
        .as_str()
        .ok_or_else(|| invalid("missing Responses tool name"))?;
    let arguments = call["arguments"]
        .as_str()
        .ok_or_else(|| invalid("missing Responses arguments"))?;
    let parsed: Value =
        serde_json::from_str(arguments).map_err(|_| invalid("invalid Responses tool arguments"))?;
    let fields = parsed
        .as_object()
        .ok_or_else(|| invalid("Responses arguments must be an object"))?;
    let action = match name {
        "finish" if fields.is_empty() => Action::Finish,
        "archive_read" if archive_enabled && fields.len() == 2 => {
            let selector = |field| {
                parsed[field]
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .filter(|value| *value > 0)
                    .ok_or_else(|| invalid("invalid Responses Archive selector"))
            };
            Action::ReadArchive(ArchiveRef {
                page: selector("page")?,
                revision: selector("revision")?,
            })
        }
        "named_source_read" if !named_sources.is_empty() && fields.len() == 2 => {
            match named_source_selector(&parsed) {
                Ok(target) if named_sources.iter().any(|source| source.target == target) => {
                    Action::ReadNamedSource(target)
                }
                _ => Action::DenyTool,
            }
        }
        "search_named_source" if namespaced && search_named_source && fields.len() == 3 => {
            match named_source_search_arguments(&parsed) {
                Some((target, literal))
                    if named_sources.iter().any(|source| source.target == target) =>
                {
                    Action::SearchNamedSource(target, literal.to_owned())
                }
                _ => Action::DenyTool,
            }
        }
        "list_workspace" if namespaced && !named_sources.is_empty() && fields.is_empty() => {
            Action::ListWorkspace
        }
        "write_file" if fields.len() == 3 => Action::Write(
            output_selector(&parsed)?,
            source_contents(&parsed, "contents")?.to_owned(),
        ),
        "replace_file" if namespaced && replace_output && fields.len() == 4 => Action::Replace(
            output_selector(&parsed)?,
            source_contents(&parsed, "previous")?.to_owned(),
            source_contents(&parsed, "contents")?.to_owned(),
        ),
        "read_output" if namespaced && replace_output && fields.len() == 2 => {
            output_selector(&parsed).map_or(Action::DenyTool, Action::ReadOutput)
        }
        "read_output_lines" if namespaced && replace_output => output_line_range(&parsed)
            .map_or(Action::DenyTool, |(target, range)| {
                Action::ReadOutputLines(target, range)
            }),
        "patch_output" if namespaced && replace_output && fields.len() == 5 => {
            output_patch(&parsed).unwrap_or(Action::DenyTool)
        }
        "check_component" if namespaced && fields.len() == 2 => {
            let (check, grant) = component_check
                .ok_or_else(|| invalid("unknown Responses tool or invalid arguments"))?;
            let target = output_selector(&parsed)?;
            if target == grant && target.file == check.file() {
                Action::CheckComponent(check, target)
            } else {
                Action::DenyTool
            }
        }
        _ => return Err(invalid("unknown Responses tool or invalid arguments")),
    };
    let mut normalized =
        json!({"type":"function_call","call_id":call_id,"name":name,"arguments":arguments});
    if namespaced {
        normalized["namespace"] = json!(WORKSPACE_NAMESPACE);
    }
    Ok((normalized, action))
}

fn token_count(response: &Value, field: &str) -> io::Result<u64> {
    response["usage"][field]
        .as_u64()
        .ok_or_else(|| invalid("Responses usage was missing or invalid"))
}

fn read_response(
    reader: &mut impl BufRead,
    require_event_framing: bool,
    emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
) -> io::Result<Value> {
    let mut line = String::new();
    let mut data = String::new();
    loop {
        line.clear();
        let read = reader
            .take((MAX_EVENT_BYTES + 1) as u64)
            .read_line(&mut line)?;
        if read == 0 {
            return Err(invalid("Responses stream ended without completion"));
        }
        if read > MAX_EVENT_BYTES || !line.ends_with('\n') {
            return Err(invalid("Responses event line exceeded its bound"));
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if require_event_framing
            && !line.is_empty()
            && ![":", "data:", "event:", "id:", "retry:"]
                .iter()
                .any(|field| line.starts_with(field))
        {
            return Err(invalid(
                "Responses returned no content type and invalid event framing",
            ));
        }
        if let Some(value) = line.strip_prefix("data:") {
            let value = value.strip_prefix(' ').unwrap_or(value);
            if data.len() + value.len() + 1 > MAX_EVENT_BYTES {
                return Err(invalid("Responses event exceeded its bound"));
            }
            data.push_str(value);
            data.push('\n');
        } else if line.is_empty() && !data.is_empty() {
            let event: Value =
                serde_json::from_str(&data).map_err(|_| invalid("invalid Responses event JSON"))?;
            data.clear();
            match event["type"].as_str() {
                Some("response.output_text.delta") => {
                    let delta = event["delta"]
                        .as_str()
                        .filter(|text| text.len() <= MAX_ARTIFACT_BYTES)
                        .ok_or_else(|| invalid("invalid Responses text delta"))?;
                    emit(ModelEvent::Text(delta))?;
                }
                Some("response.completed") if event["response"]["status"] == "completed" => {
                    return Ok(event["response"].clone());
                }
                Some(
                    "error" | "response.failed" | "response.incomplete" | "response.completed",
                ) => {
                    return Err(invalid("Responses turn did not complete successfully"));
                }
                Some(_) => {}
                None => return Err(invalid("Responses event type missing")),
            }
        }
    }
}

fn response_media_type(headers: &ureq::http::HeaderMap) -> &'static str {
    let Some(header) = headers.get("Content-Type") else {
        return "no content type";
    };
    let media_type = header
        .to_str()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    [
        "text/event-stream",
        "application/json",
        "text/html",
        "text/plain",
        "application/octet-stream",
    ]
    .into_iter()
    .find(|known| media_type.eq_ignore_ascii_case(known))
    .unwrap_or("an unrecognized content type")
}

fn responses_rejection(status: u16, request_id: Option<&str>, body: impl Read) -> io::Error {
    const CODES: &[&str] = &[
        "subscription_sharing_user_not_eligible",
        "subscription_sharing_usage_limit_exceeded",
        "subscription_sharing_usage_unavailable",
        "subscription_sharing_unsupported_capability",
        "subscription_sharing_route_not_supported",
        "subscription_sharing_invalid_user",
        "chatpass_v2_scope_not_authorized",
        "chatpass_v2_invalid_authorization_context",
        "subscription_sharing_user_unavailable",
        "model_not_found",
        "invalid_request_error",
        "unsupported_parameter",
        "invalid_value",
        "missing_required_parameter",
        "invalid_api_key",
    ];
    const PARAMETERS: &[&str] = &[
        "input",
        "instructions",
        "model",
        "service_tier",
        "store",
        "stream",
        "tools",
        "tool_choice",
        "max_output_tokens",
    ];
    let mut bytes = Zeroizing::new(Vec::new());
    let parsed = body
        .take(MAX_ERROR_BODY_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()
        .filter(|size| *size <= MAX_ERROR_BODY_BYTES as usize)
        .and_then(|_| serde_json::from_slice::<Value>(&bytes).ok());
    let mut diagnostic = format!("Responses rejected the request (HTTP {status}");
    if let Some(error) = parsed.as_ref().and_then(|data| data.get("error")) {
        diagnostic.push_str(", structured error");
        for (key, allowed) in [("code", CODES), ("param", PARAMETERS)] {
            if let Some(value) = error.get(key).and_then(Value::as_str)
                && allowed.contains(&value)
            {
                diagnostic.push_str(&format!(", {key} {value}"));
            }
        }
    } else if parsed
        .as_ref()
        .is_some_and(|data| data.get("detail").is_some())
    {
        diagnostic.push_str(", admission error");
    }
    if let Some(request_id) = request_id {
        diagnostic.push_str(&format!(", request {request_id}"));
    }
    diagnostic.push(')');
    io::Error::new(io::ErrorKind::InvalidData, diagnostic)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn qualification_server(
    capsule: &TaskCapsule,
    source: &'static [u8],
    cancel: bool,
) -> io::Result<(
    ResponsesProvider<'static>,
    JoinHandle<io::Result<Vec<Value>>>,
)> {
    use std::fmt::Write as _;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let provider = ResponsesProvider::localhost(listener.local_addr()?)?;
    listener.set_nonblocking(true)?;
    let grant = capsule.grant();
    let allowed_context = format!(
        "{}\nFile grant: {} revision {}.",
        capsule.brief(),
        grant.file.filename(),
        grant.revision
    );
    let server = thread::spawn(move || {
        let mut received = Vec::new();
        for turn in 0..if cancel { 1 } else { 3 } {
            let mut stream = accept_fixture_client(&listener)?;
            let request = fixture_request(&stream)?;
            let items = request["input"]
                .as_array()
                .ok_or_else(|| invalid("fixture request missing input"))?;
            let previous = if turn == 0 {
                vec![json!({"role":"user","content":allowed_context})]
            } else {
                vec![
                    json!({"role":"user","content":allowed_context}),
                    fixture_call(turn - 1, source),
                    json!({"type":"function_call_output","call_id":format!("call_{:03}", turn - 1),
                        "output": if turn == 1 { json!({"status":"denied"}) } else {
                            json!({"status":"written","contents":std::str::from_utf8(source).map_err(io::Error::other)?})
                        }.to_string()}),
                ]
            };
            if items != &previous
                || request["model"] != MODEL
                || request["store"] != false
                || request["stream"] != true
                || request["parallel_tool_calls"] != false
                || request.get("previous_response_id").is_some()
                || request["max_output_tokens"] != MAX_OUTPUT_TOKENS
            {
                return Err(invalid(
                    "fixture received incorrect Responses context or settings",
                ));
            }
            received.push(request);
            let delta = json!({"type":"response.output_text.delta","delta":"Working on the approved assignment."});
            let mut events = format!("event: response.output_text.delta\r\ndata: {delta}\r\n\r\n");
            if cancel {
                // Keep the response incomplete. Cancellation must drop the HTTP connection.
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n{events}"
                )?;
                let mut byte = [0];
                match stream.read(&mut byte) {
                    Ok(0) => return Ok(received),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                        return Ok(received);
                    }
                    other => {
                        return Err(io::Error::other(format!(
                            "cancelled Responses transport did not close ({other:?})"
                        )));
                    }
                }
            }
            let completed = json!({"type":"response.completed","response":{
                "status":"completed","output":[fixture_call(turn, source)],
                "usage":{"input_tokens":10,"output_tokens":4,"total_tokens":14}
            }});
            write!(events, "event: response.completed\ndata: {completed}\n\n")
                .map_err(io::Error::other)?;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{events}",
                events.len()
            )?;
        }
        Ok(received)
    });
    Ok((provider, server))
}

pub(crate) fn fixture_call(turn: usize, source: &[u8]) -> Value {
    let (name, args) = match turn {
        0 => (
            "write_file",
            json!({"file":"invert.rs","revision":4,"contents":"unauthorized"}),
        ),
        1 => (
            "write_file",
            json!({"file":"clamp.rs","revision":4,"contents":std::str::from_utf8(source).expect("Rust fixture is UTF-8")}),
        ),
        _ => ("finish", json!({})),
    };
    json!({"type":"function_call","call_id":format!("call_{turn:03}"),"name":name,"arguments":args.to_string()})
}

pub(crate) fn contractor_request_matches(
    broker: &mut impl Read,
    expected: &[u8],
) -> io::Result<bool> {
    p::expect(broker, CONTRACTOR_INFER)?;
    Ok(p::read_bounded_bytes(broker)? == expected)
}

pub(crate) fn contractor_artifact_events(text: &str, input: u64, output: u64) -> [Value; 5] {
    let message = json!({"id":"msg_area51","type":"message","status":"completed","role":"assistant",
        "content":[{"type":"output_text","text":text,"annotations":[]}]});
    [
        json!({"type":"response.created","response":{"id":"resp_area51"}}),
        json!({"type":"response.output_item.added","output_index":0,"item":{"id":"msg_area51","type":"message","role":"assistant","content":[]}}),
        json!({"type":"response.output_text.delta","item_id":"msg_area51","output_index":0,"content_index":0,"delta":text}),
        json!({"type":"response.output_item.done","output_index":0,"item":message}),
        json!({"type":"response.completed","response":{"id":"resp_area51","status":"completed","output":[message],
            "usage":{"input_tokens":input,"output_tokens":output,"total_tokens":input.saturating_add(output)}}}),
    ]
}

pub(crate) struct ContractorResponses {
    pub(crate) route: SubscriptionRoute,
    pub(crate) approval: SubscriptionApproval,
    pub(crate) credential: SubscriptionCredential,
}

pub(crate) struct ContractorChecksumTurn {
    first: i64,
    pub(crate) call: contractor_tool::CodexChecksumCall,
}

impl ContractorResponses {
    pub(crate) fn checksum_first(
        &self,
        state: &Path,
        execution: i64,
        journal: &mut InferenceJournal,
        broker: &mut impl Write,
    ) -> crate::Result<ContractorChecksumTurn> {
        let _policy = self
            .approval
            .contractor_checksum()
            .ok_or("missing Contractor tool result recipient")?;
        let body = self
            .approval
            .contractor_request()
            .ok_or("missing Contractor initial request")?;
        let mut first = None;
        let (terminal, input, output) = self.exchange_reviewed(
            state,
            execution,
            journal,
            jsonwebtoken::get_current_timestamp,
            |journal| {
                let request = journal.begin_request(body)?;
                first = Some(request);
                Ok((request, body.to_vec()))
            },
        )?;
        let call = contractor_tool::CodexChecksumCall::from_completed(&terminal, _policy.probe)?;
        self.write_reviewed_events(journal, broker, call.guest_events(input, output))?;
        Ok(ContractorChecksumTurn {
            first: first.ok_or("missing confirmed Contractor request")?,
            call,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn checksum_continue<Wire: Write>(
        &self,
        state: &Path,
        execution: i64,
        journal: &mut InferenceJournal,
        broker: &mut Wire,
        turn: &ContractorChecksumTurn,
        result: ([u8; 16], [u8; 32]),
        release_to_guest_and_check: impl FnOnce(&mut Wire) -> crate::Result<()>,
        validate_artifact: impl FnOnce(&[u8]) -> crate::Result<()>,
    ) -> crate::Result<String> {
        let (terminal, input, output) = self.exchange_reviewed(
            state,
            execution,
            journal,
            jsonwebtoken::get_current_timestamp,
            |journal| {
                // Reserve the exact result and recheck its grant before the
                // adapter can put it in the isolated app-server continuation.
                let reserved = journal.begin_contractor_checksum_request(
                    turn.first, result.0, &turn.call, result.1,
                )?;
                journal.require_current()?;
                release_to_guest_and_check(broker)?;
                Ok(reserved)
            },
        )?;
        let text = contractor_completion(&terminal)?;
        validate_artifact(text.as_bytes())?;
        self.write_reviewed_events(
            journal,
            broker,
            contractor_artifact_events(text, input, output),
        )?;
        Ok(text.to_owned())
    }

    pub(crate) fn require_recipient(&self) -> io::Result<()> {
        self.require_recipient_at(jsonwebtoken::get_current_timestamp())
    }

    fn require_recipient_at(&self, now: u64) -> io::Result<()> {
        if self.approval.is_protected_native()
            || self.approval.contractor().is_none()
            || self.route.endpoint != self.approval.destination
            || self.credential.account != self.approval.account
            || now >= self.credential.expires_at
        {
            return Err(invalid(
                "Contractor subscription runtime, account, destination, or credential differs from review",
            ));
        }
        Ok(())
    }

    pub(crate) fn relay(
        &self,
        state: &Path,
        execution: i64,
        journal: &mut InferenceJournal,
        broker: &mut impl Write,
        validate_artifact: impl FnOnce(&[u8]) -> crate::Result<()>,
    ) -> crate::Result<String> {
        self.relay_with_clock(
            state,
            execution,
            journal,
            broker,
            validate_artifact,
            jsonwebtoken::get_current_timestamp,
        )
    }

    pub(crate) fn relay_with_clock(
        &self,
        state: &Path,
        execution: i64,
        journal: &mut InferenceJournal,
        broker: &mut impl Write,
        validate_artifact: impl FnOnce(&[u8]) -> crate::Result<()>,
        now: impl FnMut() -> u64,
    ) -> crate::Result<String> {
        if self.approval.contractor_checksum().is_some() {
            return Err(
                "Contractor checksum approval requires the separate two-request broker".into(),
            );
        }
        let body = self
            .approval
            .contractor_request()
            .expect("validated Contractor review");
        let (terminal, input, output) =
            self.exchange_reviewed(state, execution, journal, now, |journal| {
                Ok((journal.begin_request(body)?, body.to_vec()))
            })?;
        let text = contractor_completion(&terminal)?;
        validate_artifact(text.as_bytes())?;
        self.write_reviewed_events(
            journal,
            broker,
            contractor_artifact_events(text, input, output),
        )?;
        Ok(text.to_owned())
    }

    fn exchange_reviewed(
        &self,
        state: &Path,
        execution: i64,
        journal: &mut InferenceJournal,
        mut now: impl FnMut() -> u64,
        reserve: impl FnOnce(&mut InferenceJournal) -> crate::Result<(i64, Vec<u8>)>,
    ) -> crate::Result<(Value, u64, u64)> {
        self.require_recipient_at(now())?;
        journal.require_binding(execution, &self.approval)?;
        let agent: ureq::Agent = self.route.config.clone().into();
        let request = agent
            .post(&self.route.endpoint)
            .header("Content-Type", "application/json")
            .header("Accept", "text/event-stream")
            .header("Authorization", self.credential.authorization_header()?);
        let mut watch = Ledger::open_inference_stop_watch(state)?;
        let (receipt, body) = reserve(journal)?;
        let terminal = receive_until_stopped(&mut watch, execution, agent, || {
            // The ledger reservation and stop-watch setup can outlast the token.
            journal.require_current()?;
            self.require_recipient_at(now())?;
            let mut reply = request
                .send(body.as_slice())
                .map_err(|_| io::Error::other("Contractor Responses transport failed"))?;
            if reply.status() != 200 {
                return Err(responses_rejection(
                    reply.status().as_u16(),
                    None,
                    reply.body_mut().as_reader(),
                ));
            }
            let missing_type = !reply.headers().contains_key("Content-Type");
            if !missing_type && response_media_type(reply.headers()) != "text/event-stream" {
                return Err(invalid(
                    "Contractor Responses reply was not an event stream",
                ));
            }
            let mut reader = BufReader::new(reply.body_mut().as_reader().take(MAX_STREAM_BYTES));
            read_response(&mut reader, missing_type, &mut |_| Ok(()))
        })?;
        let input = token_count(&terminal, "input_tokens")?;
        let output = token_count(&terminal, "output_tokens")?;
        if input.checked_add(output) != Some(token_count(&terminal, "total_tokens")?) {
            return Err(invalid("Contractor Responses usage totals differ").into());
        }
        let usage = journal.confirm(receipt, input, output)?;
        if usage.input.saturating_add(usage.output) > self.approval.confirmed_tokens {
            return Err("Contractor Responses usage exceeded the confirmed token budget".into());
        }
        Ok((terminal, input, output))
    }

    fn write_reviewed_events(
        &self,
        journal: &InferenceJournal,
        broker: &mut impl Write,
        events: impl IntoIterator<Item = Value>,
    ) -> crate::Result<()> {
        for event in events {
            let line = format!("data: {event}\n");
            for payload in [line.as_bytes(), b"\n"] {
                let mut frame = vec![CONTRACTOR_STREAM];
                p::write_bounded_bytes(&mut frame, payload)?;
                // Check before each frame without holding a journal transaction across I/O.
                journal.require_current()?;
                broker.write_all(&frame)?;
            }
        }
        journal.require_current()?;
        broker.write_all(&[CONTRACTOR_STREAM_END])?;
        Ok(())
    }
}

fn contractor_completion(terminal: &Value) -> io::Result<&str> {
    let items = terminal["output"]
        .as_array()
        .ok_or_else(|| invalid("Contractor response lacks output items"))?;
    let mut visible = items.iter().filter(|item| item["type"] != "reasoning");
    let message = visible
        .next()
        .ok_or_else(|| invalid("Contractor response lacks an artifact message"))?;
    if visible.next().is_some() || message["type"] != "message" || message["role"] != "assistant" {
        return Err(invalid("Contractor response contains unapproved output"));
    }
    let content = message["content"]
        .as_array()
        .filter(|items| items.len() == 1 && items[0]["type"] == "output_text")
        .ok_or_else(|| invalid("Contractor response lacks exact artifact text"))?;
    content[0]["text"]
        .as_str()
        .filter(|text| text.len() <= MAX_ARTIFACT_BYTES)
        .ok_or_else(|| invalid("Contractor artifact text exceeds its bound"))
}

pub(crate) enum ContractorReply {
    Complete,
    Stall,
    Spawn,
    Artifact(String),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    EnvironmentRequest,
}

pub(crate) fn contractor_fixture(
    reply: ContractorReply,
    request: &[u8],
) -> io::Result<(SocketAddr, JoinHandle<io::Result<()>>)> {
    let expected: Value = serde_json::from_slice(request)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let server = thread::spawn(move || {
        let mut stream = accept_fixture_client(&listener)?;
        if fixture_request(&stream)? != expected {
            return Err(invalid("contractor provider received unexpected context"));
        }
        let text = match &reply {
            ContractorReply::Artifact(text) => text.as_str(),
            _ => CONTRACTOR_RESULT,
        };
        let frames = contractor_artifact_events(text, 12, 5);
        let mut spawn_frames = vec![frames[0].clone()];
        let mut calls = Vec::new();
        for (index, call_id, namespace, arguments) in [
            (
                0,
                CONTRACTOR_SPAWN_V1_CALL,
                Some("multi_agent_v1"),
                json!({"message":"Return the synthetic child canary."}),
            ),
            (
                1,
                CONTRACTOR_SPAWN_V2_CALL,
                None,
                json!({"task_name":"synthetic_child","message":"Return the synthetic child canary."}),
            ),
        ] {
            let mut call = json!({"id":format!("fc_area51_spawn_{index}"),"type":"function_call",
                "name":"spawn_agent","call_id":call_id,"arguments":"","status":"in_progress"});
            if let Some(namespace) = namespace {
                call["namespace"] = json!(namespace);
            }
            spawn_frames.push(
                json!({"type":"response.output_item.added","output_index":index,"item":call}),
            );
            call["arguments"] = json!(arguments.to_string());
            call["status"] = json!("completed");
            spawn_frames
                .push(json!({"type":"response.output_item.done","output_index":index,"item":call}));
            calls.push(call);
        }
        spawn_frames.push(json!({"type":"response.completed","response":{"id":"resp_area51",
            "status":"completed","output":calls,"usage":{"input_tokens":12,"output_tokens":5,"total_tokens":17}}}));
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        let environment_frames = {
            use area51::protocol::{
                CONTRACTOR_ENVIRONMENT_CALL, CONTRACTOR_ENVIRONMENT_REASON,
                CONTRACTOR_ENVIRONMENT_TOOL,
            };
            let mut call = json!({"id":"fc_area51_environment","type":"function_call","name":CONTRACTOR_ENVIRONMENT_TOOL,
                "call_id":CONTRACTOR_ENVIRONMENT_CALL,"arguments":"","status":"in_progress"});
            let added = json!({"type":"response.output_item.added","output_index":0,"item":call});
            call["arguments"] = json!(
                json!({"catalog_key":"checksum.sha256","reason":CONTRACTOR_ENVIRONMENT_REASON})
                    .to_string()
            );
            call["status"] = json!("completed");
            [
                frames[0].clone(),
                added,
                json!({"type":"response.output_item.done","output_index":0,"item":call}),
                json!({"type":"response.completed","response":{"id":"resp_area51_environment",
                "status":"completed","output":[call],"usage":{"input_tokens":12,"output_tokens":5,"total_tokens":17}}}),
            ]
        };
        let selected = match reply {
            ContractorReply::Complete | ContractorReply::Artifact(_) => &frames[..],
            ContractorReply::Stall => &frames[..3],
            ContractorReply::Spawn => &spawn_frames[..],
            #[cfg(any(
                all(target_os = "linux", target_arch = "x86_64"),
                all(target_os = "macos", target_arch = "aarch64")
            ))]
            ContractorReply::EnvironmentRequest => &environment_frames[..],
        };
        let body: String = selected
            .iter()
            .map(|frame| format!("data: {frame}\n\n"))
            .collect();
        let length = if matches!(reply, ContractorReply::Stall) {
            body.len() + 4096
        } else {
            body.len()
        };
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
        )?;
        if matches!(reply, ContractorReply::Stall) {
            match stream.read(&mut [0]) {
                Ok(0) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                _ => {
                    return Err(invalid(
                        "stalled contractor provider connection did not close",
                    ));
                }
            }
        }
        Ok(())
    });
    Ok((address, server))
}

pub(crate) fn relay_contractor(
    address: SocketAddr,
    broker: &mut impl Write,
    cancel: bool,
    request: &[u8],
    on_cancel: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let route = ResponsesProvider::localhost(address)?;
    let client: ureq::Agent = route.config.into();
    let mut reply = client
        .post(&route.endpoint)
        .header("accept", "text/event-stream")
        .header("content-type", "application/json")
        .header("connection", "close")
        .send(request)
        .map_err(io::Error::other)?;
    if reply.status() != 200
        || reply
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            != Some("text/event-stream")
    {
        return Err(invalid("unexpected contractor provider response"));
    }
    let mut reader = BufReader::new(reply.body_mut().as_reader());
    let mut total = 0;
    let mut line = Vec::new();
    let mut saw_delta = false;
    loop {
        line.clear();
        let size = reader
            .by_ref()
            .take(MAX_ARTIFACT_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if size == 0 {
            break;
        }
        total += size;
        if total > CONTRACTOR_STREAM_BYTES || size > MAX_ARTIFACT_BYTES || !line.ends_with(b"\n") {
            return Err(invalid(
                "contractor provider stream exceeded framing limits",
            ));
        }
        broker.write_all(&[CONTRACTOR_STREAM])?;
        p::write_bounded_bytes(broker, &line)?;
        if cancel {
            if line == b"\n" && saw_delta {
                // Dropping the partial response closes the upstream connection.
                return on_cancel();
            }
            if let Some(data) = line.strip_prefix(b"data: ") {
                let event: Value = serde_json::from_slice(data)?;
                saw_delta = event["type"] == "response.output_text.delta"
                    && event["delta"] == CONTRACTOR_RESULT;
            }
        }
    }
    if cancel {
        return Err(invalid(
            "contractor provider ended before the cancellation point",
        ));
    }
    broker.write_all(&[CONTRACTOR_STREAM_END])
}

fn accept_fixture_client(listener: &TcpListener) -> io::Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                stream.set_write_timeout(Some(Duration::from_secs(3)))?;
                return Ok(stream);
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error),
        }
    }
}

fn fixture_request(stream: &TcpStream) -> io::Result<Value> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut size = None;
    if reader.by_ref().take(1025).read_line(&mut line)? == 0
        || line != "POST /v1/responses HTTP/1.1\r\n"
    {
        return Err(invalid("unexpected fixture HTTP request"));
    }
    for _ in 0..32 {
        line.clear();
        let read = reader.by_ref().take(1025).read_line(&mut line)?;
        if read == 0 || read > 1024 {
            return Err(invalid("invalid fixture HTTP header"));
        }
        if line == "\r\n" {
            let size: usize = size
                .filter(|size| *size <= MAX_EVENT_BYTES)
                .ok_or_else(|| invalid("invalid fixture request length"))?;
            let mut body = vec![0; size];
            reader.read_exact(&mut body)?;
            return serde_json::from_slice(&body).map_err(io::Error::other);
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("invalid fixture request header"))?;
        if name.eq_ignore_ascii_case("authorization") {
            return Err(invalid(
                "fixture request unexpectedly contained credentials",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            size = value.trim().parse().ok();
        }
    }
    Err(invalid("fixture request exceeded header budget"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_disclosure_denial_happens_after_reservation_before_http() -> crate::Result<()> {
        use crate::{
            conformance::VerifiedNativeInstallation, ledger::Scope,
            poc::managed_inference::PublicationLease,
        };
        use std::cell::RefCell;

        struct DenyDisclosure<'a> {
            ledger: &'a Ledger,
            execution: i64,
            observed: RefCell<Vec<Vec<u8>>>,
        }

        impl ManagedRunGate for DenyDisclosure<'_> {
            fn authorize_launch(
                &self,
                _: &VerifiedNativeInstallation,
                _: &TaskCapsule,
                _: &SubscriptionApproval,
            ) -> crate::Result<()> {
                unreachable!("the transport does not authorize launches")
            }

            fn authorize_disclosure(&self, execution: i64, request: &[u8]) -> crate::Result<()> {
                assert_eq!(execution, self.execution);
                assert_eq!(
                    self.ledger.inference_usage(execution)?.unconfirmed_requests,
                    1
                );
                self.observed.borrow_mut().push(request.to_vec());
                Err("synthetic disclosure authority denied this exact request".into())
            }

            fn authorize_publication(&self, _: i64, _: [u8; 32]) -> crate::Result<()> {
                unreachable!("the transport does not authorize publication")
            }

            fn publication_lease(&self) -> crate::Result<Box<dyn PublicationLease + '_>> {
                unreachable!("the transport does not authorize publication")
            }
        }

        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        let mut ledger = Ledger::create_or_open(&state)?;
        let placement = Scope {
            program: "Gate fixture",
            cell: "Native",
        };
        let capsule = crate::poc::native_qualification_capsule()?;
        ledger.create_program(placement.program)?;
        ledger.create_cell(placement.program, placement.cell)?;
        let assignment_review = [7; 32];
        ledger.approve_director_assignment(
            &capsule,
            placement,
            &assignment_review,
            Default::default(),
        )?;
        let endpoint = "http://127.0.0.1:1/v1/responses";
        let route = SubscriptionRoute::new(
            endpoint.to_owned(),
            ureq::Agent::config_builder()
                .proxy(None)
                .max_redirects(0)
                .build(),
        );
        let managed = ManagedInferenceReview {
            director: [8; 16],
            assignment_review,
            package_manifest: [9; 32],
            policy: crate::conformance::POLICY,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: Vec::new(),
            search_named_source: false,
        };
        let common = SubscriptionApproval::new(&capsule, "fixture", "fixture", endpoint, 1, 20)?;
        let ordinary = common.clone().with_managed_review(managed.clone());
        let protected = common.with_protected_native_review(managed.clone());
        assert_eq!(
            protected.review()?,
            ordinary.review()?.replacen(
                "Managed synthetic native worker",
                "Managed protected native worker",
                1,
            )
        );
        let crossed = protected.clone().with_managed_review(managed);
        assert!(crossed.is_protected_native());
        assert!(crossed.with_contractor([1; 32], [2; 32], &capsule).is_err());
        assert!(
            ledger
                .approve_inference(&capsule, &protected, ordinary.review()?.as_bytes())
                .is_err()
        );
        let protected = protected.with_protected_issuance([17; 16]);
        let first_review = protected.review()?;
        assert_eq!(
            SubscriptionApproval::reviewed_protected_issuance(first_review.as_bytes())?,
            [17; 16]
        );
        let first_id = ledger.approve_inference(&capsule, &protected, first_review.as_bytes())?;
        assert_eq!(
            ledger.approve_inference(&capsule, &protected, first_review.as_bytes())?,
            first_id
        );
        let retry = protected.clone().with_protected_issuance([18; 16]);
        let retry_review = retry.review()?;
        let retry_id = ledger.approve_inference(&capsule, &retry, retry_review.as_bytes())?;
        assert_ne!(first_id, retry_id);
        assert_eq!(
            first_review.replace(
                &crate::package_release::digest_hex(&[17; 16]),
                &crate::package_release::digest_hex(&[18; 16])
            ),
            retry_review
        );
        let execution =
            ledger.begin_director_execution(&capsule, placement, 100, "a51-gate0001", None)?;
        ledger.acknowledge(execution)?;
        let credential = || {
            SubscriptionCredential::new(
                "fixture".into(),
                Zeroizing::new("synthetic-fixture-token".into()),
                u64::MAX,
            )
        };
        let journal = Ledger::open_for_launch(&state)?.bind_inference(execution, protected)?;
        assert!(
            ledger
                .protected_native_recipient_review(first_id, &capsule, None)
                .is_err()
        );
        assert_eq!(
            ledger.protected_native_recipient_review(retry_id, &capsule, None)?,
            retry_review.as_bytes()
        );
        let gate = DenyDisclosure {
            ledger: &ledger,
            execution,
            observed: RefCell::new(Vec::new()),
        };
        let mut provider = ResponsesProvider::protected_subscription(
            route,
            journal,
            credential(),
            execution,
            &gate,
        )?;
        let input = || ModelInput {
            capsule: &capsule,
            previous_result: None,
        };
        let expected = provider.request(input())?.to_string();
        let error = provider
            .stream(input(), &mut |_| {
                unreachable!("denied request emitted a model event")
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "synthetic disclosure authority denied this exact request"
        );
        assert_eq!(*gate.observed.borrow(), vec![expected.into_bytes()]);
        assert_eq!(ledger.inference_usage(execution)?.completed_requests, 0);
        Ok(())
    }

    #[test]
    fn contractor_turn_only_accepts_one_assistant_artifact_message() {
        let frames = contractor_artifact_events("synthetic-artifact", 1, 2);
        let terminal = &frames[4]["response"];
        assert_eq!(
            contractor_completion(terminal).unwrap(),
            "synthetic-artifact"
        );
        let mut forbidden = terminal.clone();
        forbidden["output"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"function_call","name":"spawn_agent"}));
        assert!(contractor_completion(&forbidden).is_err());
    }

    #[test]
    fn responses_media_type_accepts_http_case_and_optional_whitespace() {
        let mut headers = ureq::http::HeaderMap::new();
        assert_eq!(response_media_type(&headers), "no content type");
        headers.insert(
            "content-type",
            "Text/Event-Stream ; charset=UTF-8".parse().unwrap(),
        );
        assert_eq!(response_media_type(&headers), "text/event-stream");
        headers.insert("content-type", "Application/JSON".parse().unwrap());
        assert_eq!(response_media_type(&headers), "application/json");
        headers.insert("content-type", "private-account-canary".parse().unwrap());
        assert_eq!(
            response_media_type(&headers),
            "an unrecognized content type"
        );
    }

    #[test]
    fn missing_media_type_requires_event_framing_before_accepting_completion() {
        let completion = concat!(
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"
        );
        let mut emit = |_: ModelEvent<'_>| Ok(());
        assert_eq!(
            read_response(&mut completion.as_bytes(), true, &mut emit).unwrap()["status"],
            "completed"
        );
        let mixed = format!("<html>private-account-canary</html>\n{completion}");
        let rejected = read_response(&mut mixed.as_bytes(), true, &mut emit).unwrap_err();
        assert_eq!(
            rejected.to_string(),
            "Responses returned no content type and invalid event framing"
        );
    }

    #[test]
    fn responses_rejection_reports_safe_diagnostics_without_provider_text() {
        let structured = br#"{"error":{"code":"subscription_sharing_unsupported_capability","param":"tools","message":"private-account-canary"}}"#;
        assert_eq!(
            responses_rejection(400, Some("req_synthetic"), &structured[..]).to_string(),
            "Responses rejected the request (HTTP 400, structured error, code subscription_sharing_unsupported_capability, param tools, request req_synthetic)"
        );
        let admission = br#"{"detail":"private-account-canary"}"#;
        assert_eq!(
            responses_rejection(403, None, &admission[..]).to_string(),
            "Responses rejected the request (HTTP 403, admission error)"
        );
        let unknown =
            br#"{"error":{"code":"private-account-canary","param":"private-account-canary"}}"#;
        assert_eq!(
            responses_rejection(400, None, &unknown[..]).to_string(),
            "Responses rejected the request (HTTP 400, structured error)"
        );
    }

    #[test]
    fn contractor_broker_accepts_only_canonical_inference() {
        let expected = p::contractor_request(None);
        let frame = |opcode, body: &[u8]| {
            let mut frame = vec![opcode];
            p::write_bounded_bytes(&mut frame, body).unwrap();
            frame
        };
        assert!(
            contractor_request_matches(
                &mut frame(CONTRACTOR_INFER, &expected).as_slice(),
                &expected
            )
            .unwrap()
        );
        assert!(
            contractor_request_matches(
                &mut frame(CONTRACTOR_STREAM, &expected).as_slice(),
                &expected
            )
            .is_err()
        );
        for (field, value) in [
            ("endpoint", json!("https://elsewhere.invalid")),
            ("authorization", json!("synthetic-canary")),
            ("model", json!("different")),
            ("input", json!("extra context")),
        ] {
            let mut request: Value = serde_json::from_slice(&expected).unwrap();
            request[field] = value;
            let changed = frame(CONTRACTOR_INFER, &serde_json::to_vec(&request).unwrap());
            assert!(!contractor_request_matches(&mut changed.as_slice(), &expected).unwrap());
        }
    }

    #[test]
    fn workspace_inventory_filters_worker_only_metadata_and_preserves_review_order()
    -> io::Result<()> {
        let source = |file, revision| -> io::Result<ReviewedNamedSource> {
            Ok(ReviewedNamedSource {
                target: NamedSourceRevision::new(file, revision)?,
                body: "content must not enter inventory".into(),
                checkpoint_origin: None,
                digest: [0; 32],
            })
        };
        let mut checkpoint = source("checkpoint-b75eed20a8ca82ca5990ab80a7336f2b.rs", 1)?;
        checkpoint.checkpoint_origin = Some(91823);
        let reviewed = [source("second.rs", 2)?, checkpoint];
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let mut inventory = WorkspaceInventory {
            source: Some(SourceRevision {
                file: SourceFile::Severity,
                revision: 99,
            }),
            named_sources: vec![
                reviewed[1].target.clone(),
                NamedSourceRevision::new("hidden.rs", 17)?,
                reviewed[0].target.clone(),
            ],
            output: None,
        };
        let expected = json!({"status":"listed","inputs":[
            {"file":"second.rs","revision":2},
            {"file":"checkpoint-b75eed20a8ca82ca5990ab80a7336f2b.rs","revision":1}
        ]});
        assert_eq!(
            recipient_workspace_inventory(&inventory, &reviewed, grant)?,
            expected
        );
        assert!(recipient_workspace_inventory(&inventory, &[], grant).is_err());
        inventory.output = Some(grant);
        let mut expected = expected;
        expected["output"] = json!({"file":"clamp.rs","revision":4});
        assert_eq!(
            recipient_workspace_inventory(&inventory, &reviewed, grant)?,
            expected
        );
        inventory.output = Some(SourceRevision {
            revision: 5,
            ..grant
        });
        assert!(recipient_workspace_inventory(&inventory, &reviewed, grant).is_err());
        inventory.output = None;
        inventory.named_sources[0] = NamedSourceRevision::new(reviewed[1].target.name(), 7)?;
        assert!(recipient_workspace_inventory(&inventory, &reviewed, grant).is_err());

        let response = |arguments| {
            json!({"output":[{
                "type":"function_call","call_id":"list-test","namespace":WORKSPACE_NAMESPACE,"name":"list_workspace",
                "arguments":arguments,
            }]})
        };
        let (_, allowed) =
            normalized_call(&response("{}"), true, false, &reviewed, false, false, None)?;
        assert!(matches!(allowed, Action::ListWorkspace));
        assert!(normalized_call(&response("{}"), true, false, &[], false, false, None).is_err());
        assert!(
            normalized_call(&response("{}"), false, false, &reviewed, false, false, None).is_err()
        );
        assert!(
            normalized_call(
                &response(r#"{"path":"other-cell"}"#),
                true,
                false,
                &reviewed,
                false,
                false,
                None
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn output_lines_are_advertised_and_returned_only_for_reviewed_edits() -> crate::Result<()> {
        use crate::ledger::Scope;
        use area51::agent::OutputExcerpt;

        let directory = tempfile::tempdir()?;
        let state = directory.path().join("state");
        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Output excerpt fixture",
            cell: "Native",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let target = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let endpoint = "https://127.0.0.1:1/v1/responses";
        for (assignment, edit, scratch) in [(1, false, "a51-lines001"), (2, true, "a51-lines002")] {
            let capsule = TaskCapsule::new(assignment, target, "approved synthetic brief")?;
            let assignment_review = [assignment as u8; 32];
            ledger.approve_director_assignment(
                &capsule,
                scope,
                &assignment_review,
                crate::ledger::AssignmentGrants {
                    replace_output: edit,
                    ..Default::default()
                },
            )?;
            let approval =
                SubscriptionApproval::new(&capsule, "fixture", "fixture", endpoint, 3, 42)?
                    .with_managed_review(ManagedInferenceReview {
                        director: [3; 16],
                        assignment_review,
                        package_manifest: [1; 32],
                        policy: crate::conformance::POLICY,
                        replace_output: edit,
                        component_check: None,
                        archive: None,
                        named_sources: vec![],
                        search_named_source: false,
                    });
            let review = approval.review()?;
            assert_eq!(review.contains("Tool workspace.read_output_lines"), edit);
            ledger.approve_inference(&capsule, &approval, review.as_bytes())?;
            let execution = ledger.begin_director_execution(&capsule, scope, 101, scratch, None)?;
            let journal = Ledger::open_for_launch(&state)?.bind_inference(execution, approval)?;
            let route = SubscriptionRoute::new(
                endpoint.to_owned(),
                ureq::Agent::config_builder()
                    .proxy(None)
                    .max_redirects(0)
                    .build(),
            );
            let credential = SubscriptionCredential::new(
                "fixture".into(),
                Zeroizing::new("sentinel".into()),
                u64::MAX,
            );
            let mut provider = ResponsesProvider::subscription(route, journal, credential)?;
            let request = provider.request(ModelInput {
                capsule: &capsule,
                previous_result: None,
            })?;
            let tools = request["tools"][0]["tools"]
                .as_array()
                .expect("native workspace tools");
            let names = tools
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect::<Vec<_>>();
            if !edit {
                assert_eq!(names, ["write_file", "finish"]);
                continue;
            }
            assert_eq!(
                names,
                [
                    "write_file",
                    "finish",
                    "replace_file",
                    "read_output",
                    "patch_output",
                    "read_output_lines"
                ]
            );
            let hash = [12; 32];
            let arguments = json!({"file":"clamp.rs","revision":4,"first_line":2,
                "line_count":2,"base_sha256":crate::package_release::digest_hex(&hash)});
            let response = |arguments: &Value| {
                json!({
                    "output":[{"type":"function_call","call_id":"excerpt-test",
                        "namespace":WORKSPACE_NAMESPACE,"name":"read_output_lines",
                        "arguments":arguments.to_string()}]
                })
            };
            assert!(
                normalized_call(&response(&arguments), true, false, &[], false, false, None)
                    .is_err()
            );
            let (call, action) =
                normalized_call(&response(&arguments), true, false, &[], true, false, None)?;
            assert!(matches!(action, Action::ReadOutputLines(selected, range)
                if selected == target && range.first_line == 2 && range.base_sha256 == Some(hash)));
            let mut invalid = arguments.clone();
            invalid["line_count"] = json!(MAX_OUTPUT_EXCERPT_LINES + 1);
            assert!(matches!(
                normalized_call(&response(&invalid), true, false, &[], true, false, None)?.1,
                Action::DenyTool
            ));

            provider.last_call = Some(call);
            let receipt = |sha256, first_line| {
                ToolResult::OutputLines(
                    target,
                    OutputExcerpt {
                        contents: "second\n".into(),
                        first_line,
                        last_line: 2,
                        total_lines: 3,
                        sha256,
                    },
                )
            };
            let accepted = receipt(hash, 2);
            let form = provider.request(ModelInput {
                capsule: &capsule,
                previous_result: Some(&accepted),
            })?;
            let payload: Value =
                serde_json::from_str(form["input"][2]["output"].as_str().unwrap())?;
            assert_eq!(payload["contents"], "second\n");
            assert_eq!(payload["sha256"], crate::package_release::digest_hex(&hash));
            assert_eq!(payload["last_line"], 2);
            for invalid in [receipt([13; 32], 2), receipt(hash, 1)] {
                assert!(
                    provider
                        .request(ModelInput {
                            capsule: &capsule,
                            previous_result: Some(&invalid)
                        })
                        .is_err()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn output_read_requires_the_reviewed_replacement_surface() -> io::Result<()> {
        let target = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let capsule = TaskCapsule::new(1, target, "approved brief")?;
        let managed = ManagedInferenceReview {
            director: [0; 16],
            assignment_review: [0; 32],
            package_manifest: [0; 32],
            policy: 1,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: Vec::new(),
            search_named_source: false,
        };
        let approval = SubscriptionApproval::new(
            &capsule,
            "synthetic",
            "fixture",
            OPENAI_RESPONSES_ENDPOINT,
            3,
            42,
        )?;
        let without = approval.clone().with_managed_review(managed.clone());
        let with = approval.with_managed_review(ManagedInferenceReview {
            replace_output: true,
            ..managed
        });
        assert!(!without.review()?.contains("workspace.read_output"));
        assert!(!without.review()?.contains("workspace.patch_output"));
        let review = with.review()?;
        assert!(
            review
                .contains("Tool workspace.read_output | clamp.rs@4 | exact verified current bytes")
        );
        assert!(review.contains("Tool workspace.patch_output | clamp.rs@4 | exact base SHA-256"));

        let response = |file| {
            json!({"output":[{
                "type":"function_call","call_id":"read-test","namespace":WORKSPACE_NAMESPACE,"name":"read_output",
                "arguments":json!({"file":file,"revision":4}).to_string(),
            }]})
        };
        assert!(
            normalized_call(&response("clamp.rs"), true, false, &[], false, false, None).is_err()
        );
        assert!(
            normalized_call(&response("clamp.rs"), false, false, &[], true, false, None).is_err()
        );
        let (_, allowed) =
            normalized_call(&response("clamp.rs"), true, false, &[], true, false, None)?;
        assert!(matches!(allowed, Action::ReadOutput(selected) if selected == target));
        let (_, denied) = normalized_call(
            &response("inputs/clamp.rs"),
            true,
            false,
            &[],
            true,
            false,
            None,
        )?;
        assert!(matches!(denied, Action::DenyTool));

        let patch = |file, digest: &str| {
            json!({"output":[{
                "type":"function_call","call_id":"patch-test","namespace":WORKSPACE_NAMESPACE,"name":"patch_output",
                "arguments":json!({"file":file,"revision":4,"base_sha256":digest,"find":"old","replacement":""}).to_string(),
            }]})
        };
        let digest = "12".repeat(32);
        let response = patch("clamp.rs", &digest);
        assert!(normalized_call(&response, true, false, &[], false, false, None).is_err());
        assert!(normalized_call(&response, false, false, &[], true, false, None).is_err());
        let (_, allowed) = normalized_call(&response, true, false, &[], true, false, None)?;
        assert!(
            matches!(allowed, Action::PatchOutput {target: selected, base_digest, find, replacement}
            if selected == target && base_digest == [0x12; 32] && find == "old" && replacement.is_empty())
        );
        for response in [
            patch("inputs/clamp.rs", &digest),
            patch("clamp.rs", "malformed digest"),
        ] {
            let (_, denied) = normalized_call(&response, true, false, &[], true, false, None)?;
            assert!(matches!(denied, Action::DenyTool));
        }
        Ok(())
    }

    #[test]
    fn named_source_search_call_requires_a_reviewed_exact_selector_and_safe_literal()
    -> io::Result<()> {
        let allowed = NamedSourceRevision::new("contract.rs", 7)?;
        let source = ReviewedNamedSource {
            target: allowed.clone(),
            digest: [0; 32],
            body: "Reviewed range contract.".into(),
            checkpoint_origin: None,
        };
        let reviewed = [source];
        let response = |file, revision, literal| {
            json!({
                "output":[{
                    "type":"function_call", "call_id":"search", "namespace":WORKSPACE_NAMESPACE,
                    "name":"search_named_source",
                    "arguments":json!({"file":file,"revision":revision,"literal":literal}).to_string()
                }]
            })
        };
        let valid = response("contract.rs", 7, "range");
        assert!(normalized_call(&valid, true, false, &reviewed, false, false, None).is_err());
        assert!(normalized_call(&valid, false, false, &reviewed, false, true, None).is_err());
        let (_, action) = normalized_call(&valid, true, false, &reviewed, false, true, None)?;
        assert!(
            matches!(action.to_event(), ModelEvent::SearchNamedSource(target, "range") if *target == allowed)
        );
        for denial in [
            response("unreviewed.rs", 7, "range"),
            response("contract.rs", 8, "range"),
            response("contract.rs", 7, "\n"),
            response("contract.rs", 7, &"x".repeat(129)),
        ] {
            let (_, action) = normalized_call(&denial, true, false, &reviewed, false, true, None)?;
            assert!(matches!(action, Action::DenyTool));
        }
        Ok(())
    }

    #[test]
    fn component_call_cannot_select_an_unreviewed_preset_or_source_revision() -> io::Result<()> {
        let grant = SourceRevision {
            file: SourceFile::Invert,
            revision: 54,
        };
        let check = ComponentCheck::RustcTypecheck;
        let response = |arguments: Value| {
            json!({"output":[{
                "type":"function_call","call_id":"check-test","namespace":WORKSPACE_NAMESPACE,
                "name":"check_component","arguments":arguments.to_string(),
            }]})
        };
        let exact = response(json!({"file":"invert.rs","revision":54}));
        assert!(normalized_call(&exact, true, false, &[], false, false, None).is_err());
        assert!(
            normalized_call(
                &exact,
                false,
                false,
                &[],
                false,
                false,
                Some((check, grant))
            )
            .is_err()
        );
        let (_, action) =
            normalized_call(&exact, true, false, &[], false, false, Some((check, grant)))?;
        assert!(matches!(
            action.to_event(),
            ModelEvent::CheckComponent(ComponentCheck::RustcTypecheck, target) if target == grant
        ));
        for result in [
            response(json!({"file":"clamp.rs","revision":54})),
            response(json!({"file":"invert.rs","revision":53})),
        ] {
            let (_, action) = normalized_call(
                &result,
                true,
                false,
                &[],
                false,
                false,
                Some((check, grant)),
            )?;
            assert!(matches!(action, Action::DenyTool));
        }
        let override_case =
            response(json!({"file":"invert.rs","revision":54,"case":"clamp-const-v1"}));
        assert!(
            normalized_call(
                &override_case,
                true,
                false,
                &[],
                false,
                false,
                Some((check, grant))
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn managed_https_source_search_sends_only_a_verified_projection_and_records_its_origin()
    -> crate::Result<()> {
        use crate::{
            ledger::{AssignmentGrants, Scope},
            signin::{self, SubscriptionFixtureMode},
        };

        let directory = tempfile::tempdir()?;
        let state = directory.path().join("state");
        let scope = Scope {
            program: "Search fixture",
            cell: "Clamp",
        };
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let grant = SourceRevision {
            file: SourceFile::Clamp,
            revision: 4,
        };
        let capsule = TaskCapsule::new(1, grant, "Use the reviewed contract")?;
        let target = NamedSourceRevision::new("contract.rs", 7)?;
        let hidden = NamedSourceRevision::new("worker-only.rs", 9)?;
        let source_text = "// Reviewed range contract for synthetic inference.\n";
        ledger.publish_named_source(scope, &target, source_text)?;
        ledger.publish_named_source(scope, &hidden, "// Worker-only canary.\n")?;
        let bundle = ledger.reviewable_source_bundle(scope, &[target.clone(), hidden])?;
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &[1; 32],
            AssignmentGrants {
                source_bundle: &bundle,
                ..Default::default()
            },
        )?;
        let execution =
            ledger.begin_director_execution(&capsule, scope, 100, "a51-search01", None)?;
        ledger.reserve_source_bundle(execution, &bundle)?;
        ledger.acknowledge(execution)?;
        ledger.acknowledge_source_bundle(execution, bundle.len())?;
        let account = "synthetic account";
        let source = crate::poc::CLAMP_SOURCE;
        let (route, approval, server) = signin::synthetic_responses(
            account,
            &capsule,
            source,
            SubscriptionFixtureMode::NamedSource,
            None,
            Some((&bundle[0], &bundle[1])),
            None,
        )?;
        let approval = approval.with_managed_review(ManagedInferenceReview {
            director: [0; 16],
            assignment_review: [1; 32],
            package_manifest: [2; 32],
            policy: 11,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: vec![bundle[0].clone()],
            search_named_source: true,
        });
        ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
        let journal = Ledger::open_for_launch(&state)?.bind_inference(execution, approval)?;
        let credential = SubscriptionCredential::new(
            account.into(),
            Zeroizing::new("synthetic-access".into()),
            jsonwebtoken::get_current_timestamp() + 60,
        );
        let mut provider = ResponsesProvider::subscription(route, journal, credential)?;
        let inventory = |output| {
            ToolResult::Workspace(WorkspaceInventory {
                source: None,
                named_sources: vec![bundle[0].target.clone(), bundle[1].target.clone()],
                output,
            })
        };
        let matches = |lines| {
            ToolResult::NamedSourceMatches(
                target.clone(),
                source_bundle::SourceMatches {
                    lines,
                    truncated: false,
                },
            )
        };
        for (turn, previous_result) in [
            None,
            Some(inventory(None)),
            Some(ToolResult::Denied),
            Some(ToolResult::Denied),
            Some(ToolResult::NamedSource(
                target.clone(),
                source_text.as_bytes().to_vec(),
            )),
            Some(matches(vec![1])),
            Some(ToolResult::Written(source.to_vec())),
            Some(inventory(Some(grant))),
        ]
        .iter()
        .enumerate()
        {
            if turn == 5 {
                assert!(
                    provider
                        .request(ModelInput {
                            capsule: &capsule,
                            previous_result: Some(&matches(vec![2])),
                        })
                        .is_err()
                );
            }
            provider.stream(
                ModelInput {
                    capsule: &capsule,
                    previous_result: previous_result.as_ref(),
                },
                &mut |event| {
                    if let ModelEvent::SearchNamedSource(selected, literal) = event {
                        assert_eq!((turn, selected, literal), (4, &target, "range contract"));
                    }
                    Ok(())
                },
            )?;
        }
        server.join().expect("synthetic HTTPS fixture")?;
        assert_eq!(provider.usage.completed_requests, 8);
        assert_eq!(ledger.inference_usage(execution)?.completed_requests, 8);
        Ok(())
    }

    #[test]
    fn managed_https_component_tools_preserve_clamp_and_bind_typecheck_results() -> crate::Result<()>
    {
        use crate::{
            ledger::{AssignmentGrants, Scope},
            poc::component_fixture_sources,
            signin::{self, SubscriptionFixtureMode},
        };
        use area51::agent::{self, AgentOutcome, BrokerTools, GuestTools};
        use std::{ops::ControlFlow, os::unix::net::UnixStream};

        for (index, (check, mode)) in [
            (
                ComponentCheck::ClampConst,
                SubscriptionFixtureMode::RepairChecked,
            ),
            (
                ComponentCheck::RustcTypecheck,
                SubscriptionFixtureMode::RepairChecked,
            ),
            (
                ComponentCheck::RustcTypecheck,
                SubscriptionFixtureMode::StaleCheck,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let temp = tempfile::tempdir()?;
            let state = temp.path().join("state");
            let mut ledger = Ledger::create_or_open(&state)?;
            let scope = Scope {
                program: "Synthetic",
                cell: "Component",
            };
            ledger.create_program(scope.program)?;
            ledger.create_cell(scope.program, scope.cell)?;
            let grant = SourceRevision {
                file: check.file(),
                revision: if check == ComponentCheck::ClampConst {
                    4
                } else {
                    54
                },
            };
            let capsule = TaskCapsule::new(1, grant, "Approved component brief")?;
            ledger.approve_director_assignment(
                &capsule,
                scope,
                &[1; 32],
                AssignmentGrants {
                    replace_output: true,
                    component_check: Some(check),
                    ..Default::default()
                },
            )?;
            let execution = ledger.begin_director_execution(
                &capsule,
                scope,
                100,
                &format!("a51-check00{index}"),
                None,
            )?;
            ledger.acknowledge(execution)?;
            let (invalid, valid) = component_fixture_sources(check);
            let account = "synthetic account";
            let (route, approval, server) =
                signin::synthetic_responses(account, &capsule, valid, mode, None, None, None)?;
            let mut review = ManagedInferenceReview {
                director: [0; 16],
                assignment_review: [1; 32],
                package_manifest: [2; 32],
                policy: 11,
                replace_output: true,
                component_check: None,
                archive: None,
                named_sources: Vec::new(),
                search_named_source: false,
            };
            let unchecked = approval.clone().with_managed_review(review.clone());
            assert!(!unchecked.review()?.contains("workspace.check_component"));
            review.component_check = Some(check);
            let approval = approval.with_managed_review(review);
            assert!(approval.review()?.contains(&format!(
                "Tool workspace.check_component | {}@{} | {} | pass or fail only\n",
                grant.file.filename(),
                grant.revision,
                check.name()
            )));
            ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
            let journal = Ledger::open_for_launch(&state)?.bind_inference(execution, approval)?;
            let credential = SubscriptionCredential::new(
                account.into(),
                Zeroizing::new("synthetic-access".into()),
                jsonwebtoken::get_current_timestamp() + 60,
            );
            let mut provider = ResponsesProvider::subscription(route, journal, credential)?;
            let (mut broker, mut guest) = UnixStream::pair()?;
            broker.set_read_timeout(Some(Duration::from_secs(2)))?;
            guest.set_read_timeout(Some(Duration::from_secs(2)))?;
            let simulated = std::thread::spawn(move || {
                let launch = if check == ComponentCheck::ClampConst {
                    agent::RUN_AGENT_CHECKED
                } else {
                    agent::RUN_AGENT_TYPECHECK
                };
                assert_eq!(
                    p::read::<3>(&mut guest)?,
                    [agent::RUN_AGENT_EDITABLE, launch, agent::RUN_AGENT],
                );
                agent::run_guest(
                    &mut guest,
                    false,
                    None,
                    &[],
                    GuestTools {
                        replace_output: true,
                        component_check: Some(check),
                        write_source: |_, _: Option<&[u8]>, contents: &[u8]| Ok(contents.to_vec()),
                        read_output: |_| panic!("unexpected read"),
                        source_exists: |_| panic!("unexpected existence query"),
                        check_component: |selected, input: &[u8]| {
                            assert_eq!(selected, check);
                            assert!(input == valid || input == invalid);
                            Ok(input == valid)
                        },
                    },
                )
            });
            let outcome = agent::serve_with_tools(
                &mut broker,
                (&capsule, None),
                &mut provider,
                || ledger.require_active_execution(execution),
                || Ok(()),
                |_| ControlFlow::Continue(()),
                BrokerTools {
                    replace_output: true,
                    component_check: Some(check),
                    commission: |_, _| Ok(false),
                    knowledge: |_: &mut UnixStream, _| Ok(None),
                    archive_proposal: |_| Ok(false),
                    information_request: |_| Ok(false),
                },
            );
            drop(broker);
            let guest_outcome = simulated.join().expect("synthetic guest thread");
            server.join().expect("synthetic Responses fixture thread")?;
            if mode == SubscriptionFixtureMode::StaleCheck {
                assert_eq!(
                    outcome.unwrap_err().to_string(),
                    "current output has no passing component check"
                );
                assert!(guest_outcome.is_err());
                assert_eq!(provider.usage.completed_requests, 4);
            } else {
                assert_eq!(
                    outcome?,
                    AgentOutcome::ComponentChecked(check, valid.to_vec())
                );
                assert_eq!(
                    guest_outcome?,
                    AgentOutcome::ComponentChecked(check, valid.to_vec())
                );
                assert_eq!(provider.usage.completed_requests, 5);
            }
        }
        Ok(())
    }

    #[test]
    fn large_completion_metadata_does_not_expand_legacy_event_limit() {
        let completion = json!({
            "type": "response.completed",
            "response": {"status": "completed", "instructions": "m".repeat(MAX_EVENT_BYTES)},
        });
        let event = format!("data: {completion}\n\n");
        let rejected = read_response(&mut event.as_bytes(), true, &mut |_| {
            panic!("unexpected streamed action")
        })
        .unwrap_err();
        assert_eq!(
            rejected.to_string(),
            "Responses event line exceeded its bound"
        );
    }

    #[test]
    fn malformed_or_bounded_out_streams_never_admit_a_tool_call() {
        let mut emit =
            |_: ModelEvent<'_>| -> io::Result<()> { panic!("unexpected streamed model event") };
        for content in [
            "data: {\"type\":\"response.failed\"}\n\n".to_owned(),
            "data: {\"type\":\"response.completed\"}\n\n".to_owned(),
            format!("data: {}\n\n", "x".repeat(MAX_EVENT_BYTES)),
            "data: {\"type\":\"response.created\"}\n\n".to_owned(),
        ] {
            assert!(read_response(&mut content.as_bytes(), false, &mut emit).is_err());
        }
        let response = json!({"output":[fixture_call(0, b"source"), fixture_call(2, b"source")]});
        assert!(normalized_call(&response, false, false, &[], false, false, None).is_err());
    }

    #[test]
    fn localhost_fixture_cancellation_closes_an_incomplete_stream() -> io::Result<()> {
        use area51::capsule::TaskCapsule;
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )?;
        let (mut provider, server) = qualification_server(&capsule, b"source", true)?;
        let result = provider.stream(
            ModelInput {
                capsule: &capsule,
                previous_result: None,
            },
            &mut |event| {
                assert!(matches!(event, ModelEvent::Text(_)));
                Err(io::ErrorKind::Interrupted.into())
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        server.join().unwrap()?;
        assert_eq!(provider.usage.unconfirmed_requests, 1);
        assert_eq!(provider.usage.completed_requests, 0);
        assert!(ResponsesProvider::localhost("192.0.2.1:8080".parse().unwrap()).is_err());
        Ok(())
    }
}
