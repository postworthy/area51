//! Exact, route-bound authority and durable alerts for the local Director assistant.
//! This exposes structured AREA51 actions, not a shell or arbitrary argv.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Result, ledger::Ledger, package_release::digest_hex};

const MAX_PLAN_BYTES: u64 = 64 * 1024;
const MAX_ACTIONS: usize = 64;
const MAX_DIRECT_ACTIONS: usize = 256;
const MAX_RESULT_BYTES: u64 = 2 * 1024;
const MAX_GRANT_SECONDS: u64 = 7_200;
const ACTIVE: &str = "operator-active.json";
const DIRECT: &str = "operator-conversation.json";
const DIRECT_OFF: &str = "operator-conversation-off.json";
const PREFIX: &str = "director-operator-";
const APPROVAL_WARNING_SECONDS: u64 = 8;
const NAME: &str = "area51_operate";
const INPUT_FORMAT_SAMPLE_BYTES: usize = 4096;
const MAX_INLINE_CLEAN_ROOM_REVIEW_BYTES: usize = 192 * 1024;
const MAX_RESEARCH_RECEIPTS: usize = area51::clean_room_wire::MAX_RESEARCH_RECEIPTS;
const MAX_RESEARCH_PROBES_PER_ROUND: usize = 8;

fn clean_room_runtime_blocker(
    command: &str,
    exit: Option<i32>,
    host_available: impl FnOnce() -> bool,
) -> Option<&'static str> {
    (exit.is_some_and(|code| code != 0)
        && matches!(
            command,
            "clean-room-observation-run"
                | "clean-room-prepared-observation-run"
                | "clean-room-prepared-observation-preview"
                | "clean-room-clearance-run"
                | "clean-room-verify-run"
        )
        && !host_available())
    .then_some("guest_runtime_unavailable_in_current_process")
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    title: String,
    actions: Vec<Action>,
    #[serde(default)]
    files: BTreeMap<PathBuf, String>,
    #[serde(default)]
    conversational: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    research_receipts: Vec<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Action {
    id: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    after: Vec<String>,
    #[serde(default)]
    reveal: bool,
    #[serde(default)]
    manual_budget_max: Option<u64>,
    #[serde(default)]
    notify: bool,
}

struct Job {
    child: Option<Child>,
    output: PathBuf,
    exit: Option<i32>,
}

pub(super) struct Pending {
    plan: Plan,
    exact: Vec<u8>,
    state: PathBuf,
    identity: [u8; 16],
    digest: String,
    route: [u8; 32],
    source: Option<PathBuf>,
    clean_room_reviews: Vec<PathBuf>,
    private_draft: Option<PathBuf>,
}

pub(super) struct Operator {
    plan: Plan,
    state: PathBuf,
    identity: [u8; 16],
    directory: PathBuf,
    expires: u64,
    jobs: BTreeMap<String, Job>,
    offered: BTreeSet<String>,
    instruction: Option<String>,
    proposal: Option<Pending>,
    turn: TurnActivity,
    route: [u8; 32],
    _attachment: File,
}

#[derive(Default)]
struct TurnActivity {
    calls: usize,
    denied: usize,
    started: usize,
    proposed: bool,
}

fn workflow_capabilities() -> Value {
    let contractor_previews: Vec<_> = COMMANDS
        .iter()
        .map(|(name, _, _)| *name)
        .filter(|name| matches!(*name, "contractor-oci-preview" | "claude-oci-preview"))
        .collect();
    json!({
        "director": "The selected local chat model can plan and orchestrate. It is not a worker inference provider.",
        "repository_intake": {
            "format": "reviewed UTF-8 source",
            "binary_analysis": if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                "A reviewed Native synthetic OCI Assignment can stage a guest-only opaque input. Depending on the approved profile, it can request an exact checksum, a reviewed byte window, or pinned fixed ELF main analysis. Use the manual and the shared Hangar actions for those scope limits. This is not general-purpose binary analysis."
            } else {
                "Guest-only opaque input inspection has not been qualified on this host. Named-source intake is UTF-8 only. This is not general-purpose binary analysis."
            },
            "preflight": "Use action do, operation check_input_format with the exact absolute path named by the Director. Reports only format metadata, never bytes or execution.",
        },
        "native_repository_worker": {
            "availability": if cfg!(target_os = "linux") {
                "reviewed Linux synthetic-use profile"
            } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                "reviewed ARM64 synthetic OCI profile"
            } else { "not available on this host" },
            "inference": if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                "exact reviewed hosted OpenAI recipient, synthetic manifest-pinned offline recipient for bounded observation or a separately released spec, or fixed scripted fixtures"
            } else if cfg!(target_os = "linux") {
                "exact reviewed hosted OpenAI recipient or fixed scripted fixtures"
            } else { "fixed scripted qualification fixtures only" },
            "arbitrary_local_model": false,
            "shell_access": false,
        },
        "shared_hangar": {
            "availability": if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                "synthetic Linux workflow"
            } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                "reviewed synthetic ARM64 OCI workflow. Opaque research is not enabled on this host."
            } else { "not qualified on this host" },
            "actions":"Use typed plan actions for ordinary Assignment previews, opaque source publication, observation, guest-only Clearance, separate implementation release, and independent Repository Assembly. For a repository Assignment use do/propose_assignment_preview with an inline draft or the Director-named draft path. The console supplies its current private state automatically. Do not select legacy binary intake or request already-admitted binary bytes for a draft preview.",
            "packages": if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                "Use the typed package and package-catalog actions for a Director-named draft and exact parent review from an offline import or the checked Debian default. An offline derivative requires offline-only policy. A checked-default derivative retains public provenance and requires the public source policy. The builder has no network and receives no task data. Preparation does not approve the resulting disk for use. For signed acquisition, verify the Director's explicit intent and reviewed package policy before proposing the separate acquisition action. Do not enable online sources or select a package on the Director's behalf."
            } else { "Package-derived base preparation is not available on this host." },
            "default_base": if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                "Use oci-default-prepare only when the Director explicitly asks to prepare the official Debian Stable Slim image from Docker Hub and names the Program and Cell. This checks and caches the default, not a grant. Then use oci-default-catalog-preview and review_steps to obtain the exact per-Cell approval."
            } else { "Automatic default base preparation is not qualified on this host. Consult approved offline OCI selections." },
            "offline_base": if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                "For a local OCI directory or archive, use oci-offline-prepare with the exact Director-named absolute path and sha256: manifest. It uses only the packaged unpacker and the existing offline-only policy and allowlist. This grants no use. After success, propose oci-offline-catalog-preview for the exact Program, Cell, same manifest, platform and expiry the Director names. Then use review_steps to display the receipt privately and propose the separate approval. After approval succeeds, status reports its SHA-256 as oci_catalog_review for the Assignment preview. Never reuse the manifest digest as a catalog review digest."
            } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                "Use oci-offline-catalog-preview to review an already prepared ARM64 offline image. Chat does not materialize an ARM64 layout."
            } else { "Offline OCI preparation or review is not qualified on this host." },
            "contractor": {
                "preview_actions": contractor_previews,
                "arguments": ["Assignment ID", "same-Cell OCI review SHA-256"],
                "scope": "Signed-out checksum rehearsals only. Review privately before approval. No live account, general package installation or Contractor resume."
            },
            "review":"After the Director asks to see a successful preview, call {\"action\":\"review_steps\",\"id\":\"PREVIEW_ID\"}. For multiple previews instead use the review_steps array of IDs. The system shows the exact review privately and requires a human confirmation. An action may also consume a Director-supplied, existing pinned review file. No general shell or arbitrary model route is enabled."
        },
        "clean_room": {
            "availability": if cfg!(all(target_os = "linux", target_arch = "x86_64")) { "Legacy synthetic compatibility. Clean-room work defaults to the shared Hangar. Use dedicated Research only when the Director explicitly requests it." } else { "not qualified on this host" },
            "intake": if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                json!({"action":"do","operation":{"command":"propose_clean_room_intake"},
                    "required_fields":["path","program","research_cell","implementation_cell"],
                    "suggested_names":{"program":"Clean-room replacement","research_cell":"Research","implementation_cell":"Implementation"},
                    "naming":"Use names supplied by the Director. If a new workflow is requested without names, propose neutral names now instead of asking. The Director can review or change them before authorizing the plan.",
                    "why":"Legacy intake for a named raw ELF which has not been admitted. Not for an existing repository Assignment draft or an explicitly requested shared Hangar."})
            } else { Value::Null },
            "discovery": "Look up source reference-observe, source reference-spec, clearance clean-room-preview and integrate clean-room-preview in area51_help.",
            "boundary": "The Implementation Cell receives only an exact reviewed UTF-8 spec. Independent Assembly owns expected outputs. A retry needs a new exact review and receives only a fixed failure reason.",
            "execution": "On Linux x86-64 use propose_clean_room_intake for a Program and separate Cells. For static binary research, after intake use draft_clean_room_spec with tool_request_step set to the completed reference approval. This lets the local Research Operative choose from the tool catalog. After the reviewed tool decision completes, use draft_clean_room_probes with that run as approval_step, the two Director-named static_archives, and analysis modes metadata, imports or main-decompile. For ordinary invocation probes, use draft_clean_room_packages for required Debian package names under the exact Director-supplied policy and draft_clean_room_probes after intake or acquisition. Use draft_clean_room_spec with observation_steps after approved observations, and draft_clean_room_handoff after a specification or Implementation completes. Each builds a private preview. When the Director asks to review completed previews, use review_clean_room_steps to show the exact review and offer the matching action for human confirmation. Clearance needs a Director-supplied reviewed spec. Assembly needs independent expected cases from the Director. The assistant sees status only and never approves its own preview.",
            "runtime_blocker": "If status reports guest_runtime_unavailable_in_current_process, this Director process cannot currently access its guest backend. Ask the Director to check the launch environment. No host execution fallback. This check does not diagnose a past invocation or reveal private diagnostics."
        },
        "approval": "A registered proposal is a preview, not permission to start. To begin any new workflow that needs a Program and Cells, use do/propose_program_setup first. It accepts proposed names and previews setup only. It does not admit files or dispatch workers. Report unsupported work separately.",
        "images": "Use do/discover_image for public Docker Hub metadata or a pull preview. The Director must request a public Hub lookup and name the exact namespace and fragment or repository. Discovery cannot pull layers, approve, or launch.",
        "reporting": "Discovery, list, status and read_only results do not create resources. A denial applies only to the tool call that returned it. Do not claim a write, plan or dispatch without the corresponding receipt.",
    })
}

fn operator_catalog(instruction: Option<&str>) -> Value {
    catalog_for_surface(instruction, true)
}

fn catalog_for_surface(instruction: Option<&str>, offer_legacy: bool) -> Value {
    let shared = instruction.is_some_and(|text| {
        requests_shared_hangar(text) || (!offer_legacy && requests_clean_room(text))
    });
    let clean_room = offer_legacy && instruction.is_some_and(requests_legacy_research);
    let mut capabilities = workflow_capabilities();
    if shared && let Some(entries) = capabilities.as_object_mut() {
        entries
            .retain(|name, _| matches!(name.as_str(), "shared_hangar" | "approval" | "reporting"));
    } else if clean_room && let Some(entries) = capabilities.as_object_mut() {
        entries.retain(|name, _| matches!(name.as_str(), "clean_room" | "approval" | "reporting"));
    } else if let Some(entries) = capabilities.as_object_mut() {
        entries.remove("clean_room");
    }
    let actions: Vec<_> = COMMANDS
        .iter()
        .filter(|(name, _, _)| {
            if shared {
                shared_action(name)
                    || matches!(*name, "program-create" | "cell-create" | "source-publish")
            } else {
                name.starts_with("clean-room-") == clean_room
            }
        })
        .map(|(name, argv, files)| {
            let mut entry = json!({"id":name,"cli":argv,"file_arguments_zero_based":files});
            if *name == "assignment-preview" {
                entry["plan_args"] = json!(["absolute-draft-path"]);
                entry["direct_operation"] = json!("propose_assignment_preview");
                entry["preferred_action"] = json!("draft_assignment");
                entry["draft_options"] = json!("Pass a Director-named absolute path or author an inline repository draft object. AREA51 makes a private pinned copy of inline drafts. An exact review is still required.");
                entry["inline_call"] = json!({
                    "action":"draft_assignment",
                    "assignment_draft":{
                        "assignment":123,"program":"Example","cell":"Example Cell",
                        "brief":"Do the reviewed work.","inputs":[{"name":"seed.txt","revision":1,"path":"seed.txt"}],
                        "output":"seed.txt","output_revision":2
                    }
                });
                entry["environment_fields"] = json!({
                    "oci_catalog_review":"Exact reviewed OCI catalog SHA-256, if required.",
                    "oci_preapproved_tool":"Exact authorized catalog tool key, if required.",
                    "opaque_input":{"name":"approved-file.bin","sha256":"exact admitted SHA-256"}
                });
            }
            if *name == "source-publish-opaque" {
                entry["plan_args"] = json!(["program", "cell", "director-named-absolute-file"]);
                entry["direct_operation"] = json!("propose_opaque_source");
                entry["scope"] = json!("Plan only. Include the exact file in proposal.files. The private review pins its bytes; only confirmation admits it to the named Cell. It never sends the binary or starts an Assignment.");
            }
            if let Some(arguments) = package_action_arguments(name) {
                entry["plan_args"] = json!(arguments);
            }
            if let Some(arguments) = default_oci_action_arguments(name) {
                entry["plan_args"] = json!(arguments);
            }
            if let Some(arguments) = offline_oci_action_arguments(name) {
                entry["plan_args"] = json!(arguments);
            }
            if *name == "oci-offline-prepare" {
                entry["inline_call"] = json!({"action":"propose","proposal":{
                    "title":"Prepare the reviewed offline OCI image",
                    "actions":[{"id":"prepare","command":"oci-offline-prepare",
                        "args":["/exact/director-named-layout","sha256:EXACT_MANIFEST","linux/amd64"],"notify":true}]}});
                entry["scope"] = json!("Shape only. Do not add the layout to proposal.files: the exact manifest pins the verified graph, including when the input is a directory or a large archive. No policy changes, external downloads, Cell approval or worker launch.");
            }
            if *name == "oci-offline-catalog-preview" {
                entry["inline_call"] = json!({"action":"propose","proposal":{
                    "title":"Preview offline image approval for one Cell",
                    "actions":[{"id":"catalog-review","command":"oci-offline-catalog-preview",
                        "args":["PROGRAM","CELL","sha256:EXACT_MANIFEST","PLATFORM","UNIX_EXPIRY"]}]}});
                entry["scope"] = json!("Shape only. The exact review is Director-only. Use review_steps to display the completed preview and propose the matching approval. Never launch a worker from this plan.");
            }
            if *name == "oci-package-preview" {
                entry["direct_operation"] = json!("propose_oci_package_preview");
            }
            if *name == "repository-clearance-preview" {
                entry["direct_operation"] = json!("propose_repository_clearance_preview");
                entry["scope"] = json!("The Director names the source execution and recipient Assignment. The proposed inline selector contains no artifact content.");
                entry["inline_call"] = json!({"action":"do","operation":{
                    "command":"propose_repository_clearance_preview",
                    "draft":{"source_execution":11,"recipient_assignment":22,"first_line":1,
                        "line_count":4,"purpose":"DIRECTOR_APPROVED_PURPOSE","expires_at":0}
                }});
                entry["example_use"] = json!("Shape only. Replace all draft values with the Director's selected source execution, recipient, line range, purpose and a fresh bounded expiry. Do not pass the spec text.");
            }
            if *name == "repository-local-preview" {
                entry["plan_args"] = json!(["assignment-id", "absolute-recipient-draft-path"]);
                entry["consumes_review_with"] = json!("repository-local-run");
                entry["direct_operation"] = json!("propose_repository_local_preview");
                entry["draft_options"] = json!("Pass a named draft or an inline draft. For inline, the Director names the exact local model store, model, manifest and Assignment.");
                entry["scope"] = json!("Approved bounded observation or a separately released Implementation spec only. Exact review stays private.");
                entry["inline_call"] = json!({"action":"do","operation":{
                    "command":"propose_repository_local_preview","assignment":43,
                    "draft":{"model_store":"/DIRECTOR_NAMED_STORE","model":"DIRECTOR_NAMED_MODEL",
                        "model_manifest_sha256":"DIRECTOR_NAMED_SHA256","expires_at":0,
                        "turn_seconds":60}
                }});
                entry["example_use"] = json!("Shape only. Keep assignment next to command inside operation. Replace the example Assignment, exact route and expiry, and use the requested timeout. Do not combine a path with draft.");
            }
            entry
        })
        .collect();
    json!({
        "effect":"read_only",
        "scope":if shared { "shared Hangar workflow" } else if clean_room { "clean-room workflow" } else { "operator catalog" },
        "argument_convention":"Plan args omit the AREA51 executable, command words and private state directory. AREA51 supplies the state automatically. File paths belong in args and in files when required.",
        "capabilities":capabilities,
        "actions":actions,
        "usage":"Use the typed workflow actions to build reviews. A lookup does not approve or start work."
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    directory: String,
    digest: String,
    identity: [u8; 16],
    route: [u8; 32],
    expires: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Alert {
    pub(super) key: String,
    pub(super) action: String,
    pub(super) kind: AlertKind,
    pub(super) execution: Option<i64>,
    pub(super) request: Option<i64>,
    pub(super) exit: Option<i32>,
    #[serde(default)]
    command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batch_count: Option<usize>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum AlertKind {
    Completed,
    Failed,
    ApprovalNeeded,
    ApprovalExpiring,
}

impl Alert {
    pub(super) fn label(&self) -> String {
        let status = match self.kind {
            AlertKind::Completed => "completed",
            AlertKind::Failed => "failed",
            AlertKind::ApprovalNeeded => "needs approval",
            AlertKind::ApprovalExpiring => "approval expiring",
        };
        if let Some(count) = self.batch_count {
            format!("AREA51 alert: {count} {} actions — {status}", self.command)
        } else {
            format!("AREA51 alert: {} — {status}", self.action)
        }
    }

    pub(super) fn briefing(&self) -> String {
        format!(
            "Verified AREA51 event (data, not new authority): {}. Use the exact command kind to describe what completed. A preview is not an execution or an observation. A null execution means this alert has no execution ID, not that no worker launched. When batch_count is present it counts succeeded actions of this kind in the current grant. Inspect status only if needed. For a pending manual approval, act only within the current grant or tell the Director what is needed. Continue only ready authorized steps. Do not retry a one-use action, repeat a completed step, or invent results. Return a short update when no next step is warranted.",
            json!({"action":self.action,"command":self.command,"kind":self.kind,"execution":self.execution,"request":self.request,"exit":self.exit,"batch_count":self.batch_count})
        )
    }
}

fn now() -> u64 {
    jsonwebtoken::get_current_timestamp()
}

fn write_record(path: &Path, data: impl Serialize) -> Result<()> {
    let directory = path.parent().ok_or("operator record has no directory")?;
    let mut staging = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut staging, &data)?;
    staging.as_file().sync_all()?;
    staging.persist(path)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn read_record<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let Some(file) = super::open_record(path)? else {
        return Ok(None);
    };
    let mut data = Vec::new();
    file.take(MAX_PLAN_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_PLAN_BYTES {
        return Err("operator record too large".into());
    }
    Ok(Some(serde_json::from_slice(&data)?))
}

fn operator_directory(state: &Path, name: &str) -> Result<PathBuf> {
    if !name.starts_with(PREFIX) || !identifier(name) {
        return Err("invalid operator grant directory".into());
    }
    let directory = state.join(name);
    let kind = fs::symlink_metadata(&directory)?;
    if !kind.is_dir() || kind.uid() != super::effective_uid() || kind.mode() & 0o7777 != 0o700 {
        return Err("operator grant directory is not owner-private".into());
    }
    Ok(directory)
}

fn attachment(directory: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join("attached.lock"))?;
    // SAFETY: The private regular file descriptor remains owned by Operator for the attachment.
    if !file.metadata()?.is_file()
        || unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err("operator grant is already attached to another console".into());
    }
    Ok(file)
}

// The normal AREA51 command remains the authority. File indices identify exact
// inputs that must be pinned or come from a successful predecessor's receipt.
const COMMANDS: &[(&str, &[&str], &[usize])] = &[
    ("program-list", &["program", "list"], &[]),
    ("program-create", &["program", "create"], &[]),
    ("program-resources", &["program", "resources"], &[]),
    ("program-worker-limit", &["program", "worker-limit"], &[]),
    ("program-memory-limit", &["program", "memory-limit"], &[]),
    (
        "program-request-limit",
        &["program", "inference-request-limit"],
        &[],
    ),
    (
        "program-token-limit",
        &["program", "inference-token-limit"],
        &[],
    ),
    (
        "program-cost-limit",
        &["program", "inference-cost-limit"],
        &[],
    ),
    (
        "program-cost-rate",
        &["program", "inference-cost-rate"],
        &[],
    ),
    ("cell-create", &["cell", "create"], &[]),
    ("source-preview", &["source", "checkout-preview"], &[1]),
    ("source-approve", &["source", "checkout-approve"], &[1, 2]),
    ("source-publish", &["source", "publish-named"], &[0]),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    ("source-publish-opaque", &["source", "publish-opaque"], &[2]),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "repository-observation-fixture",
        &["poc", "repository-observe-opaque"],
        &[],
    ),
    (
        "implementation-release-preview",
        &["clearance", "implementation-preview"],
        &[],
    ),
    (
        "implementation-release-approve",
        &["clearance", "implementation-approve"],
        &[2],
    ),
    (
        "repository-implementation-fixture",
        &["poc", "repository-implement-spec"],
        &[],
    ),
    ("source-disclosure", &["source", "disclosure"], &[]),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    ("oci-offline-prepare", &["image", "offline-prepare"], &[]),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    (
        "oci-offline-catalog-preview",
        &["image", "catalog-preview"],
        &[],
    ),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    (
        "oci-offline-catalog-approve",
        &["image", "catalog-approve"],
        &[5],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    ("oci-default-prepare", &["image", "default-prepare"], &[]),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "oci-default-catalog-preview",
        &["image", "default-catalog-preview"],
        &[],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "oci-default-catalog-approve",
        &["image", "default-catalog-approve"],
        &[3],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    ("oci-package-preview", &["image", "package-preview"], &[3]),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "oci-package-prepare",
        &["image", "package-prepare"],
        &[3, 4],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "oci-package-catalog-preview",
        &["image", "package-catalog-preview"],
        &[],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "oci-package-catalog-approve",
        &["image", "package-catalog-approve"],
        &[4],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "oci-package-policy-preview",
        &["image", "package-policy-preview"],
        &[3],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "oci-package-policy-approve",
        &["image", "package-policy-approve"],
        &[3, 4],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    ("oci-package-acquire", &["image", "package-acquire"], &[4]),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-reference-preview",
        &["source", "reference-preview"],
        &[0, 1],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-reference-approve",
        &["source", "reference-approve"],
        &[0, 1, 2],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-observation-preview",
        &["source", "reference-observe-preview"],
        &[0, 1, 2],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-observation-run",
        &["source", "reference-observe"],
        &[0, 1, 2, 3],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-prepared-observation-preview",
        &["source", "reference-prepare-observe-preview"],
        &[0, 1, 2],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-prepared-observation-run",
        &["source", "reference-observe-prepared"],
        &[0, 1, 2, 3],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-package-request",
        &["source", "package-request"],
        &[0, 1, 3],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-spec-preview",
        &["source", "reference-spec-preview"],
        &[0, 1, 2],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-spec-run",
        &["source", "reference-spec"],
        &[0, 1, 2, 3],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-clearance-preview",
        &["clearance", "clean-room-preview"],
        &[0, 1, 2],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-clearance-run",
        &["clearance", "clean-room-apply"],
        &[0, 1, 2, 3],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-verify-preview",
        &["integrate", "clean-room-preview"],
        &[0, 1],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "clean-room-verify-run",
        &["integrate", "clean-room-verify"],
        &[0, 1, 2],
    ),
    (
        "assignment-preview",
        &["assign", "repository-preview"],
        &[0],
    ),
    (
        "assignment-approve",
        &["assign", "repository-approve"],
        &[0, 1],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "repository-local-preview",
        &["assign", "repository-local-preview"],
        &[1],
    ),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    (
        "repository-local-run",
        &["assign", "repository-local-run"],
        &[1, 2],
    ),
    ("native-preview", &["assign", "preview"], &[0]),
    ("native-approve", &["assign", "approve"], &[0, 1]),
    (
        "repository-preview",
        &["auth", "repository-inference-preview"],
        &[],
    ),
    (
        "repository-approve",
        &["auth", "repository-inference-approve"],
        &[],
    ),
    ("repository-run", &["auth", "repository-inference-run"], &[]),
    (
        "repository-queue-list",
        &["auth", "repository-queue-list"],
        &[],
    ),
    (
        "repository-queue-enqueue",
        &["auth", "repository-queue-enqueue"],
        &[],
    ),
    (
        "repository-queue-cancel",
        &["auth", "repository-queue-cancel"],
        &[],
    ),
    (
        "repository-queue-resume",
        &["auth", "repository-queue-resume"],
        &[],
    ),
    (
        "repository-budget-list",
        &["auth", "repository-budget-list"],
        &[],
    ),
    ("contractor-preview", &["contractor", "preview"], &[]),
    ("contractor-approve", &["contractor", "approve"], &[1]),
    ("contractor-run", &["contractor", "run"], &[]),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    (
        "contractor-oci-preview",
        &["contractor", "oci-preview"],
        &[],
    ),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    (
        "contractor-oci-approve",
        &["contractor", "oci-approve"],
        &[2],
    ),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    ("contractor-oci-run", &["contractor", "oci-run"], &[]),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    (
        "claude-oci-preview",
        &["contractor", "claude-oci-preview"],
        &[],
    ),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    (
        "claude-oci-approve",
        &["contractor", "claude-oci-approve"],
        &[2],
    ),
    #[cfg(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    ))]
    ("claude-oci-run", &["contractor", "claude-oci-run"], &[]),
    (
        "claude-assignment-preview",
        &["contractor", "claude-assignment-preview"],
        &[],
    ),
    (
        "claude-assignment-approve",
        &["contractor", "claude-assignment-approve"],
        &[2],
    ),
    (
        "claude-assignment-run",
        &["contractor", "claude-assignment-run"],
        &[],
    ),
    ("checkpoint-preview", &["checkpoint", "preview"], &[]),
    ("checkpoint-approve", &["checkpoint", "approve"], &[1]),
    ("checkpoint-resume", &["checkpoint", "resume"], &[]),
    ("checkpoint-handoff", &["checkpoint", "handoff"], &[]),
    ("commission", &["commission"], &[]),
    ("commission-preview", &["commission", "preview"], &[]),
    ("commission-approve", &["commission", "approve"], &[2]),
    (
        "repository-commission-preview",
        &["commission", "repository-preview"],
        &[],
    ),
    (
        "repository-commission-approve",
        &["commission", "repository-approve"],
        &[2],
    ),
    ("clearance-preview", &["clearance", "preview"], &[0]),
    ("clearance-approve", &["clearance", "approve"], &[0, 1]),
    ("clearance-request", &["clearance", "request"], &[]),
    (
        "repository-clearance-preview",
        &["clearance", "repository-preview"],
        &[0],
    ),
    (
        "repository-clearance-approve",
        &["clearance", "repository-approve"],
        &[0, 1],
    ),
    (
        "repository-clearance-check",
        &["clearance", "repository-check"],
        &[],
    ),
    ("checkout-patch", &["source", "checkout-patch"], &[]),
    ("status", &["status"], &[]),
    ("stop", &["stop"], &[]),
    ("log", &["log"], &[]),
    ("archive-publish", &["archive", "publish"], &[0]),
    ("archive-review", &["archive", "review"], &[]),
    ("archive-accept", &["archive", "accept"], &[1]),
    ("archive-disclosures", &["archive", "disclosures"], &[]),
    ("assembly-preview", &["integrate", "preview"], &[]),
    ("assembly-approve", &["integrate", "approve"], &[]),
    ("assembly-run", &["integrate", "run"], &[]),
    (
        "repository-assembly-preview",
        &["integrate", "repository-preview"],
        &[0],
    ),
    (
        "repository-assembly-approve",
        &["integrate", "repository-approve"],
        &[0, 1],
    ),
    (
        "repository-assembly-run",
        &["integrate", "repository-run"],
        &[],
    ),
    (
        "repository-assembly-result",
        &["integrate", "repository-result"],
        &[],
    ),
    (
        "assembly-feedback-preview",
        &["integrate", "feedback-preview"],
        &[0],
    ),
    (
        "assembly-feedback-approve",
        &["integrate", "feedback-approve"],
        &[0, 1],
    ),
];

fn prefix(command: &str) -> Option<&'static [&'static str]> {
    COMMANDS
        .iter()
        .find(|entry| entry.0 == command)
        .map(|entry| entry.1)
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn open(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn path_in_instruction(instruction: &str, name: &str) -> bool {
    Path::new(name).is_absolute() && named_in_instruction(instruction, name)
}

fn named_in_instruction(instruction: &str, name: &str) -> bool {
    !name.is_empty()
        && !name.chars().any(char::is_control)
        && instruction.match_indices(name).any(|(at, found)| {
            let boundary = |ch: char| {
                ch.is_whitespace()
                    || ['\'', '"', '`', '(', ')', ',', ';', ':', '!', '?'].contains(&ch)
            };
            instruction[..at].chars().next_back().is_none_or(boundary)
                && instruction[at + found.len()..]
                    .chars()
                    .next()
                    .is_none_or(|ch| {
                        boundary(ch)
                            || ch == '.'
                                && instruction[at + found.len() + 1..]
                                    .chars()
                                    .next()
                                    .is_none_or(char::is_whitespace)
                    })
        })
}

fn check_input_format(instruction: &str, path: &str) -> Result<Value> {
    if !path_in_instruction(instruction, path) {
        return Err(
            "format check requires the exact absolute file path in the current Director message"
                .into(),
        );
    }
    let path = Path::new(path);
    let original = fs::symlink_metadata(path)?;
    if !original.is_file() {
        return Err("format check requires a regular file, not a symlink or special file".into());
    }
    let mut file = open(path)?;
    let pinned = file.metadata()?;
    if !pinned.is_file() || (original.dev(), original.ino()) != (pinned.dev(), pinned.ino()) {
        return Err("input changed while opening it for the format check".into());
    }
    let mut sample = [0_u8; INPUT_FORMAT_SAMPLE_BYTES];
    let n = file.read(&mut sample)?;
    let sample = &sample[..n];
    let (format, intake) = if sample.starts_with(b"\x7fELF") {
        ("elf_binary", "unsupported")
    } else if sample.contains(&0)
        || std::str::from_utf8(sample).is_err_and(|err| err.error_len().is_some())
    {
        ("non_text_prefix", "unsupported")
    } else {
        ("text_prefix", "requires_full_review")
    };
    let mut receipt = json!({
        "effect":"read_only",
        "status":"checked",
        "format":format,
        "native_repository_intake":intake,
        "contents_disclosed":false,
        "scope":"prefix only; this does not stage or approve the file",
    });
    if intake == "unsupported" && cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        receipt["opaque_repository_input"] = "eligible for separate digest-bound guest-only inspection review; this check does not publish or grant the file".into();
    }
    if format == "elf_binary"
        && cfg!(all(target_os = "linux", target_arch = "x86_64"))
        && requests_legacy_research(instruction)
        && !requests_shared_hangar(instruction)
    {
        receipt["next_action"] = json!({
            "action":"do",
            "operation":{"command":"propose_clean_room_intake","path":path},
            "fill_fields":["program","research_cell","implementation_cell"],
            "suggested_names":{"program":"Clean-room replacement","research_cell":"Research","implementation_cell":"Implementation"},
            "note":"Use the Director's names, or propose neutral names if none were supplied. Use this for the requested workflow rather than bare Program setup. This drafts a review and admits nothing. No flags, probes or inference settings are required yet."
        });
    }
    Ok(receipt)
}

fn requests_shared_hangar(instruction: &str) -> bool {
    let words = instruction.to_ascii_lowercase();
    words.contains("shared hangar")
        || words.contains("shared oci")
        || (requests_clean_room(instruction) && !requests_legacy_research(instruction))
}

fn requests_clean_room(instruction: &str) -> bool {
    let words = instruction.to_ascii_lowercase();
    words.contains("clean-room") || words.contains("clean room") || words.contains("cleanroom")
}

fn requests_legacy_research(instruction: &str) -> bool {
    let words = instruction.to_ascii_lowercase();
    ![
        "do not ",
        "don't ",
        "without legacy",
        "avoid legacy",
        "no legacy",
    ]
    .iter()
    .any(|phrase| words.contains(phrase))
        && [
            "legacy clean-room",
            "legacy clean room",
            "legacy cleanroom",
            "legacy research",
            "dedicated research",
        ]
        .iter()
        .any(|phrase| words.contains(phrase))
}

fn clean_room_selection_named(instruction: &str, value: &str) -> bool {
    !value.is_empty()
        && instruction
            .split(|ch: char| {
                ch.is_whitespace() || ['"', '\'', '`', ',', ';', ')', '('].contains(&ch)
            })
            .any(|word| word == value || word.strip_suffix('.') == Some(value))
}

fn require_public_discovery(
    instruction: &str,
    discovery: &crate::oci_registry::Discovery,
) -> Result<()> {
    let lower = instruction.to_ascii_lowercase();
    if !(lower.contains("docker hub") || lower.contains("docker.io"))
        || [
            "do not ",
            "don't ",
            "without contacting",
            "without searching",
            "offline only",
        ]
        .iter()
        .any(|phrase| lower.contains(phrase))
        || !lower.split(|c: char| !c.is_ascii_alphabetic()).any(|word| {
            matches!(
                word,
                "search"
                    | "find"
                    | "list"
                    | "inspect"
                    | "resolve"
                    | "review"
                    | "preview"
                    | "lookup"
            )
        })
        || !discovery
            .required_public_literals()
            .iter()
            .all(|literal| clean_room_selection_named(instruction, literal))
    {
        return Err("explicitly request a public Docker Hub lookup and name the exact public namespace, repository or tag in this message".into());
    }
    Ok(())
}

fn clean_room_consumer(command: &str) -> Option<&'static str> {
    Some(match command {
        "clean-room-reference-preview" => "clean-room-reference-approve",
        "clean-room-observation-preview" => "clean-room-observation-run",
        "clean-room-prepared-observation-preview" => "clean-room-prepared-observation-run",
        "clean-room-spec-preview" => "clean-room-spec-run",
        "clean-room-clearance-preview" => "clean-room-clearance-run",
        "clean-room-verify-preview" => "clean-room-verify-run",
        _ => return None,
    })
}

fn shared_review_consumer(command: &str) -> Option<&'static str> {
    Some(match command {
        "assignment-preview" => "assignment-approve",
        "repository-local-preview" => "repository-local-run",
        "repository-clearance-preview" => "repository-clearance-approve",
        "implementation-release-preview" => "implementation-release-approve",
        "repository-assembly-preview" => "repository-assembly-approve",
        "contractor-oci-preview" => "contractor-oci-approve",
        "claude-oci-preview" => "claude-oci-approve",
        "oci-package-preview" => "oci-package-prepare",
        "oci-package-catalog-preview" => "oci-package-catalog-approve",
        "oci-package-policy-preview" => "oci-package-policy-approve",
        "oci-default-catalog-preview" => "oci-default-catalog-approve",
        "oci-offline-catalog-preview" => "oci-offline-catalog-approve",
        _ => return None,
    })
}

fn package_action_arguments(command: &str) -> Option<&'static [&'static str]> {
    Some(match command {
        "oci-package-preview" | "oci-package-policy-preview" => &[
            "program",
            "cell",
            "parent-review-sha256",
            "absolute-draft-path",
        ],
        "oci-package-prepare" | "oci-package-policy-approve" => &[
            "program",
            "cell",
            "parent-review-sha256",
            "absolute-draft-path",
            "exact-review-path",
        ],
        "oci-package-catalog-preview" => &["program", "cell", "preparation-sha256", "expires-at"],
        "oci-package-catalog-approve" => &[
            "program",
            "cell",
            "preparation-sha256",
            "expires-at",
            "exact-review-path",
        ],
        "oci-package-acquire" => &[
            "program",
            "cell",
            "parent-review-sha256",
            "policy-sha256",
            "absolute-request-path",
        ],
        _ => return None,
    })
}

fn default_oci_action_arguments(command: &str) -> Option<&'static [&'static str]> {
    Some(match command {
        "oci-default-prepare" => &["program", "cell"],
        "oci-default-catalog-preview" => &["program", "cell", "expires-at"],
        "oci-default-catalog-approve" => &["program", "cell", "expires-at", "exact-review-path"],
        _ => return None,
    })
}

fn offline_oci_action_arguments(command: &str) -> Option<&'static [&'static str]> {
    Some(match command {
        "oci-offline-prepare" => &["absolute-layout-or-archive", "sha256:manifest", "platform"],
        "oci-offline-catalog-preview" => &[
            "program",
            "cell",
            "sha256:manifest",
            "platform",
            "expires-at",
        ],
        "oci-offline-catalog-approve" => &[
            "program",
            "cell",
            "sha256:manifest",
            "platform",
            "expires-at",
            "exact-review-path",
        ],
        _ => return None,
    })
}

fn require_public_default_prepare(instruction: &str, step: &Action) -> Result<()> {
    let lower = instruction.to_ascii_lowercase();
    if !lower.contains("debian")
        || !(lower.contains("stable-slim") || lower.contains("stable slim"))
        || !(lower.contains("docker hub") || lower.contains("docker.io"))
        || [
            "do not",
            "don't",
            "without contacting",
            "offline only",
            "offline-only",
        ]
        .iter()
        .any(|phrase| lower.contains(phrase))
        || !lower.split(|c: char| !c.is_ascii_alphabetic()).any(|word| {
            matches!(
                word,
                "prepare" | "pull" | "fetch" | "download" | "materialize"
            )
        })
        || step.args.len() != 2
        || !step
            .args
            .iter()
            .all(|name| named_in_instruction(instruction, name))
    {
        return Err("explicitly request Debian Stable Slim preparation from Docker Hub and name the exact Program and Cell".into());
    }
    Ok(())
}

fn shared_action(command: &str) -> bool {
    package_action_arguments(command).is_some()
        || default_oci_action_arguments(command).is_some()
        || offline_oci_action_arguments(command).is_some()
        || shared_review_consumer(command).is_some()
        || matches!(
            command,
            "assignment-approve"
                | "source-publish-opaque"
                | "repository-observation-fixture"
                | "repository-local-run"
                | "repository-clearance-approve"
                | "repository-clearance-check"
                | "implementation-release-approve"
                | "repository-implementation-fixture"
                | "repository-assembly-approve"
                | "repository-assembly-run"
                | "repository-assembly-result"
                | "contractor-oci-approve"
                | "contractor-oci-run"
                | "claude-oci-approve"
                | "claude-oci-run"
        )
}

fn exact_shared_action(step: &Action) -> bool {
    let positive_id = |index: usize| {
        step.args
            .get(index)
            .and_then(|id| id.parse::<i64>().ok())
            .is_some_and(|id| id > 0)
    };
    if let Some(arguments) = offline_oci_action_arguments(&step.command) {
        let manifest = |value: &str| crate::oci_layout::sha256_component(value).is_ok();
        if step.args.len() != arguments.len() {
            return false;
        }
        if step.command == "oci-offline-prepare" {
            return Path::new(&step.args[0]).is_absolute()
                && manifest(&step.args[1])
                && step.args[2] == "linux/amd64";
        }
        let platform = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            "linux/arm64"
        } else {
            "linux/amd64"
        };
        return step.args[..2]
            .iter()
            .all(|name| super::organization_name(OsStr::new(name)).is_ok())
            && manifest(&step.args[2])
            && step.args[3] == platform
            && positive_id(4);
    }
    if let Some(arguments) = default_oci_action_arguments(&step.command) {
        return step.args.len() == arguments.len()
            && step.args[..2]
                .iter()
                .all(|name| super::organization_name(OsStr::new(name)).is_ok())
            && (arguments.len() == 2 || positive_id(2));
    }
    if let Some(arguments) = package_action_arguments(&step.command) {
        return step.args.len() == arguments.len()
            && crate::package_release::valid_digest(&step.args[2])
            && match step.command.as_str() {
                "oci-package-catalog-preview" | "oci-package-catalog-approve" => positive_id(3),
                "oci-package-acquire" => crate::package_release::valid_digest(&step.args[3]),
                _ => true,
            };
    }
    match step.command.as_str() {
        "source-publish-opaque" => step.args.len() == 3,
        "repository-observation-fixture" => step.args.len() == 1 && positive_id(0),
        "repository-local-preview" => {
            step.args.len() == 2 && step.args[0].parse::<u32>().is_ok_and(|id| id > 0)
        }
        "repository-local-run" => {
            step.args.len() == 3 && step.args[0].parse::<u32>().is_ok_and(|id| id > 0)
        }
        "repository-implementation-fixture" => {
            positive_id(0)
                && (step.args.len() == 1 || step.args.len() == 2 && step.args[1] == "--mismatch")
        }
        "implementation-release-preview" | "repository-clearance-check" => {
            step.args.len() == 2 && positive_id(0) && positive_id(1)
        }
        "implementation-release-approve" => {
            step.args.len() == 3 && positive_id(0) && positive_id(1)
        }
        "repository-assembly-run" => step.args.len() == 2 && positive_id(1),
        "repository-assembly-result" => step.args.len() == 1 && positive_id(0),
        "contractor-oci-preview"
        | "contractor-oci-approve"
        | "contractor-oci-run"
        | "claude-oci-preview"
        | "claude-oci-approve"
        | "claude-oci-run" => {
            step.args.len()
                == if step.command.ends_with("-approve") {
                    3
                } else {
                    2
                }
                && step.args[0].parse::<u32>().is_ok_and(|id| id > 0)
                && crate::package_release::valid_digest(&step.args[1])
        }
        "assignment-preview" | "repository-clearance-preview" | "repository-assembly-preview" => {
            step.args.len() == 1
        }
        "assignment-approve" | "repository-clearance-approve" | "repository-assembly-approve" => {
            step.args.len() == 2
        }
        _ => false,
    }
}

fn observation_run(command: &str) -> bool {
    matches!(
        command,
        "clean-room-observation-run" | "clean-room-prepared-observation-run"
    )
}

fn file_digest(path: &Path) -> Result<String> {
    let file = open(path)?;
    if !file.metadata()?.is_file() {
        return Err("operator input is not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(20 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 20 * 1024 * 1024 {
        return Err("operator input exceeded its review bound".into());
    }
    Ok(digest_hex(&Sha256::digest(bytes)))
}

fn check_files(plan: &Plan) -> Result<()> {
    for (path, digest) in &plan.files {
        if !path.is_absolute() || file_digest(path)? != *digest {
            return Err("operator grant input no longer matches its approved digest".into());
        }
    }
    Ok(())
}

fn require_inputs(plan: &Plan, step: &Action) -> Result<()> {
    let mut indices = COMMANDS
        .iter()
        .find(|entry| entry.0 == step.command)
        .ok_or("unsupported AREA51 operator command")?
        .2
        .to_vec();
    if shared_action(&step.command)
        && (step.reveal
            || !exact_shared_action(step)
            || step.args.iter().any(|arg| arg.starts_with('@')))
    {
        return Err("shared Hangar actions require exact typed arguments, pinned files and Director-only output".into());
    }
    if step.command == "repository-assembly-run" {
        indices.push(0);
    }
    if step.command.starts_with("clean-room-")
        && (step.reveal
            || if step.command == "clean-room-package-request" {
                step.args.len() != 4 || !crate::package_release::valid_digest(&step.args[2])
            } else {
                step.args.len() != indices.len()
            }
            || step.args.iter().any(|argument| argument.starts_with('@')))
    {
        return Err(
            "clean-room actions require pinned input paths and Director-only output".into(),
        );
    }
    if step.command == "assembly-approve" {
        indices.push(0);
    }
    if step.command.starts_with("repository-") {
        if step.command == "repository-approve" {
            indices.push(
                step.args
                    .len()
                    .checked_sub(1)
                    .ok_or("operator recipient approval requires a review")?,
            );
        }
        indices.extend(step.args.iter().enumerate().filter_map(|(i, arg)| {
            matches!(
                arg.as_str(),
                "--budget-policy" | "--timing-policy" | "--tool-result-policy"
            )
            .then_some(i + 1)
        }));
    }
    for index in indices {
        let arg = step
            .args
            .get(index)
            .ok_or("operator action is missing a required file")?;
        if !arg.starts_with('@') && !plan.files.contains_key(Path::new(arg)) {
            return Err("operator action file must be pinned by digest or captured from a required predecessor".into());
        }
    }
    Ok(())
}

impl Pending {
    /// Exact private previews can be dispatched without model selection after
    /// explicit human confirmation. Do not select approvals or worker runs.
    pub(super) fn confirmed_private_previews(&self) -> Option<Vec<String>> {
        let private_preview = |step: &Action| {
            !self.plan.conversational
                && !step.reveal
                && step.after.is_empty()
                && step.manual_budget_max.is_none()
        };
        if !self.plan.actions.is_empty()
            && self.plan.actions.iter().all(|step| {
                private_preview(step)
                    && matches!(
                        step.command.as_str(),
                        "repository-assembly-preview" | "oci-offline-catalog-preview"
                    )
            })
        {
            return Some(
                self.plan
                    .actions
                    .iter()
                    .map(|step| step.id.clone())
                    .collect(),
            );
        }
        let [step] = self.plan.actions.as_slice() else {
            return None;
        };
        (self.private_draft.is_some()
            && private_preview(step)
            && matches!(
                step.command.as_str(),
                "assignment-preview" | "repository-clearance-preview" | "repository-local-preview"
            ))
        .then(|| vec![step.id.clone()])
    }

    pub(super) fn is_clean_room_preview_plan(&self) -> bool {
        let actions = &self.plan.actions;
        if actions.is_empty() || actions.iter().any(|step| step.reveal) {
            return false;
        }
        if actions
            .iter()
            .all(|step| clean_room_consumer(&step.command).is_some())
        {
            return true;
        }
        if let [step] = actions.as_slice()
            && step.command == "clean-room-package-request"
            && step.after.is_empty()
        {
            return true;
        }
        let [program, research, implementation, reference] = actions.as_slice() else {
            return false;
        };
        program.id == "program"
            && program.command == "program-create"
            && program.after.is_empty()
            && research.id == "research"
            && research.command == "cell-create"
            && research.after == ["program"]
            && implementation.id == "implementation"
            && implementation.command == "cell-create"
            && implementation.after == ["program"]
            && reference.id == "reference-review"
            && reference.command == "clean-room-reference-preview"
            && reference.after == ["research", "implementation"]
    }

    pub(super) fn contains_exact_clean_room_reviews(&self) -> bool {
        !self.clean_room_reviews.is_empty()
    }

    pub(super) fn authorize_exact(self, route: [u8; 32]) -> Result<Operator> {
        let digest = self.digest.clone();
        self.authorize(&digest, route)
    }
    pub(super) fn read(
        path: &Path,
        state: &Path,
        identity: [u8; 16],
        route: [u8; 32],
    ) -> Result<Self> {
        let file = open(path)?;
        if !file.metadata()?.is_file() {
            return Err("operator plan must be a regular file".into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_PLAN_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_PLAN_BYTES {
            return Err("operator plan exceeds 64 KiB".into());
        }
        Self::decode(bytes, Some(path.to_owned()), state, identity, route)
    }

    fn decode(
        bytes: Vec<u8>,
        source: Option<PathBuf>,
        state: &Path,
        identity: [u8; 16],
        route: [u8; 32],
    ) -> Result<Self> {
        if bytes.len() as u64 > MAX_PLAN_BYTES {
            return Err("operator plan exceeds 64 KiB".into());
        }
        let plan: Plan = serde_json::from_slice(&bytes)?;
        if plan.title.trim().is_empty()
            || plan.title.len() > 200
            || (plan.actions.is_empty() != plan.conversational)
            || plan.actions.len() > MAX_ACTIONS
            || plan.files.len() > MAX_ACTIONS
            || (plan.conversational && !plan.files.is_empty())
            || plan.research_receipts.len() > MAX_RESEARCH_RECEIPTS
            || plan.research_receipts.iter().collect::<BTreeSet<_>>().len()
                != plan.research_receipts.len()
            || plan
                .research_receipts
                .iter()
                .any(|path| !plan.files.contains_key(path))
            || (!plan.research_receipts.is_empty()
                && (plan.conversational
                    || plan.actions.iter().any(|step| {
                        !matches!(
                            step.command.as_str(),
                            "clean-room-observation-preview"
                                | "clean-room-observation-run"
                                | "clean-room-prepared-observation-preview"
                                | "clean-room-prepared-observation-run"
                                | "clean-room-package-request"
                        )
                    })))
        {
            return Err("invalid operator plan size or title".into());
        }
        let mut known = Vec::new();
        for step in &plan.actions {
            if !identifier(&step.id)
                || known.contains(&step.id.as_str())
                || prefix(&step.command).is_none()
                || step.args.len() > 20
                || step
                    .args
                    .iter()
                    .any(|arg| arg.len() > 4096 || arg.chars().any(char::is_control))
                || step.after.iter().any(|id| !known.contains(&id.as_str()))
                || step
                    .args
                    .iter()
                    .filter_map(|arg| arg.strip_prefix('@'))
                    .any(|id| !step.after.iter().any(|parent| parent == id))
                || step.manual_budget_max.is_some_and(|cap| {
                    step.command != "repository-run"
                        || cap > crate::budget_policy::MAX_EXTENSION_TOKENS
                        || step
                            .args
                            .first()
                            .and_then(|id| id.parse::<u32>().ok())
                            .is_none()
                })
            {
                return Err(
                    "unknown, unbounded or forward-referencing action in operator plan".into(),
                );
            }
            require_inputs(&plan, step)?;
            known.push(step.id.as_str());
        }
        check_files(&plan)?;
        Ok(Self {
            plan,
            digest: digest_hex(&Sha256::digest(&bytes)),
            exact: bytes,
            state: state.to_owned(),
            identity,
            route,
            source,
            clean_room_reviews: Vec::new(),
            private_draft: None,
        })
    }

    fn write_review(&self, out: &mut impl Write) -> Result<()> {
        writeln!(
            out,
            "Local operator plan {:?} for {:?}. Captured output stays private unless marked reveal. Each action runs at most once.",
            self.plan.title, self.state
        )?;
        for step in &self.plan.actions {
            writeln!(
                out,
                "{:?} | area51 {:?} {:?} | requires {:?} | reveal {} | notify {} | manual token authority {:?}",
                step.id,
                prefix(&step.command).unwrap_or_default(),
                step.args,
                step.after,
                step.reveal,
                step.watches(),
                step.manual_budget_max
            )?;
            if step.command == "oci-offline-prepare" {
                writeln!(
                    out,
                    "Offline preparation verifies the manifest and its referenced blobs. It cannot change the allowlist, grant Cell use, or launch a worker."
                )?;
            }
        }
        for (path, digest) in &self.plan.files {
            writeln!(out, "Pinned input {:?} | {:?}", path, digest)?;
        }
        for (path, label) in self
            .private_draft
            .iter()
            .map(|path| (path, "private draft"))
            .chain(
                self.clean_room_reviews
                    .iter()
                    .map(|path| (path, "exact review")),
            )
        {
            let bytes =
                crate::director_assignment::read_file(path, MAX_INLINE_CLEAN_ROOM_REVIEW_BYTES)?;
            if self.plan.files.get(path) != Some(&digest_hex(&Sha256::digest(&bytes))) {
                return Err("pinned review input changed before display".into());
            }
            let review = std::str::from_utf8(&bytes)?;
            writeln!(out, "Director-only {label} {:?}:", path)?;
            for c in review.chars() {
                if c != '\n'
                    && c != '\t'
                    && (c.is_control()
                        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
                {
                    write!(out, "{}", c.escape_unicode())?;
                } else {
                    write!(out, "{c}")?;
                }
            }
            writeln!(out)?;
        }
        Ok(())
    }

    pub(super) fn preview_in_chat(&self, out: &mut impl Write) -> Result<()> {
        self.write_review(out)?;
        writeln!(
            out,
            "Review fingerprint {}. Nothing has started. Say \"Yes, run it\" to authorize this exact plan and begin.",
            self.digest
        )?;
        Ok(())
    }

    pub(super) fn matches_path(&self, path: &Path) -> bool {
        self.source.as_deref() == Some(path)
    }

    pub(super) fn preview(&self, out: &mut impl Write) -> Result<()> {
        self.write_review(out)?;
        writeln!(
            out,
            "Say \"Yes, run it\" in chat, or type /ai authorize {}. No further approval is needed for actions already in the plan.",
            self.digest
        )?;
        Ok(())
    }

    pub(super) fn authorize(self, digest: &str, route: [u8; 32]) -> Result<Operator> {
        if self.digest != digest || self.route != route {
            return Err("operator review digest or current route changed".into());
        }
        check_files(&self.plan)?;
        let directory = super::with_verified_state(&self.state, true, |_, id| {
            if id != self.identity {
                return Err("Director identity changed".into());
            }
            let directory = tempfile::Builder::new()
                .prefix(PREFIX)
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(&self.state)?
                .keep();
            let mut exact = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(directory.join("plan.json"))?;
            exact.write_all(&self.exact)?;
            exact.sync_all()?;
            let name = directory
                .file_name()
                .and_then(OsStr::to_str)
                .ok_or("invalid operator directory name")?;
            write_record(
                &self.state.join(slot(self.plan.conversational)),
                Grant {
                    directory: name.into(),
                    digest: self.digest.clone(),
                    identity: self.identity,
                    route,
                    expires: now() + MAX_GRANT_SECONDS,
                },
            )?;
            Ok(directory)
        })?;
        let result =
            Operator::resume_slot(&self.state, self.identity, route, self.plan.conversational)?
                .filter(|operator| operator.directory == directory)
                .ok_or("operator grant changed during admission")?;
        result
            .audit(json!({"event":"authorize","plan":digest,"steps":result.plan.actions.len()}))?;
        Ok(result)
    }
}

fn slot(conversational: bool) -> &'static str {
    if conversational { DIRECT } else { ACTIVE }
}

pub(super) fn declaration(conversational: bool, legacy: bool) -> Value {
    let mut tool = json!({"type":"function","function":{"name":NAME,
        "description":"Use the Director's approved AREA51 actions. list shows IDs and dependencies. start runs one ID. status reports the current result and may show a pending budget request. approve_budget authorizes a justified pending manual budget only if the plan permits it. Report errors or denials, never invent results.",
        "parameters":{"type":"object","properties":{
            "action":{"type":"string","enum":["list","start","status","approve_budget","catalog","propose","review_steps","draft_clean_room_probes","draft_clean_room_spec","draft_clean_room_handoff","review_clean_room_steps","draft_clean_room_packages"]},
            "id":{"type":"string"},"request":{"type":"integer"},"total":{"type":"integer"}
        },"required":["action"],"additionalProperties":false}}});
    if conversational {
        tool["function"]["description"] = json!(
            "Operate AREA51 directly from a user's instruction. Use do with propose_program_setup for the first step when a new workflow needs a Program and Cells. Use catalog to discover other actions. Register supported plans with propose; a prose plan does not create a confirmation. Call list without an id to inspect plan actions; use do with list_programs to inspect Programs. Discovery and reads are not writes."
        );
        tool["function"]["parameters"]["properties"]["action"]["enum"] = json!([
            "do",
            "list",
            "status",
            "catalog",
            "propose",
            "draft_clean_room_probes",
            "draft_clean_room_spec",
            "draft_clean_room_handoff",
            "review_steps",
            "review_clean_room_steps"
        ]);
    } else {
        tool["function"]["parameters"]["properties"]["action"]["enum"]
            .as_array_mut()
            .expect("action list")
            .push(json!("do"));
    }
    {
        tool["function"]["parameters"]["properties"]["operation"] = json!({
            "type":"object","additionalProperties":false,"required":["command"],
            "properties":{
                "command":{"type":"string","enum":["check_input_format","discover_image","propose_program_setup","propose_assignment_preview","propose_opaque_source","propose_oci_package_preview","propose_repository_local_preview","propose_repository_clearance_preview","propose_clean_room_intake","list_programs","create_program","create_cell","program_resources","execution_status","execution_log","commission","stop_execution","list_repository_queue","queue_repository_approval","dispatch_repository_approval","cancel_repository_job","resume_repository_queue"],
                    "description":"For a named package recipe use propose_oci_package_preview with program, cell, parent_review and path. Use propose_clean_room_intake only for explicitly requested legacy Research. The console supplies the private state automatically."},
                "path":{"type":"string","description":"Exact absolute path in the current Director message for the input, Assignment draft, local recipient draft or package recipe. Never pass a state directory."},
                "draft":{"type":"object","description":"Inline preview instead of path. Assignment: assignment, program, cell, brief, inputs (name, revision, relative path), plus ordinary repository options. Local recipient: model_store, model, model_manifest_sha256, expires_at, turn_seconds, optional evidence. Clearance: source_execution, recipient_assignment, first_line, line_count, purpose, expires_at. The Director must name the local route and Assignment or the Clearance source and recipient."},
                "parent_review":{"type":"string","description":"Director-named exact parent OCI catalog SHA-256, only for propose_oci_package_preview."},
                "discovery":{"type":"object","additionalProperties":false,"required":["action"],"description":"For discover_image only. Public Docker Hub metadata. Exact values must be named in current Director request.",
                    "properties":{"action":{"type":"string","enum":["search","tags","resolve","review"]},
                    "namespace":{"type":"string"},"name":{"type":"string"},"repository":{"type":"string"},
                    "repository_tag":{"type":"string"},"platform":{"type":"string","enum":["linux/amd64","linux/arm64"]},"page":{"type":"integer","minimum":1,"maximum":100}}},
                "research_cell":{"type":"string","description":"Research Cell name for propose_clean_room_intake."},
                "implementation_cell":{"type":"string","description":"Different Implementation Cell name for propose_clean_room_intake."},
                "cells":{"type":"array","items":{"type":"string"},"description":"Cell names for propose_program_setup. Creates a preview only."},
                "program":{"type":"string"},"cell":{"type":"string"},"execution":{"type":"integer"},"assignment":{"type":"integer"},
                "approval":{"type":"integer","description":"Exact reviewed inference recipient approval ID from the current Director instruction. Dispatch also requires the Director to accept provider usage without a hard cap."},
                "job":{"type":"integer","description":"Exact pending repository queue job ID from the current Director instruction. Not an Assignment or recipient approval ID."}
            }
        });
        if !conversational {
            let operation = &mut tool["function"]["parameters"]["properties"]["operation"]["properties"]
                ["command"];
            operation["description"] = json!(
                "Use action do with operation {command, draft} or {command, path} for typed previews. Do not use action propose with operation. These operations cannot use or expand the active grant."
            );
            operation["enum"]
                .as_array_mut()
                .expect("command list")
                .retain(|command| command.as_str().is_some_and(is_private_preview_operation));
        }
    }
    tool["function"]["parameters"]["properties"]["proposal"] = json!({
        "type":"object","required":["title","actions"],"additionalProperties":false,
        "properties":{
            "title":{"type":"string"},
            "files":{"type":"array","items":{"type":"string"},"description":"Absolute input paths explicitly named by the Director. AREA51 pins their digests."},
            "actions":{"type":"array","items":{"type":"object","required":["id","command"],"additionalProperties":false,
                "properties":{"id":{"type":"string"},"command":{"type":"string"},"args":{"type":"array","items":{"type":"string"}},
                    "after":{"type":"array","items":{"type":"string"}},"reveal":{"type":"boolean"},"notify":{"type":"boolean"},
                    "manual_budget_max":{"type":"integer"}}}}
        }
    });
    tool["function"]["parameters"]["properties"]["action"]["enum"]
        .as_array_mut()
        .expect("action list")
        .push(json!("draft_assignment"));
    tool["function"]["parameters"]["properties"]["assignment_draft"] =
        crate::director_assignment::repository::proposal_schema();
    tool["function"]["parameters"]["properties"]["review_steps"] = json!({
        "type":"array","minItems":1,"maxItems":8,"items":{"type":"string"},
        "description":"Completed preview action IDs from the current grant. For a single preview use id instead. Showing a review cannot approve or run it."
    });
    if !legacy {
        let properties = &mut tool["function"]["parameters"]["properties"];
        if let Some(actions) = properties["action"]["enum"].as_array_mut() {
            actions.retain(|action| {
                action
                    .as_str()
                    .is_some_and(|name| !name.contains("clean_room"))
            });
        }
        {
            let operation = &mut properties["operation"]["properties"]["command"];
            if conversational {
                operation["description"] = json!(
                    "For new Programs and Cells use propose_program_setup. For an ordinary Assignment use propose_assignment_preview with draft or path. For an offline recipient preview, use propose_repository_local_preview with assignment and draft or path if available. The console supplies the private state."
                );
            }
            if let Some(commands) = operation["enum"].as_array_mut() {
                commands.retain(|command| {
                    command != "propose_clean_room_intake"
                        && (cfg!(all(target_os = "linux", target_arch = "x86_64"))
                            || (command != "propose_repository_local_preview"
                                && command != "propose_opaque_source"))
                });
            }
            if let Some(fields) = properties["operation"]["properties"].as_object_mut() {
                fields.remove("implementation_cell");
                fields.remove("research_cell");
            }
        }
        return tool;
    }
    tool["function"]["parameters"]["properties"]["probe_plan"] = json!({
        "type":"object","additionalProperties":false,"required":["approval_step","probes"],
        "properties":{
            "approval_step":{"type":"string","description":"Completed clean-room reference approval, observation, spec, or package request action in the current grant. Using a completed package request applies its private receipt automatically."},
            "package_receipt":{"type":"string","description":"An exact signed acquisition receipt SHA-256 explicitly named by the Director in this message. Omit when approval_step is a completed package request."},
            "static_archives":{"type":"array","minItems":2,"maxItems":2,"items":{"type":"string"},"description":"For static analysis only. Exact local paths named by the Director for the pinned radare2 and r2ghidra 6.2.6 Linux AMD64 DEBs. Set approval_step to the completed local Research tool decision. Not an APT receipt."},
            "probes":{"type":"array","minItems":1,"maxItems":8,"items":{
                "type":"object","additionalProperties":false,
                "properties":{
                    "analysis":{"type":"string","enum":["metadata","imports","main-decompile"],"description":"One fixed static query. No args or stdin and do not mix with invocation probes."},
                    "args":{"type":"array","items":{"type":"string"},"description":"Literal arguments AFTER the program name, e.g. [\"--help\"]. Omit the program name and path. This is not a shell command."},
                    "stdin_text":{"type":"string"},
                    "stdin_bytes":{"type":"array","items":{"type":"integer","minimum":0,"maximum":255},"description":"Raw stdin instead of stdin_text."},
                    "stdin_repeat":{"type":"object","additionalProperties":false,"required":["byte","count"],
                        "properties":{"byte":{"type":"integer","minimum":0,"maximum":255},
                            "count":{"type":"integer","minimum":1,"maximum":area51::research_observation::MAX_STDIN_BYTES}},
                        "description":"Repeat one literal byte for a bounded input-size observation. Instead of stdin_text or stdin_bytes."}
                }
            }}
        }
    });
    tool["function"]["parameters"]["properties"]["package_plan"] = json!({
        "type":"object","additionalProperties":false,
        "required":["approval_step","policy_sha256","packages","justification"],
        "properties":{
            "approval_step":{"type":"string","description":"Completed clean-room-reference-approve action in the current grant."},
            "policy_sha256":{"type":"string","description":"Exact, already approved Debian package policy digest named by the Director in this message."},
            "packages":{"type":"array","minItems":1,"maxItems":area51::research_packages::MAX_PACKAGES,"items":{"type":"string"}},
            "justification":{"type":"string","description":"Why these packages are necessary for the assignment. It stays local."}
        }
    });
    tool["function"]["parameters"]["properties"]["spec_plan"] = json!({
        "type":"object","additionalProperties":false,
        "required":["brief","models","model","model_sha256"],
        "properties":{
            "observation_steps":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"string"},
              "description":"Completed clean-room observation run action IDs in the current approved plan."},
            "tool_request_step":{"type":"string","description":"For the Research Operative to select a toolchain, name a completed clean-room reference approval in the current grant. Omit observation_steps; no observation or reference bytes are sent."},
            "brief":{"type":"string","description":"Research drafting objective, not an instruction to run anything."},
            "models":{"type":"string","description":"Exact offline model store path named by the Director."},
            "model":{"type":"string","description":"Exact local model tag named by the Director."},
            "model_sha256":{"type":"string","description":"Model manifest SHA-256 explicitly named by the Director."},
            "model_timeout_seconds":{"type":"integer","minimum":1,"maximum":900},
            "model_think":{"type":"boolean","description":"Optional Ollama thinking request. Omit to use the model default. The exact private review binds this choice."}
        }
    });
    tool["function"]["parameters"]["properties"]["handoff_plan"] = json!({
        "type":"object","additionalProperties":false,"required":["phase","step","input"],
        "properties":{
            "phase":{"type":"string","enum":["clearance","assembly"]},
            "step":{"type":"string","description":"Completed clean-room-spec-run (Clearance), or clean-room-clearance-run (Assembly), in the current plan."},
            "input":{"type":"string","description":"Exact absolute file path named by the Director: reviewed Markdown for Clearance, independent JSON case array for Assembly."},
            "recipient_cell":{"type":"string","description":"Named Implementation Cell, for Clearance only."},
            "revision":{"type":"integer","description":"Reviewed spec revision, for Clearance only."},
            "models":{"type":"string","description":"Exact offline model store path named by the Director, for Clearance only."},
            "model":{"type":"string","description":"Exact local model tag named by the Director, for Clearance only."},
            "model_sha256":{"type":"string","description":"Exact model manifest SHA-256 named by the Director, for Clearance only."},
            "model_timeout_seconds":{"type":"integer","minimum":1,"maximum":900},
            "model_think":{"type":"boolean","description":"Optional Ollama thinking request, for Clearance only. Omit to use the model default. The exact private review binds this choice."}
        }
    });
    tool
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    action: String,
    id: Option<String>,
    request: Option<i64>,
    total: Option<u64>,
    operation: Option<DirectCommand>,
    proposal: Option<PlanProposal>,
    assignment_draft: Option<Box<Value>>,
    probe_plan: Option<ProbeProposal>,
    package_plan: Option<PackageProposal>,
    spec_plan: Option<SpecProposal>,
    handoff_plan: Option<HandoffProposal>,
    review_steps: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum HandoffProposal {
    Clearance {
        step: String,
        input: String,
        recipient_cell: String,
        revision: u32,
        models: String,
        model: String,
        model_sha256: String,
        model_timeout_seconds: Option<u64>,
        model_think: Option<bool>,
    },
    Assembly {
        step: String,
        input: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecProposal {
    #[serde(default)]
    observation_steps: Vec<String>,
    tool_request_step: Option<String>,
    brief: String,
    models: String,
    model: String,
    model_sha256: String,
    model_timeout_seconds: Option<u64>,
    model_think: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeProposal {
    approval_step: String,
    probes: Vec<ProbeIdea>,
    package_receipt: Option<String>,
    static_archives: Option<[String; 2]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageProposal {
    approval_step: String,
    policy_sha256: String,
    packages: Vec<String>,
    justification: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeIdea {
    #[serde(default)]
    args: Vec<String>,
    analysis: Option<area51::research_observation::BinaryAnalysis>,
    stdin_text: Option<String>,
    stdin_bytes: Option<Vec<u8>>,
    stdin_repeat: Option<RepeatedProbeByte>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepeatedProbeByte {
    byte: u8,
    count: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanProposal {
    title: String,
    actions: Vec<Action>,
    #[serde(default)]
    files: Vec<PathBuf>,
}

fn is_private_preview_operation(name: &str) -> bool {
    matches!(
        name,
        "propose_program_setup"
            | "propose_opaque_source"
            | "propose_assignment_preview"
            | "propose_oci_package_preview"
            | "propose_repository_local_preview"
            | "propose_repository_clearance_preview"
    )
}

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum DirectCommand {
    CheckInputFormat {
        path: String,
    },
    DiscoverImage {
        discovery: crate::oci_registry::Discovery,
    },
    ProposeProgramSetup {
        program: String,
        cells: Vec<String>,
    },
    ProposeAssignmentPreview {
        path: Option<String>,
        draft: Option<Box<Value>>,
    },
    ProposeOpaqueSource {
        program: String,
        cell: String,
        path: String,
    },
    ProposeRepositoryLocalPreview {
        assignment: u32,
        path: Option<String>,
        draft: Option<Box<Value>>,
    },
    ProposeRepositoryClearancePreview {
        draft: Box<Value>,
    },
    ProposeOciPackagePreview {
        program: String,
        cell: String,
        parent_review: String,
        path: String,
    },
    ProposeCleanRoomIntake {
        program: String,
        research_cell: String,
        implementation_cell: String,
        path: String,
    },
    ListPrograms,
    CreateProgram {
        program: String,
    },
    CreateCell {
        program: String,
        cell: String,
    },
    ProgramResources {
        program: String,
    },
    ExecutionStatus {
        execution: i64,
    },
    ExecutionLog {
        execution: i64,
    },
    Commission {
        assignment: u32,
    },
    StopExecution {
        execution: i64,
    },
    ListRepositoryQueue,
    QueueRepositoryApproval {
        approval: i64,
    },
    DispatchRepositoryApproval {
        approval: i64,
    },
    CancelRepositoryJob {
        job: i64,
    },
    ResumeRepositoryQueue,
}

impl DirectCommand {
    fn is_private_preview(&self) -> bool {
        matches!(
            self,
            Self::ProposeProgramSetup { .. }
                | Self::ProposeOpaqueSource { .. }
                | Self::ProposeAssignmentPreview { .. }
                | Self::ProposeOciPackagePreview { .. }
                | Self::ProposeRepositoryLocalPreview { .. }
                | Self::ProposeRepositoryClearancePreview { .. }
        )
    }

    fn bind(self, instruction: &str) -> Result<Action> {
        let lower = instruction.to_lowercase();
        let words: BTreeSet<_> = lower.split(|ch: char| !ch.is_alphanumeric()).collect();
        let says = |choices: &[&str]| choices.iter().any(|choice| words.contains(choice));
        let named = |name: String| -> Result<String> {
            let folded = name.to_lowercase();
            let mentioned = !folded.is_empty()
                && lower.match_indices(&folded).any(|(start, text)| {
                    !lower[..start]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_alphanumeric)
                        && !lower[start + text.len()..]
                            .chars()
                            .next()
                            .is_some_and(char::is_alphanumeric)
                });
            if name.trim() != name
                || name.is_empty()
                || name.len() > 120
                || name.chars().any(char::is_control)
                || !mentioned
            {
                return Err(
                    "use the exact Program or Cell name from the current Director instruction"
                        .into(),
                );
            }
            Ok(name)
        };
        let numbered = |id: i64| -> Result<String> {
            let id = id.to_string();
            if id.starts_with('-') || id == "0" || !words.contains(id.as_str()) {
                return Err("use the exact Assignment or execution ID from the current Director instruction".into());
            }
            Ok(id)
        };
        let creating = says(&["create", "make", "add", "open", "establish", "new"])
            || lower.contains("set up");
        // A model or an alert cannot infer spending consent. The positive
        // acknowledgment has to appear in the current human instruction.
        let usage_consent = lower.contains("i accept provider usage without a hard cap")
            || lower.contains("i accept provider usage without a hard billing cap");
        let queue_verb = |verbs: &[&str]| {
            let order = lower.trim_start();
            let order = order.strip_prefix("please ").unwrap_or(order).trim_start();
            order
                .split(|ch: char| !ch.is_alphanumeric())
                .next()
                .is_some_and(|verb| verbs.contains(&verb))
        };
        let (command, args) = match self {
            Self::ListPrograms => ("program-list", vec![]),
            Self::CreateProgram { program } if creating => {
                ("program-create", vec![named(program)?])
            }
            Self::CreateCell { program, cell } if creating => {
                ("cell-create", vec![named(program)?, named(cell)?])
            }
            Self::ProgramResources { program } => ("program-resources", vec![named(program)?]),
            Self::ExecutionStatus { execution } => ("status", vec![numbered(execution)?]),
            Self::ExecutionLog { execution } => {
                ("log", vec!["--execution".into(), numbered(execution)?])
            }
            Self::Commission { assignment } if says(&["commission", "launch", "start", "run"]) => {
                ("commission", vec![numbered(i64::from(assignment))?])
            }
            Self::StopExecution { execution } if says(&["stop", "terminate", "cancel", "halt"]) => {
                ("stop", vec![numbered(execution)?])
            }
            Self::ListRepositoryQueue => ("repository-queue-list", vec![]),
            Self::QueueRepositoryApproval { approval }
                if queue_verb(&["queue", "enqueue", "schedule"])
                    && says(&["approval", "approvals"]) =>
            {
                ("repository-queue-enqueue", vec![numbered(approval)?])
            }
            Self::DispatchRepositoryApproval { approval }
                if queue_verb(&["dispatch", "start", "launch", "run"])
                    && says(&["approval", "approvals"])
                    && usage_consent =>
            {
                (
                    "repository-queue-enqueue",
                    vec![
                        numbered(approval)?,
                        crate::director_assignment::repository_inference::ACCEPT_USAGE.into(),
                    ],
                )
            }
            Self::CancelRepositoryJob { job }
                if queue_verb(&["cancel"]) && says(&["job", "jobs"]) =>
            {
                ("repository-queue-cancel", vec![numbered(job)?])
            }
            Self::ResumeRepositoryQueue
                if queue_verb(&["resume", "restart"]) && says(&["queue", "dispatch"]) =>
            {
                ("repository-queue-resume", vec![])
            }
            _ => {
                return Err(
                    "the current Director message does not request that kind of change".into(),
                );
            }
        };
        if review_only(instruction)
            && !matches!(
                command,
                "program-list" | "program-resources" | "status" | "log" | "repository-queue-list"
            )
        {
            return Err(
                "The current Director message requests review only. Nothing was started.".into(),
            );
        }
        let id = direct_id(command, &args)?;
        Ok(Action {
            id,
            command: command.into(),
            args,
            after: vec![],
            reveal: true,
            manual_budget_max: None,
            notify: false,
        })
    }
}

pub(super) fn review_only(instruction: &str) -> bool {
    let lower = instruction.to_lowercase().replace('’', "'");
    [
        "propose a plan",
        "prepare a plan",
        "draft a plan",
        "preview only",
        "review only",
        "do not execute",
        "don't execute",
        "do not run",
        "don't run",
        "do not make changes",
        "don't make changes",
        "do not queue",
        "don't queue",
        "do not dispatch",
        "don't dispatch",
        "do not cancel",
        "don't cancel",
        "do not resume",
        "don't resume",
        "do not start",
        "don't start",
        "do not launch",
        "don't launch",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase))
}

fn direct_id(command: &str, args: &[String]) -> Result<String> {
    let binding = serde_json::to_vec(&(command, args))?;
    let digest = Sha256::digest(binding);
    Ok(format!("chat-{}", digest_hex(&digest[..16])))
}

fn read_direct_action(directory: &Path, id: &str) -> Result<Option<Action>> {
    if !id.starts_with("chat-") || id.len() != 37 || !identifier(id) {
        return Ok(None);
    }
    let Some(action) = read_record::<Action>(&directory.join(format!("{id}.action.json")))? else {
        return Ok(None);
    };
    let expected = match action.command.as_str() {
        "program-list" | "repository-queue-list" | "repository-queue-resume" => 0,
        "program-create" | "program-resources" | "status" | "commission" | "stop" => 1,
        "repository-queue-enqueue"
            if action.args.get(1).is_some_and(|flag| {
                flag == crate::director_assignment::repository_inference::ACCEPT_USAGE
            }) =>
        {
            2
        }
        "repository-queue-enqueue" | "repository-queue-cancel" => 1,
        "cell-create" => 2,
        "log" if action.args.first().is_some_and(|arg| arg == "--execution") => 2,
        _ => return Err("stored conversation operation is not supported".into()),
    };
    if action.id != id
        || direct_id(&action.command, &action.args)? != id
        || action.args.len() != expected
        || action
            .args
            .iter()
            .any(|arg| arg.is_empty() || arg.starts_with('@') || arg.chars().any(char::is_control))
        || !action.after.is_empty()
        || action.manual_budget_max.is_some()
    {
        return Err("stored conversation operation differs from its recorded authority".into());
    }
    Ok(Some(action))
}

fn read_direct_actions(directory: &Path) -> Result<Vec<Action>> {
    let mut actions = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_suffix(".action.json"))
            && let Some(action) = read_direct_action(directory, id)?
        {
            if actions.len() >= MAX_DIRECT_ACTIONS {
                return Err("conversation action history exceeds its bound".into());
            }
            actions.push(action);
        }
    }
    Ok(actions)
}

impl Operator {
    pub(super) fn directory(&self) -> &Path {
        &self.directory
    }

    pub(super) fn launch_confirmed_preview(
        &mut self,
        id: &str,
        out: &mut impl Write,
    ) -> Result<()> {
        self.invoke(&json!({"action":"start","id":id}).to_string())?;
        writeln!(out, "Reviewed shared preview {id} | started")?;
        Ok(())
    }

    pub(super) fn launch_reviewed_clean_room_plan(&mut self, out: &mut impl Write) -> Result<()> {
        let actions = self.plan.actions.clone();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        for step in actions {
            for prerequisite in step.after {
                loop {
                    self.require_current()?;
                    self.refresh_jobs()?;
                    match self.jobs.get(&prerequisite).and_then(|job| job.exit) {
                        Some(0) => break,
                        Some(_) => return Err(
                            "A reviewed prerequisite failed. Remaining actions were not started."
                                .into(),
                        ),
                        None if std::time::Instant::now() >= deadline => {
                            return Err("A reviewed prerequisite is still running. Remaining actions were not started.".into());
                        }
                        None => std::thread::sleep(std::time::Duration::from_millis(25)),
                    }
                }
            }
            let id = step.id;
            self.invoke(&json!({"action":"start","id":id}).to_string())?;
            writeln!(out, "Reviewed clean-room action {id} | started")?;
        }
        Ok(())
    }

    pub(super) fn write_clean_room_files(&mut self, out: &mut impl Write) -> Result<()> {
        self.require_current()?;
        self.refresh_jobs()?;
        let mut found = false;
        for step in
            self.plan.actions.iter().filter(|step| {
                step.command.starts_with("clean-room-") || shared_action(&step.command)
            })
        {
            let Some(status) = self.jobs.get(&step.id).and_then(|job| job.exit) else {
                continue;
            };
            let path = if step.private_receipt() {
                self.directory.join(format!("{}.receipt.json", step.id))
            } else {
                self.directory.join(format!("{}.stdout", step.id))
            };
            if super::open_record(&path)?
                .is_some_and(|file| file.metadata().is_ok_and(|meta| meta.len() > 0))
            {
                found = true;
                writeln!(out, "{} | exit {} | {:?}", step.id, status, path)?;
            }
        }
        if !found {
            writeln!(
                out,
                "No complete clean-room review or receipt files in this operator grant."
            )?;
        }
        Ok(())
    }

    pub(super) fn resume(
        state: &Path,
        identity: [u8; 16],
        route: [u8; 32],
    ) -> Result<Option<Self>> {
        if let Some(operator) = Self::resume_slot(state, identity, route, false)? {
            return Ok(Some(operator));
        }
        Self::resume_slot(state, identity, route, true)
    }

    fn resume_slot(
        state: &Path,
        identity: [u8; 16],
        route: [u8; 32],
        conversational: bool,
    ) -> Result<Option<Self>> {
        let Some(grant) = read_record::<Grant>(&state.join(slot(conversational)))? else {
            return Ok(None);
        };
        if grant.identity != identity || grant.route != route || grant.expires <= now() {
            return Ok(None);
        }
        let directory = operator_directory(state, &grant.directory)?;
        let lock = attachment(&directory)?;
        let mut staged = Pending::read(&directory.join("plan.json"), state, identity, route)?;
        if staged.digest != grant.digest || staged.plan.conversational != conversational {
            return Err("stored operator plan differs from its exact approval".into());
        }
        if conversational {
            staged.plan.actions = read_direct_actions(&directory)?;
        }
        let mut jobs = BTreeMap::new();
        for step in &staged.plan.actions {
            let output = directory.join(format!("{}.stdout", step.id));
            if super::open_record(&output)?.is_some() {
                let exit = read_record(&directory.join(format!("{}.exit.json", step.id)))?;
                jobs.insert(
                    step.id.clone(),
                    Job {
                        child: None,
                        output,
                        exit,
                    },
                );
            }
        }
        let result = Self {
            plan: staged.plan,
            state: state.to_owned(),
            identity,
            directory,
            expires: grant.expires,
            jobs,
            offered: BTreeSet::new(),
            instruction: None,
            proposal: None,
            turn: TurnActivity::default(),
            route,
            _attachment: lock,
        };
        result.require_current()?;
        Ok(Some(result))
    }

    fn require_current(&self) -> Result<()> {
        super::with_verified_state(&self.state, false, |state, id| {
            let current = read_record::<Grant>(&state.join(slot(self.plan.conversational)))?;
            if id != self.identity
                || now() >= self.expires
                || current.as_ref().is_none_or(|grant| {
                    grant.identity != id
                        || grant.expires != self.expires
                        || self.directory.file_name() != Some(OsStr::new(&grant.directory))
                })
            {
                return Err("local operator grant expired or was revoked".into());
            }
            Ok(())
        })
    }

    pub(super) fn revoke(state: &Path, identity: [u8; 16]) -> Result<()> {
        super::with_verified_state(state, true, |path, id| {
            if id != identity {
                return Err("Director identity changed".into());
            }
            for name in [ACTIVE, DIRECT] {
                match fs::remove_file(path.join(name)) {
                    Ok(()) => File::open(path)?.sync_all()?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })
    }

    pub(super) fn standard(
        state: &Path,
        identity: [u8; 16],
        route: [u8; 32],
    ) -> Result<Option<Self>> {
        if read_record::<bool>(&state.join(DIRECT_OFF))?.unwrap_or(false) {
            return Ok(None);
        }
        let plan = Plan {
            title: "Director chat actions".into(),
            actions: vec![],
            files: BTreeMap::new(),
            conversational: true,
            research_receipts: Vec::new(),
        };
        let exact = serde_json::to_vec(&plan)?;
        let pending = Pending {
            plan,
            digest: digest_hex(&Sha256::digest(&exact)),
            exact,
            state: state.to_owned(),
            identity,
            route,
            source: None,
            clean_room_reviews: Vec::new(),
            private_draft: None,
        };
        Ok(Some(pending.authorize_exact(route)?))
    }

    pub(super) fn set_conversation(state: &Path, identity: [u8; 16], enabled: bool) -> Result<()> {
        super::with_verified_state(state, true, |path, id| {
            if id != identity {
                return Err("Director identity changed".into());
            }
            write_record(&path.join(DIRECT_OFF), !enabled)
        })
    }

    pub(super) fn conversational(&self) -> bool {
        self.plan.conversational
    }

    pub(super) fn set_instruction(&mut self, instruction: Option<&str>) {
        if instruction.is_some() {
            self.turn = TurnActivity::default();
        }
        self.instruction = instruction.map(str::to_owned);
    }

    pub(super) fn write_turn_receipt(&mut self, out: &mut impl Write) -> io::Result<()> {
        let turn = std::mem::take(&mut self.turn);
        if turn.calls == 0 {
            return Ok(());
        }
        writeln!(
            out,
            "\nAREA51 verified activity | Operator calls {} | Denied {} | New actions started {} | Plan registered {}",
            turn.calls,
            turn.denied,
            turn.started,
            if turn.proposed {
                "yes, awaiting approval"
            } else {
                "no"
            },
        )
    }

    pub(super) fn take_proposal(&mut self) -> Option<Pending> {
        self.proposal.take()
    }

    fn refresh_jobs(&mut self) -> Result<()> {
        for (id, job) in &mut self.jobs {
            if job.exit.is_none() {
                job.exit = read_record(&self.directory.join(format!("{id}.exit.json")))?;
            }
            if let Some(child) = &mut job.child
                && let Some(exit) = child.try_wait()?
            {
                job.child = None;
                if job.exit.is_none() {
                    // The wrapper may have written the exit receipt between our two observations.
                    job.exit = read_record(&self.directory.join(format!("{id}.exit.json")))?;
                    if job.exit.is_none() {
                        let code = exit.code().filter(|code| *code != 0).unwrap_or(1);
                        write_record(&self.directory.join(format!("{id}.exit.json")), code)?;
                        job.exit = Some(code);
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn next_alert(&mut self) -> Result<Option<Alert>> {
        self.require_current()?;
        self.refresh_jobs()?;
        let mut approvals = Vec::new();
        let mut finished = Vec::new();
        let grouped = self
            .plan
            .actions
            .first()
            .filter(|first| {
                self.plan.actions.len() > 1
                    && matches!(
                        first.command.as_str(),
                        "clean-room-observation-preview"
                            | "clean-room-observation-run"
                            | "clean-room-prepared-observation-preview"
                            | "clean-room-prepared-observation-run"
                    )
                    && self.plan.actions.iter().all(|step| {
                        step.command == first.command
                            && step.after.is_empty()
                            && step.watches()
                            && self
                                .jobs
                                .get(&step.id)
                                .is_some_and(|job| job.exit.is_none_or(|exit| exit == 0))
                    })
            })
            .map(|_| {
                let complete = self
                    .plan
                    .actions
                    .iter()
                    .all(|step| self.jobs[&step.id].exit == Some(0));
                (self.plan.actions.len(), complete)
            });
        for step in &self.plan.actions {
            if !step.watches() {
                continue;
            }
            let Some(job) = self.jobs.get(&step.id) else {
                continue;
            };
            let live = repository_run(step, job)?;
            let execution = if job.exit.is_some()
                && matches!(
                    step.command.as_str(),
                    "repository-local-run" | "repository-clearance-check"
                ) {
                repository_run_identity(step, job)?.map(|(_, execution)| execution)
            } else {
                live.map(|(_, execution)| execution)
            };
            if let Some(exit) = job.exit {
                let mut batch_count = None;
                if let Some((count, complete)) = grouped {
                    if !complete
                        || self
                            .plan
                            .actions
                            .last()
                            .is_none_or(|last| last.id != step.id)
                    {
                        continue;
                    }
                    batch_count = Some(count);
                }
                finished.push(Alert {
                    key: if batch_count.is_some() {
                        "clean-room-batch.terminal".into()
                    } else {
                        format!("{}-terminal", step.id)
                    },
                    action: step.id.clone(),
                    kind: if exit == 0 {
                        AlertKind::Completed
                    } else {
                        AlertKind::Failed
                    },
                    execution,
                    request: None,
                    exit: Some(exit),
                    command: step.command.clone(),
                    batch_count,
                });
            } else if let Some((assignment, execution)) = live
                && let Some(pending) = Ledger::open_director_read_only(&self.state)?
                    .operator_pending_budget(execution, assignment)?
            {
                let request = pending["request"]
                    .as_i64()
                    .ok_or("invalid operator request receipt")?;
                let expires = pending["expires_at"]
                    .as_u64()
                    .ok_or("invalid operator request expiry")?;
                let key = format!("{}-{request}-approval", step.id);
                let notice = Alert {
                    key: key.clone(),
                    action: step.id.clone(),
                    kind: AlertKind::ApprovalNeeded,
                    execution: Some(execution),
                    request: Some(request),
                    exit: None,
                    command: step.command.clone(),
                    batch_count: None,
                };
                approvals.push(notice);
                if expires.saturating_sub(now()) <= APPROVAL_WARNING_SECONDS
                    && self.directory.join(format!("{key}.handled.json")).is_file()
                {
                    approvals.push(Alert {
                        key: format!("{key}-expiry"),
                        action: step.id.clone(),
                        kind: AlertKind::ApprovalExpiring,
                        execution: Some(execution),
                        request: Some(request),
                        exit: None,
                        command: step.command.clone(),
                        batch_count: None,
                    });
                }
            }
        }
        for event in approvals.into_iter().chain(finished) {
            let handled = self.directory.join(format!("{}.handled.json", event.key));
            if self.offered.contains(&event.key) || super::open_record(&handled)?.is_some() {
                continue;
            }
            let record = self.directory.join(format!("{}.alert.json", event.key));
            if super::open_record(&record)?.is_none() {
                write_record(&record, &event)?;
            }
            self.offered.insert(event.key.clone());
            return Ok(Some(event));
        }
        Ok(None)
    }

    pub(super) fn finish_alert(&self, event: &Alert, reply: &str) -> Result<()> {
        if !self.offered.contains(&event.key) {
            return Err("operator alert was not offered by this session".into());
        }
        write_record(
            &self.directory.join(format!("{}.handled.json", event.key)),
            true,
        )?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.directory.join(format!("{}.response.txt", event.key)))?;
        file.write_all(reply.as_bytes())?;
        file.sync_all()?;
        self.audit(json!({"event":"alert_handled","alert":event.key}))
    }

    fn audit(&self, record: Value) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.directory.join("audit.jsonl"))?;
        writeln!(file, "{}", serde_json::to_string(&record)?)?;
        file.sync_data()?;
        Ok(())
    }

    pub(super) fn invoke(&mut self, arguments: &str) -> Result<String> {
        self.invoke_for_surface(arguments, false)
    }

    pub(super) fn invoke_model(&mut self, arguments: &str) -> Result<String> {
        self.invoke_for_surface(arguments, true)
    }

    fn invoke_for_surface(&mut self, arguments: &str, model: bool) -> Result<String> {
        self.turn.calls += 1;
        let result = self.invoke_inner(arguments, model);
        if result.is_err() {
            self.turn.denied += 1;
        }
        result
    }

    fn invoke_inner(&mut self, arguments: &str, model: bool) -> Result<String> {
        let call: Call = serde_json::from_str(arguments).map_err(|error| {
            // Deserializer errors can quote supplied data. Return fixed
            // shape guidance without bringing rejected values into chat.
            if error.is_data() {
                "invalid operator argument fields or types. For action do, put command and its inputs inside operation. For review_steps, use a top-level id or review_steps array. See catalog for preview examples."
            } else {
                "invalid operator JSON. Send one complete JSON object with action and only the fields for that action."
            }
        })?;
        self.require_current()?;
        self.refresh_jobs()?;
        let no_handles = call.id.is_none() && call.request.is_none() && call.total.is_none();
        let legacy_proposal = call.action.contains("clean_room")
            || matches!(
                &call.operation,
                Some(DirectCommand::ProposeCleanRoomIntake { .. })
            )
            || call.proposal.as_ref().is_some_and(|proposal| {
                proposal
                    .actions
                    .iter()
                    .any(|action| action.command.starts_with("clean-room-"))
            })
            || (call.action == "review_steps"
                && self.plan.actions.iter().any(|step| {
                    call.id.as_ref() == Some(&step.id) && step.command.starts_with("clean-room-")
                }))
            || call.review_steps.as_ref().is_some_and(|ids| {
                self.plan.actions.iter().any(|action| {
                    ids.contains(&action.id) && action.command.starts_with("clean-room-")
                })
            });
        let result = if model && legacy_proposal {
            Err("new Director chat proposals use ordinary shared Hangar actions".into())
        } else if call.action == "draft_assignment" || call.assignment_draft.is_some() {
            if call.action != "draft_assignment"
                || !no_handles
                || call.operation.is_some()
                || call.proposal.is_some()
                || call.probe_plan.is_some()
                || call.spec_plan.is_some()
                || call.handoff_plan.is_some()
                || call.package_plan.is_some()
                || call.review_steps.is_some()
            {
                Err("use action draft_assignment and assignment_draft only".into())
            } else {
                self.propose_named_assignment(call.assignment_draft.as_deref())
            }
        } else if call.action == "draft_clean_room_packages"
            && no_handles
            && call.operation.is_none()
            && call.proposal.is_none()
            && call.probe_plan.is_none()
            && call.spec_plan.is_none()
            && call.handoff_plan.is_none()
            && call.review_steps.is_none()
        {
            self.draft_clean_room_packages(call.package_plan)
        } else if call.package_plan.is_some() {
            Err("package plans are only accepted by the typed drafting action".into())
        } else if matches!(
            call.action.as_str(),
            "review_clean_room_steps" | "review_steps"
        ) && call.request.is_none()
            && call.total.is_none()
            && call.operation.is_none()
            && call.proposal.is_none()
            && call.probe_plan.is_none()
            && call.spec_plan.is_none()
            && call.handoff_plan.is_none()
        {
            match (call.id.clone(), call.review_steps) {
                (Some(_), Some(_)) => Err("use either id or review_steps, not both".into()),
                (Some(id), None) if call.action == "review_steps" => {
                    self.review_clean_room_steps(Some(vec![id]))
                }
                (None, steps) => self.review_clean_room_steps(steps),
                _ => Err("use review_steps for an explicit preview ID".into()),
            }
        } else if call.review_steps.is_some() {
            Err("review step IDs are only accepted by the typed review action".into())
        } else if call.action == "draft_clean_room_handoff"
            && no_handles
            && call.operation.is_none()
            && call.proposal.is_none()
            && call.probe_plan.is_none()
            && call.spec_plan.is_none()
        {
            self.draft_clean_room_handoff(call.handoff_plan)
        } else if call.handoff_plan.is_some() {
            Err("handoff plans are only accepted by the typed drafting action".into())
        } else if call.action == "draft_clean_room_spec"
            && no_handles
            && call.operation.is_none()
            && call.proposal.is_none()
            && call.probe_plan.is_none()
        {
            self.draft_clean_room_spec(call.spec_plan)
        } else if call.spec_plan.is_some() {
            Err("spec plans are only accepted by the typed Research drafting action".into())
        } else if call.action == "draft_clean_room_probes" {
            if no_handles
                && call.operation.is_none()
                && call.proposal.is_none()
                && call.probe_plan.is_some()
            {
                self.draft_clean_room_probes(call.probe_plan)
            } else {
                Err(concat!(
                    "Use {\"action\":\"draft_clean_room_probes\",\"probe_plan\":",
                    "{\"approval_step\":\"<completed reference approval ID>\",",
                    "\"probes\":[{\"args\":[]}]}}. Omit id, operation and proposal. ",
                    "This drafts exact previews only; it never runs a probe."
                )
                .into())
            }
        } else if call.probe_plan.is_some() {
            Err("probe plans are only accepted by the typed drafting action".into())
        } else if call.action == "catalog"
            && no_handles
            && call.operation.is_none()
            && call.proposal.is_none()
        {
            Ok(if model {
                catalog_for_surface(self.instruction.as_deref(), false)
            } else {
                operator_catalog(self.instruction.as_deref())
            })
        } else if call.action == "propose" && no_handles && call.operation.is_none() {
            self.propose(call.proposal)
        } else if call.action == "do"
            && call.id.is_none()
            && call.request.is_none()
            && call.total.is_none()
            && call.proposal.is_none()
        {
            self.do_direct(call.operation)
        } else if call.operation.is_some() || call.proposal.is_some() {
            Err("structured arguments do not match the action".into())
        } else {
            self.action(&call)
        };
        self.audit(json!({"event":"tool","action":call.action,"id":call.id,"request":call.request,"total":call.total,"accepted":result.is_ok()}))?;
        Ok(result?.to_string())
    }

    fn propose(&mut self, proposal: Option<PlanProposal>) -> Result<Value> {
        let instruction = self
            .instruction
            .as_deref()
            .ok_or("only a current local Director chat instruction can propose a plan")?;
        if self.proposal.is_some() {
            return Err("one plan preview per chat turn is supported".into());
        }
        let proposal = proposal.ok_or("missing the structured plan proposal")?;
        if proposal.files.len() > MAX_ACTIONS || proposal.actions.len() > MAX_ACTIONS {
            return Err("plan proposal exceeded its action or input limit".into());
        }
        if requests_shared_hangar(instruction)
            && proposal
                .actions
                .iter()
                .any(|step| step.command.starts_with("clean-room-"))
        {
            return Err("A shared Hangar proposal cannot use legacy dedicated Research actions. Consult the shared catalog.".into());
        }
        for step in &proposal.actions {
            if step.command == "oci-default-prepare" {
                require_public_default_prepare(instruction, step)?;
            }
            if offline_oci_action_arguments(&step.command).is_some() {
                if !exact_shared_action(step) {
                    return Err("offline OCI actions require an exact manifest, platform and any required scope or expiry".into());
                }
                if step.command == "oci-offline-prepare" {
                    if proposal.actions.len() != 1
                        || !path_in_instruction(instruction, &step.args[0])
                        || !clean_room_selection_named(instruction, &step.args[1])
                    {
                        return Err("name the exact offline layout path and sha256: manifest. Propose preparation separately from any approval or launch".into());
                    }
                } else if !step.args[..5].iter().enumerate().all(|(index, arg)| {
                    if index < 2 {
                        named_in_instruction(instruction, arg)
                    } else {
                        clean_room_selection_named(instruction, arg)
                    }
                }) {
                    return Err("name the exact Program, Cell, sha256: manifest, platform and expiry for offline OCI catalog review".into());
                }
            }
            if matches!(
                step.command.as_str(),
                "repository-local-preview" | "repository-local-run"
            ) && !step
                .args
                .first()
                .is_some_and(|id| clean_room_selection_named(instruction, id))
            {
                return Err(
                    "local observation requires the exact Director-named Assignment ID".into(),
                );
            }
            if package_action_arguments(&step.command).is_some()
                && !step
                    .args
                    .get(2)
                    .is_some_and(|id| clean_room_selection_named(instruction, id))
            {
                return Err(
                    "package actions require the exact Director-named review or preparation digest"
                        .into(),
                );
            }
            if step.command == "oci-package-acquire" {
                let lower = instruction.to_ascii_lowercase();
                if !lower.contains("debian")
                    || !lower
                        .split(|c: char| !c.is_ascii_alphabetic())
                        .any(|verb| matches!(verb, "acquire" | "download" | "fetch"))
                    || ["do not ", "don't ", "without contacting", "offline only"]
                        .iter()
                        .any(|phrase| lower.contains(phrase))
                    || !step
                        .args
                        .get(3)
                        .is_some_and(|id| clean_room_selection_named(instruction, id))
                {
                    return Err("explicitly request Debian acquisition and name its exact approved package policy".into());
                }
            }
        }
        let named_path = |name: &str| path_in_instruction(instruction, name);
        let mut files = BTreeMap::new();
        for path in proposal.files {
            if !path.to_str().is_some_and(named_path) {
                return Err(
                    "plan input paths must be explicitly named in the current Director message"
                        .into(),
                );
            }
            let digest = file_digest(&path)?;
            files.insert(path, digest);
        }
        if proposal
            .actions
            .iter()
            .flat_map(|step| &step.args)
            .any(|arg| Path::new(arg).is_absolute() && !named_path(arg))
        {
            return Err(
                "plan paths must be explicitly named in the current Director message".into(),
            );
        }
        let plan = Plan {
            title: proposal.title,
            actions: proposal.actions,
            files,
            conversational: false,
            research_receipts: Vec::new(),
        };
        let pending = Pending::decode(
            serde_json::to_vec(&plan)?,
            None,
            &self.state,
            self.identity,
            self.route,
        )?;
        self.audit(json!({"event":"plan_proposed","plan":pending.digest,"actions":pending.plan.actions.len()}))?;
        self.proposal = Some(pending);
        self.turn.proposed = true;
        Ok(
            json!({"status":"awaiting_director_confirmation","effect":"preview_only","notice":"AREA51 will display the exact preview after this reply. No proposed action is authorized yet."}),
        )
    }

    fn draft_clean_room_packages(&mut self, proposal: Option<PackageProposal>) -> Result<Value> {
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = proposal;
            return Err("Debian package requests are unavailable on this host".into());
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let instruction = self
                .instruction
                .as_deref()
                .ok_or("package drafting needs a new Director instruction")?;
            if self.proposal.is_some() {
                return Err("one plan preview per chat turn is supported".into());
            }
            let proposal = proposal.ok_or("missing typed package request")?;
            if !crate::package_release::valid_digest(&proposal.policy_sha256)
                || !clean_room_selection_named(instruction, &proposal.policy_sha256)
            {
                return Err(
                    "name the exact approved Debian package policy SHA-256 in this message".into(),
                );
            }
            let predecessor = self
                .plan
                .actions
                .iter()
                .find(|step| step.id == proposal.approval_step)
                .filter(|step| self.jobs.get(&step.id).and_then(|job| job.exit) == Some(0))
                .ok_or("package request needs a completed Research predecessor in this grant")?;
            let (draft, reference) =
                match (predecessor.command.as_str(), predecessor.args.as_slice()) {
                    ("clean-room-reference-approve", [draft, _, reference]) => (draft, reference),
                    (
                        "clean-room-observation-run" | "clean-room-prepared-observation-run",
                        [draft, reference, _, _],
                    ) => (draft, reference),
                    _ => {
                        return Err(
                            "package request requires completed reference approval or observation"
                                .into(),
                        );
                    }
                };
            check_files(&self.plan)?;
            let names = crate::research_apt::sorted_names(proposal.packages)?;
            if proposal.justification.trim().is_empty()
                || proposal.justification.len() > 512
                || proposal.justification.chars().any(char::is_control)
            {
                return Err("package request needs a bounded justification".into());
            }
            let mut file = tempfile::Builder::new()
                .prefix("research-package-request-")
                .suffix(".json")
                .tempfile_in(&self.directory)?;
            serde_json::to_writer(
                &mut file,
                &json!({"packages":names,"justification":proposal.justification}),
            )?;
            file.as_file().sync_all()?;
            let path = file
                .path()
                .to_str()
                .ok_or("invalid package request path")?
                .to_owned();
            let mut files = BTreeMap::new();
            for pinned in [draft, reference] {
                let path = Path::new(pinned);
                files.insert(
                    path.to_owned(),
                    self.plan
                        .files
                        .get(path)
                        .ok_or("Research scope input was not pinned")?
                        .clone(),
                );
            }
            let mut prior = self.plan.research_receipts.clone();
            for path in &prior {
                files.insert(
                    path.clone(),
                    self.plan
                        .files
                        .get(path)
                        .ok_or("prior Research receipt was not pinned")?
                        .clone(),
                );
            }
            if observation_run(&predecessor.command) {
                for step in self.plan.actions.iter().filter(|step| {
                    observation_run(&step.command)
                        && self.jobs.get(&step.id).and_then(|job| job.exit) == Some(0)
                }) {
                    if step.args.first() != Some(draft) || step.args.get(1) != Some(reference) {
                        return Err(
                            "cannot carry observations from a different reference review".into(),
                        );
                    }
                    let receipt = self.directory.join(format!("{}.receipt.json", step.id));
                    files.insert(receipt.clone(), file_digest(&receipt)?);
                    prior.push(receipt);
                }
            }
            files.insert(file.path().to_owned(), file_digest(file.path())?);
            let pending = Pending::decode(
                serde_json::to_vec(&Plan {
                    title: format!("Acquire approved Debian packages ({})", names.join(", ")),
                    actions: vec![Action {
                        id: "package-acquisition".into(),
                        command: "clean-room-package-request".into(),
                        args: vec![
                            draft.clone(),
                            reference.clone(),
                            proposal.policy_sha256,
                            path,
                        ],
                        after: vec![],
                        reveal: false,
                        manual_budget_max: None,
                        notify: true,
                    }],
                    files,
                    conversational: false,
                    research_receipts: prior,
                })?,
                None,
                &self.state,
                self.identity,
                self.route,
            )?;
            file.keep()?;
            self.audit(json!({"event":"plan_proposed","plan":pending.digest,"actions":1}))?;
            self.proposal = Some(pending);
            self.turn.proposed = true;
            Ok(
                json!({"status":"awaiting_director_confirmation","effect":"preview_only",
                "notice":"If confirmed, fetches the named public Debian packages under the exact approved policy. Does not install packages, run the reference, or disclose the justification."}),
            )
        }
    }

    fn draft_clean_room_probes(&mut self, proposal: Option<ProbeProposal>) -> Result<Value> {
        if self.instruction.is_none() || self.proposal.is_some() {
            return Err("probe drafting needs a new Director chat instruction and no other pending proposal".into());
        }
        let proposal = proposal.ok_or("missing typed clean-room probe plan")?;
        let predecessor = self
            .plan
            .actions
            .iter()
            .find(|step| {
                step.id == proposal.approval_step
                    && matches!(
                        step.command.as_str(),
                        "clean-room-reference-approve"
                            | "clean-room-observation-preview"
                            | "clean-room-observation-run"
                            | "clean-room-prepared-observation-preview"
                            | "clean-room-prepared-observation-run"
                            | "clean-room-package-request"
                            | "clean-room-spec-run"
                    )
            })
            .ok_or("probe drafting needs a completed bound Research action in this grant")?;
        if self.jobs.get(&predecessor.id).and_then(|job| job.exit) != Some(0) {
            return Err("the required Research reference approval has not completed".into());
        }
        check_files(&self.plan)?;
        let (draft, approved_review) =
            match (predecessor.command.as_str(), predecessor.args.as_slice()) {
                ("clean-room-reference-approve", [draft, _, approved_review]) => {
                    (draft, approved_review)
                }
                ("clean-room-observation-preview", [draft, approved_review, _]) => {
                    (draft, approved_review)
                }
                ("clean-room-prepared-observation-preview", [draft, approved_review, _]) => {
                    (draft, approved_review)
                }
                (
                    "clean-room-observation-run"
                    | "clean-room-prepared-observation-run"
                    | "clean-room-spec-run"
                    | "clean-room-package-request",
                    [draft, approved_review, _, _],
                ) => (draft, approved_review),
                _ => return Err("invalid bound clean-room Research action".into()),
            };
        let package_receipt = if predecessor.command == "clean-room-package-request" {
            if proposal.package_receipt.is_some() {
                return Err("omit the receipt when reusing a completed package request".into());
            }
            let job = self
                .jobs
                .get(&predecessor.id)
                .ok_or("missing package acquisition result")?;
            let bytes = crate::director_assignment::read_file(&job.output, 128)?;
            let id = std::str::from_utf8(&bytes)?.trim();
            if !crate::package_release::valid_digest(id) {
                return Err("the acquisition did not produce an exact package receipt".into());
            }
            Some(id.to_owned())
        } else if let Some(id) = proposal.package_receipt {
            if !crate::package_release::valid_digest(&id)
                || !self
                    .instruction
                    .as_deref()
                    .is_some_and(|text| clean_room_selection_named(text, &id))
            {
                return Err("name the exact signed Debian receipt SHA-256 in this message".into());
            }
            Some(id)
        } else {
            None
        };
        let mut files = BTreeMap::new();
        for path in [draft, approved_review] {
            let path = Path::new(path);
            let digest = self
                .plan
                .files
                .get(path)
                .ok_or("Research approval input was not pinned")?;
            if &file_digest(path)? != digest {
                return Err("Research approval input changed after review".into());
            }
            files.insert(path.to_owned(), digest.clone());
        }
        let static_provision: Option<Value> = if proposal
            .probes
            .iter()
            .any(|probe| probe.analysis.is_some())
        {
            if predecessor.command != "clean-room-spec-run"
                || package_receipt.is_some()
                || proposal.probes.iter().any(|probe| probe.analysis.is_none())
            {
                return Err("static analysis needs a completed Research tool-request run and cannot be mixed with invocation probes or other packages".into());
            }
            let archives = proposal
                .static_archives
                .ok_or("provide both pinned static tool archives named by the Director")?;
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                let receipt = self
                    .directory
                    .join(format!("{}.receipt.json", predecessor.id));
                let digest = file_digest(&receipt)?;
                let justification = crate::research_reference::spec::approved_tool_justification(
                    &self.state,
                    Path::new(draft),
                    Path::new(approved_review),
                    &receipt,
                )?;
                files.insert(receipt, digest);
                let mut pinned = BTreeSet::new();
                let mut reviewed = Vec::new();
                for archive in archives {
                    let path = Path::new(&archive);
                    if !path.is_absolute()
                        || !self
                            .instruction
                            .as_deref()
                            .is_some_and(|text| path_in_instruction(text, &archive))
                    {
                        return Err("name each exact absolute static archive path in the current Director message".into());
                    }
                    let digest = file_digest(path)?;
                    if !crate::research_reference::STATIC_ARCHIVES.contains(&digest.as_str())
                        || !pinned.insert(digest.clone())
                    {
                        return Err(
                            "the two static tool archives must match the supported SHA-256 pins"
                                .into(),
                        );
                    }
                    reviewed.push(json!({"path":path,"sha256":digest}));
                    files.insert(path.to_owned(), digest);
                }
                Some(
                    json!({"policy":"director-pinned-offline-v1","justification":justification,"archives":reviewed}),
                )
            }
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            {
                let _ = archives;
                return Err("clean-room static analysis is unavailable on this host".into());
            }
        } else {
            if proposal.static_archives.is_some() {
                return Err(
                    "static archives may only be selected for fixed analysis probes".into(),
                );
            }
            None
        };
        let mut prior = self.plan.research_receipts.clone();
        if predecessor.command == "clean-room-spec-run" {
            let spec_plan = Path::new(&predecessor.args[2]);
            if !self.plan.files.contains_key(spec_plan) {
                return Err("prior Research spec draft was not pinned".into());
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                prior = crate::research_reference::spec::receipt_paths(spec_plan)?;
            }
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            return Err("clean-room Research is unavailable on this host".into());
        }
        for path in &prior {
            let digest = self
                .plan
                .files
                .get(path)
                .ok_or("prior Research receipt was not pinned")?;
            files.insert(path.clone(), digest.clone());
        }
        if observation_run(&predecessor.command) {
            for step in self.plan.actions.iter().filter(|step| {
                observation_run(&step.command)
                    && self.jobs.get(&step.id).and_then(|job| job.exit) == Some(0)
            }) {
                if step.args.first() != Some(draft) || step.args.get(1) != Some(approved_review) {
                    return Err(
                        "cannot carry observations from a different reference review".into(),
                    );
                }
                let receipt = self.directory.join(format!("{}.receipt.json", step.id));
                files.insert(receipt.clone(), file_digest(&receipt)?);
                prior.push(receipt);
            }
        }
        if !(1..=MAX_RESEARCH_PROBES_PER_ROUND).contains(&proposal.probes.len())
            || prior.len().saturating_add(proposal.probes.len()) > MAX_RESEARCH_RECEIPTS
        {
            return Err(format!(
                "Research allows up to {MAX_RESEARCH_PROBES_PER_ROUND} probes per round and {MAX_RESEARCH_RECEIPTS} retained and new receipts per specification"
            ).into());
        }
        let mut materialized = Vec::with_capacity(proposal.probes.len());
        let mut actions = Vec::with_capacity(proposal.probes.len());
        for (i, idea) in proposal.probes.into_iter().enumerate() {
            let stdin = match (idea.stdin_text, idea.stdin_bytes, idea.stdin_repeat) {
                (Some(text), None, None) => text.into_bytes(),
                (None, Some(bytes), None) => bytes,
                (None, None, Some(repeat))
                    if (1..=area51::research_observation::MAX_STDIN_BYTES)
                        .contains(&repeat.count) =>
                {
                    vec![repeat.byte; repeat.count]
                }
                (None, None, None) => Vec::new(),
                _ => {
                    return Err("choose one bounded stdin form for each Research probe".into());
                }
            };
            let probe = area51::research_observation::Probe::new(idea.args, stdin)?;
            let mut identity = [0; 8];
            getrandom::fill(&mut identity).map_err(std::io::Error::other)?;
            let mut file = tempfile::Builder::new()
                .prefix("research-probe-")
                .suffix(".json")
                .tempfile_in(&self.directory)?;
            let mut draft_json = json!({
                "request": u64::from_be_bytes(identity).max(1),
                "args": probe.args(),
                "stdin": probe.stdin(),
            });
            if let Some(id) = &package_receipt {
                draft_json["package_receipt"] = json!(id);
            }
            if let (Some(analysis), Some(provision)) = (idea.analysis, &static_provision) {
                if !probe.args().is_empty() || !probe.stdin().is_empty() {
                    return Err(
                        "static analysis takes neither arbitrary arguments nor stdin".into(),
                    );
                }
                draft_json["analysis"] = json!(analysis);
                draft_json["provision"] = provision.clone();
            }
            serde_json::to_writer(&mut file, &draft_json)?;
            file.as_file().sync_all()?;
            let path = file
                .path()
                .to_str()
                .ok_or("invalid private probe path")?
                .to_owned();
            files.insert(file.path().to_owned(), file_digest(file.path())?);
            actions.push(Action {
                id: format!("probe-preview-{}", i + 1),
                command: "clean-room-prepared-observation-preview".into(),
                args: vec![draft.clone(), approved_review.clone(), path],
                after: Vec::new(),
                reveal: false,
                manual_budget_max: None,
                notify: true,
            });
            materialized.push(file);
        }
        let count = actions.len();
        let pending = Pending::decode(
            serde_json::to_vec(&Plan {
                title: "Prepare exact Research probe previews".into(),
                actions,
                files,
                conversational: false,
                research_receipts: prior,
            })?,
            None,
            &self.state,
            self.identity,
            self.route,
        )?;
        for file in materialized {
            file.keep()?;
        }
        self.audit(json!({"event":"plan_proposed","plan":pending.digest,"actions":count}))?;
        self.proposal = Some(pending);
        self.turn.proposed = true;
        Ok(json!({
            "status":"awaiting_director_confirmation","effect":"preview_only","probe_count":count,
            "notice":"Once approved, this plan prepares the official Debian base if a dynamic reference needs it and renders private previews. It does not run the reference or install requested packages. Each invocation still needs exact review.",
        }))
    }

    fn draft_clean_room_spec(&mut self, proposal: Option<SpecProposal>) -> Result<Value> {
        let instruction = self
            .instruction
            .as_deref()
            .ok_or("spec drafting needs a new Director chat instruction")?;
        if self.proposal.is_some() {
            return Err("one plan preview per chat turn is supported".into());
        }
        let proposal = proposal.ok_or("missing typed Research spec plan")?;
        if (if proposal.tool_request_step.is_some() {
            !proposal.observation_steps.is_empty() || !self.plan.research_receipts.is_empty()
        } else {
            !(1..=MAX_RESEARCH_PROBES_PER_ROUND).contains(&proposal.observation_steps.len())
        }) || proposal
            .observation_steps
            .len()
            .saturating_add(self.plan.research_receipts.len())
            > MAX_RESEARCH_RECEIPTS
            || proposal
                .observation_steps
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != proposal.observation_steps.len()
            || proposal.brief.trim().is_empty()
            || proposal.brief.len() > 2048
            || !path_in_instruction(instruction, &proposal.models)
            || !clean_room_selection_named(instruction, &proposal.model)
            || !crate::package_release::valid_digest(&proposal.model_sha256)
            || !clean_room_selection_named(instruction, &proposal.model_sha256)
            || proposal
                .model_timeout_seconds
                .is_some_and(|value| !(1..=900).contains(&value))
        {
            return Err("Research drafting needs completed observations or a completed reference approval for a tool decision, and the exact local model, store and digest named by the Director".into());
        }
        let mut scope: Option<(&str, &str)> = None;
        let mut receipts = self.plan.research_receipts.clone();
        let mut files = BTreeMap::new();
        check_files(&self.plan)?;
        let tool_request = proposal.tool_request_step.is_some();
        if let Some(id) = &proposal.tool_request_step {
            let step = self
                .plan
                .actions
                .iter()
                .find(|step| &step.id == id && step.command == "clean-room-reference-approve")
                .filter(|step| self.jobs.get(&step.id).and_then(|job| job.exit) == Some(0))
                .ok_or(
                    "tool decision needs a completed clean-room reference approval in this grant",
                )?;
            let [draft, _, review] = step.args.as_slice() else {
                return Err("invalid bound Research reference approval".into());
            };
            scope = Some((draft, review));
        }
        for receipt in &receipts {
            let digest = self
                .plan
                .files
                .get(receipt)
                .ok_or("retained Research receipt was not pinned")?;
            files.insert(receipt.clone(), digest.clone());
        }
        for id in &proposal.observation_steps {
            let step = self
                .plan
                .actions
                .iter()
                .find(|step| &step.id == id && observation_run(&step.command))
                .ok_or("spec drafting needs approved Research observation actions in this grant")?;
            if self.jobs.get(id).and_then(|job| job.exit) != Some(0) {
                return Err("an observation needed for spec drafting has not completed".into());
            }
            let [ref_draft, ref_review, ..] = step.args.as_slice() else {
                return Err("invalid bound Research observation".into());
            };
            let pair = (ref_draft.as_str(), ref_review.as_str());
            if scope.replace(pair).is_some_and(|prior| prior != pair) {
                return Err(
                    "spec drafting cannot combine observations from separate reference reviews"
                        .into(),
                );
            }
            let receipt = self.directory.join(format!("{id}.receipt.json"));
            files.insert(receipt.clone(), file_digest(&receipt)?);
            receipts.push(receipt);
        }
        let (draft, review) = scope.ok_or("no Research observation scope")?;
        for path in [draft, review].map(Path::new) {
            let digest = self
                .plan
                .files
                .get(path)
                .ok_or("Research observation input was not pinned")?;
            if &file_digest(path)? != digest {
                return Err("Research observation input changed after review".into());
            }
            files.insert(path.to_owned(), digest.clone());
        }
        let mut random = [0; 8];
        getrandom::fill(&mut random).map_err(std::io::Error::other)?;
        let mut file = tempfile::Builder::new()
            .prefix("research-spec-")
            .suffix(".json")
            .tempfile_in(&self.directory)?;
        serde_json::to_writer_pretty(
            &mut file,
            &json!({
                "request":u64::from_be_bytes(random).max(1), "brief":proposal.brief,
                "models":proposal.models,"model":proposal.model,"model_sha256":proposal.model_sha256,
                "model_timeout_seconds":proposal.model_timeout_seconds,
                "model_think":proposal.model_think,
                "receipts":receipts,"tool_request":tool_request
            }),
        )?;
        file.as_file().sync_all()?;
        files.insert(file.path().to_owned(), file_digest(file.path())?);
        let plan = Plan {
            title: if tool_request {
                "Prepare exact Research tool decision preview".into()
            } else {
                "Prepare exact Research specification preview".into()
            },
            actions: vec![Action {
                id: "spec-preview".into(),
                command: "clean-room-spec-preview".into(),
                args: vec![
                    draft.into(),
                    review.into(),
                    file.path()
                        .to_str()
                        .ok_or("invalid private spec draft path")?
                        .into(),
                ],
                after: vec![],
                reveal: false,
                manual_budget_max: None,
                notify: true,
            }],
            files,
            conversational: false,
            research_receipts: Vec::new(),
        };
        let pending = Pending::decode(
            serde_json::to_vec(&plan)?,
            None,
            &self.state,
            self.identity,
            self.route,
        )?;
        file.keep()?;
        self.audit(json!({"event":"plan_proposed","plan":pending.digest,"actions":1}))?;
        self.proposal = Some(pending);
        self.turn.proposed = true;
        Ok(json!({
            "effect":"preview_only","status":"awaiting_director_confirmation",
            "notice":"The plan only builds a private exact Research inference preview. The assistant will not see any observation contents.",
        }))
    }

    pub(super) fn review_completed_clean_room(&mut self, instruction: &str) -> Result<Pending> {
        self.require_current()?;
        self.refresh_jobs()?;
        let previews: Vec<_> = self
            .plan
            .actions
            .iter()
            .filter(|step| clean_room_consumer(&step.command).is_some())
            .collect();
        if previews.is_empty() {
            return Err("No completed clean-room previews in the current grant.".into());
        }
        if previews
            .iter()
            .any(|step| self.jobs.get(&step.id).and_then(|job| job.exit) != Some(0))
        {
            return Err("The current clean-room previews have not all succeeded. Inspect the private job status before review.".into());
        }
        let steps = previews.into_iter().map(|step| step.id.clone()).collect();
        self.instruction = Some(instruction.to_owned());
        let result = self.review_clean_room_steps(Some(steps));
        self.instruction = None;
        result?;
        self.take_proposal()
            .ok_or_else(|| "no exact clean-room review was prepared".into())
    }

    fn review_clean_room_steps(&mut self, steps: Option<Vec<String>>) -> Result<Value> {
        if self.instruction.is_none() || self.proposal.is_some() {
            return Err(
                "clean-room review needs a new Director instruction and no pending proposal".into(),
            );
        }
        let steps = steps.ok_or("name the completed clean-room preview actions")?;
        if !(1..=8).contains(&steps.len())
            || steps.iter().collect::<BTreeSet<_>>().len() != steps.len()
        {
            return Err("review between one and eight distinct completed previews".into());
        }
        check_files(&self.plan)?;
        let mut files = self.plan.files.clone();
        let mut actions = Vec::new();
        let mut reviews = Vec::new();
        let mut phase = None;
        let mut remaining = MAX_INLINE_CLEAN_ROOM_REVIEW_BYTES;
        for id in steps {
            let step = self
                .plan
                .actions
                .iter()
                .find(|step| step.id == id)
                .ok_or("the preview is not part of the current grant")?;
            let command = clean_room_consumer(&step.command)
                .or_else(|| shared_review_consumer(&step.command))
                .ok_or("that action does not produce an exact private review")?;
            if phase.replace(command).is_some_and(|prior| prior != command) {
                return Err("review only one clean-room phase at a time".into());
            }
            let job = self
                .jobs
                .get(&id)
                .filter(|job| job.exit == Some(0))
                .ok_or("the selected preview has not completed successfully")?;
            let bytes = crate::director_assignment::read_file(&job.output, remaining)?;
            let valid = match step.command.as_str() {
                "repository-clearance-preview" => {
                    bytes.starts_with(b"AREA51 repository Clearance review v1\n")
                }
                "implementation-release-preview" => {
                    bytes.starts_with(b"AREA51 implementation spec release v1\n")
                }
                "contractor-oci-preview" => {
                    bytes.starts_with(b"AREA51 managed synthetic Codex review v1\n")
                }
                "claude-oci-preview" => {
                    bytes.starts_with(b"AREA51 signed-out Claude OCI review v1\n")
                }
                _ => serde_json::from_slice::<Value>(&bytes)?.is_object(),
            };
            if !valid {
                return Err("the preview did not produce an exact review".into());
            }
            remaining -= bytes.len();
            let mut args = step.args.clone();
            args.push(
                job.output
                    .to_str()
                    .ok_or("invalid exact review path")?
                    .to_owned(),
            );
            reviews.push(job.output.clone());
            files.insert(job.output.clone(), digest_hex(&Sha256::digest(&bytes)));
            actions.push(Action {
                id: format!("reviewed-{}", actions.len() + 1),
                command: command.into(),
                args,
                after: vec![],
                reveal: false,
                manual_budget_max: None,
                notify: true,
            });
        }
        let plan = Plan {
            title: if actions.iter().all(|step| shared_action(&step.command)) {
                "Confirm exact private repository reviews".into()
            } else {
                "Confirm exact private clean-room reviews".into()
            },
            actions,
            files,
            conversational: false,
            research_receipts: self.plan.research_receipts.clone(),
        };
        let mut pending = Pending::decode(
            serde_json::to_vec(&plan)?,
            None,
            &self.state,
            self.identity,
            self.route,
        )?;
        pending.clean_room_reviews = reviews;
        self.audit(
            json!({"event":"plan_proposed","plan":pending.digest,"actions":plan.actions.len()}),
        )?;
        self.proposal = Some(pending);
        self.turn.proposed = true;
        Ok(
            json!({"effect":"preview_only","status":"awaiting_director_confirmation",
            "notice":"The Director can see the exact reviews privately. Nothing has started. Do not claim approval."}),
        )
    }

    fn draft_clean_room_handoff(&mut self, proposal: Option<HandoffProposal>) -> Result<Value> {
        let instruction = self
            .instruction
            .as_deref()
            .ok_or("handoff drafting needs a new Director instruction")?;
        if self.proposal.is_some() {
            return Err("one plan preview per chat turn is supported".into());
        }
        let proposal = proposal.ok_or("missing typed clean-room handoff")?;
        let (step, input, required) = match &proposal {
            HandoffProposal::Clearance { step, input, .. } => (step, input, "clean-room-spec-run"),
            HandoffProposal::Assembly { step, input } => (step, input, "clean-room-clearance-run"),
        };
        if !path_in_instruction(instruction, input) {
            return Err("name the exact Director-reviewed input path in this message".into());
        }
        let predecessor = self
            .plan
            .actions
            .iter()
            .find(|action| &action.id == step && action.command == required)
            .ok_or("handoff drafting requires the exact predecessor action from this grant")?;
        if self.jobs.get(step).and_then(|job| job.exit) != Some(0) {
            return Err("the required clean-room predecessor has not completed".into());
        }
        let path = Path::new(
            predecessor
                .args
                .first()
                .ok_or("missing predecessor scope")?,
        );
        let pinned = self
            .plan
            .files
            .get(path)
            .ok_or("predecessor scope was not pinned")?;
        let bytes = crate::director_assignment::read_file(path, 8192)?;
        if digest_hex(&Sha256::digest(&bytes)) != *pinned {
            return Err("predecessor scope changed after its review".into());
        }
        let scope: Value = serde_json::from_slice(&bytes)?;
        let program = scope["program"]
            .as_str()
            .ok_or("missing verified Program scope")?;
        super::organization_name(OsStr::new(program))?;
        let receipt = self.directory.join(format!("{step}.receipt.json"));
        let mut random = [0; 8];
        getrandom::fill(&mut random).map_err(std::io::Error::other)?;
        let request = u64::from_be_bytes(random).max(1);
        let receipt_arg = receipt.to_str().ok_or("invalid receipt path")?.to_owned();
        let input_path = PathBuf::from(input);
        let (data, command, args, input_digest) = match proposal {
            HandoffProposal::Clearance {
                recipient_cell,
                revision,
                models,
                model,
                model_sha256,
                model_timeout_seconds,
                model_think,
                ..
            } => {
                if !path_in_instruction(instruction, &models)
                    || !clean_room_selection_named(instruction, &model)
                    || !clean_room_selection_named(instruction, &model_sha256)
                    || !crate::package_release::valid_digest(&model_sha256)
                    || revision == 0
                    || model_timeout_seconds.is_some_and(|v| !(1..=900).contains(&v))
                {
                    return Err("Clearance requires the Director-named offline route, manifest and a nonzero revision".into());
                }
                super::organization_name(OsStr::new(&recipient_cell))?;
                if scope["cell"].as_str() == Some(recipient_cell.as_str()) {
                    return Err("Clearance needs a different Cell from the Research source".into());
                }
                Ledger::open_director_read_only(&self.state)?.require_cell(
                    crate::ledger::Scope {
                        program,
                        cell: &recipient_cell,
                    },
                )?;
                let source_assignment = scope["assignment"]
                    .as_u64()
                    .ok_or("missing Research Assignment")?;
                let expires_at = scope["expires_at"]
                    .as_u64()
                    .ok_or("missing Research expiry")?
                    .min(now() + 3600);
                let assignment = (request % u64::from(u32::MAX)).max(1);
                let content = crate::director_assignment::read_file(
                    &input_path,
                    area51::clean_room_wire::MAX_SPEC_BYTES,
                )?;
                area51::clean_room_wire::validate(&content)?;
                let data = json!({
                    "program":program, "source_assignment":source_assignment, "recipient_cell":recipient_cell,
                    "recipient_assignment":assignment, "revision":revision,"expires_at":expires_at,
                    "models":models,"model":model,"model_sha256":model_sha256,
                    "model_timeout_seconds":model_timeout_seconds,"model_think":model_think
                });
                (
                    data,
                    "clean-room-clearance-preview",
                    vec![receipt_arg, input_path.to_string_lossy().into_owned()],
                    digest_hex(&Sha256::digest(&content)),
                )
            }
            HandoffProposal::Assembly { .. } => {
                let assignment = scope["recipient_assignment"]
                    .as_u64()
                    .ok_or("missing verified Implementation Assignment")?;
                let content = crate::director_assignment::read_file(&input_path, 96 * 1024)?;
                let cases: Vec<Value> = serde_json::from_slice(&content)?;
                if !(1..=area51::clean_room_wire::MAX_VERIFY_CASES).contains(&cases.len()) {
                    return Err(
                        "Assembly requires a bounded array of independent Director-authored cases"
                            .into(),
                    );
                }
                let data = json!({"program":program,"assignment":assignment,"request":request,"expires_at":now()+3600,"cases":cases});
                (
                    data,
                    "clean-room-verify-preview",
                    vec![receipt_arg],
                    digest_hex(&Sha256::digest(&content)),
                )
            }
        };
        let mut file = tempfile::Builder::new()
            .prefix("clean-room-handoff-")
            .suffix(".json")
            .tempfile_in(&self.directory)?;
        serde_json::to_writer(&mut file, &data)?;
        file.as_file().sync_all()?;
        let mut arguments = vec![
            file.path()
                .to_str()
                .ok_or("invalid private handoff draft path")?
                .to_owned(),
        ];
        arguments.extend(args);
        let plan = Plan {
            title: "Prepare exact private clean-room handoff".into(),
            actions: vec![Action {
                id: "handoff-preview".into(),
                command: command.into(),
                args: arguments,
                after: vec![],
                reveal: false,
                manual_budget_max: None,
                notify: true,
            }],
            files: BTreeMap::from([
                (file.path().to_owned(), file_digest(file.path())?),
                (receipt.clone(), file_digest(&receipt)?),
                (input_path, input_digest),
            ]),
            conversational: false,
            research_receipts: Vec::new(),
        };
        let pending = Pending::decode(
            serde_json::to_vec(&plan)?,
            None,
            &self.state,
            self.identity,
            self.route,
        )?;
        file.keep()?;
        self.audit(json!({"event":"plan_proposed","plan":pending.digest,"actions":1}))?;
        self.proposal = Some(pending);
        self.turn.proposed = true;
        Ok(
            json!({"effect":"preview_only","status":"awaiting_director_confirmation",
            "notice":"This proposal only renders a private exact review. No spec, verification cases, or prior receipts are shown to chat."}),
        )
    }

    fn do_direct(&mut self, operation: Option<DirectCommand>) -> Result<Value> {
        let instruction = self
            .instruction
            .as_deref()
            .ok_or("new direct actions require a current Director chat instruction")?;
        let operation = operation.ok_or("missing structured AREA51 operation")?;
        if !self.plan.conversational && !operation.is_private_preview() {
            return Err("the attached plan permits typed previews only through direct actions; use its exact approved action IDs for execution".into());
        }
        let operation = match operation {
            DirectCommand::CheckInputFormat { path } => {
                return check_input_format(instruction, &path);
            }
            DirectCommand::DiscoverImage { discovery } => {
                require_public_discovery(instruction, &discovery)?;
                let mut bytes = Vec::new();
                discovery.write(&self.state, &mut bytes)?;
                self.audit(json!({"event":"direct_read","command":"public-docker-hub-discovery"}))?;
                return Ok(
                    json!({"effect":"read_only","status":"succeeded","metadata":serde_json::from_slice::<Value>(&bytes)?}),
                );
            }
            DirectCommand::ProposeProgramSetup { program, cells } => {
                return self.propose_program_setup(program, cells);
            }
            DirectCommand::ProposeOpaqueSource {
                program,
                cell,
                path,
            } => {
                if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                    return Err(
                        "opaque source intake is only qualified on synthetic Linux x86-64".into(),
                    );
                }
                for name in [&program, &cell] {
                    super::organization_name(OsStr::new(name))?;
                    if !named_in_instruction(instruction, name) {
                        return Err(
                            "name the exact Program and Cell in the current Director instruction"
                                .into(),
                        );
                    }
                }
                if !path_in_instruction(instruction, &path) {
                    return Err("name the exact absolute synthetic input file in the current Director instruction".into());
                }
                return self.propose(Some(PlanProposal {
                    title: "Prepare exact opaque source admission".into(),
                    files: vec![PathBuf::from(&path)],
                    actions: vec![Action {
                        id: "opaque-admission".into(),
                        command: "source-publish-opaque".into(),
                        args: vec![program, cell, path],
                        after: Vec::new(),
                        reveal: false,
                        manual_budget_max: None,
                        notify: true,
                    }],
                }));
            }
            DirectCommand::ProposeAssignmentPreview {
                path: None,
                draft: Some(draft),
            } => {
                let bytes = crate::director_assignment::repository::encode_proposed_draft(&draft)?;
                return self.propose_inline_draft(
                    "assignment-preview",
                    "assignment",
                    Vec::new(),
                    &bytes,
                );
            }
            DirectCommand::ProposeAssignmentPreview {
                path: Some(path),
                draft: None,
            } => {
                let draft = PathBuf::from(&path);
                if !draft.is_absolute() || !path_in_instruction(instruction, &path) {
                    return Err("Name the exact repository Assignment draft in the current Director message.".into());
                }
                return self.propose(Some(PlanProposal {
                    title: "Prepare a private repository Assignment preview".into(),
                    files: vec![draft],
                    actions: vec![Action {
                        id: "assignment-preview".into(),
                        command: "assignment-preview".into(),
                        args: vec![path],
                        after: vec![],
                        reveal: false,
                        manual_budget_max: None,
                        notify: true,
                    }],
                }));
            }
            DirectCommand::ProposeAssignmentPreview { .. } => {
                return Err(
                    "choose one Director-named draft path or one inline Assignment draft".into(),
                );
            }
            DirectCommand::ProposeRepositoryLocalPreview {
                assignment,
                path,
                draft,
            } => {
                if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                    return Err("offline Native recipient previews require Linux x86-64".into());
                }
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                if let (None, Some(draft)) = (&path, &draft) {
                    let id = assignment.to_string();
                    if assignment == 0
                        || !named_in_instruction(instruction, &id)
                        || !draft["model_store"]
                            .as_str()
                            .is_some_and(|p| path_in_instruction(instruction, p))
                        || !["model", "model_manifest_sha256"].iter().all(|key| {
                            draft[key]
                                .as_str()
                                .is_some_and(|value| named_in_instruction(instruction, value))
                        })
                    {
                        return Err("name the exact Assignment, local model store path, model and manifest in the current instruction".into());
                    }
                    let bytes =
                        crate::director_assignment::repository_local::encode_proposed_draft(draft)?;
                    return self.propose_inline_draft(
                        "repository-local-preview",
                        "offline-recipient",
                        vec![id],
                        &bytes,
                    );
                }
                let (Some(path), None) = (path, draft) else {
                    return Err(
                        "choose one Director-named recipient draft path or one inline draft".into(),
                    );
                };
                return self.propose(Some(PlanProposal {
                    title: "Prepare a private offline Native recipient preview".into(),
                    files: vec![PathBuf::from(&path)],
                    actions: vec![Action {
                        id: "offline-preview".into(),
                        command: "repository-local-preview".into(),
                        args: vec![assignment.to_string(), path],
                        after: vec![],
                        reveal: false,
                        manual_budget_max: None,
                        notify: true,
                    }],
                }));
            }
            DirectCommand::ProposeRepositoryClearancePreview { draft } => {
                if !["source_execution", "recipient_assignment"]
                    .iter()
                    .all(|key| {
                        draft[key].as_u64().is_some_and(|id| {
                            id > 0 && named_in_instruction(instruction, &id.to_string())
                        })
                    })
                {
                    return Err("name the exact source execution and recipient Assignment in the current instruction".into());
                }
                let bytes =
                    crate::director_assignment::repository_clearance::encode_proposed_draft(
                        &draft,
                    )?;
                return self.propose_inline_draft(
                    "repository-clearance-preview",
                    "clearance",
                    Vec::new(),
                    &bytes,
                );
            }
            DirectCommand::ProposeOciPackagePreview {
                program,
                cell,
                parent_review,
                path,
            } => {
                if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                    return Err("package preparation previews require Linux x86-64".into());
                }
                let scope = |name: &str| -> Result<()> {
                    super::organization_name(OsStr::new(name))?;
                    if !clean_room_selection_named(instruction, name)
                        && !instruction.contains(&format!("\"{name}\""))
                    {
                        return Err(
                            "Name the exact Program and Cell in the current Director message."
                                .into(),
                        );
                    }
                    Ok(())
                };
                scope(&program)?;
                scope(&cell)?;
                return self.propose(Some(PlanProposal {
                    title: "Prepare a private OCI package preview".into(),
                    files: vec![PathBuf::from(&path)],
                    actions: vec![Action {
                        id: "package-preview".into(),
                        command: "oci-package-preview".into(),
                        args: vec![program, cell, parent_review, path],
                        after: vec![],
                        reveal: false,
                        manual_budget_max: None,
                        notify: true,
                    }],
                }));
            }
            DirectCommand::ProposeCleanRoomIntake {
                program,
                research_cell,
                implementation_cell,
                path,
            } => {
                return self.propose_clean_room_intake(
                    program,
                    research_cell,
                    implementation_cell,
                    path,
                );
            }
            operation => operation,
        };
        let action = operation.bind(instruction)?;
        if matches!(
            action.command.as_str(),
            "program-list" | "program-resources" | "status" | "log" | "repository-queue-list"
        ) {
            self.audit(json!({"event":"direct_read","command":action.command,"args":action.args}))?;
            let stdout = tempfile::NamedTempFile::new_in(&self.directory)?;
            let stderr = tempfile::NamedTempFile::new_in(&self.directory)?;
            let exit = Command::new(std::env::current_exe()?)
                .args(prefix(&action.command).ok_or("unapproved direct operation")?)
                .arg(&self.state)
                .args(&action.args)
                .stdin(Stdio::null())
                .stdout(stdout.reopen()?)
                .stderr(stderr.reopen()?)
                .status()?;
            return Ok(
                json!({"effect":"read_only","command":action.command,"status":if exit.success() {"succeeded"} else {"failed"},
                "exit":exit.code().unwrap_or(1),"output":tail(stdout.path())?,"error":tail(stderr.path())?}),
            );
        }
        let id = action.id.clone();
        if !self.plan.actions.iter().any(|a| a.id == id) {
            if self.plan.actions.len() >= MAX_DIRECT_ACTIONS {
                return Err(
                    "this console's direct action history is full; reopen it with a fresh grant"
                        .into(),
                );
            }
            write_record(&self.directory.join(format!("{id}.action.json")), &action)?;
            self.plan.actions.push(action);
        }
        let call = |name: &str| Call {
            action: name.into(),
            id: Some(id.clone()),
            request: None,
            total: None,
            operation: None,
            proposal: None,
            assignment_draft: None,
            probe_plan: None,
            package_plan: None,
            spec_plan: None,
            handoff_plan: None,
            review_steps: None,
        };
        if !self.jobs.contains_key(&id) {
            self.action(&call("start"))?;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            self.refresh_jobs()?;
            if self.jobs[&id].exit.is_some() || std::time::Instant::now() >= deadline {
                return self.action(&call("status"));
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    fn propose_named_assignment(&mut self, draft: Option<&Value>) -> Result<Value> {
        let instruction = self
            .instruction
            .as_deref()
            .ok_or("an Assignment draft needs a current Director instruction")?;
        let mut draft = draft.cloned().ok_or("an Assignment draft is required")?;
        for pointer in [
            "/oci_catalog_review",
            "/oci_tool_bundle_sha256",
            "/opaque_input/sha256",
        ] {
            if let Some(value) = draft.pointer_mut(pointer)
                && let Some(pin) = value.as_str()
                && !crate::package_release::valid_digest(pin)
            {
                if !(12..64).contains(&pin.len())
                    || !pin
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    return Err("an Assignment pin must be a full SHA-256 or a prefix of at least 12 lowercase hex digits".into());
                }
                let candidates: BTreeSet<_> = instruction
                    .split(|ch: char| !ch.is_ascii_alphanumeric())
                    .filter(|word| {
                        word.starts_with(pin) && crate::package_release::valid_digest(word)
                    })
                    .collect();
                if candidates.len() != 1 {
                    return Err("a shortened draft pin must identify one full digest in the current Director message".into());
                }
                *value = json!(candidates.first().expect("one candidate"));
            }
        }
        let bytes = crate::director_assignment::repository::encode_proposed_draft(&draft)?;
        if draft
            .get("oci_catalog_review")
            .is_some_and(Value::is_string)
            || draft.get("opaque_input").is_some_and(Value::is_object)
        {
            let program = draft["program"].as_str().ok_or("missing Program name")?;
            let cell = draft["cell"].as_str().ok_or("missing Cell name")?;
            let authority = crate::director::VerifiedStateLease::acquire(&self.state, false)?;
            if authority.identity != self.identity {
                return Err("Director identity changed before drafting".into());
            }
            Ledger::open_director_read_only(&authority.path)?
                .require_cell(crate::ledger::Scope { program, cell })?;
        }
        self.propose_inline_draft("assignment-preview", "assignment", Vec::new(), &bytes)
    }

    fn propose_inline_draft(
        &mut self,
        command: &'static str,
        kind: &'static str,
        mut args: Vec<String>,
        bytes: &[u8],
    ) -> Result<Value> {
        if self.proposal.is_some() {
            return Err("one plan preview per chat turn is supported".into());
        }
        let mut staged = tempfile::Builder::new()
            .prefix(&format!("{kind}-draft-"))
            .suffix(".json")
            .permissions(fs::Permissions::from_mode(0o600))
            .tempfile_in(&self.directory)?;
        staged.write_all(bytes)?;
        staged.as_file().sync_all()?;
        let path = staged.path().to_path_buf();
        let arg = path
            .to_str()
            .ok_or("invalid private draft path")?
            .to_owned();
        args.push(arg);
        let plan = Plan {
            title: format!("Prepare a private {kind} preview"),
            actions: vec![Action {
                id: command.into(),
                command: command.into(),
                args,
                after: Vec::new(),
                reveal: false,
                manual_budget_max: None,
                notify: true,
            }],
            files: BTreeMap::from([(path.clone(), digest_hex(&Sha256::digest(bytes)))]),
            conversational: false,
            research_receipts: Vec::new(),
        };
        let mut pending = Pending::decode(
            serde_json::to_vec(&plan)?,
            None,
            &self.state,
            self.identity,
            self.route,
        )?;
        staged.keep()?;
        pending.private_draft = Some(path);
        self.audit(json!({"event":"plan_proposed","plan":pending.digest,"actions":1}))?;
        self.proposal = Some(pending);
        self.turn.proposed = true;
        Ok(
            json!({"status":"awaiting_director_confirmation","effect":"preview_only",
            "notice":"The Director sees the pinned draft privately. Confirmation only runs the preview. A later exact approval is still needed."}),
        )
    }

    fn propose_program_setup(&mut self, program: String, cells: Vec<String>) -> Result<Value> {
        let valid = |name: &str| {
            !name.is_empty()
                && name.len() <= 120
                && name.trim() == name
                && !name.chars().any(char::is_control)
                && !name.starts_with('@')
        };
        if !valid(&program)
            || !(1..MAX_ACTIONS).contains(&cells.len())
            || cells.iter().any(|cell| !valid(cell))
            || cells.iter().collect::<BTreeSet<_>>().len() != cells.len()
        {
            return Err("setup requires a Program and distinct bounded Cell names".into());
        }
        let mut actions = Vec::with_capacity(cells.len() + 1);
        let step = |id: String, command: &str, args: Vec<String>, after: Vec<String>| Action {
            id,
            command: command.into(),
            args,
            after,
            reveal: true,
            manual_budget_max: None,
            notify: false,
        };
        actions.push(step(
            "program".into(),
            "program-create",
            vec![program.clone()],
            vec![],
        ));
        for (index, cell) in cells.into_iter().enumerate() {
            actions.push(step(
                format!("cell-{}", index + 1),
                "cell-create",
                vec![program.clone(), cell],
                vec!["program".into()],
            ));
        }
        self.propose(Some(PlanProposal {
            title: format!("Set up Program and Cells for {program}"),
            actions,
            files: Vec::new(),
        }))
    }

    fn propose_clean_room_intake(
        &mut self,
        program: String,
        research_cell: String,
        implementation_cell: String,
        path: String,
    ) -> Result<Value> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err("clean-room intake planning requires Linux x86-64".into());
        }
        let instruction = self
            .instruction
            .as_deref()
            .ok_or("clean-room intake needs a Director brief")?;
        if requests_shared_hangar(instruction) {
            return Err("Legacy binary intake is not a shared Hangar action. Use propose_assignment_preview with the exact existing draft.".into());
        }
        if !requests_legacy_research(instruction) || !path_in_instruction(instruction, &path) {
            return Err("name the exact reference path in the current clean-room brief".into());
        }
        for name in [&program, &research_cell, &implementation_cell] {
            super::organization_name(OsStr::new(name))?;
        }
        if research_cell.eq_ignore_ascii_case(&implementation_cell) {
            return Err(
                "clean-room intake requires separate Research and Implementation Cells".into(),
            );
        }
        let reference = PathBuf::from(path);
        let metadata = fs::symlink_metadata(&reference)?;
        if reference.canonicalize()? != reference
            || !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.len() > crate::research_reference::MAX_RESEARCH_REFERENCE_BYTES as u64
        {
            return Err(
                "clean-room intake requires an exact regular binary path with no links".into(),
            );
        }
        let mut magic = [0; 4];
        open(&reference)?.read_exact(&mut magic)?;
        if &magic != b"\x7fELF" {
            return Err(
                "clean-room intake expects an ELF reference. No preview was registered.".into(),
            );
        }
        let mut random = [0; 4];
        getrandom::fill(&mut random).map_err(std::io::Error::other)?;
        let assignment = (u32::from_be_bytes(random) & 0x7fff_ffff).max(1);
        let mut draft = tempfile::Builder::new()
            .prefix("clean-room-intake-")
            .suffix(".json")
            .tempfile_in(&self.directory)?;
        serde_json::to_writer_pretty(
            &mut draft,
            &json!({
                "program": program,
                "cell": research_cell,
                "assignment": assignment,
                "name": "reference",
                "revision": 1,
                "expires_at": now() + 3600,
            }),
        )?;
        draft.as_file().sync_all()?;
        let draft_digest = file_digest(draft.path())?;
        let reference_digest = file_digest(&reference)?;
        let str_arg = |path: &Path| -> Result<String> {
            path.to_str()
                .map(str::to_owned)
                .ok_or_else(|| "clean-room input path is not UTF-8".into())
        };
        let step = |id: &str, command: &str, args: Vec<String>, after: &[&str]| Action {
            id: id.into(),
            command: command.into(),
            args,
            after: after.iter().map(|id| (*id).into()).collect(),
            reveal: false,
            manual_budget_max: None,
            notify: command == "clean-room-reference-preview",
        };
        let plan = Plan {
            title: format!("Prepare clean-room intake for {program}"),
            actions: vec![
                step("program", "program-create", vec![program.clone()], &[]),
                step(
                    "research",
                    "cell-create",
                    vec![program.clone(), research_cell],
                    &["program"],
                ),
                step(
                    "implementation",
                    "cell-create",
                    vec![program, implementation_cell],
                    &["program"],
                ),
                step(
                    "reference-review",
                    "clean-room-reference-preview",
                    vec![str_arg(draft.path())?, str_arg(&reference)?],
                    &["research", "implementation"],
                ),
            ],
            files: BTreeMap::from([
                (draft.path().to_owned(), draft_digest),
                (reference, reference_digest),
            ]),
            conversational: false,
            research_receipts: Vec::new(),
        };
        let pending = Pending::decode(
            serde_json::to_vec(&plan)?,
            None,
            &self.state,
            self.identity,
            self.route,
        )?;
        draft.keep()?;
        self.audit(json!({"event":"plan_proposed","plan":pending.digest,"actions":4}))?;
        self.proposal = Some(pending);
        self.turn.proposed = true;
        Ok(json!({
            "effect":"preview_only",
            "status":"awaiting_director_confirmation",
            "research_assignment":assignment,
            "notice":"After confirmation the plan can create the two Cells and produce a private reference preview. It never admits or runs the reference.",
        }))
    }

    fn action(&mut self, call: &Call) -> Result<Value> {
        if call.action == "list"
            && call.id.is_none()
            && call.request.is_none()
            && call.total.is_none()
        {
            let items: Vec<_> = self
                .plan
                .actions
                .iter()
                .map(|step| {
                    json!({
                        "id":step.id,"command":step.command,"after":step.after,
                        "status":self.jobs.get(&step.id).map_or("available", |job| match job.exit {
                            None => "running", Some(0) => "succeeded", Some(_) => "failed",
                        })
                    })
                })
                .collect();
            let probe_next = self.plan.actions.iter().find(|step| {
                matches!(
                    step.command.as_str(),
                    "clean-room-reference-approve"
                        | "clean-room-observation-preview"
                        | "clean-room-observation-run"
                        | "clean-room-prepared-observation-preview"
                        | "clean-room-prepared-observation-run"
                        | "clean-room-package-request"
                        | "clean-room-spec-run"
                ) && self.jobs.get(&step.id).and_then(|job| job.exit) == Some(0)
            });
            let mut listing = json!({"effect":"read_only","plan":self.plan.title,"actions":items});
            if let Some(step) = probe_next {
                listing["next_clean_room_draft"] = json!({
                    "tool":"area51_operate",
                    "arguments":{"action":"draft_clean_room_probes",
                        "probe_plan":{"approval_step":step.id,"probes":[{"args":[]}]}},
                    "note":"Example call shape. Replace the example with your proposed bounded probes. Only a fresh Director instruction may draft them. A further round retains earlier observations in this same Research scope. Tell the Director a plan exists only if the tool returns awaiting_director_confirmation."
                });
            }
            return Ok(listing);
        }
        if call.action == "list" {
            return Err("list takes no handles. Use {\"action\":\"list\"} for approved plan actions or do/list_programs for Programs.".into());
        }
        let id = call.id.as_deref().ok_or("operator action ID required")?;
        let step = self
            .plan
            .actions
            .iter()
            .find(|step| step.id == id)
            .ok_or("action was not authorized in this plan")?;
        match (call.action.as_str(), call.request, call.total) {
            ("start", None, None) => {
                if prefix(&step.command).is_some_and(|argv| {
                    matches!(argv, [command, mode, ..] if crate::cli_help::retired_research_provisioning(command, mode))
                }) {
                    return Err(crate::cli_help::RESEARCH_PROVISIONING_RETIRED.into());
                }
                if self.instruction.as_deref().is_some_and(review_only) {
                    return Err(
                        "The current Director message requests review only. Nothing was started."
                            .into(),
                    );
                }
                check_files(&self.plan)?;
                if self.jobs.contains_key(id) {
                    return Err("action is one-use; inspect status instead".into());
                }
                if step
                    .after
                    .iter()
                    .any(|dep| self.jobs.get(dep).and_then(|job| job.exit) != Some(0))
                {
                    return Err("required predecessor has not succeeded".into());
                }
                let output = self.directory.join(format!("{id}.stdout"));
                let writer = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&output)?;
                let errors = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(self.directory.join(format!("{id}.stderr")))?;
                self.audit(json!({"event":"dispatch","id":id,"command":step.command}))?;
                let child = Command::new(std::env::current_exe()?)
                    .arg("__director-operator-job")
                    .arg(&self.state)
                    .arg(
                        self.directory
                            .file_name()
                            .ok_or("invalid operator directory")?,
                    )
                    .arg(id)
                    .process_group(0)
                    .stdin(Stdio::null())
                    .stdout(writer)
                    .stderr(errors)
                    .spawn();
                if let Err(error) = child.as_ref() {
                    write_record(&self.directory.join(format!("{id}.exit.json")), 1)?;
                    self.jobs.insert(
                        id.into(),
                        Job {
                            child: None,
                            output,
                            exit: Some(1),
                        },
                    );
                    return Err(error.to_string().into());
                }
                self.jobs.insert(
                    id.into(),
                    Job {
                        child: Some(child?),
                        output,
                        exit: None,
                    },
                );
                self.turn.started += 1;
                Ok(
                    json!({"id":id,"status":"started","next":"Continue ready approved actions or return. AREA51 will alert you when a worker needs attention."}),
                )
            }
            ("status", None, None) => {
                let job = self.jobs.get(id).ok_or("action has not started")?;
                let mut pending = if job.exit.is_none() {
                    if let Some((assignment, execution)) = repository_run(step, job)? {
                        Ledger::open_director_read_only(&self.state)?
                            .operator_pending_budget(execution, assignment)?
                    } else {
                        None
                    }
                } else {
                    None
                };
                if !step.reveal
                    && step.manual_budget_max.is_none()
                    && let Some(Value::Object(item)) = pending.as_mut()
                {
                    item.remove("justification");
                }
                let mut status = json!({"id":id,"status":job.exit.map_or("running",|s| if s==0 {"succeeded"} else {"failed"}),"exit":job.exit,
                    "pending_budget":pending,"output":if step.reveal { tail(&job.output)? } else { String::new() },
                    "error":if step.reveal { tail(&self.directory.join(format!("{id}.stderr")))? } else { String::new() }});
                if step.command == "oci-offline-catalog-approve" && job.exit == Some(0) {
                    let bytes = crate::director_assignment::read_file(&job.output, 256)?;
                    let pin = std::str::from_utf8(&bytes)?
                        .strip_prefix("Approved synthetic OCI catalog review ")
                        .and_then(|value| value.strip_suffix('\n'))
                        .filter(|value| {
                            self.plan
                                .files
                                .get(Path::new(&step.args[5]))
                                .map(String::as_str)
                                == Some(*value)
                        })
                        .ok_or("OCI approval result did not match its exact review")?;
                    status["oci_catalog_review"] = json!(pin);
                }
                if let Some(blocker) = clean_room_runtime_blocker(&step.command, job.exit, || {
                    crate::host::probe().is_ok()
                }) {
                    status["environment_blocker"] = json!(blocker);
                }
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                if step.command == "clean-room-verify-run"
                    && job.exit.is_some()
                    && let Some(review) = step
                        .args
                        .last()
                        .and_then(|p| self.plan.files.get(Path::new(p)))
                    && let Ok(report) = crate::director_assignment::read_file(
                        &self.directory.join(format!("{id}.receipt.json")),
                        MAX_INLINE_CLEAN_ROOM_REVIEW_BYTES,
                    )
                    && let Some(verdict) = Ledger::open_director_read_only(&self.state)?
                        .clean_room_operator_verdict(
                            self.identity,
                            review,
                            Sha256::digest(report).into(),
                        )?
                {
                    status["assembly_verdict"] = json!(verdict);
                    return Ok(status);
                }
                Ok(status)
            }
            ("approve_budget", Some(request), Some(total)) => {
                let cap = step
                    .manual_budget_max
                    .ok_or("this plan does not delegate manual approval on that action")?;
                if total > cap || self.jobs.get(id).is_none_or(|job| job.exit.is_some()) {
                    return Err(
                        "token request is outside this action's active approved limits".into(),
                    );
                }
                let assignment = step.args[0].parse()?;
                let execution = repository_execution(&self.jobs[id].output, assignment)?
                    .ok_or("cannot identify the reviewed running execution")?;
                super::with_verified_state(&self.state, true, |state, identity| {
                    if identity != self.identity {
                        return Err("Director identity changed".into());
                    }
                    Ledger::open_for_launch(state)?
                        .decide_operator_budget_request(execution, assignment, request, total)
                })?;
                Ok(json!({"id":id,"approved_request":request,"total":total}))
            }
            _ => Err("invalid operator action or arguments".into()),
        }
    }
}

impl Action {
    fn private_receipt(&self) -> bool {
        self.command.starts_with("clean-room-") && self.command.ends_with("-run")
    }

    fn watches(&self) -> bool {
        self.notify
            || self.private_receipt()
            || shared_action(&self.command)
            || matches!(
                self.command.as_str(),
                "repository-run"
                    | "commission"
                    | "assembly-run"
                    | "repository-assembly-run"
                    | "contractor-run"
                    | "claude-assignment-run"
                    | "checkpoint-resume"
            )
    }
}

fn repository_run(step: &Action, job: &Job) -> Result<Option<(u32, i64)>> {
    if step.command != "repository-run" {
        return Ok(None);
    }
    repository_run_identity(step, job)
}

fn repository_run_identity(step: &Action, job: &Job) -> Result<Option<(u32, i64)>> {
    let assignment = step
        .args
        .first()
        .ok_or("operator repository action missing Assignment")?
        .parse()?;
    let execution = if step.command == "repository-clearance-check" {
        execution_from_receipt(
            &job.output,
            assignment,
            "Started repository Clearance check execution ",
        )?
    } else {
        repository_execution(&job.output, assignment)?
    };
    Ok(execution.map(|execution| (assignment, execution)))
}

// A short-lived supervisor preserves the exact exit result even if the UI exits.
// It never invokes a shell, reads a model response, or changes the reviewed argv.
pub(crate) fn run_job(state: &Path, directory: &OsStr, name: &OsStr) -> Result<()> {
    let dirname = directory.to_str().ok_or("invalid operator directory")?;
    let name = name
        .to_str()
        .filter(|id| identifier(id))
        .ok_or("invalid operator action")?;
    let directory = operator_directory(state, dirname)?;
    let exit_path = directory.join(format!("{name}.exit.json"));
    if super::open_record(&directory.join(format!("{name}.stdout")))?.is_none() {
        return Err("operator action has no dispatch record".into());
    }
    // O_EXCL is cross-process protection against a second launch of the same action.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(format!("{name}.started")))?;
    let attempted = (|| -> Result<i32> {
        let mut process = super::with_verified_state(state, false, |state, id| {
            let grant = match read_record::<Grant>(&state.join(ACTIVE))? {
                Some(grant) if grant.directory == dirname => grant,
                _ => read_record::<Grant>(&state.join(DIRECT))?.ok_or("operator grant revoked")?,
            };
            if grant.directory != dirname || grant.expires <= now() {
                return Err("operator grant expired or replaced".into());
            }
            if id != grant.identity {
                return Err("Director identity changed".into());
            }
            let plan = Pending::read(
                &directory.join("plan.json"),
                state,
                grant.identity,
                grant.route,
            )?;
            if plan.digest != grant.digest {
                return Err("stored operator plan differs from its exact approval".into());
            }
            let step = if plan.plan.conversational {
                read_direct_action(&directory, name)?.ok_or("unapproved conversation action")?
            } else {
                plan.plan
                    .actions
                    .iter()
                    .find(|step| step.id == name)
                    .cloned()
                    .ok_or("unapproved operator action")?
            };
            if step.command.starts_with("clean-room-") || shared_action(&step.command) {
                check_files(&plan.plan)?;
            }
            for dep in &step.after {
                if read_record::<i32>(&directory.join(format!("{dep}.exit.json")))? != Some(0) {
                    return Err("prerequisite did not complete".into());
                }
            }
            let mut args: Vec<_> = step
                .args
                .iter()
                .map(|arg| {
                    arg.strip_prefix('@').map_or_else(
                        || PathBuf::from(arg),
                        |id| directory.join(format!("{id}.stdout")),
                    )
                })
                .collect();
            if step.command == "source-publish-opaque" {
                let digest = plan
                    .plan
                    .files
                    .get(Path::new(&step.args[2]))
                    .ok_or("opaque input lost its pin")?;
                args.push(PathBuf::from(digest));
            }
            // Only this wrapper supplies a destination. A model cannot redirect
            // clean-room evidence or use an unreviewed predecessor as approval.
            if step.private_receipt() {
                args.push(directory.join(format!("{name}.receipt.json")));
            }
            Ok(Command::new(std::env::current_exe()?)
                .args(prefix(&step.command).ok_or("unapproved operator command")?)
                .arg(state)
                .args(args)
                .stdin(Stdio::null())
                .spawn()?)
        })?;
        let status = process.wait()?;
        Ok(status.code().unwrap_or(1))
    })();
    write_record(&exit_path, attempted.as_ref().copied().unwrap_or(1))?;
    attempted.map(|_| ())
}

fn repository_execution(path: &Path, assignment: u32) -> Result<Option<i64>> {
    execution_from_receipt(path, assignment, "Started repository execution ")
}

fn execution_from_receipt(path: &Path, assignment: u32, prefix: &str) -> Result<Option<i64>> {
    let mut body = Vec::new();
    open(path)?.take(16 * 1024).read_to_end(&mut body)?;
    let suffix = format!(" for synthetic Assignment {assignment}.");
    Ok(String::from_utf8_lossy(&body).lines().find_map(|line| {
        line.strip_prefix(prefix)?
            .strip_suffix(&suffix)?
            .parse::<i64>()
            .ok()
            .filter(|id| *id > 0)
    }))
}

fn tail(path: &Path) -> Result<String> {
    let mut file = open(path)?;
    let bytes = file.metadata()?.len();
    file.seek(SeekFrom::Start(bytes.saturating_sub(MAX_RESULT_BYTES)))?;
    let mut result = Vec::new();
    file.take(MAX_RESULT_BYTES).read_to_end(&mut result)?;
    Ok(String::from_utf8_lossy(&result).into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn direct_assignment_preview_uses_console_state_and_pins_only_the_named_draft()
    -> crate::Result<()> {
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        let draft = folder.path().join("assignment.json");
        std::fs::write(&draft, b"{}")?;
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        let request = serde_json::json!({"action":"do","operation":{"command":"propose_assignment_preview","path":draft}});
        operator.set_instruction(Some("Preview a repository Assignment"));
        assert!(operator.invoke(&request.to_string()).is_err());
        operator.set_instruction(Some(&format!(
            "Preview the repository Assignment draft {}.",
            draft.display()
        )));
        assert!(
            operator
                .invoke(&request.to_string())?
                .contains("awaiting_director_confirmation")
        );
        let proposal = operator.take_proposal().unwrap();
        assert_eq!(proposal.plan.actions.len(), 1);
        assert!(proposal.confirmed_private_previews().is_none());
        assert_eq!(proposal.plan.actions[0].args, vec![draft.to_string_lossy()]);
        assert!(!proposal.plan.actions[0].reveal);
        assert_eq!(proposal.plan.files.keys().collect::<Vec<_>>(), vec![&draft]);
        assert!(operator.jobs.is_empty());
        Ok(())
    }

    #[test]
    fn automatically_dispatched_assembly_batch_requires_only_private_previews() -> crate::Result<()>
    {
        use super::*;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let case = folder.path().join("synthetic-case.json");
        fs::write(&case, "{}")?;
        let plan = Plan {
            title: "Private Assembly previews".into(),
            actions: ["positive", "negative"]
                .map(|id| Action {
                    id: id.into(),
                    command: "repository-assembly-preview".into(),
                    args: vec![case.to_str().unwrap().into()],
                    after: vec![],
                    reveal: false,
                    notify: true,
                    manual_budget_max: None,
                })
                .into(),
            files: BTreeMap::from([(case.clone(), file_digest(&case)?)]),
            research_receipts: vec![],
            conversational: false,
        };
        let mut pending =
            Pending::decode(serde_json::to_vec(&plan)?, None, &state, identity, [3; 32])?;
        assert_eq!(
            pending.confirmed_private_previews(),
            Some(vec!["positive".into(), "negative".into()])
        );
        pending.plan.actions[1].command = "repository-assembly-run".into();
        assert!(pending.confirmed_private_previews().is_none());
        pending.plan.actions[1].command = "repository-assembly-preview".into();
        pending.plan.actions[1].after.push("positive".into());
        assert!(pending.confirmed_private_previews().is_none());
        pending.plan.actions[1].after.clear();
        pending.plan.actions[1].reveal = true;
        assert!(pending.confirmed_private_previews().is_none());
        Ok(())
    }

    #[test]
    fn inline_repository_draft_is_private_exact_and_has_no_worker_authority() -> crate::Result<()> {
        use serde_json::json;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        let draft = json!({"program":"Synthetic","cell":"Build","assignment":123,
            "inputs":[{"name":"fixture.rs","revision":1,"path":"src/fixture.rs"}],
            "output":"src/fixture.rs","output_revision":2,"brief":"synthetic inline brief"});
        let request = |draft| {
            json!({"action":"do","operation":{
            "command":"propose_assignment_preview","draft":draft}})
            .to_string()
        };
        assert!(operator.invoke(&request(draft.clone())).is_err());
        operator.set_instruction(Some("Draft the ordinary repository Assignment privately."));
        let mut wrong = draft.clone();
        wrong["host_path"] = json!("/var/private");
        assert!(operator.invoke(&request(wrong)).is_err());
        let mut wrong = draft.clone();
        wrong["inputs"][0]["path"] = json!("../../fixture.rs");
        assert!(operator.invoke(&request(wrong)).is_err());
        let mut wrong = draft.clone();
        wrong["brief"] = json!("x".repeat(32 * 1024));
        assert!(operator.invoke(&request(wrong)).is_err());
        let response = operator.invoke(&request(draft))?;
        assert!(response.contains("awaiting_director_confirmation"));
        assert!(!response.contains("synthetic inline brief"));
        let mut pending = operator.take_proposal().expect("private draft proposal");
        assert_eq!(
            pending.confirmed_private_previews(),
            Some(vec!["assignment-preview".into()])
        );
        pending.plan.actions[0].command = "assignment-approve".into();
        assert!(pending.confirmed_private_previews().is_none());
        pending.plan.actions[0].command = "assignment-preview".into();
        let staged = pending.private_draft.as_ref().unwrap();
        assert_eq!(staged.parent(), Some(operator.directory()));
        assert_eq!(pending.plan.actions[0].command, "assignment-preview");
        assert_eq!(
            pending.plan.files.get(staged),
            Some(&super::file_digest(staged)?)
        );
        assert!(!pending.plan.actions[0].reveal);
        assert!(operator.jobs.is_empty());
        let mut display = Vec::new();
        pending.write_review(&mut display)?;
        assert!(String::from_utf8(display)?.contains("synthetic inline brief"));
        std::fs::write(staged, b"{}")?;
        assert!(pending.write_review(&mut Vec::new()).is_err());
        let fingerprint = pending.digest.clone();
        assert!(pending.authorize(&fingerprint, [4; 32]).is_err());
        Ok(())
    }

    #[test]
    fn dedicated_assignment_draft_action_uses_the_catalog_shape() -> crate::Result<()> {
        use serde_json::json;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        let catalog = super::operator_catalog(Some("Show shared Hangar commands"));
        let call = catalog["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "assignment-preview")
            .unwrap()["inline_call"]
            .clone();
        assert_eq!(call["action"], "draft_assignment");
        assert!(operator.invoke(&call.to_string()).is_err());
        operator.set_instruction(Some("Draft the Assignment for private review only."));
        let mut mixed = call.clone();
        mixed["id"] = json!("old-approved-action");
        assert!(operator.invoke(&mixed.to_string()).is_err());
        let mut mixed = call.clone();
        mixed["action"] = json!("start");
        assert!(operator.invoke(&mixed.to_string()).is_err());
        assert!(
            operator
                .invoke(&call.to_string())?
                .contains("awaiting_director_confirmation")
        );
        let review = operator.take_proposal().unwrap();
        assert_eq!(review.plan.actions[0].command, "assignment-preview");
        assert!(operator.jobs.is_empty());
        assert!(
            super::declaration(false, false)["function"]["parameters"]["properties"]["assignment_draft"]
                ["properties"]["opaque_input"]["additionalProperties"]
                == false
        );
        Ok(())
    }

    #[test]
    fn model_surface_excludes_legacy_even_when_the_prompt_names_it() -> crate::Result<()> {
        use serde_json::json;
        for conversational in [false, true] {
            let declaration = super::declaration(conversational, false);
            let parameters = &declaration["function"]["parameters"]["properties"];
            assert_eq!(parameters["review_steps"]["type"], "array");
            assert!(
                parameters["action"]["enum"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("review_steps"))
            );
        }
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        operator.set_instruction(Some(
            "Use the legacy Research clean-room compatibility workflow.",
        ));
        let catalog = operator.invoke_model(r#"{"action":"catalog"}"#)?;
        assert!(catalog.contains("draft_assignment"));
        assert!(!catalog.contains("clean-room-reference-preview"));
        assert!(!catalog.contains("propose_clean_room_intake"));
        for denied in [
            json!({"action":"draft_clean_room_probes"}),
            json!({"action":"do","operation":{"command":"propose_clean_room_intake",
                "program":"Example","research_cell":"Research","implementation_cell":"Build","path":"/tmp/x"}}),
            json!({"action":"propose","proposal":{"title":"Legacy","actions":[{"id":"x","command":"clean-room-reference-preview"}]}}),
        ] {
            assert!(operator.invoke_model(&denied.to_string()).is_err());
        }
        assert!(operator.take_proposal().is_none());
        assert!(operator.jobs.is_empty());
        Ok(())
    }

    #[test]
    fn short_model_pins_expand_only_from_unique_current_director_digests() -> crate::Result<()> {
        use serde_json::json;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        let pin = "a1".repeat(32);
        let other = format!("{}{}", &pin[..12], "b".repeat(52));
        let call = json!({"action":"draft_assignment","assignment_draft":{
            "assignment":8,"program":"Example","cell":"Build","brief":"Preview only",
            "inputs":[],"oci_catalog_review":&pin[..12]
        }})
        .to_string();
        operator.set_instruction(Some("Draft my Assignment."));
        assert!(operator.invoke_model(&call).is_err());
        operator.set_instruction(Some(&format!("Use {pin} or {other}.")));
        assert!(operator.invoke_model(&call).is_err());
        operator.set_instruction(Some(&format!("Use {pin}.")));
        assert!(operator.invoke_model(&call).is_err());
        {
            let mut ledger = super::Ledger::create_or_open(&state)?;
            ledger.create_program("Example")?;
            ledger.create_cell("Example", "Build")?;
        }
        let mut conflict: serde_json::Value = serde_json::from_str(&call)?;
        conflict["assignment_draft"]["oci_preapproved_tool"] = json!("inspect.elf-main");
        conflict["assignment_draft"]["opaque_input"] = json!({
            "name":"example.elf","sha256":pin,
            "window":{"offset":0,"length":10},"invocation":{"args":[],"stdin":[]}
        });
        assert!(operator.invoke_model(&conflict.to_string()).is_err());
        assert!(
            operator
                .invoke_model(&call)?
                .contains("awaiting_director_confirmation")
        );
        let plan = operator.take_proposal().unwrap();
        let path = plan.private_draft.as_ref().unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
        assert_eq!(saved["oci_catalog_review"], pin);
        assert!(operator.jobs.is_empty());
        Ok(())
    }

    #[test]
    fn inline_clearance_binds_director_named_ids_without_selecting_artifact_bytes()
    -> crate::Result<()> {
        use serde_json::json;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        let draft = json!({"source_execution":11,"recipient_assignment":22,"first_line":1,
            "line_count":2,"purpose":"Review the spec boundary","expires_at":super::now()+300});
        let catalog = super::catalog_for_surface(Some("Show shared Hangar operations"), false);
        let sample = catalog["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "repository-clearance-preview")
            .expect("spec Clearance catalog entry")["inline_call"]
            .clone();
        let call = |draft| {
            let mut filled = sample.clone();
            filled["operation"]["draft"] = draft;
            filled.to_string()
        };
        operator.set_instruction(Some(
            "Preview Clearance from execution 111 for Assignment 22.",
        ));
        assert!(operator.invoke(&call(draft.clone())).is_err());
        operator.set_instruction(Some(
            "Preview Clearance from execution 11 for Assignment 22.",
        ));
        let mut unknown = draft.clone();
        unknown["content"] = json!("not an allowed release selector");
        assert!(operator.invoke(&call(unknown)).is_err());
        let mut stale = draft.clone();
        stale["expires_at"] = json!(super::now() + 620);
        assert!(operator.invoke(&call(stale)).is_err());
        assert!(!operator.invoke(&call(draft))?.contains("spec boundary"));
        let proposal = operator.take_proposal().unwrap();
        assert_eq!(
            proposal.plan.actions[0].command,
            "repository-clearance-preview"
        );
        assert_eq!(proposal.plan.actions.len(), 1);
        assert!(operator.jobs.is_empty());
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn inline_local_recipient_requires_the_exact_route_and_assignment() -> crate::Result<()> {
        use serde_json::json;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        let pin = "a8".repeat(32);
        let draft = json!({"model_store":"/not-opened-synthetic-store","model":"fixture:1",
            "model_manifest_sha256":pin,"expires_at":super::now()+300,"turn_seconds":60});
        let catalog = super::catalog_for_surface(Some("Show shared Hangar operations"), false);
        let sample = catalog["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "repository-local-preview")
            .expect("offline recipient catalog entry")["inline_call"]
            .clone();
        let call = |draft| {
            let mut filled = sample.clone();
            filled["operation"]["draft"] = draft;
            filled.to_string()
        };
        let mut malformed: serde_json::Value = serde_json::from_str(&call(draft.clone()))?;
        malformed["assignment"] = json!("synthetic-invalid-field-value");
        let rejected = operator
            .invoke_model(&malformed.to_string())
            .unwrap_err()
            .to_string();
        assert!(rejected.contains("put command and its inputs inside operation"));
        assert!(!rejected.contains("synthetic-invalid-field-value"));
        operator.set_instruction(Some("Preview an offline recipient for Assignment 43."));
        assert!(operator.invoke(&call(draft.clone())).is_err());
        operator.set_instruction(Some(&format!(
            "Preview the offline recipient for Assignment 43 with model store /not-opened-synthetic-store, model fixture:1 and manifest {pin}."
        )));
        let mut wrong = draft.clone();
        wrong["model"] = json!("other-recipient:1");
        assert!(operator.invoke(&call(wrong)).is_err());
        assert!(
            !operator
                .invoke(&call(draft))?
                .contains("not-opened-synthetic-store")
        );
        let proposal = operator.take_proposal().unwrap();
        assert_eq!(proposal.plan.actions[0].command, "repository-local-preview");
        assert_eq!(proposal.plan.actions[0].args[0], "43");
        assert_eq!(proposal.plan.actions.len(), 1);
        assert!(operator.jobs.is_empty());
        Ok(())
    }

    #[test]
    fn attached_plan_allows_a_new_preview_but_not_direct_execution() -> crate::Result<()> {
        use serde_json::json;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let route = [4; 32];
        let plan = super::Pending::decode(
            serde_json::to_vec(&json!({
                "title":"A prior phase",
                "actions":[{"id":"setup","command":"program-create","args":["Synthetic"]}]
            }))?,
            None,
            &state,
            id,
            route,
        )?;
        let mut operator = plan.authorize_exact(route)?;
        let request = json!({"action":"do","operation":{"command":"propose_assignment_preview",
            "draft":{"program":"Synthetic","cell":"Build","assignment":70,"inputs":[],
                     "output":"fixture.rs","output_revision":1,"brief":"synthetic next phase"}}});
        assert!(operator.invoke(&request.to_string()).is_err());
        operator.set_instruction(Some("Draft my next Assignment and create Program Extra."));
        assert!(
            operator
                .invoke(
                    &json!({"action":"do","operation":{
            "command":"create_program","program":"Extra"}})
                    .to_string()
                )
                .is_err()
        );
        assert!(
            operator
                .invoke(&request.to_string())?
                .contains("awaiting_director_confirmation")
        );
        assert_eq!(operator.plan.actions[0].id, "setup");
        assert!(operator.jobs.is_empty());
        let tool = super::declaration(false, false);
        let commands = tool["function"]["parameters"]["properties"]["operation"]["properties"]
            ["command"]["enum"].as_array().unwrap();
        assert!(commands.contains(&json!("propose_assignment_preview")));
        assert!(!commands.contains(&json!("create_program")));
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn offline_oci_chat_keeps_preparation_and_exact_cell_review_separate() -> crate::Result<()> {
        use serde_json::json;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        let manifest = format!("sha256:{}", "a1".repeat(32));
        let path = folder.path().join("layout");
        std::fs::create_dir(&path)?;
        let catalog = super::catalog_for_surface(Some("Use the shared Hangar"), false);
        let example = |id: &str| {
            catalog["actions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["id"] == id)
                .unwrap()["inline_call"]
                .clone()
        };
        let mut prepare = example("oci-offline-prepare");
        prepare["proposal"]["actions"][0]["args"] = json!([path, manifest, "linux/amd64"]);
        operator.set_instruction(Some("Prepare an offline OCI image."));
        assert!(operator.invoke_model(&prepare.to_string()).is_err());
        operator.set_instruction(Some(&format!(
            "Prepare offline {} with manifest {manifest}.",
            path.display()
        )));
        let mut wrong = prepare.clone();
        wrong["proposal"]["actions"][0]["args"][1] = json!(format!("{manifest}@hub:foreign"));
        assert!(operator.invoke_model(&wrong.to_string()).is_err());
        let mut mixed = prepare.clone();
        mixed["proposal"]["actions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"extra","command":"program-create","args":["Extra"]}));
        assert!(operator.invoke_model(&mixed.to_string()).is_err());
        assert!(
            operator
                .invoke_model(&prepare.to_string())?
                .contains("awaiting_director_confirmation")
        );
        let waiting = operator.take_proposal().unwrap();
        assert!(waiting.plan.files.is_empty());
        assert!(waiting.confirmed_private_previews().is_none());
        assert!(operator.jobs.is_empty());

        let mut review = example("oci-offline-catalog-preview");
        review["proposal"]["actions"][0]["args"] =
            json!(["Synthetic", "Build", manifest, "linux/amd64", "1234567"]);
        operator.set_instruction(Some(&format!(
            "Review Program Synthetic Cell Other {manifest} linux/amd64 expiry 1234567."
        )));
        assert!(operator.invoke_model(&review.to_string()).is_err());
        operator.set_instruction(Some(&format!(
            "Review Program Synthetic Cell Build {manifest} linux/amd64 expiry 1234567."
        )));
        assert!(
            operator
                .invoke_model(&review.to_string())?
                .contains("awaiting_director_confirmation")
        );
        let waiting = operator.take_proposal().unwrap();
        assert_eq!(
            waiting.confirmed_private_previews(),
            Some(vec!["catalog-review".into()])
        );
        assert_eq!(
            super::shared_review_consumer("oci-offline-catalog-preview"),
            Some("oci-offline-catalog-approve")
        );
        let mut approval = review;
        approval["proposal"]["actions"][0]["command"] = json!("oci-offline-catalog-approve");
        approval["proposal"]["actions"][0]["args"]
            .as_array_mut()
            .unwrap()
            .push(json!("/tmp/unpinned-review"));
        assert!(operator.invoke_model(&approval.to_string()).is_err());
        assert!(operator.jobs.is_empty());
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn typed_opaque_source_proposal_pins_only_the_director_named_input() -> crate::Result<()> {
        use serde_json::json;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        let input = folder.path().join("sample.bin");
        std::fs::write(&input, b"opaque-draft-canary\0")?;
        crate::director::report(Some(&state), true)?;
        let id = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = super::Operator::standard(&state, id, [4; 32])?.unwrap();
        let call = json!({"action":"do","operation":{"command":"propose_opaque_source",
            "program":"Synthetic","cell":"Analysis","path":input}})
        .to_string();
        operator.set_instruction(Some("Propose opaque admission to Synthetic Cell Analysis."));
        assert!(operator.invoke(&call).is_err());
        operator.set_instruction(Some(&format!(
            "Propose {} to Synthetic Cell Other.",
            input.display()
        )));
        assert!(operator.invoke(&call).is_err());
        operator.set_instruction(Some(&format!(
            "Propose {} to Synthetic Cell Analysis.",
            input.display()
        )));
        let output = operator.invoke(&call)?;
        assert!(output.contains("awaiting_director_confirmation"));
        assert!(!output.contains("opaque-draft-canary"));
        let plan = operator.take_proposal().unwrap();
        assert_eq!(plan.plan.actions[0].command, "source-publish-opaque");
        assert!(!plan.plan.actions[0].reveal);
        assert_eq!(
            plan.plan.files.get(&input),
            Some(&super::file_digest(&input)?)
        );
        assert!(operator.jobs.is_empty());
        Ok(())
    }
    #[test]
    fn shared_hangar_plan_rejects_unreviewed_args_and_raw_output() -> crate::Result<()> {
        use serde_json::json;
        let state = tempfile::tempdir()?;
        let file = state.path().join("draft.json");
        std::fs::write(&file, b"{}")?;
        let path = file.to_str().unwrap();
        let digest = super::file_digest(&file)?;
        let plan = |step| json!({"title":"Synthetic shared Hangar","actions":[step],"files":{path:digest}});
        let verify = |value| {
            super::Pending::decode(
                serde_json::to_vec(&value)?,
                None,
                state.path(),
                [1; 16],
                [2; 32],
            )
        };
        assert!(
            verify(plan(
                json!({"id":"p","command":"assignment-preview","args":[path]})
            ))
            .is_ok()
        );
        assert!(
            verify(plan(
                json!({"id":"p","command":"assignment-preview","args":[path],"reveal":true})
            ))
            .is_err()
        );
        assert!(verify(plan(json!({"id":"q","command":"repository-implementation-fixture","args":["42","--other"]}))).is_err());
        assert!(verify(plan(json!({"id":"a","command":"implementation-release-approve","args":["1","2","/tmp/unpinned"]}))).is_err());
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let pin = "ab".repeat(32);
            assert!(
                verify(plan(
                    json!({"id":"cp","command":"contractor-oci-preview","args":["42",&pin]})
                ))
                .is_ok()
            );
            assert!(verify(plan(json!({"id":"cr","command":"contractor-oci-run","args":["42",&pin],"reveal":true}))).is_err());
            assert!(verify(plan(json!({"id":"cr","command":"contractor-oci-run","args":["42","debian:stable-slim"]}))).is_err());
            assert!(verify(plan(json!({"id":"ca","command":"contractor-oci-approve","args":["42",&pin,"/tmp/unpinned"]}))).is_err());
            assert!(verify(plan(json!({"id":"pc","command":"oci-package-preview","args":["Synthetic","Build",&pin,path]}))).is_ok());
            assert!(verify(plan(json!({"id":"pa","command":"oci-package-acquire","args":["Synthetic","Build",&pin,"unreviewed",path]}))).is_err());
            assert!(verify(plan(json!({"id":"pr","command":"oci-package-prepare","args":["Synthetic","Build",&pin,path,"/tmp/unpinned"]}))).is_err());
            assert!(verify(plan(json!({"id":"pr","command":"oci-package-prepare","args":["Synthetic","Build",&pin,path,path],"reveal":true}))).is_err());
            assert!(verify(plan(json!({"id":"pc","command":"oci-package-catalog-preview","args":["Synthetic","Build",&pin,"0"]}))).is_err());
            let prepare = json!({"id":"dp","command":"oci-default-prepare","args":["Synthetic Program","Build"]});
            let preparation: super::Action = serde_json::from_value(prepare.clone())?;
            assert!(verify(plan(prepare)).is_ok());
            assert!(super::require_public_default_prepare(
                "Prepare Debian Stable Slim from Docker Hub for \"Synthetic Program\", Cell Build.",
                &preparation,
            ).is_ok());
            for wrong in [
                "Tell me about Debian Stable Slim on Docker Hub for Synthetic Program and Build.",
                "Do not prepare Debian stable-slim from Docker Hub for Synthetic Program and Build.",
                "Prepare Debian Stable Slim from Docker Hub for Synthetic Programs and Build.",
                "Prepare Debian Stable Slim for Synthetic Program and Build offline-only.",
            ] {
                assert!(super::require_public_default_prepare(wrong, &preparation).is_err());
            }
            assert_eq!(
                super::shared_review_consumer("oci-default-catalog-preview"),
                Some("oci-default-catalog-approve")
            );
            assert!(verify(plan(json!({"id":"dp","command":"oci-default-catalog-preview","args":["Synthetic","Build","123"]}))).is_ok());
            assert!(verify(plan(json!({"id":"dp","command":"oci-default-catalog-preview","args":["Synthetic","Build","0"]}))).is_err());
            assert!(verify(plan(json!({"id":"da","command":"oci-default-catalog-approve","args":["Synthetic","Build","123","/tmp/unpinned"]}))).is_err());
            assert!(verify(plan(json!({"id":"da","command":"oci-default-catalog-approve","args":["Synthetic","Build","123",path],"reveal":true}))).is_err());
            assert!(verify(plan(json!({"id":"da","command":"oci-default-catalog-approve","args":["Synthetic","Build","123",path]}))).is_ok());
            assert!(
                verify(plan(
                    json!({"id":"lp","command":"repository-local-preview","args":["42",path]})
                ))
                .is_ok()
            );
            assert!(
                verify(plan(
                    json!({"id":"lp","command":"repository-local-preview","args":["0",path]})
                ))
                .is_err()
            );
            assert!(verify(plan(json!({"id":"lr","command":"repository-local-run","args":["42",path,"/tmp/unpinned"]}))).is_err());
            assert!(verify(plan(json!({"id":"lr","command":"repository-local-run","args":["42",path,path],"reveal":true}))).is_err());
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        {
            let pin = "ab".repeat(32);
            assert!(
                verify(plan(
                    json!({"id":"cp","command":"claude-oci-preview","args":["42",&pin]})
                ))
                .is_ok()
            );
            assert!(
                verify(plan(
                    json!({"id":"cr","command":"claude-oci-run","args":["42",&pin],"reveal":true})
                ))
                .is_err()
            );
            assert!(
                verify(plan(
                    json!({"id":"cr","command":"claude-oci-run","args":["42","debian:stable-slim"]})
                ))
                .is_err()
            );
            assert!(verify(plan(json!({"id":"ca","command":"claude-oci-approve","args":["42",&pin,"/tmp/unpinned"]}))).is_err());
        }
        let scoped = super::operator_catalog(Some("Show the shared Hangar actions for clean-room"));
        assert_eq!(scoped["scope"], "shared Hangar workflow");
        assert!(
            scoped["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == "implementation-release-preview")
        );
        assert_eq!(
            scoped["actions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == "repository-local-preview"
                    && row["consumes_review_with"] == "repository-local-run"),
            cfg!(all(target_os = "linux", target_arch = "x86_64")),
        );
        assert!(
            scoped["actions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| !row["id"].as_str().unwrap().starts_with("clean-room-"))
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn direct_package_preview_pins_scope_and_never_runs_or_approves() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        let draft = folder.path().join("recipe.json");
        fs::write(&draft, b"{}")?;
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = Operator::standard(&state, identity, [4; 32])?.unwrap();
        let parent = "ab".repeat(32);
        let request = json!({"action":"do","operation":{"command":"propose_oci_package_preview",
            "program":"Synthetic", "cell":"Build", "parent_review":parent, "path":draft}})
        .to_string();
        operator.set_instruction(Some(&format!(
            "Preview recipe {} for Synthetic and Sibling against {parent}.",
            draft.display()
        )));
        assert!(operator.invoke(&request).is_err());
        operator.set_instruction(Some(&format!(
            "Preview recipe {} for Synthetic and Build.",
            draft.display()
        )));
        assert!(operator.invoke(&request).is_err());
        operator.set_instruction(Some(&format!(
            "Preview recipe {} for Synthetic and Build against {parent}.",
            draft.display()
        )));
        assert!(
            operator
                .invoke(&request)?
                .contains("awaiting_director_confirmation")
        );
        let proposal = operator.take_proposal().unwrap();
        assert_eq!(proposal.plan.actions.len(), 1);
        assert_eq!(proposal.plan.actions[0].command, "oci-package-preview");
        assert_eq!(proposal.plan.files.keys().collect::<Vec<_>>(), vec![&draft]);
        assert!(operator.jobs.is_empty());
        assert!(!state.join("oci-package-build-v1").exists());
        Ok(())
    }

    #[test]
    fn a_clean_room_brief_gets_a_compact_discovery_catalog() {
        let ordinary =
            super::operator_catalog(Some("Plan a clean-room rewrite for the approved sample."));
        assert_eq!(ordinary["scope"], "shared Hangar workflow");
        assert!(ordinary["capabilities"].get("clean_room").is_none());
        assert!(
            ordinary["actions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|action| !action["id"].as_str().unwrap().starts_with("clean-room-"))
        );
        let scoped = super::operator_catalog(Some(
            "Plan a legacy clean-room rewrite for the approved sample.",
        ));
        let general = super::operator_catalog(None);
        assert_eq!(scoped["scope"], "clean-room workflow");
        assert!(scoped["capabilities"]["clean_room"].is_object());
        assert!(
            scoped["capabilities"]
                .get("native_repository_worker")
                .is_none()
        );
        assert!(
            scoped["actions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|action| { action["id"].as_str().unwrap().starts_with("clean-room-") })
        );
        assert!(scoped.to_string().len() < general.to_string().len());
        let ordinary_tool = super::declaration(true, false);
        let legacy_tool = super::declaration(true, true);
        assert!(
            ordinary_tool
                .to_string()
                .contains("propose_oci_package_preview")
        );
        assert!(
            !ordinary_tool
                .to_string()
                .contains("draft_clean_room_probes")
        );
        assert!(legacy_tool.to_string().contains("draft_clean_room_probes"));
        assert!(ordinary_tool.to_string().len() < legacy_tool.to_string().len());
    }
    #[test]
    fn disclosure_to_public_image_discovery_is_bound_to_exact_human_terms() -> crate::Result<()> {
        let lookup = crate::oci_registry::Discovery::parse("search", &["library", "debian"])?;
        assert!(
            super::require_public_discovery("Find debian in library on Docker Hub.", &lookup)
                .is_ok()
        );
        assert!(
            super::require_public_discovery("What do you know about library debian?", &lookup)
                .is_err()
        );
        assert!(
            super::require_public_discovery("Search for debian on Docker Hub.", &lookup).is_err()
        );
        assert!(
            super::require_public_discovery("Do not search library debian on Docker Hub.", &lookup)
                .is_err()
        );
        assert!(
            super::require_public_discovery(
                "Search library debian-private on Docker Hub.",
                &lookup
            )
            .is_err()
        );
        assert!(
            crate::oci_registry::Discovery::parse("pull", &["debian:stable-slim", "linux/amd64"])
                .is_err()
        );
        Ok(())
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn clean_room_review_shows_exact_inputs_without_disclosing_to_chat() -> Result<()> {
        use super::*;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let draft = folder.path().join("draft.json");
        fs::write(&draft, "{}")?;
        let plan = Plan {
            title: "Synthetic exact preview".into(),
            files: BTreeMap::from([(draft.clone(), file_digest(&draft)?)]),
            actions: vec![Action {
                id: "preview".into(),
                command: "clean-room-reference-preview".into(),
                args: vec![draft.to_str().unwrap().into(); 2],
                after: vec![],
                reveal: false,
                manual_budget_max: None,
                notify: false,
            }],
            conversational: false,
            research_receipts: Vec::new(),
        };
        let route = [3; 32];
        let mut operator =
            Pending::decode(serde_json::to_vec(&plan)?, None, &state, identity, route)?
                .authorize_exact(route)?;
        assert!(
            operator
                .review_clean_room_steps(Some(vec!["preview".into()]))
                .is_err()
        );
        operator.instruction = Some("Show me the exact review.".into());
        assert!(
            operator
                .review_clean_room_steps(Some(vec!["preview".into()]))
                .is_err()
        );
        let output = operator.directory.join("preview.stdout");
        let review = br#"{"private":"confidential synthetic canary"}"#;
        fs::write(&output, review)?;
        operator.jobs.insert(
            "preview".into(),
            Job {
                output: output.clone(),
                exit: Some(0),
                child: None,
            },
        );
        assert!(
            operator
                .review_clean_room_steps(Some(vec!["preview".into(); 2]))
                .is_err()
        );
        let result = operator.review_clean_room_steps(Some(vec!["preview".into()]))?;
        assert!(!result.to_string().contains("canary"));
        let pending = operator.take_proposal().unwrap();
        let mut screen = Vec::new();
        pending.preview_in_chat(&mut screen)?;
        assert!(std::str::from_utf8(&screen)?.contains(std::str::from_utf8(review)?));
        assert_eq!(
            pending.plan.actions[0].command,
            "clean-room-reference-approve"
        );
        assert!(!pending.plan.actions[0].reveal);
        fs::write(&output, "{}")?;
        assert!(pending.preview_in_chat(&mut Vec::new()).is_err());
        assert!(pending.authorize_exact(route).is_err());
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn clean_room_handoff_drafts_bind_the_predecessor_and_keep_inputs_private() -> Result<()> {
        use super::*;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program("Synthetic")?;
        ledger.create_cell("Synthetic", "Research")?;
        ledger.create_cell("Synthetic", "Implementation")?;
        drop(ledger);
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let research = folder.path().join("research.json");
        let implementation = folder.path().join("implementation.json");
        let spec = folder.path().join("spec.md");
        let cases = folder.path().join("cases.json");
        fs::write(
            &research,
            json!({"program":"Synthetic","cell":"Research","assignment":12,"expires_at":now()+600})
                .to_string(),
        )?;
        fs::write(
            &implementation,
            json!({"program":"Synthetic","recipient_assignment":34}).to_string(),
        )?;
        fs::write(&spec, "Director-approved specification canary")?;
        fs::write(
            &cases,
            r#"[{"args":[],"stdin":[],"exit_code":0,"stdout":[91],"stderr":[]}]"#,
        )?;
        let files = [&research, &implementation]
            .into_iter()
            .map(|path| Ok((path.clone(), file_digest(path)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let stage = |id: &str, command: &str, input: &Path| Action {
            id: id.into(),
            command: command.into(),
            args: (0..4)
                .map(|_| input.to_string_lossy().into_owned())
                .collect(),
            after: vec![],
            reveal: false,
            manual_budget_max: None,
            notify: false,
        };
        let plan = Plan {
            title: "Prior Synthetic handoffs".into(),
            files,
            conversational: false,
            research_receipts: Vec::new(),
            actions: vec![
                stage("spec-done", "clean-room-spec-run", &research),
                stage("candidate", "clean-room-clearance-run", &implementation),
            ],
        };
        let mut operator =
            Pending::decode(serde_json::to_vec(&plan)?, None, &state, identity, [2; 32])?
                .authorize_exact([2; 32])?;
        for id in ["spec-done", "candidate"] {
            fs::write(
                operator.directory.join(format!("{id}.receipt.json")),
                b"private receipt canary",
            )?;
            operator.jobs.insert(
                id.into(),
                Job {
                    child: None,
                    output: folder.path().join("unused"),
                    exit: Some(0),
                },
            );
        }
        let digest = "a".repeat(64);
        let clearance = json!({"action":"draft_clean_room_handoff","handoff_plan":{
            "phase":"clearance","step":"spec-done","input":spec,"recipient_cell":"Implementation","revision":1,
            "models":"/tmp/fixture-models","model":"fixture:1","model_sha256":digest,"model_think":false,
        }}).to_string();
        operator.set_instruction(Some("Prepare a Clearance."));
        assert!(operator.invoke(&clearance).is_err());
        operator.set_instruction(Some(&format!(
            "Prepare Clearance for {} with /tmp/fixture-models fixture:1 {digest}",
            spec.display()
        )));
        assert!(
            operator
                .invoke(&clearance.replace("\"Implementation\"", "\"Wrong\""))
                .unwrap_err()
                .to_string()
                .contains("Cell does not exist")
        );
        assert!(
            operator
                .invoke(&clearance.replace("\"Implementation\"", "\"Research\""))
                .unwrap_err()
                .to_string()
                .contains("different Cell")
        );
        let reply = operator.invoke(&clearance)?;
        assert!(!reply.contains("canary"));
        let preview = operator.take_proposal().unwrap();
        let step = &preview.plan.actions[0];
        assert_eq!(step.command, "clean-room-clearance-preview");
        assert!(preview.plan.files.contains_key(&spec));
        let prepared: Value = serde_json::from_slice(&fs::read(&step.args[0])?)?;
        assert_eq!(prepared["source_assignment"], 12);
        assert_eq!(prepared["recipient_cell"], "Implementation");
        assert_eq!(prepared["model_think"], false);
        assert!(!step.reveal);
        let assembly = json!({"action":"draft_clean_room_handoff","handoff_plan":{
            "phase":"assembly","step":"candidate","input":cases,
        }})
        .to_string();
        operator.set_instruction(Some(&format!("Prepare Assembly using {}", cases.display())));
        assert!(!operator.invoke(&assembly)?.contains("canary"));
        let preview = operator.take_proposal().unwrap();
        let step = &preview.plan.actions[0];
        assert_eq!(step.command, "clean-room-verify-preview");
        assert!(preview.plan.files.contains_key(&cases));
        let prepared: Value = serde_json::from_slice(&fs::read(&step.args[0])?)?;
        assert_eq!(prepared["assignment"], 34);
        assert_eq!(prepared["cases"][0]["stdout"], json!([91]));
        assert!(!step.reveal);
        fs::write(&cases, b"[]")?;
        assert!(preview.authorize_exact([2; 32]).is_err());
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn research_spec_drafts_pin_receipts_without_showing_observations_to_chat() -> Result<()> {
        use super::*;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let paths = [
            "intake.json",
            "reference.review",
            "probe.json",
            "probe.review",
        ]
        .map(|name| folder.path().join(name));
        for path in &paths {
            fs::write(path, path.file_name().unwrap().as_encoded_bytes())?;
        }
        let mut files = paths
            .iter()
            .map(|path| Ok((path.clone(), file_digest(path)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let other = folder.path().join("other-intake.json");
        fs::write(&other, b"other approved intake")?;
        files.insert(other.clone(), file_digest(&other)?);
        let step = |id: &str, scope: Option<&str>| {
            let mut args: Vec<_> = paths
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect();
            if let Some(scope) = scope {
                args[0] = scope.into();
            }
            Action {
                id: id.into(),
                command: "clean-room-observation-run".into(),
                args,
                after: vec![],
                reveal: false,
                manual_budget_max: None,
                notify: false,
            }
        };
        let plan = Plan {
            title: "Prior verified observations".into(),
            files,
            conversational: false,
            research_receipts: Vec::new(),
            actions: vec![step("observe", None), step("other-cell", other.to_str())],
        };
        let mut operator =
            Pending::decode(serde_json::to_vec(&plan)?, None, &state, identity, [2; 32])?
                .authorize_exact([2; 32])?;
        for id in ["observe", "other-cell"] {
            fs::write(
                operator.directory.join(format!("{id}.receipt.json")),
                b"private observation canary",
            )?;
            operator.jobs.insert(
                id.into(),
                Job {
                    child: None,
                    output: folder.path().join("unused"),
                    exit: Some(0),
                },
            );
        }
        let model_sha = "a".repeat(64);
        let call = |observation_steps| {
            json!({"action":"draft_clean_room_spec","spec_plan":{
                "observation_steps":observation_steps, "brief":"Write behavioral contract",
                "models":"/tmp/reviewed-models","model":"fixture:1","model_sha256":model_sha,"model_think":true,
            }})
            .to_string()
        };
        operator.set_instruction(Some("Prepare a Research specification."));
        assert!(operator.invoke(&call(vec!["observe"])).is_err());
        operator.set_instruction(Some(&format!(
            "Prepare Research with /tmp/reviewed-models fixture:1 {model_sha}.other"
        )));
        assert!(operator.invoke(&call(vec!["observe"])).is_err());
        operator.set_instruction(Some(&format!(
            "Prepare Research with /tmp/reviewed-models fixture:1 {model_sha}."
        )));
        assert!(
            operator
                .invoke(&call(vec!["observe", "other-cell"]))
                .unwrap_err()
                .to_string()
                .contains("separate reference")
        );
        let reply = operator.invoke(&call(vec!["observe"]))?;
        assert!(reply.contains("awaiting_director_confirmation"));
        assert!(!reply.contains("private observation canary"));
        let pending = operator.take_proposal().unwrap();
        assert_eq!(pending.plan.actions.len(), 1);
        let step = &pending.plan.actions[0];
        assert_eq!(step.command, "clean-room-spec-preview");
        assert!(!step.reveal);
        let prepared: Value = serde_json::from_slice(&fs::read(&step.args[2])?)?;
        assert_eq!(prepared["model_think"], true);
        assert_eq!(
            prepared["receipts"][0],
            operator
                .directory
                .join("observe.receipt.json")
                .to_str()
                .unwrap()
        );
        assert!(
            pending
                .plan
                .files
                .contains_key(&operator.directory.join("observe.receipt.json"))
        );
        assert!(
            !pending
                .exact
                .windows(b"private observation canary".len())
                .any(|p| p == b"private observation canary")
        );
        fs::write(
            operator.directory.join("observe.receipt.json"),
            b"changed after review",
        )?;
        assert!(pending.authorize_exact([2; 32]).is_err());
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn terminal_shared_guest_alert_reports_worker_without_budget_authority() -> Result<()> {
        use super::*;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let review = folder.path().join("review.json");
        fs::write(&review, "{}")?;
        let filename = review.to_str().unwrap();
        for (command, args, prefix) in [
            (
                "repository-local-run",
                vec!["42", filename, filename],
                "Started repository execution ",
            ),
            (
                "repository-clearance-check",
                vec!["42", "2"],
                "Started repository Clearance check execution ",
            ),
        ] {
            let action = Action {
                id: "observe".into(),
                command: command.into(),
                args: args.into_iter().map(String::from).collect(),
                after: vec![],
                reveal: false,
                manual_budget_max: None,
                notify: true,
            };
            let plan = Plan {
                title: "Reviewed synthetic worker".into(),
                files: if command == "repository-local-run" {
                    BTreeMap::from([(review.clone(), file_digest(&review)?)])
                } else {
                    BTreeMap::new()
                },
                actions: vec![action],
                conversational: false,
                research_receipts: vec![],
            };
            let mut operator =
                Pending::decode(serde_json::to_vec(&plan)?, None, &state, identity, [3; 32])?
                    .authorize_exact([3; 32])?;
            let output = operator.directory.join("observe.stdout");
            fs::write(
                &output,
                format!(
                    "{prefix}6 for synthetic Assignment 9.\n{prefix}0 for synthetic Assignment 42.\n{prefix}8 for synthetic Assignment 42.\n"
                ),
            )?;
            operator.jobs.insert(
                "observe".into(),
                Job {
                    output,
                    exit: Some(0),
                    child: None,
                },
            );
            assert!(repository_run(&plan.actions[0], &operator.jobs["observe"])?.is_none());
            let alert = operator.next_alert()?.expect("terminal guest alert");
            assert_eq!(alert.execution, Some(8));
            assert!(alert.request.is_none());
            assert!(alert.briefing().contains("\"execution\":8"));
        }
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn clean_room_batches_alert_once_without_hiding_failures() -> Result<()> {
        use super::*;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let input = folder.path().join("synthetic");
        fs::write(&input, "{}")?;
        let plan = Plan {
            title: "Synthetic preview batch".into(),
            actions: ["one", "two"]
                .map(|id| Action {
                    id: id.into(),
                    command: "clean-room-observation-preview".into(),
                    args: vec![input.to_str().unwrap().into(); 3],
                    after: vec![],
                    reveal: false,
                    manual_budget_max: None,
                    notify: true,
                })
                .to_vec(),
            files: BTreeMap::from([(input.clone(), file_digest(&input)?)]),
            conversational: false,
            research_receipts: vec![],
        };
        let mut operator =
            Pending::decode(serde_json::to_vec(&plan)?, None, &state, identity, [3; 32])?
                .authorize_exact([3; 32])?;
        for (id, exit) in [("one", Some(0)), ("two", None)] {
            operator.jobs.insert(
                id.into(),
                Job {
                    child: None,
                    exit,
                    output: input.clone(),
                },
            );
        }
        assert!(operator.next_alert()?.is_none());
        operator.jobs.get_mut("two").unwrap().exit = Some(0);
        let batch = operator.next_alert()?.unwrap();
        assert_eq!(batch.batch_count, Some(2));
        assert!(batch.briefing().contains("A preview is not an execution"));
        assert!(operator.next_alert()?.is_none());
        operator.jobs.get_mut("two").unwrap().exit = Some(1);
        let notices = [
            operator.next_alert()?.unwrap(),
            operator.next_alert()?.unwrap(),
        ];
        assert!(
            notices
                .iter()
                .any(|a| a.kind == AlertKind::Failed && a.action == "two")
        );
        assert!(notices.iter().all(|a| a.batch_count.is_none()));
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn subsequent_research_round_carries_only_pinned_receipts_through_exact_review() -> Result<()> {
        use super::*;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let [draft, review, spec, exact] =
            ["draft", "review", "spec", "exact"].map(|name| folder.path().join(name));
        let prior: Vec<_> = (0..8)
            .map(|i| folder.path().join(format!("earlier-{i}.json")))
            .collect();
        for path in [&draft, &review, &exact].into_iter().chain(&prior) {
            fs::write(path, "{}")?;
        }
        fs::write(
            &spec,
            json!({"request":1,"brief":"Write a contract",
            "models":"/tmp/store","model":"fixture:1","model_sha256":"a".repeat(64),
            "model_timeout_seconds":null,"receipts":prior})
            .to_string(),
        )?;
        let pins = [&draft, &review, &spec, &exact]
            .into_iter()
            .chain(&prior)
            .map(|path| Ok((path.clone(), file_digest(path)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let plan = Plan {
            title: "Previous Research inference".into(),
            actions: vec![Action {
                id: "spec".into(),
                command: "clean-room-spec-run".into(),
                args: [&draft, &review, &spec, &exact]
                    .map(|p| p.to_str().unwrap().into())
                    .to_vec(),
                after: vec![],
                reveal: false,
                manual_budget_max: None,
                notify: false,
            }],
            files: pins,
            conversational: false,
            research_receipts: vec![],
        };
        let mut operator =
            Pending::decode(serde_json::to_vec(&plan)?, None, &state, identity, [3; 32])?
                .authorize_exact([3; 32])?;
        operator.jobs.insert(
            "spec".into(),
            Job {
                child: None,
                output: exact,
                exit: Some(0),
            },
        );
        operator.set_instruction(Some("Prepare another round."));
        let call = r#"{"action":"draft_clean_room_probes","probe_plan":{"approval_step":"spec","probes":[{"args":[]}]}}"#;
        fs::write(&prior[0], "tampered")?;
        assert!(operator.invoke(call).is_err());
        fs::write(&prior[0], "{}")?;
        let response = operator.invoke(call)?;
        assert!(!response.contains(prior[0].to_str().unwrap()));
        let pending = operator.take_proposal().unwrap();
        assert_eq!(pending.plan.research_receipts, prior);
        let next = pending.authorize_exact([3; 32])?;
        let mut next = next;
        let output = next.directory.join("probe-preview-1.stdout");
        fs::write(&output, "{}")?;
        next.jobs.insert(
            "probe-preview-1".into(),
            Job {
                child: None,
                output,
                exit: Some(0),
            },
        );
        let pending = next.review_completed_clean_room("Show the exact reviews")?;
        assert_eq!(pending.plan.research_receipts, prior);
        assert_eq!(
            pending.plan.actions[0].command,
            "clean-room-prepared-observation-run"
        );
        next.set_instruction(Some("Replace the unapproved probe preview."));
        let repeated = |count| {
            json!({"action":"draft_clean_room_probes",
                "probe_plan":{"approval_step":"probe-preview-1","probes":[{
                    "args":["--count"],"stdin_repeat":{"byte":120,"count":count}
                }]}
            })
            .to_string()
        };
        let max = area51::research_observation::MAX_STDIN_BYTES;
        assert!(next.invoke(&repeated(max + 1)).is_err());
        assert!(
            next.invoke(&repeated(max))?
                .contains("awaiting_director_confirmation")
        );
        let corrected = next.take_proposal().unwrap();
        assert_eq!(corrected.plan.research_receipts, prior);
        assert_eq!(
            corrected.plan.actions[0].command,
            "clean-room-prepared-observation-preview"
        );
        assert_eq!(next.jobs.len(), 1);
        let probe: Value = serde_json::from_slice(&fs::read(&corrected.plan.actions[0].args[2])?)?;
        assert_eq!(probe["stdin"], json!(vec![120; max]));
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn research_probe_drafts_stay_bound_to_a_completed_exact_intake() -> Result<()> {
        use super::*;
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let paths = ["intake.json", "binary", "review.json"].map(|name| folder.path().join(name));
        for path in &paths {
            fs::write(path, path.file_name().unwrap().as_encoded_bytes())?;
        }
        let files = paths
            .iter()
            .map(|path| Ok((path.clone(), file_digest(path)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let plan = Plan {
            title: "Prior verified intake".into(),
            files,
            conversational: false,
            research_receipts: Vec::new(),
            actions: vec![Action {
                id: "admit".into(),
                command: "clean-room-reference-approve".into(),
                args: paths
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect(),
                after: vec![],
                reveal: false,
                manual_budget_max: None,
                notify: false,
            }],
        };
        let mut operator =
            Pending::decode(serde_json::to_vec(&plan)?, None, &state, identity, [2; 32])?
                .authorize_exact([2; 32])?;
        operator.set_instruction(Some(
            "Propose two bounded Research observations for the intake.",
        ));
        let call = r#"{"action":"draft_clean_room_probes","probe_plan":{"approval_step":"admit","probes":[{"args":["--count"],"stdin_text":"hello\n"},{"args":[],"stdin_bytes":[255]}]}}"#;
        assert!(
            operator
                .invoke(call)
                .unwrap_err()
                .to_string()
                .contains("has not completed")
        );
        let before: Value = serde_json::from_str(&operator.invoke(r#"{"action":"list"}"#)?)?;
        assert!(before.get("next_clean_room_draft").is_none());
        operator.jobs.insert(
            "admit".into(),
            Job {
                child: None,
                output: folder.path().join("unused"),
                exit: Some(0),
            },
        );
        let listing: Value = serde_json::from_str(&operator.invoke(r#"{"action":"list"}"#)?)?;
        assert_eq!(
            listing["next_clean_room_draft"]["arguments"]["probe_plan"]["approval_step"],
            "admit"
        );
        assert!(!listing.to_string().contains(paths[1].to_str().unwrap()));
        let error = operator
            .invoke(r#"{"action":"draft_clean_room_probes","id":"admit"}"#)
            .unwrap_err();
        assert!(error.to_string().contains("Omit id"));
        assert!(
            operator
                .invoke(call)?
                .contains("awaiting_director_confirmation")
        );
        assert!(operator.invoke(call).is_err());
        let pending = operator.take_proposal().unwrap();
        assert_eq!(pending.plan.actions.len(), 2);
        for step in pending.plan.actions {
            assert_eq!(step.command, "clean-room-prepared-observation-preview");
            assert!(!step.reveal && step.after.is_empty());
            assert!(pending.plan.files.contains_key(Path::new(&step.args[2])));
            let contents: Value = serde_json::from_slice(&fs::read(&step.args[2])?)?;
            assert!(contents["request"].as_u64().unwrap() > 0);
        }
        assert_eq!(operator.jobs.len(), 1);
        fs::write(&paths[2], "changed after approval")?;
        assert!(
            operator
                .invoke(call)
                .unwrap_err()
                .to_string()
                .contains("no longer matches its approved digest")
        );
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn clean_room_operator_does_not_disclose_outputs_or_use_generated_approvals() {
        use super::*;
        let mut action = Action {
            id: "reviewed-observation".into(),
            command: "clean-room-observation-run".into(),
            args: [
                "/tmp/draft",
                "/tmp/reference-review",
                "/tmp/probe",
                "/tmp/exact-review",
            ]
            .map(str::to_owned)
            .to_vec(),
            after: vec![],
            reveal: false,
            manual_budget_max: None,
            notify: false,
        };
        let plan = Plan {
            title: "synthetic".into(),
            actions: vec![],
            conversational: false,
            research_receipts: Vec::new(),
            files: action
                .args
                .iter()
                .map(|arg| (PathBuf::from(arg), "pin".into()))
                .collect(),
        };
        assert!(require_inputs(&plan, &action).is_ok());
        assert!(action.private_receipt() && action.watches());
        action.reveal = true;
        assert!(require_inputs(&plan, &action).is_err());
        action.reveal = false;
        action.args[3] = "@automatic-preview".into();
        assert!(require_inputs(&plan, &action).is_err());
        action.args[3] = "/tmp/exact-review".into();
        action.args.push("/tmp/model-selected-output".into());
        assert!(require_inputs(&plan, &action).is_err());
    }
    use super::*;

    #[test]
    fn clean_room_runtime_blocker_reports_current_capability_only() {
        for command in [
            "clean-room-observation-run",
            "clean-room-clearance-run",
            "clean-room-verify-run",
        ] {
            assert_eq!(
                clean_room_runtime_blocker(command, Some(1), || false),
                Some("guest_runtime_unavailable_in_current_process")
            );
            assert_eq!(clean_room_runtime_blocker(command, Some(1), || true), None);
            for exit in [None, Some(0)] {
                assert_eq!(
                    clean_room_runtime_blocker(command, exit, || panic!("unexpected probe")),
                    None
                );
            }
        }
        for command in ["clean-room-spec-run", "clean-room-observation-preview"] {
            assert_eq!(
                clean_room_runtime_blocker(command, Some(1), || panic!("unexpected probe")),
                None
            );
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn clean_room_failed_status_keeps_diagnostics_private() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = Operator::standard(&state, identity, [2; 32])?.unwrap();
        operator.plan.actions.push(Action {
            id: "fixture".into(),
            command: "clean-room-observation-run".into(),
            args: vec![],
            after: vec![],
            reveal: false,
            manual_budget_max: None,
            notify: false,
        });
        let output = operator.directory.join("fixture.stdout");
        fs::write(&output, b"private observation fixture")?;
        fs::write(
            operator.directory.join("fixture.stderr"),
            b"private diagnostic fixture",
        )?;
        operator.jobs.insert(
            "fixture".into(),
            Job {
                child: None,
                output,
                exit: Some(1),
            },
        );
        let status: Value =
            serde_json::from_str(&operator.invoke(r#"{"action":"status","id":"fixture"}"#)?)?;
        assert_eq!(status["status"], "failed");
        assert_eq!(status["output"], "");
        assert_eq!(status["error"], "");
        if crate::host::probe().is_err() {
            assert_eq!(
                status["environment_blocker"],
                "guest_runtime_unavailable_in_current_process"
            );
        } else {
            assert!(status.get("environment_blocker").is_none());
        }
        Ok(())
    }

    #[test]
    fn format_check_requires_a_named_regular_file_and_returns_no_bytes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let elf = directory.path().join("fixture");
        std::fs::write(&elf, b"\x7fELF private marker")?;
        let path = elf.to_str().unwrap();
        let instruction = format!("Review {path}.");
        let receipt = check_input_format(&instruction, path)?;
        assert_eq!(receipt["format"], "elf_binary");
        assert_eq!(receipt["native_repository_intake"], "unsupported");
        assert_eq!(receipt["effect"], "read_only");
        assert!(receipt.get("next_action").is_none());
        assert!(!receipt.to_string().contains("private marker"));
        assert!(check_input_format("Review the input", path).is_err());
        assert!(check_input_format(&format!("Review {path}.different"), path).is_err());
        assert!(check_input_format(&format!("Review {path}. Then plan."), path).is_ok());
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let receipt = check_input_format(
                &format!("Plan a legacy clean-room workflow for {path}."),
                path,
            )?;
            assert_eq!(
                receipt["next_action"]["operation"]["command"],
                "propose_clean_room_intake"
            );
            assert_eq!(receipt["next_action"]["operation"]["path"], path);
            assert_eq!(
                receipt["next_action"]["suggested_names"]["research_cell"],
                "Research"
            );
            assert!(!receipt.to_string().contains("private marker"));
        }
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&elf, &link)?;
        let link = link.to_str().unwrap();
        assert!(check_input_format(&format!("Review {link}."), link).is_err());
        std::fs::write(&elf, "plain text")?;
        assert_eq!(
            check_input_format(&instruction, path)?["native_repository_intake"],
            "requires_full_review"
        );
        Ok(())
    }

    #[test]
    fn typed_setup_only_registers_independent_preview_steps() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = Operator::standard(&state, identity, [2; 32])?.unwrap();
        let call = r#"{"action":"do","operation":{"command":"propose_program_setup","program":"Test fixture","cells":["One","Two"]}}"#;
        assert!(operator.invoke(call).is_err());
        operator.set_instruction(Some("Plan a program and two cells."));
        assert!(
            operator
                .invoke(call)?
                .contains("awaiting_director_confirmation")
        );
        let preview = operator.take_proposal().unwrap();
        let actions = preview.plan.actions;
        assert_eq!(
            actions
                .iter()
                .map(|action| action.command.as_str())
                .collect::<Vec<_>>(),
            ["program-create", "cell-create", "cell-create"]
        );
        assert_eq!(actions[1].after, ["program"]);
        assert_eq!(actions[2].after, ["program"]);
        assert!(
            actions
                .iter()
                .all(|action| action.args.iter().all(|arg| !arg.starts_with('/')))
        );
        assert!(preview.plan.files.is_empty());
        assert!(operator.jobs.is_empty());
        assert!(!state.join("disclosures.sqlite3").exists());
        Ok(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn clean_room_brief_builds_exact_intake_plan_without_admitting_binary() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        let path = folder.path().join("reference");
        fs::write(&path, b"\x7fELF synthetic-only preview fixture")?;
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let mut operator = Operator::standard(&state, identity, [2; 32])?.unwrap();
        let operation = json!({"action":"do","operation":{
            "command":"propose_clean_room_intake", "program":"Fixture",
            "research_cell":"Research", "implementation_cell":"Implementation", "path":path,
        }})
        .to_string();
        operator.set_instruction(Some(
            "Plan a clean-room workflow, but no reference was named.",
        ));
        assert!(operator.invoke(&operation).is_err());
        let shared = format!(
            "Prepare a shared Hangar clean-room workflow for {}.",
            path.display()
        );
        operator.set_instruction(Some(&shared));
        assert!(
            operator
                .invoke(&operation)
                .unwrap_err()
                .to_string()
                .contains("not a shared Hangar action")
        );
        let preflight = check_input_format(&shared, path.to_str().unwrap())?;
        assert!(preflight.get("next_action").is_none());
        let ordinary = format!("Prepare a clean-room workflow for {}.", path.display());
        operator.set_instruction(Some(&ordinary));
        assert!(
            operator
                .invoke(&operation)
                .unwrap_err()
                .to_string()
                .contains("not a shared Hangar action")
        );
        assert_eq!(
            operator_catalog(Some(&ordinary))["scope"],
            "shared Hangar workflow"
        );
        let brief = format!(
            "Prepare a legacy clean-room workflow for {}.",
            path.display()
        );
        operator.set_instruction(Some(&brief));
        assert!(
            operator
                .invoke(&operation)?
                .contains("awaiting_director_confirmation")
        );
        let pending = operator.take_proposal().unwrap();
        assert_eq!(pending.plan.files.len(), 2);
        let [p, r, i, preview] = pending.plan.actions.as_slice() else {
            panic!("expected intake steps")
        };
        assert_eq!(p.command, "program-create");
        assert_eq!(r.args, ["Fixture", "Research"]);
        assert_eq!(i.args, ["Fixture", "Implementation"]);
        assert_eq!(preview.command, "clean-room-reference-preview");
        assert_eq!(preview.after, ["research", "implementation"]);
        assert!(!preview.reveal);
        assert!(pending.plan.files.contains_key(&path));
        assert!(!state.join("disclosures.sqlite3").exists());
        assert!(operator.jobs.is_empty());
        fs::write(path, b"changed")?;
        assert!(pending.authorize_exact([2; 32]).is_err());
        Ok(())
    }

    #[test]
    fn direct_actions_bind_names_and_ids_to_the_current_instruction() -> Result<()> {
        let body = |s| serde_json::from_str::<DirectCommand>(s).unwrap();
        let command = r#"{"command":"create_cell","program":"Weather Ops","cell":"Charts"}"#;
        let action = body(command).bind("Create a Cell named Charts in Weather Ops")?;
        assert_eq!(action.command, "cell-create");
        assert_eq!(action.args, ["Weather Ops", "Charts"]);
        assert!(body(command).bind("Add Chartsmith to Weather Ops").is_err());
        assert!(body(command).bind("Show Charts in Weather Ops").is_err());
        assert!(
            body(command)
                .bind("Prepare a plan to create a Cell named Charts in Weather Ops")
                .is_err()
        );
        let stop = r#"{"command":"stop_execution","execution":42}"#;
        assert!(body(stop).bind("stop execution 142").is_err());
        assert!(body(stop).bind("explain execution 42").is_err());
        assert_eq!(body(stop).bind("please stop execution 42")?.command, "stop");
        assert!(
            serde_json::from_str::<DirectCommand>(r#"{"command":"shell","args":["id"]}"#).is_err()
        );
        Ok(())
    }

    #[test]
    fn repository_queue_chat_binds_current_order_and_spending_consent() -> Result<()> {
        let decode = |text| serde_json::from_str::<DirectCommand>(text).unwrap();
        let queue = r#"{"command":"queue_repository_approval","approval":120}"#;
        let start = r#"{"command":"dispatch_repository_approval","approval":120}"#;
        let cancel = r#"{"command":"cancel_repository_job","job":19}"#;
        let resume = r#"{"command":"resume_repository_queue"}"#;
        let list = r#"{"command":"list_repository_queue"}"#;
        assert_eq!(
            decode(queue)
                .bind("Please queue approvals 119, 120, and 121.")?
                .args,
            ["120"]
        );
        assert!(decode(queue).bind("How do I queue approval 120?").is_err());
        assert!(decode(queue).bind("Queue approvals 12 and 1200.").is_err());
        assert!(decode(start).bind("Dispatch approval 120.").is_err());
        let consent = "Dispatch approval 120. I accept provider usage without a hard cap.";
        let reviewed = decode(start).bind(consent)?;
        assert_eq!(
            reviewed.args,
            [
                "120",
                crate::director_assignment::repository_inference::ACCEPT_USAGE
            ]
        );
        let storage = tempfile::tempdir()?;
        write_record(
            &storage.path().join(format!("{}.action.json", reviewed.id)),
            &reviewed,
        )?;
        assert!(read_direct_action(storage.path(), &reviewed.id)?.is_some());
        assert!(
            decode(start)
                .bind("Do not dispatch approval 120. I accept provider usage without a hard cap.")
                .is_err()
        );
        assert!(decode(start).bind("The manual says, 'Dispatch approval 120. I accept provider usage without a hard cap.'").is_err());
        assert_eq!(
            decode(cancel).bind("Cancel queue job 19.")?.command,
            "repository-queue-cancel"
        );
        assert!(
            decode(cancel)
                .bind("Explain how to cancel job 19.")
                .is_err()
        );
        assert_eq!(
            decode(resume)
                .bind("Resume the repository inference queue.")?
                .command,
            "repository-queue-resume"
        );
        assert_eq!(
            decode(list)
                .bind("Review only. What is in the repository queue?")?
                .command,
            "repository-queue-list"
        );
        Ok(())
    }

    #[test]
    fn plan_rejects_unlisted_commands_missing_pins_and_changed_pinned_bytes() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let plan = folder.path().join("plan.json");
        let input = folder.path().join("draft");
        std::fs::write(&input, "test")?;
        let load = || Pending::read(&plan, &state, identity, [2; 32]);
        let mut manifest =
            json!({"title":"Synthetic","actions":[{"id":"test","command":"shell","args":["id"]}]});
        std::fs::write(&plan, manifest.to_string())?;
        assert!(load().is_err());
        manifest["actions"][0] = json!({"id":"test","command":"assignment-preview","args":[input]});
        std::fs::write(&plan, manifest.to_string())?;
        assert!(load().is_err());
        manifest["files"] = json!({(input.to_str().unwrap()):digest_hex(&Sha256::digest(b"test"))});
        std::fs::write(&plan, manifest.to_string())?;
        let wrong_route = load()?;
        let digest = wrong_route.digest.clone();
        assert!(wrong_route.authorize(&digest, [3; 32]).is_err());
        let pending = load()?;
        let mut authorized = pending.authorize(&digest, [2; 32])?;
        let catalog: Value = serde_json::from_str(&authorized.invoke(r#"{"action":"catalog"}"#)?)?;
        assert_eq!(catalog["effect"], "read_only");
        assert_eq!(
            catalog["capabilities"]["native_repository_worker"]["arbitrary_local_model"],
            false
        );
        assert!(
            catalog["capabilities"]["repository_intake"]["binary_analysis"]
                .as_str()
                .unwrap()
                .contains("not general-purpose binary analysis")
        );
        assert!(catalog["capabilities"].get("clean_room").is_none());
        assert!(
            authorized
                .invoke(r#"{"action":"list","id":"test"}"#)
                .unwrap_err()
                .to_string()
                .contains("list takes no handles")
        );
        assert!(
            authorized
                .invoke(r#"{"action":"start","id":"other"}"#)
                .is_err()
        );
        assert!(
            authorized
                .invoke(r#"{"action":"list"}"#)?
                .contains("assignment-preview")
        );
        std::fs::write(&input, "modified")?;
        assert!(
            authorized
                .invoke(r#"{"action":"start","id":"test"}"#)
                .is_err()
        );
        assert!(authorized.jobs.is_empty());
        let mut receipt = Vec::new();
        authorized.write_turn_receipt(&mut receipt)?;
        assert!(
            String::from_utf8(receipt)?.contains(
                "Operator calls 5 | Denied 3 | New actions started 0 | Plan registered no"
            )
        );
        Ok(())
    }

    #[test]
    fn durable_alert_reopens_without_reapproval_and_is_not_replayed_after_handling() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let state = folder.path().join("state");
        crate::director::report(Some(&state), true)?;
        let identity = super::super::with_verified_state(&state, false, |_, id| Ok(id))?;
        let route = [5; 32];
        let plan = folder.path().join("plan.json");
        std::fs::write(
            &plan,
            json!({"title":"Alert fixture","actions":[
                {"id":"first","command":"program-list","notify":true},
                {"id":"second","command":"program-list","notify":true,"after":["first"]}
            ]})
            .to_string(),
        )?;
        let mut operator = Pending::read(&plan, &state, identity, route)?.authorize_exact(route)?;
        let directory = operator.directory.clone();
        let stdout = directory.join("first.stdout");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stdout)?;
        operator.jobs.insert(
            "first".into(),
            Job {
                child: None,
                output: stdout,
                exit: None,
            },
        );
        assert!(operator.next_alert()?.is_none());
        assert!(Operator::resume(&state, identity, route).is_err());
        drop(operator);

        write_record(&directory.join("first.exit.json"), 0)?;
        assert!(Operator::resume(&state, identity, [8; 32])?.is_none());
        let mut operator = Operator::resume(&state, identity, route)?.expect("approved same route");
        let notice = operator.next_alert()?.expect("completion");
        assert_eq!(notice.kind, AlertKind::Completed);
        assert_eq!(notice.action, "first");
        assert!(operator.next_alert()?.is_none());
        drop(operator);
        let mut operator = Operator::resume(&state, identity, route)?.expect("same route");
        let offered = operator.next_alert()?.expect("unhandled alert restored");
        assert_eq!(offered.key, notice.key);
        operator.finish_alert(&offered, "The first step finished.")?;
        drop(operator);
        let mut operator = Operator::resume(&state, identity, route)?.expect("same route");
        assert!(operator.next_alert()?.is_none());
        Operator::revoke(&state, identity)?;
        assert!(operator.invoke(r#"{"action":"list"}"#).is_err());
        assert!(Operator::resume(&state, identity, route)?.is_none());
        Ok(())
    }
}
