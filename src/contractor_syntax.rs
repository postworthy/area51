//! Shared Contractor subcommand grammar.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Help,
    ImportCodex,
    ImportClaude,
    SmokeClaude,
    RehearseClaude,
    LivePreviewClaude,
    LiveSmokeClaude,
    RetainedPreviewClaude,
    RetainedSmokeClaude,
    PreviewClaudeAssignment,
    ApproveClaudeAssignment,
    RunClaudeAssignment,
    PreviewClaudeTool,
    ApproveClaudeTool,
    RunClaudeTool,
    RevokeClaudeTool,
    Preview,
    Approve,
    Run,
    OciPreview,
    OciApprove,
    OciRun,
    ClaudeOciPreview,
    ClaudeOciApprove,
    ClaudeOciRun,
    LiveDraft,
    LivePreview,
    LiveApprove,
    LiveRun,
}

pub(crate) struct Command {
    pub(crate) action: Action,
    pub(crate) words: &'static str,
    pub(crate) operands: &'static str,
}

macro_rules! command {
    ($action:ident, $words:literal, $operands:literal) => {
        Command {
            action: Action::$action,
            words: $words,
            operands: $operands,
        }
    };
}

pub(crate) const COMMANDS: &[Command] = &[
    command!(Help, "help", ""),
    command!(ImportCodex, "import codex", "LINUX_CODEX"),
    command!(ImportClaude, "import claude", "LINUX_CLAUDE MUSL_LOADER"),
    command!(SmokeClaude, "smoke claude", ""),
    command!(RehearseClaude, "rehearse claude", ""),
    command!(LivePreviewClaude, "claude-live-preview", "ORG_UUID"),
    command!(
        LiveSmokeClaude,
        "claude-live-smoke",
        "ORG_UUID REVIEW_SHA256"
    ),
    command!(
        RetainedPreviewClaude,
        "claude-retained-preview",
        "STATE ORG_UUID"
    ),
    command!(
        RetainedSmokeClaude,
        "claude-retained-smoke",
        "STATE ORG_UUID REVIEW_SHA256"
    ),
    command!(
        PreviewClaudeAssignment,
        "claude-assignment-preview",
        "STATE ASSIGNMENT ORG_UUID"
    ),
    command!(
        ApproveClaudeAssignment,
        "claude-assignment-approve",
        "STATE ASSIGNMENT ORG_UUID REVIEW_FILE"
    ),
    command!(
        RunClaudeAssignment,
        "claude-assignment-run",
        "STATE ASSIGNMENT ORG_UUID REVIEW_SHA256"
    ),
    command!(
        PreviewClaudeTool,
        "claude-tool-preview",
        "STATE ASSIGNMENT ORG_UUID OCI_REVIEW_SHA256"
    ),
    command!(
        ApproveClaudeTool,
        "claude-tool-approve",
        "STATE ASSIGNMENT ORG_UUID OCI_REVIEW_SHA256 REVIEW_FILE"
    ),
    command!(
        RunClaudeTool,
        "claude-tool-run",
        "STATE ASSIGNMENT ORG_UUID OCI_REVIEW_SHA256 REVIEW_SHA256"
    ),
    command!(RevokeClaudeTool, "claude-tool-revoke", "STATE ASSIGNMENT"),
    command!(Preview, "preview", "STATE ASSIGNMENT"),
    command!(Approve, "approve", "STATE ASSIGNMENT REVIEWED_FILE"),
    command!(Run, "run", "STATE ASSIGNMENT"),
    // Keep platform-specific examples visible to the build-time manual
    // validator. The command dispatcher enforces the supported platforms.
    command!(
        OciPreview,
        "oci-preview",
        "STATE ASSIGNMENT OCI_REVIEW_SHA256"
    ),
    command!(
        OciApprove,
        "oci-approve",
        "STATE ASSIGNMENT OCI_REVIEW_SHA256 EXACT_REVIEW"
    ),
    command!(OciRun, "oci-run", "STATE ASSIGNMENT OCI_REVIEW_SHA256"),
    command!(
        ClaudeOciPreview,
        "claude-oci-preview",
        "STATE ASSIGNMENT OCI_REVIEW_SHA256"
    ),
    command!(
        ClaudeOciApprove,
        "claude-oci-approve",
        "STATE ASSIGNMENT OCI_REVIEW_SHA256 EXACT_REVIEW"
    ),
    command!(
        ClaudeOciRun,
        "claude-oci-run",
        "STATE ASSIGNMENT OCI_REVIEW_SHA256"
    ),
    command!(LiveDraft, "live-draft", ""),
    command!(
        LivePreview,
        "live-preview",
        "STATE ASSIGNMENT PROFILES PROFILE MODEL TOKENS"
    ),
    command!(
        LiveApprove,
        "live-approve",
        "STATE ASSIGNMENT PROFILES PROFILE MODEL TOKENS REVIEWED_FILE"
    ),
    command!(
        LiveRun,
        "live-run",
        "STATE ASSIGNMENT PROFILES PROFILE MODEL TOKENS --accept-provider-usage-without-hard-cap"
    ),
];
