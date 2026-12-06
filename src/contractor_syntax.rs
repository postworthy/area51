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
    Preview,
    Approve,
    Run,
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
    command!(Preview, "preview", "STATE ASSIGNMENT"),
    command!(Approve, "approve", "STATE ASSIGNMENT REVIEWED_FILE"),
    command!(Run, "run", "STATE ASSIGNMENT"),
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
