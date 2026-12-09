//! The read-only CLI usage page, written through a fallible output sink.

use std::io;

pub(crate) const RESEARCH_PROVISIONING_RETIRED: &str = "Dedicated Research provisioning is retired. Use shared image approvals, ordinary repository Assignments and reviewed Hangar tools. Historical Research receipts remain private.";

pub(crate) fn retired_research_provisioning(command: &str, mode: &str) -> bool {
    (command == "source"
        && matches!(
            mode,
            "reference-approve"
                | "reference-stage"
                | "reference-observe-preview"
                | "reference-observe"
                | "reference-prepare-observe-preview"
                | "reference-observe-prepared"
                | "package-policy-preview"
                | "package-policy-approve"
                | "package-request"
        ))
        || (command == "poc" && mode == "oci-default-run")
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn write_legacy_research(out: &mut dyn io::Write) -> io::Result<()> {
    writeln!(
        out,
        "{RESEARCH_PROVISIONING_RETIRED}\n\
        area51 source package-policy-revoke <state> <historical-policy-sha256>\n\
        area51 source reference-preview <state> <historical-draft.json> <elf-file>\n\
        area51 source reference-spec-preview <state> <historical-draft.json> <reference-review> <plan.json>\n\
        area51 integrate clean-room-export <state> <candidate-receipt> <assembly-review> <result> <new-source-file>"
    )
}

pub(crate) fn write(out: &mut dyn io::Write) -> io::Result<()> {
    writeln!(out, "area51 --version")?;
    writeln!(
        out,
        "area51 init [state-directory]\narea51 director status [state-directory]"
    )?;
    writeln!(out, "area51 director console [--plain] [state-directory]")?;
    writeln!(
        out,
        "area51 image review-hub <state> <repository:tag> <linux/amd64|linux/arm64>\narea51 image offline-allowlist <state> [--set [sha256:DIGEST ...]]"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 --help legacy-research  (historical Research custody)"
    )?;
    writeln!(
        out,
        "area51 image source-policy <state-directory> [public-docker-hub|offline-only]\narea51 image search-hub <state-directory> <namespace> <name-fragment> [page]\narea51 image tags-hub <state-directory> <repository> [page]\narea51 image resolve-hub <state-directory> <repository:tag> <linux/amd64|linux/arm64>\narea51 image pull-hub <state-directory> <repository:tag> <linux/amd64|linux/arm64> <sha256:manifest>"
    )?;
    writeln!(
        out,
        "area51 image inspect-layout <directory> <sha256:manifest> <linux/amd64|linux/arm64>"
    )?;
    writeln!(
        out,
        "area51 image import-layout <state-directory> <layout-directory-or-tar> <sha256:manifest> <linux/amd64|linux/arm64>"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 image offline-prepare <state> <absolute-layout-directory-or-tar> <sha256:manifest> linux/amd64"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 image default-prepare <state> <program> <cell>\narea51 image default-catalog-preview <state> <program> <cell> <expires-at>\narea51 image default-catalog-approve <state> <program> <cell> <expires-at> <exact-review>\narea51 image default-revoke <state> <sha256:manifest>"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 image materialize <state-directory> <sha256:manifest> <linux/amd64> <trusted-umoci> <sha256:umoci>  (synthetic Linux qualification)"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 image catalog-preview <state> <program> <cell> <sha256:manifest> linux/amd64 <expires-at>\narea51 image catalog-approve <state> <program> <cell> <sha256:manifest> linux/amd64 <expires-at> <exact-review>\narea51 image catalog-revoke <state> <review-sha256>\narea51 image tool-import <state> <static-elf-file> <bundle-sha256>\narea51 image package-preview <state> <program> <cell> <parent-review> <draft.json>\narea51 image package-prepare <state> <program> <cell> <parent-review> <draft.json> <exact-review>"
    )?;
    writeln!(
        out,
        "area51 image package-catalog-preview <state> <program> <cell> <preparation-sha256> <expires-at>\narea51 image package-catalog-approve <state> <program> <cell> <preparation-sha256> <expires-at> <exact-review>"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 image package-policy-preview <state> <program> <cell> <parent-review> <draft.json>\narea51 image package-policy-approve <state> <program> <cell> <parent-review> <draft.json> <exact-review>\narea51 image package-acquire <state> <program> <cell> <parent-review> <policy-sha256> <request.json>\narea51 image package-policy-revoke <state> <policy-sha256>"
    )?;
    writeln!(out, "area51 log <state-directory> [--execution <id>]")?;
    writeln!(
        out,
        "area51 image tool-needs <state-directory> [execution-id]  (Director only, review queue)"
    )?;
    writeln!(
        out,
        "area51 image tool-grant-preview <state> <execution> <request-id>\narea51 image tool-grant-approve <state> <execution> <request-id> <exact-review>\narea51 image tool-grant-revoke <state> <execution> <request-id>\narea51 auth repository-inference-revoke <state> <approval-id>"
    )?;
    writeln!(
        out,
        "Repository inference accepts --catalog-needs on a reviewed OCI Assignment. It enables suggestions only."
    )?;
    writeln!(
        out,
        "area51 package keygen-synthetic <new-private-key> <new-public-key>\narea51 package sign-synthetic <private-key> <release-metadata> <new-signature>\narea51 package sequence-synthetic <build-metadata> <sequence> <previous-release-file-or-dash> <new-release-metadata>\narea51 package verify-synthetic <trusted-public-key> <release-metadata> <signature> <archive> <reviewed-source-sha256> [active-prefix]"
    )?;
    writeln!(
        out,
        "area51 package verify-installed-protected <trusted-publisher-public-key> <prefix> <reviewed-release-sha256>"
    )?;
    writeln!(
        out,
        "area51 package verify-protected-pair <reviewed-source-sha256> <linux-protected-evidence> <linux-publisher-key> <linux-release-sha256> <macos-protected-evidence> <macos-publisher-key> <macos-release-sha256>"
    )?;
    writeln!(
        out,
        "area51 package sequence-protected <build-metadata> <sequence> <active-prefix> <trusted-publisher-public-key> <active-release-sha256> <new-release-metadata>"
    )?;
    writeln!(out, "area51 program resources <state-directory> <program>")?;
    writeln!(
        out,
        "area51 program browse-resources <state-directory> <program>"
    )?;
    writeln!(
        out,
        "area51 program worker-limit <state-directory> <program> [maximum]"
    )?;
    writeln!(
        out,
        "area51 program memory-limit <state-directory> <program> [maximum-mib]"
    )?;
    writeln!(
        out,
        "area51 program inference-request-limit <state-directory> <program> [maximum]"
    )?;
    writeln!(
        out,
        "area51 program inference-token-limit <state-directory> <program> [maximum-tokens]"
    )?;
    writeln!(
        out,
        "area51 program inference-cost-limit <state-directory> <program> [estimated-micro-usd]"
    )?;
    writeln!(
        out,
        "area51 program inference-cost-rate <state-directory> <program> <account> <model> <endpoint> <revision> <input-micro-usd-per-million> <output-micro-usd-per-million>"
    )?;
    writeln!(
        out,
        "area51 integrate feedback-preview <state-directory> <draft.json>\narea51 integrate feedback-approve <state-directory> <draft.json> <reviewed-file>\narea51 commission <state-directory> <assignment-id> --assembly-feedback <assembly-run>"
    )?;
    writeln!(
        out,
        "area51 source publish <state-directory> <draft.json>\narea51 source publish-named <state-directory> <draft.json>\narea51 source checkout-preview <state-directory> <checkout> <selection.json>\narea51 source checkout-approve <state-directory> <checkout> <selection.json> <exact-review>\narea51 source disclosure <state-directory> <execution>\narea51 source patch-handoff-preview <state-directory> <execution> <path> <new-source-name>\narea51 source patch-handoff-approve <state-directory> <execution> <path> <new-source-name> <exact-review>"
    )?;
    writeln!(
        out,
        "area51 snapshot create <state-directory> <new-directory>\narea51 snapshot verify|programs <snapshot-directory>\narea51 snapshot mission <snapshot-directory> <program> [revision]\narea51 snapshot archive <snapshot-directory> <page> <revision>\narea51 snapshot artifact <snapshot-directory> <execution>\narea51 snapshot log <snapshot-directory> [execution]\narea51 snapshot sign-synthetic <snapshot-directory> <reviewer-private-key> <new-signature-receipt>\narea51 snapshot verify-signed <snapshot-directory> <trusted-reviewer-public-key> <signature-receipt> [review-command [arguments...]]"
    )?;
    writeln!(
        out,
        "area51 snapshot seal-synthetic <snapshot-directory> <trusted-reviewer-public-key> <signature-receipt> <new-recovery-key> <new-backup>\narea51 snapshot verify-sealed <backup> <trusted-reviewer-public-key> <recovery-key> <expected-sha256> [review-command [arguments...]]"
    )?;
    writeln!(
        out,
        "area51 snapshot verify-signed <snapshot-directory> <trusted-reviewer-public-key> <signature-receipt> recover-artifact <execution> <new-directory>\narea51 snapshot verify-signed <snapshot-directory> <trusted-reviewer-public-key> <signature-receipt> recover-knowledge <program> <mission-revision> <page> <archive-revision> <new-directory>"
    )?;
    writeln!(
        out,
        "area51 snapshot verify-signed <snapshot-directory> <trusted-reviewer-public-key> <signature-receipt> recover-repository-artifact <execution> <new-directory>\narea51 snapshot verify-sealed <backup> <trusted-reviewer-public-key> <recovery-key> <expected-sha256> recover-repository-artifact <execution> <new-directory>"
    )?;
    writeln!(
        out,
        "area51 snapshot verify-sealed <backup> <trusted-reviewer-public-key> <recovery-key> <expected-sha256> witness-repository-artifact <execution> <new-witness>\narea51 snapshot sign-recovery-witness <witness> <attestor-private-key> <trusted-attestor-public-key> <new-signature>\narea51 snapshot verify-recovery-witness <backup> <expected-sha256> <execution> <trusted-reviewer-public-key> <trusted-attestor-public-key> <witness> <signature>"
    )?;
    writeln!(
        out,
        "area51 snapshot review-volatile-synthetic <socket> <capture-uid> <reviewer-uid> <source-director-hex> <reviewer-public> <reviewer-private>\narea51 snapshot capture-volatile-synthetic <state-directory> <socket> <capture-uid> <reviewer-uid> <reviewer-public> <new-recovery-key> <new-backup>"
    )?;
    writeln!(
        out,
        "area51 integrate preview <state-directory> <clamp-execution> <invert-execution> <severity-execution>\narea51 integrate approve <state-directory> <reviewed-file> <clamp-execution> <invert-execution> <severity-execution>\narea51 integrate run <state-directory> <clamp-execution> <invert-execution> <severity-execution>"
    )?;
    writeln!(
        out,
        "area51 integrate repository-preview <state> <draft.json>\narea51 integrate repository-approve <state> <draft.json> <reviewed-file>\narea51 integrate repository-run <state> <draft.json> <approval>\narea51 integrate repository-result <state> <run>\narea51 integrate repository-lockfile <state> <run>\narea51 integrate patch-verifier-preview <state> <execution> <entry.rs> <sorted-source.rs>...\narea51 integrate patch-verifier-approve <state> <execution> <reviewed-file> <entry.rs> <sorted-source.rs>...\narea51 integrate patch-verifier-run <state> <execution> <entry.rs> <sorted-source.rs>..."
    )?;
    writeln!(
        out,
        "area51 integrate browse <state-directory> <clamp-execution> <invert-execution> <severity-execution>"
    )?;
    writeln!(
        out,
        "area51 commission preview <state-directory> <parent-assignment> <child-assignment> [--child-budget <1-8>]\narea51 commission approve <state-directory> <parent-assignment> <child-assignment> <reviewed-file> [--child-budget <1-8>]"
    )?;
    writeln!(
        out,
        "area51 clearance preview <state-directory> <draft.json>\narea51 clearance approve <state-directory> <draft.json> <reviewed-file>\narea51 clearance browse <state-directory> <draft.json>\narea51 commission <state-directory> <assignment-id> --clearance <source-execution>"
    )?;
    writeln!(
        out,
        "area51 clearance repository-preview <state> <draft.json>\narea51 clearance repository-approve <state> <draft.json> <reviewed-file>\narea51 clearance repository-check <state> <assignment> <approval>\narea51 clearance implementation-preview <state> <completed-clearance-id> <fresh-assignment>\narea51 clearance implementation-approve <state> <completed-clearance-id> <fresh-assignment> <exact-review>\narea51 clearance implementation-hosted-preview <state> <completed-clearance-id> <fresh-assignment>\narea51 clearance implementation-hosted-approve <state> <completed-clearance-id> <fresh-assignment> <exact-review>"
    )?;
    writeln!(
        out,
        "area51 clearance prohibit-pair-preview <state-directory> <program> <cell-a> <cell-b>\narea51 clearance prohibit-pair-approve <state-directory> <program> <cell-a> <cell-b> <reviewed-file>"
    )?;
    writeln!(
        out,
        "area51 clearance prohibit-pair-list <state-directory> <program>"
    )?;
    writeln!(
        out,
        "area51 clearance request <state-directory> <request-id>\narea51 poc information-request <state-directory> <assignment-id>"
    )?;
    writeln!(
        out,
        "area51 checkpoint capture <state-directory> <assignment-id> [--clearance <source-execution>]\narea51 checkpoint preview <state-directory> <source-execution>\narea51 checkpoint approve <state-directory> <source-execution> <reviewed-file>\narea51 checkpoint resume <state-directory> <source-execution>\narea51 checkpoint handoff <state-directory> <source-execution>"
    )?;
    writeln!(
        out,
        "area51 program create <state-directory> <name>\narea51 program list <state-directory>\narea51 cell create <state-directory> <program> <name>"
    )?;
    writeln!(
        out,
        "area51 mission record <state-directory> <program> <base-revision> < note.md\narea51 mission show <state-directory> <program> [revision]"
    )?;
    writeln!(
        out,
        "area51 poc mission-boundary <bundle-directory> <worker>"
    )?;
    writeln!(
        out,
        "area51 assign preview <state-directory> <draft.json>\narea51 assign approve <state-directory> <draft.json> <reviewed-file>\narea51 commission <state-directory> <assignment-id>\narea51 status <state-directory> <execution-id>\narea51 stop <state-directory> <execution-id>"
    )?;
    writeln!(
        out,
        "area51 assign repository-preview <state-directory> <draft.json>\narea51 assign repository-approve <state-directory> <draft.json> <reviewed-file>\narea51 assign repository-invoke <state-directory> <assignment>\narea51 assign repository-invocation-result <state-directory> <execution>"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 assign repository-local-preview <state-directory> <assignment> <recipient.json>\narea51 assign repository-local-run <state-directory> <assignment> <recipient.json> <reviewed-file>"
    )?;
    writeln!(
        out,
        "area51 source checkout-patch <state-directory> <checkout> <repository-execution>"
    )?;
    writeln!(
        out,
        "area51 auth repository-inference-preview <state> <assignment> <profiles> <profile> <model> <requests> <tokens> [--budget-policy FILE] [--timing-policy FILE] [--tool-result-policy FILE] [--implementation-spec RELEASE-SHA256]\narea51 auth repository-inference-approve <state> <assignment> <profiles> <profile> <model> <requests> <tokens> [--budget-policy FILE] [--timing-policy FILE] [--tool-result-policy FILE] [--implementation-spec RELEASE-SHA256] <reviewed-file>\narea51 auth repository-inference-run <state> <assignment> <profiles> <profile> <model> <requests> <tokens> [--budget-policy FILE] [--timing-policy FILE] [--tool-result-policy FILE] [--implementation-spec RELEASE-SHA256] --accept-provider-usage-without-hard-cap\narea51 auth repository-budget-list <state>\narea51 auth repository-budget-approve <state> <request> <total-tokens>\narea51 auth repository-budget-deny <state> <request>"
    )?;
    writeln!(
        out,
        "area51 auth repository-queue-enqueue <state> <recipient-approval> [--accept-provider-usage-without-hard-cap]\narea51 auth repository-queue-list <state>\narea51 auth repository-queue-cancel <state> <job>\narea51 auth repository-queue-resume <state>"
    )?;
    writeln!(
        out,
        "area51 assign protected-preview <state-directory> <draft.json> <trusted-publisher-public-key> <reviewed-release-sha256>\narea51 assign protected-approve <state-directory> <draft.json> <trusted-publisher-public-key> <reviewed-release-sha256> <reviewed-file>"
    )?;
    writeln!(
        out,
        "area51 poc confinement-capabilities\narea51 poc confinement <bundle-directory> <worker>"
    )?;
    writeln!(
        out,
        "area51 conformance record <state-directory> [native|codex|assembly]\narea51 conformance status <state-directory> [native|codex|assembly]\narea51 admission <state-directory> [native|codex|assembly]"
    )?;
    writeln!(out, "area51 authority issue <custodian-directory>")?;
    writeln!(
        out,
        "area51 admission authority-probe <trusted-authority-public-key> <deployment-sha256> <network-scope-sha256>"
    )?;
    writeln!(
        out,
        "area51 admission verify-runtime <trusted-publisher-public-key> <reviewed-release-sha256>"
    )?;
    writeln!(
        out,
        "area51 admission verify-deployment <state-directory> <trusted-publisher-public-key> <trusted-reviewer-public-key> <review.json> <signature> <qualification.json> [assignment-id inference-approval-id [execution-id]] [--authority-fd descriptor]"
    )?;
    writeln!(
        out,
        "area51 admission qualification-input <trusted-publisher-public-key> <reviewed-release-sha256>\narea51 admission preview-deployment <state-directory> <trusted-publisher-public-key> <trusted-reviewer-public-key> <reviewed-release-sha256> <qualification.json> <network-scope-sha256> <epoch>"
    )?;
    writeln!(
        out,
        "area51 commission protected-preview|protected-verify <state-directory> <assignment-id> <inference-approval-id> <deployment-review-sha256>\narea51 commission protected-approve <state-directory> <assignment-id> <inference-approval-id> <deployment-review-sha256> <reviewed-file>\narea51 commission protected-revoke <state-directory> <assignment-id>"
    )?;
    writeln!(
        out,
        "area51 commission protected-run <state> <assignment-id> <inference-approval-id> <profile-directory> <profile> <model> <requests> <tokens> <publisher-key> <reviewer-key> <review.json> <signature> <qualification.json> --authority-fd <descriptor> --accept-provider-usage-without-hard-cap"
    )?;
    writeln!(
        out,
        "area51 handoff preview <state-directory> <publisher-public-key> <reviewer-public-key>\narea51 handoff sign-synthetic <reviewer-private-key> <reviewed-file> <signature>\narea51 handoff verify <state-directory> <publisher-public-key> <reviewer-public-key> <reviewed-file> <signature>\narea51 handoff approve|verify-approval <state-directory> <profile> <publisher-public-key> <reviewer-public-key> <reviewed-file> <signature>\narea51 handoff verify-archived <evidence-directory> <publisher-public-key> <reviewer-public-key>\narea51 handoff verify-archived-package <evidence-directory> <archive> <publisher-public-key> <reviewer-public-key>\narea51 handoff verify-archived-pair <linux-evidence> <linux-archive> <linux-publisher-public-key> <linux-reviewer-public-key> <macos-evidence> <macos-archive> <macos-publisher-public-key> <macos-reviewer-public-key>"
    )?;
    writeln!(
        out,
        "area51 handoff candidate record <state-directory>\narea51 handoff candidate preview <state-directory> <publisher-public-key> <reviewer-public-key>\narea51 handoff candidate sign <reviewer-private-key> <reviewed-file> <signature>\narea51 handoff candidate approve|run <state-directory> <publisher-public-key> <reviewer-public-key> <reviewed-file> <signature>\narea51 handoff candidate revoke <state-directory>"
    )?;
    writeln!(
        out,
        "area51 recover <state-directory>\narea51 poc managed-run <state-directory> <bundle-directory> <worker>\narea51 poc measure-native\narea51 poc recovery-probe <state-directory> <bundle-directory> <worker>\narea51 poc credential-boundary <state-directory> <bundle-directory> <worker>"
    )?;
    writeln!(
        out,
        "area51 doctor\narea51 doctor --managed [native|codex|assembly]\narea51 poc runtime <bundle-directory>\narea51 poc preview\narea51 poc approve <private-directory> <reviewed-preview-file>\narea51 poc run <bundle-directory> <static-synthetic-worker> [--ledger <private-directory>]\narea51 poc disclosures <private-directory>\narea51 poc artifacts <private-directory>\narea51 poc crash <bundle-directory> <static-synthetic-worker>"
    )?;
    writeln!(
        out,
        "area51 poc assembly-preview <private-directory> [--compile] <execution-id>...\narea51 poc assembly-approve <private-directory> <reviewed-manifest> [--compile] <execution-id>...\narea51 poc assembly-stage <private-directory> <bundle-directory> <static-synthetic-worker> [--compile] <execution-id>..."
    )?;
    writeln!(out, "area51 poc organization <private-directory>")?;
    writeln!(out, "area51 poc assemblies <private-directory>")?;
    writeln!(out, "area51 poc responses <bundle-directory> <worker>")?;
    writeln!(
        out,
        "area51 poc subscription <bundle-directory> <worker> [--ledger <private-directory>]"
    )?;
    writeln!(out, "area51 poc inference-usage <private-directory>")?;
    writeln!(out, "area51 poc live-subscription-init <ledger>")?;
    writeln!(
        out,
        "area51 poc live-subscription-gate <bundle-directory> <worker>"
    )?;
    writeln!(
        out,
        "area51 poc live-subscription <bundle-directory> <worker> <ledger> <profile-directory> <profile> <model> <requests> <tokens> --accept-provider-usage-without-hard-cap"
    )?;
    writeln!(
        out,
        "area51 auth inference-preview <ledger> <profile-directory> <profile> <assignment> <model> <requests> <tokens>"
    )?;
    writeln!(
        out,
        "area51 auth inference-approve <ledger> <profile-directory> <profile> <assignment> <model> <requests> <tokens> <reviewed-file>"
    )?;
    writeln!(
        out,
        "area51 auth managed-inference-draft\narea51 auth managed-inference-preview <state> <profile-directory> <profile> <model> <requests> <tokens> [--capture-checkpoint]\narea51 auth managed-inference-approve <state> <profile-directory> <profile> <model> <requests> <tokens> <reviewed-file> [--capture-checkpoint]\narea51 auth managed-inference-run <state> <profile-directory> <profile> <model> <requests> <tokens> --accept-provider-usage-without-hard-cap [--capture-checkpoint]\narea51 auth managed-inference-usage <state>"
    )?;
    writeln!(
        out,
        "area51 auth protected-inference-preview|protected-inference-approve <state> <assignment-id> <profile-directory> <profile> <model> <requests> <tokens> <trusted-publisher-public-key> <reviewed-release-sha256> [reviewed-file]"
    )?;
    writeln!(out, "area51 poc signin")?;
    writeln!(
        out,
        "area51 infer-local <state> <assignment> <synthetic-output> [--capture-checkpoint]"
    )?;
    writeln!(out, "area51 poc model-catalog")?;
    writeln!(
        out,
        "area51 poc sign-protected-rehearsal <archive> <release-metadata> <new-evidence-directory>"
    )?;
    writeln!(
        out,
        "area51 poc protected-native <publisher-key> <reviewed-release-sha256>"
    )?;
    writeln!(
        out,
        "area51 poc repository-native <state-directory> <assignment> <replacement-file> [--child <assignment>]\narea51 poc repository-patch <state-directory> <assignment> <fixture.json>\narea51 poc repository-patch-inference <state-directory> <assignment> <fixture.json>"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 poc repository-base-cutover <state-directory> <assignment> <target-catalog-review-sha256> <replacement-file> <continuation-note-file>\narea51 poc repository-model-cutover <state-directory> <assignment> <target-catalog-review-sha256> <replacement-file> <continuation-note-file> [--restage|--revoke-target-before-restore|--staged-only] (synthetic pinned loopback only)"
    )?;
    writeln!(
        out,
        "area51 hangar recovery-list <state>\narea51 hangar recover <state> <execution> <checkpoint-seal> <new-private-output.json>\narea51 source publish-opaque <state> <program> <cell> <regular-file>"
    )?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    writeln!(
        out,
        "area51 poc repository-opaque-inference <state> <assignment> <replacement> (synthetic pinned loopback only)\narea51 poc repository-observe-opaque <state> <assignment> (synthetic pinned loopback observation)\narea51 poc repository-observe-reviewed-text <state> <assignment> <byte-ceiling> (synthetic pinned loopback result-policy check)"
    )?;
    writeln!(
        out,
        "area51 commission repository-preview <state> <parent> <child>\narea51 commission repository-approve <state> <parent> <child> <reviewed-file>"
    )?;
    writeln!(out, "area51 poc oidc-discovery")?;
    writeln!(
        out,
        "area51 poc repository-implement-table <state> <assignment> [--mismatch] (synthetic pinned loopback only)"
    )?;
    writeln!(out, "area51 poc credential-store")?;
    writeln!(out, "area51 poc enrollment")?;
    writeln!(out, "area51 poc refresh")?;
    writeln!(out, "area51 poc signout")?;
    writeln!(
        out,
        "area51 poc codex-contractor <bundle-directory> <worker>"
    )?;
    writeln!(
        out,
        "area51 poc claude-preflight <bundle-directory> <worker> <pinned-claude> <pinned-musl-loader>"
    )?;
    writeln!(
        out,
        "area51 poc claude-read-scope <bundle-directory> <worker> <pinned-claude> <pinned-musl-loader>"
    )?;
    writeln!(
        out,
        "area51 poc claude-credential-read-denial <bundle-directory> <worker> <pinned-claude> <pinned-musl-loader>"
    )?;
    writeln!(
        out,
        "area51 poc claude-no-tools <bundle-directory> <worker> <pinned-claude> <pinned-musl-loader>"
    )?;
    writeln!(
        out,
        "area51 poc guest-principal <bundle-directory> <worker>"
    )?;
    writeln!(out, "area51 poc claude-egress <bundle-directory> <worker>")?;
    writeln!(out, "area51 poc claude-managed-egress")?;
    #[cfg(target_os = "linux")]
    writeln!(
        out,
        "area51 poc claude-managed-proxy <pinned-claude> <pinned-musl-loader>"
    )?;
    #[cfg(target_os = "linux")]
    writeln!(out, "area51 poc claude-managed-post-login")?;
    #[cfg(target_os = "linux")]
    writeln!(out, "area51 poc claude-managed-terminal [--director-tty]")?;
    #[cfg(target_os = "linux")]
    writeln!(
        out,
        "area51 poc claude-managed-login-help <pinned-claude> <pinned-musl-loader>"
    )?;
    #[cfg(target_os = "linux")]
    writeln!(
        out,
        "area51 poc claude-managed-login-terminal <pinned-claude> <pinned-musl-loader> [--revoke]"
    )?;
    writeln!(
        out,
        "area51 poc claude-managed-login-prompt <pinned-claude> <pinned-musl-loader>"
    )?;
    writeln!(out, "area51 poc claude-managed-login-relay")?;
    writeln!(out, "area51 poc claude-joined-login")?;
    writeln!(out, "area51 poc claude-browser-handoff")?;
    writeln!(out, "area51 poc claude-volume")?;
    writeln!(
        out,
        "area51 auth claude-retain-preview <state> <organization-uuid>"
    )?;
    writeln!(
        out,
        "area51 auth claude-retain <state> <organization-uuid> <review-sha256>"
    )?;
    writeln!(
        out,
        "area51 auth claude-retained-forget <state> <organization-uuid>"
    )?;
    writeln!(out, "area51 poc claude-policy-diagnostic")?;
    writeln!(out, "area51 poc claude-idle-login")?;
    writeln!(out, "area51 poc claude-direct-terminal")?;
    #[cfg(target_os = "linux")]
    writeln!(
        out,
        "area51 poc claude-managed-login-opener <pinned-claude> <pinned-musl-loader>"
    )?;
    writeln!(out, "area51 auth claude-login-preview <organization-uuid>")?;
    writeln!(out, "area51 auth claude-policy-preview <organization-uuid>")?;
    writeln!(
        out,
        "area51 auth claude-policy-check <organization-uuid> <review-sha256>"
    )?;
    writeln!(
        out,
        "area51 auth claude-attended-preview <organization-uuid>"
    )?;
    writeln!(
        out,
        "area51 auth claude-attended-login <organization-uuid> <review-sha256>"
    )?;
    writeln!(
        out,
        "area51 poc claude-proxy-preflight <bundle-directory> <worker> <pinned-claude> <pinned-musl-loader>"
    )?;
    writeln!(out, "{}", crate::contractor_cli::usage())?;
    writeln!(out, "area51 doctor --managed claude")?;
    writeln!(
        out,
        "area51 poc contractor-artifact-preview\narea51 poc contractor-artifact-approve <ledger> <review>\narea51 poc contractor-artifact <ledger> <bundle-directory> <worker>"
    )?;
    writeln!(
        out,
        "area51 auth enroll <private-directory> <profile>\narea51 auth reauthorize <private-directory> <profile>"
    )?;
    writeln!(
        out,
        "area51 auth status <private-directory> <profile>\narea51 auth refresh <private-directory> <profile>"
    )?;
    writeln!(
        out,
        "area51 auth browse <state-directory> <profile-directory> <profile>"
    )?;
    writeln!(
        out,
        "area51 auth signout <private-directory> <profile> [--local-only]"
    )?;
    writeln!(out, "area51 auth models <private-directory> <profile>")?;
    writeln!(
        out,
        "area51 auth registration <private-directory> <profile>"
    )?;
    writeln!(
        out,
        "area51 poc checkpoint-capture <private-directory> <bundle-directory> <worker>\narea51 poc checkpoint-preview <private-directory> <source-execution>\narea51 poc checkpoint-approve <private-directory> <source-execution> <reviewed-file>\narea51 poc checkpoint-resume <private-directory> <bundle-directory> <worker> <source-execution>\narea51 poc checkpoints <private-directory>"
    )?;
    writeln!(
        out,
        "area51 poc archive <private-directory>\narea51 poc archive-disclosures <private-directory>\narea51 poc archive-review <private-directory> <proposal-id>\narea51 poc archive-accept <private-directory> <proposal-id> <reviewed-file>"
    )?;
    writeln!(
        out,
        "area51 archive disclosures <state-directory> <execution-id>"
    )?;
    writeln!(
        out,
        "area51 archive browse <state-directory> [synthetic-fixture-ledger-directory]"
    )?;
    writeln!(out, "area51 archive publish <state-directory> <draft.json>")?;
    writeln!(
        out,
        "area51 archive review <state-directory> <proposal-id>\narea51 archive accept <state-directory> <proposal-id> <reviewed-file>"
    )?;
    writeln!(out, "area51 poc archive-browser <state-directory>")?;
    writeln!(
        out,
        "area51 poc release-preview [severity]\narea51 poc release-approve <private-directory> <reviewed-release> [severity]\narea51 poc releases <private-directory>\narea51 poc exposure-probe <private-directory> <bundle-directory> <worker>"
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_research_routes_are_not_shared_routes_or_historical_reads() {
        for mode in [
            "reference-approve",
            "reference-stage",
            "reference-observe-preview",
            "reference-observe",
            "reference-prepare-observe-preview",
            "reference-observe-prepared",
            "package-policy-preview",
            "package-policy-approve",
            "package-request",
        ] {
            assert!(retired_research_provisioning("source", mode), "{mode}");
        }
        assert!(retired_research_provisioning("poc", "oci-default-run"));
        for (command, mode) in [
            ("source", "reference-preview"),
            ("source", "package-policy-revoke"),
            ("source", "publish-opaque"),
            ("image", "default-prepare"),
            ("image", "package-policy-approve"),
            ("assign", "repository-local-run"),
        ] {
            assert!(!retired_research_provisioning(command, mode));
        }
    }
}
