//! One Contractor command grammar for dispatch and public help.

use std::{ffi::OsString, path::Path};

use crate::{
    Result, contractor_import,
    director_assignment::{claude, contractor},
    poc,
};

use crate::contractor_syntax::{Action, COMMANDS};

fn parse(arguments: &[OsString]) -> Option<(Action, &[OsString])> {
    for command in COMMANDS {
        let words = command.words.split_ascii_whitespace();
        let count = words.clone().count();
        if arguments.len() == count + command.operands.split_ascii_whitespace().count()
            && arguments.iter().zip(words).all(|(a, b)| a == b)
        {
            return Some((command.action, &arguments[count..]));
        }
    }
    // Preserve the original short import syntax without advertising it as a provider.
    if let [verb, path] = arguments
        && verb == "import"
        && path != "codex"
        && path != "claude"
    {
        return Some((Action::ImportCodex, &arguments[1..]));
    }
    None
}

pub(crate) fn usage() -> String {
    COMMANDS
        .iter()
        .map(|command| {
            format!("area51 contractor {} {}", command.words, command.operands)
                .trim_end()
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn guide() -> String {
    let sections = [
        "contractors",
        "credential-free-codex-rehearsal",
        "codex-assignment-review",
        "codex-contractor-live-account-qualification",
        "credential-free-claude-smoke",
        "live-claude-synthetic-smoke",
        "retained-claude-assignment-review",
    ];
    crate::public_docs::collected(&sections)
}

pub(crate) fn command_reference(query: &str) -> String {
    COMMANDS
        .iter()
        .map(|command| {
            format!("contractor {} {}", command.words, command.operands)
                .trim_end()
                .to_owned()
        })
        .filter(|line| {
            line == query
                || line
                    .strip_prefix(query)
                    .is_some_and(|suffix| suffix.starts_with(' '))
        })
        .map(|line| format!("area51 {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn run(arguments: &[OsString]) -> Result<()> {
    let Some((action, args)) = parse(arguments) else {
        return Err(
            "Unknown Contractor command or wrong arguments. Use area51 contractor help.".into(),
        );
    };
    use Action::*;
    match (action, args) {
        (Help, []) => {
            println!("{}", guide());
            Ok(())
        }
        (ImportCodex, [source]) => contractor_import::import(Path::new(source)),
        (ImportClaude, [binary, loader]) => {
            contractor_import::import_claude(Path::new(binary), Path::new(loader))
        }
        (SmokeClaude, []) => poc::claude_import_smoke(),
        (RehearseClaude, []) => poc::claude_coding_rehearsal(),
        (LivePreviewClaude, [org]) => {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            poc::claude_attended_login_preview(
                org,
                &mut std::io::stdout().lock(),
                poc::AttendedPurpose::Coding,
            )
        }
        (LiveSmokeClaude, [org, digest]) => {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            let digest = digest.to_str().ok_or("review SHA-256 must be UTF-8")?;
            poc::claude_attended_login(org, digest, poc::AttendedPurpose::Coding)
        }
        (RetainedPreviewClaude, [state, org]) => {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            poc::claude_preview_retained(
                Path::new(state),
                org,
                false,
                &mut std::io::stdout().lock(),
            )
        }
        (RetainedSmokeClaude, [state, org, digest]) => {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            let digest = digest.to_str().ok_or("review SHA-256 must be UTF-8")?;
            poc::claude_run_retained(Path::new(state), org, digest, false)
        }
        (PreviewClaudeAssignment, [state, assignment, org]) => {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            claude::preview(
                Path::new(state),
                assignment,
                org,
                None,
                &mut std::io::stdout().lock(),
            )
        }
        (ApproveClaudeAssignment, [state, assignment, org, file]) => {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            claude::approve(Path::new(state), assignment, org, None, Path::new(file))
        }
        (RunClaudeAssignment, [state, assignment, org, digest]) => {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            let digest = digest.to_str().ok_or("review SHA-256 must be UTF-8")?;
            claude::run(Path::new(state), assignment, org, None, digest)
        }
        (PreviewClaudeTool, [state, assignment, org, catalog]) => {
            let (org, catalog) = claude_tool_recipient(org, catalog)?;
            claude::preview(
                Path::new(state),
                assignment,
                org,
                Some(catalog),
                &mut std::io::stdout().lock(),
            )
        }
        (ApproveClaudeTool, [state, assignment, org, catalog, file]) => {
            let (org, catalog) = claude_tool_recipient(org, catalog)?;
            claude::approve(
                Path::new(state),
                assignment,
                org,
                Some(catalog),
                Path::new(file),
            )
        }
        (RunClaudeTool, [state, assignment, org, catalog, digest]) => {
            let (org, catalog) = claude_tool_recipient(org, catalog)?;
            let digest = digest.to_str().ok_or("review SHA-256 must be UTF-8")?;
            claude::run(Path::new(state), assignment, org, Some(catalog), digest)
        }
        (RevokeClaudeTool, [state, assignment]) => {
            claude::revoke_tool_result(Path::new(state), assignment)
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        (OciPreview, [state, assignment, digest]) => {
            contractor::oci(Path::new(state), assignment, digest, "preview", None)
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        (OciApprove, [state, assignment, digest, review]) => contractor::oci(
            Path::new(state),
            assignment,
            digest,
            "approve",
            Some(Path::new(review)),
        ),
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        (OciRun, [state, assignment, digest]) => {
            contractor::oci(Path::new(state), assignment, digest, "run", None)
        }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        )))]
        (OciPreview | OciApprove | OciRun, _) => Err(
            "Shared Codex OCI rehearsal is only available on Linux x86-64 and Apple silicon".into(),
        ),
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        (ClaudeOciPreview, [state, assignment, digest]) => {
            crate::director_assignment::claude_oci::dispatch(
                Path::new(state),
                assignment,
                digest,
                "preview",
                None,
            )
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        (ClaudeOciApprove, [state, assignment, digest, file]) => {
            crate::director_assignment::claude_oci::dispatch(
                Path::new(state),
                assignment,
                digest,
                "approve",
                Some(Path::new(file)),
            )
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        (ClaudeOciRun, [state, assignment, digest]) => {
            crate::director_assignment::claude_oci::dispatch(
                Path::new(state),
                assignment,
                digest,
                "run",
                None,
            )
        }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        )))]
        (ClaudeOciPreview | ClaudeOciApprove | ClaudeOciRun, _) => {
            Err("Signed-out Claude OCI is not available on this platform".into())
        }
        (Preview, [state, assignment]) => contractor::review(Path::new(state), assignment, None),
        (Approve, [state, assignment, file]) => {
            contractor::review(Path::new(state), assignment, Some(Path::new(file)))
        }
        (Run, [state, assignment]) => contractor::run(
            Path::new(state),
            assignment,
            poc::managed_contractor::Scenario::Complete,
        ),
        (LiveDraft, []) => contractor::live_draft(),
        (LivePreview | LiveApprove | LiveRun, args) => contractor::live(&arguments[0], args),
        _ => Err("Internal Contractor syntax does not match dispatch.".into()),
    }
}

fn claude_tool_recipient<'a>(
    org: &'a std::ffi::OsStr,
    catalog: &std::ffi::OsStr,
) -> Result<(&'a str, [u8; 32])> {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return Err("retained Claude tool qualification is available only on the approved Apple-silicon work host".into());
    }
    Ok((
        org.to_str().ok_or("organization UUID must be UTF-8")?,
        crate::oci_catalog::hash_arg(catalog.to_str().ok_or("OCI review SHA-256 must be UTF-8")?)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_contractor_commands_use_the_dispatch_grammar() {
        for command in COMMANDS {
            let text = format!("area51 contractor {} {}", command.words, command.operands);
            let arguments: Vec<_> = text
                .split_ascii_whitespace()
                .skip(2)
                .map(OsString::from)
                .collect();
            assert_eq!(
                parse(&arguments).map(|(action, _)| action),
                Some(command.action),
                "{text}"
            );
            assert!(
                command_reference(&format!("contractor {}", command.words))
                    .contains(text.trim_end())
            );
        }
    }
}
