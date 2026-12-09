//! Recognize human plan instructions before sending chat to the model.
//! A tool result, saved history, or alert cannot enter this path.

use std::path::Path;

use crate::Result;

pub(super) enum PlanChat<'a> {
    Preview(&'a Path),
    CleanRoomReview,
    Authorize(&'a Path),
    Confirm,
    Cancel,
}

pub(super) fn parse(
    prompt: &str,
    pending: bool,
    just_previewed: bool,
) -> Result<Option<PlanChat<'_>>> {
    if prompt.contains(['\n', '\r']) {
        return Ok(None);
    }
    let prompt = prompt.trim();
    let plain = prompt
        .trim_end_matches(['.', '!', '?'])
        .trim_end()
        .to_ascii_lowercase();
    if matches!(
        plain.as_str(),
        "show me the exact clean-room review"
            | "show me the exact clean-room reviews"
            | "show me the exact intake review"
            | "show me the exact completed intake review"
            | "show me the exact completed intake review, without approving or running it"
    ) {
        return Ok(Some(PlanChat::CleanRoomReview));
    }
    if pending {
        if matches!(
            plain.as_str(),
            "cancel the plan review"
                | "cancel this plan"
                | "don't run the plan"
                | "do not run the plan"
        ) {
            return Ok(Some(PlanChat::Cancel));
        }
        if matches!(
            plain.as_str(),
            "confirm the plan"
                | "confirm and run the plan"
                | "confirm and execute the plan"
                | "yes, run it"
                | "yes run it"
                | "yes, run the plan"
                | "yes, execute it"
                | "go ahead and run it"
                | "go ahead and execute it"
                | "run it"
                | "execute it"
        ) || (just_previewed && matches!(plain.as_str(), "yes" | "confirm" | "go ahead"))
        {
            return Ok(Some(PlanChat::Confirm));
        }
    }
    let mut command = prompt;
    for prefix in ["please ", "can you ", "could you ", "would you "] {
        if let Some(rest) = strip(command, prefix) {
            command = rest.trim_start();
            break;
        }
    }
    for (verb, execute) in [
        ("run ", true),
        ("execute ", true),
        ("start ", true),
        ("review ", false),
        ("preview ", false),
        ("show me ", false),
    ] {
        let Some(rest) = strip(command, verb) else {
            continue;
        };
        for (subject, reviewed) in [
            ("the reviewed plan", true),
            ("this reviewed plan", true),
            ("the approved plan", true),
            ("this approved plan", true),
            ("reviewed plan", true),
            ("approved plan", true),
            ("the plan", false),
            ("this plan", false),
            ("plan", false),
        ] {
            let Some(rest) = strip(rest, subject) else {
                continue;
            };
            if rest.is_empty() {
                if pending && execute {
                    return Ok(Some(PlanChat::Confirm));
                }
                return Ok(None);
            }
            if !rest.starts_with(char::is_whitespace) {
                continue;
            }
            let mut tail = rest.trim();
            for prefix in ["at ", "from ", "in "] {
                if let Some(rest) = strip(tail, prefix) {
                    tail = rest.trim();
                    break;
                }
            }
            if !tail.starts_with(['/', '`', '\'', '"']) {
                // A plan referenced by its title in an active workflow should
                // remain ordinary chat. Only an explicit path opens a file.
                return Ok(None);
            }
            let path = absolute_path(tail)?;
            return Ok(Some(if execute && reviewed {
                PlanChat::Authorize(path)
            } else {
                PlanChat::Preview(path)
            }));
        }
    }
    Ok(None)
}

fn strip<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    input
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))?;
    input.get(prefix.len()..)
}

fn absolute_path(text: &str) -> Result<&Path> {
    if text.chars().any(char::is_control) {
        return Err("plan path contains a control character".into());
    }
    let path = if let Some(quote) = text
        .chars()
        .next()
        .filter(|ch| matches!(ch, '`' | '\'' | '"'))
    {
        let (path, tail) = text[1..]
            .split_once(quote)
            .ok_or("close the quote around the plan path")?;
        if !matches!(tail.trim(), "." | "!" | "?" | "") {
            return Err("give one exact plan file path".into());
        }
        path
    } else {
        if text.contains(char::is_whitespace) {
            return Err("quote a plan path that contains spaces".into());
        }
        text.trim_end_matches(['.', '!', '?'])
    };
    let path = Path::new(path);
    if !path.is_absolute() || path.file_name().is_none() {
        return Err("use an absolute plan file path".into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_binds_plan_intent_and_exact_absolute_paths() -> Result<()> {
        assert!(
            matches!(parse("Please run the reviewed plan at `/tmp/my plan.json`.",false,false)?,
            Some(PlanChat::Authorize(path)) if path == Path::new("/tmp/my plan.json"))
        );
        assert!(
            matches!(parse("Execute the plan at /tmp/next.json",false,false)?,
            Some(PlanChat::Preview(path)) if path == Path::new("/tmp/next.json"))
        );
        assert!(matches!(
            parse("Review the plan at '/tmp/work.json'", false, false)?,
            Some(PlanChat::Preview(_))
        ));
        assert!(matches!(
            parse("Yes, run it", true, false)?,
            Some(PlanChat::Confirm)
        ));
        assert!(matches!(parse("yes", true, true)?, Some(PlanChat::Confirm)));
        assert!(parse("yes", true, false)?.is_none());
        assert!(matches!(
            parse("Show me the exact clean-room reviews.", false, false)?,
            Some(PlanChat::CleanRoomReview)
        ));
        assert!(
            parse(
                "Explain how to show me the exact clean-room review",
                false,
                false
            )?
            .is_none()
        );
        assert!(parse("run it", false, true)?.is_none());
        assert!(
            parse(
                "Do not run the reviewed plan at /tmp/work.json",
                false,
                false
            )?
            .is_none()
        );
        assert!(
            parse(
                "Explain how to execute the reviewed plan at /tmp/work.json",
                false,
                false
            )?
            .is_none()
        );
        assert!(
            parse(
                "run the reviewed plan at /tmp/first.json /tmp/second.json",
                false,
                false
            )
            .is_err()
        );
        assert!(parse("run the reviewed plan at `relative.json`", false, false).is_err());
        Ok(())
    }
}
