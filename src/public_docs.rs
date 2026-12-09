//! Public text from the build, with no access to Director state.

use std::fmt::Write;

include!(concat!(env!("OUT_DIR"), "/public_manual.rs"));

const SECTION_BYTES: usize = 3600;

pub(crate) fn collected(ids: &[&str]) -> String {
    ids.iter()
        .map(|id| {
            let (_, title, body) = section(id).expect("shipped Contractor manual section");
            format!("{title}\n{body}")
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn section(id: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    SECTIONS
        .iter()
        .find(|(key, _, _)| !key.starts_with("legacy-") && key.eq_ignore_ascii_case(id))
}

pub(crate) fn manual(id: &str, part: usize) -> String {
    let Some((_, heading, body)) = section(id) else {
        return "No manual section has that ID. Search the public documentation first.".into();
    };
    let mut parts = Vec::new();
    let mut remainder = *body;
    while remainder.len() > SECTION_BYTES {
        let mut split = SECTION_BYTES;
        while !remainder.is_char_boundary(split) {
            split -= 1;
        }
        if let Some(line_end) = remainder[..split].rfind('\n')
            && line_end > SECTION_BYTES / 2
        {
            split = line_end + 1;
        }
        let (head, tail) = remainder.split_at(split);
        parts.push(head);
        remainder = tail;
    }
    parts.push(remainder);
    let Some(text) = part.checked_sub(1).and_then(|i| parts.get(i)) else {
        return format!("Section {id} has {} part(s).", parts.len());
    };
    format!(
        "Manual: {heading} (section {id}, part {part}/{})\n{text}",
        parts.len()
    )
}

pub(crate) fn skill(id: &str) -> &'static str {
    match id {
        key if key.eq_ignore_ascii_case("contractors") => CONTRACTOR_SKILL,
        _ => "No shipped skill has that ID. Search the public documentation first.",
    }
}

pub(crate) fn search(query: &str) -> String {
    let terms: Vec<_> = query
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| word.len() > 2)
        .take(10)
        .map(str::to_ascii_lowercase)
        .collect();
    let score = |heading: &str, content: &str| -> usize {
        let heading = heading.to_ascii_lowercase();
        let content = content.to_ascii_lowercase();
        terms
            .iter()
            .map(|word| {
                usize::from(heading.contains(word)) * 5 + usize::from(content.contains(word))
            })
            .sum()
    };
    let mut results = vec![(
        score(
            "Isolated Contractor discovery Codex Claude",
            CONTRACTOR_SKILL,
        ),
        "skill",
        "contractors",
        "Contractor discovery",
    )];
    results.extend(
        SECTIONS
            .iter()
            .filter(|(id, _, _)| !id.starts_with("legacy-"))
            .map(|&(id, title, body)| (score(title, body), "manual", id, title)),
    );
    results.sort_by_key(|&(score, ..)| std::cmp::Reverse(score));
    let mut result = String::new();
    for (_, kind, id, title) in results.into_iter().filter(|&(score, ..)| score > 0).take(8) {
        writeln!(result, "{kind}, ID: {id} — {title}").unwrap();
    }
    if result.is_empty() {
        "No matches in the shipped public documentation. Try a shorter keyword.".into()
    } else {
        format!(
            "Use the listed kind as the action and the exact ID as the key. A manual result uses action manual, not skill.\n{result}"
        )
    }
}

pub(crate) fn command(query: &str) -> String {
    let query = query.strip_prefix("area51 ").unwrap_or(query);
    let exact = crate::contractor_cli::command_reference(query);
    if !exact.is_empty() {
        return exact;
    }
    let mut usage = Vec::new();
    let text = if query.starts_with('/') {
        super::director::public_command_help()
    } else {
        crate::cli_help::write(&mut usage).expect("writing CLI usage into memory");
        std::str::from_utf8(&usage).expect("built-in command help is UTF-8")
    };
    let prefix = format!("area51 {query}");
    let mut result = String::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| {
            let wanted = if query.starts_with('/') {
                query
            } else {
                &prefix
            };
            *line == wanted
                || line
                    .strip_prefix(wanted)
                    .is_some_and(|rest| rest.starts_with(' '))
        })
        .take(12)
    {
        if result.len() + line.len() + 1 > SECTION_BYTES {
            break;
        }
        writeln!(result, "{line}").unwrap();
    }
    if result.is_empty() {
        "No published command matches. Use a command prefix such as contractor or /help.".into()
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contractor_discovery_finds_the_skill_manual_and_dispatch_syntax() {
        let hits = search("isolated Codex Contractor");
        assert!(
            hits.lines()
                .nth(1)
                .unwrap()
                .starts_with("skill, ID: contractors")
        );
        assert!(manual("CONTRACTORS", 1).contains("Director chat and isolated Contractors"));
        assert!(skill("contractors").contains("manual:credential-free-codex-rehearsal"));
        assert!(
            manual("credential-free-codex-rehearsal", 1).contains("area51 doctor --managed codex")
        );
        assert_eq!(
            command("contractor import codex"),
            "area51 contractor import codex LINUX_CODEX"
        );
        assert!(manual("../../anything", 1).contains("No manual section"));
        assert!(command("/help").contains("/help [contractors]"));
    }

    #[test]
    fn clean_room_discovery_prefers_the_generic_shared_workflow() {
        let hits = search("clean-room workflow");
        assert!(
            hits.lines()
                .next()
                .unwrap()
                .contains("action manual, not skill")
        );
        assert!(
            hits.lines()
                .nth(1)
                .unwrap()
                .starts_with("manual, ID: clean-room-workflow-in-shared-oci-hangars"),
            "{hits}"
        );
        let shared = manual("clean-room-workflow-in-shared-oci-hangars", 1);
        assert!(shared.contains("ordinary Assignments in separate Cells"));
        assert!(
            shared.contains("No plan file") || shared.contains("do not need to supply a plan file")
        );
        assert!(!shared.contains("reference-prepare-observe-preview"));
        let legacy = manual("legacy-research-provisioning-compatibility", 1);
        assert!(legacy.contains("No manual section"));
        assert!(
            !search("legacy research provisioning")
                .contains("legacy-research-provisioning-compatibility")
        );
    }
}
