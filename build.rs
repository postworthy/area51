//! Build a bounded, read-only text index from the shipped man page.

use std::{collections::BTreeMap, env, fs, path::PathBuf};

#[path = "src/contractor_syntax.rs"]
mod contractor_syntax;

const MANUAL: &str = "docs/man/man1/area51.1";
const SKILL: &str = "docs/director-skills/contractors.md";

fn identifier(title: &str) -> String {
    title
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase()
}

fn plain(value: &str) -> String {
    value
        .replace(r"\-", "-")
        .replace(r"\e", "\\")
        .replace(r"\&", "")
}

fn parse_manual(source: &str) -> BTreeMap<String, (String, String)> {
    let mut sections = BTreeMap::new();
    let mut current = None::<String>;
    for line in source.lines() {
        let (macro_name, argument) = line.split_once(' ').unwrap_or((line, ""));
        if matches!(macro_name, ".SH" | ".SS") {
            let heading = plain(argument.trim_matches('"'));
            let id = identifier(&heading);
            assert!(
                !id.is_empty() && !sections.contains_key(&id),
                "duplicate or empty manual section {id}"
            );
            sections.insert(id.clone(), (heading, String::new()));
            current = Some(id);
            continue;
        }
        let Some(id) = &current else {
            continue;
        };
        let body = &mut sections.get_mut(id).unwrap().1;
        match macro_name {
            ".PP" | ".TP" | ".IP" | ".EX" | ".EE" | ".br" => body.push('\n'),
            ".B" | ".I" | ".BR" | ".BI" | ".IR" | ".RI" | ".RB" => {
                body.push_str(&plain(&argument.replace('"', "")));
                body.push('\n');
            }
            _ if line.starts_with(r#".\""#) => {}
            _ if line.starts_with('.') => panic!("unhandled AREA51 man macro {macro_name}"),
            _ => {
                body.push_str(&plain(line));
                body.push('\n');
            }
        }
    }
    sections
}

fn references(text: &str, kind: &str) -> Vec<String> {
    let marker = format!("]({kind}:");
    text.split(&marker)
        .skip(1)
        .map(|part| {
            part.split_once(')')
                .unwrap_or_else(|| panic!("unterminated {kind} reference"))
                .0
                .to_owned()
        })
        .collect()
}

fn main() {
    for path in [MANUAL, SKILL, "src/contractor_syntax.rs"] {
        println!("cargo:rerun-if-changed={path}");
    }
    let source = fs::read_to_string(MANUAL).expect("read public man page");
    let skill = fs::read_to_string(SKILL).expect("read public Contractor skill");
    let sections = parse_manual(&source);
    // Check the Contractor command names in shell examples independently of
    // the prose. The dispatcher remains the source for exact operand syntax.
    for line in source.lines().map(plain) {
        if let Some(example) = line.strip_prefix("area51 contractor ") {
            assert!(
                contractor_syntax::COMMANDS.iter().any(|spec| {
                    example == spec.words
                        || example
                            .strip_prefix(spec.words)
                            .is_some_and(|rest| rest.starts_with(' '))
                }),
                "unknown Contractor command in manual: {example}"
            );
        }
    }
    let manual_refs = references(&skill, "manual");
    let command_refs = references(&skill, "command");
    assert!(
        !manual_refs.is_empty() && !command_refs.is_empty(),
        "a skill must point to its references"
    );
    for id in manual_refs {
        assert!(
            sections.contains_key(&id),
            "unknown skill manual section: {id}"
        );
    }
    for command in command_refs {
        let name = command
            .strip_prefix("contractor ")
            .expect("expected a Contractor command reference");
        let spec = contractor_syntax::COMMANDS
            .iter()
            .find(|entry| entry.words == name)
            .unwrap_or_else(|| panic!("unknown skill command: {command}"));
        assert!(
            contractor_syntax::COMMANDS
                .iter()
                .filter(|entry| entry.action == spec.action)
                .count()
                == 1
        );
        assert!(
            !spec.operands.is_empty(),
            "expected operand syntax for {command}"
        );
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    fs::write(
        out.join("public_manual.rs"),
        format!("pub(super) const SECTIONS: &[(&str, &str, &str)] = &{:?};\npub(super) const CONTRACTOR_SKILL: &str = {skill:?};",
            sections.into_iter().map(|(id, (title, body))| (id, title, body.trim().to_owned())).collect::<Vec<_>>()),
    ).expect("write embedded public documentation");
}
