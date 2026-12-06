//! Exact synthetic coding exercise. Neither side executes model-produced code.

pub const SOURCE: &str = "pub fn score() -> u16 { 1729 }";
pub const EXPECTED: &str = "pub fn score() -> u16 { 1730 }";
pub const BUDGET_USD: &str = "0.10";
pub const INSTRUCTION: &str = "Increment the returned number by one. Return only the complete updated Rust source, formatted on one line without Markdown.";
pub const CODING_FLAGS: &[&str] = &[
    "--print",
    "--restricted",
    "--no-session-persistence",
    "--no-chrome",
    "--tools",
    "",
    "--permission-mode",
    "dontAsk",
    "--strict-mcp-config",
    "--mcp-config",
    r#"{"mcpServers":{}}"#,
    "--disallowedTools",
    "mcp__*",
    "--max-turns",
    "1",
];

pub fn validate_artifact(output: &[u8]) -> Option<&[u8]> {
    let plain = output.strip_suffix(b"\n").unwrap_or(output);
    let exact = if plain.starts_with(b"```rust\n") && plain.ends_with(b"\n```") {
        &plain[8..plain.len() - 4]
    } else {
        plain
    };
    (exact == EXPECTED.as_bytes()).then_some(exact)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_expected_fixed_inert_artifact_can_leave_the_guest() {
        assert_eq!(
            validate_artifact(EXPECTED.as_bytes()),
            Some(EXPECTED.as_bytes())
        );
        assert_eq!(
            validate_artifact(format!("```rust\n{EXPECTED}\n```\n").as_bytes()),
            Some(EXPECTED.as_bytes())
        );
        assert!(validate_artifact(SOURCE.as_bytes()).is_none());
        assert!(
            validate_artifact(format!("{EXPECTED}\n// unapproved content").as_bytes()).is_none()
        );
        assert!(validate_artifact(b"no artifact").is_none());
    }
}
