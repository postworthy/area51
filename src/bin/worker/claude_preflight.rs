//! Runs only fixed, offline diagnostics in a fresh disposable Linux guest.

use std::{
    fs,
    io::{self, Read},
    os::unix::{
        fs::{DirBuilderExt, chown},
        process::CommandExt,
    },
    path::Path,
    process::{Command, ExitStatus, Stdio},
};

use area51::protocol::{CLAUDE_FIXTURE_CONFIG as CONFIG, CLAUDE_PREFLIGHT_VERSION};

pub(super) const HOME: &str = "/dev/shm/area51-claude";
pub(super) const UID: u32 = 1000;

pub fn run() -> io::Result<()> {
    for directory in [HOME, CONFIG] {
        fs::DirBuilder::new().mode(0o700).create(directory)?;
        chown(directory, Some(UID), Some(UID))?;
    }
    let (exit, output) = diagnostic(&["--version"])?;
    let expected_version = format!("{CLAUDE_PREFLIGHT_VERSION} (Claude Code)");
    if !exit.success()
        || std::str::from_utf8(&output).map(str::trim) != Ok(expected_version.as_str())
    {
        return Err(io::Error::other(
            "Claude guest version differed from the pinned release",
        ));
    }
    verify_signed_out()
}

pub(super) fn verify_signed_out() -> io::Result<()> {
    let (exit, output) = diagnostic(&["auth", "status"])?;
    signed_out(exit.code(), &output)?;
    match Path::new(CONFIG)
        .join(".credentials.json")
        .symlink_metadata()
    {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other("Claude guest created a credential file")),
    }
}

pub(super) fn command() -> Command {
    let mut command = Command::new("/contractor/claude");
    command
        .current_dir(HOME)
        .env_clear()
        .env("HOME", HOME)
        .env("CLAUDE_CONFIG_DIR", CONFIG)
        .env("TMPDIR", HOME)
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .uid(UID)
        .gid(UID)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn diagnostic(arguments: &[&str]) -> io::Result<(ExitStatus, Vec<u8>)> {
    let mut child = command().args(arguments).stdout(Stdio::piped()).spawn()?;
    // The host broker deadline bounds a quiet or blocked child and reaps the VM.
    let mut output = Vec::new();
    let result = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("Claude guest diagnostic pipe is missing"))?
        .take(4097)
        .read_to_end(&mut output);
    if result.is_err() || output.len() > 4096 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "Claude guest diagnostic output could not be read within bounds",
        ));
    }
    Ok((child.wait()?, output))
}

fn signed_out(code: Option<i32>, output: &[u8]) -> io::Result<()> {
    let status: serde_json::Value = serde_json::from_slice(output)?;
    if code != Some(1)
        || status.get("loggedIn").and_then(serde_json::Value::as_bool) != Some(false)
        || status.get("authMethod").and_then(serde_json::Value::as_str) != Some("none")
        || status
            .get("configDirectory")
            .and_then(serde_json::Value::as_str)
            != Some(CONFIG)
    {
        return Err(io::Error::other(
            "Claude guest did not report its private signed-out configuration",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn accepts_only_the_expected_private_signed_out_configuration() {
        let valid = br#"{"loggedIn":false,"authMethod":"none","configDirectory":"/dev/shm/area51-claude/config"}"#;
        assert!(super::signed_out(Some(1), valid).is_ok());
        assert!(super::signed_out(Some(0), valid).is_err());
        let invalid: [&[u8]; 3] = [
            br#"{"loggedIn":true,"authMethod":"none","configDirectory":"/dev/shm/area51-claude/config"}"#,
            br#"{"loggedIn":false,"authMethod":"claude.ai","configDirectory":"/dev/shm/area51-claude/config"}"#,
            br#"{"loggedIn":false,"authMethod":"none","configDirectory":"/root/.claude"}"#,
        ];
        for output in invalid {
            assert!(super::signed_out(Some(1), output).is_err());
        }
    }
}
