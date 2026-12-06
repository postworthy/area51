//! Discover installed clients through their documented status commands.
//! The official client owns authentication. Only headless chat is offered here.

use std::{
    env, fs,
    io::{self, Read, Write},
    os::{
        fd::OwnedFd,
        unix::{fs::PermissionsExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use super::{
    assistant::{ASSISTANT_KEY_VARS, ChatOutput},
    local_chat,
};
use crate::Result;
use sha2::{Digest, Sha256};

const MAX_STATUS_BYTES: usize = 8192;
const STATUS_DEADLINE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Client {
    Codex,
    Claude,
}

impl Client {
    const ALL: [Self; 2] = [Self::Codex, Self::Claude];

    fn binary(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Codex => "Codex",
            Self::Claude => "Claude Code",
        }
    }

    fn status_args(self) -> [&'static str; 2] {
        match self {
            Self::Codex => ["login", "status"],
            Self::Claude => ["auth", "status"],
        }
    }

    fn mode(self, data: &[u8]) -> Option<&'static str> {
        match self {
            Self::Codex => {
                std::str::from_utf8(data)
                    .ok()?
                    .lines()
                    .find_map(|line| match line.trim() {
                        "Logged in using ChatGPT" => Some("ChatGPT"),
                        "Logged in using access token"
                        | "Logged in using personal access token" => Some("access token"),
                        "Logged in using workload identity" => Some("workload identity"),
                        line if line.starts_with("API key configured - ")
                            || line.starts_with("Logged in using an API key") =>
                        {
                            Some("API key")
                        }
                        _ => None,
                    })
            }
            Self::Claude => {
                let status: serde_json::Value = serde_json::from_slice(data).ok()?;
                if status.get("loggedIn").and_then(|v| v.as_bool()) == Some(false) {
                    return None;
                }
                match status["authMethod"].as_str()? {
                    "claude.ai" => Some("Claude account"),
                    "oauth_token" => Some("OAuth"),
                    "api_key" | "api_key_helper" => Some("API key"),
                    "third_party" => Some("third-party provider"),
                    _ => None,
                }
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Session {
    client: Client,
    executable: PathBuf,
    mode: &'static str,
    account: Option<[u8; 32]>,
}

impl Session {
    fn detect(client: Client, directory: &Path) -> Option<Self> {
        let executable = resolve(client)?;
        let bytes = read_status(client, &executable, directory).ok()?;
        let mode = client.mode(&bytes)?;
        if client == Client::Codex && mode != "ChatGPT" {
            return None;
        }
        let account = if client == Client::Claude {
            let status: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
            let fields = serde_json::json!([
                status["email"],
                status["orgId"],
                status["organizationId"],
                status["subscriptionType"]
            ]);
            fields
                .as_array()?
                .iter()
                .take(3)
                .any(|field| field.as_str().is_some_and(|value| !value.is_empty()))
                .then(|| Sha256::digest(fields.to_string().as_bytes()).into())
        } else {
            None
        };
        Some(Self {
            client,
            executable,
            mode,
            account,
        })
    }

    pub(super) fn report(output: &mut impl Write) -> Result<Vec<Self>> {
        let scratch = tempfile::tempdir()?;
        let sessions: Vec<_> = Client::ALL
            .into_iter()
            .filter_map(|client| Self::detect(client, scratch.path()))
            .collect();
        if sessions.is_empty() {
            writeln!(
                output,
                "No supported sign-in detected for Codex or Claude Code on PATH."
            )?;
        } else {
            writeln!(output, "\nDetected local CLI sign-ins")?;
            for session in &sessions {
                writeln!(
                    output,
                    "  /ai use {}   {} ({})",
                    session.client.binary(),
                    session.client.title(),
                    session.mode
                )?;
            }
            writeln!(
                output,
                "Selection keeps chat here and uses the official CLI behind the scenes.\nThis is a chat route, not protected worker execution."
            )?;
        }
        Ok(sessions)
    }

    pub(super) fn selected(sessions: &[Self], name: &str) -> Result<Self> {
        let selected = sessions
            .iter()
            .find(|s| s.client.binary() == name)
            .cloned()
            .ok_or(
                "Use /ai first, then select a detected CLI with /ai use codex or /ai use claude.",
            )?;
        let scratch = tempfile::tempdir()?;
        if Self::detect(selected.client, scratch.path()).as_ref() != Some(&selected) {
            return Err("The CLI or reported sign-in changed. Run /ai again.".into());
        }
        selected.bind(scratch.path())
    }

    pub(super) fn restore(name: &str) -> Result<Self> {
        let client = Client::ALL
            .into_iter()
            .find(|client| client.binary() == name)
            .ok_or("Unknown saved CLI route.")?;
        let scratch = tempfile::tempdir()?;
        Self::detect(client, scratch.path())
            .ok_or("The saved CLI sign-in is unavailable.")?
            .bind(scratch.path())
    }

    fn bind(mut self, cwd: &Path) -> Result<Self> {
        if self.client == Client::Codex {
            self.account = Some(local_chat::codex_binding(process(&self.executable, cwd))?);
        }
        Ok(self)
    }

    pub(super) fn preference_binding(&self) -> Option<[u8; 32]> {
        use std::os::unix::ffi::OsStrExt;
        let mut bound = Sha256::new();
        bound.update(b"AREA51 saved official CLI route v1");
        bound.update(self.account?);
        bound.update(self.executable.as_os_str().as_bytes());
        bound.update(self.mode.as_bytes());
        Some(bound.finalize().into())
    }

    pub(super) fn label(&self) -> String {
        format!("{} / {}", self.client.title(), self.mode)
    }

    pub(super) fn supports_thinking_request(&self) -> bool {
        self.client == Client::Codex
    }

    pub(super) fn stream(
        &mut self,
        instructions: &str,
        prompt: &str,
        thinking: bool,
        output: &mut impl ChatOutput,
    ) -> Result<String> {
        let scratch = tempfile::tempdir()?;
        let cwd = scratch.path().canonicalize()?;
        let current = Self::detect(self.client, &cwd)
            .ok_or("The CLI sign-in is not available. Run /ai again.")?;
        if current.executable != self.executable
            || current.mode != self.mode
            || (self.client == Client::Claude && self.account != current.account)
        {
            return Err("The CLI or reported sign-in changed. Run /ai again.".into());
        }
        let command = || process(&self.executable, &cwd);
        match self.client {
            Client::Codex => local_chat::codex(
                command,
                &cwd,
                instructions,
                prompt,
                &mut self.account,
                thinking,
                output,
            ),
            Client::Claude => local_chat::claude(command(), instructions, prompt, output),
        }
    }
}

fn resolve(client: Client) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| {
            let path = dir.join(client.binary());
            let metadata = fs::metadata(&path).ok()?;
            if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
                return None;
            }
            fs::canonicalize(path).ok()
        })
}

fn process(executable: &Path, directory: &Path) -> Command {
    let mut cmd = Command::new(executable);
    cmd.current_dir(directory);
    // This handoff uses CLI-managed authentication. A key given to the
    // native Director assistant must not override it or reach agent tools.
    for key in ASSISTANT_KEY_VARS {
        cmd.env_remove(key);
    }
    cmd
}

fn read_status(client: Client, executable: &Path, directory: &Path) -> io::Result<Vec<u8>> {
    let (mut reader, writer) = UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    let mut command = process(executable, directory);
    command
        .args(client.status_args())
        .stdin(Stdio::null())
        .process_group(0);
    if client == Client::Codex {
        command.stderr(Stdio::from(OwnedFd::from(writer.try_clone()?)));
    } else {
        command.stderr(Stdio::null());
    }
    let mut child = command.stdout(Stdio::from(OwnedFd::from(writer))).spawn()?;
    drop(command);
    let deadline = Instant::now() + STATUS_DEADLINE;
    let mut captured = Vec::new();
    let mut buffer = [0; 1024];
    let read = (|| {
        loop {
            match reader.read(&mut buffer) {
                Ok(n) if n > 0 => {
                    if captured.len() + n > MAX_STATUS_BYTES {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    captured.extend_from_slice(&buffer[..n]);
                }
                Ok(_) => {
                    if let Some(exit) = child.try_wait()? {
                        return if exit.success() {
                            Ok(())
                        } else {
                            Err(io::ErrorKind::PermissionDenied.into())
                        };
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    })();
    if read.is_err() && child.try_wait()?.is_none() {
        // The child is unreaped, so its PID (also the group ID) cannot be reused.
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
        }
        let _ = child.wait();
    }
    read?;
    Ok(captured)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_labels_never_echo_identity_or_secrets() {
        assert_eq!(
            Client::Codex.mode(b"API key configured - sk-SYNTHETIC"),
            Some("API key")
        );
        assert_eq!(Client::Codex.mode(b"Not logged in"), None);
        assert_eq!(
            Client::Claude.mode(
                br#"{"loggedIn":true,"authMethod":"claude.ai","email":"private@example.test"}"#
            ),
            Some("Claude account")
        );
        assert_eq!(
            Client::Claude.mode(br#"{"loggedIn":false,"authMethod":"claude.ai"}"#),
            None
        );
        assert_eq!(
            Client::Claude.mode(br#"{"loggedIn":true,"authMethod":"none"}"#),
            None
        );
    }
}
