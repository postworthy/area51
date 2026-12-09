//! Private Director chat records. No command output, credentials, or worker state are stored.
use std::{
    fs::{self, File, Permissions},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    assistant::{DEFAULT_INSTRUCTIONS, Message, Role},
    open_record, with_verified_state,
};
use crate::Result;

const PROMPT: &str = "assistant-system-prompt.json";
const CHAT_PREFIX: &str = "assistant-chat-";
pub(super) const MAX_SYSTEM_PROMPT: usize = 8192;
pub(super) const MAX_CHAT_BYTES: usize = 32 * 1024 * 1024;
pub(super) const MAX_CHAT_MESSAGES: usize = 2_048;
// Serialized JSON may grow to six bytes per byte of transcript text.
const MAX_RECORD: u64 = 6 * MAX_CHAT_BYTES as u64 + 1024 * 1024;
const MAX_RESULTS: usize = 25;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct SystemPrompt(pub(super) String);

impl Default for SystemPrompt {
    fn default() -> Self {
        Self(DEFAULT_INSTRUCTIONS.into())
    }
}

impl SystemPrompt {
    pub(super) fn draft(bytes: Vec<u8>) -> Result<Self> {
        let text = String::from_utf8(bytes)?;
        if text.trim().is_empty()
            || text.len() > MAX_SYSTEM_PROMPT
            || text.chars().any(super::terminal_text::escaped)
        {
            return Err(
                "Use nonempty UTF-8 instructions up to 8 KiB without terminal controls.".into(),
            );
        }
        Ok(Self(text))
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"AREA51 Director editable system prompt v1");
        digest.update(self.0.as_bytes());
        digest.finalize().into()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PromptRecord {
    schema: u8,
    director: [u8; 16],
    text: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Scope {
    pub(super) route: [u8; 32],
    pub(super) prompt: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChatRecord {
    schema: u8,
    director: [u8; 16],
    id: String,
    version: u64,
    route_label: String,
    system_prompt: String,
    scope: Scope,
    messages: Vec<Message>,
}

#[derive(Clone)]
pub(super) struct ChatHead {
    pub(super) id: String,
    version: u64,
}

#[derive(Clone)]
pub(super) struct Choice {
    pub(super) id: String,
    pub(super) label: String,
    pub(super) title: String,
    pub(super) compatible: bool,
    pub(super) older_prompt: bool,
}

pub(super) struct Store {
    state: PathBuf,
    director: [u8; 16],
}

impl Store {
    pub(super) fn new(state: &Path, director: [u8; 16]) -> Self {
        Self {
            state: state.into(),
            director,
        }
    }

    fn locked<T>(&self, exclusive: bool, action: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
        with_verified_state(&self.state, exclusive, |path, current| {
            if current != self.director {
                return Err("Director identity changed. Reopen the console.".into());
            }
            action(path)
        })
    }

    fn read_prompt(&self, path: &Path) -> Result<SystemPrompt> {
        let Some(stored) = read::<PromptRecord>(&path.join(PROMPT), 8 * MAX_SYSTEM_PROMPT as u64)?
        else {
            return Ok(SystemPrompt::default());
        };
        if stored.director != self.director || stored.schema != 1 {
            return Err("System prompt record does not belong to this Director.".into());
        }
        SystemPrompt::draft(stored.text.into_bytes())
    }

    pub(super) fn prompt(&self) -> Result<SystemPrompt> {
        self.locked(false, |path| self.read_prompt(path))
    }

    pub(super) fn confirm_prompt(&self, old: &SystemPrompt, new: &SystemPrompt) -> Result<()> {
        self.locked(true, |path| {
            if &self.read_prompt(path)? != old {
                return Err(
                    "The system prompt changed since this preview. Review the edit again.".into(),
                );
            }
            write(
                path,
                &path.join(PROMPT),
                &PromptRecord {
                    schema: 1,
                    director: self.director,
                    text: new.0.clone(),
                },
                false,
            )
        })
    }

    pub(super) fn save(
        &self,
        head: Option<&ChatHead>,
        route: [u8; 32],
        label: &str,
        system_prompt: &SystemPrompt,
        messages: &[Message],
    ) -> Result<ChatHead> {
        validate_messages(messages)?;
        let scope = Scope {
            route,
            prompt: system_prompt.digest(),
        };
        self.locked(true, |path| {
            let (id, version) = if let Some(head) = head {
                let present = self.read_chat(path, &head.id)?;
                if present.version != head.version || present.scope != scope {
                    return Err("This saved chat changed elsewhere. Use /resume to reload it or /new to start separately.".into());
                }
                (head.id.clone(), head.version.checked_add(1).ok_or("Chat version overflow.")?)
            } else {
                let mut nonce = [0u8; 8];
                getrandom::fill(&mut nonce).map_err(|_| "Could not generate a chat ID.")?;
                (format!("{:016x}", u64::from_be_bytes(nonce)), 1)
            };
            write(path, &chat_path(path, &id)?, &ChatRecord {
                schema: 1, director: self.director, id: id.clone(), version,
                route_label: label.into(), system_prompt: system_prompt.0.clone(), scope, messages: messages.to_vec(),
            }, head.is_none())?;
            Ok(ChatHead { id, version })
        })
    }

    pub(super) fn resume(
        &self,
        id: &str,
        route: Option<[u8; 32]>,
    ) -> Result<(ChatHead, Vec<Message>, SystemPrompt)> {
        self.locked(false, |path| {
            let record = self.read_chat(path, id)?;
            if Some(record.scope.route) != route {
                return Err(
                    "That chat belongs to a different AI route or account. No chat was loaded."
                        .into(),
                );
            }
            Ok((
                ChatHead {
                    id: record.id,
                    version: record.version,
                },
                record.messages,
                SystemPrompt(record.system_prompt),
            ))
        })
    }

    pub(super) fn choices(
        &self,
        route: Option<[u8; 32]>,
        prompt: &SystemPrompt,
    ) -> Result<Vec<Choice>> {
        self.locked(false, |path| {
            let mut entries = Vec::new();
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let Some(name) = entry.file_name().into_string().ok() else {
                    continue;
                };
                let Some(id) = name
                    .strip_prefix(CHAT_PREFIX)
                    .and_then(|s| s.strip_suffix(".json"))
                else {
                    continue;
                };
                if !valid_id(id) || !entry.file_type()?.is_file() {
                    continue;
                }
                if let Ok(time) = entry.metadata()?.modified() {
                    entries.push((time, id.to_owned()));
                }
            }
            entries.sort_unstable_by(|a, b| b.cmp(a));
            entries
                .into_iter()
                .take(MAX_RESULTS)
                .map(|(_, id)| {
                    let record = self.read_chat(path, &id)?;
                    let title = record.messages[0]
                        .content
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .chars()
                        .take(64)
                        .collect();
                    Ok(Choice {
                        id,
                        label: record.route_label,
                        title,
                        compatible: route == Some(record.scope.route),
                        older_prompt: prompt.digest() != record.scope.prompt,
                    })
                })
                .collect()
        })
    }

    fn read_chat(&self, path: &Path, id: &str) -> Result<ChatRecord> {
        let record: ChatRecord =
            read(&chat_path(path, id)?, MAX_RECORD)?.ok_or("No saved chat has that ID.")?;
        if record.id != id
            || record.director != self.director
            || record.schema != 1
            || record.version == 0
            || record.route_label.len() > 256
            || record
                .route_label
                .chars()
                .any(|c| c.is_control() || super::terminal_text::escaped(c))
        {
            return Err("Saved chat record is invalid or belongs to another Director.".into());
        }
        let approved_prompt = SystemPrompt::draft(record.system_prompt.as_bytes().to_vec())?;
        if approved_prompt.digest() != record.scope.prompt {
            return Err("Saved chat prompt does not match its record.".into());
        }
        validate_messages(&record.messages)?;
        Ok(record)
    }
}

fn validate_messages(messages: &[Message]) -> Result<()> {
    if messages.is_empty()
        || messages.len() > MAX_CHAT_MESSAGES
        || messages.iter().map(|m| m.content.len()).sum::<usize>() > MAX_CHAT_BYTES
        || messages.iter().enumerate().any(|(i, message)| {
            message.content.is_empty()
                || match message.role {
                    Role::User => message.content.len() > super::assistant::MAX_PROMPT,
                    Role::Assistant => {
                        message.content.len() > super::assistant::MAX_OUTPUT
                            || i == 0
                            || messages[i - 1].role != Role::User
                    }
                    Role::System => true,
                }
        })
    {
        return Err("Invalid or oversized chat transcript.".into());
    }
    Ok(())
}

fn valid_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn chat_path(path: &Path, id: &str) -> Result<PathBuf> {
    if !valid_id(id) {
        return Err("Use /resume ID with a listed chat ID.".into());
    }
    Ok(path.join(format!("{CHAT_PREFIX}{id}.json")))
}

fn read<T: serde::de::DeserializeOwned>(path: &Path, limit: u64) -> Result<Option<T>> {
    let Some(file) = open_record(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("Director chat record exceeds its size limit.".into());
    }
    Ok(Some(
        serde_json::from_slice(&bytes).map_err(|_| "Invalid Director chat record.")?,
    ))
}

fn write<T: Serialize>(dir: &Path, path: &Path, record: &T, new: bool) -> Result<()> {
    let mut staging = tempfile::NamedTempFile::new_in(dir)?;
    staging
        .as_file()
        .set_permissions(Permissions::from_mode(0o600))?;
    serde_json::to_writer(&mut staging, record)?;
    staging.write_all(b"\n")?;
    staging.as_file().sync_all()?;
    if new {
        staging.persist_noclobber(path)?;
    } else {
        staging.persist(path)?;
    }
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(text: &str) -> Vec<Message> {
        vec![
            Message {
                role: Role::User,
                content: text.into(),
            },
            Message {
                role: Role::Assistant,
                content: "fixture answer".into(),
            },
        ]
    }

    #[test]
    fn records_bind_director_route_prompt_and_revision() -> Result<()> {
        let work = tempfile::tempdir()?;
        let (a, _) = super::super::load(&work.path().join("a"), true)?;
        let (b, _) = super::super::load(&work.path().join("b"), true)?;
        let sa = with_verified_state(&a, false, |p, id| Ok(Store::new(p, id)))?;
        let sb = with_verified_state(&b, false, |p, id| Ok(Store::new(p, id)))?;
        let prompt = sa.prompt()?;
        let scope = Scope {
            route: [1; 32],
            prompt: prompt.digest(),
        };
        let head = sa.save(None, scope.route, "fixture", &prompt, &messages("first"))?;
        let changed_route = Scope {
            route: [2; 32],
            ..scope
        };
        assert!(sa.resume(&head.id, Some(changed_route.route)).is_err());
        let (other, _, _) = sa.resume(&head.id, Some(scope.route))?;
        sa.save(
            Some(&other),
            scope.route,
            "fixture",
            &prompt,
            &messages("second"),
        )?;
        assert!(
            sa.save(
                Some(&head),
                scope.route,
                "fixture",
                &prompt,
                &messages("stale")
            )
            .is_err()
        );

        let updated = SystemPrompt::draft(b"Synthetic revised prompt".to_vec())?;
        sa.confirm_prompt(&prompt, &updated)?;
        assert!(sa.confirm_prompt(&prompt, &updated).is_err());
        let (_, prior, original_prompt) = sa.resume(&head.id, Some(scope.route))?;
        assert!(original_prompt == prompt);
        assert_eq!(prior[0].content, "second");
        assert!(sa.choices(Some(scope.route), &updated)?[0].older_prompt);

        fs::copy(chat_path(&a, &head.id)?, chat_path(&b, &head.id)?)?;
        assert!(sb.resume(&head.id, Some(scope.route)).is_err());
        assert!(sa.resume("../foreign", Some(scope.route)).is_err());
        Ok(())
    }
    #[test]
    fn long_chat_resumes_with_large_answers_and_more_than_512_messages() -> Result<()> {
        let work = tempfile::tempdir()?;
        let (state, _) = super::super::load(&work.path().join("state"), true)?;
        let store = with_verified_state(&state, false, |p, id| Ok(Store::new(p, id)))?;
        let prompt = store.prompt()?;
        let route = [12; 32];
        let mut history = Vec::new();
        for i in 0..260 {
            history.extend(messages(&format!("Prompt {i}")));
        }
        history.last_mut().unwrap().content = "é".repeat(600 * 1024);
        let head = store.save(None, route, "fixture", &prompt, &history)?;
        let (_, recovered, _) = store.resume(&head.id, Some(route))?;
        assert_eq!(recovered.len(), 520);
        assert_eq!(
            recovered.last().unwrap().content,
            history.last().unwrap().content
        );
        Ok(())
    }
}
