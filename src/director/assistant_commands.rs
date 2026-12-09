//! Director-only commands for chat sessions and system prompt review.
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

use super::{
    assistant::{
        Assistant, ChatOutput, MAX_OUTPUT, MAX_PROMPT, Message, Role, effective_instructions,
        render_delta,
    },
    assistant_store::{
        ChatHead, Choice, MAX_CHAT_BYTES, MAX_CHAT_MESSAGES, MAX_SYSTEM_PROMPT, Scope, Store,
        SystemPrompt,
    },
};
use crate::{Result, director_assignment::read_file};

pub(super) enum View {
    History(Vec<Message>),
    Picker(Vec<Choice>),
    Status(String),
}

struct PromptReview {
    old: SystemPrompt,
    new: SystemPrompt,
    code: String,
}

pub(super) struct Chats {
    store: Store,
    state: std::path::PathBuf,
    director: [u8; 16],
    head: Option<ChatHead>,
    prompt: SystemPrompt,
    default_prompt: SystemPrompt,
    review: Option<PromptReview>,
}

impl Chats {
    pub(super) fn react_to_alert(
        &self,
        assistant: &mut Assistant,
        alert: &super::operator::Alert,
        output: &mut impl ChatOutput,
    ) -> Result<()> {
        let instructions = assistant.session_instructions(&self.store.prompt()?.0);
        let reply = assistant.reply(&instructions, &alert.briefing(), output)?;
        assistant.finish_operator_alert(alert, &reply)
    }

    pub(super) fn open(state: &Path, director: [u8; 16]) -> Result<Self> {
        let store = Store::new(state, director);
        let prompt = store.prompt()?;
        Ok(Self {
            store,
            state: state.to_owned(),
            director,
            head: None,
            default_prompt: prompt.clone(),
            prompt,
            review: None,
        })
    }

    pub(super) fn detach(&mut self) {
        self.head = None;
        self.prompt = self.default_prompt.clone();
    }

    fn scope(&self, assistant: &Assistant) -> Option<Scope> {
        Some(Scope {
            route: assistant.chat_binding()?,
            prompt: self.prompt.digest(),
        })
    }

    pub(super) fn ask(
        &mut self,
        assistant: &mut Assistant,
        prompt: &str,
        output: &mut impl ChatOutput,
    ) -> Result<()> {
        if self.store.prompt()? != self.default_prompt {
            return Err("The system prompt changed in another console. Use /new to start under the updated prompt.".into());
        }
        if prompt.trim().is_empty() || prompt.len() > MAX_PROMPT {
            return Err("Enter a nonempty assistant prompt no larger than 16 KiB.".into());
        }
        let label = assistant
            .route_label()
            .ok_or("Select an assistant provider with /ai first.")?;
        if assistant.history.len() > MAX_CHAT_MESSAGES - 2
            || assistant
                .history
                .iter()
                .map(|m| m.content.len())
                .sum::<usize>()
                .saturating_add(prompt.len())
                .saturating_add(MAX_OUTPUT)
                > MAX_CHAT_BYTES
        {
            return Err(
                "This chat reached its size limit. Use /new to continue separately.".into(),
            );
        }
        let scope = self.scope(assistant);
        if scope.is_none() && assistant.history.is_empty() {
            writeln!(
                output,
                "This chat is not saved because its CLI account could not be verified."
            )?;
        }
        // Commit the submitted prompt before contacting the model. A failed
        // or interrupted stream leaves it available for recall, without an answer.
        assistant.history.push(Message {
            role: Role::User,
            content: prompt.into(),
        });
        self.save_last(assistant, scope, &label)?;

        let plan_turn = assistant.prepare_plan_chat(&self.state, self.director, prompt, output)?;
        if let super::assistant::PlanTurn::Notice(content) = plan_turn {
            assistant.history.push(Message {
                role: Role::Assistant,
                content: content.into(),
            });
            return self.save_last(assistant, scope, &label);
        }

        if let Err(error) = assistant.begin_operator_instruction(&self.state, self.director, prompt)
        {
            writeln!(
                output,
                "Direct AREA51 actions unavailable: {}",
                error.to_string().escape_debug()
            )?;
        }
        let instructions = assistant.session_instructions(&self.prompt.0);
        let dispatch_prompt = if matches!(plan_turn, super::assistant::PlanTurn::Run) {
            format!(
                "{instructions}\nAREA51 has already bound the exact plan that the Director authorized in this message. Begin executing it now using area51_operate. First inspect list, then start the ready actions and report their actual state. No more confirmation is needed."
            )
        } else if assistant.watches_operator() && super::operator::review_only(prompt) {
            format!(
                "{instructions}\nReview-only turn. Do not start or change anything. If the Director asks for a plan, use the matching typed drafting action from the tool catalog before answering. Use generic propose only when no typed workflow applies. A plain-text plan is not registered. Only after a tool returns awaiting_director_confirmation should you say the Director can confirm the plan."
            )
        } else {
            instructions
        };
        let response = assistant.reply(&dispatch_prompt, prompt, output);
        assistant.end_operator_instruction(output)?;
        assistant.show_chat_proposal(output)?;
        assistant.history.push(Message {
            role: Role::Assistant,
            content: response?,
        });
        self.save_last(assistant, scope, &label)?;
        Ok(())
    }

    fn save_last(
        &mut self,
        assistant: &mut Assistant,
        scope: Option<Scope>,
        label: &str,
    ) -> Result<()> {
        if let Some(scope) = scope {
            match self.store.save(
                self.head.as_ref(),
                scope.route,
                label,
                &self.prompt,
                &assistant.history,
            ) {
                Ok(head) => self.head = Some(head),
                Err(error) => {
                    assistant.history.pop();
                    return Err(error);
                }
            }
        } else if self.head.is_some() {
            assistant.history.pop();
            return Err(
                "The current route could not be verified. The saved chat was not changed.".into(),
            );
        }
        Ok(())
    }

    pub(super) fn command(
        &mut self,
        assistant: &mut Assistant,
        verb: &str,
        argument: &str,
        out: &mut impl Write,
    ) -> Result<Option<View>> {
        match (verb, argument) {
            ("/new", "") => {
                self.default_prompt = self.store.prompt()?;
                self.reset(assistant);
                writeln!(out, "New chat. Previous saved chats are available with /resume.")?;
                Ok(Some(View::History(Vec::new())))
            }
            ("/resume", "") => {
                let default_prompt = self.store.prompt()?;
                let choices = self.store.choices(assistant.chat_binding(), &default_prompt)?;
                if choices.is_empty() {
                    writeln!(out, "No saved Director chats yet.")?;
                    return Ok(None);
                }
                Ok(Some(View::Picker(choices)))
            }
            ("/resume", id) => {
                let default_prompt = self.store.prompt()?;
                let (head, messages, prompt) = self.store.resume(id, assistant.chat_binding())?;
                self.default_prompt = default_prompt;
                self.prompt = prompt;
                self.head = Some(head);
                assistant.history.clone_from(&messages);
                writeln!(out, "Resumed Director chat {id}.")?;
                if self.prompt != self.default_prompt {
                    writeln!(out, "This chat uses its original editable system prompt. Public help comes from this build. /new uses the current default.")?;
                }
                Ok(Some(View::History(messages)))
            }
            ("/prompt", "") | ("/prompt", "show") => {
                let prompt = self.shown_prompt()?;
                writeln!(out, "Effective Director system prompt")?;
                render_delta(&assistant.session_instructions(&prompt.0), out)?;
                writeln!(out, "\nUse /prompt export FILE, edit FILE in your editor, then /prompt edit FILE.")?;
                writeln!(out, "Use /prompt reset to review restoring the built-in prompt.")?;
                Ok(None)
            }
            ("/prompt", "cancel") => {
                self.review = None;
                writeln!(out, "Prompt change discarded.")?;
                Ok(None)
            }
            ("/prompt", "reset") => self.stage_prompt(SystemPrompt::default(), assistant.public_help_enabled(), out),
            ("/prompt", arg) if verb_arg(arg, "export").is_some() => {
                let path = verb_arg(arg, "export").unwrap();
                let prompt = self.shown_prompt()?;
                OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(prompt.0.as_bytes())?;
                writeln!(out, "Exported editable prompt text. After editing, enter /prompt edit FILE.")?;
                Ok(None)
            }
            ("/prompt", arg) if verb_arg(arg, "edit").is_some() => {
                let path = verb_arg(arg, "edit").unwrap();
                self.review = None;
                self.stage_prompt(SystemPrompt::draft(read_file(Path::new(path), MAX_SYSTEM_PROMPT)?)?, assistant.public_help_enabled(), out)
            }
            ("/prompt", arg) if verb_arg(arg, "confirm").is_some() => {
                let code = verb_arg(arg, "confirm").unwrap();
                let proposed = self.review.take().ok_or("No pending system prompt review.")?;
                if code != proposed.code {
                    return Err("Prompt confirmation did not match. Review the edit again.".into());
                }
                self.store.confirm_prompt(&proposed.old, &proposed.new)?;
                self.default_prompt = proposed.new;
                self.reset(assistant);
                writeln!(out, "System prompt changed. Started a new chat. Previous chats were kept.")?;
                Ok(Some(View::History(Vec::new())))
            }
            _ => Err("Use /new, /resume [ID], or /prompt [show|export FILE|edit FILE|reset|confirm CODE|cancel].".into()),
        }
    }

    fn reset(&mut self, assistant: &mut Assistant) {
        self.detach();
        assistant.history.clear();
    }

    fn shown_prompt(&self) -> Result<SystemPrompt> {
        if self.head.is_some() {
            Ok(self.prompt.clone())
        } else {
            self.store.prompt()
        }
    }

    fn stage_prompt(
        &mut self,
        new: SystemPrompt,
        help_enabled: bool,
        out: &mut impl Write,
    ) -> Result<Option<View>> {
        self.review = None;
        let old = self.store.prompt()?;
        if old == new && self.prompt == new {
            writeln!(
                out,
                "The system prompt is unchanged. Your chat was not reset."
            )?;
            return Ok(None);
        }
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).map_err(|_| "Could not create a prompt confirmation code.")?;
        let code = format!("{:016x}", u64::from_be_bytes(nonce));
        writeln!(
            out,
            "Proposed Director system prompt. No change has been applied."
        )?;
        render_delta(&effective_instructions(&new.0, help_enabled), out)?;
        writeln!(
            out,
            "\nEnter /prompt confirm {code} to apply this exact text and start a new chat."
        )?;
        writeln!(out, "Use /prompt cancel to discard the proposed change.")?;
        self.review = Some(PromptReview { old, new, code });
        Ok(None)
    }
}

fn verb_arg<'a>(input: &'a str, verb: &str) -> Option<&'a str> {
    let (start, rest) = input.split_once(char::is_whitespace)?;
    let rest = rest.trim();
    (start == verb && !rest.is_empty()).then_some(rest)
}

pub(super) fn write_choices(out: &mut impl Write, choices: &[Choice]) -> Result<()> {
    writeln!(out, "Saved Director chats (latest first)")?;
    for choice in choices {
        write!(out, "  /resume {}  {}  ", choice.id, choice.label)?;
        render_delta(&choice.title, out)?;
        writeln!(
            out,
            "{}",
            if !choice.compatible {
                " [different route or account]"
            } else if choice.older_prompt {
                " [original prompt]"
            } else {
                ""
            }
        )?;
    }
    Ok(())
}
