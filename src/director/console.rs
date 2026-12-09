//! Interactive workflows for verified synthetic Director state.

use std::{
    env,
    ffi::{OsStr, OsString},
    fs::OpenOptions,
    io::{self, BufRead, IsTerminal, Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{fs::OpenOptionsExt, net::UnixStream, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    Result, director_assembly,
    director_assignment::{self, AssignmentPreview, LaunchMode, ReviewAction},
    ledger::{
        Ledger,
        assembly_feedback::{self, FeedbackPreview},
        clearance::{self, ClearancePreview},
    },
    signin,
};

use super::{
    assistant::{
        ASSISTANT_KEY_VARS, Assistant, ChatOutput, MAX_PROMPT, Role, TextOutput, has_reply,
        render_delta,
    },
    assistant_commands::{Chats, View, write_choices},
    assistant_preference,
    local_sessions::Session,
    organization_name, resolve_directory, with_verified_state, write_program_resources_locked,
};

pub(super) const MAX_COMMAND_BYTES: u64 = 256;
const MAX_JOB_EVENT_BYTES: usize = 4096;
pub(super) const HELP: &str = "  /ai [ROUTE MODEL]  Detect signed-in CLIs or select an assistant
  /ai use CLIENT     Chat here using a detected Codex or Claude Code login
  /ai off            Disconnect and forget the saved assistant route
  /ai thinking on|off   Request provider thinking or restore defaults
  /ai help-tools on|off   Toggle public help lookup (on by default for local models)
  /ai operator PLAN     Preview an exact local assistant action plan
  /ai operator use PLAN   Authorize that exact private plan now
  /ai authorize DIGEST    Activate that plan for this local session
  /ai operator off     Revoke the session's operator grant
  /ai operator on      Re-enable direct actions in local chat
  /ask TEXT          Send text to the selected assistant
  /new               Start a new Director chat
  /resume [ID]       Browse or load a saved Director chat
  /prompt [ACTION]   View or review changes to the system prompt
  /ai-paste          Send multiline text after typing /end
  /ai-save FILE      Save the latest complete reply to a new file
  /programs          List Programs, Cells and Assignments
  /images search NAMESPACE NAME [PAGE]   Find public Docker Hub repositories
  /images tags REPOSITORY [PAGE]        List public tags
  /images resolve REPOSITORY:TAG PLATFORM   Inspect the exact platform digest
  /images review REPOSITORY:TAG PLATFORM    Preview a public pull without approving it
  /program-resources PROGRAM   Read one Program's current resources
  /tool-needs [EXECUTION]   Read private, non-authorizing worker tool suggestions
  /mission PROGRAM   Read the current private mission note
  /status            Show private Director console status
  /status EXECUTION  Inspect a managed execution
  /assembly CLAMP_EXEC INVERT_EXEC SEVERITY_EXEC   Review an Assembly manifest
  /integrate         Run the Assembly manifest just approved here
  /assembly-result [RUN]   Read one exact Assembly result and manifest
  /assembly-feedback DRAFT   Review a bounded Assembly feedback release
  /account-status PROFILE DIRECTORY   Read one local inference account status
  /log [EXECUTION]   Read the Operations Log
  /assign DRAFT      Review an Assignment draft file
  /clearance DRAFT   Review a Clearance draft file
  /clearance-request ID   Read an information request
  /archive-proposal ID   Review one Archive proposal
  /approve CODE      Approve the currently displayed review
  /commission ID     Start the Assignment just approved here
  /job               Inspect this console's latest launch
  /queue             List durable reviewed repository inference jobs
  /queue add ID      Queue an exact reviewed recipient approval
  /queue start ID --accept-provider-usage-without-hard-cap
                    Queue and dispatch an exact reviewed approval in the background
  /queue resume      Resume jobs already approved for automatic dispatch
  /queue cancel ID   Cancel a pending queue job without dispatch
  /stop EXECUTION    Stop an active execution in this Director state
  /help [contractors]   Show commands or the isolated Contractor workflow
  /quit              Close the console";

struct PendingReview {
    preview: ReviewPreview,
    code: String,
}

impl PendingReview {
    fn confirm(pending: &mut Option<Self>, confirmation: &str) -> Result<ReviewPreview> {
        let review = pending.take().ok_or("No pending review in this console.")?;
        if confirmation != review.code {
            return Err("Confirmation does not match. Review it again.".into());
        }
        Ok(review.preview)
    }
}

enum ReviewPreview {
    Assignment {
        draft: PathBuf,
        preview: AssignmentPreview,
    },
    Clearance {
        draft: PathBuf,
        preview: ClearancePreview,
    },
    Assembly {
        selection: director_assembly::Selection,
        rendered: String,
    },
    AssemblyFeedback {
        draft: PathBuf,
        preview: FeedbackPreview,
    },
    ArchiveProposal {
        id: i64,
        rendered: String,
    },
}

impl ReviewPreview {
    fn rendered(&self) -> &str {
        match self {
            Self::Assignment { preview, .. } => &preview.rendered,
            Self::Clearance { preview, .. } => &preview.rendered,
            Self::AssemblyFeedback { preview, .. } => &preview.rendered,
            Self::Assembly { rendered, .. } | Self::ArchiveProposal { rendered, .. } => rendered,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum JobEvent {
    Started(i64),
    Error(String),
}

struct CommissionJob {
    assignment: u32,
    child: Child,
    events: UnixStream,
    pending: Vec<u8>,
    execution: Option<i64>,
    error: Option<String>,
}

impl CommissionJob {
    fn launch(
        state: &Path,
        director: [u8; 16],
        assignment: u32,
        review_digest: [u8; 32],
    ) -> Result<Self> {
        director_assignment::verify_console_launch(state, assignment, director, review_digest)?;
        let (mut events, receiver) = UnixStream::pair()?;
        // Send the one fixed identity/review frame before spawning the supervisor.
        events.write_all(&director)?;
        events.write_all(&review_digest)?;
        events.set_nonblocking(true)?;
        let mut command = Command::new(env::current_exe()?);
        for key in ASSISTANT_KEY_VARS {
            command.env_remove(key);
        }
        let child = command
            .args([OsStr::new("__console-commission"), state.as_os_str()])
            .arg(assignment.to_string())
            .process_group(0)
            .stdin(Stdio::from(OwnedFd::from(receiver)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            assignment,
            child,
            events,
            pending: Vec::new(),
            execution: None,
            error: None,
        })
    }

    fn inspect(&mut self, path: &Path, identity: [u8; 16], output: &mut impl Write) -> Result<()> {
        let exit = self.child.try_wait()?;
        let remaining = MAX_JOB_EVENT_BYTES
            .checked_sub(self.pending.len())
            .ok_or("Commission status stream exceeded its bound")?;
        match (&mut self.events)
            .take((remaining + 1) as u64)
            .read_to_end(&mut self.pending)
        {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
        if self.pending.len() > MAX_JOB_EVENT_BYTES {
            return Err("Commission status stream exceeded its bound".into());
        }
        while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
            let event = serde_json::from_slice::<JobEvent>(&self.pending[..end])?;
            self.pending.drain(..=end);
            match event {
                JobEvent::Started(id) if id > 0 && self.execution.is_none() => {
                    self.execution = Some(id)
                }
                JobEvent::Error(message) if self.error.is_none() => self.error = Some(message),
                _ => return Err("Unexpected commission status event".into()),
            }
        }
        if exit.is_some() && !self.pending.is_empty() {
            return Err("Commission supervisor left an incomplete status event".into());
        }
        if let Some(execution) = self.execution {
            director_assignment::write_execution_status(path, identity, execution, output)?;
        } else if exit.is_none() {
            writeln!(output, "Assignment {} | starting", self.assignment)?;
        }
        if let Some(error) = &self.error {
            writeln!(output, "{}", error.escape_debug())?;
        } else if let Some(exit) = exit
            && !exit.success()
        {
            writeln!(output, "Commission supervisor {exit}.")?;
        }
        Ok(())
    }
}

pub(crate) fn commission_supervisor(state: &Path, assignment: &OsStr) -> Result<()> {
    let mut channel = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    channel.set_read_timeout(Some(Duration::from_secs(5)))?;
    channel.set_write_timeout(Some(Duration::from_secs(1)))?;
    let director = area51::protocol::read(&mut channel)?;
    let review_digest = area51::protocol::read(&mut channel)?;
    let send = |event: JobEvent| {
        let mut output = &channel;
        if serde_json::to_writer(&mut output, &event).is_ok() {
            let _ = output.write_all(b"\n");
        }
    };
    let result = director_assignment::commission(
        state,
        assignment,
        LaunchMode::Console {
            director,
            review_digest,
            started: &|execution| send(JobEvent::Started(execution)),
        },
    );
    if let Err(error) = &result {
        send(JobEvent::Error(
            error.to_string().chars().take(256).collect(),
        ));
    }
    result
}

pub(crate) fn interactive_terminal() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

fn read_assistant_paste(
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<Option<String>> {
    writeln!(
        output,
        "Paste text. Enter /end on its own line to send or /cancel to discard."
    )?;
    output.flush()?;
    let mut paste = Vec::new();
    let mut line = Vec::new();
    let mut rejected = false;
    loop {
        line.clear();
        let len = input
            .take((MAX_PROMPT + 1) as u64)
            .read_until(b'\n', &mut line)?;
        if len == 0 {
            return Ok(None);
        }
        if len > MAX_PROMPT {
            rejected = true;
            if !line.ends_with(b"\n") {
                // Discard the rest of this physical line, including possible slash commands.
                input.skip_until(b'\n')?;
            }
            continue;
        }
        match line.as_slice() {
            b"/cancel\n" | b"/cancel\r\n" => return Ok(None),
            b"/end\n" | b"/end\r\n" => {
                if rejected {
                    return Err("Assistant paste exceeds 16 KiB. Nothing was sent.".into());
                }
                return Ok(Some(
                    String::from_utf8(paste)
                        .map_err(|_| "Assistant paste is not UTF-8. Nothing was sent.")?,
                ));
            }
            _ if !rejected && paste.len() + len <= MAX_PROMPT => paste.extend_from_slice(&line),
            _ => rejected = true,
        }
    }
}

pub(crate) fn open_console(directory: Option<&Path>) -> Result<()> {
    let (state, identity) = verified_session(directory)?;
    super::hud::run(state, identity)
}

fn verified_session(directory: Option<&Path>) -> Result<(PathBuf, [u8; 16])> {
    if !interactive_terminal() {
        return Err("Director console requires terminal input and output".into());
    }
    let requested = resolve_directory(directory)?;
    with_verified_state(&requested, false, |path, id| Ok((path.to_path_buf(), id)))
}

pub(crate) fn open_plain_console(directory: Option<&Path>) -> Result<()> {
    let (state, identity) = verified_session(directory)?;
    let mut front = Plain {
        input: io::stdin().lock(),
        output: io::stdout().lock(),
        prompt_visible: false,
    };
    writeln!(front.output, "AREA51 | Director console")?;
    writeln!(
        front.output,
        "Private synthetic state. Protected operation disabled."
    )?;
    writeln!(front.output, "{HELP}")?;
    run_console(state, identity, &mut front)
}

pub(super) enum Submission {
    Command(String),
    Chat(String),
    Idle,
}

pub(super) trait Frontend {
    fn next(&mut self, route: Option<&str>, watching: bool) -> Result<Option<Submission>>;
    fn output(&mut self) -> impl ChatOutput;
    fn chat_view(&mut self, view: View) -> Result<()>;
    fn alert(&mut self, label: String) -> Result<()>;
}

struct Plain<R, W> {
    input: R,
    output: W,
    prompt_visible: bool,
}

impl<R: BufRead + AsFd, W: Write> Frontend for Plain<R, W> {
    fn next(&mut self, route: Option<&str>, watching: bool) -> Result<Option<Submission>> {
        loop {
            let prompt = if route.is_some() {
                "director[ai]> "
            } else {
                "director> "
            };
            if !self.prompt_visible {
                write!(self.output, "{prompt}")?;
                self.output.flush()?;
                self.prompt_visible = true;
            }
            if watching {
                use std::os::fd::AsRawFd;
                let mut fd = libc::pollfd {
                    fd: self.input.as_fd().as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: fd is valid for the borrowed terminal descriptor and this call has a fixed bound.
                let ready = unsafe { libc::poll(&mut fd, 1, 250) };
                if ready == 0 {
                    return Ok(Some(Submission::Idle));
                }
                if ready < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        return Ok(Some(Submission::Idle));
                    }
                    return Err(error.into());
                }
            }
            self.prompt_visible = false;
            let limit = if route.is_some() {
                MAX_PROMPT as u64
            } else {
                MAX_COMMAND_BYTES
            };
            let mut line = Vec::new();
            self.input
                .by_ref()
                .take(limit + 1)
                .read_until(b'\n', &mut line)?;
            if line.is_empty() {
                writeln!(self.output)?;
                return Ok(None);
            }
            if line.len() as u64 > limit {
                if !line.ends_with(b"\n") {
                    self.input.skip_until(b'\n')?;
                }
                writeln!(
                    self.output,
                    "Director console input exceeds {limit} bytes. Nothing was sent."
                )?;
                continue;
            }
            let Ok(command) = std::str::from_utf8(&line) else {
                writeln!(self.output, "Enter a UTF-8 console command.")?;
                continue;
            };
            if command.trim() == "/ai-paste" && route.is_some() {
                match read_assistant_paste(&mut self.input, &mut self.output) {
                    Ok(Some(text)) => return Ok(Some(Submission::Chat(text))),
                    Ok(None) => continue,
                    Err(err) => {
                        writeln!(self.output, "{}", err.to_string().escape_debug())?;
                        continue;
                    }
                }
            }
            return Ok(Some(Submission::Command(command.trim().into())));
        }
    }
    fn output(&mut self) -> impl ChatOutput {
        TextOutput(&mut self.output)
    }
    fn alert(&mut self, label: String) -> Result<()> {
        self.prompt_visible = false;
        writeln!(self.output)?;
        render_delta(&label, &mut self.output)?;
        writeln!(self.output)?;
        Ok(())
    }
    fn chat_view(&mut self, view: View) -> Result<()> {
        match view {
            View::Status(details) => {
                writeln!(self.output, "Director status (private)")?;
                render_delta(&details, &mut self.output)?;
                writeln!(self.output)?;
            }
            View::Picker(choices) => write_choices(&mut self.output, &choices)?,
            View::History(messages) => {
                for (index, message) in messages.iter().enumerate() {
                    let label = if message.role == Role::User {
                        if has_reply(messages.get(index + 1)) {
                            "You"
                        } else {
                            "You [no complete reply]"
                        }
                    } else {
                        "Assistant"
                    };
                    writeln!(self.output, "{label}")?;
                    render_delta(&message.content, &mut self.output)?;
                    writeln!(self.output)?;
                }
            }
        }
        Ok(())
    }
}

pub(super) fn run_console(
    state: PathBuf,
    identity: [u8; 16],
    front: &mut impl Frontend,
) -> Result<()> {
    let mut pending: Option<PendingReview> = None;
    let mut approved: Option<(u32, [u8; 32])> = None;
    let mut approved_assembly = None;
    let mut latest_assembly = None;
    let mut job: Option<CommissionJob> = None;
    let mut chats = Chats::open(&state, identity)?;
    let mut assistant = match assistant_preference::restore(&state, identity) {
        Ok(Some(assistant)) => {
            writeln!(
                front.output(),
                "Resumed AI mode with {}. This is a fresh chat. Use /ai off to disconnect.",
                assistant
                    .route_label()
                    .as_deref()
                    .unwrap_or("the saved route")
            )?;
            assistant
        }
        Ok(None) => Assistant::default(),
        Err(error) => {
            writeln!(
                front.output(),
                "AI mode was not resumed. {} Use /ai to select a route.",
                error.to_string().escape_debug()
            )?;
            Assistant::default()
        }
    };
    if let Err(error) = assistant.restore_operator(&state, identity) {
        writeln!(
            front.output(),
            "Local operator not resumed: {}",
            error.to_string().escape_debug()
        )?;
    }
    let mut detected = Vec::new();
    loop {
        match assistant.next_operator_alert() {
            Ok(Some(alert)) => {
                front.alert(alert.label())?;
                let mut output = front.output();
                if let Err(error) = chats.react_to_alert(&mut assistant, &alert, &mut output) {
                    writeln!(
                        output,
                        "Alert remains in the operator inbox. {}",
                        error.to_string().escape_debug()
                    )?;
                }
            }
            Ok(None) => (),
            Err(error) => {
                front.alert("AREA51 operator watch stopped".into())?;
                writeln!(front.output(), "{}", error.to_string().escape_debug())?;
            }
        }
        let Some(submission) = front.next(
            assistant.route_label().as_deref(),
            assistant.watches_operator(),
        )?
        else {
            break;
        };
        if let Submission::Command(line) = &submission {
            let line = line.trim();
            if line == "/status" {
                match verify_bound_identity(&state, identity) {
                    Ok(()) => {
                        let recipient = assistant
                            .route_label()
                            .unwrap_or_else(|| "Off. No model selected.".into());
                        front.chat_view(View::Status(format!(
                            "Assistant: {recipient}\nPublic help lookup: {}\nLocal operator: {}\nExecution: Synthetic mode. Protected operation disabled.\nVisibility: Ordinary slash commands stay private. Reviewed operator actions can opt into model-visible results.\n\n/ai  Model routes    /programs  Programs and Cells\n/log  Operations Log    /help  Command reference",
                            assistant.help_status(), assistant.operator_status()
                        )))?;
                    }
                    Err(error) => writeln!(front.output(), "{}", error.to_string().escape_debug())?,
                }
                continue;
            }
            let (verb, arg) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            if matches!(verb, "/new" | "/resume" | "/prompt")
                && !line.contains(['\n', '\r'])
                && line.len() as u64 <= MAX_COMMAND_BYTES
            {
                let mut status = Vec::new();
                let result = chats.command(&mut assistant, verb, arg.trim(), &mut status);
                match result {
                    Ok(Some(view)) => front.chat_view(view)?,
                    Ok(None) => {}
                    Err(error) => writeln!(front.output(), "{}", error.to_string().escape_debug())?,
                }
                front.output().write_all(&status)?;
                continue;
            }
        }
        let mut output = front.output();
        let command = match submission {
            Submission::Idle => continue,
            Submission::Chat(prompt) => {
                let attempted = (|| -> Result<()> {
                    verify_bound_identity(&state, identity)?;
                    chats.ask(&mut assistant, &prompt, &mut output)
                })();
                if let Err(error) = attempted {
                    writeln!(output, "{}", error.to_string().escape_debug())?;
                }
                continue;
            }
            Submission::Command(command) => command,
        };
        let command = command.trim();
        if command.contains(['\n', '\r']) {
            writeln!(
                output,
                "Director commands must be one line. Nothing was sent."
            )?;
            continue;
        }
        let (verb, argument) = command
            .split_once(char::is_whitespace)
            .unwrap_or((command, ""));
        let argument = argument.trim();
        let mut reset_chat_view = false;
        if command.starts_with('/') && command.len() as u64 > MAX_COMMAND_BYTES && verb != "/ask" {
            writeln!(output, "Director command exceeds 256 bytes.")?;
            continue;
        }
        match (verb, argument) {
            ("/quit", "") => return Ok(()),
            ("/help", "") => writeln!(output, "{HELP}")?,
            ("/help", "contractors" | "contractor") => {
                writeln!(output, "{}", crate::contractor_cli::guide())?
            }
            ("/help", _) => writeln!(output, "Use /help or /help contractors.")?,
            ("", "") => continue,
            _ => {
                let result = (|| -> Result<()> {
                    match verb {
                        "/ai" | "/ask" | "/ai-paste" | "/ai-save" => {
                            with_verified_state(&state, false, |_, current| {
                                if current != identity {
                                    return Err(
                                        "Director identity changed. Reopen the console.".into()
                                    );
                                }
                                Ok(())
                            })?;
                            match verb {
                                "/ai" if argument.is_empty() => {
                                    assistant.configure(argument, &mut output)?;
                                    writeln!(output, "Local operator: {}", assistant.operator_status())?;
                                    detected.clear();
                                    detected = Session::report(&mut output)?;
                                }
                                "/ai" if argument.starts_with("operator ") || argument.starts_with("authorize ") => {
                                    assistant.configure_operator(&state, identity, argument, &mut output)?;
                                }
                                "/ai" if argument == "use" || argument.starts_with("use ") => {
                                    let client = argument.strip_prefix("use").unwrap_or("").trim();
                                    let session = Session::selected(&detected, client)?;
                                    let mut replacement = Assistant::default();
                                    let mut notice = Vec::new();
                                    replacement.use_local(session, &mut notice)?;
                                    let remember = assistant_preference::remember(
                                        &state, identity, &format!("use {client}"), &replacement,
                                    )?;
                                    assistant = replacement;
                                    chats.detach();
                                    reset_chat_view = true;
                                    output.write_all(&notice)?;
                                    if !remember {
                                        writeln!(output, "This CLI did not confirm a stable account identity. The route is active for this session only.")?;
                                    }
                                }
                                "/ai" if matches!(argument, "thinking on" | "thinking off") => {
                                    assistant.request_thinking(argument == "thinking on", &mut output)?;
                                }
                                "/ai" if matches!(argument, "help-tools on" | "help-tools off") => {
                                    let enabled = argument == "help-tools on";
                                    let mut notice = Vec::new();
                                    assistant.set_help_tools(enabled, &mut notice)?;
                                    output.write_all(&notice)?;
                                    if !assistant_preference::remember_help(&state, identity, &assistant, enabled)? {
                                        writeln!(output, "The saved route changed in another console. This toggle applies only here.")?;
                                    }
                                }
                                "/ai" if argument == "off" => {
                                    super::operator::Operator::revoke(&state,identity)?;
                                    assistant_preference::forget(&state, identity)?;
                                    assistant.configure(argument, &mut output)?;
                                    chats.detach();
                                    reset_chat_view = true;
                                }
                                "/ai" if argument == "clear" => {
                                    assistant.configure(argument, &mut output)?;
                                    chats.detach();
                                    reset_chat_view = true;
                                }
                                "/ai" => {
                                    let mut replacement = Assistant::default();
                                    let mut notice = Vec::new();
                                    replacement.configure(argument, &mut notice)?;
                                    assistant_preference::remember(&state, identity, argument, &replacement)?;
                                    assistant = replacement;
                                    assistant.restore_operator(&state, identity)?;
                                    chats.detach();
                                    reset_chat_view = true;
                                    output.write_all(&notice)?;
                                }
                                "/ask" => chats.ask(&mut assistant, argument, &mut output)?,
                                "/ai-save" => {
                                    if argument.is_empty() {
                                        return Err("Use /ai-save FILE with a new file path.".into());
                                    }
                                    let reply = assistant.last_reply()?;
                                    if reply.chars().any(super::terminal_text::escaped) {
                                        return Err("Assistant reply contains control characters. Nothing was saved.".into());
                                    }
                                    let mut file = OpenOptions::new()
                                        .write(true).create_new(true).mode(0o600)
                                        .open(argument)?;
                                    file.write_all(reply.as_bytes())?;
                                    writeln!(output, "Saved assistant reply. Review it before use.")?;
                                }
                                _ => return Err("Paste directly in the HUD, or use /ai-paste in the plain console after selecting a model.".into()),
                            }
                        }
                        _ if !command.starts_with('/') && assistant.is_enabled() => {
                            with_verified_state(&state, false, |_, current| {
                                if current != identity {
                                    return Err(
                                        "Director identity changed. Reopen the console.".into()
                                    );
                                }
                                Ok(())
                            })?;
                            chats.ask(&mut assistant, command, &mut output)?;
                        }
                        "/assign" | "/clearance" | "/assembly" | "/assembly-feedback"
                        | "/archive-proposal" => {
                            pending = None;
                            approved = None;
                            approved_assembly = None;
                            let preview = if verb == "/archive-proposal" {
                                let id = argument
                                    .parse::<i64>()
                                    .ok()
                                    .filter(|id| *id > 0 && id.to_string() == argument)
                                    .ok_or(
                                        "Use /archive-proposal ID with a numeric proposal ID.",
                                    )?;
                                let (rendered, actionable) =
                                    preview_archive_proposal(&state, identity, id)?;
                                write_inert_text(&mut output, &rendered)?;
                                if !actionable {
                                    writeln!(
                                        output,
                                        "Archive proposal is unavailable for acceptance."
                                    )?;
                                    return Ok(());
                                }
                                ReviewPreview::ArchiveProposal { id, rendered }
                            } else if verb == "/assembly" {
                                let executions: Vec<OsString> =
                                    argument.split_whitespace().map(OsString::from).collect();
                                let selection = director_assembly::Selection::parse(&executions)?;
                                let rendered = director_assembly::preview_for_director(
                                    &state, &selection, identity,
                                )?;
                                ReviewPreview::Assembly {
                                    selection,
                                    rendered,
                                }
                            } else {
                                if argument.is_empty() {
                                    return Err(format!(
                                        "Use {verb} DRAFT with a draft file path."
                                    )
                                    .into());
                                }
                                let draft = PathBuf::from(argument);
                                if verb == "/assign" {
                                    let preview = director_assignment::review_draft(
                                        &state,
                                        &draft,
                                        ReviewAction::ConsolePreview(identity),
                                    )?;
                                    ReviewPreview::Assignment { draft, preview }
                                } else if verb == "/assembly-feedback" {
                                    let preview = assembly_feedback::preview_for_director(
                                        &state, &draft, identity,
                                    )?;
                                    ReviewPreview::AssemblyFeedback { draft, preview }
                                } else {
                                    let preview =
                                        clearance::preview_for_director(&state, &draft, identity)?;
                                    ReviewPreview::Clearance { draft, preview }
                                }
                            };
                            let mut nonce = [0u8; 8];
                            getrandom::fill(&mut nonce)
                                .map_err(|_| "Could not generate a confirmation.")?;
                            let code = format!("{:016x}", u64::from_be_bytes(nonce));
                            if !matches!(preview, ReviewPreview::ArchiveProposal { .. }) {
                                write!(output, "{}", preview.rendered())?;
                            }
                            writeln!(output, "Enter /approve {code} to approve this review.")?;
                            pending = Some(PendingReview { preview, code });
                        }
                        "/approve" => match PendingReview::confirm(&mut pending, argument)? {
                            ReviewPreview::Assignment { draft, preview } => {
                                let exact = director_assignment::review_draft(
                                    &state,
                                    &draft,
                                    ReviewAction::ConsoleApprove(identity, &preview),
                                )?;
                                approved = Some((exact.assignment, exact.review_digest()));
                                writeln!(
                                    output,
                                    "Approved synthetic Assignment {}. Enter /commission {} to run it.",
                                    exact.assignment, exact.assignment,
                                )?;
                            }
                            ReviewPreview::ArchiveProposal { id, rendered } => {
                                let revision =
                                    approve_archive_proposal(&state, identity, id, &rendered)?;
                                writeln!(
                                    output,
                                    "Accepted Archive proposal {id} as revision {revision}."
                                )?;
                            }
                            ReviewPreview::Clearance { draft, preview } => {
                                let approval = clearance::approve_for_director(
                                    &state,
                                    &draft,
                                    identity,
                                    &preview,
                                    || Ok(()),
                                )?;
                                writeln!(output, "Approved synthetic Clearance {approval}.")?;
                            }
                            ReviewPreview::AssemblyFeedback { draft, preview } => {
                                let (run, assignment) = assembly_feedback::approve_for_director(
                                    &state, &draft, identity, &preview,
                                )?;
                                writeln!(
                                    output,
                                    "Approved one feedback disclosure from Assembly {run} to Assignment {assignment}."
                                )?;
                            }
                            ReviewPreview::Assembly {
                                selection,
                                rendered,
                            } => {
                                director_assembly::approve_for_director(
                                    &state,
                                    &selection,
                                    identity,
                                    &rendered,
                                    || Ok(()),
                                )?;
                                approved_assembly = Some((selection, rendered));
                                writeln!(
                                    output,
                                    "Approved the exact Director Assembly manifest. Enter /integrate to run it."
                                )?;
                            }
                        },
                        "/clearance-request" => {
                            clearance::write_request(
                                &state,
                                OsStr::new(argument),
                                Some(identity),
                                &mut output,
                            )?;
                        }
                        "/integrate" => {
                            let (selection, reviewed) =
                                take_assembly_approval(&mut approved_assembly, argument)?;
                            director_assembly::run_for_director(
                                &state,
                                &selection,
                                identity,
                                &reviewed,
                                &mut |run| {
                                    latest_assembly = Some(run);
                                    let _ = writeln!(
                                        output,
                                        "Recorded Director Assembly run {run}. Use /assembly-result {run} to inspect it."
                                    );
                                    let _ = output.flush();
                                },
                            )?;
                        }
                        "/commission" => {
                            let (assignment, review_digest) = approved
                                .ok_or("No approved Assignment awaiting launch in this console.")?;
                            if let Some(job) = &mut job
                                && job.child.try_wait()?.is_none()
                            {
                                return Err(
                                    "A Commission is already running in this console.".into()
                                );
                            }
                            approved = None;
                            if director_assignment::assignment_id(OsStr::new(argument))?
                                != assignment
                            {
                                return Err(
                                    "Assignment ID differs from the console's approved review."
                                        .into(),
                                );
                            }
                            job = Some(CommissionJob::launch(
                                &state,
                                identity,
                                assignment,
                                review_digest,
                            )?);
                            writeln!(
                                output,
                                "Started background Commission for Assignment {assignment}. Enter /job for status."
                            )?;
                        }
                        "/queue" => {
                            let action: Vec<_> = argument.split_ascii_whitespace().collect();
                            with_verified_state(&state, false, |path, current| {
                                if current != identity {
                                    return Err(
                                        "Director identity changed. Reopen the console.".into()
                                    );
                                }
                                match action.as_slice() {
                                    [] => {
                                        let jobs = Ledger::open_director_read_only(path)?
                                            .repository_inference_queue(identity)?;
                                        if jobs.is_empty() {
                                            writeln!(
                                                output,
                                                "No repository inference jobs are queued or recorded."
                                            )?;
                                        }
                                        for job in jobs {
                                            writeln!(
                                                output,
                                                "Repository inference job {} | Assignment {} | {}",
                                                job.job, job.assignment, job.state
                                            )?;
                                        }
                                    }
                                    ["add", id] => {
                                        let recipient =
                                            director_assignment::execution_id(OsStr::new(id))?;
                                        let job = Ledger::open_for_launch(path)?
                                            .enqueue_repository_inference(identity, recipient)?;
                                        writeln!(output, "Queued repository inference job {job}.")?;
                                    }
                                    ["start", id, director_assignment::repository_inference::ACCEPT_USAGE] => {
                                        let recipient =
                                            director_assignment::execution_id(OsStr::new(id))?;
                                        let job = Ledger::open_for_launch(path)?
                                            .enqueue_repository_inference_mode(identity, recipient, true)?;
                                        writeln!(output, "Queued repository inference job {job}.")?;
                                        director_assignment::repository_inference::start_queue_dispatch(path, identity)?;
                                    }
                                    ["resume"] => {
                                        director_assignment::repository_inference::start_queue_dispatch(path, identity)?;
                                        writeln!(output, "Resumed previously approved automatic repository dispatch.")?;
                                    }
                                    ["cancel", id] => {
                                        let job =
                                            director_assignment::execution_id(OsStr::new(id))?;
                                        Ledger::open_for_launch(path)?
                                            .cancel_queued_repository_inference(identity, job)?;
                                        writeln!(
                                            output,
                                            "Cancelled queue job {job} before dispatch."
                                        )?;
                                    }
                                    _ => return Err(
                                        "Use /queue, /queue add APPROVAL, /queue cancel JOB, /queue resume, or /queue start APPROVAL --accept-provider-usage-without-hard-cap."
                                            .into(),
                                    ),
                                }
                                Ok(())
                            })?;
                        }
                        "/job" if argument.is_empty() => {
                            with_verified_state(&state, false, |path, current| {
                                if current != identity {
                                    return Err(
                                        "Director identity changed. Reopen the console.".into()
                                    );
                                }
                                match &mut job {
                                    Some(job) => job.inspect(path, identity, &mut output),
                                    None => Ok(writeln!(
                                        output,
                                        "No Commission has started in this console."
                                    )?),
                                }
                            })?;
                        }
                        "/stop" if !argument.is_empty() => {
                            let execution =
                                director_assignment::execution_id(OsStr::new(argument))?;
                            director_assignment::stop_verified(&state, execution, Some(identity))?;
                            writeln!(output, "Stop requested for managed execution {execution}.")?;
                        }
                        "/images" => {
                            let tokens: Vec<_> = argument.split_whitespace().collect();
                            let (operation, args) = tokens.split_first().ok_or(
                                "Use /images search, tags, resolve, or review. See /help.",
                            )?;
                            with_verified_state(&state, false, |_, current| {
                                if current != identity {
                                    return Err(
                                        "Director identity changed. Reopen the console.".into()
                                    );
                                }
                                Ok(())
                            })?;
                            let mut value = Vec::new();
                            crate::oci_registry::Discovery::parse(operation, args)?
                                .write(&state, &mut value)?;
                            write_inert_text(&mut output, std::str::from_utf8(&value)?)?;
                        }
                        _ => {
                            let latest = if verb == "/assembly-result" && argument.is_empty() {
                                Some(
                                    latest_assembly
                                        .ok_or("No Assembly run has started in this console.")?
                                        .to_string(),
                                )
                            } else {
                                None
                            };
                            with_verified_state(&state, false, |path, current| {
                                if current != identity {
                                    return Err(
                                        "Director identity changed. Reopen the console.".into()
                                    );
                                }
                                write_view(
                                    path,
                                    identity,
                                    verb,
                                    latest.as_deref().unwrap_or(argument),
                                    &mut output,
                                )
                            })?;
                        }
                    }
                    Ok(())
                })();
                if let Err(error) = result {
                    writeln!(output, "{}", error.to_string().escape_debug())?;
                }
            }
        }
        if reset_chat_view {
            drop(output);
            front.chat_view(View::History(Vec::new()))?;
        }
    }
    Ok(())
}

fn verify_bound_identity(state: &Path, identity: [u8; 16]) -> Result<()> {
    with_verified_state(state, false, |_, current| {
        if current == identity {
            Ok(())
        } else {
            Err("Director identity changed. Reopen the console.".into())
        }
    })
}

fn take_assembly_approval(
    approval: &mut Option<(director_assembly::Selection, String)>,
    argument: &str,
) -> Result<(director_assembly::Selection, String)> {
    if !argument.is_empty() {
        return Err("Use /integrate to run the Assembly manifest just approved here.".into());
    }
    approval
        .take()
        .ok_or_else(|| "No approved Assembly awaiting launch in this console.".into())
}

fn preview_archive_proposal(state: &Path, director: [u8; 16], id: i64) -> Result<(String, bool)> {
    with_verified_state(state, false, |path, identity| {
        if identity != director {
            return Err("Director identity changed. Reopen the console.".into());
        }
        let ledger = Ledger::open_read_only(path)?;
        Ok((
            ledger.archive_proposal_preview(id)?,
            ledger.archive_proposal_actionable(id)?,
        ))
    })
}

fn approve_archive_proposal(
    state: &Path,
    director: [u8; 16],
    id: i64,
    rendered: &str,
) -> Result<u32> {
    with_verified_state(state, true, |path, identity| {
        if identity != director {
            return Err("Director identity changed. Reopen the console.".into());
        }
        Ledger::open_for_launch(path)?.accept_archive_proposal(id, rendered.as_bytes())
    })
}

pub(super) fn write_inert_text(output: &mut impl Write, text: &str) -> io::Result<()> {
    for character in text.chars() {
        if character == '\n' || (' '..='~').contains(&character) {
            write!(output, "{character}")?;
        } else {
            write!(output, "{}", character.escape_default())?;
        }
    }
    if !text.ends_with('\n') {
        writeln!(output)?;
    }
    Ok(())
}

fn write_view(
    path: &Path,
    director: [u8; 16],
    verb: &str,
    argument: &str,
    output: &mut impl Write,
) -> Result<()> {
    match (verb, argument) {
        ("/program-resources", value) => {
            let program = organization_name(OsStr::new(value))?;
            write_program_resources_locked(path, director, program, output)?;
        }
        ("/programs", "") => {
            if Ledger::director_catalog_exists(path)? {
                Ledger::open_read_only(path)?.write_organization(output)?;
            } else {
                writeln!(output, "No Programs have been created.")?;
            }
        }
        ("/tool-needs", value) => {
            let execution = if value.is_empty() {
                None
            } else {
                Some(director_assignment::execution_id(OsStr::new(value))?)
            };
            let mut private = Vec::new();
            if Ledger::director_catalog_exists(path)? {
                Ledger::open_director_read_only(path)?
                    .write_catalog_needs(execution, &mut private)?;
            }
            if private.is_empty() {
                writeln!(output, "No recorded tool suggestions.")?;
            } else {
                write_inert_text(output, std::str::from_utf8(&private)?)?;
            }
        }
        ("/status", value) if !value.is_empty() => {
            let id = director_assignment::execution_id(OsStr::new(value))?;
            director_assignment::write_execution_status(path, director, id, output)?;
        }
        ("/account-status", value) => {
            let (profile, directory) = value
                .split_once(char::is_whitespace)
                .map(|(profile, directory)| (profile, directory.trim_start()))
                .filter(|(profile, directory)| !profile.is_empty() && !directory.is_empty())
                .ok_or("Use /account-status PROFILE DIRECTORY.")?;
            writeln!(
                output,
                "{}",
                signin::director_status_read_only(Path::new(directory), profile)?
            )?;
        }
        ("/assembly-result", value) => {
            let id = director_assignment::execution_id(OsStr::new(value))?;
            let ledger = Ledger::open_read_only(path)?;
            let result = ledger
                .assembly_result(id)?
                .ok_or("Assembly result unavailable.")?;
            writeln!(
                output,
                "Assembly {id} | {} | {}",
                result.mode, result.outcome
            )?;
            // Managed manifests are printable ASCII. Keep terminal escapes and
            // invisible characters from older fixture manifests inert.
            write_inert_text(output, &result.manifest)?;
            if let Some(diagnostics) = &result.guest_diagnostics {
                writeln!(output, "Guest compiler diagnostic")?;
                write_inert_text(
                    output,
                    &director_assembly::display_guest_diagnostic(diagnostics),
                )?;
            }
        }
        ("/log", value) => {
            let id = if value.is_empty() {
                None
            } else {
                Some(director_assignment::execution_id(OsStr::new(value))?)
            };
            if id.is_some() || Ledger::director_catalog_exists(path)? {
                Ledger::open_read_only(path)?.write_operations_log(id, output)?;
            } else {
                writeln!(output, "The Operations Log is empty.")?;
            }
        }
        ("/mission", value) if !value.is_empty() => {
            let program = organization_name(OsStr::new(value))?;
            let note = Ledger::open_read_only(path)?.read_mission(program, None)?;
            writeln!(output, "Private mission | {program}")?;
            write_inert_text(output, &note)?;
        }
        _ => writeln!(output, "Unknown console command. Run /help.")?,
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn console_account_status_reads_one_profile_without_creating_a_lock() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    let directory = tempfile::tempdir()?;
    let profiles = directory.path().join("profiles with spaces");
    std::fs::DirBuilder::new().mode(0o700).create(&profiles)?;
    std::fs::write(
        profiles.join("profile-unrelated.json"),
        b"unrelated synthetic malformed profile",
    )?;
    let argument = format!("chosen {}", profiles.display());
    let mut output = Vec::new();
    write_view(
        directory.path(),
        [0; 16],
        "/account-status",
        &argument,
        &mut output,
    )?;
    assert_eq!(output, b"Director profile chosen: enrollment required.\n");
    assert!(!profiles.join("auth.lock").exists());
    assert!(
        write_view(
            directory.path(),
            [0; 16],
            "/account-status",
            "chosen",
            &mut Vec::new()
        )
        .is_err()
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn assembly_result_prints_only_the_selected_run_and_escapes_terminal_controls() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("ledger");
    let ledger = Ledger::create_or_open(&path)?;
    let shown = b"synthetic manifest\n\x1b[2J\r";
    let other = b"another manifest\n";
    ledger.approve_assembly(shown)?;
    ledger.approve_assembly(other)?;
    let selected = ledger.begin_assembly(shown, true)?;
    ledger.begin_assembly(other, false)?;
    ledger.finish_assembly(selected, true)?;
    drop(ledger);

    let mut output = Vec::new();
    write_view(
        &path,
        [0; 16],
        "/assembly-result",
        &selected.to_string(),
        &mut output,
    )?;
    assert_eq!(
        String::from_utf8(output)?,
        format!(
            "Assembly {selected} | compile | compiled and tested\nsynthetic manifest\n\\u{{1b}}[2J\\r\n"
        )
    );
    assert!(
        write_view(
            &path,
            [0; 16],
            "/assembly-result",
            "999999",
            &mut Vec::new()
        )
        .is_err()
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn console_reads_only_the_selected_program_resources_without_writing() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let state = directory.path().join("state");
    super::report(Some(&state), true)?;
    let ledger = Ledger::create_or_open(&state)?;
    ledger.create_program("Chosen Program")?;
    ledger.create_program("Unrelated Synthetic")?;
    ledger.set_program_memory_limit("Chosen Program", 768)?;
    ledger.set_program_inference_request_limit("Chosen Program", 3)?;
    ledger.set_program_inference_cost_limit("Chosen Program", 50)?;
    ledger.set_program_memory_limit("Unrelated Synthetic", 1536)?;
    drop(ledger);

    let database = state.join("disclosures.sqlite3");
    let before = std::fs::read(&database)?;
    let mut output = Vec::new();
    with_verified_state(&state, false, |path, director| {
        write_view(
            path,
            director,
            "/program-resources",
            "Chosen Program",
            &mut output,
        )?;
        assert!(
            write_view(
                path,
                director,
                "/program-resources",
                "Unknown Synthetic",
                &mut Vec::new()
            )
            .is_err()
        );
        Ok(())
    })?;
    let observed = String::from_utf8(output)?;
    assert!(observed.starts_with("Program Chosen Program\n"));
    assert!(observed.contains("Configured guest RAM reserved 0 MiB | limit 768 MiB"));
    assert!(observed.contains("Lifetime inference requests reserved 0 | limit 3"));
    assert!(observed.contains("unpriced requests 0 | limit 50 micro-USD"));
    assert!(!observed.contains("Unrelated Synthetic") && !observed.contains("1536"));
    assert!(!state.join("worker-runs").exists());
    assert_eq!(std::fs::read(database)?, before);
    Ok(())
}

#[cfg(test)]
#[test]
fn assembly_console_confirmation_is_single_use_and_preserves_the_exact_manifest() -> Result<()> {
    let make_review = || -> Result<PendingReview> {
        Ok(PendingReview {
            preview: ReviewPreview::Assembly {
                selection: director_assembly::Selection::parse(
                    &["1", "2", "3"].map(OsString::from),
                )?,
                rendered: "synthetic exact Assembly manifest\n".into(),
            },
            code: "current".into(),
        })
    };
    let mut pending = Some(make_review()?);
    assert!(PendingReview::confirm(&mut pending, "stale").is_err());
    assert!(PendingReview::confirm(&mut pending, "current").is_err());
    pending = Some(make_review()?);
    let ReviewPreview::Assembly {
        selection,
        rendered,
    } = PendingReview::confirm(&mut pending, "current")?
    else {
        panic!("expected the exact Assembly review");
    };
    assert_eq!(rendered, "synthetic exact Assembly manifest\n");
    assert!(PendingReview::confirm(&mut pending, "current").is_err());
    let mut approved = Some((selection, rendered));
    assert!(take_assembly_approval(&mut approved, "1 2 4").is_err());
    let (_, reviewed) = take_assembly_approval(&mut approved, "")?;
    assert_eq!(reviewed, "synthetic exact Assembly manifest\n");
    assert!(take_assembly_approval(&mut approved, "").is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn console_archive_accepts_only_the_single_reviewed_proposal_and_renders_inert_text() -> Result<()>
{
    use crate::ledger::{ArchiveRevision, AssignmentGrants, Scope};
    use area51::{
        agent::ArchiveProposal,
        capsule::{SourceFile, SourceRevision, TaskCapsule},
        protocol::ArchiveRef,
    };

    let directory = tempfile::tempdir()?;
    let state = directory.path().join("state");
    super::report(Some(&state), true)?;
    let scope = Scope {
        program: "Synthetic",
        cell: "Archive",
    };
    let reference = ArchiveRef {
        page: 1,
        revision: 1,
    };
    let capsule = TaskCapsule::new(
        1,
        SourceRevision {
            file: SourceFile::Invert,
            revision: 1,
        },
        "Propose an update",
    )?;
    let mut ledger = Ledger::create_or_open(&state)?;
    ledger.create_program(scope.program)?;
    ledger.create_cell(scope.program, scope.cell)?;
    ledger.publish_archive(&ArchiveRevision {
        page: reference.page,
        revision: reference.revision,
        scope,
        director_only: false,
        title: "Review fixture",
        body: "Original",
    })?;
    let archive = ledger.reviewable_archive(scope, reference)?;
    ledger.approve_director_assignment(
        &capsule,
        scope,
        &[0; 32],
        AssignmentGrants {
            archive: Some(&archive),
            archive_proposal: true,
            ..Default::default()
        },
    )?;
    let execution = ledger.begin_director_execution(&capsule, scope, 100, "a51-editor01", None)?;
    ledger.acknowledge(execution)?;
    let hostile = "Clarification\u{1b}[2J\u{202e}visible.";
    let (_, proposal) = ledger.finish_director_execution(
        execution,
        &capsule,
        Some(b"synthetic evidence"),
        Some(&ArchiveProposal {
            base: reference,
            markdown: hostile.into(),
        }),
    )?;
    let id = proposal.ok_or("missing synthetic proposal")?;
    drop(ledger);

    let director = with_verified_state(&state, false, |_, current| Ok(current))?;
    let (exact, actionable) = preview_archive_proposal(&state, director, id)?;
    assert!(actionable);
    let mut output = Vec::new();
    write_inert_text(&mut output, &exact)?;
    assert!(String::from_utf8(output)?.contains("Clarification\\u{1b}[2J\\u{202e}visible."));
    let mut text_canary = Vec::new();
    write_inert_text(&mut text_canary, hostile)?;
    assert_eq!(text_canary, b"Clarification\\u{1b}[2J\\u{202e}visible.\n");

    let mut wrong_director = director;
    wrong_director[0] ^= 1;
    assert!(approve_archive_proposal(&state, wrong_director, id, &exact).is_err());
    assert!(approve_archive_proposal(&state, director, id, "changed review").is_err());

    let mut pending = Some(PendingReview {
        preview: ReviewPreview::ArchiveProposal {
            id,
            rendered: exact,
        },
        code: "current".into(),
    });
    let ReviewPreview::ArchiveProposal { id, rendered } =
        PendingReview::confirm(&mut pending, "current")?
    else {
        return Err("wrong pending console action".into());
    };
    assert_eq!(
        approve_archive_proposal(&state, director, id, &rendered)?,
        2
    );
    assert!(PendingReview::confirm(&mut pending, "current").is_err());
    assert!(approve_archive_proposal(&state, director, id, &rendered).is_err());
    assert!(!preview_archive_proposal(&state, director, id)?.1);
    let ledger = Ledger::open_read_only(&state)?;
    assert_eq!(
        ledger.archive_revision((reference.page, 2))?.unwrap().1,
        hostile
    );
    let mut audit = Vec::new();
    ledger.write_operations_log(None, &mut audit)?;
    assert_eq!(
        String::from_utf8(audit)?
            .matches(&format!("\"id\":\"archive-proposal:{id}:accepted\""))
            .count(),
        1
    );
    Ok(())
}
