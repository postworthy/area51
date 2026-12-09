//! Terminal presentation only. The existing Director loop owns every operation.

use std::{
    collections::VecDeque,
    io::{self, Write},
    path::PathBuf,
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, Instant},
};

use crossterm::{
    cursor::Show,
    event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
    },
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use pulldown_cmark::{Event as Markdown, Parser, Tag, TagEnd};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Layout, Position, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
};
use unicode_width::UnicodeWidthChar;

use super::{
    assistant::{ChatOutput, MAX_PROMPT, Role as ChatRole, has_reply},
    assistant_commands::View,
    assistant_store::{Choice, MAX_CHAT_MESSAGES},
    console::{self, Frontend, HELP, MAX_COMMAND_BYTES, Submission},
    terminal_text::escaped,
};
use crate::Result;

const COMMAND_BUFFER_BYTES: usize = 128 * 1024;
const CHAT_SCROLLBACK_BYTES: usize = 8 * 1024 * 1024;
const MAX_VISIBLE_ENTRIES: usize = 256;
const MAX_LOGICAL_LINE_BYTES: usize = 16 * 1024;
const BG: Color = Color::Rgb(7, 14, 20);
const MINT: Color = Color::Rgb(132, 249, 169);
const CYAN: Color = Color::Rgb(116, 220, 242);
const AMBER: Color = Color::Rgb(252, 197, 111);
const INK: Color = Color::Rgb(219, 239, 231);
const MUTED: Color = Color::Rgb(142, 172, 171);
const GRID: Color = Color::Rgb(63, 102, 106);
const TELEPORT_FRAME: Duration = Duration::from_millis(120);
const TELEPORT_FRAMES: usize = 12;
const WORDMARK_FRAMES: usize = 36;

struct TerminalArt {
    width: u16,
    height: u16,
    cells: &'static [u8],
}

impl TerminalArt {
    fn frame(&self, index: usize) -> Self {
        let size = usize::from(self.width) * usize::from(self.height) * 6;
        Self {
            width: self.width,
            height: self.height,
            cells: &self.cells[index * size..(index + 1) * size],
        }
    }
}

const ALIEN_ART: [TerminalArt; 4] = [
    TerminalArt {
        width: 64,
        height: 40,
        cells: include_bytes!("art/alien-64.rgb6"),
    },
    TerminalArt {
        width: 48,
        height: 30,
        cells: include_bytes!("art/alien-48.rgb6"),
    },
    TerminalArt {
        width: 32,
        height: 20,
        cells: include_bytes!("art/alien-32.rgb6"),
    },
    TerminalArt {
        width: 20,
        height: 12,
        cells: include_bytes!("art/alien-20.rgb6"),
    },
];

const TELEPORT_ART: [TerminalArt; 3] = [
    TerminalArt {
        width: 24,
        height: 15,
        cells: include_bytes!("art/teleport-24.rgb6"),
    },
    TerminalArt {
        width: 32,
        height: 20,
        cells: include_bytes!("art/teleport-32.rgb6"),
    },
    TerminalArt {
        width: 48,
        height: 30,
        cells: include_bytes!("art/teleport-48.rgb6"),
    },
];

const WORDMARK_ART: [TerminalArt; 4] = [
    TerminalArt {
        width: 96,
        height: 22,
        cells: include_bytes!("art/logo-96.rgb6"),
    },
    TerminalArt {
        width: 72,
        height: 16,
        cells: include_bytes!("art/logo-72.rgb6"),
    },
    TerminalArt {
        width: 56,
        height: 13,
        cells: include_bytes!("art/logo-56.rgb6"),
    },
    TerminalArt {
        width: 40,
        height: 9,
        cells: include_bytes!("art/logo-40.rgb6"),
    },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Splash {
    Alien,
    Wordmark,
}

impl Splash {
    fn random() -> Self {
        let mut draw = [0];
        if getrandom::fill(&mut draw).is_ok() && draw[0] & 1 == 1 {
            Self::Wordmark
        } else {
            Self::Alien
        }
    }

    fn for_viewport(self, columns: u16, rows: u16) -> Self {
        let full_wordmark = &WORDMARK_ART[0];
        if columns < full_wordmark.width || rows < full_wordmark.height {
            Self::Alien
        } else {
            self
        }
    }

    fn fit(self, columns: u16, rows: u16) -> Option<&'static TerminalArt> {
        let variants = match self {
            Self::Alien => &ALIEN_ART,
            Self::Wordmark => &WORDMARK_ART,
        };
        variants
            .iter()
            .find(|art| art.width <= columns && art.height <= rows)
    }

    fn animation_index(self, elapsed: Duration) -> Option<usize> {
        match self {
            Self::Alien => teleport_index(elapsed),
            Self::Wordmark => {
                let mut remaining = elapsed.as_millis();
                (0..WORDMARK_FRAMES).find(|&index| {
                    let duration = match index {
                        0 => 350,
                        i if i == WORDMARK_FRAMES - 1 => 600,
                        _ => 95,
                    };
                    if remaining < duration {
                        true
                    } else {
                        remaining -= duration;
                        false
                    }
                })
            }
        }
    }

    fn image(self, art: &TerminalArt, since_click: Option<Duration>) -> TerminalArt {
        let index = since_click.and_then(|elapsed| self.animation_index(elapsed));
        match self {
            Self::Alien => index.map_or_else(|| art.frame(0), |i| teleport_image(art.width, i)),
            Self::Wordmark => art.frame(index.unwrap_or(if since_click.is_some() {
                WORDMARK_FRAMES - 1
            } else {
                0
            })),
        }
    }
}

fn teleport_index(elapsed: Duration) -> Option<usize> {
    let index = elapsed.as_millis() / TELEPORT_FRAME.as_millis();
    (index < TELEPORT_FRAMES as u128).then_some(index as usize)
}

fn teleport_image(idle_width: u16, index: usize) -> TerminalArt {
    let source = match idle_width {
        20 => &TELEPORT_ART[0],
        32 => &TELEPORT_ART[1],
        _ => &TELEPORT_ART[2],
    };
    source.frame(index)
}

enum Signal {
    Ready(Option<String>),
    Alert(String),
    Output(Vec<u8>),
    Thinking(String),
    Answering,
    ChatView(View),
    Closed(std::result::Result<(), String>),
}

struct Bridge {
    incoming: Receiver<Submission>,
    outgoing: SyncSender<Signal>,
    announced_ready: bool,
}

impl Frontend for Bridge {
    fn next(&mut self, route: Option<&str>, watching: bool) -> Result<Option<Submission>> {
        if !self.announced_ready {
            if self
                .outgoing
                .send(Signal::Ready(route.map(str::to_owned)))
                .is_err()
            {
                return Ok(None);
            }
            self.announced_ready = true;
        }
        let result = if watching {
            match self.incoming.recv_timeout(Duration::from_millis(250)) {
                Ok(submission) => Some(submission),
                Err(mpsc::RecvTimeoutError::Timeout) => return Ok(Some(Submission::Idle)),
                Err(mpsc::RecvTimeoutError::Disconnected) => None,
            }
        } else {
            self.incoming.recv().ok()
        };
        self.announced_ready = false;
        Ok(result)
    }

    fn alert(&mut self, label: String) -> Result<()> {
        self.announced_ready = false;
        self.outgoing
            .send(Signal::Alert(label))
            .map_err(|_| "The Director HUD closed.".into())
    }

    fn output(&mut self) -> impl ChatOutput {
        Transmission {
            sender: &self.outgoing,
            bytes: Vec::new(),
        }
    }

    fn chat_view(&mut self, view: View) -> Result<()> {
        self.outgoing
            .send(Signal::ChatView(view))
            .map_err(|_| "The Director HUD closed.".into())
    }
}

struct Transmission<'a> {
    sender: &'a SyncSender<Signal>,
    bytes: Vec<u8>,
}

impl Write for Transmission<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() >= COMMAND_BUFFER_BYTES {
            self.flush()?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.bytes.is_empty() {
            self.sender
                .send(Signal::Output(std::mem::take(&mut self.bytes)))
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(())
    }
}

impl Drop for Transmission<'_> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl ChatOutput for Transmission<'_> {
    fn thinking(&mut self, text: &str) -> io::Result<()> {
        self.flush()?;
        self.sender
            .send(Signal::Thinking(text.into()))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    fn answering(&mut self) -> io::Result<()> {
        self.flush()?;
        self.sender
            .send(Signal::Answering)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

struct Screen;

impl Screen {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let guard = Self;
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            EnableBracketedPaste,
            EnableMouseCapture
        )?;
        Ok(guard)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            io::stdout(),
            DisableMouseCapture,
            DisableBracketedPaste,
            LeaveAlternateScreen,
            Show
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    You,
    Unanswered,
    Assistant,
    Thinking,
    Status,
    Command,
    Private,
}

impl Role {
    fn label(self) -> (&'static str, Color) {
        match self {
            Self::You => (">> YOU", CYAN),
            Self::Unanswered => (">> YOU [NO COMPLETE REPLY]", CYAN),
            Self::Assistant => ("<> ASSISTANT", MINT),
            Self::Thinking => ("◇ THINKING", CYAN),
            Self::Status => ("// DIRECTOR STATUS", AMBER),
            Self::Command => (">> DIRECTOR COMMAND", AMBER),
            Self::Private => ("// DIRECTOR ONLY", AMBER),
        }
    }

    fn is_chat(self) -> bool {
        matches!(
            self,
            Self::You | Self::Unanswered | Self::Assistant | Self::Thinking
        )
    }
}

struct Entry {
    sequence: u64,
    role: Role,
    text: String,
    expanded: bool,
}

#[derive(Clone, Copy)]
enum Disclosure {
    Thinking(usize),
    Status(u64),
}

#[derive(Default)]
enum Phase {
    #[default]
    Waiting,
    Thinking,
    Answering,
}

#[derive(Default)]
struct Editor {
    text: String,
    cursor: usize,
}

impl Editor {
    fn replace(&mut self, text: &str) {
        self.text = text.to_owned();
        self.cursor = self.text.len();
    }

    fn insert(&mut self, text: &str) -> bool {
        if self.text.len().saturating_add(text.len()) > MAX_PROMPT {
            return false;
        }
        self.text.insert_str(self.cursor, text);
        self.cursor += text.len();
        true
    }

    fn left(&mut self) {
        self.cursor = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
    }

    fn right(&mut self) {
        self.cursor += self.text[self.cursor..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
    }

    fn backspace(&mut self) {
        let end = self.cursor;
        self.left();
        self.text.drain(self.cursor..end);
    }

    fn delete(&mut self) {
        let start = self.cursor;
        self.right();
        self.text.drain(start..self.cursor);
        self.cursor = start;
    }

    fn take(&mut self) -> String {
        self.cursor = 0;
        std::mem::take(&mut self.text)
    }
}

#[derive(Default)]
struct Recall {
    messages: VecDeque<String>,
    browsing: Option<(usize, Editor)>,
}

impl Recall {
    fn record(&mut self, prompt: &str) {
        let prompt = prompt.trim();
        if prompt.is_empty() || prompt.chars().any(escaped) {
            return;
        }
        // A saved chat prompt such as "/approve …" must still be chat
        // if the Director recalls it and presses Enter.
        let text = if prompt.starts_with('/') {
            format!("/ask {prompt}")
        } else {
            prompt.to_owned()
        };
        if text.len() > MAX_PROMPT {
            return;
        }
        if self.messages.len() == MAX_CHAT_MESSAGES {
            self.messages.pop_front();
        }
        self.messages.push_back(text);
    }

    fn older(&mut self, editor: &mut Editor) {
        if self.messages.is_empty() {
            return;
        }
        let index = if let Some((index, _)) = &mut self.browsing {
            *index = index.saturating_sub(1);
            *index
        } else {
            let index = self.messages.len() - 1;
            self.browsing = Some((index, std::mem::take(editor)));
            index
        };
        editor.replace(&self.messages[index]);
    }

    fn newer(&mut self, editor: &mut Editor) {
        if let Some((index, _)) = &mut self.browsing {
            *index += 1;
            if let Some(text) = self.messages.get(*index) {
                editor.replace(text);
            } else if let Some((_, draft)) = self.browsing.take() {
                *editor = draft;
            }
        }
    }

    fn clear(&mut self, editor: &mut Editor) {
        if let Some((_, draft)) = self.browsing.take() {
            *editor = draft;
        }
        self.messages.clear();
    }
}

struct Hud {
    entries: VecDeque<Entry>,
    next_entry: u64,
    editor: Editor,
    recall: Recall,
    route: Option<String>,
    busy: Option<Role>,
    phase: Phase,
    spinner: usize,
    thinking_focus: usize,
    jump_to_entry: Option<(u64, usize)>,
    disclosure_hits: Vec<(Rect, Disclosure, usize)>,
    welcome: bool,
    splash: Splash,
    logo_hit: Option<(Rect, Splash)>,
    logo_animation: Option<(Splash, Instant)>,
    scroll_anchor: Option<(u64, usize)>,
    pending_scroll: isize,
    guide_scroll: usize,
    notice: Option<&'static str>,
    guide: bool,
    receiving: bool,
    mono: bool,
    ready: bool,
    exit_after_operation: bool,
    review_clipped: bool,
    chooser: Option<(Vec<Choice>, usize)>,
}

impl Hud {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            next_entry: 0,
            editor: Editor::default(),
            recall: Recall::default(),
            route: None,
            busy: None,
            phase: Phase::Waiting,
            spinner: 0,
            thinking_focus: 0,
            jump_to_entry: None,
            disclosure_hits: Vec::new(),
            welcome: true,
            splash: Splash::Alien,
            logo_hit: None,
            logo_animation: None,
            scroll_anchor: None,
            pending_scroll: 0,
            guide_scroll: 0,
            notice: None,
            guide: false,
            receiving: false,
            mono: std::env::var_os("NO_COLOR").is_some(),
            ready: false,
            exit_after_operation: false,
            review_clipped: false,
            chooser: None,
        }
    }

    fn color(&self, color: Color) -> Color {
        if self.mono { Color::Reset } else { color }
    }

    fn style(&self, color: Color) -> Style {
        Style::default().fg(self.color(color))
    }

    fn push(&mut self, role: Role, text: String) {
        self.entries.push_back(Entry {
            sequence: self.next_entry,
            role,
            text,
            expanded: false,
        });
        self.next_entry += 1;
        self.bound();
    }

    fn stream(&mut self, role: Role, text: String) {
        if self.receiving
            && let Some(last) = self.entries.back_mut()
            && last.role == role
        {
            last.text.push_str(&text);
            self.bound();
        } else {
            self.push(role, text);
            self.receiving = true;
            if role == Role::Thinking {
                self.thinking_focus = 0;
            }
        }
    }

    fn thinking_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.role == Role::Thinking)
            .count()
    }

    fn show_disclosure(&mut self, disclosure: Disclosure, offset: usize, toggle: bool) -> bool {
        let entry = match disclosure {
            Disclosure::Thinking(focus) => {
                self.thinking_focus = focus;
                self.entries
                    .iter_mut()
                    .rev()
                    .filter(|entry| entry.role == Role::Thinking)
                    .nth(focus)
            }
            Disclosure::Status(sequence) => self
                .entries
                .iter_mut()
                .find(|entry| entry.sequence == sequence && entry.role == Role::Status),
        };
        let Some(entry) = entry else {
            return false;
        };
        if toggle {
            entry.expanded = !entry.expanded;
        }
        self.jump_to_entry = Some((entry.sequence, offset));
        self.notice = None;
        true
    }

    fn click(&mut self, position: Position) -> bool {
        if self.guide || self.chooser.is_some() {
            return false;
        }
        if self.welcome
            && let Some((area, splash)) = self.logo_hit
            && area.contains(position)
        {
            self.logo_animation = Some((splash, Instant::now()));
            return true;
        }
        self.disclosure_hits
            .iter()
            .copied()
            .find(|(area, _, _)| area.contains(position))
            .is_some_and(|(_, disclosure, offset)| self.show_disclosure(disclosure, offset, true))
    }

    fn bound(&mut self) {
        if let Some(entry) = self.entries.back_mut() {
            let limit = if entry.role.is_chat() {
                CHAT_SCROLLBACK_BYTES
            } else {
                COMMAND_BUFFER_BYTES
            };
            if entry.text.len() > limit {
                const CLIPPED: &str = "[Earlier output clipped]\n";
                let mut start = entry.text.len() - limit + CLIPPED.len();
                while !entry.text.is_char_boundary(start) {
                    start += 1;
                }
                entry.text.replace_range(..start, CLIPPED);
                if self.busy == Some(Role::Private) {
                    self.review_clipped = true;
                }
            }
        }
        let mut bytes: usize = self.entries.iter().map(|e| e.text.len()).sum();
        while self.entries.len() > MAX_VISIBLE_ENTRIES || bytes > CHAT_SCROLLBACK_BYTES {
            if let Some(entry) = self.entries.pop_front() {
                bytes -= entry.text.len();
            }
        }
    }

    fn update(&mut self, signal: Signal) -> Result<bool> {
        match signal {
            Signal::Alert(label) => {
                self.welcome = false;
                self.push(Role::Status, inert(&label));
                self.busy = Some(Role::Assistant);
                self.phase = Phase::Waiting;
                self.receiving = false;
            }
            Signal::Ready(route) => {
                if self.exit_after_operation {
                    return Ok(false);
                }
                if self.route.is_some() && self.route != route {
                    self.entries.retain(|entry| !entry.role.is_chat());
                    self.recall.clear(&mut self.editor);
                    self.follow_latest();
                }
                self.route = route;
                self.busy = None;
                self.receiving = false;
                self.ready = true;
            }
            Signal::Output(bytes) => {
                self.stream(
                    self.busy.unwrap_or(Role::Private),
                    inert(&String::from_utf8_lossy(&bytes)),
                );
            }
            Signal::Thinking(text) => {
                self.phase = Phase::Thinking;
                self.stream(Role::Thinking, inert(&text));
            }
            Signal::Answering => self.phase = Phase::Answering,
            Signal::ChatView(View::Status(details)) => {
                self.push(Role::Status, inert(&details));
                self.receiving = false;
            }
            Signal::ChatView(View::Picker(choices)) => {
                let first = choices.iter().position(|c| c.compatible).unwrap_or(0);
                self.chooser = Some((choices, first));
                self.guide = false;
                self.notice = None;
            }
            Signal::ChatView(View::History(messages)) => {
                self.entries.retain(|entry| !entry.role.is_chat());
                self.recall.clear(&mut self.editor);
                self.thinking_focus = 0;
                self.jump_to_entry = None;
                for (index, message) in messages.iter().enumerate() {
                    let role = if message.role == ChatRole::User {
                        self.recall.record(&message.content);
                        if has_reply(messages.get(index + 1)) {
                            Role::You
                        } else {
                            Role::Unanswered
                        }
                    } else {
                        Role::Assistant
                    };
                    self.push(role, inert(&message.content));
                }
                self.follow_latest();
                self.chooser = None;
            }
            Signal::Closed(result) => {
                result?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn submit(&mut self, sender: &mpsc::Sender<Submission>) -> Result<()> {
        if !self.ready {
            return Ok(());
        }
        if self.busy.is_some() {
            self.notice = Some("Receiving… your draft stays here until you send it.");
            return Ok(());
        }
        let text = self.editor.text.trim();
        if text.is_empty() {
            return Ok(());
        }
        if text == "/ai-paste" {
            self.editor.take();
            self.notice = Some("Paste directly into the composer. Alt+Enter inserts a line break.");
            return Ok(());
        }
        let slash = text.starts_with('/');
        let ask = text.strip_prefix("/ask ").map(str::trim);
        let verb = text.split_whitespace().next().unwrap_or_default();
        if verb == "/approve" && self.review_clipped {
            self.notice =
                Some("Review output was clipped. Open its exact preview again before approving.");
            return Ok(());
        }
        // Multiline commands can never be interpreted as Director operations.
        if slash && ask.is_none() && text.contains('\n') {
            self.notice = Some("Slash commands must be one line. Use /ask for multiline chat.");
            return Ok(());
        }
        let chat = ask.is_some() || !slash;
        if !chat && text.len() as u64 > MAX_COMMAND_BYTES {
            self.notice = Some("Director commands are limited to 256 bytes. Nothing was sent.");
            return Ok(());
        }
        if chat && self.route.is_none() {
            self.notice = Some("Connect a model with /ai local MODEL or another /ai route first.");
            return Ok(());
        }
        if matches!(
            verb,
            "/assign" | "/clearance" | "/assembly" | "/assembly-feedback" | "/archive-proposal"
        ) {
            self.review_clipped = false;
        }
        let text = self.editor.take();
        self.recall.browsing = None;
        let message = text.trim();
        let (role, showing, submission) = if chat {
            let prompt = message
                .strip_prefix("/ask ")
                .unwrap_or(message)
                .trim()
                .to_owned();
            self.recall.record(&prompt);
            (Role::You, prompt.clone(), Submission::Chat(prompt))
        } else {
            let verb = message.split_whitespace().next();
            let display = if verb == Some("/approve") {
                "/approve [confirmation hidden]"
            } else {
                message
            };
            (
                Role::Command,
                display.to_owned(),
                Submission::Command(message.into()),
            )
        };
        self.welcome = false;
        self.logo_animation = None;
        self.push(role, showing);
        self.busy = Some(if chat { Role::Assistant } else { Role::Private });
        self.phase = Phase::Waiting;
        self.spinner = 0;
        self.jump_to_entry = None;
        self.receiving = false;
        self.notice = None;
        self.follow_latest();
        sender.send(submission)?;
        Ok(())
    }

    fn scroll(&mut self, up: bool, rows: usize) {
        if self.guide {
            self.guide_scroll = if up {
                self.guide_scroll.saturating_sub(rows)
            } else {
                self.guide_scroll.saturating_add(rows)
            };
        } else {
            let rows = rows as isize;
            self.pending_scroll = self
                .pending_scroll
                .saturating_add(if up { -rows } else { rows });
        }
    }

    fn follow_latest(&mut self) {
        self.scroll_anchor = None;
        self.pending_scroll = 0;
    }

    fn key(&mut self, key: KeyEvent, sender: &mpsc::Sender<Submission>) -> Result<bool> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if key.kind == KeyEventKind::Release {
            return Ok(true);
        }
        if let Some((choices, selected)) = &mut self.chooser
            && !(ctrl && matches!(key.code, KeyCode::Char('c' | 'd')))
        {
            match key.code {
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down if *selected + 1 < choices.len() => *selected += 1,
                KeyCode::Esc => {
                    self.chooser = None;
                    self.notice = None;
                }
                KeyCode::Enter if self.busy.is_none() => {
                    if let Some(choice) = choices.get(*selected)
                        && choice.compatible
                    {
                        let command = format!("/resume {}", choice.id);
                        self.chooser = None;
                        self.editor.take();
                        self.insert(&command);
                        self.submit(sender)?;
                    } else {
                        self.notice =
                            Some("Select the original route and account to resume this chat.");
                    }
                }
                _ => {}
            }
            return Ok(true);
        }
        match key.code {
            KeyCode::Char('c' | 'd') if ctrl => {
                if self.busy.is_none() {
                    return Ok(false);
                }
                self.exit_after_operation = true;
                self.notice = Some("Closing after the current operation finishes.");
            }
            KeyCode::F(1) => {
                self.guide = !self.guide;
                self.guide_scroll = 0;
            }
            KeyCode::F(2) if !self.guide => {
                let count = self.thinking_count();
                if count == 0 {
                    self.notice = Some("No provider thinking has been streamed yet.");
                } else {
                    self.show_disclosure(
                        Disclosure::Thinking(self.thinking_focus.min(count - 1)),
                        0,
                        true,
                    );
                }
            }
            KeyCode::F(3) if !self.guide => {
                let count = self.thinking_count();
                if count > 0 {
                    self.show_disclosure(
                        Disclosure::Thinking((self.thinking_focus + 1) % count),
                        0,
                        false,
                    );
                }
            }
            KeyCode::F(4) if !self.guide => {
                if let Some(sequence) = self
                    .entries
                    .iter()
                    .rev()
                    .find(|entry| entry.role == Role::Status)
                    .map(|entry| entry.sequence)
                {
                    self.show_disclosure(Disclosure::Status(sequence), 0, true);
                }
            }
            KeyCode::PageUp => self.scroll(true, 10),
            KeyCode::PageDown => self.scroll(false, 10),
            KeyCode::Esc if self.guide => self.guide = false,
            KeyCode::Esc => {
                self.editor.take();
                self.recall.browsing = None;
                self.notice = None;
            }
            KeyCode::Up if !self.guide && self.route.is_some() => {
                self.recall.older(&mut self.editor);
                self.notice = None;
            }
            KeyCode::Down if !self.guide && self.route.is_some() => {
                self.recall.newer(&mut self.editor);
                self.notice = None;
            }
            KeyCode::Up => self.scroll(true, 1),
            KeyCode::Down => self.scroll(false, 1),
            KeyCode::Left => self.editor.left(),
            KeyCode::Right => self.editor.right(),
            KeyCode::Home => {
                self.editor.cursor = self.editor.text[..self.editor.cursor]
                    .rfind('\n')
                    .map_or(0, |i| i + 1)
            }
            KeyCode::End => {
                self.editor.cursor += self.editor.text[self.editor.cursor..]
                    .find('\n')
                    .unwrap_or(self.editor.text.len() - self.editor.cursor)
            }
            KeyCode::Backspace => self.editor.backspace(),
            KeyCode::Delete => self.editor.delete(),
            KeyCode::Enter
                if key
                    .modifiers
                    .intersects(KeyModifiers::ALT | KeyModifiers::SHIFT) =>
            {
                self.insert("\n");
            }
            KeyCode::Enter => self.submit(sender)?,
            KeyCode::Tab => {
                if let Some(command) = self.suggestion() {
                    self.editor.take();
                    self.insert(command);
                }
            }
            KeyCode::Char(ch)
                if !ctrl
                    && !key.modifiers.contains(KeyModifiers::ALT)
                    && !ch.is_control()
                    && !escaped(ch) =>
            {
                self.insert(ch.encode_utf8(&mut [0; 4]));
            }
            _ => {}
        }
        Ok(true)
    }

    fn insert(&mut self, text: &str) {
        if self.editor.insert(text) {
            self.notice = None;
        } else {
            self.notice = Some("Draft exceeds 16 KiB. The new text was not inserted.");
        }
    }

    fn paste(&mut self, text: &str) {
        if text.len() > MAX_PROMPT {
            self.notice = Some("Paste exceeds 16 KiB. Nothing was inserted.");
            return;
        }
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        let cleaned: String = normalized.chars().filter(|&c| !escaped(c)).collect();
        self.insert(&cleaned);
    }

    fn suggestion(&self) -> Option<&'static str> {
        let text = &self.editor.text;
        if !text.starts_with('/') || text.chars().any(char::is_whitespace) {
            return None;
        }
        HELP.lines()
            .filter_map(|line| line.split_whitespace().next())
            .find(|verb| verb.starts_with(text) && verb != text)
    }
}

fn inert(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' => safe.push(ch),
            '\t' => safe.push_str("    "),
            ch if escaped(ch) => safe.extend(ch.escape_default()),
            ch => safe.push(ch),
        }
    }
    safe
}

fn wrap(text: &str, width: usize, cursor: Option<usize>) -> (Vec<String>, (usize, usize)) {
    let width = width.max(1);
    let mut lines = vec![String::new()];
    let mut x = 0;
    let mut position = (0, 0);
    for (offset, ch) in text.char_indices() {
        if ch == '\n' {
            if cursor == Some(offset) {
                position = (lines.len() - 1, x.min(width - 1));
            }
            lines.push(String::new());
            x = 0;
            continue;
        }
        let columns = if ch == '\t' {
            (4 - x % 4).min(width)
        } else {
            ch.width().unwrap_or(0)
        };
        if x + columns.min(width) > width {
            lines.push(String::new());
            x = 0;
        }
        if cursor == Some(offset) {
            position = (lines.len() - 1, x);
        }
        if let Some(line) = lines.last_mut() {
            if ch == '\t' {
                line.push_str(&"    "[..columns]);
            } else {
                line.push(if columns > width { '?' } else { ch });
            }
        }
        x += columns.min(width);
    }
    if cursor == Some(text.len()) {
        if x == width {
            lines.push(String::new());
            x = 0;
        }
        position = (lines.len() - 1, x);
    }
    (lines, position)
}

fn render(frame: &mut Frame<'_>, hud: &mut Hud) {
    hud.disclosure_hits.clear();
    hud.logo_hit = None;
    let area = frame.area();
    frame.render_widget(
        Block::default().style(hud.style(INK).bg(hud.color(BG))),
        area,
    );
    if area.width < 26 || area.height < 10 {
        frame.render_widget(
            Paragraph::new("AREA51 HUD\nEnlarge terminal\nCtrl+C exits").style(hud.style(MINT)),
            area,
        );
        return;
    }
    let (draft_lines, (draft_y, draft_x)) = wrap(
        &hud.editor.text,
        usize::from(area.width - 4),
        Some(hud.editor.cursor),
    );
    let editor_rows = if area.height >= 18 {
        draft_lines.len().clamp(1, 5) as u16
    } else {
        1
    };
    let mode = if hud.editor.text.starts_with('/') && !hud.editor.text.starts_with("/ask ") {
        Some(" / DIRECTOR COMMAND ")
    } else if hud.route.is_none() {
        Some(" / PRIVATE CONSOLE ")
    } else {
        None
    };
    let mode_rows = u16::from(mode.is_some());
    let [content, composer, footer] = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(editor_rows + mode_rows),
        Constraint::Length(1),
    ])
    .areas(area);

    render_transcript(frame, hud, content);

    let input_area = Rect::new(
        composer.x + 2,
        composer.y + mode_rows,
        composer.width - 4,
        editor_rows,
    );
    if let Some(mode) = mode {
        frame.render_widget(
            Paragraph::new(mode).style(hud.style(if hud.route.is_some() { CYAN } else { AMBER })),
            Rect::new(composer.x, composer.y, composer.width, 1),
        );
    }
    let editor_from = draft_y.saturating_sub(editor_rows as usize - 1);
    let placeholder = if hud.route.is_some() {
        "Type a message or /command…"
    } else {
        "Enter /ai to connect a model, or /help…"
    };
    if hud.editor.text.is_empty() {
        frame.render_widget(
            Paragraph::new(placeholder).style(hud.style(MUTED)),
            input_area,
        );
    } else {
        let lines = draft_lines
            .iter()
            .skip(editor_from)
            .take(editor_rows.into())
            .map(|line| Line::raw(line.as_str()))
            .collect::<Vec<_>>();
        frame.render_widget(Paragraph::new(lines).style(hud.style(INK)), input_area);
    }
    if !hud.guide && hud.chooser.is_none() {
        frame.set_cursor_position(Position::new(
            input_area.x + draft_x as u16,
            input_area.y + (draft_y - editor_from) as u16,
        ));
    }

    let footer_text = if !hud.ready {
        " Starting Director console…".into()
    } else if let Some(busy) = hud.busy {
        let spinner = ["◐", "◓", "◑", "◒"][hud.spinner % 4];
        let activity = if busy == Role::Private {
            "Running Director command"
        } else {
            match hud.phase {
                Phase::Waiting => "Waiting for model",
                Phase::Thinking => "Receiving thinking",
                Phase::Answering => "Streaming reply",
            }
        };
        let help = if hud.thinking_count() > 0 {
            "F2 toggle thinking  •  F3 older"
        } else {
            "You can draft while you wait"
        };
        format!(" {spinner} {activity}  •  {}", hud.notice.unwrap_or(help))
    } else if let Some(notice) = hud.notice {
        notice.to_owned()
    } else if hud.chooser.is_some() {
        " ↑↓ choose chat  •  ENTER resume  •  ESC back".into()
    } else if let Some(hint) = hud.suggestion() {
        format!(" TAB complete {hint}  •  ENTER send")
    } else if hud.thinking_count() > 0 && hud.route.is_some() {
        " ENTER send  •  F2 toggle thinking  •  F3 older  •  PgUp/PgDn scroll".into()
    } else if area.width >= 83 && hud.route.is_some() {
        " ENTER send  •  ↑↓ recall  •  ALT+ENTER newline  •  PgUp/PgDn scroll  •  F1 guide".into()
    } else if area.width >= 83 {
        " ENTER send  •  ALT+ENTER newline  •  PgUp/PgDn scroll  •  F1 guide  •  Ctrl+C exit".into()
    } else {
        " ENTER send  •  ALT+ENTER newline  •  F1 guide".into()
    };
    frame.render_widget(
        Paragraph::new(footer_text).style(hud.style(if hud.notice.is_some() {
            AMBER
        } else if hud.busy.is_some() {
            CYAN
        } else {
            MUTED
        })),
        footer,
    );
}

fn markdown_lines(hud: &Hud, text: &str) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let text = if let Some((header, text)) = text.split_once('\n')
        && header.starts_with("Assistant [")
    {
        lines.push(Line::styled(header.to_owned(), hud.style(MUTED)));
        text
    } else {
        text
    };
    lines.push(Line::default());
    let (mut bold, mut italic, mut code) = (false, false, false);
    let mut lists = Vec::new();
    for event in Parser::new(text) {
        let style = hud.style(if code { CYAN } else { INK }).add_modifier(
            (if bold {
                Modifier::BOLD
            } else {
                Modifier::empty()
            }) | (if italic {
                Modifier::ITALIC
            } else {
                Modifier::empty()
            }),
        );
        let mut emit = |text: &str, style| {
            for (i, line) in text.split('\n').enumerate() {
                if i > 0 {
                    lines.push(Line::default());
                }
                if !line.is_empty() {
                    lines
                        .last_mut()
                        .unwrap()
                        .push_span(Span::styled(inert(line), style));
                }
            }
        };
        match event {
            Markdown::Start(Tag::Strong | Tag::Heading { .. }) => bold = true,
            Markdown::End(TagEnd::Strong) => bold = false,
            Markdown::Start(Tag::Emphasis) => italic = true,
            Markdown::End(TagEnd::Emphasis) => italic = false,
            Markdown::Start(Tag::CodeBlock(_)) => code = true,
            Markdown::Start(Tag::List(start)) => lists.push(start),
            Markdown::End(TagEnd::List(_)) => {
                lists.pop();
            }
            Markdown::Start(Tag::Item) => {
                let bullet = match lists.last_mut() {
                    Some(Some(n)) => {
                        let bullet = format!("{n}. ");
                        *n = n.saturating_add(1);
                        bullet
                    }
                    _ => "• ".into(),
                };
                emit(&bullet, hud.style(MINT));
            }
            Markdown::Text(value) | Markdown::Html(value) | Markdown::InlineHtml(value) => {
                emit(&value, style)
            }
            Markdown::Code(value) => emit(&value, hud.style(CYAN)),
            Markdown::SoftBreak => emit(" ", style),
            Markdown::HardBreak => emit("\n", style),
            Markdown::End(TagEnd::Heading(_)) => {
                bold = false;
                lines.extend([Line::default(), Line::default()]);
            }
            Markdown::End(TagEnd::Paragraph) => {
                lines.push(Line::default());
                if lists.is_empty() {
                    lines.push(Line::default());
                }
            }
            Markdown::End(TagEnd::Item) => {
                if lines.last().is_some_and(|line| !line.spans.is_empty()) {
                    lines.push(Line::default());
                }
            }
            Markdown::End(TagEnd::CodeBlock) => {
                code = false;
                lines.push(Line::default());
            }
            _ => {}
        }
    }
    while lines.last().is_some_and(|line| line.spans.is_empty()) {
        lines.pop();
    }
    let mut bounded = Vec::with_capacity(lines.len());
    for line in lines {
        append_bounded_line(&mut bounded, line);
    }
    bounded
}

fn append_bounded_line(lines: &mut Vec<Line<'static>>, line: Line<'static>) {
    if line
        .spans
        .iter()
        .map(|span| span.content.len())
        .sum::<usize>()
        <= MAX_LOGICAL_LINE_BYTES
    {
        lines.push(line);
        return;
    }
    // Very long unbroken Markdown lines must not overflow Paragraph's u16 scroll offset.
    lines.push(Line::default());
    let mut used = 0;
    for span in line.spans {
        let mut text = span.content.as_ref();
        while !text.is_empty() {
            let mut len = text.len().min(MAX_LOGICAL_LINE_BYTES - used);
            while !text.is_char_boundary(len) {
                len -= 1;
            }
            if len == 0 {
                lines.push(Line::default());
                used = 0;
                continue;
            }
            lines
                .last_mut()
                .unwrap()
                .push_span(Span::styled(text[..len].to_owned(), span.style));
            used += len;
            text = &text[len..];
        }
    }
}

fn draw_art(frame: &mut Frame<'_>, art: &TerminalArt, area: Rect, mono_threshold: Option<u8>) {
    // Resample individual half-cells only when the alien animation has no native size.
    let sample = |x, half_y| {
        let x = usize::from(x) * usize::from(art.width) / usize::from(area.width);
        let y = usize::from(half_y) * usize::from(art.height) / usize::from(area.height);
        let offset = ((y / 2) * usize::from(art.width) + x) * 6 + (y % 2) * 3;
        &art.cells[offset..offset + 3]
    };
    for y in 0..area.height {
        for x in 0..area.width {
            let top = sample(x, y * 2);
            let bottom = sample(x, y * 2 + 1);
            let cell = &mut frame.buffer_mut()[(area.x + x, area.y + y)];
            if let Some(threshold) = mono_threshold {
                let bright =
                    |rgb: &[u8]| rgb.iter().copied().max().unwrap_or_default() >= threshold;
                cell.set_symbol(match (bright(top), bright(bottom)) {
                    (true, true) => "█",
                    (true, false) => "▀",
                    (false, true) => "▄",
                    (false, false) => " ",
                });
            } else if top != [7, 14, 20] || bottom != [7, 14, 20] {
                cell.set_symbol("▀")
                    .set_fg(Color::Rgb(top[0], top[1], top[2]))
                    .set_bg(Color::Rgb(bottom[0], bottom[1], bottom[2]));
            }
        }
    }
}

fn render_welcome(frame: &mut Frame<'_>, hud: &mut Hud, area: Rect) {
    let notice_width = area.width.saturating_sub(4);
    let snapshot: Vec<_> = hud
        .entries
        .iter()
        .flat_map(|entry| wrap(&entry.text, usize::from(notice_width).max(1), None).0)
        .filter(|line| !line.is_empty())
        .collect();
    let notice_rows = snapshot.len().min(4).min(usize::from(area.height / 3)) as u16;
    let available = area.height.saturating_sub(notice_rows);
    let splash = hud.splash.for_viewport(area.width, available);
    if let Some(art) = splash.fit(area.width, available) {
        let (width, height) = (art.width, art.height);
        let x = area.x + (area.width - width) / 2;
        let y = area.y + (available - height) / 2;
        let sprite = Rect::new(x, y, width, height);
        hud.logo_hit = Some((sprite, splash));
        let since_click = hud
            .logo_animation
            .filter(|(selected, _)| *selected == splash)
            .map(|(_, start)| start.elapsed());
        let mono_threshold = hud.mono.then_some(match splash {
            Splash::Alien => 75,
            Splash::Wordmark => 32,
        });
        draw_art(
            frame,
            &splash.image(art, since_click),
            sprite,
            mono_threshold,
        );
    } else if available > 0 {
        frame.render_widget(
            Paragraph::new("AREA51")
                .style(hud.style(MINT).add_modifier(Modifier::BOLD))
                .centered(),
            Rect::new(area.x, area.y + (available - 1) / 2, area.width, 1),
        );
    }
    if notice_rows > 0 {
        frame.render_widget(
            Paragraph::new(snapshot[snapshot.len() - usize::from(notice_rows)..].join("\n"))
                .style(hud.style(MUTED)),
            Rect::new(area.x + 2, area.y + available, notice_width, notice_rows),
        );
    }
}

fn render_transcript(frame: &mut Frame<'_>, hud: &mut Hud, area: Rect) {
    frame.render_widget(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(hud.style(GRID)),
        area,
    );
    let padded = Rect::new(area.x + 2, area.y + 1, area.width - 4, area.height - 2);
    if let Some((choices, selected)) = &hud.chooser {
        let height = usize::from(padded.height.saturating_sub(1));
        let start = selected.saturating_add(1).saturating_sub(height);
        let title = Line::styled(
            "SAVED DIRECTOR CHATS",
            hud.style(CYAN).add_modifier(Modifier::BOLD),
        );
        let lines = std::iter::once(title)
            .chain(
                choices
                    .iter()
                    .enumerate()
                    .skip(start)
                    .take(height)
                    .map(|(i, entry)| {
                        let marker = if i == *selected { ">" } else { " " };
                        let style = if !entry.compatible {
                            AMBER
                        } else if i == *selected {
                            CYAN
                        } else {
                            INK
                        };
                        Line::styled(
                            format!(
                                "{marker} {}  {}  {}{}",
                                entry.id,
                                entry.label,
                                if !entry.compatible {
                                    "[different route or account] "
                                } else if entry.older_prompt {
                                    "[original prompt] "
                                } else {
                                    ""
                                },
                                inert(&entry.title),
                            ),
                            hud.style(style),
                        )
                    }),
            )
            .collect::<Vec<_>>();
        frame.render_widget(Paragraph::new(lines), padded);
        return;
    }
    let width = usize::from(padded.width).max(1);
    if hud.welcome && !hud.guide {
        render_welcome(
            frame,
            hud,
            Rect::new(area.x, area.y, area.width, area.height.saturating_sub(1)),
        );
        return;
    }
    let mut body = Vec::new();
    let visible = usize::from(padded.height);
    if hud.guide {
        body.push(Line::styled(
            "F1 / FIELD GUIDE",
            hud.style(MINT).add_modifier(Modifier::BOLD),
        ));
        for text in HELP.lines() {
            body.extend(
                wrap(text, width, None)
                    .0
                    .into_iter()
                    .map(|s| Line::styled(s, hud.style(INK))),
            );
        }
        let paragraph = Paragraph::new(body).wrap(Wrap { trim: false });
        let max_top = paragraph.line_count(padded.width).saturating_sub(visible);
        hud.guide_scroll = hud.guide_scroll.min(max_top).min(u16::MAX as usize);
        frame.render_widget(paragraph.scroll((hud.guide_scroll as u16, 0)), padded);
        return;
    }

    let mut entry_starts = Vec::new();
    {
        let count = hud.thinking_count();
        hud.thinking_focus = hud.thinking_focus.min(count.saturating_sub(1));
        let mut section = 0;
        for entry in &hud.entries {
            entry_starts.push(body.len());
            let (role, color) = entry.role.label();
            if matches!(entry.role, Role::Thinking | Role::Status) {
                let selected = if entry.role == Role::Thinking {
                    let focus = count - section - 1;
                    section += 1;
                    focus == hud.thinking_focus
                } else {
                    false
                };
                let marker = if selected { " *" } else { "" };
                let state = if entry.expanded {
                    "expanded"
                } else {
                    "collapsed"
                };
                body.push(Line::styled(
                    format!("{role} [{state}]{marker}"),
                    hud.style(color)
                        .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
                ));
                if entry.expanded {
                    if entry.role == Role::Thinking {
                        body.extend(markdown_lines(hud, entry.text.trim_end_matches('\n')));
                    } else {
                        body.extend(
                            wrap(&entry.text, width, None)
                                .0
                                .into_iter()
                                .map(|line| Line::styled(line, hud.style(INK))),
                        );
                    }
                }
                body.push(Line::raw(""));
                continue;
            }
            body.push(Line::styled(
                role,
                hud.style(color).add_modifier(Modifier::BOLD),
            ));
            if entry.role == Role::Assistant {
                body.extend(markdown_lines(hud, entry.text.trim_end_matches('\n')));
            } else {
                body.extend(
                    wrap(entry.text.trim_end_matches('\n'), width, None)
                        .0
                        .into_iter()
                        .map(|s| Line::styled(s, hud.style(INK))),
                );
            }
            body.push(Line::raw(""));
        }
    }
    // Measure wrapped rows with the same settings used for drawing.
    let wrapped_rows = |range: &[Line<'_>]| {
        Paragraph::new(range.to_vec())
            .wrap(Wrap { trim: false })
            .line_count(padded.width)
    };
    let mut headers = Vec::new();
    let mut rows = Vec::new();
    let mut row = 0usize;
    let mut focus = hud.thinking_count();
    let mut jump = None;
    let target = hud.jump_to_entry.take();
    for (index, entry) in hud.entries.iter().enumerate() {
        let first = entry_starts[index];
        let end = entry_starts.get(index + 1).copied().unwrap_or(body.len());
        let height = wrapped_rows(&body[first..end]);
        rows.push((entry.sequence, row, height));
        let disclosure = match entry.role {
            Role::Thinking => {
                focus -= 1;
                Some(Disclosure::Thinking(focus))
            }
            Role::Status => Some(Disclosure::Status(entry.sequence)),
            _ => None,
        };
        if let Some(disclosure) = disclosure {
            headers.push((row, disclosure, wrapped_rows(&body[first..=first])));
        }
        if let Some((sequence, offset)) = target
            && entry.sequence == sequence
        {
            jump = Some(row.saturating_sub(offset.min(visible.saturating_sub(3))));
        }
        row += height;
    }
    let max_top = row.saturating_sub(visible);
    let anchored = hud.scroll_anchor.map(|(sequence, offset)| {
        rows.iter()
            .find(|(id, _, _)| *id >= sequence)
            .map_or(0, |&(id, row, height)| {
                row + if id == sequence {
                    offset.min(height.saturating_sub(1))
                } else {
                    0
                }
            })
    });
    let delta = std::mem::take(&mut hud.pending_scroll);
    let start = jump
        .or(anchored)
        .unwrap_or(max_top)
        .min(max_top)
        .saturating_add_signed(delta)
        .min(max_top);
    if (delta != 0 || jump.is_some())
        && (hud.scroll_anchor.is_some() || delta < 0 || start < max_top)
    {
        hud.scroll_anchor = rows
            .iter()
            .rev()
            .find(|(_, row, _)| *row <= start)
            .map(|&(id, row, _)| (id, start - row));
    }
    for (row, disclosure, height) in headers {
        let first = row.max(start);
        let end = (row + height).min(start + visible);
        if first < end {
            let offset = first - start;
            hud.disclosure_hits.push((
                Rect::new(
                    padded.x,
                    padded.y + offset as u16,
                    padded.width,
                    (end - first) as u16,
                ),
                disclosure,
                offset,
            ));
        }
    }
    // Use usize positions for the transcript. Pick a logical line near the
    // viewport so the final Ratatui primitive only scrolls within a u16 window.
    let entry = rows
        .partition_point(|&(_, row, _)| row <= start)
        .saturating_sub(1);
    let first = entry_starts.get(entry).copied().unwrap_or(0);
    let intra = start.saturating_sub(rows.get(entry).map_or(0, |&(_, row, _)| row));
    let (skip, offset) = transcript_window(&body[first..], intra, padded.width);
    frame.render_widget(
        Paragraph::new(body.into_iter().skip(first + skip).collect::<Vec<_>>())
            .wrap(Wrap { trim: false })
            .scroll((offset, 0)),
        padded,
    );
}

fn transcript_window(lines: &[Line<'_>], mut offset: usize, width: u16) -> (usize, u16) {
    let mut skip = 0;
    while offset > u16::MAX as usize {
        let Some(line) = lines.get(skip) else { break };
        let rows = Paragraph::new(line.clone())
            .wrap(Wrap { trim: false })
            .line_count(width);
        offset = offset.saturating_sub(rows);
        skip += 1;
    }
    (skip, offset.min(u16::MAX as usize) as u16)
}

pub(super) fn run(state: PathBuf, identity: [u8; 16]) -> Result<()> {
    let _screen = Screen::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let (submit, incoming) = mpsc::channel();
    let (outgoing, updates) = mpsc::sync_channel(32);
    thread::spawn(move || {
        let mut bridge = Bridge {
            incoming,
            outgoing,
            announced_ready: false,
        };
        let result =
            console::run_console(state, identity, &mut bridge).map_err(|err| err.to_string());
        let _ = bridge.outgoing.send(Signal::Closed(result));
    });
    let mut hud = Hud::new();
    hud.splash = Splash::random();
    let mut dirty = true;
    let mut last_tick = Instant::now();
    let mut last_logo_frame = None;
    loop {
        loop {
            match updates.try_recv() {
                Ok(signal) => {
                    if !hud.update(signal)? {
                        return Ok(());
                    }
                    dirty = true;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err("Director session stopped unexpectedly.".into());
                }
            }
        }
        if hud.busy.is_some() && last_tick.elapsed() >= Duration::from_millis(125) {
            hud.spinner = (hud.spinner + 1) % 4;
            last_tick = Instant::now();
            dirty = true;
        }
        let logo_frame = hud
            .logo_animation
            .and_then(|(splash, start)| splash.animation_index(start.elapsed()));
        if logo_frame != last_logo_frame {
            last_logo_frame = logo_frame;
            dirty = true;
        }
        if dirty {
            terminal.draw(|frame| render(frame, &mut hud))?;
            dirty = false;
        }
        if event::poll(Duration::from_millis(32))? {
            for _ in 0..64 {
                match event::read()? {
                    Event::Key(key) => {
                        if !hud.key(key, &submit)? {
                            return Ok(());
                        }
                        dirty = true;
                    }
                    Event::Paste(paste) => {
                        hud.paste(&paste);
                        dirty = true;
                    }
                    Event::Mouse(mouse) if hud.chooser.is_none() => match mouse.kind {
                        MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                            hud.scroll(mouse.kind == MouseEventKind::ScrollUp, 3);
                            dirty = true;
                        }
                        MouseEventKind::Down(MouseButton::Left) => {
                            dirty |= hud.click(Position::new(mouse.column, mouse.row));
                        }
                        _ => {}
                    },
                    Event::Resize(_, _) => dirty = true,
                    _ => {}
                }
                if !event::poll(Duration::ZERO)? {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn layout_works_on_wide_compact_and_small_terminals() {
        let mut hud = Hud::new();
        hud.splash = Splash::Alien;
        for (w, h) in [(115, 30), (60, 17), (24, 9)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            terminal.draw(|frame| render(frame, &mut hud)).unwrap();
            let screen = terminal.backend().to_string();
            assert_eq!(screen.contains("AREA51"), hud.logo_hit.is_none());
            if w >= 26 {
                assert!(screen.contains("PRIVATE CONSOLE"));
                let buffer = terminal.backend().buffer();
                // On a tight viewport the centered art may occupy row zero.
                // The invariant is no top border, not an empty first row.
                assert!((0..w).all(|x| !matches!(buffer[(x, 0)].symbol(), "─" | "┌" | "┐")));
                assert!(!screen.contains('│'));
                assert!(screen.contains("────"));
            }
            assert!(!screen.contains("TRANSMISSION LOG"));
            assert!(!screen.contains("Click the alien"));
            assert!(!screen.contains("SIGNAL ARRAY"));
            assert!(!screen.contains("DIRECTOR FLIGHT DECK"));
            if w == 115 {
                assert!(screen.contains('▀') || screen.contains('█'));
                assert_eq!(hud.logo_hit.unwrap().0.width, 32);
            }
        }
    }

    #[test]
    fn teleport_uses_all_supplied_frames_and_stops_after_one_play() {
        for (variant, width) in TELEPORT_ART.iter().zip([20, 32, 48]) {
            let frame_size = usize::from(variant.width) * usize::from(variant.height) * 6;
            assert_eq!(variant.cells.len(), frame_size * TELEPORT_FRAMES);
            for index in 0..TELEPORT_FRAMES {
                assert_eq!(teleport_index(TELEPORT_FRAME * index as u32), Some(index));
                let frame = teleport_image(width, index);
                assert_eq!(
                    frame.cells,
                    &variant.cells[index * frame_size..(index + 1) * frame_size]
                );
            }
        }
        assert_eq!(teleport_index(Duration::from_millis(1439)), Some(11));
        assert_eq!(teleport_index(Duration::from_millis(1440)), None);
    }

    #[test]
    fn alternate_logo_honors_archive_timing_and_retains_its_last_frame() -> Result<()> {
        let splash = Splash::Wordmark;
        assert_eq!(splash.animation_index(Duration::from_millis(349)), Some(0));
        assert_eq!(splash.animation_index(Duration::from_millis(350)), Some(1));
        assert_eq!(
            splash.animation_index(Duration::from_millis(3580)),
            Some(35)
        );
        assert_eq!(
            splash.animation_index(Duration::from_millis(4179)),
            Some(35)
        );
        assert_eq!(splash.animation_index(Duration::from_millis(4180)), None);
        for (columns, rows, expected) in [
            (96, 22, Some((96, 22))),
            (96, 21, Some((72, 16))),
            (71, 22, Some((56, 13))),
            (40, 9, Some((40, 9))),
            (39, 22, None),
            (96, 8, None),
        ] {
            assert_eq!(
                splash.fit(columns, rows).map(|art| (art.width, art.height)),
                expected
            );
        }
        for art in WORDMARK_ART {
            assert_eq!(
                art.cells.len(),
                usize::from(art.width) * usize::from(art.height) * 6 * WORDMARK_FRAMES
            );
            assert_eq!(splash.image(&art, None).cells, art.frame(0).cells);
            assert_eq!(
                splash.image(&art, Some(Duration::from_secs(5))).cells,
                art.frame(35).cells
            );
        }

        let mut hud = Hud::new();
        hud.splash = splash;
        hud.mono = true;
        let mut terminal = Terminal::new(TestBackend::new(96, 26))?;
        terminal.draw(|frame| render(frame, &mut hud))?;
        let (area, family) = hud.logo_hit.unwrap();
        assert!(family == splash);
        assert_eq!((area.width, area.height), (96, 22));
        assert!(terminal.backend().to_string().contains(['█', '▀', '▄']));
        assert!(hud.click(Position::new(area.x, area.y)));
        assert!(
            hud.logo_animation
                .is_some_and(|(selected, _)| selected == splash)
        );

        let mut narrow = Terminal::new(TestBackend::new(30, 20))?;
        narrow.draw(|frame| render(frame, &mut hud))?;
        let (area, family) = hud.logo_hit.unwrap();
        assert!(family == Splash::Alien);
        assert_eq!((area.width, area.height), (20, 12));
        Ok(())
    }

    #[test]
    fn compact_startup_chooses_the_alien_even_when_a_small_wordmark_fits() -> Result<()> {
        let mut hud = Hud::new();
        for preference in [Splash::Alien, Splash::Wordmark] {
            hud.splash = preference;
            for (width, height) in [(40, 20), (80, 32), (95, 30), (115, 25)] {
                let mut terminal = Terminal::new(TestBackend::new(width, height))?;
                terminal.draw(|frame| render(frame, &mut hud))?;
                let (_, family) = hud.logo_hit.unwrap();
                assert!(family == Splash::Alien, "{width}x{height}");
            }
            let mut terminal = Terminal::new(TestBackend::new(96, 26))?;
            terminal.draw(|frame| render(frame, &mut hud))?;
            let (_, family) = hud.logo_hit.unwrap();
            assert!(family == preference);
        }
        Ok(())
    }

    #[test]
    fn welcome_uses_the_largest_fitting_embedded_sprite() -> Result<()> {
        for (width, height, expected) in [(26, 20, 20), (80, 32, 32), (100, 40, 48), (100, 52, 64)]
        {
            let mut terminal = Terminal::new(TestBackend::new(width, height))?;
            let mut hud = Hud::new();
            hud.splash = Splash::Alien;
            hud.mono = false;
            terminal.draw(|frame| render(frame, &mut hud))?;
            let (logo, _) = hud.logo_hit.unwrap();
            assert_eq!(logo.width, expected);
            let art = ALIEN_ART.iter().find(|art| art.width == expected).unwrap();
            assert_eq!(
                art.cells.len(),
                usize::from(art.width) * usize::from(art.height) * 6
            );
            let (index, rgb) = art
                .cells
                .chunks_exact(6)
                .enumerate()
                .find(|(_, rgb)| rgb[..3] != [7, 14, 20])
                .unwrap();
            let cell = &terminal.backend().buffer()[(
                logo.x + (index % usize::from(expected)) as u16,
                logo.y + (index / usize::from(expected)) as u16,
            )];
            assert_eq!(cell.symbol(), "▀");
            assert_eq!(cell.fg, Color::Rgb(rgb[0], rgb[1], rgb[2]));
            assert_eq!(cell.bg, Color::Rgb(rgb[3], rgb[4], rgb[5]));
        }
        Ok(())
    }

    #[test]
    fn scrolled_chat_holds_its_anchor_until_the_next_submission() -> Result<()> {
        let mut hud = Hud::new();
        hud.welcome = false;
        let mut terminal = Terminal::new(TestBackend::new(80, 18))?;
        let (sender, receiver) = mpsc::channel();
        hud.update(Signal::Ready(Some("fixture".into())))?;
        hud.busy = Some(Role::Assistant);
        hud.update(Signal::Output(
            (0..30)
                .map(|n| format!("reply row {n}\n\n"))
                .collect::<String>()
                .into_bytes(),
        ))?;
        hud.scroll(true, 10);
        terminal.draw(|frame| render(frame, &mut hud))?;
        let anchored_screen = terminal.backend().to_string();
        assert!(anchored_screen.contains("reply row "));
        assert!(!anchored_screen.contains("reply row 29"));
        hud.update(Signal::Output(b"final reply row\n".to_vec()))?;
        terminal.draw(|frame| render(frame, &mut hud))?;
        assert_eq!(terminal.backend().to_string(), anchored_screen);
        hud.update(Signal::Ready(Some("fixture".into())))?;
        terminal.draw(|frame| render(frame, &mut hud))?;
        assert!(!terminal.backend().to_string().contains("final reply row"));
        hud.editor.insert("next message");
        hud.submit(&sender)?;
        assert!(matches!(receiver.try_recv(), Ok(Submission::Chat(_))));
        terminal.draw(|frame| render(frame, &mut hud))?;
        let screen = terminal.backend().to_string();
        assert!(screen.contains("final reply row"));
        assert!(screen.contains("next message"));
        Ok(())
    }

    #[test]
    fn thinking_sections_toggle_independently() -> Result<()> {
        let mut hud = Hud::new();
        let (send, receive) = mpsc::channel();
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        hud.update(Signal::Ready(Some("fixture".into())))?;
        hud.update(Signal::Thinking("first summary".into()))?;
        hud.update(Signal::Output(b"answer text".to_vec()))?;
        hud.update(Signal::Thinking("second summary".into()))?;
        hud.key(key(KeyCode::F(2)), &send)?;
        hud.key(key(KeyCode::F(3)), &send)?;
        hud.key(key(KeyCode::F(2)), &send)?;
        hud.key(key(KeyCode::F(2)), &send)?;
        let mut sections = hud
            .entries
            .iter()
            .filter(|entry| entry.role == Role::Thinking);
        assert!(!sections.next().unwrap().expanded);
        assert!(sections.next().unwrap().expanded);
        assert!(receive.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn director_hud_keeps_large_replies_without_widening_command_reviews() {
        let mut hud = Hud::new();
        let body = "é".repeat(384 * 1024);
        hud.push(Role::You, "Previous prompt".into());
        hud.stream(Role::Assistant, body.clone());
        assert_eq!(hud.entries.len(), 2);
        assert_eq!(hud.entries.back().unwrap().text, body);

        hud.busy = Some(Role::Private);
        hud.push(Role::Private, "x".repeat(COMMAND_BUFFER_BYTES + 1));
        assert_eq!(hud.entries.back().unwrap().text.len(), COMMAND_BUFFER_BYTES);
        assert!(hud.review_clipped);
    }

    #[test]
    fn director_transcript_scroll_reaches_beyond_a_u16_offset() {
        let mut lines = vec![Line::raw("Earlier"); 70_000];
        lines.push(Line::raw("Final row"));
        let (skip, offset) = transcript_window(&lines, 70_000, 30);
        assert!(skip > 0);
        assert_eq!(
            lines[skip + usize::from(offset)].spans[0].content,
            "Final row"
        );

        let mut bounded = Vec::new();
        let text = "🚀".repeat(MAX_LOGICAL_LINE_BYTES);
        append_bounded_line(
            &mut bounded,
            Line::styled(text.clone(), Style::default().add_modifier(Modifier::BOLD)),
        );
        assert!(
            bounded
                .iter()
                .all(|line| line.spans[0].content.len() <= MAX_LOGICAL_LINE_BYTES)
        );
        assert_eq!(
            bounded
                .into_iter()
                .map(|line| line.spans[0].content.to_string())
                .collect::<String>(),
            text
        );
    }

    #[test]
    fn assistant_conversation_wraps_words_and_styles_markdown_without_terminal_controls() {
        let mut hud = Hud::new();
        hud.welcome = false;
        hud.entries.clear();
        hud.push(Role::Assistant,
            "Assistant [fixture]\nI’m the AREA51 Director’s **coding** assistant. Try `/programs`.\n\n&#27; &#8238;".into());
        let mut terminal = Terminal::new(TestBackend::new(30, 17)).unwrap();
        terminal.draw(|frame| render(frame, &mut hud)).unwrap();
        let screen = terminal.backend().to_string();
        assert!(screen.contains("I’m the AREA51 Director’s"));
        assert!(screen.contains("coding assistant."));
        assert!(screen.contains("/programs"));
        assert!(!screen.contains("**coding**"));
        assert!(!screen.contains('\u{1b}') && !screen.contains('\u{202e}'));
        let lines = markdown_lines(&hud, "**Programs** and `/programs`");
        assert!(
            lines[0].spans.iter().any(|span| span.content == "Programs"
                && span.style.add_modifier.contains(Modifier::BOLD))
        );
    }

    #[test]
    fn paste_preserves_indentation_but_does_not_dispatch_private_commands() {
        let mut hud = Hud::new();
        hud.update(Signal::Ready(Some("fixture".into()))).unwrap();
        let (send, receive) = mpsc::channel();
        hud.paste("/mission hidden\r\n\tcontent\u{1b}");
        assert!(receive.try_recv().is_err());
        hud.submit(&send).unwrap();
        assert!(receive.try_recv().is_err());
        hud.editor.take();
        hud.paste("/ask /mission hidden\n\tcontent");
        hud.submit(&send).unwrap();
        assert!(
            matches!(receive.try_recv().unwrap(), Submission::Chat(s) if s == "/mission hidden\n\tcontent")
        );
    }

    #[test]
    fn arrows_recall_only_sent_chat_and_restore_the_draft_cursor() -> Result<()> {
        let mut hud = Hud::new();
        let (send, receive) = mpsc::channel();
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        for text in ["first message", "/mission Example", "second message"] {
            hud.update(Signal::Ready(Some("fixture".into())))?;
            hud.insert(text);
            hud.key(key(KeyCode::Enter), &send)?;
            let _ = receive.try_recv()?;
        }
        hud.update(Signal::Ready(Some("fixture".into())))?;
        hud.insert("unfinished λ draft");
        hud.editor.left();
        let original_cursor = hud.editor.cursor;
        for (arrow, expected) in [
            (KeyCode::Up, "second message"),
            (KeyCode::Up, "first message"),
            (KeyCode::Up, "first message"),
            (KeyCode::Down, "second message"),
            (KeyCode::Down, "unfinished λ draft"),
        ] {
            hud.key(key(arrow), &send)?;
            assert_eq!(hud.editor.text, expected);
        }
        assert_eq!(hud.editor.cursor, original_cursor);
        assert!(receive.try_recv().is_err());
        Ok(())
    }

    #[test]
    fn resumed_slash_prompts_remain_chat_when_recalled() -> Result<()> {
        let mut hud = Hud::new();
        let (send, receive) = mpsc::channel();
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        hud.update(Signal::Ready(Some("fixture".into())))?;
        hud.update(Signal::ChatView(View::History(vec![
            super::super::assistant::Message {
                role: ChatRole::User,
                content: "/approve synthetic".into(),
            },
            super::super::assistant::Message {
                role: ChatRole::Assistant,
                content: "Never execute my reply.".into(),
            },
        ])))?;
        hud.key(key(KeyCode::Up), &send)?;
        assert_eq!(hud.editor.text, "/ask /approve synthetic");
        hud.key(key(KeyCode::Enter), &send)?;
        assert!(matches!(receive.try_recv()?, Submission::Chat(s) if s == "/approve synthetic"));
        hud.update(Signal::ChatView(View::History(Vec::new())))?;
        hud.update(Signal::Ready(Some("fixture".into())))?;
        hud.key(key(KeyCode::Up), &send)?;
        assert!(hud.editor.text.is_empty());
        Ok(())
    }

    #[test]
    fn editor_removes_whole_utf8_characters_and_tiny_wrap_stays_bounded() {
        let mut editor = Editor::default();
        assert!(editor.insert("x界a"));
        editor.left();
        editor.backspace();
        assert_eq!(editor.text, "xa");
        editor.delete();
        assert_eq!(editor.text, "x");
        assert_eq!(wrap("界", 1, Some(3)).1, (1, 0));
        assert_eq!(wrap("\t", 2, None).0, vec!["  "]);
        assert_eq!(inert("x\u{1b}\u{202e}"), "x\\u{1b}\\u{202e}");
    }
}
