//! Short-lived browser review and approval of synthetic Director state.

mod artifact;
mod assembly;
mod checkpoint;
mod probe;
mod resources;
pub use probe::synthetic_probe;

use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    io::{self, IsTerminal, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use pulldown_cmark::{CodeBlockKind, CowStr, Event, Parser, Tag, TagEnd, html};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    Result, director, director_assembly, director_assignment,
    ledger::{
        Ledger, OPERATIONS_PAGE_ROWS,
        clearance::{self, ClearancePreview},
    },
    signin,
};

const SESSION_TIME: Duration = Duration::from_secs(600);
const REQUEST_TIME: Duration = Duration::from_secs(2);
const INDEX_SIZE: usize = 50;
const MAX_OPERATIONS_PAGE_BYTES: usize = 512 * 1024;
const CONFIRMATION_FIELD: &[u8] = b"confirmation=";
const CONFIRMATION_BODY_BYTES: usize = CONFIRMATION_FIELD.len() + 64;

pub fn browse(state: &Path, fixture: Option<&Path>) -> Result<()> {
    browse_session(state, fixture, None)
}

pub(crate) fn browse_clearance(state: &Path, draft: &Path) -> Result<()> {
    browse_session(state, None, Some(StagedReview::Clearance(draft)))
}

pub(crate) fn browse_assembly(state: &Path, executions: &[OsString]) -> Result<()> {
    let selection = director_assembly::Selection::parse(executions)?;
    browse_session(state, None, Some(StagedReview::Assembly(selection)))
}

pub(crate) fn browse_account_status(state: &Path, directory: &Path, profile: &str) -> Result<()> {
    browse_session(
        state,
        None,
        Some(StagedReview::AccountStatus { directory, profile }),
    )
}

pub(crate) fn browse_program_resources(state: &Path, program: &OsStr) -> Result<()> {
    let program = director::organization_name(program)?;
    browse_session(state, None, Some(StagedReview::ProgramResources(program)))
}

enum StagedReview<'a> {
    ProgramResources(&'a str),
    AccountStatus {
        directory: &'a Path,
        profile: &'a str,
    },
    Clearance(&'a Path),
    Assembly(director_assembly::Selection),
}

fn browse_session(
    state: &Path,
    fixture: Option<&Path>,
    review: Option<StagedReview<'_>>,
) -> Result<()> {
    if !io::stdout().is_terminal() {
        return Err("open the Archive from a terminal to receive the one-time link".into());
    }
    let (state, identity) =
        director::with_verified_state(state, false, |path, id| Ok((path.to_path_buf(), id)))?;
    let fixture = fixture.map(Ledger::open_read_only).transpose()?;
    let mut browser = Browser::new(SESSION_TIME)?;
    match review {
        Some(StagedReview::ProgramResources(program)) => {
            browser.stage_program_resources(&state, identity, program)?;
        }
        Some(StagedReview::AccountStatus { directory, profile }) => {
            browser.account_status = Some(signin::director_status(directory, profile)?);
        }
        Some(StagedReview::Clearance(draft)) => {
            let draft = std::path::absolute(draft)?;
            clearance::preview_for_director(&state, &draft, identity)?;
            browser.clearance_draft = Some(draft);
        }
        Some(StagedReview::Assembly(selection)) => {
            director_assembly::preview_for_director(&state, &selection, identity)?;
            browser.assembly_selection = Some(selection);
        }
        None => {}
    }
    {
        let mut output = io::stdout().lock();
        let view = if browser.resource_program.is_some() {
            "Program resources"
        } else if browser.account_status.is_some() {
            "Account status"
        } else {
            "Archive"
        };
        writeln!(
            output,
            "AREA51 synthetic {view}. Open this one-time link in a local browser.\n{}\nSession expires in 10 minutes. Press Ctrl+C to close.",
            browser.link().as_str()
        )?;
        output.flush()?;
    }
    let source = match &fixture {
        Some(ledger) => ArchiveSource::Fixture(ledger),
        None => ArchiveSource::Managed {
            state: &state,
            identity,
        },
    };
    browser.serve(source)
}

enum ArchiveSource<'a> {
    Managed { state: &'a Path, identity: [u8; 16] },
    Fixture(&'a Ledger),
}

struct Browser {
    listener: TcpListener,
    host: String,
    origin: String,
    deadline: Instant,
    entry: Option<Zeroizing<String>>,
    secret: Zeroizing<String>,
    path: String,
    pending: Option<Confirmation>,
    resource_program: Option<String>,
    account_status: Option<String>,
    clearance_draft: Option<PathBuf>,
    assembly_selection: Option<director_assembly::Selection>,
}

struct Confirmation {
    code: Zeroizing<String>,
    review: Review,
}

enum Review {
    Proposal { id: i64, rendered: String },
    Clearance(ClearancePreview),
    Assembly(String),
    Checkpoint { source: i64, rendered: String },
}

impl Browser {
    fn new(lifetime: Duration) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let host = listener.local_addr()?.to_string();
        let origin = format!("http://{host}");
        Ok(Self {
            listener,
            host,
            origin,
            deadline: Instant::now() + lifetime,
            entry: Some(Zeroizing::new(format!("/open/{}", random_hex()?.as_str()))),
            secret: random_hex()?,
            path: format!("/archive/{}/", random_hex()?.as_str()),
            pending: None,
            resource_program: None,
            account_status: None,
            clearance_draft: None,
            assembly_selection: None,
        })
    }

    fn link(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}{}",
            self.origin,
            self.entry.as_deref().expect("entry link precedes serving")
        ))
    }

    fn serve(&mut self, source: ArchiveSource<'_>) -> Result<()> {
        while Instant::now() < self.deadline {
            match self.listener.accept() {
                Ok((stream, _)) => self.connection(stream, &source),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(15));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn connection(&mut self, mut stream: TcpStream, source: &ArchiveSource<'_>) {
        // An accepted socket can inherit the listener's nonblocking mode.
        // Keep polling on the listener and use explicit deadlines on the stream.
        if stream.set_nonblocking(false).is_err() {
            return;
        }
        let mut buffer = [0; 8192];
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut request = httparse::Request::new(&mut headers);
        let deadline = self.deadline.min(Instant::now() + REQUEST_TIME);
        let reply = match read_request(&mut stream, deadline, &mut buffer, &mut request) {
            Ok(body) => self.route(&request, &body, source),
            Err(_) => Reply::error("400 Bad Request", "Invalid request"),
        };
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero()
            || stream
                .set_write_timeout(Some(remaining.min(REQUEST_TIME)))
                .is_err()
        {
            return;
        }
        // A disconnected browser must not close the Director's whole session.
        let (referrer_policy, form_action) = if reply.accepts_form {
            ("same-origin", "'self'")
        } else {
            ("no-referrer", "'none'")
        };
        let _ = write!(
            stream,
            "HTTP/1.1 {}\r\nConnection: close\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: {referrer_policy}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action {form_action}\r\n{}\r\n{}",
            reply.status,
            reply.content_type,
            reply.body.len(),
            reply.headers,
            reply.body,
        );
    }

    fn route(
        &mut self,
        request: &httparse::Request<'_, '_>,
        body: &[u8],
        source: &ArchiveSource<'_>,
    ) -> Reply {
        let submit = request.method == Some("POST");
        if Instant::now() >= self.deadline
            || request.version != Some(1)
            || !matches!(header(request, "host"), Ok(Some(host)) if host == self.host.as_bytes())
            || !header(request, "origin").is_ok_and(|origin| match origin {
                Some(origin) => origin == self.origin.as_bytes(),
                None => !submit,
            })
            || !header(request, "sec-fetch-site").is_ok_and(|site| match site {
                None | Some(b"same-origin") => true,
                Some(b"none") => !submit,
                _ => false,
            })
            || header(request, "transfer-encoding") != Ok(None)
            || header(request, "content-encoding") != Ok(None)
        {
            return archive_denied();
        }
        let Some(path) = request.path.filter(|path| path.starts_with('/')) else {
            return archive_denied();
        };
        if submit {
            if header(request, "content-type") != Ok(Some(b"application/x-www-form-urlencoded"))
                || body.len() != CONFIRMATION_BODY_BYTES
            {
                return archive_denied();
            }
        } else if request.method != Some("GET") || header(request, "content-length") != Ok(None) {
            return archive_denied();
        }
        if !submit
            && self
                .entry
                .as_ref()
                .is_some_and(|entry| secure_eq(path.as_bytes(), entry.as_bytes()))
        {
            self.entry = None;
            return Reply {
                status: "303 See Other",
                content_type: "text/html",
                headers: format!(
                    "Location: {}\r\nSet-Cookie: area51_archive={}; HttpOnly; SameSite=Strict; Path={}; Max-Age={}\r\n",
                    self.path,
                    *self.secret,
                    self.path,
                    self.deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                ),
                body: String::new(),
                accepts_form: false,
            };
        }
        let Ok(Some(cookie)) = header(request, "cookie") else {
            return archive_denied();
        };
        let Ok(cookie) = std::str::from_utf8(cookie) else {
            return archive_denied();
        };
        let mut credentials = cookie
            .split(';')
            .filter_map(|value| value.trim().strip_prefix("area51_archive="));
        if !credentials
            .next()
            .is_some_and(|value| secure_eq(value.as_bytes(), self.secret.as_bytes()))
            || credentials.next().is_some()
        {
            return archive_denied();
        }
        let Some(route) = path.strip_prefix(&self.path) else {
            return archive_denied();
        };
        if self.resource_program.is_some() {
            if !submit && matches!(route, "" | "program-resources") {
                return self.program_resources(source);
            }
            return self.program_checkpoint(route, body, source, submit);
        }
        if self.account_status.is_some() {
            if !submit && matches!(route, "" | "account-status") {
                return self.account_status(source, route.is_empty());
            }
            return archive_denied();
        }
        if matches!(route, "program-resources" | "account-status" | "checkpoint")
            || route.starts_with("checkpoint?")
            || route.starts_with("checkpoint/")
        {
            return archive_denied();
        }
        if submit {
            if route == "clearance/approve" {
                return self.approve_clearance(body, source);
            }
            if route == "assembly/approve" {
                return self.approve_assembly(body, source);
            }
            return self.accept(route, body, source);
        }
        if route == "clearance" {
            return self.preview_clearance(source);
        }
        if route == "assembly" {
            return self.preview_assembly(source);
        }
        if matches!(route, "clearance/approve" | "assembly/approve") {
            return archive_denied();
        }
        if (route.starts_with("assembly/run/") || route.starts_with("artifact/"))
            && matches!(source, ArchiveSource::Fixture(_))
        {
            return archive_denied();
        }
        let reply = match source {
            ArchiveSource::Fixture(ledger) => self.archive(route, Some(ledger), false),
            ArchiveSource::Managed { state, identity } => {
                let verified = director::with_verified_state(state, false, |path, id| {
                    if &id != identity {
                        return Ok(archive_denied());
                    }
                    let result = (|| {
                        let ledger = Ledger::director_catalog_exists(path)?
                            .then(|| Ledger::open_read_only(path))
                            .transpose()?;
                        if let Some(selection) = route.strip_prefix("artifact/") {
                            return self.artifact_review(ledger.as_ref(), selection);
                        }
                        if let Some(selection) = route.strip_prefix("assembly/run/") {
                            return self.assembly_result(ledger.as_ref(), selection);
                        }
                        if let Some((execution, offset)) = operations_selection(route) {
                            return self.operations(ledger.as_ref(), path, id, execution, offset);
                        }
                        self.archive(route, ledger.as_ref(), true)
                    })();
                    Ok(result.unwrap_or_else(|_| archive_unavailable()))
                });
                return verified.unwrap_or_else(|_| archive_denied());
            }
        };
        reply.unwrap_or_else(|_| archive_unavailable())
    }

    fn account_status(&self, source: &ArchiveSource<'_>, index: bool) -> Reply {
        let (ArchiveSource::Managed { state, identity }, Some(snapshot)) =
            (source, &self.account_status)
        else {
            return archive_denied();
        };
        director::with_verified_state(state, false, |_, current| {
            if &current != identity {
                return Ok(archive_denied());
            }
            let content = if index {
                format!(
                    "<h1>Account status</h1><a href=\"{}account-status\">View selected account status</a>",
                    self.path
                )
            } else {
                format!(
                    "<h1>Account status at session start</h1><pre id=\"account-status\">{}</pre><p>Reopen the browser session to refresh this view.</p>",
                    escape(snapshot),
                )
            };
            Ok(Reply::page("Account status", &content))
        })
        .unwrap_or_else(|_| archive_denied())
    }

    fn operations(
        &self,
        ledger: Option<&Ledger>,
        state: &Path,
        director: [u8; 16],
        execution: Option<i64>,
        offset: u32,
    ) -> Result<Reply> {
        let mut content = format!("<nav><a href=\"{}\">Archive</a>", self.path);
        if execution.is_some() {
            write!(
                content,
                " <a href=\"{}operations\">All operations</a>",
                self.path
            )?;
        }
        content.push_str("</nav>");
        let title =
            execution.map_or_else(|| "Operations Log".into(), |id| format!("Execution {id}"));
        write!(content, "<h1>{title}</h1>")?;
        if let (Some(id), Some(ledger)) = (execution, ledger) {
            let mut status = Vec::new();
            match director_assignment::write_execution_status_from_ledger(
                ledger,
                state,
                director,
                id,
                &mut status,
            ) {
                Ok(()) => write!(
                    content,
                    "<pre id=\"execution-status\">{}</pre>",
                    escape(std::str::from_utf8(&status)?)
                )?,
                Err(error) if operation_not_found(error.as_ref()) => {}
                Err(error) => return Err(error),
            }
            content.push_str("<h2>Operations Log</h2>");
        }
        let mut rows = String::new();
        let more = if let Some(ledger) = ledger {
            match ledger.visit_operations_log_page(execution, offset, |event| {
                render_operation_event(&mut rows, &self.path, execution.is_none(), event)
            }) {
                Ok(more) => more,
                Err(error) if operation_not_found(error.as_ref()) => {
                    return Ok(operations_unavailable());
                }
                Err(error) => return Err(error),
            }
        } else if execution.is_some() {
            return Ok(operations_unavailable());
        } else {
            false
        };
        if rows.is_empty() {
            content.push_str("<p>No events on this page.</p>");
        } else {
            write!(content, "<ol>{rows}</ol>")?;
        }
        let prefix = execution.map_or_else(|| "operations".into(), |id| format!("execution/{id}"));
        if offset > 0 {
            let previous = offset.saturating_sub(OPERATIONS_PAGE_ROWS);
            let suffix = if previous > 0 {
                format!("/after/{previous}")
            } else {
                String::new()
            };
            write!(
                content,
                "<a href=\"{}{prefix}{suffix}\">Previous events</a>",
                self.path
            )?;
        }
        if more && let Some(next) = offset.checked_add(OPERATIONS_PAGE_ROWS) {
            write!(
                content,
                " <a href=\"{}{prefix}/after/{next}\">More events</a>",
                self.path
            )?;
        }
        Ok(Reply::page(&title, &content))
    }

    fn accept(&mut self, route: &str, body: &[u8], source: &ArchiveSource<'_>) -> Reply {
        let Some(proposal) = route
            .strip_prefix("proposal/")
            .and_then(|route| route.strip_suffix("/accept"))
            .and_then(proposal_id)
        else {
            return archive_denied();
        };
        let Some(code) = body.strip_prefix(CONFIRMATION_FIELD) else {
            return archive_denied();
        };
        let ArchiveSource::Managed { state, identity } = source else {
            return archive_denied();
        };
        if !self.pending.as_ref().is_some_and(|pending| {
            matches!(&pending.review, Review::Proposal { id, .. } if *id == proposal)
                && secure_eq(pending.code.as_bytes(), code)
        }) {
            return archive_denied();
        }
        let Some(Confirmation {
            review: Review::Proposal { rendered, .. },
            ..
        }) = self.pending.take()
        else {
            return archive_denied();
        };
        director::with_verified_state(state, true, |path, id| {
            if &id != identity || Instant::now() >= self.deadline {
                return Ok(archive_denied());
            }
            let Ok(mut ledger) = Ledger::open_for_launch(path) else {
                return Ok(archive_unavailable());
            };
            let result =
                ledger.accept_archive_proposal_checked(proposal, rendered.as_bytes(), || {
                    if Instant::now() >= self.deadline {
                        return Err("Archive session expired before proposal acceptance".into());
                    }
                    Ok(())
                });
            if result.is_err() {
                return Ok(Reply::error(
                    "409 Conflict",
                    "Archive proposal could not be accepted. Review the current proposal.",
                ));
            }
            Ok(Reply {
                status: "303 See Other",
                content_type: "text/plain",
                headers: format!("Location: {}proposals\r\n", self.path),
                body: String::new(),
                accepts_form: false,
            })
        })
        .unwrap_or_else(|_| archive_denied())
    }

    fn preview_clearance(&mut self, source: &ArchiveSource<'_>) -> Reply {
        let (ArchiveSource::Managed { state, identity }, Some(draft)) =
            (source, &self.clearance_draft)
        else {
            return archive_denied();
        };
        self.pending = None;
        let Ok(review) = clearance::preview_for_director(state, draft, *identity) else {
            return archive_denied();
        };
        let Ok(code) = random_hex() else {
            return archive_unavailable();
        };
        let body = format!(
            "<nav><a href=\"{}\">Archive</a></nav><h1>Clearance review</h1><pre dir=\"ltr\">{}</pre>\
             <form method=\"post\" action=\"{}clearance/approve\"><input type=\"hidden\" name=\"confirmation\" value=\"{}\"><button type=\"submit\">Approve Clearance</button></form>",
            self.path,
            escape(&review.rendered),
            self.path,
            code.as_str(),
        );
        self.pending = Some(Confirmation {
            code,
            review: Review::Clearance(review),
        });
        let mut reply = Reply::page("Clearance review", &body);
        reply.accepts_form = true;
        reply
    }

    fn approve_clearance(&mut self, body: &[u8], source: &ArchiveSource<'_>) -> Reply {
        let (ArchiveSource::Managed { state, identity }, Some(draft), Some(code)) = (
            source,
            &self.clearance_draft,
            body.strip_prefix(CONFIRMATION_FIELD),
        ) else {
            return archive_denied();
        };
        if !self.pending.as_ref().is_some_and(|pending| {
            matches!(&pending.review, Review::Clearance(_))
                && secure_eq(pending.code.as_bytes(), code)
        }) {
            return archive_denied();
        }
        let Some(Confirmation {
            review: Review::Clearance(review),
            ..
        }) = self.pending.take()
        else {
            return archive_denied();
        };
        match clearance::approve_for_director(state, draft, *identity, &review, || {
            if Instant::now() >= self.deadline {
                return Err("Archive session expired before Clearance approval".into());
            }
            Ok(())
        }) {
            Ok(approval) => Reply::page(
                "Clearance approved",
                &format!(
                    "<nav><a href=\"{}\">Archive</a></nav><h1>Clearance approved</h1><p>Approved synthetic Clearance {approval}.</p>",
                    self.path
                ),
            ),
            Err(_) => Reply::error(
                "409 Conflict",
                "Clearance could not be approved. Review the current draft.",
            ),
        }
    }

    fn archive(&mut self, route: &str, ledger: Option<&Ledger>, managed: bool) -> Result<Reply> {
        if let Some(after) = if route.is_empty() {
            Some((0, 0))
        } else {
            route.strip_prefix("after/").and_then(revision_id)
        } {
            let mut rows = ledger
                .map(|ledger| ledger.archive_index(after, INDEX_SIZE as u32 + 1))
                .transpose()?
                .unwrap_or_default();
            let mut content = format!("<nav><a href=\"{}proposals\">Proposals</a>", self.path);
            if managed {
                write!(
                    content,
                    " <a href=\"{}operations\">Operations Log</a>",
                    self.path
                )?;
            }
            if managed && self.clearance_draft.is_some() {
                write!(
                    content,
                    " <a href=\"{}clearance\">Clearance review</a>",
                    self.path
                )?;
            }
            if managed && self.assembly_selection.is_some() {
                write!(
                    content,
                    " <a href=\"{}assembly\">Assembly review</a>",
                    self.path
                )?;
            }
            content.push_str("</nav><h1>Archive</h1>");
            if rows.is_empty() {
                content.push_str("<p>No revisions on this page.</p>");
            }
            content.push_str("<ul>");
            let overflow = rows.len() > INDEX_SIZE;
            rows.truncate(INDEX_SIZE);
            for row in &rows {
                write!(
                    content,
                    "<li><a href=\"{}revision/{}/{}\"><bdi>{}</bdi></a> <small>{}@{}{}</small></li>",
                    self.path,
                    row.page,
                    row.revision,
                    escape(&row.title),
                    row.page,
                    row.revision,
                    if row.director_only {
                        " · Director only"
                    } else {
                        ""
                    }
                )?;
            }
            content.push_str("</ul>");
            if let Some(last) = rows.last().filter(|_| overflow) {
                write!(
                    content,
                    "<a href=\"{}after/{}/{}\">More revisions</a>",
                    self.path, last.page, last.revision
                )?;
            }
            return Ok(Reply::page("Archive", &content));
        }
        if route == "proposals" {
            return self.proposals(ledger, 0);
        }
        if let Some(after) = route.strip_prefix("proposals/after/").and_then(proposal_id) {
            return self.proposals(ledger, after);
        }
        if let Some(route) = route.strip_prefix("proposal/") {
            let (id, download) = match route.strip_suffix("/review.txt") {
                Some(id) => (id, true),
                None => (route, false),
            };
            if let Some(id) = proposal_id(id)
                && let Some(ledger) = ledger
                && let Some(review) = ledger.find_archive_proposal_preview(id)?
            {
                if download {
                    return Ok(Reply {
                        status: "200 OK",
                        content_type: "text/plain",
                        headers: format!(
                            "Content-Disposition: attachment; filename=\"area51-proposal-{id}.txt\"\r\n"
                        ),
                        body: review,
                        accepts_form: false,
                    });
                }
                let title = format!("Archive proposal {id}");
                let mut body = format!(
                    "<nav><a href=\"{}proposals\">Proposals</a></nav><h1>{title}</h1><p><a href=\"{}proposal/{id}/review.txt\">Download exact review</a></p><pre dir=\"ltr\">{}</pre>",
                    self.path,
                    self.path,
                    escape(&review),
                );
                self.pending = None;
                if managed && ledger.archive_proposal_actionable(id)? {
                    let code = random_hex()?;
                    write!(
                        body,
                        "<form method=\"post\" action=\"{}proposal/{id}/accept\"><input type=\"hidden\" name=\"confirmation\" value=\"{}\"><button type=\"submit\">Accept proposal</button></form>",
                        self.path,
                        code.as_str(),
                    )?;
                    self.pending = Some(Confirmation {
                        code,
                        review: Review::Proposal {
                            id,
                            rendered: review,
                        },
                    });
                }
                let mut reply = Reply::page(&title, &body);
                reply.accepts_form = self.pending.is_some();
                return Ok(reply);
            }
            return Ok(Reply::error(
                "404 Not Found",
                "Archive proposal unavailable",
            ));
        }
        if let Some(id) = route.strip_prefix("revision/").and_then(revision_id)
            && let Some(ledger) = ledger
            && let Some((heading, markdown)) = ledger.archive_revision(id)?
        {
            let title = escape(&heading.title);
            let content = format!(
                "<nav><a href=\"{}\">Archive</a></nav><h1><bdi>{title}</bdi></h1><p>Page {} · Revision {}{}</p><article>{}</article>",
                self.path,
                heading.page,
                heading.revision,
                if heading.director_only {
                    " · Director only"
                } else {
                    ""
                },
                render_markdown(&markdown),
            );
            return Ok(Reply::page(&title, &content));
        }
        Ok(Reply::error(
            "404 Not Found",
            "Archive revision unavailable",
        ))
    }

    fn proposals(&self, ledger: Option<&Ledger>, after: i64) -> Result<Reply> {
        let mut rows = ledger
            .map(|ledger| ledger.archive_proposal_index(after, INDEX_SIZE as u32 + 1))
            .transpose()?
            .unwrap_or_default();
        let overflow = rows.len() > INDEX_SIZE;
        rows.truncate(INDEX_SIZE);
        let mut content = format!(
            "<nav><a href=\"{}\">Archive</a></nav><h1>Proposals</h1>",
            self.path,
        );
        if rows.is_empty() {
            content.push_str("<p>No proposals on this page.</p>");
        }
        content.push_str("<ul>");
        for proposal in &rows {
            let id = proposal.id;
            let page = proposal.page;
            let base = proposal.base;
            write!(
                content,
                "<li><a href=\"{}proposal/{id}\">Proposal {id}</a> <small>Page {page}@{base}",
                self.path,
            )?;
            if let Some(revision) = proposal.accepted_revision {
                write!(content, " · Accepted as {page}@{revision}")?;
            }
            content.push_str("</small></li>");
        }
        content.push_str("</ul>");
        if let Some(last) = rows.last().filter(|_| overflow) {
            write!(
                content,
                "<a href=\"{}proposals/after/{}\">More proposals</a>",
                self.path, last.id
            )?;
        }
        Ok(Reply::page("Proposals", &content))
    }
}

fn archive_unavailable() -> Reply {
    Reply::error("500 Internal Server Error", "Archive unavailable")
}

fn operations_selection(route: &str) -> Option<(Option<i64>, u32)> {
    let (selection, offset) = match route.split_once("/after/") {
        Some((selection, offset)) => {
            let offset: u32 = offset.parse().ok()?;
            if offset == 0 || !offset.is_multiple_of(OPERATIONS_PAGE_ROWS) {
                return None;
            }
            (selection, offset)
        }
        None => (route, 0),
    };
    if selection == "operations" {
        Some((None, offset))
    } else {
        let id = proposal_id(selection.strip_prefix("execution/")?)?;
        Some((Some(id), offset))
    }
}

fn operation_not_found(error: &(dyn std::error::Error + 'static)) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|err| err.kind() == io::ErrorKind::NotFound)
}

fn operations_unavailable() -> Reply {
    Reply::error("404 Not Found", "Operations Log execution unavailable")
}

fn render_operation_event(
    rows: &mut String,
    path: &str,
    link_execution: bool,
    event: serde_json::Value,
) -> Result<()> {
    let detail = escape(&event.to_string());
    let mut row = String::from("<li>");
    if let Some(id) = event["execution"].as_i64() {
        if link_execution {
            write!(row, "<a href=\"{path}execution/{id}\">Execution {id}</a>")?;
        }
        if id > 0 && event["kind"] == "artifact" && event["phase"] == "published" {
            write!(
                row,
                "<a href=\"{path}artifact/{id}\">Review artifact {id}</a>"
            )?;
        }
    }
    if event["kind"] == "assembly"
        && let Some(id) = event["id"].as_str().and_then(assembly::event_run_id)
    {
        write!(row, "<a href=\"{path}assembly/run/{id}\">Assembly {id}</a>")?;
    }
    write!(row, "<pre class=\"audit-event\">{detail}</pre></li>")?;
    if rows.len().saturating_add(row.len()) > MAX_OPERATIONS_PAGE_BYTES {
        return Err("Operations Log page exceeds its byte limit".into());
    }
    rows.push_str(&row);
    Ok(())
}

#[cfg(test)]
#[test]
fn operation_markup_is_inert_and_pagination_requires_a_page_boundary() -> Result<()> {
    let mut rows = String::new();
    render_operation_event(
        &mut rows,
        "/archive/synthetic/",
        true,
        serde_json::json!({"execution": 10, "program":"</pre><script>synthetic</script>\u{202e}"}),
    )?;
    assert!(rows.contains("&lt;/pre&gt;&lt;script&gt;synthetic&lt;/script&gt;"));
    assert!(!rows.contains("<script>"));
    assert!(rows.contains("\\u202e"));
    assert!(!rows.contains('\u{202e}'));
    assert!(rows.contains("href=\"/archive/synthetic/execution/10\""));
    assert_eq!(
        operations_selection("operations/after/50"),
        Some((None, 50))
    );
    assert_eq!(
        operations_selection("execution/10/after/100"),
        Some((Some(10), 100))
    );
    assert_eq!(operations_selection("execution/10/after/5"), None);
    assert_eq!(operations_selection("execution/0"), None);
    Ok(())
}

fn archive_denied() -> Reply {
    Reply::error("403 Forbidden", "Archive access denied")
}

struct Reply {
    status: &'static str,
    content_type: &'static str,
    headers: String,
    body: String,
    accepts_form: bool,
}

impl Reply {
    fn error(status: &'static str, message: &'static str) -> Self {
        Self {
            status,
            content_type: "text/plain",
            headers: String::new(),
            body: message.into(),
            accepts_form: false,
        }
    }

    fn page(escaped_title: &str, content: &str) -> Self {
        Self {
            status: "200 OK",
            content_type: "text/html",
            headers: String::new(),
            accepts_form: false,
            body: format!(
                "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{escaped_title} | AREA51</title><style>:root{{color-scheme:dark}}body{{margin:0;background:#111614;color:#e1eae3;font:1rem/1.6 ui-monospace,monospace}}main{{max-width:72ch;margin:auto;padding:clamp(1rem,5vw,3rem);overflow-wrap:anywhere}}a{{color:#a4dfb8;text-underline-offset:.2em}}a:focus-visible{{outline:2px solid #f8d394;outline-offset:3px}}small,p{{color:#c1d0c5}}pre{{overflow:auto;padding:1em;background:#1c2620}}article{{border-top:1px solid #405249;margin-top:1.5em}}</style><main>{content}</main></html>"
            ),
        }
    }
}

fn random_hex() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| "could not generate an Archive session secret")?;
    let mut hex = Zeroizing::new(String::with_capacity(64));
    for byte in bytes.iter() {
        write!(hex, "{byte:02x}")?;
    }
    Ok(hex)
}

fn secure_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}

fn header<'a>(
    request: &httparse::Request<'_, 'a>,
    name: &str,
) -> std::result::Result<Option<&'a [u8]>, ()> {
    let mut values = request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case(name));
    let value = values.next().map(|header| header.value);
    if values.next().is_some() {
        Err(())
    } else {
        Ok(value)
    }
}

fn read_request<'a>(
    stream: &mut TcpStream,
    deadline: Instant,
    buffer: &'a mut [u8],
    request: &mut httparse::Request<'_, 'a>,
) -> Result<Vec<u8>> {
    let mut used = 0;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if used == buffer.len() || remaining.is_zero() {
            return Err("Archive request limit exceeded".into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let count = stream.read(&mut buffer[used..])?;
        if count == 0 {
            return Err("incomplete Archive request".into());
        }
        let previous = used;
        used += count;
        let search = previous.saturating_sub(3);
        if let Some(offset) = buffer[search..used]
            .windows(4)
            .position(|end| end == b"\r\n\r\n")
        {
            let header_end = search + offset + 4;
            if request.parse(&buffer[..header_end])? != httparse::Status::Complete(header_end) {
                return Err("invalid Archive request framing".into());
            }
            let expected = if request.method == Some("POST") {
                match header(request, "content-length") {
                    Ok(Some(value))
                        if !value.is_empty() && value.iter().all(u8::is_ascii_digit) =>
                    {
                        std::str::from_utf8(value)?.parse::<usize>()?
                    }
                    Ok(None) => 0,
                    _ => return Err("invalid Archive request length".into()),
                }
            } else {
                0
            };
            let received = used - header_end;
            if expected > CONFIRMATION_BODY_BYTES || received > expected {
                return Err("invalid Archive request body length".into());
            }
            let mut body = vec![0; expected];
            body[..received].copy_from_slice(&buffer[header_end..used]);
            let mut cursor = received;
            while cursor < expected {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("Archive request deadline exceeded".into());
                }
                stream.set_read_timeout(Some(remaining))?;
                let count = stream.read(&mut body[cursor..])?;
                if count == 0 {
                    return Err("incomplete Archive request body".into());
                }
                cursor += count;
            }
            return Ok(body);
        }
    }
}

fn revision_id(id: &str) -> Option<(u32, u32)> {
    let (page, revision) = id.split_once('/')?;
    if [page, revision]
        .iter()
        .any(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some((page.parse().ok()?, revision.parse().ok()?))
}

fn proposal_id(id: &str) -> Option<i64> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    id.parse().ok().filter(|id| *id > 0)
}

// Keep review bytes intact and make display controls visible only in HTML.
fn display_controls(text: &str) -> Option<String> {
    fn is_hidden(ch: char) -> bool {
        (ch.is_control() && !matches!(ch, '\n' | '\t'))
            || matches!(
                ch,
                '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
    }

    let first = text.find(is_hidden)?;
    let mut visible = String::from(&text[..first]);
    for ch in text[first..].chars() {
        if is_hidden(ch) {
            write!(visible, "\\u{:04x}", u32::from(ch)).expect("writing to a String cannot fail");
        } else {
            visible.push(ch);
        }
    }
    Some(visible)
}

fn display_markdown_text(text: CowStr<'_>) -> CowStr<'_> {
    display_controls(&text).map_or(text, CowStr::from)
}

fn escape(text: &str) -> String {
    let visible = display_controls(text);
    let text = visible.as_deref().unwrap_or(text);
    let mut output = String::new();
    for ch in text.chars() {
        match ch {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            _ => output.push(ch),
        }
    }
    output
}

fn render_markdown(markdown: &str) -> String {
    let source = Parser::new(markdown).filter_map(|event| match event {
        Event::Text(text) | Event::Html(text) | Event::InlineHtml(text) => {
            Some(Event::Text(display_markdown_text(text)))
        }
        Event::Code(text) => Some(Event::Code(display_markdown_text(text))),
        Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(info))) => Some(Event::Start(
            Tag::CodeBlock(CodeBlockKind::Fenced(display_markdown_text(info))),
        )),
        Event::Start(Tag::Link { .. } | Tag::Image { .. })
        | Event::End(TagEnd::Link | TagEnd::Image) => None,
        other => Some(other),
    });
    let mut rendered = String::new();
    html::push_html(&mut rendered, source);
    rendered
}

#[cfg(test)]
#[test]
fn browser_displays_hidden_controls_without_changing_ordinary_unicode() {
    let original = "Exact review \u{202e}<synthetic>\u{2069} \u{1b}\u{0085} é العربية\n\t";
    assert_eq!(
        escape(original),
        "Exact review \\u202e&lt;synthetic&gt;\\u2069 \\u001b\\u0085 é العربية\n\t"
    );

    let markdown = "decoded &#x202E; &rlm; text, \x60inline \u{2067}code\u{2069}\x60\n\n\
        \x60\x60\x60lang\u{202e}\n\
        fenced \u{001b}\u{061c}\n\
        \x60\x60\x60\n";
    let rendered = render_markdown(markdown);
    for expected in [
        "decoded \\u202e \\u200f text",
        "<code>inline \\u2067code\\u2069</code>",
        "language-lang\\u202e",
        "fenced \\u001b\\u061c",
    ] {
        assert!(rendered.contains(expected), "{rendered}");
    }
    for control in [
        '\u{202e}', '\u{200f}', '\u{2067}', '\u{2069}', '\u{001b}', '\u{061c}',
    ] {
        assert!(!rendered.contains(control), "{rendered}");
    }
}
