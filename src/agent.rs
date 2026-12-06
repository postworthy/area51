//! Native guest tool loop and the bounded broker messages used by the synthetic agent.

use crate::{
    agent_runtime::AgentRuntime,
    capsule::{SourceFile, SourceRevision, TaskCapsule},
    protocol,
    protocol::{
        ARCHIVE_DENIED, ARCHIVE_OBSERVED, ARCHIVE_PROPOSAL_STAGED, ARCHIVE_PROPOSE, ARCHIVE_READ,
        ARCHIVE_RESULT, ARCHIVE_SEARCH, ASSEMBLY_FEEDBACK_REQUEST, ArchiveRef, CONTRACT_DENIED,
        CONTRACT_RECEIVED, CONTRACT_RELEASED, CONTRACT_REQUEST,
    },
    source_bundle::{self, NamedSourceRevision, SourceEntry},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    ops::ControlFlow,
    path::{Path, PathBuf},
};

pub const RUN_AGENT: u8 = 8;
pub const RESUME_AGENT: u8 = 27;
pub const RUN_AGENT_WITH_SOURCE: u8 = 54;
pub const RUN_AGENT_WITH_BUNDLE: u8 = 58;
pub const RUN_AGENT_EDITABLE: u8 = 62;
pub const RUN_AGENT_CHECKED: u8 = 64;
pub const RUN_AGENT_TYPECHECK: u8 = 68;
pub const COMPONENT_CASE: &str = ComponentCheck::ClampConst.name();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentCheck {
    ClampConst,
    RustcTypecheck,
}

impl ComponentCheck {
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClampConst => "clamp-const-v1",
            Self::RustcTypecheck => "rustc-typecheck-v1",
        }
    }

    pub const fn file(self) -> SourceFile {
        match self {
            Self::ClampConst => SourceFile::Clamp,
            Self::RustcTypecheck => SourceFile::Invert,
        }
    }

    fn launch_opcode(self) -> u8 {
        match self {
            Self::ClampConst => RUN_AGENT_CHECKED,
            Self::RustcTypecheck => RUN_AGENT_TYPECHECK,
        }
    }

    fn check_opcode(self) -> u8 {
        match self {
            Self::ClampConst => CHECK_COMPONENT,
            Self::RustcTypecheck => TYPECHECK_COMPONENT,
        }
    }
}
const MAX_TURNS: u8 = 8;
const MAX_TEXT_DELTAS: usize = 8;
pub const MAX_ARTIFACT_BYTES: usize = 4096;
pub const MAX_OUTPUT_EXCERPT_LINES: u32 = 32;
pub const MAX_OUTPUT_EXCERPT_BYTES: usize = 1024;
const MAX_FRAME: usize = MAX_ARTIFACT_BYTES;

const CAPSULE_RECEIPT: u8 = 32;
const TEXT: u8 = 33;
const WRITE_FILE: u8 = 34;
const TOOL_RESULT: u8 = 35;
const COMPLETE: u8 = 36;
const FINISHED: u8 = 37;
const CANCEL: u8 = 38;
const CANCELLED: u8 = 39;
const COMMISSION_RESULT: u8 = 40;
const CHECKPOINT: u8 = 41;
const INFORMATION_REQUEST: u8 = 53;
const READ_SOURCE: u8 = 55;
const READ_BUNDLE_SOURCE: u8 = 57;
const TURN_OFFER: u8 = 59;
const TURN_REQUEST: u8 = 60;
const TURN_DENIED: u8 = 61;
const REPLACE_FILE: u8 = 63;
const CHECK_COMPONENT: u8 = 65;
const TYPECHECK_COMPONENT: u8 = 69;
const READ_OUTPUT: u8 = 66;
// Broker-only action. The inventory itself never crosses the guest wire.
const LIST_WORKSPACE: u8 = 67;
// This action uses the exact acknowledged bytes and never sends a guest opcode.
const SEARCH_NAMED_SOURCE: u8 = 70;
const TURN_NONCE_LEN: usize = 16;
const TURN_FRAME_LEN: usize = 2 + TURN_NONCE_LEN;
const DENIED: u8 = 0;
const WRITTEN: u8 = 1;
const SOURCE_READ: u8 = 2;
const OUTPUT_READ: u8 = 3;

#[derive(Debug, Eq, PartialEq)]
pub enum ToolResult {
    Denied,
    Written(Vec<u8>),
    ComponentChecked(bool),
    Source(Vec<u8>),
    NamedSource(NamedSourceRevision, Vec<u8>),
    NamedSourceMatches(NamedSourceRevision, source_bundle::SourceMatches),
    Output(SourceRevision, Vec<u8>),
    OutputLines(SourceRevision, OutputExcerpt),
    Workspace(WorkspaceInventory),
    CommissionAccepted,
    Archive(Vec<u8>),
    ArchiveMatches(Vec<u8>),
    Clearance(Vec<u8>),
    AssemblyFeedback(Vec<u8>),
    InformationRequestRecorded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutputLineRange {
    pub first_line: u32,
    pub line_count: u32,
    pub base_sha256: Option<[u8; 32]>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct OutputExcerpt {
    pub contents: String,
    pub first_line: u32,
    pub last_line: u32,
    pub total_lines: u32,
    pub sha256: [u8; 32],
}

impl OutputLineRange {
    pub fn is_valid(self) -> bool {
        (1..=MAX_ARTIFACT_BYTES as u32).contains(&self.first_line)
            && (1..=MAX_OUTPUT_EXCERPT_LINES).contains(&self.line_count)
    }

    pub fn accepts(self, excerpt: &OutputExcerpt) -> bool {
        self.is_valid()
            && excerpt.first_line == self.first_line
            && excerpt.last_line >= excerpt.first_line
            && excerpt.last_line - excerpt.first_line < self.line_count
            && excerpt.last_line <= excerpt.total_lines
            && excerpt.total_lines <= MAX_ARTIFACT_BYTES as u32
            && self.base_sha256.is_none_or(|hash| hash == excerpt.sha256)
            && (1..=MAX_OUTPUT_EXCERPT_BYTES).contains(&excerpt.contents.len())
            && (excerpt.last_line == excerpt.total_lines || excerpt.contents.ends_with('\n'))
            && excerpt.contents.split_inclusive('\n').count() as u32
                == excerpt.last_line - excerpt.first_line + 1
    }

    fn select(self, bytes: &[u8]) -> Option<OutputExcerpt> {
        if !self.is_valid() || !(1..=MAX_ARTIFACT_BYTES).contains(&bytes.len()) {
            return None;
        }
        let sha256 = host_output_digest(bytes)?;
        if self.base_sha256.is_some_and(|expected| expected != sha256) {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let lines = text.split_inclusive('\n');
        let total_lines = lines.clone().count() as u32;
        let mut contents = String::new();
        let mut included = 0;
        for line in lines
            .skip(self.first_line as usize - 1)
            .take(self.line_count as usize)
        {
            if contents.len() + line.len() > MAX_OUTPUT_EXCERPT_BYTES {
                break;
            }
            contents.push_str(line);
            included += 1;
        }
        (included != 0).then(|| OutputExcerpt {
            contents,
            first_line: self.first_line,
            last_line: self.first_line + included - 1,
            total_lines,
            sha256,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct WorkspaceInventory {
    pub source: Option<SourceRevision>,
    pub named_sources: Vec<NamedSourceRevision>,
    pub output: Option<SourceRevision>,
}

#[derive(PartialEq, Eq)]
pub enum KnowledgeRequest {
    Archive(ArchiveRef),
    ArchiveSearch(String),
    Clearance(i64),
    AssemblyFeedback(i64),
}

impl KnowledgeRequest {
    fn read(opcode: u8, stream: &mut impl Read) -> io::Result<Self> {
        match opcode {
            ARCHIVE_READ => Ok(Self::Archive(ArchiveRef::read(stream)?)),
            ARCHIVE_SEARCH => {
                let term = String::from_utf8(protocol::read_bounded_bytes(stream)?)
                    .map_err(|_| invalid("invalid Archive search text"))?;
                protocol::validate_archive_query(&term)?;
                Ok(Self::ArchiveSearch(term))
            }
            CONTRACT_REQUEST | ASSEMBLY_FEEDBACK_REQUEST => {
                let source = i64::from_be_bytes(protocol::read(stream)?);
                if source <= 0 {
                    return Err(invalid("invalid knowledge source"));
                }
                Ok(if opcode == CONTRACT_REQUEST {
                    Self::Clearance(source)
                } else {
                    Self::AssemblyFeedback(source)
                })
            }
            _ => Err(invalid("invalid knowledge request")),
        }
    }

    fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        match self {
            Self::Archive(reference) => {
                stream.write_all(&[ARCHIVE_READ])?;
                reference.write(stream)
            }
            Self::ArchiveSearch(term) => {
                stream.write_all(&[ARCHIVE_SEARCH])?;
                protocol::write_bounded_bytes(stream, term.as_bytes())
            }
            Self::Clearance(source) => {
                stream.write_all(&[CONTRACT_REQUEST])?;
                stream.write_all(&source.to_be_bytes())
            }
            Self::AssemblyFeedback(run) => {
                stream.write_all(&[ASSEMBLY_FEEDBACK_REQUEST])?;
                stream.write_all(&run.to_be_bytes())
            }
        }
    }

    fn response(&self) -> (u8, u8, u8) {
        match self {
            Self::Archive(_) | Self::ArchiveSearch(_) => {
                (ARCHIVE_RESULT, ARCHIVE_DENIED, ARCHIVE_OBSERVED)
            }
            Self::Clearance(_) | Self::AssemblyFeedback(_) => {
                (CONTRACT_RELEASED, CONTRACT_DENIED, CONTRACT_RECEIVED)
            }
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum AgentOutcome {
    Completed(Vec<u8>),
    ComponentChecked(ComponentCheck, Vec<u8>),
    Checkpointed(Vec<u8>),
    Cancelled { source_exists: bool },
}

pub enum AgentMode<'a> {
    Capture,
    Resume(&'a [u8]),
    WithSource(SourceRevision, &'a [u8]),
    WithBundle(&'a [SourceEntry<'a>]),
    WithSearchableBundle(&'a [SourceEntry<'a>], &'a [NamedSourceRevision]),
}

pub struct ModelInput<'a> {
    pub capsule: &'a TaskCapsule,
    pub previous_result: Option<&'a ToolResult>,
}

pub enum ModelEvent<'a> {
    Text(&'a str),
    WriteFile {
        target: SourceRevision,
        contents: &'a [u8],
    },
    ReplaceFile {
        target: SourceRevision,
        previous: &'a [u8],
        contents: &'a [u8],
    },
    PatchOutput {
        target: SourceRevision,
        base_digest: [u8; 32],
        find: &'a str,
        replacement: &'a str,
    },
    CheckComponent(ComponentCheck, SourceRevision),
    ReadSource(SourceRevision),
    ReadBundleSource(&'a NamedSourceRevision),
    SearchNamedSource(&'a NamedSourceRevision, &'a str),
    ReadOutput(SourceRevision),
    ReadOutputLines(SourceRevision, OutputLineRange),
    ListWorkspace,
    DenyTool,
    Commission {
        assignment: u32,
        grant: SourceRevision,
    },
    ReadArchive(ArchiveRef),
    SearchArchive(&'a str),
    RequestClearance(i64),
    RequestAssemblyFeedback(i64),
    RequestInformation {
        necessity: &'a str,
        minimum_answer: &'a str,
    },
    Complete,
    CompleteWithArchiveProposal {
        base: ArchiveRef,
        markdown: &'a str,
    },
}

#[derive(PartialEq, Eq)]
pub struct ArchiveProposal {
    pub base: ArchiveRef,
    pub markdown: String,
}

pub const MAX_INFORMATION_FIELD_BYTES: usize = 512;

#[derive(PartialEq, Eq)]
pub struct InformationRequest {
    pub necessity: String,
    pub minimum_answer: String,
}

impl InformationRequest {
    pub fn is_valid(&self) -> bool {
        [&self.necessity, &self.minimum_answer]
            .into_iter()
            .all(|field| !field.trim().is_empty() && field.len() <= MAX_INFORMATION_FIELD_BYTES)
    }

    fn read(stream: &mut impl Read) -> io::Result<Self> {
        let mut text = || {
            String::from_utf8(read_frame(stream)?)
                .map_err(|_| invalid("invalid information request text"))
        };
        let request = Self {
            necessity: text()?,
            minimum_answer: text()?,
        };
        if !request.is_valid() {
            return Err(invalid("information request exceeds its text bounds"));
        }
        Ok(request)
    }

    fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        write_frame(stream, self.necessity.as_bytes())?;
        write_frame(stream, self.minimum_answer.as_bytes())
    }
}

impl ArchiveProposal {
    fn read(stream: &mut impl Read) -> io::Result<Self> {
        let base = ArchiveRef::read(stream)?;
        let markdown = String::from_utf8(read_frame(stream)?)
            .map_err(|_| invalid("invalid Archive proposal text"))?;
        Ok(Self { base, markdown })
    }

    fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        self.base.write(stream)?;
        write_frame(stream, self.markdown.as_bytes())
    }
}

/// Providers produce deltas followed by a single action per turn. The native
/// runtime owns authorization and the transport. Providers must stop streaming
/// when the event callback returns an error, including operator cancellation.
pub trait ModelProvider {
    fn stream(
        &mut self,
        input: ModelInput<'_>,
        emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
    ) -> io::Result<()>;
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn write_frame(stream: &mut impl Write, data: &[u8]) -> io::Result<()> {
    if data.len() > MAX_FRAME {
        return Err(invalid("agent frame exceeds byte limit"));
    }
    stream.write_all(&(data.len() as u16).to_be_bytes())?;
    stream.write_all(data)
}

fn read_frame(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let len = usize::from(u16::from_be_bytes(protocol::read(stream)?));
    if len > MAX_FRAME {
        return Err(invalid("agent frame exceeds byte limit"));
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Guest entry point. Only the source resource can reach the supplied file tool.
pub fn run_guest(
    stream: &mut (impl Read + Write),
    resumed: bool,
    staged_source: Option<(SourceRevision, &Path)>,
    staged_bundle: &[(NamedSourceRevision, PathBuf)],
    mut tools: GuestTools<
        impl FnMut(SourceFile, Option<&[u8]>, &[u8]) -> io::Result<Vec<u8>>,
        impl FnMut(SourceFile) -> io::Result<Vec<u8>>,
        impl FnOnce(SourceFile) -> io::Result<bool>,
        impl FnMut(ComponentCheck, &[u8]) -> io::Result<bool>,
    >,
) -> io::Result<AgentOutcome> {
    let capsule = TaskCapsule::read(stream)?;
    let mut artifact = if resumed {
        let checkpoint = protocol::read_bounded_bytes(stream)?;
        Some((tools.write_source)(
            capsule.grant().file,
            None,
            &checkpoint,
        )?)
    } else {
        None
    };
    let mut component_passed = false;
    stream.write_all(&[CAPSULE_RECEIPT])?;
    capsule.write(stream)?;
    if let Some(bytes) = &artifact {
        protocol::write_bounded_bytes(stream, bytes)?;
    }
    if let Some((_, path)) = staged_source {
        protocol::write_bounded_bytes(stream, &read_staged_source(path)?)?;
    }
    if !staged_bundle.is_empty() {
        let staged = staged_bundle
            .iter()
            .map(|(target, path)| Ok((target, read_staged_source(path)?)))
            .collect::<io::Result<Vec<_>>>()?;
        let entries = staged
            .iter()
            .map(|(target, body)| (*target, body.as_slice()))
            .collect::<Vec<_>>();
        source_bundle::write(stream, &entries)?;
    }
    for turn in 1..=MAX_TURNS {
        protocol::expect(stream, TURN_OFFER)?;
        if protocol::read::<1>(stream)? != [turn] {
            return Err(invalid("unexpected inference turn offer"));
        }
        let mut frame = [0; TURN_FRAME_LEN];
        frame[..2].copy_from_slice(&[TURN_REQUEST, turn]);
        stream.read_exact(&mut frame[2..])?;
        stream.write_all(&frame)?;
        let mut deltas = 0;
        loop {
            match protocol::read::<1>(stream)? {
                [TEXT] if deltas < MAX_TEXT_DELTAS => {
                    let delta = read_frame(stream)?;
                    std::str::from_utf8(&delta).map_err(|_| invalid("invalid model text"))?;
                    deltas += 1;
                }
                [WRITE_FILE] => {
                    let target = SourceRevision::read(stream)?;
                    let contents = read_frame(stream)?;
                    if target == capsule.grant() && artifact.is_none() {
                        let result = (tools.write_source)(target.file, None, &contents)?;
                        stream.write_all(&[TOOL_RESULT, WRITTEN])?;
                        write_frame(stream, &result)?;
                        artifact = Some(result);
                        component_passed = false;
                    } else {
                        stream.write_all(&[TOOL_RESULT, DENIED])?;
                    }
                    break;
                }
                [REPLACE_FILE] => {
                    let target = SourceRevision::read(stream)?;
                    let previous = read_frame(stream)?;
                    let contents = read_frame(stream)?;
                    if tools.replace_output
                        && target == capsule.grant()
                        && artifact.as_deref() == Some(previous.as_slice())
                    {
                        let result = (tools.write_source)(target.file, Some(&previous), &contents)?;
                        stream.write_all(&[TOOL_RESULT, WRITTEN])?;
                        write_frame(stream, &result)?;
                        artifact = Some(result);
                        component_passed = false;
                    } else {
                        stream.write_all(&[TOOL_RESULT, DENIED])?;
                    }
                    break;
                }
                [opcode @ (CHECK_COMPONENT | TYPECHECK_COMPONENT)] => {
                    let check = tools
                        .component_check
                        .filter(|check| check.check_opcode() == opcode)
                        .ok_or_else(|| invalid("unauthorized component check"))?;
                    let target = SourceRevision::read(stream)?;
                    let expected = read_frame(stream)?;
                    if check.file() != target.file
                        || target != capsule.grant()
                        || artifact.as_deref() != Some(expected.as_slice())
                    {
                        return Err(invalid("unauthorized component check"));
                    }
                    component_passed = (tools.check_component)(check, &expected)?;
                    stream.write_all(&[opcode, u8::from(component_passed)])?;
                    write_frame(stream, &expected)?;
                    break;
                }
                [READ_SOURCE] => {
                    let target = SourceRevision::read(stream)?;
                    if let Some((_, path)) = staged_source.filter(|(allowed, _)| *allowed == target)
                    {
                        stream.write_all(&[TOOL_RESULT, SOURCE_READ])?;
                        protocol::write_bounded_bytes(stream, &read_staged_source(path)?)?;
                    } else {
                        stream.write_all(&[TOOL_RESULT, DENIED])?;
                    }
                    break;
                }
                [READ_BUNDLE_SOURCE] => {
                    let target = NamedSourceRevision::read(stream)?;
                    if let Some((_, path)) =
                        staged_bundle.iter().find(|(allowed, _)| *allowed == target)
                    {
                        stream.write_all(&[TOOL_RESULT, SOURCE_READ])?;
                        protocol::write_bounded_bytes(stream, &read_staged_source(path)?)?;
                    } else {
                        stream.write_all(&[TOOL_RESULT, DENIED])?;
                    }
                    break;
                }
                [READ_OUTPUT] => {
                    let target = SourceRevision::read(stream)?;
                    if let Some(expected) = artifact.as_ref().filter(|_| target == capsule.grant())
                    {
                        let bytes = (tools.read_output)(target.file)?;
                        if bytes != *expected {
                            return Err(invalid("guest output differs from its confirmed bytes"));
                        }
                        stream.write_all(&[TOOL_RESULT, OUTPUT_READ])?;
                        write_frame(stream, &bytes)?;
                    } else {
                        stream.write_all(&[TOOL_RESULT, DENIED])?;
                    }
                    break;
                }
                [mode @ (COMPLETE | CHECKPOINT)] => {
                    let contents = artifact
                        .ok_or_else(|| invalid("agent completed without a source artifact"))?;
                    if tools.component_check.is_some() && !component_passed {
                        return Err(invalid("current output has no passing component check"));
                    }
                    stream.write_all(&[FINISHED])?;
                    return Ok(if mode == CHECKPOINT {
                        AgentOutcome::Checkpointed(contents)
                    } else if let Some(check) = tools.component_check {
                        AgentOutcome::ComponentChecked(check, contents)
                    } else {
                        AgentOutcome::Completed(contents)
                    });
                }
                [COMMISSION_RESULT] => {
                    if !matches!(protocol::read::<1>(stream)?, [0] | [1]) {
                        return Err(invalid("invalid commission result"));
                    }
                    break;
                }
                [TURN_DENIED] => break,
                [
                    request @ (ARCHIVE_READ
                    | ARCHIVE_SEARCH
                    | CONTRACT_REQUEST
                    | ASSEMBLY_FEEDBACK_REQUEST),
                ] => {
                    let request = KnowledgeRequest::read(request, stream)?;
                    request.write(stream)?;
                    let (accepted, denied, receipt) = request.response();
                    let [response] = protocol::read::<1>(stream)?;
                    if response == accepted {
                        let bytes = protocol::read_bounded_bytes(stream)?;
                        stream.write_all(&[receipt])?;
                        protocol::write_bounded_bytes(stream, &bytes)?;
                    } else if response != denied {
                        return Err(invalid("invalid knowledge result"));
                    }
                    break;
                }
                [CANCEL] => {
                    let source_exists = (tools.source_exists)(capsule.grant().file)?;
                    stream.write_all(&[CANCELLED, u8::from(source_exists)])?;
                    return Ok(AgentOutcome::Cancelled { source_exists });
                }
                [ARCHIVE_PROPOSE] => {
                    let proposal = ArchiveProposal::read(stream)?;
                    stream.write_all(&[ARCHIVE_PROPOSE])?;
                    proposal.write(stream)?;
                    if !matches!(
                        protocol::read::<1>(stream)?,
                        [ARCHIVE_PROPOSAL_STAGED] | [ARCHIVE_DENIED]
                    ) {
                        return Err(invalid("invalid Archive proposal status"));
                    }
                }
                [INFORMATION_REQUEST] => {
                    let request = InformationRequest::read(stream)?;
                    stream.write_all(&[INFORMATION_REQUEST])?;
                    request.write(stream)?;
                    if !matches!(protocol::read::<1>(stream)?, [0] | [1]) {
                        return Err(invalid("invalid information request receipt"));
                    }
                    break;
                }
                _ => return Err(invalid("unexpected agent action or exhausted text budget")),
            }
        }
    }
    Err(invalid("agent exhausted its turn budget"))
}

fn read_staged_source(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)?;
    if !(1..=MAX_FRAME).contains(&bytes.len()) {
        return Err(invalid("staged source exceeds its byte bound or is empty"));
    }
    Ok(bytes)
}

/// Director-side broker entry point. Call only on the authenticated worker stream.
pub fn serve(
    stream: &mut (impl Read + Write),
    capsule: &TaskCapsule,
    provider: &mut impl ModelProvider,
    require_active: impl Fn() -> io::Result<()>,
    acknowledge: impl FnOnce() -> io::Result<()>,
    observe: impl FnMut(&str) -> ControlFlow<()>,
    commission: impl FnMut(u32, SourceRevision) -> io::Result<bool>,
) -> io::Result<AgentOutcome> {
    serve_with_mode(
        stream,
        (capsule, None),
        provider,
        require_active,
        acknowledge,
        observe,
        BrokerTools {
            component_check: None,
            replace_output: false,
            commission,
            knowledge: deny_knowledge,
            archive_proposal: deny_archive_proposal,
            information_request: deny_information_request,
        },
    )
}

pub fn serve_with_tools<S: Read + Write>(
    stream: &mut S,
    assignment: (&TaskCapsule, Option<AgentMode<'_>>),
    provider: &mut impl ModelProvider,
    require_active: impl Fn() -> io::Result<()>,
    acknowledge: impl FnOnce() -> io::Result<()>,
    observe: impl FnMut(&str) -> ControlFlow<()>,
    tools: BrokerTools<
        impl FnMut(u32, SourceRevision) -> io::Result<bool>,
        impl FnMut(&mut S, KnowledgeRequest) -> io::Result<Option<Vec<u8>>>,
        impl FnMut(ArchiveProposal) -> io::Result<bool>,
        impl FnMut(InformationRequest) -> io::Result<bool>,
    >,
) -> io::Result<AgentOutcome> {
    serve_with_mode(
        stream,
        assignment,
        provider,
        require_active,
        acknowledge,
        observe,
        tools,
    )
}

pub fn serve_recovery(
    stream: &mut (impl Read + Write),
    capsule: &TaskCapsule,
    mode: AgentMode<'_>,
    component_check: Option<ComponentCheck>,
    provider: &mut impl ModelProvider,
    require_active: impl Fn() -> io::Result<()>,
    acknowledge: impl FnOnce() -> io::Result<()>,
) -> io::Result<AgentOutcome> {
    serve_with_mode(
        stream,
        (capsule, Some(mode)),
        provider,
        require_active,
        acknowledge,
        |_| ControlFlow::Continue(()),
        BrokerTools {
            component_check,
            replace_output: false,
            commission: |_, _| Ok(false),
            knowledge: deny_knowledge,
            archive_proposal: deny_archive_proposal,
            information_request: deny_information_request,
        },
    )
}

pub struct BrokerTools<C, A, P, I> {
    pub replace_output: bool,
    pub component_check: Option<ComponentCheck>,
    pub commission: C,
    pub knowledge: A,
    pub archive_proposal: P,
    pub information_request: I,
}

pub struct GuestTools<W, R, E, C> {
    pub replace_output: bool,
    pub component_check: Option<ComponentCheck>,
    pub write_source: W,
    pub read_output: R,
    pub source_exists: E,
    pub check_component: C,
}

fn deny_information_request(_: InformationRequest) -> io::Result<bool> {
    Ok(false)
}

fn deny_knowledge<S>(_: &mut S, _: KnowledgeRequest) -> io::Result<Option<Vec<u8>>> {
    Ok(None)
}

fn deny_archive_proposal(_: ArchiveProposal) -> io::Result<bool> {
    Ok(false)
}

fn serve_with_mode<S: Read + Write>(
    stream: &mut S,
    assignment: (&TaskCapsule, Option<AgentMode<'_>>),
    provider: &mut impl ModelProvider,
    require_active: impl Fn() -> io::Result<()>,
    acknowledge: impl FnOnce() -> io::Result<()>,
    observe: impl FnMut(&str) -> ControlFlow<()>,
    tools: BrokerTools<
        impl FnMut(u32, SourceRevision) -> io::Result<bool>,
        impl FnMut(&mut S, KnowledgeRequest) -> io::Result<Option<Vec<u8>>>,
        impl FnMut(ArchiveProposal) -> io::Result<bool>,
        impl FnMut(InformationRequest) -> io::Result<bool>,
    >,
) -> io::Result<AgentOutcome> {
    NativeRuntime {
        assignment,
        provider,
        require_active,
        acknowledge,
        observe,
        tools,
    }
    .dispatch(stream)
}

struct NativeRuntime<'a, Provider, Gate, Acknowledge, Observe, Tools> {
    assignment: (&'a TaskCapsule, Option<AgentMode<'a>>),
    provider: &'a mut Provider,
    require_active: Gate,
    acknowledge: Acknowledge,
    observe: Observe,
    tools: Tools,
}

impl<S, Provider, Gate, Acknowledge, Observe, C, A, P, I> AgentRuntime<S>
    for NativeRuntime<'_, Provider, Gate, Acknowledge, Observe, BrokerTools<C, A, P, I>>
where
    S: Read + Write,
    Provider: ModelProvider,
    Gate: Fn() -> io::Result<()>,
    Acknowledge: FnOnce() -> io::Result<()>,
    Observe: FnMut(&str) -> ControlFlow<()>,
    C: FnMut(u32, SourceRevision) -> io::Result<bool>,
    A: FnMut(&mut S, KnowledgeRequest) -> io::Result<Option<Vec<u8>>>,
    P: FnMut(ArchiveProposal) -> io::Result<bool>,
    I: FnMut(InformationRequest) -> io::Result<bool>,
{
    type Output = AgentOutcome;
    type Error = io::Error;

    fn dispatch(self, stream: &mut S) -> io::Result<AgentOutcome> {
        dispatch_native_session(
            stream,
            self.assignment,
            self.provider,
            self.require_active,
            self.acknowledge,
            self.observe,
            self.tools,
        )
    }
}

fn dispatch_native_session<S: Read + Write>(
    stream: &mut S,
    assignment: (&TaskCapsule, Option<AgentMode<'_>>),
    provider: &mut impl ModelProvider,
    require_active: impl Fn() -> io::Result<()>,
    acknowledge: impl FnOnce() -> io::Result<()>,
    mut observe: impl FnMut(&str) -> ControlFlow<()>,
    mut tools: BrokerTools<
        impl FnMut(u32, SourceRevision) -> io::Result<bool>,
        impl FnMut(&mut S, KnowledgeRequest) -> io::Result<Option<Vec<u8>>>,
        impl FnMut(ArchiveProposal) -> io::Result<bool>,
        impl FnMut(InformationRequest) -> io::Result<bool>,
    >,
) -> io::Result<AgentOutcome> {
    let (capsule, mode) = assignment;
    let resume = match mode {
        Some(AgentMode::Resume(bytes)) => Some(bytes),
        _ => None,
    };
    let source = match mode {
        Some(AgentMode::WithSource(target, bytes)) => Some((target, bytes)),
        _ => None,
    };
    let (bundle, searchable) = match mode {
        Some(AgentMode::WithBundle(entries)) => (Some(entries), &[][..]),
        Some(AgentMode::WithSearchableBundle(entries, allowed)) => (Some(entries), allowed),
        _ => (None, &[][..]),
    };
    let complete = if matches!(mode, Some(AgentMode::Capture)) {
        CHECKPOINT
    } else {
        COMPLETE
    };
    require_active()?;
    if tools.replace_output {
        stream.write_all(&[RUN_AGENT_EDITABLE])?;
    }
    if let Some(check) = tools.component_check {
        stream.write_all(&[check.launch_opcode()])?;
    }
    stream.write_all(&[match (source, resume, bundle) {
        (Some(_), _, _) => RUN_AGENT_WITH_SOURCE,
        (_, Some(_), _) => RESUME_AGENT,
        (_, _, Some(_)) => RUN_AGENT_WITH_BUNDLE,
        _ => RUN_AGENT,
    }])?;
    if let Some((target, bytes)) = source {
        target.write(stream)?;
        protocol::write_bounded_bytes(stream, bytes)?;
    }
    if let Some(entries) = bundle {
        source_bundle::write(stream, entries)?;
    }
    capsule.write(stream)?;
    if let Some(bytes) = resume {
        protocol::write_bounded_bytes(stream, bytes)?;
    }
    protocol::expect(stream, CAPSULE_RECEIPT)?;
    if TaskCapsule::read(stream)? != *capsule {
        return Err(invalid("guest did not acknowledge the issued task capsule"));
    }
    if let Some((_, bytes)) = source
        && protocol::read_bounded_bytes(stream)? != bytes
    {
        return Err(invalid("guest did not acknowledge the exact source input"));
    }
    if let Some(approved) = bundle {
        let received = source_bundle::read(stream)?;
        if received.len() != approved.len()
            || !received
                .iter()
                .zip(approved)
                .all(|((target, body), (expected, bytes))| target == *expected && body == *bytes)
        {
            return Err(invalid("guest did not acknowledge the exact source bundle"));
        }
    }
    let mut result = if let Some(bytes) = resume {
        let received = protocol::read_bounded_bytes(stream)?;
        if received != bytes {
            return Err(invalid("guest restored different checkpoint bytes"));
        }
        Some(ToolResult::Written(received))
    } else {
        None
    };
    let mut artifact = resume.map(<[u8]>::to_vec);
    let mut component_passed = false;
    acknowledge()?;
    for turn in 1..=MAX_TURNS {
        require_active()?;
        // Issued only after the preceding tool exchange has been verified.
        // The random challenge prevents a guest from prequeuing the next request.
        let mut offer = [0; TURN_FRAME_LEN];
        offer[..2].copy_from_slice(&[TURN_OFFER, turn]);
        getrandom::fill(&mut offer[2..]).map_err(|error| {
            io::Error::other(format!("generate inference turn challenge: {error}"))
        })?;
        stream.write_all(&offer)?;
        protocol::expect(stream, TURN_REQUEST)?;
        if protocol::read::<1>(stream)? != [turn]
            || protocol::read::<TURN_NONCE_LEN>(stream)? != offer[2..]
        {
            return Err(invalid("unexpected inference turn request"));
        }
        require_active()?;
        let mut deltas = 0;
        let mut action = None;
        let mut requested_commission = None;
        let mut requested_knowledge = None;
        let mut requested_bundle_source = None;
        let mut named_source_matches = None;
        let mut requested_write = None;
        let mut requested_output_excerpt = None;
        let mut archive_proposal = None;
        let mut information_request = None;
        let mut cancelled = false;
        let streamed = provider.stream(
            ModelInput {
                capsule,
                previous_result: result.as_ref(),
            },
            &mut |event| {
                require_active()?;
                if cancelled {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                if action.is_some() {
                    return Err(invalid("provider emitted an event after its action"));
                }
                match event {
                    ModelEvent::Text(text) if deltas < MAX_TEXT_DELTAS => {
                        stream.write_all(&[TEXT])?;
                        write_frame(stream, text.as_bytes())?;
                        deltas += 1;
                        if observe(text).is_break() {
                            cancelled = true;
                            return Err(io::ErrorKind::Interrupted.into());
                        }
                    }
                    ModelEvent::Text(_) => {
                        return Err(invalid("provider exhausted its text budget"));
                    }
                    ModelEvent::WriteFile { target, contents } => {
                        if target == capsule.grant() && artifact.is_none() {
                            stream.write_all(&[WRITE_FILE])?;
                            target.write(stream)?;
                            write_frame(stream, contents)?;
                            requested_write = Some(contents.to_vec());
                            action = Some(WRITE_FILE);
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::ReplaceFile {
                        target,
                        previous,
                        contents,
                    } => {
                        if tools.replace_output
                            && target == capsule.grant()
                            && artifact.as_deref() == Some(previous)
                        {
                            send_replacement(stream, target, previous, contents)?;
                            requested_write = Some(contents.to_vec());
                            action = Some(REPLACE_FILE);
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::PatchOutput {
                        target,
                        base_digest,
                        find,
                        replacement,
                    } => {
                        if tools.replace_output
                            && target == capsule.grant()
                            && let Some(previous) = artifact.as_deref()
                            && let Some(patched) =
                                patch_exact_output(previous, base_digest, find, replacement)
                        {
                            send_replacement(stream, target, previous, &patched)?;
                            requested_write = Some(patched);
                            action = Some(REPLACE_FILE);
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::CheckComponent(check, target) => {
                        if let Some(bytes) = artifact.as_ref()
                            && tools.component_check == Some(check)
                            && check.file() == target.file
                            && target == capsule.grant()
                        {
                            stream.write_all(&[check.check_opcode()])?;
                            target.write(stream)?;
                            write_frame(stream, bytes)?;
                            action = Some(check.check_opcode());
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::ReadSource(target) => {
                        if source.is_some_and(|(allowed, _)| allowed == target) {
                            stream.write_all(&[READ_SOURCE])?;
                            target.write(stream)?;
                            action = Some(READ_SOURCE);
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::ReadBundleSource(target) => {
                        if let Some((allowed, bytes)) = bundle.and_then(|entries| {
                            entries.iter().find(|(allowed, _)| *allowed == target)
                        }) {
                            requested_bundle_source = Some((*allowed, *bytes));
                            stream.write_all(&[READ_BUNDLE_SOURCE])?;
                            target.write(stream)?;
                            action = Some(READ_BUNDLE_SOURCE);
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::SearchNamedSource(target, literal) => {
                        if searchable.contains(target)
                            && let Some((_, bytes)) = bundle.and_then(|entries| {
                                entries.iter().find(|(allowed, _)| *allowed == target)
                            })
                            && let Some(matches) =
                                source_bundle::search_literal_lines(bytes, literal)
                        {
                            named_source_matches =
                                Some(ToolResult::NamedSourceMatches(target.clone(), matches));
                            action = Some(SEARCH_NAMED_SOURCE);
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::ReadOutput(target) => {
                        if target == capsule.grant() && artifact.is_some() {
                            stream.write_all(&[READ_OUTPUT])?;
                            target.write(stream)?;
                            action = Some(READ_OUTPUT);
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::ReadOutputLines(target, range) => {
                        if tools.replace_output
                            && target == capsule.grant()
                            && let Some(excerpt) =
                                artifact.as_deref().and_then(|bytes| range.select(bytes))
                        {
                            // Use the existing full guest receipt to verify the
                            // exact current output before releasing the excerpt.
                            stream.write_all(&[READ_OUTPUT])?;
                            target.write(stream)?;
                            requested_output_excerpt = Some(excerpt);
                            action = Some(READ_OUTPUT);
                        } else {
                            action = Some(DENIED);
                        }
                    }
                    ModelEvent::ListWorkspace => action = Some(LIST_WORKSPACE),
                    ModelEvent::DenyTool => action = Some(DENIED),
                    ModelEvent::Complete => {
                        if tools.component_check.is_some() && !component_passed {
                            return Err(invalid("current output has no passing component check"));
                        }
                        stream.write_all(&[complete])?;
                        action = Some(complete);
                    }
                    ModelEvent::CompleteWithArchiveProposal { base, markdown } => {
                        if tools.component_check.is_some()
                            || complete != COMPLETE
                            || !matches!(
                                result,
                                Some(
                                    ToolResult::Written(_)
                                        | ToolResult::Output(..)
                                        | ToolResult::OutputLines(..)
                                )
                            )
                        {
                            return Err(invalid(
                                "Archive proposal requires a completed source write",
                            ));
                        }
                        if markdown.trim().is_empty() || markdown.len() > MAX_FRAME {
                            return Err(invalid("Archive proposal exceeds its text bounds"));
                        }
                        archive_proposal = Some(ArchiveProposal {
                            base,
                            markdown: markdown.to_owned(),
                        });
                        action = Some(ARCHIVE_PROPOSE);
                    }
                    ModelEvent::Commission { assignment, grant } => {
                        requested_commission = Some((assignment, grant));
                        action = Some(COMMISSION_RESULT);
                    }
                    ModelEvent::ReadArchive(reference) => {
                        requested_knowledge = Some(KnowledgeRequest::Archive(reference));
                        action = Some(ARCHIVE_READ);
                    }
                    ModelEvent::SearchArchive(term) => {
                        protocol::validate_archive_query(term)?;
                        requested_knowledge =
                            Some(KnowledgeRequest::ArchiveSearch(term.to_owned()));
                        action = Some(ARCHIVE_SEARCH);
                    }
                    ModelEvent::RequestClearance(source) => {
                        requested_knowledge = Some(KnowledgeRequest::Clearance(source));
                        action = Some(CONTRACT_REQUEST);
                    }
                    ModelEvent::RequestAssemblyFeedback(run) => {
                        requested_knowledge = Some(KnowledgeRequest::AssemblyFeedback(run));
                        action = Some(ASSEMBLY_FEEDBACK_REQUEST);
                    }
                    ModelEvent::RequestInformation {
                        necessity,
                        minimum_answer,
                    } => {
                        let request = InformationRequest {
                            necessity: necessity.to_owned(),
                            minimum_answer: minimum_answer.to_owned(),
                        };
                        if !request.is_valid() {
                            return Err(invalid("information request exceeds its text bounds"));
                        }
                        information_request = Some(request);
                        action = Some(INFORMATION_REQUEST);
                    }
                }
                Ok(())
            },
        );
        if cancelled {
            return cancel(stream);
        }
        streamed?;
        require_active()?;
        match action {
            Some(INFORMATION_REQUEST) => {
                let request =
                    information_request.ok_or_else(|| invalid("missing information request"))?;
                stream.write_all(&[INFORMATION_REQUEST])?;
                request.write(stream)?;
                protocol::expect(stream, INFORMATION_REQUEST)?;
                let echoed = InformationRequest::read(stream)?;
                if echoed != request {
                    return Err(invalid("guest changed the information request"));
                }
                require_active()?;
                let recorded = (tools.information_request)(echoed)?;
                stream.write_all(&[u8::from(recorded)])?;
                result = Some(if recorded {
                    ToolResult::InformationRequestRecorded
                } else {
                    ToolResult::Denied
                });
            }
            Some(COMMISSION_RESULT) => {
                let (assignment, grant) =
                    requested_commission.ok_or_else(|| invalid("missing commission request"))?;
                let accepted = (tools.commission)(assignment, grant)?;
                stream.write_all(&[COMMISSION_RESULT, u8::from(accepted)])?;
                result = Some(if accepted {
                    ToolResult::CommissionAccepted
                } else {
                    ToolResult::Denied
                });
            }
            Some(
                opcode @ (ARCHIVE_READ
                | ARCHIVE_SEARCH
                | CONTRACT_REQUEST
                | ASSEMBLY_FEEDBACK_REQUEST),
            ) => {
                let reference =
                    requested_knowledge.ok_or_else(|| invalid("missing knowledge request"))?;
                reference.write(stream)?;
                protocol::expect(stream, opcode)?;
                if KnowledgeRequest::read(opcode, stream)? != reference {
                    return Err(invalid("guest changed the approved request selector"));
                }
                require_active()?;
                let denied = reference.response().1;
                result = Some(match (tools.knowledge)(stream, reference)? {
                    Some(bytes) => match opcode {
                        ARCHIVE_READ => ToolResult::Archive(bytes),
                        ARCHIVE_SEARCH => ToolResult::ArchiveMatches(bytes),
                        ASSEMBLY_FEEDBACK_REQUEST => ToolResult::AssemblyFeedback(bytes),
                        _ => ToolResult::Clearance(bytes),
                    },
                    None => {
                        stream.write_all(&[denied])?;
                        ToolResult::Denied
                    }
                });
            }
            Some(DENIED) => {
                stream.write_all(&[TURN_DENIED])?;
                result = Some(ToolResult::Denied);
            }
            Some(SEARCH_NAMED_SOURCE) => {
                stream.write_all(&[TURN_DENIED])?;
                require_active()?;
                result = named_source_matches;
            }
            Some(LIST_WORKSPACE) => {
                // End the turn without asking the guest to list any paths.
                stream.write_all(&[TURN_DENIED])?;
                result = Some(ToolResult::Workspace(WorkspaceInventory {
                    source: source.map(|(target, _)| target),
                    named_sources: bundle
                        .into_iter()
                        .flatten()
                        .map(|(target, _)| (*target).clone())
                        .collect(),
                    output: artifact.as_ref().map(|_| capsule.grant()),
                }));
            }
            Some(opcode @ (READ_SOURCE | READ_BUNDLE_SOURCE)) => {
                protocol::expect(stream, TOOL_RESULT)?;
                protocol::expect(stream, SOURCE_READ)?;
                let bytes = protocol::read_bounded_bytes(stream)?;
                result = Some(match opcode {
                    READ_SOURCE if source.is_some_and(|(_, approved)| approved == bytes) => {
                        ToolResult::Source(bytes)
                    }
                    READ_BUNDLE_SOURCE => match requested_bundle_source {
                        Some((target, approved)) if approved == bytes => {
                            ToolResult::NamedSource(target.clone(), bytes)
                        }
                        _ => {
                            return Err(invalid(
                                "guest returned different named source input bytes",
                            ));
                        }
                    },
                    _ => return Err(invalid("guest returned different source input bytes")),
                });
            }
            Some(WRITE_FILE | REPLACE_FILE) => {
                match protocol::read::<1>(stream)? {
                    [protocol::GUEST_ARTIFACT_HARDLINK_PROBE] => {
                        return Err(invalid("guest denied synthetic hard-linked artifact"));
                    }
                    [TOOL_RESULT] => {}
                    _ => return Err(invalid("unexpected broker opcode")),
                }
                protocol::expect(stream, WRITTEN)?;
                let bytes = read_frame(stream)?;
                if requested_write.as_ref() != Some(&bytes) {
                    return Err(invalid(
                        "guest returned different bytes for the approved write",
                    ));
                }
                artifact = Some(bytes.clone());
                component_passed = false;
                result = Some(ToolResult::Written(bytes));
            }
            Some(READ_OUTPUT) => {
                protocol::expect(stream, TOOL_RESULT)?;
                protocol::expect(stream, OUTPUT_READ)?;
                let bytes = read_frame(stream)?;
                if artifact.as_ref() != Some(&bytes) {
                    return Err(invalid("output read receipt differs from current output"));
                }
                require_active()?;
                result = Some(match requested_output_excerpt {
                    Some(excerpt) => ToolResult::OutputLines(capsule.grant(), excerpt),
                    None => ToolResult::Output(capsule.grant(), bytes),
                });
            }
            Some(opcode @ (CHECK_COMPONENT | TYPECHECK_COMPONENT)) => {
                protocol::expect(stream, opcode)?;
                let [status] = protocol::read(stream)?;
                let checked = read_frame(stream)?;
                if status > 1 || artifact.as_ref() != Some(&checked) {
                    return Err(invalid(
                        "component check receipt differs from current output",
                    ));
                }
                require_active()?;
                component_passed = status == 1;
                result = Some(ToolResult::ComponentChecked(component_passed));
            }
            Some(COMPLETE | CHECKPOINT | ARCHIVE_PROPOSE) => {
                if let Some(check) = tools.component_check
                    && component_passed
                {
                    protocol::expect(stream, FINISHED)?;
                    let bytes = artifact.ok_or_else(|| invalid("missing checked output"))?;
                    return Ok(if complete == CHECKPOINT {
                        AgentOutcome::Checkpointed(bytes)
                    } else {
                        AgentOutcome::ComponentChecked(check, bytes)
                    });
                }
                let contents = match result {
                    Some(ToolResult::Written(bytes) | ToolResult::Output(_, bytes)) => Some(bytes),
                    Some(ToolResult::OutputLines(..)) => artifact,
                    Some(ToolResult::Workspace(inventory))
                        if inventory.output == Some(capsule.grant()) =>
                    {
                        artifact
                    }
                    _ => None,
                };
                let contents = contents.ok_or_else(|| {
                    invalid("broker completed without a successful artifact result")
                })?;
                if let Some(proposal) = archive_proposal {
                    stream.write_all(&[ARCHIVE_PROPOSE])?;
                    proposal.write(stream)?;
                    protocol::expect(stream, ARCHIVE_PROPOSE)?;
                    let echoed = ArchiveProposal::read(stream)?;
                    if echoed != proposal {
                        return Err(invalid("guest changed the Archive proposal"));
                    }
                    require_active()?;
                    let status = if (tools.archive_proposal)(echoed)? {
                        ARCHIVE_PROPOSAL_STAGED
                    } else {
                        ARCHIVE_DENIED
                    };
                    stream.write_all(&[status, COMPLETE])?;
                }
                protocol::expect(stream, FINISHED)?;
                return Ok(if complete == COMPLETE {
                    AgentOutcome::Completed(contents)
                } else {
                    AgentOutcome::Checkpointed(contents)
                });
            }
            _ => return Err(invalid("provider ended its turn without an action")),
        }
    }
    Err(invalid("broker exhausted its turn budget"))
}

pub fn cancel(stream: &mut (impl Read + Write)) -> io::Result<AgentOutcome> {
    stream.write_all(&[CANCEL])?;
    protocol::expect(stream, CANCELLED)?;
    let source_exists = match protocol::read::<1>(stream)? {
        [0] => false,
        [1] => true,
        _ => return Err(invalid("invalid cancellation acknowledgement")),
    };
    Ok(AgentOutcome::Cancelled { source_exists })
}

fn send_replacement(
    stream: &mut impl Write,
    target: SourceRevision,
    previous: &[u8],
    contents: &[u8],
) -> io::Result<()> {
    stream.write_all(&[REPLACE_FILE])?;
    target.write(stream)?;
    write_frame(stream, previous)?;
    write_frame(stream, contents)
}

fn patch_exact_output(
    base: &[u8],
    digest: [u8; 32],
    find: &str,
    replacement: &str,
) -> Option<Vec<u8>> {
    if !(1..=MAX_FRAME).contains(&base.len())
        || !(1..=MAX_FRAME).contains(&find.len())
        || replacement.len() > MAX_FRAME
        || !verified_patch_base(base, digest)
    {
        return None;
    }
    let base = std::str::from_utf8(base).ok()?;
    let start = base.find(find)?;
    // Search again from the next character boundary to catch overlapping matches.
    let next = start + find.chars().next()?.len_utf8();
    if base[next..].contains(find) {
        return None;
    }
    let size = base.len() - find.len() + replacement.len();
    if !(1..=MAX_FRAME).contains(&size) {
        return None;
    }
    let mut patched = Vec::with_capacity(size);
    patched.extend_from_slice(&base.as_bytes()[..start]);
    patched.extend_from_slice(replacement.as_bytes());
    patched.extend_from_slice(&base.as_bytes()[start + find.len()..]);
    Some(patched)
}

fn verified_patch_base(base: &[u8], expected: [u8; 32]) -> bool {
    host_output_digest(base) == Some(expected)
}

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
fn host_output_digest(bytes: &[u8]) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    Some(Sha256::digest(bytes).into())
}

// The musl guest uses the existing full read and exact replacement opcodes.
// The host broker alone derives hashes and excerpts.
#[cfg(not(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos")))]
fn host_output_digest(_: &[u8]) -> Option<[u8; 32]> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{
        prelude::*,
        test_runner::{Config, RngSeed},
    };

    proptest! {
        #![proptest_config(Config {
            cases: 64,
            rng_seed: RngSeed::Fixed(0xa51_b00c),
            failure_persistence: None,
            ..Config::default()
        })]

        #[test]
        fn property_broker_admits_exact_receipts_and_only_the_granted_write(
            assignment in 1..u32::MAX, revision in 1..u32::MAX,
            brief in "[a-z]{1,24}", change in 0..5u8,
            payload in prop::collection::vec(any::<u8>(), 1..40),
        ) {
            struct Provider<'a> {
                assigned: &'a TaskCapsule,
                payload: &'a [u8],
                calls: u8,
            }

            impl ModelProvider for Provider<'_> {
                fn stream(
                    &mut self,
                    input: ModelInput<'_>,
                    emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
                ) -> io::Result<()> {
                    assert_eq!(input.capsule, self.assigned);
                    let grant = self.assigned.grant();
                    let action = match self.calls {
                        0 => {
                            assert!(input.previous_result.is_none());
                            ModelEvent::WriteFile {
                                target: SourceRevision { revision: grant.revision + 1, ..grant },
                                contents: b"unapproved source",
                            }
                        }
                        1 => {
                            assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                            ModelEvent::WriteFile { target: grant, contents: self.payload }
                        }
                        2 => {
                            assert_eq!(input.previous_result, Some(&ToolResult::Written(self.payload.to_vec())));
                            ModelEvent::Complete
                        }
                        _ => panic!("broker called model after completion"),
                    };
                    self.calls += 1;
                    emit(action)
                }
            }

            let grant = SourceRevision { file: SourceFile::Clamp, revision };
            let assigned = TaskCapsule::new(assignment, grant, &brief)?;
            let receipt = match change {
                1 => TaskCapsule::new(assignment + 1, grant, &brief)?,
                2 => TaskCapsule::new(assignment, SourceRevision { revision: revision + 1, ..grant }, &brief)?,
                3 => TaskCapsule::new(assignment, SourceRevision { file: SourceFile::Invert, ..grant }, &brief)?,
                4 => TaskCapsule::new(assignment, grant, &format!("{brief} altered"))?,
                _ => TaskCapsule::new(assignment, grant, &brief)?,
            };
            let mut input = vec![CAPSULE_RECEIPT];
            receipt.write(&mut input)?;
            input.extend([TOOL_RESULT, WRITTEN]);
            write_frame(&mut input, &payload)?;
            input.push(FINISHED);
            let mut stream = Conversation::new(&input);
            let mut provider = Provider { assigned: &assigned, payload: &payload, calls: 0 };
            let mut acknowledged = false;
            let result = serve(
                &mut stream, &assigned, &mut provider, || Ok(()), || { acknowledged = true; Ok(()) },
                |_| ControlFlow::Continue(()), |_, _| panic!("unexpected Commission"),
            );
            let mut expected = vec![RUN_AGENT];
            assigned.write(&mut expected)?;
            if change == 0 {
                prop_assert!(acknowledged);
                prop_assert_eq!(provider.calls, 3);
                prop_assert_eq!(result?, AgentOutcome::Completed(payload.clone()));
                prop_assert_eq!(stream.turn_offers.len(), 3);
                expected.extend([TURN_DENIED, WRITE_FILE]);
                grant.write(&mut expected)?;
                write_frame(&mut expected, &payload)?;
                expected.push(COMPLETE);
            } else {
                prop_assert!(!acknowledged);
                prop_assert_eq!(provider.calls, 0);
                prop_assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
            }
            prop_assert_eq!(stream.output, expected);
        }
    }

    fn capsule() -> TaskCapsule {
        TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "approved brief",
        )
        .unwrap()
    }

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    #[test]
    fn exact_patch_rejects_stale_nonunique_or_out_of_bounds_edits() {
        use sha2::{Digest, Sha256};
        let edit = |base: &str, find: &str, replacement: &str| {
            patch_exact_output(
                base.as_bytes(),
                Sha256::digest(base.as_bytes()).into(),
                find,
                replacement,
            )
        };
        assert_eq!(
            edit("before é after", "é", "ü").as_deref(),
            Some("before ü after".as_bytes())
        );
        assert_eq!(
            edit("before old after", "old ", "").as_deref(),
            Some(b"before after".as_slice())
        );
        assert!(patch_exact_output(b"before after", [0; 32], "before", "now").is_none());
        assert!(edit("ababa", "aba", "new").is_none());
        assert!(edit("ééé", "éé", "new").is_none());
        assert!(edit("before after", "missing", "new").is_none());
        assert!(edit("before after", "", "new").is_none());
        assert!(edit("replace all", "replace all", "").is_none());
        assert!(edit("before after", "before", &"x".repeat(MAX_FRAME)).is_none());
    }

    #[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
    #[test]
    fn broker_patches_only_the_granted_output_and_checks_the_exact_receipt() -> io::Result<()> {
        use sha2::{Digest, Sha256};
        const BEFORE: &[u8] = b"ababa\nunique old\n";
        const AFTER: &[u8] = b"ababa\nunique new\n";
        struct Provider(u8);
        impl ModelProvider for Provider {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                let target = input.capsule.grant();
                let digest = Sha256::digest(BEFORE).into();
                let patch = |target, base_digest, find| ModelEvent::PatchOutput {
                    target,
                    base_digest,
                    find,
                    replacement: "new",
                };
                let event = match self.0 {
                    0 => ModelEvent::WriteFile {
                        target,
                        contents: BEFORE,
                    },
                    1 => patch(target, [0; 32], "old"),
                    2 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        patch(
                            SourceRevision {
                                file: SourceFile::Invert,
                                ..target
                            },
                            digest,
                            "old",
                        )
                    }
                    3 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        patch(target, digest, "aba")
                    }
                    4 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        patch(target, digest, "old")
                    }
                    5 => {
                        assert_eq!(
                            input.previous_result,
                            Some(&ToolResult::Written(AFTER.to_vec()))
                        );
                        ModelEvent::Complete
                    }
                    _ => panic!("unexpected patch test turn"),
                };
                self.0 += 1;
                emit(event)
            }
        }
        let assigned = capsule();
        for receipt in [AFTER, b"altered output"] {
            let mut input = vec![CAPSULE_RECEIPT];
            assigned.write(&mut input)?;
            input.extend([TOOL_RESULT, WRITTEN]);
            write_frame(&mut input, BEFORE)?;
            input.extend([TOOL_RESULT, WRITTEN]);
            write_frame(&mut input, receipt)?;
            input.push(FINISHED);
            let mut stream = Conversation::new(&input);
            let mut provider = Provider(0);
            let outcome = serve_with_tools(
                &mut stream,
                (&assigned, None),
                &mut provider,
                || Ok(()),
                || Ok(()),
                |_| ControlFlow::Continue(()),
                BrokerTools {
                    replace_output: true,
                    component_check: None,
                    commission: |_, _| Ok(false),
                    knowledge: deny_knowledge,
                    archive_proposal: deny_archive_proposal,
                    information_request: deny_information_request,
                },
            );
            let mut expected = vec![RUN_AGENT_EDITABLE, RUN_AGENT];
            assigned.write(&mut expected)?;
            expected.push(WRITE_FILE);
            assigned.grant().write(&mut expected)?;
            write_frame(&mut expected, BEFORE)?;
            expected.extend([TURN_DENIED, TURN_DENIED, TURN_DENIED, REPLACE_FILE]);
            assigned.grant().write(&mut expected)?;
            write_frame(&mut expected, BEFORE)?;
            write_frame(&mut expected, AFTER)?;
            if receipt == AFTER {
                expected.push(COMPLETE);
                assert_eq!(outcome?, AgentOutcome::Completed(AFTER.to_vec()));
                assert_eq!(provider.0, 6);
            } else {
                assert_eq!(
                    outcome.unwrap_err().to_string(),
                    "guest returned different bytes for the approved write"
                );
                assert_eq!(provider.0, 5);
            }
            assert_eq!(stream.output, expected);
        }
        Ok(())
    }

    #[test]
    fn workspace_inventory_uses_only_acknowledged_selectors_and_output() -> io::Result<()> {
        const OUTPUT: &[u8] = b"confirmed artifact";
        struct Provider<'a> {
            turn: u8,
            source: &'a NamedSourceRevision,
            restored: bool,
        }
        impl ModelProvider for Provider<'_> {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                let grant = input.capsule.grant();
                let inventory = |confirmed| {
                    ToolResult::Workspace(WorkspaceInventory {
                        source: None,
                        named_sources: if self.restored {
                            Vec::new()
                        } else {
                            vec![self.source.clone()]
                        },
                        output: if confirmed { Some(grant) } else { None },
                    })
                };
                let action = match (self.restored, self.turn) {
                    (_, 0) => ModelEvent::ListWorkspace,
                    (false, 1) => {
                        assert_eq!(input.previous_result, Some(&inventory(false)));
                        ModelEvent::WriteFile {
                            target: grant,
                            contents: OUTPUT,
                        }
                    }
                    (false, 2) => ModelEvent::ListWorkspace,
                    (false, 3) | (true, 1) => {
                        assert_eq!(input.previous_result, Some(&inventory(true)));
                        ModelEvent::Complete
                    }
                    _ => panic!("unexpected workspace test turn"),
                };
                self.turn += 1;
                emit(action)
            }
        }
        let assigned = capsule();
        let source = NamedSourceRevision::new("approved.rs", 3)?;
        let approved: [SourceEntry<'_>; 1] = [(&source, b"approved source bytes")];
        for restored in [false, true] {
            let mut input = vec![CAPSULE_RECEIPT];
            let mut expected = vec![if restored {
                RESUME_AGENT
            } else {
                RUN_AGENT_WITH_BUNDLE
            }];
            assigned.write(&mut input)?;
            let mode = if restored {
                assigned.write(&mut expected)?;
                protocol::write_bounded_bytes(&mut expected, OUTPUT)?;
                protocol::write_bounded_bytes(&mut input, OUTPUT)?;
                expected.extend([TURN_DENIED, COMPLETE]);
                AgentMode::Resume(OUTPUT)
            } else {
                source_bundle::write(&mut expected, &approved)?;
                assigned.write(&mut expected)?;
                source_bundle::write(&mut input, &approved)?;
                input.extend([TOOL_RESULT, WRITTEN]);
                write_frame(&mut input, OUTPUT)?;
                expected.extend([TURN_DENIED, WRITE_FILE]);
                assigned.grant().write(&mut expected)?;
                write_frame(&mut expected, OUTPUT)?;
                expected.extend([TURN_DENIED, COMPLETE]);
                AgentMode::WithBundle(&approved)
            };
            input.push(FINISHED);
            let mut channel = Conversation::new(&input);
            let mut provider = Provider {
                turn: 0,
                source: &source,
                restored,
            };
            let outcome = serve_recovery(
                &mut channel,
                &assigned,
                mode,
                None,
                &mut provider,
                || Ok(()),
                || Ok(()),
            )?;
            assert_eq!(outcome, AgentOutcome::Completed(OUTPUT.to_vec()));
            assert_eq!(channel.output, expected);
        }
        let mut forged = vec![CAPSULE_RECEIPT];
        assigned.write(&mut forged)?;
        protocol::write_bounded_bytes(&mut forged, b"unconfirmed restored object")?;
        let mut channel = Conversation::new(&forged);
        let mut provider = Provider {
            turn: 0,
            source: &source,
            restored: true,
        };
        let error = serve_recovery(
            &mut channel,
            &assigned,
            AgentMode::Resume(OUTPUT),
            None,
            &mut provider,
            || Ok(()),
            || panic!("invalid restore was acknowledged"),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "guest restored different checkpoint bytes"
        );
        assert_eq!(provider.turn, 0);
        Ok(())
    }

    #[test]
    fn broker_typecheck_requires_the_reviewed_preset_and_exact_receipt() -> io::Result<()> {
        const OUTPUT: &[u8] = b"typed output";
        struct Provider(u8);
        impl ModelProvider for Provider {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                let target = input.capsule.grant();
                let action = match self.0 {
                    0 => ModelEvent::CheckComponent(ComponentCheck::RustcTypecheck, target),
                    1 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::WriteFile {
                            target,
                            contents: OUTPUT,
                        }
                    }
                    2 => ModelEvent::CheckComponent(ComponentCheck::ClampConst, target),
                    3 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::CheckComponent(
                            ComponentCheck::RustcTypecheck,
                            SourceRevision {
                                revision: target.revision + 1,
                                ..target
                            },
                        )
                    }
                    4 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::CheckComponent(ComponentCheck::RustcTypecheck, target)
                    }
                    5 if input.previous_result == Some(&ToolResult::Denied) => {
                        return Err(invalid("type-check denied"));
                    }
                    5 => {
                        assert_eq!(
                            input.previous_result,
                            Some(&ToolResult::ComponentChecked(true))
                        );
                        ModelEvent::Complete
                    }
                    _ => panic!("unexpected inference turn"),
                };
                self.0 += 1;
                emit(action)
            }
        }

        let check = ComponentCheck::RustcTypecheck;
        let target = SourceRevision {
            file: check.file(),
            revision: 7,
        };
        let assigned = TaskCapsule::new(1, target, "Type-check the reviewed output")?;
        for (approval, opcode, receipt) in [
            (None, TYPECHECK_COMPONENT, OUTPUT),
            (Some(check), CHECK_COMPONENT, OUTPUT),
            (
                Some(check),
                TYPECHECK_COMPONENT,
                b"changed output".as_slice(),
            ),
            (Some(check), TYPECHECK_COMPONENT, OUTPUT),
        ] {
            let mut input = vec![CAPSULE_RECEIPT];
            assigned.write(&mut input)?;
            input.extend([TOOL_RESULT, WRITTEN]);
            write_frame(&mut input, OUTPUT)?;
            input.extend([opcode, 1]);
            write_frame(&mut input, receipt)?;
            input.push(FINISHED);
            let mut stream = Conversation::new(&input);
            let outcome = serve_with_mode(
                &mut stream,
                (&assigned, None),
                &mut Provider(0),
                || Ok(()),
                || Ok(()),
                |_| ControlFlow::Continue(()),
                BrokerTools {
                    replace_output: false,
                    component_check: approval,
                    commission: |_, _| Ok(false),
                    knowledge: deny_knowledge,
                    archive_proposal: deny_archive_proposal,
                    information_request: deny_information_request,
                },
            );
            let mut expected = Vec::new();
            if approval.is_some() {
                expected.push(RUN_AGENT_TYPECHECK);
            }
            expected.push(RUN_AGENT);
            assigned.write(&mut expected)?;
            expected.extend([TURN_DENIED, WRITE_FILE]);
            target.write(&mut expected)?;
            write_frame(&mut expected, OUTPUT)?;
            expected.extend([TURN_DENIED, TURN_DENIED]);
            if approval.is_some() {
                expected.push(TYPECHECK_COMPONENT);
                target.write(&mut expected)?;
                write_frame(&mut expected, OUTPUT)?;
            } else {
                expected.push(TURN_DENIED);
            }
            if approval.is_some() && opcode == TYPECHECK_COMPONENT && receipt == OUTPUT {
                assert_eq!(
                    outcome?,
                    AgentOutcome::ComponentChecked(check, OUTPUT.to_vec())
                );
                expected.push(COMPLETE);
            } else {
                assert!(outcome.is_err());
            }
            assert_eq!(stream.output, expected);
        }
        Ok(())
    }

    #[test]
    fn guest_typecheck_denies_wrong_scope_and_invalidates_pass_after_replacement() -> io::Result<()>
    {
        const OUTPUT: &[u8] = b"current output";
        const REPLACEMENT: &[u8] = b"changed after pass";
        let check = ComponentCheck::RustcTypecheck;
        let target = SourceRevision {
            file: check.file(),
            revision: 7,
        };
        let assigned = TaskCapsule::new(1, target, "Type-check the reviewed output")?;
        for (opcode, selected, bytes, should_check) in [
            (CHECK_COMPONENT, target, OUTPUT, false),
            (
                TYPECHECK_COMPONENT,
                SourceRevision {
                    revision: 8,
                    ..target
                },
                OUTPUT,
                false,
            ),
            (TYPECHECK_COMPONENT, target, REPLACEMENT, false),
            (TYPECHECK_COMPONENT, target, OUTPUT, true),
        ] {
            let mut input = Vec::new();
            assigned.write(&mut input)?;
            write_turn_offer(&mut input, 1);
            input.push(WRITE_FILE);
            target.write(&mut input)?;
            write_frame(&mut input, OUTPUT)?;
            write_turn_offer(&mut input, 2);
            input.push(opcode);
            selected.write(&mut input)?;
            write_frame(&mut input, bytes)?;
            write_turn_offer(&mut input, 3);
            send_replacement(&mut input, target, OUTPUT, REPLACEMENT)?;
            write_turn_offer(&mut input, 4);
            input.push(COMPLETE);

            let mut checks = 0;
            let error = run_guest(
                &mut Conversation::new(&input),
                false,
                None,
                &[],
                GuestTools {
                    replace_output: true,
                    component_check: Some(check),
                    write_source: |_, _: Option<&[u8]>, contents: &[u8]| Ok(contents.to_vec()),
                    read_output: |_| panic!("unexpected read"),
                    source_exists: |_| panic!("unexpected existence query"),
                    check_component: |selected, contents: &[u8]| {
                        assert_eq!((selected, contents), (check, OUTPUT));
                        checks += 1;
                        Ok(true)
                    },
                },
            )
            .unwrap_err();
            assert_eq!(checks, usize::from(should_check));
            assert_eq!(
                error.to_string(),
                if should_check {
                    "current output has no passing component check"
                } else {
                    "unauthorized component check"
                }
            );
        }
        Ok(())
    }

    #[test]
    fn named_input_search_uses_only_recipient_selected_acknowledged_bytes() -> io::Result<()> {
        struct Provider<'a> {
            turn: u8,
            allowed: &'a NamedSourceRevision,
            excluded: &'a NamedSourceRevision,
            granted: bool,
        }
        impl ModelProvider for Provider<'_> {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                self.turn += 1;
                match self.turn {
                    1 => emit(ModelEvent::SearchNamedSource(self.excluded, "canary")),
                    2 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        emit(ModelEvent::SearchNamedSource(self.allowed, "canary"))
                    }
                    3 => {
                        let expected = if self.granted {
                            ToolResult::NamedSourceMatches(
                                self.allowed.clone(),
                                source_bundle::SourceMatches {
                                    lines: vec![2, 4],
                                    truncated: false,
                                },
                            )
                        } else {
                            ToolResult::Denied
                        };
                        assert_eq!(input.previous_result, Some(&expected));
                        emit(ModelEvent::WriteFile {
                            target: input.capsule.grant(),
                            contents: b"output",
                        })
                    }
                    4 => emit(ModelEvent::Complete),
                    _ => panic!("unexpected test turn"),
                }
            }
        }

        let assigned = capsule();
        let allowed = NamedSourceRevision::new("approved.rs", 7)?;
        let excluded = NamedSourceRevision::new("excluded.rs", 9)?;
        for forbidden in [
            b"no matching content".as_slice(),
            b"canary\ncanary\n".as_slice(),
        ] {
            let bundle = [
                (&allowed, b"header\ncanary\nblank\ncanary canary".as_slice()),
                (&excluded, forbidden),
            ];
            for granted in [true, false] {
                let mut input = vec![CAPSULE_RECEIPT];
                assigned.write(&mut input)?;
                source_bundle::write(&mut input, &bundle)?;
                input.extend([TOOL_RESULT, WRITTEN]);
                write_frame(&mut input, b"output")?;
                input.push(FINISHED);
                let mut channel = Conversation::new(&input);
                let mut provider = Provider {
                    turn: 0,
                    allowed: &allowed,
                    excluded: &excluded,
                    granted,
                };
                let selected = [allowed.clone()];
                let mode = if granted {
                    AgentMode::WithSearchableBundle(&bundle, &selected)
                } else {
                    AgentMode::WithBundle(&bundle)
                };
                let outcome = serve_recovery(
                    &mut channel,
                    &assigned,
                    mode,
                    None,
                    &mut provider,
                    || Ok(()),
                    || Ok(()),
                )?;
                assert_eq!(outcome, AgentOutcome::Completed(b"output".to_vec()));
                let mut expected = vec![RUN_AGENT_WITH_BUNDLE];
                source_bundle::write(&mut expected, &bundle)?;
                assigned.write(&mut expected)?;
                expected.extend([TURN_DENIED, TURN_DENIED, WRITE_FILE]);
                assigned.grant().write(&mut expected)?;
                write_frame(&mut expected, b"output")?;
                expected.push(COMPLETE);
                assert_eq!(channel.output, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn broker_reads_only_the_exact_current_output_and_checks_the_receipt() -> io::Result<()> {
        const OUTPUT: &[u8] = b"verified output";
        struct Provider(u8);
        impl ModelProvider for Provider {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                let target = input.capsule.grant();
                let action = match self.0 {
                    0 => ModelEvent::ReadOutput(target),
                    1 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::WriteFile {
                            target,
                            contents: OUTPUT,
                        }
                    }
                    2 => {
                        assert_eq!(
                            input.previous_result,
                            Some(&ToolResult::Written(OUTPUT.to_vec()))
                        );
                        ModelEvent::ReadOutput(SourceRevision {
                            file: SourceFile::Invert,
                            ..target
                        })
                    }
                    3 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::ReadOutput(SourceRevision {
                            revision: target.revision + 1,
                            ..target
                        })
                    }
                    4 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::ReadOutput(target)
                    }
                    5 => {
                        assert_eq!(
                            input.previous_result,
                            Some(&ToolResult::Output(target, OUTPUT.to_vec()))
                        );
                        ModelEvent::Complete
                    }
                    _ => panic!("unexpected inference turn"),
                };
                self.0 += 1;
                emit(action)
            }
        }

        let assigned = capsule();
        for receipt in [OUTPUT, b"forged output"] {
            let mut input = vec![CAPSULE_RECEIPT];
            assigned.write(&mut input)?;
            input.extend([TOOL_RESULT, WRITTEN]);
            write_frame(&mut input, OUTPUT)?;
            input.extend([TOOL_RESULT, OUTPUT_READ]);
            write_frame(&mut input, receipt)?;
            input.push(FINISHED);
            let mut stream = Conversation::new(&input);
            let mut provider = Provider(0);
            let outcome = serve(
                &mut stream,
                &assigned,
                &mut provider,
                || Ok(()),
                || Ok(()),
                |_| ControlFlow::Continue(()),
                |_, _| Ok(false),
            );
            let mut expected = vec![RUN_AGENT];
            assigned.write(&mut expected)?;
            expected.extend([TURN_DENIED, WRITE_FILE]);
            assigned.grant().write(&mut expected)?;
            write_frame(&mut expected, OUTPUT)?;
            expected.extend([TURN_DENIED, TURN_DENIED, READ_OUTPUT]);
            assigned.grant().write(&mut expected)?;
            if receipt == OUTPUT {
                expected.push(COMPLETE);
                assert_eq!(outcome?, AgentOutcome::Completed(OUTPUT.to_vec()));
                assert_eq!(provider.0, 6);
            } else {
                assert_eq!(
                    outcome.unwrap_err().to_string(),
                    "output read receipt differs from current output"
                );
                assert_eq!(provider.0, 5);
            }
            assert_eq!(stream.output, expected);
        }
        Ok(())
    }

    #[test]
    fn output_lines_require_current_hash_and_an_exact_full_receipt() -> io::Result<()> {
        const BASE: &[u8] = b"first\r\nselected\r\nlast";
        const EDITED: &[u8] = b"changed\r\nselected\r\nlast";
        const FORGED: &[u8] = b"unconfirmed\r\nselected\r\nlast";

        struct Provider(u8);
        impl ModelProvider for Provider {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                let target = input.capsule.grant();
                let base = OutputLineRange {
                    first_line: 2,
                    line_count: 1,
                    base_sha256: host_output_digest(BASE),
                };
                let current = OutputLineRange {
                    base_sha256: None,
                    ..base
                };
                let action = match self.0 {
                    0 => ModelEvent::WriteFile {
                        target,
                        contents: BASE,
                    },
                    1 => ModelEvent::ReadOutputLines(target, base),
                    2 => {
                        let Some(ToolResult::OutputLines(selected, excerpt)) =
                            input.previous_result
                        else {
                            panic!("missing initial excerpt")
                        };
                        assert_eq!(*selected, target);
                        assert_eq!(excerpt.contents, "selected\r\n");
                        assert!(base.accepts(excerpt));
                        ModelEvent::ReplaceFile {
                            target,
                            previous: BASE,
                            contents: EDITED,
                        }
                    }
                    3 => {
                        assert_eq!(
                            input.previous_result,
                            Some(&ToolResult::Written(EDITED.to_vec()))
                        );
                        ModelEvent::ReadOutputLines(target, base)
                    }
                    4 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::ReadOutputLines(
                            SourceRevision {
                                file: SourceFile::Invert,
                                ..target
                            },
                            current,
                        )
                    }
                    5 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::ReadOutputLines(
                            SourceRevision {
                                revision: target.revision + 1,
                                ..target
                            },
                            current,
                        )
                    }
                    6 => {
                        assert_eq!(input.previous_result, Some(&ToolResult::Denied));
                        ModelEvent::ReadOutputLines(target, current)
                    }
                    7 => {
                        let Some(ToolResult::OutputLines(selected, excerpt)) =
                            input.previous_result
                        else {
                            panic!("missing updated excerpt")
                        };
                        assert_eq!(*selected, target);
                        assert_eq!(excerpt.contents, "selected\r\n");
                        assert!(current.accepts(excerpt));
                        assert!(!base.accepts(excerpt));
                        assert_eq!(Some(excerpt.sha256), host_output_digest(EDITED));
                        ModelEvent::Complete
                    }
                    _ => panic!("unexpected turn"),
                };
                self.0 += 1;
                emit(action)
            }
        }

        let assigned = capsule();
        let target = assigned.grant();
        for receipt in [EDITED, FORGED] {
            let mut input = vec![CAPSULE_RECEIPT];
            assigned.write(&mut input)?;
            for (status, bytes) in [
                (WRITTEN, BASE),
                (OUTPUT_READ, BASE),
                (WRITTEN, EDITED),
                (OUTPUT_READ, receipt),
            ] {
                input.extend([TOOL_RESULT, status]);
                write_frame(&mut input, bytes)?;
            }
            input.push(FINISHED);
            let mut stream = Conversation::new(&input);
            let mut provider = Provider(0);
            let outcome = serve_with_tools(
                &mut stream,
                (&assigned, None),
                &mut provider,
                || Ok(()),
                || Ok(()),
                |_| ControlFlow::Continue(()),
                BrokerTools {
                    replace_output: true,
                    component_check: None,
                    commission: |_, _| Ok(false),
                    knowledge: deny_knowledge,
                    archive_proposal: deny_archive_proposal,
                    information_request: deny_information_request,
                },
            );
            let mut expected = vec![RUN_AGENT_EDITABLE, RUN_AGENT];
            assigned.write(&mut expected)?;
            expected.push(WRITE_FILE);
            target.write(&mut expected)?;
            write_frame(&mut expected, BASE)?;
            expected.push(READ_OUTPUT);
            target.write(&mut expected)?;
            send_replacement(&mut expected, target, BASE, EDITED)?;
            expected.extend([TURN_DENIED, TURN_DENIED, TURN_DENIED, READ_OUTPUT]);
            target.write(&mut expected)?;
            if receipt == EDITED {
                expected.push(COMPLETE);
                assert_eq!(outcome?, AgentOutcome::Completed(EDITED.to_vec()));
                assert_eq!(provider.0, 8);
            } else {
                assert_eq!(
                    outcome.unwrap_err().to_string(),
                    "output read receipt differs from current output"
                );
                assert_eq!(provider.0, 7, "mismatched read reached the provider");
            }
            assert_eq!(stream.output, expected);
        }
        Ok(())
    }

    #[test]
    fn output_lines_bound_complete_utf8_lines_and_preserve_terminators() {
        let first = format!("{}\r\n", "é".repeat(300));
        let second = format!("{}\n", "b".repeat(600));
        let text = format!("{first}{second}final");
        let range = OutputLineRange {
            first_line: 1,
            line_count: 3,
            base_sha256: None,
        };
        let excerpt = range.select(text.as_bytes()).unwrap();
        assert!(range.accepts(&excerpt));
        assert_eq!(excerpt.contents, first);
        assert_eq!(
            (excerpt.first_line, excerpt.last_line, excerpt.total_lines),
            (1, 1, 3)
        );
        let final_line = OutputLineRange {
            first_line: 3,
            ..range
        }
        .select(text.as_bytes())
        .unwrap();
        assert_eq!(final_line.contents, "final");
        assert!(
            OutputLineRange {
                first_line: 4,
                ..range
            }
            .select(text.as_bytes())
            .is_none()
        );
        assert!(
            range
                .select(&vec![b'x'; MAX_OUTPUT_EXCERPT_BYTES + 1])
                .is_none()
        );
        assert!(range.select(&[0xff]).is_none());
    }

    #[test]
    fn guest_output_reader_runs_only_after_write_and_for_the_granted_revision() -> io::Result<()> {
        let assigned = capsule();
        let target = assigned.grant();
        let mut input = Vec::new();
        assigned.write(&mut input)?;
        for (index, (opcode, selected)) in [
            (READ_OUTPUT, target),
            (WRITE_FILE, target),
            (
                READ_OUTPUT,
                SourceRevision {
                    revision: target.revision + 1,
                    ..target
                },
            ),
            (
                READ_OUTPUT,
                SourceRevision {
                    file: SourceFile::Invert,
                    ..target
                },
            ),
            (READ_OUTPUT, target),
        ]
        .into_iter()
        .enumerate()
        {
            write_turn_offer(&mut input, index as u8 + 1);
            input.push(opcode);
            selected.write(&mut input)?;
            if opcode == WRITE_FILE {
                write_frame(&mut input, b"verified output")?;
            }
        }
        write_turn_offer(&mut input, 6);
        input.push(COMPLETE);
        let mut stream = Conversation::new(&input);
        let mut reads = 0;
        let outcome = run_guest(
            &mut stream,
            false,
            None,
            &[],
            GuestTools {
                replace_output: false,
                component_check: None,
                write_source: |_, _: Option<&[u8]>, bytes: &[u8]| Ok(bytes.to_vec()),
                read_output: |file| {
                    assert_eq!(file, target.file);
                    reads += 1;
                    Ok(b"verified output".to_vec())
                },
                source_exists: |_| panic!("unexpected existence query"),
                check_component: |_, _: &[u8]| panic!("unexpected component check"),
            },
        )?;
        assert_eq!(reads, 1);
        assert_eq!(
            outcome,
            AgentOutcome::Completed(b"verified output".to_vec())
        );
        Ok(())
    }

    #[test]
    fn rejects_oversized_frames_before_reading_payload() {
        let prefix = ((MAX_FRAME + 1) as u16).to_be_bytes();
        assert_eq!(
            read_frame(&mut prefix.as_slice()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn broker_rejects_another_assignments_receipt_before_inference() {
        struct UnreachableProvider;
        impl ModelProvider for UnreachableProvider {
            fn stream(
                &mut self,
                _input: ModelInput<'_>,
                _emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                panic!("mismatched capsule reached model provider")
            }
        }

        let assigned = capsule();
        let other = TaskCapsule::new(2, assigned.grant(), assigned.brief()).unwrap();
        let mut input = vec![CAPSULE_RECEIPT];
        other.write(&mut input).unwrap();
        let mut stream = Conversation::new(input.as_slice());
        assert_eq!(
            serve(
                &mut stream,
                &assigned,
                &mut UnreachableProvider,
                || Ok(()),
                || panic!("invalid receipt was acknowledged"),
                |_| ControlFlow::Continue(()),
                |_, _| Ok(false),
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn altered_write_receipt_never_reaches_inference() -> io::Result<()> {
        struct WriteOnce;
        impl ModelProvider for WriteOnce {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                assert!(
                    input.previous_result.is_none(),
                    "guest data reached inference"
                );
                emit(ModelEvent::WriteFile {
                    target: input.capsule.grant(),
                    contents: b"exact model output",
                })
            }
        }
        let capsule = capsule();
        for (opcode, expected) in [
            (
                TOOL_RESULT,
                "guest returned different bytes for the approved write",
            ),
            (
                protocol::GUEST_ARTIFACT_HARDLINK_PROBE,
                "guest denied synthetic hard-linked artifact",
            ),
        ] {
            let mut input = vec![CAPSULE_RECEIPT];
            capsule.write(&mut input)?;
            input.push(opcode);
            if opcode == TOOL_RESULT {
                input.push(WRITTEN);
                write_frame(&mut input, b"private guest canary")?;
            } else {
                input.extend(b"must not be read after denial");
            }
            let mut stream = Conversation::new(&input);
            let error = serve(
                &mut stream,
                &capsule,
                &mut WriteOnce,
                || Ok(()),
                || Ok(()),
                |_| ControlFlow::Continue(()),
                |_, _| Ok(false),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), expected);
            if opcode == protocol::GUEST_ARTIFACT_HARDLINK_PROBE {
                assert_eq!(stream.input, b"must not be read after denial");
            }
        }
        Ok(())
    }

    #[test]
    fn altered_replacement_receipt_never_reaches_inference() -> io::Result<()> {
        struct EditOnce;
        impl ModelProvider for EditOnce {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                let target = input.capsule.grant();
                match input.previous_result {
                    None => emit(ModelEvent::WriteFile {
                        target,
                        contents: b"first draft",
                    }),
                    Some(ToolResult::Written(bytes)) if bytes == b"first draft" => {
                        emit(ModelEvent::ReplaceFile {
                            target,
                            previous: bytes,
                            contents: b"final draft",
                        })
                    }
                    _ => panic!("altered replacement entered inference"),
                }
            }
        }
        let capsule = capsule();
        let mut input = vec![CAPSULE_RECEIPT];
        capsule.write(&mut input)?;
        input.extend([TOOL_RESULT, WRITTEN]);
        write_frame(&mut input, b"first draft")?;
        input.extend([TOOL_RESULT, WRITTEN]);
        write_frame(&mut input, b"altered replacement canary")?;
        let mut channel = Conversation::new(&input);
        let result = serve_with_tools(
            &mut channel,
            (&capsule, None),
            &mut EditOnce,
            || Ok(()),
            || Ok(()),
            |_| ControlFlow::Continue(()),
            BrokerTools {
                replace_output: true,
                component_check: None,
                commission: |_, _| Ok(false),
                knowledge: deny_knowledge,
                archive_proposal: deny_archive_proposal,
                information_request: deny_information_request,
            },
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "guest returned different bytes for the approved write"
        );
        assert_eq!(channel.turn_offers.len(), 2);
        assert_eq!(channel.output[0], RUN_AGENT_EDITABLE);
        Ok(())
    }

    #[test]
    fn bundle_receipt_must_acknowledge_every_exact_revision_and_body() -> io::Result<()> {
        struct NoInference;
        impl ModelProvider for NoInference {
            fn stream(
                &mut self,
                _: ModelInput<'_>,
                _: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                unreachable!("invalid bundle receipt reached inference")
            }
        }

        let assigned = capsule();
        let first = NamedSourceRevision::new("first.rs", 1)?;
        let second = NamedSourceRevision::new("second.rs", 2)?;
        let wrong = NamedSourceRevision::new("second.rs", 3)?;
        let complete: [SourceEntry<'_>; 2] = [(&first, b"first"), (&second, b"second")];
        for receipt in [
            vec![(&first, b"first".as_slice())],
            vec![complete[0], (&wrong, b"second")],
            vec![complete[0], (&second, b"changed")],
        ] {
            let mut input = vec![CAPSULE_RECEIPT];
            assigned.write(&mut input)?;
            source_bundle::write(&mut input, &receipt)?;
            let mut stream = Conversation::new(&input);
            let result = serve_recovery(
                &mut stream,
                &assigned,
                AgentMode::WithBundle(&complete),
                None,
                &mut NoInference,
                || Ok(()),
                || panic!("invalid bundle receipt was acknowledged"),
            );
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        Ok(())
    }

    #[test]
    fn broker_rejects_unsolicited_worker_query_without_acknowledging_disclosure() {
        struct UnreachableProvider;
        impl ModelProvider for UnreachableProvider {
            fn stream(
                &mut self,
                _input: ModelInput<'_>,
                _emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                panic!("unsolicited worker query reached provider")
            }
        }

        let assigned = capsule();
        let mut stream = Conversation::new(b"GET disclosures");
        let result = serve(
            &mut stream,
            &assigned,
            &mut UnreachableProvider,
            || Ok(()),
            || panic!("unsolicited worker query was acknowledged"),
            |_| ControlFlow::Continue(()),
            |_, _| Ok(false),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        let mut sent = stream.output.as_slice();
        protocol::expect(&mut sent, RUN_AGENT).unwrap();
        assert_eq!(TaskCapsule::read(&mut sent).unwrap(), assigned);
        assert!(sent.is_empty());
    }

    #[test]
    fn guest_denies_cross_scope_and_wrong_revision_before_running_the_tool() {
        let capsule = capsule();
        let mut input = Vec::new();
        capsule.write(&mut input).unwrap();
        for (index, target) in [
            SourceRevision {
                file: SourceFile::Invert,
                revision: 4,
            },
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 5,
            },
        ]
        .into_iter()
        .enumerate()
        {
            write_turn_offer(&mut input, index as u8 + 1);
            input.push(WRITE_FILE);
            target.write(&mut input).unwrap();
            write_frame(&mut input, b"ungranted").unwrap();
        }
        write_turn_offer(&mut input, 3);
        input.push(COMPLETE);
        let mut stream = Conversation::new(input.as_slice());
        let error = run_guest(
            &mut stream,
            false,
            None,
            &[],
            GuestTools {
                replace_output: false,
                component_check: None,
                write_source: |_, _: Option<&[u8]>, _: &[u8]| {
                    panic!("ungranted revision reached tool")
                },
                read_output: |_| panic!("ungranted output reached tool"),
                source_exists: |_| Ok(false),
                check_component: |_, _: &[u8]| panic!("ungranted check reached tool"),
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let mut output = stream.output.as_slice();
        protocol::expect(&mut output, CAPSULE_RECEIPT).unwrap();
        assert_eq!(TaskCapsule::read(&mut output).unwrap(), capsule);
        for turn in 1..=3 {
            let frame = protocol::read::<TURN_FRAME_LEN>(&mut output).unwrap();
            assert_eq!(frame[..2], [TURN_REQUEST, turn]);
            assert_eq!(frame[2..], [turn; TURN_NONCE_LEN]);
            if turn < 3 {
                assert_eq!(
                    protocol::read::<2>(&mut output).unwrap(),
                    [TOOL_RESULT, DENIED]
                );
            }
        }
        assert!(output.is_empty());
    }

    #[test]
    fn broker_suppresses_a_write_even_if_the_provider_ignores_cancellation() {
        struct Provider;
        impl ModelProvider for Provider {
            fn stream(
                &mut self,
                input: ModelInput<'_>,
                emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
            ) -> io::Result<()> {
                assert_eq!(
                    emit(ModelEvent::Text("x")).unwrap_err().kind(),
                    io::ErrorKind::Interrupted
                );
                assert_eq!(
                    emit(ModelEvent::WriteFile {
                        target: input.capsule.grant(),
                        contents: b"late"
                    })
                    .unwrap_err()
                    .kind(),
                    io::ErrorKind::Interrupted
                );
                Ok(())
            }
        }

        let capsule = capsule();
        let mut input = vec![CAPSULE_RECEIPT];
        capsule.write(&mut input).unwrap();
        input.extend([CANCELLED, 0]);
        let mut stream = Conversation::new(input.as_slice());
        assert_eq!(
            serve(
                &mut stream,
                &capsule,
                &mut Provider,
                || Ok(()),
                || Ok(()),
                |_| ControlFlow::Break(()),
                |_, _| Ok(false),
            )
            .unwrap(),
            AgentOutcome::Cancelled {
                source_exists: false
            }
        );
        let mut output = stream.output.as_slice();
        protocol::expect(&mut output, RUN_AGENT).unwrap();
        assert_eq!(TaskCapsule::read(&mut output).unwrap(), capsule);
        assert_eq!(output, [TEXT, 0, 1, b'x', CANCEL]);
        assert_eq!(stream.turn_offers.len(), 1);
    }

    #[derive(Default)]
    struct DenyTurns(u8);

    impl ModelProvider for DenyTurns {
        fn stream(
            &mut self,
            input: ModelInput<'_>,
            emit: &mut dyn FnMut(ModelEvent<'_>) -> io::Result<()>,
        ) -> io::Result<()> {
            assert_eq!(
                input.previous_result,
                (self.0 != 0).then_some(&ToolResult::Denied)
            );
            self.0 += 1;
            emit(ModelEvent::DenyTool)
        }
    }

    #[test]
    fn rejects_skipped_forged_and_replayed_inference_turns_before_dispatch() -> io::Result<()> {
        let capsule = capsule();
        let mut input = vec![CAPSULE_RECEIPT];
        capsule.write(&mut input)?;
        for (modify, expected_dispatches) in [
            (
                (|reply: &mut [u8; TURN_FRAME_LEN], _: &[[u8; TURN_FRAME_LEN]]| reply[1] += 1)
                    as fn(&mut [u8; TURN_FRAME_LEN], &[[u8; TURN_FRAME_LEN]]),
                0,
            ),
            (|reply, _| reply[2] ^= 1, 0),
            (
                |reply, previous| {
                    if let Some(offer) = previous.first() {
                        reply[2..].copy_from_slice(&offer[2..]);
                    }
                },
                1,
            ),
        ] {
            let mut stream = Conversation::new(&input);
            stream.modify_turn = modify;
            let mut provider = DenyTurns::default();
            let error = serve(
                &mut stream,
                &capsule,
                &mut provider,
                || Ok(()),
                || Ok(()),
                |_| ControlFlow::Continue(()),
                |_, _| Ok(false),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "unexpected inference turn request");
            assert_eq!(provider.0, expected_dispatches);
        }
        Ok(())
    }

    #[test]
    fn broker_bounds_guest_requested_turns() -> io::Result<()> {
        let capsule = capsule();
        let mut input = vec![CAPSULE_RECEIPT];
        capsule.write(&mut input)?;
        let mut excess = [0; TURN_FRAME_LEN];
        excess[..2].copy_from_slice(&[TURN_REQUEST, MAX_TURNS + 1]);
        input.extend(excess);
        let mut stream = Conversation::new(&input);
        let mut provider = DenyTurns::default();
        let error = serve(
            &mut stream,
            &capsule,
            &mut provider,
            || Ok(()),
            || Ok(()),
            |_| ControlFlow::Continue(()),
            |_, _| Ok(false),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "broker exhausted its turn budget");
        assert_eq!(provider.0, MAX_TURNS);
        assert_eq!(stream.turn_offers.len(), usize::from(MAX_TURNS));
        assert_eq!(stream.input, excess);
        Ok(())
    }

    #[test]
    fn revocation_while_waiting_for_a_turn_request_prevents_dispatch() -> io::Result<()> {
        use std::{
            os::unix::net::UnixStream,
            sync::atomic::{AtomicBool, Ordering},
            time::Duration,
        };

        let capsule = capsule();
        let revoked = AtomicBool::new(false);
        let (mut host, mut guest) = UnixStream::pair()?;
        for stream in [&host, &guest] {
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        }
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| -> io::Result<()> {
                protocol::expect(&mut guest, RUN_AGENT)?;
                let issued = TaskCapsule::read(&mut guest)?;
                guest.write_all(&[CAPSULE_RECEIPT])?;
                issued.write(&mut guest)?;
                for turn in 1..=2 {
                    let mut frame = protocol::read::<TURN_FRAME_LEN>(&mut guest)?;
                    assert_eq!(frame[..2], [TURN_OFFER, turn]);
                    if turn == 2 {
                        revoked.store(true, Ordering::Release);
                    }
                    frame[0] = TURN_REQUEST;
                    guest.write_all(&frame)?;
                    if turn == 1 {
                        protocol::expect(&mut guest, TURN_DENIED)?;
                    }
                }
                Ok(())
            });
            let mut provider = DenyTurns::default();
            let error = serve(
                &mut host,
                &capsule,
                &mut provider,
                || {
                    if revoked.load(Ordering::Acquire) {
                        Err(io::ErrorKind::PermissionDenied.into())
                    } else {
                        Ok(())
                    }
                },
                || Ok(()),
                |_| ControlFlow::Continue(()),
                |_, _| Ok(false),
            )
            .unwrap_err();
            assert_eq!(provider.0, 1);
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            worker.join().unwrap()
        })
    }

    fn write_turn_offer(input: &mut Vec<u8>, turn: u8) {
        input.extend([TURN_OFFER, turn]);
        input.extend([turn; TURN_NONCE_LEN]);
    }

    struct Conversation<'a> {
        input: &'a [u8],
        output: Vec<u8>,
        turn_reply: std::collections::VecDeque<u8>,
        turn_offers: Vec<[u8; TURN_FRAME_LEN]>,
        modify_turn: fn(&mut [u8; TURN_FRAME_LEN], &[[u8; TURN_FRAME_LEN]]),
    }

    impl<'a> Conversation<'a> {
        fn new(input: &'a [u8]) -> Self {
            Self {
                input,
                output: Vec::new(),
                turn_reply: std::collections::VecDeque::new(),
                turn_offers: Vec::new(),
                modify_turn: |_, _| {},
            }
        }
    }

    impl Read for Conversation<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.turn_reply.is_empty() {
                self.input.read(out)
            } else {
                self.turn_reply.read(out)
            }
        }
    }

    impl Write for Conversation<'_> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if data.len() == TURN_FRAME_LEN && data[0] == TURN_OFFER {
                let offer: [u8; TURN_FRAME_LEN] = data.try_into().unwrap();
                let mut reply = offer;
                reply[0] = TURN_REQUEST;
                (self.modify_turn)(&mut reply, &self.turn_offers);
                self.turn_offers.push(offer);
                self.turn_reply.extend(reply);
                Ok(data.len())
            } else {
                self.output.write(data)
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
