//! Versioned, exact repository grants independent of the legacy component wire.

use std::{
    fmt,
    io::{self, Read, Write},
};

use crate::{
    protocol,
    source_bundle::{MAX_BUNDLE_FILES, NamedSourceRevision},
};

const DISCRIMINATOR: [u8; 4] = [0; 4]; // Assignment zero is invalid in the legacy capsule.
const LEGACY_VERSION: u8 = 1;
const OUTPUT_BUDGET_VERSION: u8 = 2;
const ELASTIC_OUTPUT_VERSION: u8 = 3;
const PAGED_MODEL_VERSION: u8 = 4;
const PATCH_VERSION: u8 = 5;
const OPAQUE_INPUT_VERSION: u8 = 6;
const OPAQUE_WINDOW_VERSION: u8 = 7;
const OPAQUE_INVOCATION_VERSION: u8 = 8;
pub const MAX_OPAQUE_INPUT_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_OPAQUE_WINDOW_BYTES: usize = 256;
pub const MAX_PATCH_INPUTS: usize = 32;
pub const MAX_MODEL_PAGE_BYTES: usize = 8 * 1024;
pub const MAX_MODEL_DISCLOSURE_BYTES: usize = 256 * 1024;
pub const LEGACY_OUTPUT_BYTES: usize = 4 * 1024;
pub const DEFAULT_OUTPUT_BYTES: usize = 16 * 1024;
// The repository wire keeps its u16 length prefix. Legacy component frames
// and named source grants are independent of this replacement ceiling.
pub const MAX_REPOSITORY_OUTPUT_BYTES: usize = 48 * 1024;
const MAX_PATH_BYTES: usize = 1024;
const MAX_COMPONENT_BYTES: usize = 255;
const MAX_BRIEF_BYTES: usize = 4096;

/// A canonical lexical selector, with no authority to resolve paths on its own.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RepositoryPath(String);

impl RepositoryPath {
    pub fn new(path: &str) -> io::Result<Self> {
        if path.len() > MAX_PATH_BYTES
            || path.split('/').any(|component| {
                component.is_empty()
                    || component.len() > MAX_COMPONENT_BYTES
                    || component.starts_with('.')
                    || !component.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    })
            })
        {
            return Err(invalid("invalid canonical checkout-relative file path"));
        }
        Ok(Self(path.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&(self.0.len() as u16).to_be_bytes())?;
        stream.write_all(self.0.as_bytes())
    }

    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        let length = usize::from(u16::from_be_bytes(protocol::read(stream)?));
        if !(1..=MAX_PATH_BYTES).contains(&length) {
            return Err(invalid(
                "checkout-relative file path exceeds its byte bound",
            ));
        }
        let mut buffer = [0; MAX_PATH_BYTES];
        let bytes = &mut buffer[..length];
        stream.read_exact(bytes)?;
        Self::new(std::str::from_utf8(bytes).map_err(|_| invalid("invalid path UTF-8"))?)
    }

    pub(crate) fn conflicts_with(&self, other: &Self) -> bool {
        // File selectors cannot differ only in ASCII case or name a descendant
        // of another file selector, including on a case-insensitive checkout.
        let file_or_descendant = |file: &str, candidate: &str| {
            candidate
                .get(..file.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(file))
                && (candidate.len() == file.len()
                    || candidate.as_bytes().get(file.len()) == Some(&b'/'))
        };
        file_or_descendant(&self.0, &other.0) || file_or_descendant(&other.0, &self.0)
    }
}

impl fmt::Display for RepositoryPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryOutput {
    path: RepositoryPath,
    revision: u32,
    base_sha256: [u8; 32],
    max_bytes: u16,
    initial_bytes: u16,
}

impl RepositoryOutput {
    pub fn new(path: RepositoryPath, revision: u32, base_sha256: [u8; 32]) -> io::Result<Self> {
        Self::with_max_bytes(path, revision, base_sha256, LEGACY_OUTPUT_BYTES)
    }

    pub fn with_max_bytes(
        path: RepositoryPath,
        revision: u32,
        base_sha256: [u8; 32],
        max_bytes: usize,
    ) -> io::Result<Self> {
        Self::with_elastic_bytes(path, revision, base_sha256, max_bytes, max_bytes)
    }

    pub fn with_elastic_bytes(
        path: RepositoryPath,
        revision: u32,
        base_sha256: [u8; 32],
        initial_bytes: usize,
        max_bytes: usize,
    ) -> io::Result<Self> {
        if revision == 0 {
            return Err(invalid("repository output revision must be positive"));
        }
        crate::elastic_budget::ElasticBudget::new(
            initial_bytes,
            max_bytes,
            MAX_REPOSITORY_OUTPUT_BYTES,
        )
        .map_err(|_| {
            invalid("repository output budget must satisfy 1 <= initial <= ceiling <= 49152")
        })?;
        Ok(Self {
            path,
            revision,
            base_sha256,
            max_bytes: max_bytes as u16,
            initial_bytes: initial_bytes as u16,
        })
    }

    pub fn initial_bytes(&self) -> usize {
        usize::from(self.initial_bytes)
    }

    pub fn allocation_for(&self, needed: usize) -> io::Result<usize> {
        crate::elastic_budget::ElasticBudget::new(
            self.initial_bytes(),
            self.max_bytes(),
            MAX_REPOSITORY_OUTPUT_BYTES,
        )?
        .reserve(needed)
    }

    pub fn path(&self) -> &RepositoryPath {
        &self.path
    }

    pub fn revision(&self) -> u32 {
        self.revision
    }

    pub fn max_bytes(&self) -> usize {
        usize::from(self.max_bytes)
    }

    pub fn base_sha256(&self) -> &[u8; 32] {
        &self.base_sha256
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryInput {
    path: RepositoryPath,
    source: NamedSourceRevision,
    sha256: [u8; 32],
}

/// A separately classified guest input. It is never a named source or a
/// target of the normal model-visible repository read operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpaqueInput {
    name: RepositoryPath,
    sha256: [u8; 32],
    bytes: u32,
    window: Option<OpaqueWindow>,
    invocation: Option<crate::research_observation::Probe>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpaqueWindow {
    offset: u32,
    length: u16,
    sha256: [u8; 32],
}

impl OpaqueWindow {
    pub fn offset(&self) -> usize {
        self.offset as usize
    }
    pub fn length(&self) -> usize {
        self.length as usize
    }
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    pub fn select<'a>(&self, bytes: &'a [u8]) -> io::Result<&'a [u8]> {
        bytes
            .get(self.offset()..self.offset() + self.length())
            .ok_or_else(|| invalid("window exceeds the opaque input"))
    }
}

impl OpaqueInput {
    pub fn new(name: RepositoryPath, sha256: [u8; 32], bytes: usize) -> io::Result<Self> {
        if !(1..=MAX_OPAQUE_INPUT_BYTES).contains(&bytes) {
            return Err(invalid(
                "opaque input length exceeds its reviewed byte bound",
            ));
        }
        Ok(Self {
            name,
            sha256,
            bytes: bytes as u32,
            window: None,
            invocation: None,
        })
    }

    pub fn name(&self) -> &RepositoryPath {
        &self.name
    }
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    pub fn bytes(&self) -> usize {
        self.bytes as usize
    }

    pub fn with_window(
        mut self,
        offset: usize,
        length: usize,
        sha256: [u8; 32],
    ) -> io::Result<Self> {
        if self.window.is_some()
            || self.invocation.is_some()
            || !(1..=MAX_OPAQUE_WINDOW_BYTES).contains(&length)
            || offset
                .checked_add(length)
                .is_none_or(|end| end > self.bytes())
        {
            return Err(invalid(
                "opaque observation window exceeds its reviewed bounds",
            ));
        }
        self.window = Some(OpaqueWindow {
            offset: offset as u32,
            length: length as u16,
            sha256,
        });
        Ok(self)
    }

    pub fn window(&self) -> Option<&OpaqueWindow> {
        self.window.as_ref()
    }

    pub fn with_invocation(
        mut self,
        probe: crate::research_observation::Probe,
    ) -> io::Result<Self> {
        if self.window.is_some()
            || self.invocation.is_some()
            || !(crate::research_staging::MIN_REFERENCE_BYTES
                ..=crate::research_staging::MAX_REFERENCE_BYTES)
                .contains(&self.bytes())
        {
            return Err(invalid(
                "opaque invocation conflicts with the input profile",
            ));
        }
        self.invocation = Some(probe);
        Ok(self)
    }

    pub fn invocation(&self) -> Option<&crate::research_observation::Probe> {
        self.invocation.as_ref()
    }

    pub fn permits_tool(&self, tool: crate::hangar_environment::BundledTool) -> bool {
        use crate::hangar_environment::BundledTool;
        if self.invocation.is_some() {
            return false;
        }
        if self.window.is_some() {
            tool == BundledTool::ByteWindow
        } else {
            tool == BundledTool::Sha256 || tool.elf_query().is_some()
        }
    }

    pub fn review_tool(&self) -> crate::hangar_environment::BundledTool {
        if self.window.is_some() {
            crate::hangar_environment::BundledTool::ByteWindow
        } else {
            crate::hangar_environment::BundledTool::Sha256
        }
    }

    fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        self.name.write(stream)?;
        stream.write_all(&self.sha256)?;
        stream.write_all(&self.bytes.to_be_bytes())?;
        if let Some(window) = &self.window {
            stream.write_all(&window.offset.to_be_bytes())?;
            stream.write_all(&window.length.to_be_bytes())?;
            stream.write_all(&window.sha256)?;
        }
        if let Some(probe) = &self.invocation {
            probe.write_request(stream)?;
        }
        Ok(())
    }

    fn read(stream: &mut impl Read, version: u8) -> io::Result<Self> {
        let input = Self::new(
            RepositoryPath::read(stream)?,
            protocol::read(stream)?,
            u32::from_be_bytes(protocol::read(stream)?) as usize,
        )?;
        if version == OPAQUE_WINDOW_VERSION {
            input.with_window(
                u32::from_be_bytes(protocol::read(stream)?) as usize,
                u16::from_be_bytes(protocol::read(stream)?) as usize,
                protocol::read(stream)?,
            )
        } else if version == OPAQUE_INVOCATION_VERSION {
            input.with_invocation(crate::research_observation::Probe::receive(stream)?)
        } else {
            Ok(input)
        }
    }
}

impl RepositoryInput {
    pub fn new(path: RepositoryPath, source: NamedSourceRevision, sha256: [u8; 32]) -> Self {
        Self {
            path,
            source,
            sha256,
        }
    }

    pub fn path(&self) -> &RepositoryPath {
        &self.path
    }

    pub fn source(&self) -> &NamedSourceRevision {
        &self.source
    }

    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

/// An explicit write permission, independent of the list of readable inputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryWrite {
    path: RepositoryPath,
    base_revision: u32,
    base_sha256: [u8; 32],
    output_revision: u32,
}

impl RepositoryWrite {
    pub fn new(
        path: RepositoryPath,
        base_revision: u32,
        base_sha256: [u8; 32],
        output_revision: u32,
    ) -> io::Result<Self> {
        if base_revision == 0 || output_revision <= base_revision {
            return Err(invalid(
                "repository patch output revision must advance its exact base revision",
            ));
        }
        Ok(Self {
            path,
            base_revision,
            base_sha256,
            output_revision,
        })
    }

    pub fn path(&self) -> &RepositoryPath {
        &self.path
    }
    pub fn base_revision(&self) -> u32 {
        self.base_revision
    }
    pub fn base_sha256(&self) -> &[u8; 32] {
        &self.base_sha256
    }
    pub fn output_revision(&self) -> u32 {
        self.output_revision
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryPatchGrant {
    writes: Vec<RepositoryWrite>,
    initial_edit_bytes: u32,
    max_edit_bytes: u32,
}

impl RepositoryPatchGrant {
    pub fn new(
        writes: Vec<RepositoryWrite>,
        initial_edit_bytes: usize,
        max_edit_bytes: usize,
    ) -> io::Result<Self> {
        crate::elastic_budget::ElasticBudget::new(
            initial_edit_bytes,
            max_edit_bytes,
            crate::repository_patch::MAX_PATCH_EDIT_BYTES,
        )?;
        if !(1..=MAX_PATCH_INPUTS).contains(&writes.len())
            || writes.windows(2).any(|p| p[0].path >= p[1].path)
            || writes.iter().enumerate().any(|(i, write)| {
                writes[..i]
                    .iter()
                    .any(|prior| write.path.conflicts_with(&prior.path))
            })
        {
            return Err(invalid(
                "repository write paths must be bounded, ordered and noncolliding",
            ));
        }
        Ok(Self {
            writes,
            initial_edit_bytes: initial_edit_bytes as u32,
            max_edit_bytes: max_edit_bytes as u32,
        })
    }

    pub fn writes(&self) -> &[RepositoryWrite] {
        &self.writes
    }
    pub fn initial_edit_bytes(&self) -> usize {
        self.initial_edit_bytes as usize
    }
    pub fn max_edit_bytes(&self) -> usize {
        self.max_edit_bytes as usize
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryCapsule {
    assignment: u32,
    output: RepositoryOutput,
    inputs: Vec<RepositoryInput>,
    brief: Box<str>,
    model_disclosure_bytes: Option<u32>,
    patch: Option<RepositoryPatchGrant>,
    opaque_input: Option<OpaqueInput>,
}

impl RepositoryCapsule {
    // The named source selector has a one-byte name length and four-byte revision.
    pub const MAX_ENCODED_BYTES: usize = 4
        + 1
        + 4
        + 2
        + MAX_PATH_BYTES
        + 4
        + 32
        + 8 // optional output ceiling, initial budget, and model disclosure
        + 1
        + MAX_PATCH_INPUTS * (2 + MAX_PATH_BYTES + 1 + u8::MAX as usize + 4 + 32)
        + 1 + MAX_PATCH_INPUTS * (2 + MAX_PATH_BYTES + 4 + 32 + 4)
        + 2
        + MAX_BRIEF_BYTES
        + 2 + MAX_PATH_BYTES + 32 + 4
        + crate::research_observation::MAX_INVOCATION_REQUEST_BYTES;

    pub fn new(
        assignment: u32,
        output: RepositoryOutput,
        inputs: Vec<RepositoryInput>,
        brief: &str,
    ) -> io::Result<Self> {
        Self::validate_inputs(assignment, &inputs, brief, MAX_BUNDLE_FILES)?;
        if !inputs
            .iter()
            .any(|input| input.path == output.path && input.sha256 == output.base_sha256)
        {
            return Err(invalid(
                "repository output has no exact reviewed base input",
            ));
        }
        Ok(Self {
            assignment,
            output,
            inputs,
            brief: brief.into(),
            model_disclosure_bytes: None,
            patch: None,
            opaque_input: None,
        })
    }

    pub fn new_patch(
        assignment: u32,
        patch: RepositoryPatchGrant,
        inputs: Vec<RepositoryInput>,
        brief: &str,
        model_disclosure_bytes: usize,
    ) -> io::Result<Self> {
        Self::validate_inputs(assignment, &inputs, brief, MAX_PATCH_INPUTS)?;
        if patch.writes.iter().any(|write| {
            !inputs.iter().any(|input| {
                input.path == write.path
                    && input.source.revision() == write.base_revision
                    && input.sha256 == write.base_sha256
            })
        }) {
            return Err(invalid(
                "repository patch write has no matching reviewed base revision and digest",
            ));
        }
        let first = &patch.writes[0];
        // Legacy consumers must call require_single_output. This projection is
        // not serialized in the patch wire or a write grant on that path.
        let output =
            RepositoryOutput::new(first.path.clone(), first.output_revision, first.base_sha256)?;
        Self {
            assignment,
            output,
            inputs,
            brief: brief.into(),
            model_disclosure_bytes: None,
            patch: Some(patch),
            opaque_input: None,
        }
        .with_paged_model_disclosure(model_disclosure_bytes)
    }

    fn validate_inputs(
        assignment: u32,
        inputs: &[RepositoryInput],
        brief: &str,
        max_inputs: usize,
    ) -> io::Result<()> {
        if assignment == 0 || !(1..=MAX_BRIEF_BYTES).contains(&brief.len()) {
            return Err(invalid("invalid repository Assignment or brief"));
        }
        if !(1..=max_inputs).contains(&inputs.len()) {
            return Err(invalid(
                "repository Assignment requires a bounded input list",
            ));
        }
        if inputs.windows(2).any(|pair| pair[0].path >= pair[1].path) {
            return Err(invalid(
                "repository inputs must be unique and ordered by path",
            ));
        }
        for (index, input) in inputs.iter().enumerate() {
            if inputs[..index].iter().any(|earlier| {
                input.path.conflicts_with(&earlier.path)
                    || input.source.name() == earlier.source.name()
            }) {
                return Err(invalid("repository input path or source name collides"));
            }
        }
        Ok(())
    }

    pub fn patch_grant(&self) -> Option<&RepositoryPatchGrant> {
        self.patch.as_ref()
    }

    pub fn require_single_output(&self) -> io::Result<()> {
        if self.patch.is_some() {
            return Err(invalid(
                "repository patch grant requires the atomic patch workflow",
            ));
        }
        Ok(())
    }

    pub fn with_paged_model_disclosure(mut self, bytes: usize) -> io::Result<Self> {
        if !(1..=MAX_MODEL_DISCLOSURE_BYTES).contains(&bytes) {
            return Err(invalid(
                "repository model disclosure byte budget is outside the supported range",
            ));
        }
        self.model_disclosure_bytes = Some(bytes as u32);
        Ok(self)
    }

    pub fn model_disclosure_bytes(&self) -> Option<usize> {
        self.model_disclosure_bytes.map(|bytes| bytes as usize)
    }

    pub fn with_opaque_input(mut self, input: OpaqueInput) -> io::Result<Self> {
        if self.patch.is_some()
            || self.opaque_input.is_some()
            || self
                .inputs
                .iter()
                .any(|other| other.path().conflicts_with(input.name()))
        {
            return Err(invalid(
                "opaque input collides with reviewed paths or an unsupported capsule",
            ));
        }
        self.opaque_input = Some(input);
        Ok(self)
    }

    pub fn opaque_input(&self) -> Option<&OpaqueInput> {
        self.opaque_input.as_ref()
    }

    pub fn assignment(&self) -> u32 {
        self.assignment
    }

    pub fn output(&self) -> &RepositoryOutput {
        &self.output
    }

    pub fn inputs(&self) -> &[RepositoryInput] {
        &self.inputs
    }

    pub fn brief(&self) -> &str {
        &self.brief
    }

    /// Includes unknown repository versions, which must fail closed at decode.
    pub fn has_discriminator(bytes: &[u8]) -> bool {
        bytes.starts_with(&DISCRIMINATOR)
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write(&mut bytes)?;
        Ok(bytes)
    }

    pub fn from_bytes(mut bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > Self::MAX_ENCODED_BYTES {
            return Err(invalid("repository capsule exceeds its byte bound"));
        }
        let capsule = Self::read(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(invalid("repository capsule has trailing bytes"));
        }
        Ok(capsule)
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&DISCRIMINATOR)?;
        if let Some(patch) = &self.patch {
            stream.write_all(&[PATCH_VERSION])?;
            stream.write_all(&self.assignment.to_be_bytes())?;
            stream.write_all(&patch.initial_edit_bytes.to_be_bytes())?;
            stream.write_all(&patch.max_edit_bytes.to_be_bytes())?;
            stream.write_all(
                &self
                    .model_disclosure_bytes
                    .ok_or_else(|| invalid("patch capsule has no model disclosure budget"))?
                    .to_be_bytes(),
            )?;
            stream.write_all(&[patch.writes.len() as u8])?;
            for write in &patch.writes {
                write.path.write(stream)?;
                stream.write_all(&write.base_revision.to_be_bytes())?;
                stream.write_all(&write.base_sha256)?;
                stream.write_all(&write.output_revision.to_be_bytes())?;
            }
            return self.write_inputs(stream);
        }
        let elastic = self.output.initial_bytes() != self.output.max_bytes();
        let legacy = !elastic
            && self.model_disclosure_bytes.is_none()
            && self.opaque_input.is_none()
            && self.output.max_bytes() == LEGACY_OUTPUT_BYTES;
        stream.write_all(&[
            if self
                .opaque_input
                .as_ref()
                .is_some_and(|input| input.invocation().is_some())
            {
                OPAQUE_INVOCATION_VERSION
            } else if self
                .opaque_input
                .as_ref()
                .is_some_and(|input| input.window().is_some())
            {
                OPAQUE_WINDOW_VERSION
            } else if self.opaque_input.is_some() {
                OPAQUE_INPUT_VERSION
            } else if self.model_disclosure_bytes.is_some() {
                PAGED_MODEL_VERSION
            } else if elastic {
                ELASTIC_OUTPUT_VERSION
            } else if legacy {
                LEGACY_VERSION
            } else {
                OUTPUT_BUDGET_VERSION
            },
        ])?;
        stream.write_all(&self.assignment.to_be_bytes())?;
        self.output.path.write(stream)?;
        stream.write_all(&self.output.revision.to_be_bytes())?;
        stream.write_all(&self.output.base_sha256)?;
        if !legacy {
            stream.write_all(&self.output.max_bytes.to_be_bytes())?;
        }
        if elastic || self.model_disclosure_bytes.is_some() || self.opaque_input.is_some() {
            stream.write_all(&self.output.initial_bytes.to_be_bytes())?;
        }
        if let Some(opaque) = &self.opaque_input {
            stream.write_all(&self.model_disclosure_bytes.unwrap_or(0).to_be_bytes())?;
            opaque.write(stream)?;
        } else if let Some(disclosure) = self.model_disclosure_bytes {
            stream.write_all(&disclosure.to_be_bytes())?;
        }
        self.write_inputs(stream)
    }

    fn write_inputs(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&[self.inputs.len() as u8])?;
        for input in &self.inputs {
            input.path.write(stream)?;
            input.source.write(stream)?;
            stream.write_all(&input.sha256)?;
        }
        stream.write_all(&(self.brief.len() as u16).to_be_bytes())?;
        stream.write_all(self.brief.as_bytes())
    }

    /// Consume exactly one capsule and leave following protocol frames unread.
    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        if protocol::read::<4>(stream)? != DISCRIMINATOR {
            return Err(invalid("unsupported repository capsule encoding"));
        }
        let [version] = protocol::read(stream)?;
        if !matches!(
            version,
            LEGACY_VERSION
                | OUTPUT_BUDGET_VERSION
                | ELASTIC_OUTPUT_VERSION
                | PAGED_MODEL_VERSION
                | PATCH_VERSION
                | OPAQUE_INPUT_VERSION
                | OPAQUE_WINDOW_VERSION
                | OPAQUE_INVOCATION_VERSION
        ) {
            return Err(invalid("unsupported repository capsule encoding"));
        }
        let assignment = u32::from_be_bytes(protocol::read(stream)?);
        if version == PATCH_VERSION {
            let initial = u32::from_be_bytes(protocol::read(stream)?) as usize;
            let ceiling = u32::from_be_bytes(protocol::read(stream)?) as usize;
            let disclosure = u32::from_be_bytes(protocol::read(stream)?) as usize;
            let [count] = protocol::read(stream)?;
            if !(1..=MAX_PATCH_INPUTS).contains(&usize::from(count)) {
                return Err(invalid("repository patch write count exceeds its bound"));
            }
            let mut writes = Vec::with_capacity(count.into());
            for _ in 0..count {
                writes.push(RepositoryWrite::new(
                    RepositoryPath::read(stream)?,
                    u32::from_be_bytes(protocol::read(stream)?),
                    protocol::read(stream)?,
                    u32::from_be_bytes(protocol::read(stream)?),
                )?);
            }
            let (inputs, brief) = Self::read_inputs(stream, MAX_PATCH_INPUTS)?;
            return Self::new_patch(
                assignment,
                RepositoryPatchGrant::new(writes, initial, ceiling)?,
                inputs,
                &brief,
                disclosure,
            );
        }
        let path = RepositoryPath::read(stream)?;
        let revision = u32::from_be_bytes(protocol::read(stream)?);
        let digest = protocol::read(stream)?;
        let max_bytes = if version == LEGACY_VERSION {
            LEGACY_OUTPUT_BYTES
        } else {
            let size = usize::from(u16::from_be_bytes(protocol::read(stream)?));
            if version == OUTPUT_BUDGET_VERSION && size == LEGACY_OUTPUT_BYTES {
                return Err(invalid("noncanonical repository output budget"));
            }
            size
        };
        let initial = if matches!(
            version,
            ELASTIC_OUTPUT_VERSION
                | PAGED_MODEL_VERSION
                | OPAQUE_INPUT_VERSION
                | OPAQUE_WINDOW_VERSION
                | OPAQUE_INVOCATION_VERSION
        ) {
            let size = usize::from(u16::from_be_bytes(protocol::read(stream)?));
            if size == max_bytes && version == ELASTIC_OUTPUT_VERSION {
                return Err(invalid("noncanonical elastic repository output budget"));
            }
            size
        } else {
            max_bytes
        };
        let output =
            RepositoryOutput::with_elastic_bytes(path, revision, digest, initial, max_bytes)?;
        let disclosure = if matches!(
            version,
            PAGED_MODEL_VERSION
                | OPAQUE_INPUT_VERSION
                | OPAQUE_WINDOW_VERSION
                | OPAQUE_INVOCATION_VERSION
        ) {
            let bytes = u32::from_be_bytes(protocol::read(stream)?) as usize;
            (version == PAGED_MODEL_VERSION || bytes != 0).then_some(bytes)
        } else {
            None
        };
        let opaque = matches!(
            version,
            OPAQUE_INPUT_VERSION | OPAQUE_WINDOW_VERSION | OPAQUE_INVOCATION_VERSION
        )
        .then(|| OpaqueInput::read(stream, version))
        .transpose()?;
        let (inputs, brief) = Self::read_inputs(stream, MAX_BUNDLE_FILES)?;
        let mut capsule = Self::new(assignment, output, inputs, &brief)?;
        if let Some(bytes) = disclosure {
            capsule = capsule.with_paged_model_disclosure(bytes)?;
        }
        if let Some(opaque) = opaque {
            capsule = capsule.with_opaque_input(opaque)?;
        }
        Ok(capsule)
    }

    fn read_inputs(
        stream: &mut impl Read,
        max_inputs: usize,
    ) -> io::Result<(Vec<RepositoryInput>, String)> {
        let [count] = protocol::read(stream)?;
        let count = usize::from(count);
        if !(1..=max_inputs).contains(&count) {
            return Err(invalid("repository capsule input count exceeds its bound"));
        }
        let mut inputs = Vec::with_capacity(count);
        for _ in 0..count {
            inputs.push(RepositoryInput::new(
                RepositoryPath::read(stream)?,
                NamedSourceRevision::read(stream)?,
                protocol::read(stream)?,
            ));
        }
        let length = usize::from(u16::from_be_bytes(protocol::read(stream)?));
        if !(1..=MAX_BRIEF_BYTES).contains(&length) {
            return Err(invalid("repository brief exceeds its byte bound"));
        }
        let mut brief = vec![0; length];
        stream.read_exact(&mut brief)?;
        let brief =
            String::from_utf8(brief).map_err(|_| invalid("invalid repository brief UTF-8"))?;
        Ok((inputs, brief))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::{SourceFile, SourceRevision, TaskCapsule};

    const BASE: [u8; 32] = [1; 32];
    const CONTRACT: [u8; 32] = [2; 32];

    fn input(path: &str, name: &str, sha256: [u8; 32]) -> RepositoryInput {
        RepositoryInput::new(
            RepositoryPath::new(path).unwrap(),
            NamedSourceRevision::new(name, 3).unwrap(),
            sha256,
        )
    }

    fn output(path: &str, sha256: [u8; 32]) -> RepositoryOutput {
        RepositoryOutput::new(RepositoryPath::new(path).unwrap(), 4, sha256).unwrap()
    }

    fn fixture() -> RepositoryCapsule {
        RepositoryCapsule::new(
            12,
            output("src/rules.rs", BASE),
            vec![
                input("src/Contract.rs", "contract.rs", CONTRACT),
                input("src/rules.rs", "rules-base.rs", BASE),
            ],
            "Read the exact contract, then update the reviewed rules.",
        )
        .unwrap()
    }

    #[test]
    fn opaque_input_is_exact_versioned_and_separate_from_text_paths() -> io::Result<()> {
        let capsule = fixture();
        let name = RepositoryPath::new("fixtures/reference.bin")?;
        assert!(OpaqueInput::new(name.clone(), [7; 32], 0).is_err());
        assert!(OpaqueInput::new(name.clone(), [7; 32], MAX_OPAQUE_INPUT_BYTES + 1).is_err());
        let grant = OpaqueInput::new(name, [7; 32], MAX_OPAQUE_INPUT_BYTES)?;
        let reviewed = capsule
            .clone()
            .with_paged_model_disclosure(64)?
            .with_opaque_input(grant.clone())?;
        assert_eq!(reviewed.opaque_input(), Some(&grant));
        let wire = reviewed.encode()?;
        assert_eq!(wire[4], 6);
        assert_eq!(RepositoryCapsule::from_bytes(&wire)?, reviewed);
        assert!(RepositoryCapsule::from_bytes(&wire[..wire.len() - 1]).is_err());
        assert!(grant.clone().with_window(usize::MAX, 2, [4; 32]).is_err());
        assert!(
            grant
                .clone()
                .with_window(0, MAX_OPAQUE_WINDOW_BYTES + 1, [4; 32])
                .is_err()
        );
        let observed = capsule
            .clone()
            .with_opaque_input(grant.with_window(16, 8, [4; 32])?)?;
        let wire = observed.encode()?;
        assert_eq!(wire[4], 7);
        assert_eq!(RepositoryCapsule::from_bytes(&wire)?, observed);
        assert!(RepositoryCapsule::from_bytes(&wire[..wire.len() - 1]).is_err());
        let collision = OpaqueInput::new(RepositoryPath::new("src/RULES.rs")?, [7; 32], 4)?;
        assert!(capsule.with_opaque_input(collision).is_err());
        Ok(())
    }

    #[test]
    fn opaque_invocation_binds_binary_input_and_cannot_activate_an_inspection_tool()
    -> io::Result<()> {
        use crate::{hangar_environment::BundledTool, research_observation::Probe};
        let grant = OpaqueInput::new(RepositoryPath::new("fixtures/reference.bin")?, [7; 32], 192)?;
        let probe = Probe::new(vec!["sample".into(), "x y".into()], vec![0, 0xff])?;
        let invocation = grant.clone().with_invocation(probe.clone())?;
        assert!(invocation.clone().with_window(0, 1, [4; 32]).is_err());
        assert!(invocation.clone().with_invocation(probe.clone()).is_err());
        for tool in [
            BundledTool::Sha256,
            BundledTool::ByteWindow,
            BundledTool::ElfMain,
        ] {
            assert!(!invocation.permits_tool(tool));
        }
        let capsule = fixture().with_opaque_input(invocation)?;
        let encoded = capsule.encode()?;
        assert_eq!(encoded[4], OPAQUE_INVOCATION_VERSION);
        assert_eq!(RepositoryCapsule::from_bytes(&encoded)?, capsule);
        assert!(RepositoryCapsule::from_bytes(&encoded[..encoded.len() - 1]).is_err());
        let changed = fixture().with_opaque_input(
            grant.with_invocation(Probe::new(probe.args().to_vec(), vec![0xff, 0])?)?,
        )?;
        assert_ne!(changed.encode()?, encoded);
        Ok(())
    }

    #[test]
    fn repository_path_preserves_exact_spelling_and_rejects_alias_components() {
        assert_eq!(
            RepositoryPath::new("src/Model_V1.2.rs").unwrap().as_str(),
            "src/Model_V1.2.rs"
        );
        for path in [
            "",
            "/src/main.rs",
            "src//main.rs",
            "src/main.rs/",
            "./main.rs",
            "src/../main.rs",
            "src/.git/config",
            "src/.draft",
            "src\\main.rs",
            "src/main\n.rs",
            "src/with space.rs",
            "src/café.rs",
        ] {
            assert!(RepositoryPath::new(path).is_err(), "accepted {path:?}");
        }
        assert!(RepositoryPath::new(&"a".repeat(MAX_COMPONENT_BYTES + 1)).is_err());
        let component = "x".repeat(MAX_COMPONENT_BYTES);
        let prefix = [&*component; 4].join("/");
        assert!(RepositoryPath::new(&format!("{prefix}/x")).is_err());
    }

    #[test]
    fn repository_capsule_requires_existing_exact_base_and_unique_inputs() {
        let base = input("src/rules.rs", "base.rs", BASE);
        let result = output("src/rules.rs", BASE);
        for inputs in [
            vec![],
            vec![input("src/another.rs", "other.rs", BASE)],
            vec![input("src/rules.rs", "base.rs", CONTRACT)],
            vec![input("src/Rules.rs", "base.rs", BASE)],
            vec![base.clone(), base.clone()],
            vec![input("src/Rules.rs", "other.rs", BASE), base.clone()],
            vec![base.clone(), input("src/rules.rs/child", "child.rs", BASE)],
            vec![input("src/aaa.rs", "base.rs", BASE), base.clone()],
            vec![base, input("src/aaa.rs", "other.rs", BASE)],
        ] {
            assert!(RepositoryCapsule::new(12, result.clone(), inputs, "Brief").is_err());
        }
        assert!(RepositoryOutput::new(result.path, 0, BASE).is_err());
    }

    #[test]
    fn repository_output_budget_is_part_of_the_canonical_capsule() -> io::Result<()> {
        let legacy = fixture();
        let mut v2 = legacy.clone();
        v2.output = RepositoryOutput::with_max_bytes(
            legacy.output.path.clone(),
            legacy.output.revision,
            BASE,
            DEFAULT_OUTPUT_BYTES,
        )?;
        let original = legacy.encode()?;
        let larger = v2.encode()?;
        assert_eq!(original[4], LEGACY_VERSION);
        assert_eq!(larger[4], OUTPUT_BUDGET_VERSION);
        assert_eq!(
            RepositoryCapsule::from_bytes(&original)?
                .output()
                .max_bytes(),
            LEGACY_OUTPUT_BYTES
        );
        assert_eq!(RepositoryCapsule::from_bytes(&larger)?, v2);
        for invalid in [0, MAX_REPOSITORY_OUTPUT_BYTES + 1] {
            assert!(
                RepositoryOutput::with_max_bytes(v2.output.path.clone(), 4, BASE, invalid).is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn repository_capsule_round_trip_is_versioned_and_separate_from_legacy() -> io::Result<()> {
        let capsule = fixture();
        let encoded = capsule.encode()?;
        assert!(encoded.len() <= RepositoryCapsule::MAX_ENCODED_BYTES);
        assert!(RepositoryCapsule::has_discriminator(&encoded));
        assert_eq!(&encoded[..5], &[0, 0, 0, 0, 1]);
        assert_eq!(RepositoryCapsule::from_bytes(&encoded)?, capsule);
        assert!(TaskCapsule::read(&mut encoded.as_slice()).is_err());

        let legacy = TaskCapsule::new(
            12,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            "Legacy fixture",
        )?;
        let mut legacy_bytes = Vec::new();
        legacy.write(&mut legacy_bytes)?;
        assert!(!RepositoryCapsule::has_discriminator(&legacy_bytes));
        assert!(RepositoryCapsule::from_bytes(&legacy_bytes).is_err());

        let mut with_tail = encoded.clone();
        with_tail.extend_from_slice(b"next frame");
        let mut reader = with_tail.as_slice();
        assert_eq!(RepositoryCapsule::read(&mut reader)?, capsule);
        assert_eq!(reader, b"next frame");
        assert!(RepositoryCapsule::from_bytes(&with_tail).is_err());

        let mut unsupported = encoded;
        unsupported[4] = 2;
        assert!(RepositoryCapsule::has_discriminator(&unsupported));
        assert!(RepositoryCapsule::from_bytes(&unsupported).is_err());
        Ok(())
    }

    #[test]
    fn repository_capsule_refuses_truncation_and_overlong_fields() -> io::Result<()> {
        let capsule = fixture();
        let encoded = capsule.encode()?;
        for end in 0..encoded.len() {
            assert!(RepositoryCapsule::from_bytes(&encoded[..end]).is_err());
        }
        let mut bad_path_length = encoded.clone();
        bad_path_length[9..11].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(RepositoryCapsule::from_bytes(&bad_path_length).is_err());
        let count_offset = 11 + capsule.output.path.as_str().len() + 4 + 32;
        let mut bad_count = encoded;
        bad_count[count_offset] = u8::MAX;
        assert!(RepositoryCapsule::from_bytes(&bad_count).is_err());
        Ok(())
    }
}
