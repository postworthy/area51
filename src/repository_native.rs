//! Bounded Native repository session over an already authenticated broker.
//!
//! The caller owns the guest deadline, operation budget, and authorization to
//! disclose inputs. This module never opens checkout paths or calls inference.

use sha2::Digest;
use std::io::{self, Read, Write};

use crate::{
    protocol,
    repository_capsule::{MAX_MODEL_PAGE_BYTES, RepositoryCapsule, RepositoryPath},
    repository_patch_wire,
    source_bundle::{self, MAX_CHECKOUT_STAGED_BYTES, MAX_REPOSITORY_SOURCE_BYTES},
};

pub const RUN_REPOSITORY_NATIVE: u8 = 88;
pub const RUN_REPOSITORY_CHECK: u8 = 90;
pub const RUN_REPOSITORY_PATCH: u8 = 110;

// These tags are local to the repository session after its launch opcode.
mod frame {
    pub const STAGED: u8 = 1;
    pub const READ: u8 = 2;
    pub const READ_BACK: u8 = 3;
    pub const REPLACE: u8 = 4;
    pub const REPLACED: u8 = 5;
    pub const COMPLETE: u8 = 6;
    pub const COMPLETED: u8 = 7;
    pub const ABORT: u8 = 8;
    pub const ABORTED: u8 = 9;
    pub const CHECK_STAGED: u8 = 10;
    pub const FINISH_CHECK: u8 = 11;
    pub const CHECK_FINISHED: u8 = 12;
    pub const READ_RANGE: u8 = 13;
    pub const RANGE_BACK: u8 = 14;
    pub const PATCH_STAGED: u8 = 15;
    pub const PREPARE_PATCH: u8 = 16;
    pub const PATCH_PREPARED: u8 = 17;
    pub const COMPLETE_PATCH: u8 = 18;
    pub const PATCH_COMPLETED: u8 = 19;
    pub const ENABLE_BUNDLED_TOOL: u8 = 20;
    pub const BUNDLED_TOOL_ENABLED: u8 = 21;
    pub const USE_BUNDLED_TOOL: u8 = 22;
    pub const BUNDLED_TOOL_RESULT: u8 = 23;
    pub const CAPTURE_CUTOVER: u8 = 24;
    pub const FREEZE_CUTOVER: u8 = 25;
    pub const CUTOVER_WORKSPACE: u8 = 26;
    pub const THAW_CUTOVER: u8 = 27;
    pub const CUTOVER_THAWED: u8 = 28;
    pub const RESTORE_CUTOVER: u8 = 29;
    pub const CUTOVER_RESTORED: u8 = 30;
    pub const USE_OPAQUE_CHECKSUM: u8 = 31;
    pub const USE_OPAQUE_WINDOW: u8 = 32;
    pub const USE_ELF_ANALYZER: u8 = 33;
    pub const ELF_ANALYSIS_FAILED: u8 = 34;
    pub const INVOKE_OPAQUE: u8 = 35;
    pub const OPAQUE_INVOCATION_RESULT: u8 = 36;
}

use crate::hangar_checkpoint::{Checkpoint, MAX_CHECKPOINT_BYTES, StagedFile, Workspace};
use crate::hangar_environment::{
    BundledTool, Hash, MAX_TOOL_BUNDLE_BYTES, validate_c_object, validate_tool_bundle,
};

pub trait GuestTools {
    fn enable(&mut self, tool: BundledTool, bundle: Option<(Hash, &[u8])>) -> io::Result<Hash>;
    fn run(&mut self, tool: BundledTool, input: &[u8]) -> io::Result<Vec<u8>>;
    fn invoke_opaque(
        &mut self,
        _input: &[u8],
        _probe: &crate::research_observation::Probe,
    ) -> io::Result<crate::research_observation::ProbeOutcome> {
        Err(denied(
            "this adapter does not support exact opaque invocation",
        ))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Replacement,
    ReadOnly,
    Patch,
}

impl Mode {
    fn staged(self) -> u8 {
        match self {
            Self::Replacement => frame::STAGED,
            Self::ReadOnly => frame::CHECK_STAGED,
            Self::Patch => frame::PATCH_STAGED,
        }
    }
}

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
pub use host::{ConfirmedPatch, HostRepository, PreparedPatchReceipt, patch_offer_digest};

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod host {
    use crate::hangar_environment::MAX_OBJECT_BYTES;
    use crate::repository_patch::{FilePatch, PreparedPatch};
    use sha2::{Digest, Sha256};

    use super::*;

    /// This broker receipt confirms preparation, not publication.
    #[derive(Clone)]
    pub struct PreparedPatchReceipt {
        offer_digest: [u8; 32],
        files: usize,
        edit_bytes: usize,
        allocated_edit_bytes: usize,
    }

    impl PreparedPatchReceipt {
        pub fn offer_digest(&self) -> [u8; 32] {
            self.offer_digest
        }
        pub fn files(&self) -> usize {
            self.files
        }
        pub fn edit_bytes(&self) -> usize {
            self.edit_bytes
        }
        pub fn allocated_edit_bytes(&self) -> usize {
            self.allocated_edit_bytes
        }
    }

    pub fn patch_offer_digest(patches: &[FilePatch<'_>]) -> io::Result<[u8; 32]> {
        let mut canonical = Vec::new();
        repository_patch_wire::write_offer(&mut canonical, patches)?;
        Ok(Sha256::digest(canonical).into())
    }

    /// Only the broker can construct this after checking a guest's final receipt.
    pub struct ConfirmedPatch {
        candidate: PreparedPatch,
        capsule_digest: [u8; 32],
    }

    impl ConfirmedPatch {
        pub fn candidate(&self) -> &PreparedPatch {
            &self.candidate
        }
        pub fn capsule_digest(&self) -> &[u8; 32] {
            &self.capsule_digest
        }
    }

    pub struct HostRepository<'a, S> {
        stream: &'a mut S,
        capsule: &'a RepositoryCapsule,
        sources: Vec<&'a [u8]>,
        replacement: Option<Vec<u8>>,
        prepared_patch: Option<PreparedPatch>,
        mode: Mode,
        checked_sources: u8,
        poisoned: bool,
        active_tool: Option<BundledTool>,
        cutover_frozen: bool,
        cutover_restored: bool,
        invocation_spent: bool,
    }

    impl<'a, S: Read + Write> HostRepository<'a, S> {
        /// Validate every staged source before starting the authenticated guest session.
        pub fn stage(
            stream: &'a mut S,
            capsule: &'a RepositoryCapsule,
            entries: &[source_bundle::SourceEntry<'a>],
        ) -> io::Result<Self> {
            Self::stage_mode(stream, capsule, entries, Mode::Replacement, None)
        }

        pub fn stage_opaque(
            stream: &'a mut S,
            capsule: &'a RepositoryCapsule,
            entries: &[source_bundle::SourceEntry<'a>],
            bytes: &[u8],
        ) -> io::Result<Self> {
            Self::stage_mode(stream, capsule, entries, Mode::Replacement, Some(bytes))
        }

        /// Stage the exact reviewed inputs for a check that cannot create an artifact.
        pub fn stage_read_only(
            stream: &'a mut S,
            capsule: &'a RepositoryCapsule,
            entries: &[source_bundle::SourceEntry<'a>],
        ) -> io::Result<Self> {
            Self::stage_mode(stream, capsule, entries, Mode::ReadOnly, None)
        }

        pub fn stage_patch(
            stream: &'a mut S,
            capsule: &'a RepositoryCapsule,
            entries: &[source_bundle::SourceEntry<'a>],
        ) -> io::Result<Self> {
            Self::stage_mode(stream, capsule, entries, Mode::Patch, None)
        }

        fn stage_mode(
            stream: &'a mut S,
            capsule: &'a RepositoryCapsule,
            entries: &[source_bundle::SourceEntry<'a>],
            mode: Mode,
            opaque: Option<&[u8]>,
        ) -> io::Result<Self> {
            require_mode(capsule, mode == Mode::Patch)?;
            match (capsule.opaque_input(), opaque) {
                (Some(expected), Some(bytes)) => validate_opaque(expected, bytes)?,
                (None, None) => {}
                _ => {
                    return Err(denied(
                        "opaque input requires its distinct exact staging route",
                    ));
                }
            }
            if entries.len() != capsule.inputs().len() {
                return Err(invalid("repository source count differs from the capsule"));
            }
            let sources = capsule
                .inputs()
                .iter()
                .map(|input| {
                    let (_, body) = entries
                        .iter()
                        .find(|(revision, _)| *revision == input.source())
                        .ok_or_else(|| {
                            invalid("repository source is missing its exact revision")
                        })?;
                    Ok(*body)
                })
                .collect::<io::Result<Vec<_>>>()?;
            validate_staging(capsule, &sources)?;
            for (input, body) in capsule.inputs().iter().zip(&sources) {
                if &<[u8; 32]>::from(Sha256::digest(body)) != input.sha256() {
                    return Err(invalid(
                        "repository source differs from its reviewed digest",
                    ));
                }
            }

            let opcode = match mode {
                Mode::Replacement => RUN_REPOSITORY_NATIVE,
                Mode::ReadOnly => RUN_REPOSITORY_CHECK,
                Mode::Patch => RUN_REPOSITORY_PATCH,
            };
            stream.write_all(&[opcode])?;
            write_staging(stream, capsule, &sources)?;
            if let Some(bytes) = opaque {
                stream.write_all(bytes)?;
            }
            stream.flush()?;
            protocol::expect(stream, mode.staged())?;
            let (received_capsule, received_sources) = read_staging(stream, mode == Mode::Patch)?;
            if &received_capsule != capsule || received_sources != sources {
                return Err(invalid(
                    "repository staging receipt differs from the authorized inputs",
                ));
            }
            if let Some(expected) = capsule.opaque_input()
                && protocol::read::<32>(stream)? != *expected.sha256()
            {
                return Err(invalid(
                    "opaque staging receipt differs from authorized bytes",
                ));
            }
            Ok(Self {
                stream,
                capsule,
                sources,
                replacement: None,
                prepared_patch: None,
                mode,
                checked_sources: 0,
                poisoned: false,
                active_tool: None,
                cutover_frozen: false,
                cutover_restored: false,
                invocation_spent: false,
            })
        }

        /// Read the selected staged revision or the current reviewed output.
        /// An ungranted selector returns `None` without sending a guest frame.
        pub fn read(
            &mut self,
            path: &RepositoryPath,
            revision: u32,
        ) -> io::Result<Option<Vec<u8>>> {
            self.require_usable()?;
            if self.mode == Mode::Patch {
                return Ok(None);
            }
            let mut checked_index = None;
            let expected = if self.mode == Mode::ReadOnly {
                checked_index = input_index(self.capsule, path, revision);
                checked_index.map(|index| self.sources[index])
            } else {
                read_material(
                    self.capsule,
                    &self.sources,
                    self.replacement.as_deref(),
                    path,
                    revision,
                )
            };
            let Some(expected) = expected.map(<[u8]>::to_vec) else {
                return Ok(None);
            };
            self.exchange(|stream| {
                stream.write_all(&[frame::READ])?;
                write_selector(stream, path, revision)?;
                stream.flush()?;
                verify_receipt(stream, frame::READ_BACK, path, revision, &expected)
            })?;
            if let Some(index) = checked_index {
                self.checked_sources |= 1 << index;
            }
            Ok(Some(expected))
        }

        /// Return only a page from the immutable input, even if an output was staged.
        /// Rejected ranges produce no guest frames.
        pub fn read_range(
            &mut self,
            path: &RepositoryPath,
            revision: u32,
            offset: usize,
            length: usize,
        ) -> io::Result<Option<Vec<u8>>> {
            self.require_usable()?;
            if self.mode == Mode::ReadOnly || self.capsule.model_disclosure_bytes().is_none() {
                return Ok(None);
            }
            let Some(expected) = input_index(self.capsule, path, revision)
                .and_then(|index| exact_page(self.sources[index], offset, length))
                .map(<[u8]>::to_vec)
            else {
                return Ok(None);
            };
            self.exchange(|stream| {
                stream.write_all(&[frame::READ_RANGE])?;
                write_selector(stream, path, revision)?;
                stream.write_all(&(offset as u32).to_be_bytes())?;
                stream.write_all(&(length as u32).to_be_bytes())?;
                stream.flush()?;
                verify_receipt(stream, frame::RANGE_BACK, path, revision, &expected)
            })?;
            Ok(Some(expected))
        }

        /// Replace the exact reviewed output once. Invalid selections, stale
        /// bases, invalid text and unchanged replacements send no guest frame.
        pub fn replace(
            &mut self,
            path: &RepositoryPath,
            revision: u32,
            base_sha256: &[u8; 32],
            replacement: &[u8],
        ) -> io::Result<bool> {
            self.require_usable()?;
            if self.mode != Mode::Replacement
                || !permits_replacement(
                    self.capsule,
                    &self.sources,
                    self.replacement.as_deref(),
                    path,
                    revision,
                    base_sha256,
                    replacement,
                )
            {
                return Ok(false);
            }
            self.exchange(|stream| {
                stream.write_all(&[frame::REPLACE])?;
                write_selector(stream, path, revision)?;
                stream.write_all(base_sha256)?;
                write_text(stream, replacement)?;
                stream.flush()?;
                verify_receipt(stream, frame::REPLACED, path, revision, replacement)
            })?;
            self.replacement = Some(replacement.to_vec());
            Ok(true)
        }

        /// Complete only after one verified replacement and an exact final receipt.
        pub fn complete(mut self) -> io::Result<Vec<u8>> {
            self.require_usable()?;
            if self.mode != Mode::Replacement {
                return Err(denied(
                    "repository replacement route cannot complete this artifact",
                ));
            }
            let replacement = self.replacement.take().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "repository output has no verified replacement",
                )
            })?;
            let output = self.capsule.output();
            self.exchange(|stream| {
                stream.write_all(&[frame::COMPLETE])?;
                stream.flush()?;
                verify_receipt(
                    stream,
                    frame::COMPLETED,
                    output.path(),
                    output.revision(),
                    &replacement,
                )
            })?;
            Ok(replacement)
        }

        /// Stage candidates against all exact write grants. A stale second base produces
        /// no wire offer and leaves the session available for a corrected batch.
        pub fn prepare_patch(
            &mut self,
            patches: &[FilePatch<'_>],
        ) -> io::Result<PreparedPatchReceipt> {
            self.require_usable()?;
            if self.mode != Mode::Patch || self.prepared_patch.is_some() {
                return Err(denied(
                    "repository session cannot stage another atomic patch",
                ));
            }
            let expected = repository_patch_wire::prepare(self.capsule, &self.sources, patches)?;
            let receipt = repository_patch_wire::receipt(
                self.capsule
                    .patch_grant()
                    .ok_or_else(|| invalid("missing atomic patch grant"))?,
                &expected,
            )?;
            let offer_digest = patch_offer_digest(patches)?;
            self.exchange(|stream| {
                stream.write_all(&[frame::PREPARE_PATCH])?;
                repository_patch_wire::write_offer(stream, patches)?;
                verify_patch_receipt(stream, frame::PATCH_PREPARED, &receipt)
            })?;
            let staged = PreparedPatchReceipt {
                offer_digest,
                files: expected.files.len(),
                edit_bytes: expected.edit_bytes,
                allocated_edit_bytes: expected.allocated_edit_bytes,
            };
            self.prepared_patch = Some(expected);
            Ok(staged)
        }

        /// Return confirmed candidates only. The caller must still run the
        /// reviewed verification and atomically publish the entire set.
        pub fn complete_patch(mut self) -> io::Result<ConfirmedPatch> {
            self.require_usable()?;
            let expected = self
                .prepared_patch
                .take()
                .ok_or_else(|| denied("repository session has no confirmed patch candidate"))?;
            let receipt = repository_patch_wire::receipt(
                self.capsule
                    .patch_grant()
                    .ok_or_else(|| invalid("missing atomic patch grant"))?,
                &expected,
            )?;
            self.exchange(|stream| {
                stream.write_all(&[frame::COMPLETE_PATCH])?;
                stream.flush()?;
                verify_patch_receipt(stream, frame::PATCH_COMPLETED, &receipt)
            })?;
            Ok(ConfirmedPatch {
                candidate: expected,
                capsule_digest: Sha256::digest(self.capsule.encode()?).into(),
            })
        }

        /// Finish a check only after at least one exact approved input read.
        /// No source contents or artifact are accepted at this boundary.
        pub fn finish_check(mut self) -> io::Result<()> {
            self.require_usable()?;
            if self.mode != Mode::ReadOnly || self.checked_sources == 0 {
                return Err(denied(
                    "repository check has no verified read-only source reads",
                ));
            }
            let checked_sources = self.checked_sources;
            self.exchange(|stream| {
                stream.write_all(&[frame::FINISH_CHECK])?;
                stream.flush()?;
                protocol::expect(stream, frame::CHECK_FINISHED)?;
                if protocol::read::<1>(stream)? != [checked_sources] {
                    return Err(invalid(
                        "repository check receipt differs from the verified reads",
                    ));
                }
                Ok(())
            })
        }

        /// The trusted host must first spend an exact tool approval. This
        /// method transfers only the fixed operation and, where applicable,
        /// the exact Director-reviewed inert bundle.
        pub fn enable_bundled_tool(
            &mut self,
            tool: BundledTool,
            bundle: Option<(Hash, &[u8])>,
        ) -> io::Result<()> {
            if self.mode == Mode::ReadOnly || self.active_tool.is_some() {
                return Err(denied(
                    "the repository tool is already enabled or out of scope",
                ));
            }
            if self
                .capsule
                .opaque_input()
                .is_some_and(|input| !input.permits_tool(tool))
            {
                return Err(denied("tool differs from the opaque input review"));
            }
            if tool.opaque_only() && self.capsule.opaque_input().is_none() {
                return Err(denied("the selected tool requires an opaque input"));
            }
            if (tool == BundledTool::CObject) != bundle.is_some() {
                return Err(denied("the fixed tool does not match the supplied bundle"));
            }
            if let Some((digest, bytes)) = bundle {
                validate_tool_bundle(bytes, digest)?;
            }
            self.exchange(|stream| {
                stream.write_all(&[frame::ENABLE_BUNDLED_TOOL, tool as u8])?;
                let expected = if let Some((digest, bytes)) = bundle {
                    stream.write_all(&digest)?;
                    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
                    stream.write_all(bytes)?;
                    digest
                } else if let Some(query) = tool.elf_query() {
                    crate::hangar_environment::elf_analyzer_proof(query)
                } else {
                    Sha256::digest([]).into()
                };
                stream.flush()?;
                protocol::expect(stream, frame::BUNDLED_TOOL_ENABLED)?;
                protocol::expect(stream, tool as u8)?;
                if protocol::read::<32>(stream)? != expected {
                    return Err(invalid("bundled tool installation proof differs"));
                }
                Ok(())
            })?;
            self.active_tool = Some(tool);
            Ok(())
        }

        pub fn compile_with_tool(
            &mut self,
            path: &RepositoryPath,
            revision: u32,
        ) -> io::Result<Vec<u8>> {
            if self.active_tool != Some(BundledTool::CObject)
                || input_index(self.capsule, path, revision).is_none()
            {
                return Err(denied("the C build tool or input is not authorized"));
            }
            let mut object = Vec::new();
            self.exchange(|stream| {
                stream.write_all(&[frame::USE_BUNDLED_TOOL, BundledTool::CObject as u8])?;
                write_selector(stream, path, revision)?;
                stream.flush()?;
                protocol::expect(stream, frame::BUNDLED_TOOL_RESULT)?;
                let size = u32::from_be_bytes(protocol::read(stream)?) as usize;
                if !(64..=MAX_OBJECT_BYTES).contains(&size) {
                    return Err(invalid("invalid object receipt size"));
                }
                object.resize(size, 0);
                stream.read_exact(&mut object)?;
                validate_c_object(&object)
            })?;
            Ok(object)
        }

        /// A checksum may only be obtained for an exact staged input. Check
        /// the guest result against the already-authorized source revision.
        pub fn checksum_with_tool(
            &mut self,
            path: &RepositoryPath,
            revision: u32,
        ) -> io::Result<[u8; 32]> {
            if self.active_tool != Some(BundledTool::Sha256) {
                return Err(denied("the repository checksum tool is not enabled"));
            }
            let index = input_index(self.capsule, path, revision)
                .ok_or_else(|| denied("the bundled tool input is not an approved revision"))?;
            let digest = *self.capsule.inputs()[index].sha256();
            self.exchange(|stream| {
                stream.write_all(&[frame::USE_BUNDLED_TOOL, BundledTool::Sha256 as u8])?;
                write_selector(stream, path, revision)?;
                stream.flush()?;
                protocol::expect(stream, frame::BUNDLED_TOOL_RESULT)?;
                if protocol::read::<32>(stream)? != digest {
                    return Err(invalid("bundled tool returned a different input digest"));
                }
                Ok(())
            })?;
            Ok(digest)
        }

        pub fn checksum_opaque_with_tool(&mut self) -> io::Result<Hash> {
            if self.active_tool != Some(BundledTool::Sha256) {
                return Err(denied("the repository checksum tool is not enabled"));
            }
            let digest = *self
                .capsule
                .opaque_input()
                .ok_or_else(|| denied("no opaque input is granted"))?
                .sha256();
            self.exchange(|stream| {
                stream.write_all(&[frame::USE_OPAQUE_CHECKSUM])?;
                stream.flush()?;
                protocol::expect(stream, frame::BUNDLED_TOOL_RESULT)?;
                if protocol::read::<32>(stream)? != digest {
                    return Err(invalid("opaque checksum differs from the exact grant"));
                }
                Ok(())
            })?;
            Ok(digest)
        }

        pub fn observe_opaque_window(&mut self) -> io::Result<Vec<u8>> {
            let window = self
                .capsule
                .opaque_input()
                .and_then(|input| input.window())
                .filter(|_| self.active_tool == Some(BundledTool::ByteWindow))
                .ok_or_else(|| denied("no active byte-window grant"))?;
            let mut bytes = vec![0; window.length()];
            self.exchange(|stream| {
                stream.write_all(&[frame::USE_OPAQUE_WINDOW])?;
                stream.flush()?;
                protocol::expect(stream, frame::BUNDLED_TOOL_RESULT)?;
                stream.read_exact(&mut bytes)?;
                if <Hash>::from(Sha256::digest(&bytes)) != *window.sha256() {
                    return Err(invalid("opaque observation differs from the exact review"));
                }
                Ok(())
            })?;
            Ok(bytes)
        }

        pub fn analyze_opaque_elf(&mut self) -> io::Result<Vec<u8>> {
            if self.active_tool.and_then(BundledTool::elf_query).is_none()
                || self.capsule.opaque_input().is_none()
            {
                return Err(denied("no active ELF analysis grant"));
            }
            let mut bytes = Vec::new();
            self.exchange(|stream| {
                stream.write_all(&[frame::USE_ELF_ANALYZER])?;
                stream.flush()?;
                match protocol::read::<1>(stream)?[0] {
                    frame::BUNDLED_TOOL_RESULT => (),
                    frame::ELF_ANALYSIS_FAILED => {
                        let reason = match protocol::read::<1>(stream)?[0] {
                            1 => "pinned ELF analyzer or a dependency is unavailable",
                            2 => "pinned ELF analyzer exited unsuccessfully",
                            3 => "pinned ELF analyzer did not return safe bounded text",
                            5 => "could not establish the read-only guest ELF input mount",
                            _ => "pinned ELF analyzer could not complete its confined invocation",
                        };
                        return Err(io::Error::other(reason));
                    }
                    _ => return Err(invalid("unexpected ELF analysis result frame")),
                }
                let size = u32::from_be_bytes(protocol::read::<4>(stream)?) as usize;
                if !(1..=crate::hangar_environment::ELF_ANALYSIS_BYTES).contains(&size) {
                    return Err(invalid("ELF analysis exceeds its exact result budget"));
                }
                bytes.resize(size, 0);
                stream.read_exact(&mut bytes)?;
                crate::hangar_environment::validate_elf_analysis(&bytes)?;
                Ok(())
            })?;
            Ok(bytes)
        }

        /// Invoke only the reviewed capsule inputs, without sending a new
        /// command or accepting an alternate probe from a caller.
        pub fn invoke_opaque(&mut self) -> io::Result<crate::research_observation::ProbeOutcome> {
            let digest = self
                .capsule
                .opaque_input()
                .and_then(|input| input.invocation())
                .ok_or_else(|| denied("no exact opaque invocation grant"))?
                .invocation_digest()?;
            if self.mode != Mode::Replacement || self.invocation_spent {
                return Err(denied("opaque invocation grant is not available"));
            }
            self.invocation_spent = true;
            let mut result = None;
            self.exchange(|stream| {
                stream.write_all(&[frame::INVOKE_OPAQUE])?;
                stream.flush()?;
                protocol::expect(stream, frame::OPAQUE_INVOCATION_RESULT)?;
                if protocol::read::<32>(stream)? != digest {
                    return Err(invalid("invocation response crossed its reviewed probe"));
                }
                result = Some(crate::research_observation::read_invocation_outcome(
                    stream,
                )?);
                Ok(())
            })?;
            Ok(result.expect("verified invocation response"))
        }

        /// End a healthy session without accepting any artifact. Close a
        /// poisoned transport instead of trying to recover its frame boundary.
        pub fn abort(mut self) -> io::Result<()> {
            self.raw_exchange(|stream| {
                stream.write_all(&[frame::ABORT])?;
                stream.flush()?;
                protocol::expect(stream, frame::ABORTED)
            })
        }

        /// Capture exactly the current uncommitted workspace. The receipt
        /// checks the guest's observation against independently confirmed
        /// output bytes held by the broker.
        pub fn capture_cutover_workspace(&mut self) -> io::Result<Workspace> {
            self.observe_cutover(frame::CAPTURE_CUTOVER)
        }

        /// The guest rejects subsequent work until the broker either thaws
        /// this session or retires it. No worker tool observes a freeze token.
        pub fn freeze_cutover_workspace(&mut self) -> io::Result<Workspace> {
            let workspace = self.observe_cutover(frame::FREEZE_CUTOVER)?;
            self.cutover_frozen = true;
            Ok(workspace)
        }

        pub fn thaw_cutover_workspace(&mut self) -> io::Result<()> {
            if !self.cutover_frozen {
                return Err(denied("no frozen cutover workspace"));
            }
            self.raw_exchange(|stream| {
                stream.write_all(&[frame::THAW_CUTOVER])?;
                stream.flush()?;
                protocol::expect(stream, frame::CUTOVER_THAWED)
            })?;
            self.cutover_frozen = false;
            Ok(())
        }

        /// Called by the trusted successor broker after exact staging and
        /// durable registration. This does not publish or expand file grants.
        pub fn restore_cutover(&mut self, checkpoint: &Checkpoint) -> io::Result<()> {
            if self.mode != Mode::Replacement || self.cutover_restored || self.replacement.is_some()
            {
                return Err(denied(
                    "cutover restore needs a fresh replacement workspace",
                ));
            }
            let restored = restore_replacement(self.capsule, checkpoint)?;
            let bytes = checkpoint.encode()?;
            let digest: Hash = Sha256::digest(&bytes).into();
            self.exchange(|stream| {
                stream.write_all(&[frame::RESTORE_CUTOVER])?;
                stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
                stream.write_all(&bytes)?;
                stream.flush()?;
                protocol::expect(stream, frame::CUTOVER_RESTORED)?;
                if protocol::read::<32>(stream)? != digest {
                    return Err(invalid(
                        "successor did not acknowledge the exact checkpoint",
                    ));
                }
                Ok(())
            })?;
            self.replacement = restored;
            self.cutover_restored = true;
            Ok(())
        }

        fn observe_cutover(&mut self, tag: u8) -> io::Result<Workspace> {
            if self.mode == Mode::ReadOnly {
                return Err(denied("read-only workers cannot checkpoint a cutover"));
            }
            let workspace = current_workspace(
                self.capsule,
                self.replacement.as_deref(),
                self.prepared_patch.as_ref(),
            )?;
            self.exchange(|stream| {
                stream.write_all(&[tag])?;
                stream.flush()?;
                protocol::expect(stream, frame::CUTOVER_WORKSPACE)?;
                if protocol::read::<32>(stream)? != workspace.fingerprint() {
                    return Err(invalid("guest cutover workspace differs from the broker"));
                }
                Ok(())
            })?;
            Ok(workspace)
        }

        fn require_usable(&self) -> io::Result<()> {
            if self.poisoned {
                Err(invalid("repository broker session lost its frame boundary"))
            } else {
                Ok(())
            }
        }

        fn exchange(&mut self, call: impl FnOnce(&mut S) -> io::Result<()>) -> io::Result<()> {
            if self.cutover_frozen {
                return Err(denied("workspace is frozen for base cutover"));
            }
            self.raw_exchange(call)
        }

        fn raw_exchange(&mut self, call: impl FnOnce(&mut S) -> io::Result<()>) -> io::Result<()> {
            self.require_usable()?;
            self.poisoned = true;
            call(self.stream)?;
            self.poisoned = false;
            Ok(())
        }
    }

    fn verify_patch_receipt(stream: &mut impl Read, tag: u8, expected: &[u8]) -> io::Result<()> {
        protocol::expect(stream, tag)?;
        let mut actual = vec![0; expected.len()];
        stream.read_exact(&mut actual)?;
        if actual != expected {
            return Err(invalid(
                "atomic patch receipt differs from independently prepared bytes",
            ));
        }
        Ok(())
    }

    fn verify_receipt(
        stream: &mut impl Read,
        tag: u8,
        path: &RepositoryPath,
        revision: u32,
        bytes: &[u8],
    ) -> io::Result<()> {
        protocol::expect(stream, tag)?;
        let (actual_path, actual_revision) = read_selector(stream)?;
        if &actual_path != path
            || actual_revision != revision
            || read_text_bounded(stream, bytes.len())? != bytes
        {
            return Err(invalid(
                "repository receipt differs from the exact file revision and bytes",
            ));
        }
        Ok(())
    }
}

/// Serve a repository session after the caller consumes `RUN_REPOSITORY_NATIVE`.
/// Keep all materials in bounded private memory and never resolve a host path.
pub fn run_guest(stream: &mut (impl Read + Write)) -> io::Result<()> {
    run_guest_session(stream, Mode::Replacement)
}

/// Serve a read-only check after the caller consumes `RUN_REPOSITORY_CHECK`.
pub fn run_guest_read_only(stream: &mut (impl Read + Write)) -> io::Result<()> {
    run_guest_session(stream, Mode::ReadOnly)
}

/// Serve the atomic patch broker. It cannot modify the host checkout.
pub fn run_guest_patch(stream: &mut (impl Read + Write)) -> io::Result<()> {
    run_guest_session(stream, Mode::Patch)
}

fn run_guest_session(stream: &mut (impl Read + Write), mode: Mode) -> io::Result<()> {
    run_guest_session_with_tools(stream, mode, None)
}

/// The trusted guest exposes this loop only after mounting the exact
/// read-only OCI backing. The adapter still selects every executable.
pub fn run_guest_with_tools(
    stream: &mut (impl Read + Write),
    patch: bool,
    run: &mut dyn GuestTools,
) -> io::Result<()> {
    let mode = if patch {
        Mode::Patch
    } else {
        Mode::Replacement
    };
    run_guest_session_with_tools(stream, mode, Some(run))
}

fn run_guest_session_with_tools(
    stream: &mut (impl Read + Write),
    mode: Mode,
    mut run_tool: Option<&mut dyn GuestTools>,
) -> io::Result<()> {
    let (capsule, sources) = read_staging(stream, mode == Mode::Patch)?;
    let opaque = if let Some(input) = capsule.opaque_input() {
        if mode != Mode::Replacement || run_tool.is_none() {
            return Err(denied(
                "opaque input is not available in this guest profile",
            ));
        }
        let mut bytes = vec![0; input.bytes()];
        stream.read_exact(&mut bytes)?;
        validate_opaque(input, &bytes)?;
        Some(bytes)
    } else {
        None
    };
    let mut replacement: Option<Vec<u8>> = None;
    let mut patch_receipt = None;
    let mut prepared = None;
    let mut checked_sources = 0;
    let mut active_tool = None;
    let mut cutover_frozen = false;
    let mut restored = None;
    stream.write_all(&[mode.staged()])?;
    write_staging(stream, &capsule, &sources)?;
    if let Some(input) = capsule.opaque_input() {
        stream.write_all(input.sha256())?;
    }
    stream.flush()?;
    if let Some(probe) = capsule.opaque_input().and_then(|input| input.invocation()) {
        // This capsule version has its own noninteractive path. It never
        // enters the regular mutable workspace or additive tool loop.
        let [tag] = protocol::read(stream)?;
        if tag != frame::ABORT {
            if tag != frame::INVOKE_OPAQUE {
                return Err(denied(
                    "opaque invocation session accepts only its exact operation",
                ));
            }
            let input = opaque
                .as_deref()
                .ok_or_else(|| denied("no opaque input staged"))?;
            crate::research_observation::require_debian_invocation(input)?;
            let result = run_tool
                .as_mut()
                .ok_or_else(|| denied("no OCI invocation adapter"))?
                .invoke_opaque(input, probe)?;
            stream.write_all(&[frame::OPAQUE_INVOCATION_RESULT])?;
            stream.write_all(&probe.invocation_digest()?)?;
            match result {
                Ok(observation) => observation.return_to_director(stream)?,
                Err(denied) => denied.report(stream)?,
            }
            protocol::expect(stream, frame::ABORT)?;
        }
        stream.write_all(&[frame::ABORTED])?;
        return stream.flush();
    }
    loop {
        let [tag] = protocol::read(stream)?;
        if cutover_frozen && !matches!(tag, frame::THAW_CUTOVER | frame::ABORT) {
            return Err(invalid("worker command attempted during cutover freeze"));
        }
        match tag {
            frame::RESTORE_CUTOVER
                if mode == Mode::Replacement && restored.is_none() && replacement.is_none() =>
            {
                let size = u32::from_be_bytes(protocol::read(stream)?) as usize;
                if !(1..=MAX_CHECKPOINT_BYTES).contains(&size) {
                    return Err(invalid("invalid successor checkpoint size"));
                }
                let mut bytes = vec![0; size];
                stream.read_exact(&mut bytes)?;
                let checkpoint = Checkpoint::decode(&bytes)?;
                replacement = restore_replacement(&capsule, &checkpoint)?;
                restored = Some(checkpoint);
                stream.write_all(&[frame::CUTOVER_RESTORED])?;
                stream.write_all(&<[u8; 32]>::from(sha2::Sha256::digest(&bytes)))?;
                stream.flush()?;
            }
            frame::CAPTURE_CUTOVER | frame::FREEZE_CUTOVER if mode != Mode::ReadOnly => {
                let workspace =
                    current_workspace(&capsule, replacement.as_deref(), prepared.as_ref())?;
                cutover_frozen = tag == frame::FREEZE_CUTOVER;
                stream.write_all(&[frame::CUTOVER_WORKSPACE])?;
                stream.write_all(&workspace.fingerprint())?;
                stream.flush()?;
            }
            frame::THAW_CUTOVER if cutover_frozen => {
                cutover_frozen = false;
                stream.write_all(&[frame::CUTOVER_THAWED])?;
                stream.flush()?;
            }
            frame::ENABLE_BUNDLED_TOOL if run_tool.is_some() && active_tool.is_none() => {
                let tool = BundledTool::decode(protocol::read::<1>(stream)?[0])?;
                if capsule
                    .opaque_input()
                    .is_some_and(|input| !input.permits_tool(tool))
                {
                    return Err(denied("tool differs from the opaque input review"));
                }
                if tool.opaque_only() && opaque.is_none() {
                    return Err(denied("the selected tool requires staged opaque bytes"));
                }
                let run = run_tool
                    .as_mut()
                    .ok_or_else(|| invalid("bundled tool is not available"))?;
                let proof = if tool == BundledTool::CObject {
                    let digest = protocol::read::<32>(stream)?;
                    let size = u32::from_be_bytes(protocol::read(stream)?) as usize;
                    if !(64..=MAX_TOOL_BUNDLE_BYTES).contains(&size) {
                        return Err(invalid("invalid tool bundle size"));
                    }
                    let mut bytes = vec![0; size];
                    stream.read_exact(&mut bytes)?;
                    validate_tool_bundle(&bytes, digest)?;
                    run.enable(tool, Some((digest, &bytes)))?
                } else {
                    run.enable(tool, None)?
                };
                active_tool = Some(tool);
                stream.write_all(&[frame::BUNDLED_TOOL_ENABLED, tool as u8])?;
                stream.write_all(&proof)?;
                stream.flush()?;
            }
            frame::USE_BUNDLED_TOOL if active_tool.is_some() => {
                let tool = BundledTool::decode(protocol::read::<1>(stream)?[0])?;
                if active_tool != Some(tool) || tool.opaque_only() {
                    return Err(invalid("the requested tool is not active"));
                }
                let (path, revision) = read_selector(stream)?;
                let index = input_index(&capsule, &path, revision)
                    .ok_or_else(|| invalid("bundled tool input was not staged"))?;
                let run = run_tool
                    .as_mut()
                    .ok_or_else(|| invalid("bundled tool is not available"))?;
                let result = run.run(tool, &sources[index])?;
                stream.write_all(&[frame::BUNDLED_TOOL_RESULT])?;
                if tool == BundledTool::CObject {
                    validate_c_object(&result)?;
                    stream.write_all(&(result.len() as u32).to_be_bytes())?;
                } else if result.len() != 32 {
                    return Err(invalid("incorrect checksum result size"));
                }
                stream.write_all(&result)?;
                stream.flush()?;
            }
            frame::USE_OPAQUE_CHECKSUM if active_tool == Some(BundledTool::Sha256) => {
                let bytes = opaque
                    .as_ref()
                    .ok_or_else(|| denied("no opaque input is granted"))?;
                let expected = capsule
                    .opaque_input()
                    .ok_or_else(|| denied("no opaque input is granted"))?;
                let result = run_tool
                    .as_mut()
                    .ok_or_else(|| denied("checksum tool unavailable"))?
                    .run(BundledTool::Sha256, bytes)?;
                if result != expected.sha256() {
                    return Err(invalid(
                        "guest checksum differed from its opaque input grant",
                    ));
                }
                stream.write_all(&[frame::BUNDLED_TOOL_RESULT])?;
                stream.write_all(&result)?;
                stream.flush()?;
            }
            frame::USE_OPAQUE_WINDOW if active_tool == Some(BundledTool::ByteWindow) => {
                let window = capsule
                    .opaque_input()
                    .and_then(|input| input.window())
                    .ok_or_else(|| denied("no reviewed observation window"))?;
                let selected = window.select(
                    opaque
                        .as_deref()
                        .ok_or_else(|| denied("no opaque input staged"))?,
                )?;
                let result = run_tool
                    .as_mut()
                    .ok_or_else(|| denied("no active byte observation tool"))?
                    .run(BundledTool::ByteWindow, selected)?;
                if result != selected {
                    return Err(invalid("byte observation changed the reviewed slice"));
                }
                stream.write_all(&[frame::BUNDLED_TOOL_RESULT])?;
                stream.write_all(&result)?;
                stream.flush()?;
            }
            frame::USE_ELF_ANALYZER if active_tool.and_then(BundledTool::elf_query).is_some() => {
                let tool = active_tool.expect("checked active ELF tool");
                let bytes = opaque
                    .as_deref()
                    .ok_or_else(|| denied("no opaque input staged"))?;
                crate::hangar_environment::validate_elf_input(bytes)?;
                let outcome = run_tool
                    .as_mut()
                    .ok_or_else(|| denied("no active ELF inspection tool"))?
                    .run(tool, bytes)
                    .and_then(|result| {
                        crate::hangar_environment::validate_elf_analysis(&result)?;
                        Ok(result)
                    });
                let result = match outcome {
                    Ok(result) => result,
                    Err(err) => {
                        let reason = match err.kind() {
                            io::ErrorKind::NotFound => 1,
                            io::ErrorKind::PermissionDenied => 2,
                            io::ErrorKind::InvalidData => 3,
                            io::ErrorKind::AddrNotAvailable => 5,
                            _ => 4,
                        };
                        stream.write_all(&[frame::ELF_ANALYSIS_FAILED, reason])?;
                        stream.flush()?;
                        continue;
                    }
                };
                stream.write_all(&[frame::BUNDLED_TOOL_RESULT])?;
                stream.write_all(&(result.len() as u32).to_be_bytes())?;
                stream.write_all(&result)?;
                stream.flush()?;
            }
            frame::READ if mode != Mode::Patch => {
                let (path, revision) = read_selector(stream)?;
                let body = if mode == Mode::ReadOnly {
                    input_index(&capsule, &path, revision).map(|index| {
                        checked_sources |= 1 << index;
                        sources[index].as_slice()
                    })
                } else {
                    read_material(&capsule, &sources, replacement.as_deref(), &path, revision)
                }
                .ok_or_else(|| invalid("repository read does not match a granted revision"))?;
                write_receipt(stream, frame::READ_BACK, &path, revision, body)?;
            }
            frame::READ_RANGE
                if mode != Mode::ReadOnly && capsule.model_disclosure_bytes().is_some() =>
            {
                let (path, revision) = read_selector(stream)?;
                let offset = u32::from_be_bytes(protocol::read(stream)?) as usize;
                let length = u32::from_be_bytes(protocol::read(stream)?) as usize;
                let body = input_index(&capsule, &path, revision)
                    .and_then(|index| exact_page(&sources[index], offset, length))
                    .ok_or_else(|| {
                        invalid("repository range is outside its exact input revision")
                    })?;
                write_receipt(stream, frame::RANGE_BACK, &path, revision, body)?;
            }
            frame::REPLACE if mode == Mode::Replacement => {
                let (path, revision) = read_selector(stream)?;
                let base_sha256 = protocol::read(stream)?;
                let body = read_text_bounded(stream, capsule.output().max_bytes())?;
                if !permits_replacement(
                    &capsule,
                    &sources,
                    replacement.as_deref(),
                    &path,
                    revision,
                    &base_sha256,
                    &body,
                ) {
                    return Err(invalid(
                        "repository replacement does not match its reviewed output",
                    ));
                }
                write_receipt(stream, frame::REPLACED, &path, revision, &body)?;
                replacement = Some(body);
            }
            frame::COMPLETE if mode == Mode::Replacement => {
                let body = replacement
                    .ok_or_else(|| invalid("repository completion has no replacement"))?;
                let output = capsule.output();
                return write_receipt(
                    stream,
                    frame::COMPLETED,
                    output.path(),
                    output.revision(),
                    &body,
                );
            }
            frame::PREPARE_PATCH if mode == Mode::Patch && patch_receipt.is_none() => {
                let patch = repository_patch_wire::receive_offer(stream, &capsule, &sources)?;
                let receipt = repository_patch_wire::receipt(
                    capsule
                        .patch_grant()
                        .ok_or_else(|| invalid("missing atomic patch grant"))?,
                    &patch,
                )?;
                stream.write_all(&[frame::PATCH_PREPARED])?;
                stream.write_all(&receipt)?;
                stream.flush()?;
                patch_receipt = Some(receipt);
                prepared = Some(patch);
            }
            frame::COMPLETE_PATCH if mode == Mode::Patch => {
                let receipt =
                    patch_receipt.ok_or_else(|| invalid("atomic patch has no prepared receipt"))?;
                stream.write_all(&[frame::PATCH_COMPLETED])?;
                stream.write_all(&receipt)?;
                return stream.flush();
            }
            frame::FINISH_CHECK if mode == Mode::ReadOnly && checked_sources != 0 => {
                stream.write_all(&[frame::CHECK_FINISHED, checked_sources])?;
                return stream.flush();
            }
            frame::ABORT => {
                stream.write_all(&[frame::ABORTED])?;
                return stream.flush();
            }
            _ => return Err(invalid("unexpected repository broker opcode")),
        }
    }
}

fn restore_replacement(
    capsule: &RepositoryCapsule,
    checkpoint: &Checkpoint,
) -> io::Result<Option<Vec<u8>>> {
    capsule.require_single_output()?;
    match checkpoint.workspace().files() {
        [] => Ok(None),
        [file]
            if &file.path == capsule.output().path()
                && (1..=capsule.output().max_bytes()).contains(&file.bytes.len()) =>
        {
            validate_text(&file.bytes)?;
            Ok(Some(file.bytes.clone()))
        }
        _ => Err(invalid(
            "checkpoint contains files outside the exact replacement grant",
        )),
    }
}

fn current_workspace(
    capsule: &RepositoryCapsule,
    replacement: Option<&[u8]>,
    patch: Option<&crate::repository_patch::PreparedPatch>,
) -> io::Result<Workspace> {
    let files = match (replacement, patch) {
        (None, None) => Vec::new(),
        (Some(bytes), None) => vec![StagedFile {
            path: capsule.output().path().clone(),
            bytes: bytes.to_vec(),
        }],
        (None, Some(patch)) => patch
            .files
            .iter()
            .map(|file| StagedFile {
                path: file.path.clone(),
                bytes: file.bytes.clone(),
            })
            .collect(),
        (Some(_), Some(_)) => return Err(invalid("workspace mixes distinct Native write grants")),
    };
    Workspace::capture(files)
}

fn validate_staging(capsule: &RepositoryCapsule, bodies: &[impl AsRef<[u8]>]) -> io::Result<()> {
    if capsule.brief().contains('\0') || bodies.len() != capsule.inputs().len() {
        return Err(invalid("invalid repository staging payload"));
    }
    let mut entries = Vec::with_capacity(bodies.len());
    for (input, body) in capsule.inputs().iter().zip(bodies) {
        let body = body.as_ref();
        validate_text(body)?;
        entries.push((input.source(), body));
    }
    entries.sort_unstable_by_key(|(source, _)| source.name());
    if capsule.patch_grant().is_some() {
        source_bundle::validate_patch_sources(&entries)
    } else {
        source_bundle::validate_repository(&entries)
    }
}

fn write_staging(
    stream: &mut impl Write,
    capsule: &RepositoryCapsule,
    bodies: &[impl AsRef<[u8]>],
) -> io::Result<()> {
    capsule.write(stream)?;
    for body in bodies {
        write_text(stream, body.as_ref())?;
    }
    Ok(())
}

fn validate_opaque(
    expected: &crate::repository_capsule::OpaqueInput,
    bytes: &[u8],
) -> io::Result<()> {
    use sha2::Digest as _;
    if bytes.len() != expected.bytes()
        || <Hash>::from(sha2::Sha256::digest(bytes)) != *expected.sha256()
        || expected.window().is_some_and(|window| {
            window
                .select(bytes)
                .map(|slice| <Hash>::from(sha2::Sha256::digest(slice)))
                .ok()
                != Some(*window.sha256())
        })
    {
        return Err(invalid(
            "opaque input differs from its reviewed size or digest",
        ));
    }
    Ok(())
}

fn require_mode(capsule: &RepositoryCapsule, patch: bool) -> io::Result<()> {
    if patch && capsule.patch_grant().is_none() {
        return Err(invalid("atomic patch route requires its distinct grant"));
    }
    if !patch {
        capsule.require_single_output()?;
    }
    Ok(())
}

fn read_staging(
    stream: &mut impl Read,
    patch: bool,
) -> io::Result<(RepositoryCapsule, Vec<Vec<u8>>)> {
    let capsule = RepositoryCapsule::read(stream)?;
    require_mode(&capsule, patch)?;
    let mut remaining = MAX_CHECKOUT_STAGED_BYTES;
    let mut bodies = Vec::with_capacity(capsule.inputs().len());
    for _ in capsule.inputs() {
        let bytes = read_text_bounded(stream, remaining.min(MAX_REPOSITORY_SOURCE_BYTES))?;
        remaining -= bytes.len();
        bodies.push(bytes);
    }
    validate_staging(&capsule, &bodies)?;
    Ok((capsule, bodies))
}

fn exact_page(source: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    if !(1..=MAX_MODEL_PAGE_BYTES).contains(&length) {
        return None;
    }
    let bytes = source.get(offset..offset.checked_add(length)?)?;
    std::str::from_utf8(bytes).ok()?;
    Some(bytes)
}

fn read_material<'a>(
    capsule: &RepositoryCapsule,
    sources: &'a [impl AsRef<[u8]>],
    replacement: Option<&'a [u8]>,
    path: &RepositoryPath,
    revision: u32,
) -> Option<&'a [u8]> {
    let output = capsule.output();
    if output.path() == path && output.revision() == revision {
        return replacement.or_else(|| original_output(capsule, sources));
    }
    let index = input_index(capsule, path, revision)?;
    sources.get(index).map(AsRef::as_ref)
}

fn input_index(capsule: &RepositoryCapsule, path: &RepositoryPath, revision: u32) -> Option<usize> {
    capsule
        .inputs()
        .iter()
        .position(|input| input.path() == path && input.source().revision() == revision)
}

fn original_output<'a>(
    capsule: &RepositoryCapsule,
    sources: &'a [impl AsRef<[u8]>],
) -> Option<&'a [u8]> {
    let index = capsule
        .inputs()
        .iter()
        .position(|input| input.path() == capsule.output().path())?;
    sources.get(index).map(AsRef::as_ref)
}

fn permits_replacement(
    capsule: &RepositoryCapsule,
    sources: &[impl AsRef<[u8]>],
    replacement: Option<&[u8]>,
    path: &RepositoryPath,
    revision: u32,
    base_sha256: &[u8; 32],
    body: &[u8],
) -> bool {
    let output = capsule.output();
    replacement.is_none()
        && output.path() == path
        && output.revision() == revision
        && output.base_sha256() == base_sha256
        && !body.is_empty()
        && output.allocation_for(body.len()).is_ok()
        && validate_text(body).is_ok()
        && original_output(capsule, sources).is_some_and(|base| base != body)
}

fn write_selector(stream: &mut impl Write, path: &RepositoryPath, revision: u32) -> io::Result<()> {
    path.write(stream)?;
    stream.write_all(&revision.to_be_bytes())
}

fn read_selector(stream: &mut impl Read) -> io::Result<(RepositoryPath, u32)> {
    Ok((
        RepositoryPath::read(stream)?,
        u32::from_be_bytes(protocol::read(stream)?),
    ))
}

fn write_receipt(
    stream: &mut impl Write,
    tag: u8,
    path: &RepositoryPath,
    revision: u32,
    body: &[u8],
) -> io::Result<()> {
    stream.write_all(&[tag])?;
    write_selector(stream, path, revision)?;
    write_text(stream, body)?;
    stream.flush()
}

fn validate_text(bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_REPOSITORY_SOURCE_BYTES {
        return Err(invalid("repository text exceeds its byte bound"));
    }
    if std::str::from_utf8(bytes).is_err() || bytes.contains(&0) {
        return Err(invalid("repository text must be UTF-8 without NUL bytes"));
    }
    Ok(())
}

// A reserved u16 prefix introduces a bounded extended record. Small records
// are byte-for-byte unchanged. There is no pass-through of arbitrary chunks.
const EXTENDED_LENGTH: u16 = u16::MAX;
const IO_CHUNK_BYTES: usize = 64 * 1024;

fn write_text(stream: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    validate_text(bytes)?;
    if bytes.len() < usize::from(EXTENDED_LENGTH) {
        stream.write_all(&(bytes.len() as u16).to_be_bytes())?;
    } else {
        stream.write_all(&EXTENDED_LENGTH.to_be_bytes())?;
        stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    }
    for chunk in bytes.chunks(IO_CHUNK_BYTES) {
        stream.write_all(chunk)?;
    }
    Ok(())
}

#[cfg(test)]
fn read_text(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    read_text_bounded(
        stream,
        crate::repository_capsule::MAX_REPOSITORY_OUTPUT_BYTES,
    )
}

fn read_text_bounded(stream: &mut impl Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    let short = u16::from_be_bytes(protocol::read(stream)?);
    let length = if short == EXTENDED_LENGTH {
        let long = u32::from_be_bytes(protocol::read(stream)?) as usize;
        if long < usize::from(EXTENDED_LENGTH) {
            return Err(invalid("noncanonical repository text length"));
        }
        long
    } else {
        usize::from(short)
    };
    if length > max_bytes {
        return Err(invalid("repository text exceeds its byte bound"));
    }
    let mut bytes = vec![0; length];
    for chunk in bytes.chunks_mut(IO_CHUNK_BYTES) {
        stream.read_exact(chunk)?;
    }
    validate_text(&bytes)?;
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(all(
    test,
    any(all(target_os = "linux", target_env = "gnu"), target_os = "macos")
))]
mod tests {
    use std::{io::Cursor, os::unix::net::UnixStream, thread, time::Duration};

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        repository_capsule::{RepositoryInput, RepositoryOutput},
        source_bundle::NamedSourceRevision,
    };

    const BASE: &[u8] = b"pub const LIMIT: u32 = 8;\n";
    const CONTRACT: &[u8] = b"# Reviewed rule\nThe limit is 13.\n";
    const REPLACEMENT: &[u8] = b"pub const LIMIT: u32 = 13;\n";

    fn fixture() -> io::Result<RepositoryCapsule> {
        let path = RepositoryPath::new("src/rules.rs")?;
        let base = Sha256::digest(BASE).into();
        RepositoryCapsule::new(
            7,
            RepositoryOutput::new(path.clone(), 4, base)?,
            vec![
                RepositoryInput::new(
                    RepositoryPath::new("docs/rules.md")?,
                    NamedSourceRevision::new("rule-contract", 3)?,
                    Sha256::digest(CONTRACT).into(),
                ),
                RepositoryInput::new(path, NamedSourceRevision::new("rules-base", 3)?, base),
            ],
            "Read the reviewed rule and edit the granted source file.",
        )
    }

    #[test]
    fn opaque_native_input_is_only_available_to_the_active_fixed_tool() -> io::Result<()> {
        struct Checksum;
        impl GuestTools for Checksum {
            fn enable(
                &mut self,
                tool: BundledTool,
                bundle: Option<(Hash, &[u8])>,
            ) -> io::Result<Hash> {
                assert_eq!(tool, BundledTool::Sha256);
                assert!(bundle.is_none());
                Ok(Sha256::digest([]).into())
            }
            fn run(&mut self, tool: BundledTool, input: &[u8]) -> io::Result<Vec<u8>> {
                assert_eq!(tool, BundledTool::Sha256);
                assert_eq!(input, [0, 255, 128, 17]);
                Ok(Sha256::digest(input).to_vec())
            }
        }
        let opaque = [0, 255, 128, 17];
        let digest: Hash = Sha256::digest(opaque).into();
        let name = RepositoryPath::new("opaque.bin")?;
        let capsule = fixture()?
            .with_paged_model_disclosure(64)?
            .with_opaque_input(crate::repository_capsule::OpaqueInput::new(
                name.clone(),
                digest,
                opaque.len(),
            )?)?;
        let mut denied = Cursor::new(Vec::new());
        assert!(HostRepository::stage(&mut denied, &capsule, &entries(&capsule)).is_err());
        assert!(
            HostRepository::stage_opaque(&mut denied, &capsule, &entries(&capsule), &[1, 2, 3, 4])
                .is_err()
        );
        assert!(denied.into_inner().is_empty());
        let (mut host, mut worker) = UnixStream::pair()?;
        let job = thread::spawn(move || {
            assert_eq!(protocol::read::<1>(&mut worker)?, [RUN_REPOSITORY_NATIVE]);
            run_guest_with_tools(&mut worker, false, &mut Checksum)
        });
        let mut repo =
            HostRepository::stage_opaque(&mut host, &capsule, &entries(&capsule), &opaque)?;
        assert!(repo.checksum_opaque_with_tool().is_err());
        assert!(repo.read(&name, 1)?.is_none());
        assert!(repo.read_range(&name, 1, 0, 1)?.is_none());
        repo.enable_bundled_tool(BundledTool::Sha256, None)?;
        assert_eq!(repo.checksum_opaque_with_tool()?, digest);
        repo.abort()?;
        job.join().unwrap()
    }

    #[test]
    fn native_cutover_observes_uncommitted_edits_and_freezes_writes() -> io::Result<()> {
        let capsule = fixture()?;
        let (mut host, mut worker) = UnixStream::pair()?;
        let job = thread::spawn(move || {
            assert_eq!(protocol::read::<1>(&mut worker)?, [RUN_REPOSITORY_NATIVE]);
            run_guest(&mut worker)
        });
        let mut repo = HostRepository::stage(&mut host, &capsule, &entries(&capsule))?;
        let untouched = repo.capture_cutover_workspace()?;
        assert!(untouched.files().is_empty());
        let out = capsule.output();
        assert_eq!(repo.freeze_cutover_workspace()?, untouched);
        assert!(
            repo.replace(out.path(), out.revision(), out.base_sha256(), REPLACEMENT)
                .is_err()
        );
        repo.thaw_cutover_workspace()?;
        assert!(repo.replace(out.path(), out.revision(), out.base_sha256(), REPLACEMENT)?);
        let current = repo.freeze_cutover_workspace()?;
        assert_ne!(current.fingerprint(), untouched.fingerprint());
        assert_eq!(current.files()[0].bytes, REPLACEMENT);
        repo.thaw_cutover_workspace()?;
        assert_eq!(repo.capture_cutover_workspace()?, current);
        repo.freeze_cutover_workspace()?;
        repo.abort()?;
        job.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn opaque_invocation_is_one_shot_and_cannot_enter_the_workspace_loop() -> io::Result<()> {
        use crate::{
            repository_capsule::OpaqueInput,
            research_observation::{DEBIAN_X86_64_INTERPRETER, Observation, Probe, ProbeOutcome},
        };
        struct Invocation {
            probe: Probe,
            body: Vec<u8>,
        }
        impl GuestTools for Invocation {
            fn enable(&mut self, _: BundledTool, _: Option<(Hash, &[u8])>) -> io::Result<Hash> {
                panic!("opaque invocation must not enable an additive tool");
            }
            fn run(&mut self, _: BundledTool, _: &[u8]) -> io::Result<Vec<u8>> {
                panic!("opaque invocation must not enter the regular tool loop");
            }
            fn invoke_opaque(&mut self, input: &[u8], probe: &Probe) -> io::Result<ProbeOutcome> {
                assert_eq!(input, self.body);
                assert_eq!(probe, &self.probe);
                Ok(Ok(Observation {
                    code: 7,
                    stdout: vec![0xff, 0],
                    stderr: vec![],
                }))
            }
        }
        let mut body = vec![0; 176];
        body[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        body[16..24].copy_from_slice(&[3, 0, 62, 0, 1, 0, 0, 0]);
        body[32] = 64;
        body[52] = 64;
        body[54] = 56;
        body[56] = 2;
        body[64] = 1;
        body[120] = 3;
        body[128..136].copy_from_slice(&176u64.to_le_bytes());
        body[152..160]
            .copy_from_slice(&((DEBIAN_X86_64_INTERPRETER.len() + 1) as u64).to_le_bytes());
        body.extend_from_slice(DEBIAN_X86_64_INTERPRETER);
        body.push(0);
        let probe = Probe::new(vec!["a b".into(), "-c".into()], vec![0, 255])?;
        let capsule = fixture()?.with_opaque_input(
            OpaqueInput::new(
                RepositoryPath::new("opaque.elf")?,
                Sha256::digest(&body).into(),
                body.len(),
            )?
            .with_invocation(probe.clone())?,
        )?;
        for alternate in [false, true] {
            let (mut host, mut worker) = UnixStream::pair()?;
            host.set_read_timeout(Some(Duration::from_secs(1)))?;
            let mut fixture = Invocation {
                probe: probe.clone(),
                body: body.clone(),
            };
            let job = thread::spawn(move || {
                assert_eq!(protocol::read::<1>(&mut worker)?, [RUN_REPOSITORY_NATIVE]);
                run_guest_with_tools(&mut worker, false, &mut fixture)
            });
            let mut repo =
                HostRepository::stage_opaque(&mut host, &capsule, &entries(&capsule), &body)?;
            if alternate {
                assert!(repo.capture_cutover_workspace().is_err());
                assert_eq!(
                    job.join().unwrap().unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
            } else {
                assert_eq!(
                    repo.invoke_opaque()?,
                    Ok(Observation {
                        code: 7,
                        stdout: vec![0xff, 0],
                        stderr: vec![]
                    })
                );
                assert!(repo.invoke_opaque().is_err());
                repo.abort()?;
                job.join().unwrap()?;
            }
        }
        Ok(())
    }

    #[test]
    fn native_guest_rejects_write_frame_even_if_host_guard_is_skipped() -> io::Result<()> {
        let capsule = fixture()?;
        let (mut host, mut worker) = UnixStream::pair()?;
        let job = thread::spawn(move || {
            assert_eq!(protocol::read::<1>(&mut worker)?, [RUN_REPOSITORY_NATIVE]);
            run_guest(&mut worker)
        });
        {
            let mut repo = HostRepository::stage(&mut host, &capsule, &entries(&capsule))?;
            repo.freeze_cutover_workspace()?;
        }
        host.write_all(&[frame::REPLACE])?;
        let failure = job.join().unwrap().unwrap_err();
        assert!(failure.to_string().contains("cutover freeze"));
        Ok(())
    }

    fn entries(capsule: &RepositoryCapsule) -> [source_bundle::SourceEntry<'_>; 2] {
        // The staging wire follows the path order even if the caller's entries do not.
        [
            (capsule.inputs()[1].source(), BASE),
            (capsule.inputs()[0].source(), CONTRACT),
        ]
    }

    fn with_guest<T>(
        mode: Mode,
        host: impl FnOnce(&mut UnixStream) -> io::Result<T>,
    ) -> io::Result<T> {
        let (mut client, mut guest) = UnixStream::pair()?;
        for stream in [&client, &guest] {
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        }
        let peer = thread::spawn(move || match mode {
            Mode::Replacement => {
                protocol::expect(&mut guest, RUN_REPOSITORY_NATIVE)?;
                run_guest(&mut guest)
            }
            Mode::Patch => {
                protocol::expect(&mut guest, RUN_REPOSITORY_PATCH)?;
                run_guest_patch(&mut guest)
            }
            Mode::ReadOnly => {
                protocol::expect(&mut guest, RUN_REPOSITORY_CHECK)?;
                run_guest_read_only(&mut guest)
            }
        });
        let outcome = host(&mut client);
        drop(client);
        let guest_outcome = peer
            .join()
            .map_err(|_| io::Error::other("repository guest panicked"))?;
        let value = outcome?;
        guest_outcome?;
        Ok(value)
    }

    #[test]
    fn exact_repository_exchange_reads_and_completes_one_verified_replacement() -> io::Result<()> {
        let capsule = fixture()?;
        let contract_path = capsule.inputs()[0].path();
        let output = capsule.output();
        with_guest(Mode::Replacement, |stream| {
            let mut session = HostRepository::stage(stream, &capsule, &entries(&capsule))?;
            assert_eq!(session.read(contract_path, 3)?.as_deref(), Some(CONTRACT));
            assert_eq!(session.read(contract_path, 4)?, None);
            assert_eq!(session.read(output.path(), 4)?.as_deref(), Some(BASE));
            assert_eq!(session.read(&RepositoryPath::new("Cargo.toml")?, 3)?, None);
            assert!(!session.replace(contract_path, 3, output.base_sha256(), REPLACEMENT)?);
            assert!(!session.replace(output.path(), 4, &[0; 32], REPLACEMENT)?);
            assert!(!session.replace(output.path(), 4, output.base_sha256(), b"bad\0text")?);
            assert!(!session.replace(output.path(), 4, output.base_sha256(), b"")?);
            assert!(!session.replace(output.path(), 4, output.base_sha256(), BASE)?);
            assert!(session.replace(output.path(), 4, output.base_sha256(), REPLACEMENT)?);
            assert!(!session.replace(output.path(), 4, output.base_sha256(), b"second edit")?);
            assert_eq!(
                session.read(output.path(), 4)?.as_deref(),
                Some(REPLACEMENT)
            );
            assert_eq!(session.read(output.path(), 3)?.as_deref(), Some(BASE));
            assert_eq!(session.complete()?, REPLACEMENT);
            Ok(())
        })
    }

    #[test]
    fn large_replacement_is_bound_to_reviewed_budget_and_exact_guest_receipt() -> io::Result<()> {
        let legacy = fixture()?;
        let output = legacy.output();
        let budget = crate::repository_capsule::MAX_REPOSITORY_OUTPUT_BYTES;
        let capsule = RepositoryCapsule::new(
            legacy.assignment(),
            RepositoryOutput::with_max_bytes(
                output.path().clone(),
                output.revision(),
                *output.base_sha256(),
                budget,
            )?,
            legacy.inputs().to_vec(),
            legacy.brief(),
        )?;
        let exact = vec![b'x'; budget];
        let oversized = vec![b'x'; budget + 1];
        with_guest(Mode::Replacement, |stream| {
            let mut session = HostRepository::stage(stream, &legacy, &entries(&legacy))?;
            assert!(!session.replace(
                output.path(),
                output.revision(),
                output.base_sha256(),
                &exact
            )?);
            session.abort()
        })?;
        with_guest(Mode::Replacement, |stream| {
            let mut session = HostRepository::stage(stream, &capsule, &entries(&capsule))?;
            assert!(!session.replace(
                output.path(),
                output.revision(),
                output.base_sha256(),
                &oversized
            )?);
            assert!(session.replace(
                output.path(),
                output.revision(),
                output.base_sha256(),
                &exact
            )?);
            assert_eq!(session.complete()?, exact);
            Ok(())
        })
    }

    #[test]
    fn megabyte_guest_read_and_elastic_output_preserve_exact_grants() -> io::Result<()> {
        let legacy = fixture()?;
        let base = legacy.output();
        let large = vec![b'x'; 1024 * 1024];
        let contract = &legacy.inputs()[0];
        let capsule = RepositoryCapsule::new(
            legacy.assignment(),
            RepositoryOutput::with_elastic_bytes(
                base.path().clone(),
                base.revision(),
                *base.base_sha256(),
                4096,
                12288,
            )?,
            vec![
                RepositoryInput::new(
                    contract.path().clone(),
                    contract.source().clone(),
                    Sha256::digest(&large).into(),
                ),
                legacy.inputs()[1].clone(),
            ],
            legacy.brief(),
        )?;
        assert_eq!(RepositoryCapsule::from_bytes(&capsule.encode()?)?, capsule);
        let sources = [
            (capsule.inputs()[0].source(), large.as_slice()),
            (capsule.inputs()[1].source(), BASE),
        ];
        with_guest(Mode::Replacement, |stream| {
            let mut session = HostRepository::stage(stream, &capsule, &sources)?;
            assert_eq!(
                session
                    .read(contract.path(), contract.source().revision())?
                    .as_deref(),
                Some(large.as_slice())
            );
            assert!(
                session
                    .read(contract.path(), contract.source().revision() + 1)?
                    .is_none()
            );
            let output = capsule.output();
            assert!(!session.replace(
                output.path(),
                output.revision(),
                output.base_sha256(),
                &vec![b'a'; 12289]
            )?);
            let bytes = vec![b'a'; 8192];
            assert_eq!(output.allocation_for(bytes.len())?, 10240);
            assert!(session.replace(
                output.path(),
                output.revision(),
                output.base_sha256(),
                &bytes
            )?);
            assert_eq!(session.complete()?, bytes);
            Ok(())
        })?;
        let mut oversized = Cursor::new(
            [
                &EXTENDED_LENGTH.to_be_bytes()[..],
                &(u32::MAX).to_be_bytes()[..],
            ]
            .concat(),
        );
        assert!(read_text_bounded(&mut oversized, MAX_REPOSITORY_SOURCE_BYTES).is_err());
        assert_eq!(oversized.position(), 6);
        Ok(())
    }

    #[test]
    fn wrong_input_is_denied_before_the_first_wire_byte() -> io::Result<()> {
        let capsule = fixture()?;
        let exact = entries(&capsule);
        for wrong in [
            [(exact[0].0, &b"different"[..]), exact[1]],
            [(exact[0].0, &b"NUL\0"[..]), exact[1]],
            [exact[0], exact[0]],
        ] {
            let mut stream = Cursor::new(Vec::new());
            assert!(HostRepository::stage(&mut stream, &capsule, &wrong).is_err());
            assert!(stream.into_inner().is_empty());
        }
        Ok(())
    }

    #[test]
    fn atomic_guest_broker_confirms_both_exact_candidates_and_refuses_legacy_writes()
    -> io::Result<()> {
        use crate::repository_capsule::{RepositoryPatchGrant, RepositoryWrite};
        use crate::repository_patch::{FilePatch, PatchHunk};

        let readme = RepositoryPath::new("docs/readme.txt")?;
        let code = RepositoryPath::new("src/parser.rs")?;
        let tests = RepositoryPath::new("tests/parser.rs")?;
        let mut big = b"const ALLOW: bool = false;\n//".to_vec();
        big.resize(1024 * 1024, b'x');
        let code_digest = Sha256::digest(&big).into();
        let test = b"fn test() {}";
        let test_digest = Sha256::digest(test).into();
        let capsule = RepositoryCapsule::new_patch(
            1,
            RepositoryPatchGrant::new(
                vec![
                    RepositoryWrite::new(code.clone(), 3, code_digest, 4)?,
                    RepositoryWrite::new(tests.clone(), 5, test_digest, 6)?,
                ],
                16,
                128,
            )?,
            vec![
                RepositoryInput::new(
                    readme.clone(),
                    NamedSourceRevision::new("readme.txt", 2)?,
                    Sha256::digest(CONTRACT).into(),
                ),
                RepositoryInput::new(
                    code.clone(),
                    NamedSourceRevision::new("parser-base.rs", 3)?,
                    code_digest,
                ),
                RepositoryInput::new(
                    tests.clone(),
                    NamedSourceRevision::new("parser-test.rs", 5)?,
                    test_digest,
                ),
            ],
            "Change both reviewed files.",
            8192,
        )?;
        let exact = [
            (capsule.inputs()[0].source(), CONTRACT),
            (capsule.inputs()[1].source(), big.as_slice()),
            (capsule.inputs()[2].source(), test.as_slice()),
        ];
        let mut input = Cursor::new(Vec::new());
        assert!(HostRepository::stage(&mut input, &capsule, &exact).is_err());
        assert!(input.into_inner().is_empty());
        let code_edits = [PatchHunk {
            offset: 20,
            expected: "false",
            replacement: "true",
        }];
        let test_edits = [PatchHunk {
            offset: 11,
            expected: "",
            replacement: "assert!(super::ALLOW);",
        }];
        let mut batch = [
            FilePatch {
                path: &code,
                base_revision: 3,
                base_digest: code_digest,
                hunks: &code_edits,
            },
            FilePatch {
                path: &tests,
                base_revision: 4,
                base_digest: test_digest,
                hunks: &test_edits,
            },
        ];
        with_guest(Mode::Patch, |stream| {
            let mut session = HostRepository::stage_patch(stream, &capsule, &exact)?;
            assert_eq!(
                session.read_range(&code, 3, 20, 5)?.as_deref(),
                Some(b"false".as_slice())
            );
            assert!(!session.replace(&code, 4, &code_digest, b"try legacy write")?);
            assert!(session.prepare_patch(&batch).is_err());
            batch[1].base_revision = 5;
            batch[1].path = &readme;
            assert!(session.prepare_patch(&batch).is_err());
            batch[1].path = &tests;
            session.prepare_patch(&batch)?;
            assert!(session.prepare_patch(&batch).is_err());
            let batch = session.complete_patch()?;
            let batch = batch.candidate();
            assert_eq!(batch.files.len(), 2);
            assert!(
                batch.files[0]
                    .bytes
                    .starts_with(b"const ALLOW: bool = true;")
            );
            assert_eq!(batch.files[0].bytes.len(), big.len() - 1);
            assert_eq!(batch.files[1].bytes, b"fn test() {assert!(super::ALLOW);}");
            Ok(())
        })
    }

    #[test]
    fn explicit_abort_discards_a_verified_replacement() -> io::Result<()> {
        let capsule = fixture()?;
        let output = capsule.output();
        with_guest(Mode::Replacement, |stream| {
            let mut session = HostRepository::stage(stream, &capsule, &entries(&capsule))?;
            assert!(session.replace(
                output.path(),
                output.revision(),
                output.base_sha256(),
                REPLACEMENT
            )?);
            assert_eq!(
                session.read(output.path(), output.revision())?,
                Some(REPLACEMENT.to_vec())
            );
            session.abort()
        })
    }

    #[test]
    fn forged_replacement_receipt_poisons_the_host_session() -> io::Result<()> {
        let capsule = fixture()?;
        let output = capsule.output();
        let mut received = vec![frame::STAGED];
        write_staging(&mut received, &capsule, &[CONTRACT, BASE])?;
        write_receipt(
            &mut received,
            frame::REPLACED,
            output.path(),
            output.revision(),
            b"other bytes",
        )?;
        let mut stream = ScriptedStream {
            incoming: Cursor::new(received),
            sent: Vec::new(),
        };
        let mut session = HostRepository::stage(&mut stream, &capsule, &entries(&capsule))?;
        assert!(
            session
                .replace(
                    output.path(),
                    output.revision(),
                    output.base_sha256(),
                    REPLACEMENT
                )
                .is_err()
        );
        assert!(session.read(output.path(), output.revision()).is_err());
        assert!(session.complete().is_err());
        let sent = &mut stream.sent.as_slice();
        protocol::expect(sent, RUN_REPOSITORY_NATIVE)?;
        let _ = read_staging(sent, false)?;
        protocol::expect(sent, frame::REPLACE)?;
        assert_eq!(
            read_selector(sent)?,
            (output.path().clone(), output.revision())
        );
        assert_eq!(protocol::read::<32>(sent)?, *output.base_sha256());
        assert_eq!(read_text(sent)?, REPLACEMENT);
        assert!(sent.is_empty());
        Ok(())
    }

    #[test]
    fn read_only_session_finishes_the_exact_granted_reads_without_an_artifact() -> io::Result<()> {
        let capsule = fixture()?;
        let contract = &capsule.inputs()[0];
        let base = &capsule.inputs()[1];
        let output = capsule.output();
        with_guest(Mode::ReadOnly, |stream| {
            let mut session =
                HostRepository::stage_read_only(stream, &capsule, &entries(&capsule))?;
            assert_eq!(session.read(output.path(), output.revision())?, None);
            assert!(!session.replace(
                output.path(),
                output.revision(),
                output.base_sha256(),
                REPLACEMENT
            )?);
            assert_eq!(session.read(contract.path(), 3)?.as_deref(), Some(CONTRACT));
            assert_eq!(session.read(base.path(), 3)?.as_deref(), Some(BASE));
            assert_eq!(session.read(base.path(), 3)?.as_deref(), Some(BASE));
            session.finish_check()
        })
    }

    #[test]
    fn read_only_guest_denies_write_artifact_completion_and_unread_check() -> io::Result<()> {
        let capsule = fixture()?;
        for forbidden in [frame::REPLACE, frame::COMPLETE, frame::FINISH_CHECK] {
            let mut incoming = Vec::new();
            write_staging(&mut incoming, &capsule, &[CONTRACT, BASE])?;
            incoming.push(forbidden);
            let mut stream = ScriptedStream {
                incoming: Cursor::new(incoming),
                sent: Vec::new(),
            };
            assert_eq!(
                run_guest_read_only(&mut stream).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            let mut receipt = stream.sent.as_slice();
            protocol::expect(&mut receipt, frame::CHECK_STAGED)?;
            assert_eq!(read_staging(&mut receipt, false)?.0, capsule);
            assert!(receipt.is_empty());
        }
        Ok(())
    }

    #[test]
    fn check_terminal_receipt_cannot_claim_an_unverified_read() -> io::Result<()> {
        let capsule = fixture()?;
        let contract = &capsule.inputs()[0];
        let mut incoming = vec![frame::CHECK_STAGED];
        write_staging(&mut incoming, &capsule, &[CONTRACT, BASE])?;
        write_receipt(
            &mut incoming,
            frame::READ_BACK,
            contract.path(),
            3,
            CONTRACT,
        )?;
        incoming.extend([frame::CHECK_FINISHED, 0b11]);
        let mut stream = ScriptedStream {
            incoming: Cursor::new(incoming),
            sent: Vec::new(),
        };
        let mut session =
            HostRepository::stage_read_only(&mut stream, &capsule, &entries(&capsule))?;
        assert_eq!(session.read(contract.path(), 3)?.as_deref(), Some(CONTRACT));
        assert_eq!(
            session.finish_check().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        Ok(())
    }

    struct ScriptedStream {
        incoming: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Read for ScriptedStream {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.incoming.read(bytes)
        }
    }

    impl Write for ScriptedStream {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.sent.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
