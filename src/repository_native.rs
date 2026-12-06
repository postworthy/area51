//! Bounded Native repository session over an already authenticated broker.
//!
//! The caller owns the guest deadline, operation budget, and authorization to
//! disclose inputs. This module never opens checkout paths or calls inference.

use std::io::{self, Read, Write};

use crate::{
    agent::MAX_ARTIFACT_BYTES,
    protocol,
    repository_capsule::{RepositoryCapsule, RepositoryPath},
    source_bundle,
};

pub const RUN_REPOSITORY_NATIVE: u8 = 88;
pub const RUN_REPOSITORY_CHECK: u8 = 90;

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
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Replacement,
    ReadOnly,
}

impl Mode {
    fn staged(self) -> u8 {
        match self {
            Self::Replacement => frame::STAGED,
            Self::ReadOnly => frame::CHECK_STAGED,
        }
    }
}

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
pub use host::HostRepository;

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod host {
    use sha2::{Digest, Sha256};

    use super::*;

    pub struct HostRepository<'a, S> {
        stream: &'a mut S,
        capsule: &'a RepositoryCapsule,
        sources: Vec<&'a [u8]>,
        replacement: Option<Vec<u8>>,
        mode: Mode,
        checked_sources: u8,
        poisoned: bool,
    }

    impl<'a, S: Read + Write> HostRepository<'a, S> {
        /// Validate every staged source before starting the authenticated guest session.
        pub fn stage(
            stream: &'a mut S,
            capsule: &'a RepositoryCapsule,
            entries: &[source_bundle::SourceEntry<'a>],
        ) -> io::Result<Self> {
            Self::stage_mode(stream, capsule, entries, Mode::Replacement)
        }

        /// Stage the exact reviewed inputs for a check that cannot create an artifact.
        pub fn stage_read_only(
            stream: &'a mut S,
            capsule: &'a RepositoryCapsule,
            entries: &[source_bundle::SourceEntry<'a>],
        ) -> io::Result<Self> {
            Self::stage_mode(stream, capsule, entries, Mode::ReadOnly)
        }

        fn stage_mode(
            stream: &'a mut S,
            capsule: &'a RepositoryCapsule,
            entries: &[source_bundle::SourceEntry<'a>],
            mode: Mode,
        ) -> io::Result<Self> {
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
            };
            stream.write_all(&[opcode])?;
            write_staging(stream, capsule, &sources)?;
            stream.flush()?;
            protocol::expect(stream, mode.staged())?;
            let (received_capsule, received_sources) = read_staging(stream)?;
            if &received_capsule != capsule || received_sources != sources {
                return Err(invalid(
                    "repository staging receipt differs from the authorized inputs",
                ));
            }
            Ok(Self {
                stream,
                capsule,
                sources,
                replacement: None,
                mode,
                checked_sources: 0,
                poisoned: false,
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
            if self.mode == Mode::ReadOnly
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
            if self.mode == Mode::ReadOnly {
                return Err(denied(
                    "read-only repository check cannot complete an artifact",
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

        /// End a healthy session without accepting any artifact. Close a
        /// poisoned transport instead of trying to recover its frame boundary.
        pub fn abort(mut self) -> io::Result<()> {
            self.exchange(|stream| {
                stream.write_all(&[frame::ABORT])?;
                stream.flush()?;
                protocol::expect(stream, frame::ABORTED)
            })
        }

        fn require_usable(&self) -> io::Result<()> {
            if self.poisoned {
                Err(invalid("repository broker session lost its frame boundary"))
            } else {
                Ok(())
            }
        }

        fn exchange(&mut self, call: impl FnOnce(&mut S) -> io::Result<()>) -> io::Result<()> {
            self.require_usable()?;
            self.poisoned = true;
            call(self.stream)?;
            self.poisoned = false;
            Ok(())
        }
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
        if &actual_path != path || actual_revision != revision || read_text(stream)? != bytes {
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

fn run_guest_session(stream: &mut (impl Read + Write), mode: Mode) -> io::Result<()> {
    let (capsule, sources) = read_staging(stream)?;
    let mut replacement: Option<Vec<u8>> = None;
    let mut checked_sources = 0;
    stream.write_all(&[mode.staged()])?;
    write_staging(stream, &capsule, &sources)?;
    stream.flush()?;
    loop {
        let [tag] = protocol::read(stream)?;
        match tag {
            frame::READ => {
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
            frame::REPLACE if mode == Mode::Replacement => {
                let (path, revision) = read_selector(stream)?;
                let base_sha256 = protocol::read(stream)?;
                let body = read_text(stream)?;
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
    source_bundle::validate(&entries)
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

fn read_staging(stream: &mut impl Read) -> io::Result<(RepositoryCapsule, Vec<Vec<u8>>)> {
    let capsule = RepositoryCapsule::read(stream)?;
    let bodies = (0..capsule.inputs().len())
        .map(|_| read_text(stream))
        .collect::<io::Result<Vec<_>>>()?;
    validate_staging(&capsule, &bodies)?;
    Ok((capsule, bodies))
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
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(invalid("repository text exceeds its byte bound"));
    }
    if std::str::from_utf8(bytes).is_err() || bytes.contains(&0) {
        return Err(invalid("repository text must be UTF-8 without NUL bytes"));
    }
    Ok(())
}

fn write_text(stream: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    validate_text(bytes)?;
    stream.write_all(&(bytes.len() as u16).to_be_bytes())?;
    stream.write_all(bytes)
}

fn read_text(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let length = usize::from(u16::from_be_bytes(protocol::read(stream)?));
    if length > MAX_ARTIFACT_BYTES {
        return Err(invalid("repository text exceeds its byte bound"));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes)?;
    validate_text(&bytes)?;
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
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
        let _ = read_staging(sent)?;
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
            assert_eq!(read_staging(&mut receipt)?.0, capsule);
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
