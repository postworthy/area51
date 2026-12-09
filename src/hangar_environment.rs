//! Exact review binding shared by environment requests. No path, command,
//! credential, network destination, or authority is expressible here.

use crate::research_observation::BinaryAnalysis;
use sha2::{Digest, Sha256};
use std::io::{self, ErrorKind};

pub const MAX_CATALOG_KEY_BYTES: usize = 96;
pub const MAX_REASON_BYTES: usize = 512;
pub const MAX_RESOLVED_OBJECTS: usize = 128;
pub const MAX_TOOL_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OBJECT_BYTES: usize = 128 * 1024;
pub const MOUNT_OCI_BACKING: u8 = 0xa1;
pub const OCI_PORTABILITY_CHECKSUM: u8 = 0xa8;
pub const ELF_ANALYZER_PATH: &str = "/usr/bin/radare2";
pub const ELF_ANALYZER_PLUGIN: &str = "/usr/lib/radare2/6.2.6/core_ghidra.so";
pub const ELF_ANALYZER_SHA256: &str =
    "5246879bb52bd843760279563d6e7c5e4ddee30e2910685c4022d7bdbfffe691";
pub const ELF_ANALYZER_PLUGIN_SHA256: &str =
    "d8b416da9c7f9b20648b62909409b49a1cd3180ba7b18077c806e3054b9434f5";
pub const ELF_ANALYZER_INPUT: &str = "/run/area51-opaque.elf";
pub const ELF_ANALYSIS_BYTES: usize = 16 * 1024;
pub const ELF_ANALYSIS_SECONDS: u32 = 10;
pub const OCI_PORTABILITY_INPUT: &[u8] = b"AREA51 pinned Apple OCI qualification input\n";
/// First curated adapter. Arbitrary executable names and argument strings
/// are deliberately not part of the worker protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BundledTool {
    Sha256 = 1,
    CObject = 2,
    ByteWindow = 3,
    ElfMain = 4,
    ElfMetadata = 5,
    ElfImports = 6,
}

impl BundledTool {
    pub const SHA256_KEY: &str = "checksum.sha256";
    pub const C_OBJECT_KEY: &str = "build.c-object";
    pub const BYTE_WINDOW_KEY: &str = "inspect.byte-window";
    pub const ELF_MAIN_KEY: &str = "inspect.elf-main";
    pub const ELF_METADATA_KEY: &str = "inspect.elf-metadata";
    pub const ELF_IMPORTS_KEY: &str = "inspect.elf-imports";

    pub fn decode(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::Sha256),
            2 => Ok(Self::CObject),
            3 => Ok(Self::ByteWindow),
            4 => Ok(Self::ElfMain),
            5 => Ok(Self::ElfMetadata),
            6 => Ok(Self::ElfImports),
            _ => Err(invalid("unrecognized bounded tool operation")),
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Sha256 => Self::SHA256_KEY,
            Self::CObject => Self::C_OBJECT_KEY,
            Self::ByteWindow => Self::BYTE_WINDOW_KEY,
            Self::ElfMain => Self::ELF_MAIN_KEY,
            Self::ElfMetadata => Self::ELF_METADATA_KEY,
            Self::ElfImports => Self::ELF_IMPORTS_KEY,
        }
    }

    pub fn from_key(key: &str) -> io::Result<Self> {
        match key {
            Self::SHA256_KEY => Ok(Self::Sha256),
            Self::C_OBJECT_KEY => Ok(Self::CObject),
            Self::BYTE_WINDOW_KEY => Ok(Self::ByteWindow),
            Self::ELF_MAIN_KEY => Ok(Self::ElfMain),
            Self::ELF_METADATA_KEY => Ok(Self::ElfMetadata),
            Self::ELF_IMPORTS_KEY => Ok(Self::ElfImports),
            _ => Err(invalid("unknown bundled tool catalog key")),
        }
    }
    pub const fn elf_query(self) -> Option<BinaryAnalysis> {
        match self {
            Self::ElfMain => Some(BinaryAnalysis::MainDecompile),
            Self::ElfMetadata => Some(BinaryAnalysis::Metadata),
            Self::ElfImports => Some(BinaryAnalysis::Imports),
            _ => None,
        }
    }

    pub fn opaque_only(self) -> bool {
        self == Self::ByteWindow || self.elf_query().is_some()
    }
}

pub fn elf_analyzer_proof(query: BinaryAnalysis) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"area51-elf-main-v3:guest-ram-unlinked-ro-noexec-file,no-user-config,uid1001");
    hash.update(ELF_ANALYZER_PATH);
    hash.update(ELF_ANALYZER_SHA256);
    hash.update(ELF_ANALYZER_PLUGIN);
    hash.update(ELF_ANALYZER_PLUGIN_SHA256);
    hash.update(query.command());
    hash.update(ELF_ANALYZER_INPUT);
    hash.update(ELF_ANALYSIS_SECONDS.to_be_bytes());
    hash.update((ELF_ANALYSIS_BYTES as u32).to_be_bytes());
    hash.finalize().into()
}

pub fn validate_elf_analysis(bytes: &[u8]) -> io::Result<&str> {
    let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
    if bytes.len() > ELF_ANALYSIS_BYTES
        || text.trim().is_empty()
        || text
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\t'))
    {
        return Err(invalid("invalid bounded ELF analysis text"));
    }
    Ok(text)
}

pub fn validate_elf_input(bytes: &[u8]) -> io::Result<()> {
    if bytes.len() < 64
        || bytes.get(..7) != Some(b"\x7fELF\x02\x01\x01")
        || !matches!(bytes[16..20], [2 | 3, 0, 62, 0])
    {
        return Err(invalid(
            "ELF inspection requires a 64-bit little-endian x86-64 executable",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialOci {
    pub catalog_review: Hash,
    pub preapproved_tool: Option<BundledTool>,
    pub bundle: Option<Hash>,
}
pub type Hash = [u8; 32];

pub fn validate_c_object(body: &[u8]) -> io::Result<()> {
    if !(64..=MAX_OBJECT_BYTES).contains(&body.len())
        || &body[..7] != b"\x7fELF\x02\x01\x01"
        || body[16..20] != [1, 0, 62, 0]
    {
        return Err(invalid("expected a bounded x86-64 ELF relocatable object"));
    }
    Ok(())
}

pub fn validate_tool_bundle(body: &[u8], digest: Hash) -> io::Result<()> {
    if !(64..=MAX_TOOL_BUNDLE_BYTES).contains(&body.len())
        || &body[..7] != b"\x7fELF\x02\x01\x01"
        || body[16..20] != [2, 0, 62, 0]
        || <[u8; 32]>::from(Sha256::digest(body)) != digest
    {
        return Err(invalid("tool bundle is not the reviewed x86-64 executable"));
    }
    let offset = usize::try_from(u64::from_le_bytes(body[32..40].try_into().unwrap()))
        .map_err(|_| invalid("tool bundle program table offset is too large"))?;
    let width = u16::from_le_bytes(body[54..56].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(body[56..58].try_into().unwrap()) as usize;
    if width != 56 || !(1..=64).contains(&count) || offset < 64 {
        return Err(invalid("tool bundle has an invalid program table"));
    }
    let end = offset
        .checked_add(width * count)
        .ok_or_else(|| invalid("tool bundle program table overflow"))?;
    let headers = body
        .get(offset..end)
        .ok_or_else(|| invalid("tool bundle program table is truncated"))?;
    let mut loadable = false;
    for header in headers.chunks_exact(width) {
        match u32::from_le_bytes(header[..4].try_into().unwrap()) {
            1 => loadable = true,
            2 | 3 => {
                return Err(invalid(
                    "tool bundle executable must have no dynamic interpreter or dependencies",
                ));
            }
            _ => {}
        }
    }
    if !loadable {
        return Err(invalid("tool bundle has no loadable segment"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"),
    derive(serde::Deserialize, serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum Platform {
    LinuxAmd64,
    LinuxArm64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"),
    derive(serde::Deserialize, serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum Activation {
    Additive,
    BaseCutover,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requester {
    Worker,
    Director,
}

/// Derived by the authenticated broker, not deserialized from a worker request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub director: [u8; 16],
    pub assignment: u32,
    pub execution: u64,
    pub requester: Requester,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    catalog_key: String,
    reason: String,
}

impl Request {
    pub fn new(catalog_key: &str, reason: &str) -> io::Result<Self> {
        if catalog_key.is_empty()
            || catalog_key.len() > MAX_CATALOG_KEY_BYTES
            || !catalog_key.as_bytes()[0].is_ascii_lowercase()
            || !catalog_key.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            })
            || reason.trim().is_empty()
            || reason.len() > MAX_REASON_BYTES
            || reason.chars().any(char::is_control)
        {
            return Err(invalid("invalid environment catalog key or justification"));
        }
        Ok(Self {
            catalog_key: catalog_key.to_owned(),
            reason: reason.to_owned(),
        })
    }

    pub fn catalog_key(&self) -> &str {
        &self.catalog_key
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// One verified archive or immutable bundle. This list is an unordered set.
/// If activation order affects execution, the resolver must bind it in
/// `Selection::configuration`. It must verify approved source and package
/// metadata before supplying the exact dependency closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"),
    derive(serde::Deserialize, serde::Serialize),
    serde(deny_unknown_fields)
)]
pub struct Object {
    pub digest: Hash,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"),
    derive(serde::Deserialize, serde::Serialize),
    serde(deny_unknown_fields)
)]
pub struct Selection {
    pub platform: Platform,
    pub activation: Activation,
    pub base: Hash,
    pub profile: Hash,
    pub configuration: Hash,
    pub policy: Hash,
    pub objects: Vec<Object>,
    pub max_bytes: u64,
    pub max_seconds: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Review {
    fingerprint: Hash,
    expires_at: u64,
}

impl Review {
    /// Computes an exact binding, not authorization. The ledger must still
    /// check active scope, approval, current policy and one-shot reservation.
    pub fn bind(
        scope: Scope,
        request_id: [u8; 16],
        request: &Request,
        selection: &Selection,
        expires_at: u64,
    ) -> io::Result<Self> {
        if scope.director == [0; 16]
            || scope.assignment == 0
            || scope.execution == 0
            || request_id == [0; 16]
            || expires_at == 0
            || selection.max_bytes == 0
            || selection.max_seconds == 0
            || [
                selection.base,
                selection.profile,
                selection.configuration,
                selection.policy,
            ]
            .contains(&[0; 32])
            || selection.objects.len() > MAX_RESOLVED_OBJECTS
            || (selection.activation == Activation::Additive && selection.objects.is_empty())
        {
            return Err(invalid("incomplete resolved environment"));
        }
        let mut objects = selection.objects.clone();
        objects.sort_unstable();
        let mut bytes = 0_u64;
        for (index, object) in objects.iter().enumerate() {
            if object.digest == [0; 32]
                || object.bytes == 0
                || (index > 0 && objects[index - 1].digest == object.digest)
            {
                return Err(invalid("invalid or duplicate resolved environment object"));
            }
            bytes = bytes
                .checked_add(object.bytes)
                .ok_or_else(|| invalid("artifact length overflow"))?;
        }
        if bytes > selection.max_bytes {
            return Err(invalid("resolved environment exceeds its byte limit"));
        }

        let mut h = Sha256::new();
        h.update(b"AREA51 hangar environment review v1\0");
        h.update(scope.director);
        h.update(scope.assignment.to_be_bytes());
        h.update(scope.execution.to_be_bytes());
        h.update([match scope.requester {
            Requester::Worker => 1,
            Requester::Director => 2,
        }]);
        h.update(request_id);
        for field in [request.catalog_key(), request.reason()] {
            h.update((field.len() as u16).to_be_bytes());
            h.update(field.as_bytes());
        }
        h.update([
            match selection.platform {
                Platform::LinuxAmd64 => 1,
                Platform::LinuxArm64 => 2,
            },
            match selection.activation {
                Activation::Additive => 1,
                Activation::BaseCutover => 2,
            },
        ]);
        for digest in [
            selection.base,
            selection.profile,
            selection.configuration,
            selection.policy,
        ] {
            h.update(digest);
        }
        h.update(selection.max_bytes.to_be_bytes());
        h.update(selection.max_seconds.to_be_bytes());
        h.update(expires_at.to_be_bytes());
        h.update((objects.len() as u16).to_be_bytes());
        for object in objects {
            h.update(object.digest);
            h.update(object.bytes.to_be_bytes());
        }
        Ok(Self {
            fingerprint: h.finalize().into(),
            expires_at,
        })
    }

    pub fn fingerprint(self) -> Hash {
        self.fingerprint
    }

    pub fn expires_at(self) -> u64 {
        self.expires_at
    }

    pub fn require_current(self, exact: Hash, now: u64) -> io::Result<()> {
        if self.fingerprint != exact || now >= self.expires_at {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "environment review changed or expired",
            ));
        }
        Ok(())
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_distinct_pinned_observation_profiles() -> io::Result<()> {
        let tools = [
            BundledTool::ElfMain,
            BundledTool::ElfMetadata,
            BundledTool::ElfImports,
        ];
        let mut proofs = std::collections::BTreeSet::new();
        for tool in tools {
            assert_eq!(BundledTool::from_key(tool.key())?, tool);
            assert_eq!(BundledTool::decode(tool as u8)?, tool);
            assert!(tool.opaque_only());
            assert!(proofs.insert(elf_analyzer_proof(tool.elf_query().unwrap())));
        }
        Ok(())
    }

    #[test]
    fn bundle_rejects_dynamic_and_unpinned_program_headers() {
        let mut image = [0u8; 120];
        image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        image[16..20].copy_from_slice(&[2, 0, 62, 0]);
        image[32..40].copy_from_slice(&64u64.to_le_bytes());
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&1u16.to_le_bytes());
        image[64] = 1;
        let pin = Sha256::digest(image).into();
        assert!(validate_tool_bundle(&image, pin).is_ok());
        for bad_type in [2, 3] {
            image[64] = bad_type;
            assert!(validate_tool_bundle(&image, Sha256::digest(image).into()).is_err());
            assert!(validate_tool_bundle(&image, pin).is_err());
        }
        image[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(validate_tool_bundle(&image, Sha256::digest(image).into()).is_err());
    }

    fn sample() -> (Scope, Request, Selection) {
        (
            Scope {
                director: [1; 16],
                assignment: 2,
                execution: 3,
                requester: Requester::Worker,
            },
            Request::new("build.rust", "Compile the synthetic fixture").unwrap(),
            Selection {
                platform: Platform::LinuxAmd64,
                activation: Activation::Additive,
                base: [4; 32],
                profile: [5; 32],
                configuration: [6; 32],
                policy: [7; 32],
                objects: vec![
                    Object {
                        digest: [8; 32],
                        bytes: 200,
                    },
                    Object {
                        digest: [9; 32],
                        bytes: 300,
                    },
                ],
                max_bytes: 512,
                max_seconds: 30,
            },
        )
    }

    #[test]
    fn exact_review_binds_authority_and_resolution_but_not_object_order() -> io::Result<()> {
        let (scope, request, mut selection) = sample();
        let id = [1; 16];
        let exact = Review::bind(scope, id, &request, &selection, 50)?.fingerprint();
        selection.objects.reverse();
        Review::bind(scope, id, &request, &selection, 50)?.require_current(exact, 49)?;
        assert!(
            Review::bind(scope, id, &request, &selection, 50)?
                .require_current(exact, 50)
                .is_err()
        );
        assert!(
            Review::bind(scope, [2; 16], &request, &selection, 50)?
                .require_current(exact, 49)
                .is_err()
        );
        for crossed in [
            Scope {
                director: [11; 16],
                ..scope
            },
            Scope {
                assignment: 42,
                ..scope
            },
            Scope {
                execution: 42,
                ..scope
            },
            Scope {
                requester: Requester::Director,
                ..scope
            },
        ] {
            assert!(
                Review::bind(crossed, id, &request, &selection, 50)?
                    .require_current(exact, 49)
                    .is_err()
            );
        }
        let mut deps = selection.clone();
        deps.objects[0].digest = [21; 32];
        let version = Request::new("build.rust.new", request.reason())?;
        let reason = Request::new(request.catalog_key(), "A different reason")?;
        for modified in [version, reason] {
            assert!(
                Review::bind(scope, id, &modified, &selection, 50)?
                    .require_current(exact, 49)
                    .is_err()
            );
        }
        for changed in [
            deps,
            Selection {
                configuration: [42; 32],
                ..selection.clone()
            },
            Selection {
                base: [42; 32],
                ..selection.clone()
            },
            Selection {
                profile: [42; 32],
                ..selection.clone()
            },
            Selection {
                policy: [42; 32],
                ..selection.clone()
            },
            Selection {
                platform: Platform::LinuxArm64,
                ..selection.clone()
            },
            Selection {
                activation: Activation::BaseCutover,
                ..selection.clone()
            },
            Selection {
                max_bytes: 513,
                ..selection.clone()
            },
            Selection {
                max_seconds: 31,
                ..selection
            },
        ] {
            assert!(
                Review::bind(scope, id, &request, &changed, 50)?
                    .require_current(exact, 49)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn request_and_resolution_deny_unbounded_or_ambiguous_inputs() {
        for key in [
            "../x",
            "https://registry/tool",
            "sh -c",
            "",
            "A".repeat(97).as_str(),
        ] {
            assert!(Request::new(key, "because").is_err());
        }
        for reason in [" ", "one\ntwo", "a".repeat(513).as_str()] {
            assert!(Request::new("build.tool", reason).is_err());
        }
        let (scope, request, mut selection) = sample();
        let id = [1; 16];
        selection.objects[1].digest = selection.objects[0].digest;
        assert!(Review::bind(scope, id, &request, &selection, 50).is_err());
        selection.objects[1].digest = [10; 32];
        selection.max_bytes = 499;
        assert!(Review::bind(scope, id, &request, &selection, 50).is_err());
        selection.objects.clear();
        assert!(Review::bind(scope, id, &request, &selection, 50).is_err());
        selection.activation = Activation::BaseCutover;
        assert!(Review::bind(scope, id, &request, &selection, 50).is_ok());
    }
}
