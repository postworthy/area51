//! Common bounded checksum exchange over a scoped Contractor broker.
use super::repository_environment::{AppliedTool, ToolActivation};
use crate::{Result, director::VerifiedStateLease, oci_catalog::AuthorizedDisk};
use area51::{
    contractor_tool_result::ProbeKind,
    hangar_environment::{BundledTool, Request},
    protocol::{self as p, *},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(super) fn read_request(stream: &mut UnixStream) -> Result<Request> {
    read_request_for(stream, ProbeKind::Checksum)
}

pub(super) fn read_request_for(stream: &mut UnixStream, probe: ProbeKind) -> Result<Request> {
    p::expect(stream, CONTRACTOR_ENVIRONMENT_REQUEST)?;
    read_request_body_for(stream, probe)
}

pub(super) fn read_request_body(stream: &mut impl Read) -> Result<Request> {
    read_request_body_for(stream, ProbeKind::Checksum)
}

pub(super) fn read_request_body_for(stream: &mut impl Read, probe: ProbeKind) -> Result<Request> {
    approved_request(&p::read_bounded_bytes(stream)?, probe)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestedTool {
    catalog_key: String,
    reason: String,
}

fn approved_request(bytes: &[u8], probe: ProbeKind) -> Result<Request> {
    let args: RequestedTool = serde_json::from_slice(bytes)?;
    let request = Request::new(&args.catalog_key, &args.reason)?;
    if request.catalog_key() != probe.tool().key() {
        return Err(
            "only the approved synthetic OCI checksum tool is available to this Contractor".into(),
        );
    }
    Ok(request)
}

pub(super) struct HeldElfProjection<'a> {
    tool: AppliedTool<'a>,
    digest: [u8; 32],
}

pub(super) fn activate_elf_with_director<'a>(
    stream: &mut (impl Read + Write),
    authority: VerifiedStateLease,
    image: &AuthorizedDisk<'a>,
    binding: ToolActivation,
    requested: &Request,
    deadline: Instant,
) -> Result<HeldElfProjection<'a>> {
    if requested.catalog_key() != ProbeKind::ElfHeader.tool().key() {
        return Err("static projection requires the exact header inspection request".into());
    }
    let mut digest = [0; 32];
    let tool = binding.apply_with_director(authority, image, requested, None, deadline, || {
        stream.write_all(&[CONTRACTOR_ENVIRONMENT_APPLY])?;
        p::expect(stream, CONTRACTOR_ENVIRONMENT_RESULT)?;
        digest = read_elf_projection(stream)?;
        Ok(())
    })?;
    Ok(HeldElfProjection { tool, digest })
}

fn read_elf_projection(stream: &mut impl Read) -> Result<[u8; 32]> {
    use area51::contractor_elf_fixture as elf;
    let value = p::read_bytes_with_limit(stream, elf::PROJECTION_LIMIT)?;
    if value != elf::EXPECTED.as_bytes() {
        return Err("Contractor static tool returned an unreviewed projection".into());
    }
    Ok(Sha256::digest(&value).into())
}

impl<'a> HeldElfProjection<'a> {
    pub(super) fn identity(&self) -> ([u8; 16], [u8; 32]) {
        (self.tool.receipt_id(), self.digest)
    }

    pub(super) fn release(
        self,
        authority: &VerifiedStateLease,
        stream: &mut impl Write,
    ) -> Result<()> {
        self.tool.require_use(authority)?;
        stream.write_all(&[CONTRACTOR_ENVIRONMENT_CONFIRMED])?;
        Ok(())
    }

    pub(super) fn release_to_claude(
        self,
        authority: &VerifiedStateLease,
        ledger: &crate::ledger::Ledger,
        review: crate::ledger::claude_tool::ClaudeToolReview,
        execution: i64,
        stream: &mut impl Write,
    ) -> Result<AppliedTool<'a>> {
        let probe = ProbeKind::ElfHeader;
        let projection = area51::contractor_elf_fixture::EXPECTED.as_bytes();
        if review.tool != probe.tool()
            || review.director != authority.identity
            || review.input_revision != 1
            || review.input_sha256 != probe.input_sha256()
            || self.digest != review.projection_sha256
            || self.digest != <[u8; 32]>::from(Sha256::digest(projection))
        {
            return Err("Claude static result differs from the exact released header facts".into());
        }
        self.tool.require_use(authority)?;
        ledger.reserve_claude_tool_release(
            review,
            execution,
            self.tool.receipt_id(),
            projection,
        )?;
        self.tool.require_use(authority)?;
        stream.write_all(&[CONTRACTOR_ENVIRONMENT_CONFIRMED])?;
        Ok(self.tool)
    }
}

pub(super) fn activate<'a>(
    stream: &mut UnixStream,
    authority: &VerifiedStateLease,
    image: &AuthorizedDisk<'a>,
    binding: ToolActivation,
    requested: &Request,
) -> Result<HeldChecksum<'a>> {
    stream.set_read_timeout(Some(Duration::from_secs(6)))?;
    let mut digest = [0; 32];
    let tool = binding.apply(authority, image, requested, None, || {
        digest = invoke_checksum(stream)?;
        Ok(())
    })?;
    Ok(HeldChecksum { tool, digest })
}

pub(super) fn activate_with_director<'a>(
    stream: &mut UnixStream,
    authority: VerifiedStateLease,
    image: &AuthorizedDisk<'a>,
    binding: ToolActivation,
    requested: &Request,
    deadline: Instant,
) -> Result<HeldChecksum<'a>> {
    stream.set_read_timeout(Some(Duration::from_secs(6)))?;
    activate_with_director_on(stream, authority, image, binding, requested, deadline)
}

/// The caller owns an enforcing transport with its own read/write deadline.
/// In particular, an attended relay must not switch its socket to blocking
/// mode or bypass its per-frame authority check to service the tool.
pub(super) fn activate_with_director_on<'a>(
    stream: &mut (impl Read + Write),
    authority: VerifiedStateLease,
    image: &AuthorizedDisk<'a>,
    binding: ToolActivation,
    requested: &Request,
    deadline: Instant,
) -> Result<HeldChecksum<'a>> {
    let mut digest = [0; 32];
    let tool = binding.apply_with_director(authority, image, requested, None, deadline, || {
        digest = invoke_checksum(stream)?;
        Ok(())
    })?;
    Ok(HeldChecksum { tool, digest })
}

fn invoke_checksum(stream: &mut (impl Read + Write)) -> Result<[u8; 32]> {
    stream.write_all(&[CONTRACTOR_ENVIRONMENT_APPLY])?;
    p::expect(stream, CONTRACTOR_ENVIRONMENT_RESULT)?;
    Ok(p::read::<32>(stream)?)
}

/// Merely activating a tool cannot release this result into the adapter's
/// model continuation. The existing signed-out rehearsal uses a fixed local
/// recipient contract. Live adapters must supply separate reviewed authority.
pub(super) struct HeldChecksum<'a> {
    tool: AppliedTool<'a>,
    digest: [u8; 32],
}

impl<'a> HeldChecksum<'a> {
    pub(super) fn identity(&self) -> ([u8; 16], [u8; 32]) {
        (self.tool.receipt_id(), self.digest)
    }

    pub(super) fn release_to_fixture(
        self,
        authority: &VerifiedStateLease,
        stream: &mut UnixStream,
    ) -> Result<AppliedTool<'a>> {
        self.release(
            authority,
            stream,
            Sha256::digest(CONTRACTOR_ENVIRONMENT_INPUT).into(),
        )
    }

    pub(super) fn release(
        self,
        authority: &VerifiedStateLease,
        stream: &mut impl Write,
        expected: [u8; 32],
    ) -> Result<AppliedTool<'a>> {
        // Revalidate before sending the byte that permits the adapter to add
        // this result to model context. Keep the lease until the frame is sent.
        self.tool.require_use(authority)?;
        confirm_checksum(stream, self.digest, expected)?;
        Ok(self.tool)
    }

    /// The attended TLS path cannot inspect Claude's next request body.
    /// Record the one-use result release before signaling MCP, and bind the
    /// audit to the reviewed payload and the actual applied guest activation.
    pub(super) fn release_to_claude(
        self,
        authority: &VerifiedStateLease,
        ledger: &crate::ledger::Ledger,
        review: crate::ledger::claude_tool::ClaudeToolReview,
        execution: i64,
        stream: &mut impl Write,
    ) -> Result<AppliedTool<'a>> {
        let expected = Sha256::digest(CONTRACTOR_ENVIRONMENT_INPUT).into();
        if review.tool != BundledTool::Sha256
            || review.director != authority.identity
            || review.input_revision != 1
            || review.input_sha256 != expected
            || self.digest != expected
        {
            return Err("Claude checksum does not match the reviewed synthetic input".into());
        }
        self.tool.require_use(authority)?;
        let projection = crate::package_release::digest_hex(&self.digest);
        ledger.reserve_claude_tool_release(
            review,
            execution,
            self.tool.receipt_id(),
            projection.as_bytes(),
        )?;
        // The caller holds the Director state lease until confirmation, and
        // the guarded link rechecks execution authority before transferring it.
        self.release(authority, stream, expected)
    }
}

fn confirm_checksum(stream: &mut impl Write, received: [u8; 32], reviewed: [u8; 32]) -> Result<()> {
    if received != reviewed {
        return Err("Contractor OCI tool result differs from the exact reviewed input".into());
    }
    stream.write_all(&[CONTRACTOR_ENVIRONMENT_CONFIRMED])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_projection_rejects_oversize_before_reading_any_body() -> Result<()> {
        use area51::contractor_elf_fixture as elf;
        let mut raw = ((elf::PROJECTION_LIMIT + 1) as u16).to_be_bytes().to_vec();
        raw.extend_from_slice(b"synthetic canary");
        let mut frame = std::io::Cursor::new(raw);
        assert!(read_elf_projection(&mut frame).is_err());
        assert_eq!(frame.position(), 2);
        let mut raw = Vec::new();
        p::write_bounded_bytes(&mut raw, elf::EXPECTED.as_bytes())?;
        assert_eq!(
            read_elf_projection(&mut raw.as_slice())?,
            <[u8; 32]>::from(Sha256::digest(elf::EXPECTED.as_bytes()))
        );
        Ok(())
    }

    #[test]
    fn rejected_contractor_checksum_never_receives_a_release_frame() -> Result<()> {
        use std::io::Read;
        let (mut broker, mut guest) = UnixStream::pair()?;
        guest.set_nonblocking(true)?;
        assert!(confirm_checksum(&mut broker, [1; 32], [2; 32]).is_err());
        assert_eq!(
            guest.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        confirm_checksum(&mut broker, [2; 32], [2; 32])?;
        p::expect(&mut guest, CONTRACTOR_ENVIRONMENT_CONFIRMED)?;
        Ok(())
    }

    #[test]
    fn contractor_request_has_no_paths_identities_or_commands() {
        assert!(
            approved_request(
                br#"{"catalog_key":"checksum.sha256","reason":"verify input"}"#,
                ProbeKind::Checksum
            )
            .is_ok()
        );
        for forged in [
            br#"{"catalog_key":"checksum.sha256","reason":"verify input","execution":2}"#
                .as_slice(),
            br#"{"catalog_key":"checksum.sha256","reason":"verify input","path":"secret"}"#,
            br#"{"catalog_key":"build.c-object","reason":"verify input"}"#,
            br#"{"catalog_key":"checksum.sha256","reason":" "}"#,
        ] {
            assert!(approved_request(forged, ProbeKind::Checksum).is_err());
        }
    }
}
