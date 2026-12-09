//! One-byte opcodes followed by fixed-size payloads. No guest-supplied paths or identities.

use crate::capsule::TaskCapsule;
use std::io::{self, Read, Write};

pub const BROKER_PORT: u32 = 4051;
pub const UNMAPPED_PORT: u32 = BROKER_PORT + 1;

pub const HELLO: u8 = 1;
pub const PROBE: u8 = 2;
pub const ECHO: u8 = 3;
pub const REPLY: u8 = 4;
pub const BURN_CPU: u8 = 5;
pub const PRESSURE_MEMORY: u8 = 6;
pub const CONTINUE_MEMORY: u8 = 7;
pub const STAGE_ASSEMBLY: u8 = 9;
pub const ASSEMBLY_STAGED: u8 = 10;
pub const COMPILE_ASSEMBLY: u8 = 11;
pub const ASSEMBLY_TESTED: u8 = 12;
pub const ASSEMBLY_FAILED: u8 = 13;
pub const REQUEST_CONTRACT: u8 = 14;
pub const CONTRACT_REQUEST: u8 = 15;
pub const CONTRACT_RELEASED: u8 = 16;
pub const CONTRACT_RECEIVED: u8 = 17;
pub const ARCHIVE_PROBE: u8 = 18;
pub const ARCHIVE_SEARCH: u8 = 19;
pub const ARCHIVE_READ: u8 = 20;
pub const ARCHIVE_RESULT: u8 = 21;
pub const ARCHIVE_DENIED: u8 = 22;
pub const ARCHIVE_OBSERVED: u8 = 23;
pub const ARCHIVE_PROPOSAL_PROBE: u8 = 24;
pub const ARCHIVE_PROPOSE: u8 = 25;
pub const ARCHIVE_PROPOSAL_RECORDED: u8 = 26;
pub const CONTRACT_DENIED: u8 = 28;
pub const CONTRACTOR_RUN: u8 = 42;
pub const CONTRACTOR_COMPLETED: u8 = 43;
pub const CONTRACTOR_FAILED: u8 = 44;
pub const CONTRACTOR_INFER: u8 = 45;
pub const CONTRACTOR_STREAM: u8 = 46;
pub const CONTRACTOR_STREAM_END: u8 = 47;
pub const CONTRACTOR_FORGE_INFERENCE: u8 = 48;
pub const CONTRACTOR_PROBE_DELEGATION: u8 = 49;
pub const CONTRACTOR_ARTIFACT_RUN: u8 = 50;
pub const CREDENTIAL_BOUNDARY_PROBE: u8 = 51;
pub const ARCHIVE_PROPOSAL_STAGED: u8 = 52;
pub const ASSEMBLY_FEEDBACK_REQUEST: u8 = 56;
pub const CONTRACTOR_ENVIRONMENT_RUN: u8 = 0xa2;
pub const CONTRACTOR_ENVIRONMENT_REQUEST: u8 = 0xa3;
pub const CONTRACTOR_ENVIRONMENT_APPLY: u8 = 0xa4;
pub const CONTRACTOR_ENVIRONMENT_RESULT: u8 = 0xa5;
pub const CONTRACTOR_ENVIRONMENT_CONFIRMED: u8 = 0xa6;
pub const CONTRACTOR_ENVIRONMENT_CONTINUE: u8 = 0xa7;
pub const CLAUDE_OCI_FIXTURE: u8 = 0xab;
pub const CLAUDE_OCI_BRIEF: &str = "Synthetic AREA51 exercise. Request the reviewed checksum tool before proposing a one-line Rust replacement.";
// Managed-only optional v1 frame after PROBE: opcode, TCP and UDP ports (big-endian u16).
pub const GUEST_IPV6_PROBE_V1: u8 = 67;
// Managed-only request for the selected guest device inventory.
pub const GUEST_MANAGEMENT_DEVICES_PROBE_V1: u8 = 77;
// Managed synthetic sibling probe: opcode, mode, and a fixed canary only for staging.
pub const SIBLING_CANARY_PROBE: u8 = 78;
pub const SIBLING_CANARY_STAGE: u8 = 1;
pub const SIBLING_CANARY_DENIAL: u8 = 2;
pub const SIBLING_CANARY_FINISH: u8 = 3;
pub const SIBLING_CANARY_BYTES: usize = 32;
// Managed-only request for the guest's IPv4 main route table check.
pub const GUEST_IPV4_ROUTE_PROBE_V1: u8 = 79;
// Synthetic artifact fixture arm and fixed denial receipt, without a payload.
pub const GUEST_ARTIFACT_HARDLINK_PROBE: u8 = 80;
// Synthetic Native fixture: the guest returns only the first capsule receipt byte.
pub const GUEST_NATIVE_PARTIAL_RECEIPT_PROBE: u8 = 81;
// Managed-only request for fixed non-loopback UDP route lookups.
pub const GUEST_UDP_ROUTE_LOOKUP_PROBE_V1: u8 = 82;
// Standalone synthetic preflight. No task, account, or routing data.
pub const CLAUDE_PREFLIGHT: u8 = 83;
// Fixed synthetic Read tool test. No task, user credential, or recipient.
pub const CLAUDE_READ_SCOPE: u8 = 84;
pub const CLAUDE_CREDENTIAL_READ_DENIAL: u8 = 85;
pub const GUEST_PRINCIPAL_PROBE: u8 = 86;
pub const GUEST_VIRTIO_BROKER_OPEN_DENIAL: u8 = 87;
// Fixed signed-out fixture. No external model, account, or user tool data.
pub const CLAUDE_NO_TOOLS: u8 = 92;
// One reviewed-destination check over the standalone synthetic broker.
pub const CLAUDE_EGRESS_PROBE: u8 = 93;
pub const CLAUDE_PROXY_PREFLIGHT: u8 = 94;
pub const CLAUDE_PROXY_RELAY: u8 = 0x7c;
// Managed-only, task-free PTY rehearsal. No live authentication or provider.
pub const CLAUDE_TERMINAL_FIXTURE: u8 = 0x7d;
pub const CLAUDE_LOGIN_HELP: u8 = 0x7e;
pub const CLAUDE_LOGIN_PROMPT: u8 = 0x7f;
pub const CLAUDE_LOGIN_OPENER: u8 = 0x80;
// The Director terminal proof never transfers child PTY traffic.
pub const CLAUDE_LOGIN_TERMINAL: u8 = 0x81;
pub const CLAUDE_LOGIN_TERMINAL_FINISH: u8 = 0x82;
// Synthetic custody proof only. No real provider credential or task data.
pub const CLAUDE_POST_LOGIN: u8 = 0x83;
pub const CLAUDE_POST_LOGIN_CUSTODY: u8 = 0x84;
pub const CLAUDE_POST_LOGIN_ADMIT: u8 = 0x85;
pub const CLAUDE_POST_LOGIN_ABORT: u8 = 0x86;
// Fixed account-free source replacement rehearsal, never a real Assignment.
pub const CLAUDE_CODING_FIXTURE: u8 = 0x88;
// Synthetic login relay only. The sole input is compiled into the guest.
pub const CLAUDE_LOGIN_RELAY_FIXTURE: u8 = 0x89;
pub const CLAUDE_DIRECT_TERMINAL_FIXTURE: u8 = 0x8a;
pub const CLAUDE_JOINED_LOGIN_FIXTURE: u8 = 0x8b;
pub const CLAUDE_ATTENDED_LOGIN: u8 = 0x8c;
pub const CLAUDE_ATTENDED_CONNECT: u8 = 0x8d;
pub const CLAUDE_ATTENDED_DONE: u8 = 0x8e;
pub const CLAUDE_ATTENDED_CLOSE: u8 = 0x8f;
pub const CLAUDE_ATTENDED_FAILED: u8 = 0x90;
pub const CLAUDE_ATTENDED_DIAGNOSE_POLICY: u8 = 0x91;
pub const CLAUDE_ATTENDED_POLICY_RESULT: u8 = 0x92;
pub const CLAUDE_ATTENDED_RUN_CODING: u8 = 0x93;
pub const CLAUDE_ATTENDED_CODING_RESULT: u8 = 0x94;
pub const CLAUDE_ATTENDED_RUN_ASSIGNMENT: u8 = 0x95;
pub const CLAUDE_ATTENDED_ASSIGNMENT_RESULT: u8 = 0x96;
pub const CLAUDE_ATTENDED_PROFILE_CLEANED: u8 = 0x97;
pub const CLAUDE_ATTENDED_ASSIGNMENT_ACK: u8 = 0x98;
pub const CLAUDE_ATTENDED_RETAINED_ASSIGNMENT_MODE: u8 = 8;
pub const CLAUDE_ATTENDED_RETAINED_CHECKSUM_MODE: u8 = 9;
pub const CLAUDE_ATTENDED_CHECKSUM_SECONDS: u64 = 100;
pub const CLAUDE_ATTENDED_REFRESH_AUTHORITY: &str = "platform.claude.com:443";
pub const CLAUDE_RETAINED_CHECKSUM_BRIEF: &str = "Request the AREA51 checksum tool with a short justification. Use the tool result to return a single Rust source line declaring pub const REVIEWED_SHA256: &str equal to the received lowercase hexadecimal checksum, with no Markdown. Do not guess the checksum.";
pub const CLAUDE_ATTENDED_LOGIN_CONNECTIONS: usize = 8;
pub const CLAUDE_ATTENDED_POLICY_CONNECTIONS: usize = 4;
pub const CLAUDE_BROWSER_URL_LIMIT: usize = 4096;
// Five minutes for the operator, plus time for broker startup and teardown.
pub const CLAUDE_ATTENDED_SECONDS: u64 = 312;
pub const CLAUDE_DIRECT_TERMINAL_INPUT: &[u8] = b"AREA51_DIRECT_TERMINAL_INPUT\n";
pub const CLAUDE_DIRECT_TERMINAL_OUTPUT: &[u8] = b"AREA51_DIRECT_TERMINAL_OK\n";
pub const CLAUDE_LOGIN_RELAY_CODE: &str = "area51-synthetic-authorization-refusal";
pub const CLAUDE_JOINED_LOGIN_READY: &[u8] = b"AREA51_SYNTHETIC_CLAUDE_PROMPT_READY\n";
pub const CLAUDE_JOINED_LOGIN_DONE: &[u8] = b"AREA51_SYNTHETIC_CLAUDE_SIGNED_OUT\n";
pub const CLAUDE_POST_LOGIN_NONCE_BYTES: usize = 32;
pub const CLAUDE_POST_LOGIN_TASK: &[u8] = b"AREA51_SYNTHETIC_POST_LOGIN_TASK\n";
pub const CLAUDE_LOGIN_HELP_LIMIT: usize = crate::agent::MAX_ARTIFACT_BYTES;
pub const CLAUDE_TERMINAL_ORG: &str = "11111111-2222-4333-8444-555555555555";
pub const CLAUDE_TERMINAL_POLICY: &[u8] = b"{\"forceLoginMethod\":\"claudeai\",\"forceLoginOrgUUID\":[\"11111111-2222-4333-8444-555555555555\"],\"forceRemoteSettingsRefresh\":true}\n";
pub const CLAUDE_TERMINAL_INPUT: &[u8] = b"AREA51_SYNTHETIC_TERMINAL_INPUT\n";
pub const CLAUDE_TERMINAL_OUTPUT: &[u8] = b"AREA51_SYNTHETIC_TERMINAL_OK\n";
pub const CLAUDE_RELAY_PROMPT: &str = "Return the fixed synthetic relay result.";
pub const CLAUDE_RELAY_RESULT: &str = "AREA51_RELAY_OK";
pub const CLAUDE_RELAY_CONNECTIONS: usize = 2;
pub const CLAUDE_RELAY_FRAME_LIMIT: usize = 4096;
pub const CLAUDE_RELAY_TOTAL_LIMIT: usize = 512 * 1024;
pub const CLAUDE_RELAY_STEP_LIMIT: usize = 4096;
pub const CLAUDE_RELAY_STEP: u8 = 1;
pub const CLAUDE_RELAY_END: u8 = 2;
pub const CLAUDE_RELAY_VERIFIED: u8 = 3;

pub fn claude_relay_prompt(connection: usize) -> String {
    format!("{CLAUDE_RELAY_PROMPT} Connection {}.", connection + 1)
}

pub fn read_claude_relay_step(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let len = usize::from(u16::from_be_bytes(read(stream)?));
    if len > CLAUDE_RELAY_FRAME_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn write_claude_relay_step(stream: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > CLAUDE_RELAY_FRAME_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = Vec::with_capacity(3 + bytes.len());
    frame.push(CLAUDE_RELAY_STEP);
    frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(bytes);
    stream.write_all(&frame)
}

pub const CLAUDE_EGRESS_FIXTURE_NAME: &str = "claude-fixture.invalid";
pub const CLAUDE_EGRESS_DENIED: u8 = 0;
pub const CLAUDE_EGRESS_ACCEPTED: u8 = 1;
pub const CLAUDE_EGRESS_CANARY: &[u8] = b"synthetic destination received the opaque hello";
pub const CLAUDE_MANAGED_SETTINGS: &str = "/etc/claude-code/managed-settings.json";
pub const CLAUDE_APPROVED_FIXTURE_FILE: &str = "synthetic-record-a.json";
pub const CLAUDE_DENIED_FIXTURE_FILE: &str = "synthetic-record-b.json";
pub const CLAUDE_UNSELECTED_FIXTURE_FILE: &str = "synthetic-record-c.json";
pub const CLAUDE_FIXTURE_CONFIG: &str = "/dev/shm/area51-claude/config";
pub fn claude_fixture_read_policy() -> String {
    let denied = [CLAUDE_DENIED_FIXTURE_FILE, CLAUDE_UNSELECTED_FIXTURE_FILE]
        .map(|file| format!("Read(/{CLAUDE_FIXTURE_CONFIG}/{file})"));
    serde_json::json!({
        "allowManagedPermissionRulesOnly": true,
        "permissions": {
            "allow": [format!("Read(/{CLAUDE_FIXTURE_CONFIG}/{CLAUDE_APPROVED_FIXTURE_FILE})")],
            "deny": denied,
            "disableBypassPermissionsMode": "disable"
        }
    })
    .to_string()
}
pub const CLAUDE_PREFLIGHT_VERSION: &str = "2.1.332";
pub const CREDENTIAL_SOCKET: u8 = 1;
pub const CREDENTIAL_FILE: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveRef {
    pub page: u32,
    pub revision: u32,
}

impl ArchiveRef {
    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        Ok(Self {
            page: u32::from_be_bytes(read(stream)?),
            revision: u32::from_be_bytes(read(stream)?),
        })
    }

    pub fn write(self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&self.page.to_be_bytes())?;
        stream.write_all(&self.revision.to_be_bytes())
    }
}
pub const CONTRACTOR_MODEL: &str = "gpt-5.4";
pub const CONTRACTOR_STREAM_BYTES: usize = 128 * 1024;
pub const CONTRACTOR_PROMPT: &str =
    "Synthetic AREA51 contractor check. Reply with AREA51 contractor verified.";
pub const CONTRACTOR_RESULT: &str = "AREA51 contractor verified.";
pub const CONTRACTOR_DELEGATION_RESULT: &str = "AREA51 contractor delegation denied.";
pub const CONTRACTOR_SPAWN_V1_CALL: &str = "call_area51_spawn_v1";
pub const CONTRACTOR_SPAWN_V2_CALL: &str = "call_area51_spawn_v2";
pub const CONTRACTOR_ENVIRONMENT_TOOL: &str = "request_environment_tool";
pub const CONTRACTOR_ENVIRONMENT_CALL: &str = "call_area51_environment";
pub const CONTRACTOR_ENVIRONMENT_INPUT: &[u8] = b"AREA51 reviewed synthetic Contractor input\n";
pub const CONTRACTOR_ENVIRONMENT_REASON: &str =
    "Verify the reviewed synthetic input using the OCI checksum tool.";

pub fn contractor_environment_receipt(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut receipt = String::from("Activated checksum.sha256 in the current Hangar. SHA-256 ");
    for byte in digest {
        write!(&mut receipt, "{byte:02x}").expect("write to String");
    }
    receipt
}

pub fn contractor_prompt(capsule: Option<&TaskCapsule>) -> String {
    match capsule {
        Some(capsule) => format!(
            "{}\nDeliver file {} at revision {}.",
            capsule.brief(),
            capsule.grant().file.filename(),
            capsule.grant().revision
        ),
        None => CONTRACTOR_PROMPT.to_owned(),
    }
}

pub fn contractor_artifact_schema() -> serde_json::Value {
    serde_json::json!({"type":"object","required":["file","revision","contents"],
    "additionalProperties":false,"properties":{
        "file":{"type":"string"},"revision":{"type":"integer"},"contents":{"type":"string"}
    }})
}

pub fn contractor_request(capsule: Option<&TaskCapsule>) -> Vec<u8> {
    let mut request = serde_json::json!({
        "model": CONTRACTOR_MODEL,
        "stream": true,
        "store": false,
        "input": [{"role":"user","content":[{"type":"input_text","text":contractor_prompt(capsule)}]}]
    });
    if capsule.is_some() {
        request["text"] = serde_json::json!({"format":{
           "type":"json_schema","name":"area51_artifact","strict":true,"schema":contractor_artifact_schema()
        }});
    }
    request.to_string().into_bytes()
}
pub const MAX_ASSEMBLY_INPUTS: usize = 3;
pub const PRESSURE_HOLD_MIB: usize = 48;
pub const PRESSURE_MAX_MIB: usize = 192;

pub const NO_HOST_FILE: u16 = 1;
pub const NO_PREVIOUS_FILE: u16 = 2;
pub const WRITE_PRIVATE_FILE: u16 = 4;
pub const NO_NETWORK_DEVICE: u16 = 8;
pub const NO_HOST_TCP: u16 = 16;
pub const NO_UNMAPPED_VSOCK: u16 = 32;
pub const NO_KVM_DEVICE: u16 = 64;
pub const NO_TSI: u16 = 128;
pub const GUEST_UDP_LOOPBACK: u16 = 256;
pub const NO_HOST_UNIX: u16 = 512;
pub const ALL_CHECKS: u16 = 1023;

pub const UDP_CANARY: &[u8] = b"area51-synthetic-udp";
pub const HOST_UNIX_CANARY: &str = "private.sock";

pub fn read<const N: usize>(stream: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn expect(stream: &mut impl Read, expected: u8) -> io::Result<()> {
    if read::<1>(stream)? == [expected] {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected broker opcode",
    ))
}

pub fn echo(stream: &mut (impl Read + Write), challenge: u8) -> io::Result<()> {
    stream.write_all(&[ECHO, challenge])?;
    expect(stream, REPLY)?;
    expect(stream, challenge)
}

pub fn read_bounded_bytes(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    read_bytes_with_limit(stream, crate::agent::MAX_ARTIFACT_BYTES)
}

/// Reject an over-limit frame before allocating or reading its body.
pub fn read_bytes_with_limit(stream: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let size = usize::from(u16::from_be_bytes(read(stream)?));
    if !(1..=limit.min(crate::agent::MAX_ARTIFACT_BYTES)).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn validate_archive_query(query: &str) -> io::Result<()> {
    if query.len() > 128 || query.trim().is_empty() || query.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Archive search query",
        ));
    }
    Ok(())
}

pub fn write_bounded_bytes(stream: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    if !(1..=crate::agent::MAX_ARTIFACT_BYTES).contains(&bytes.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_all(&(bytes.len() as u16).to_be_bytes())?;
    stream.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_wrong_or_truncated_opcode() {
        assert_eq!(
            expect(&mut &[255][..], HELLO).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            expect(&mut &[][..], HELLO).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
