//! Guest-side adapter for a single reviewed OCI tool. Codex never holds
//! the broker descriptor and cannot select a command, path, or input bytes.

use std::{
    io::{self, Read, Write},
    sync::Mutex,
};

use area51::{
    contractor_tool_result::ProbeKind,
    hangar_environment::{BundledTool, Request},
    protocol::{self as p, *},
};
use serde_json::{Value, json};
#[cfg(test)]
use sha2::{Digest, Sha256};

pub(crate) fn tool_spec() -> Value {
    tool_spec_for(ProbeKind::Checksum)
}

pub(crate) fn tool_spec_for(probe: ProbeKind) -> Value {
    let description = match probe {
        ProbeKind::Checksum => {
            "Request the reviewed checksum tool for this synthetic Assignment. Only a checksum of the fixed reviewed input is returned."
        }
        ProbeKind::ElfHeader => {
            "Request static inspection of the approved ELF object header. Only the five reviewed header facts are returned."
        }
    };
    json!({"type":"function","name":CONTRACTOR_ENVIRONMENT_TOOL,
        "description":description,
        "inputSchema":{"type":"object","properties":{
            "catalog_key":{"type":"string","enum":[probe.tool().key()]},
            "reason":{"type":"string"}
        },"required":["catalog_key","reason"],"additionalProperties":false}
    })
}

pub(super) fn callback<'a>(event: &'a Value, thread: &str, turn: &str) -> io::Result<&'a Value> {
    let params = &event["params"];
    if !event["id"].is_number()
        && !event["id"]
            .as_str()
            .is_some_and(|id| !id.is_empty() && id.len() <= 128)
        || params["threadId"] != thread
        || params["turnId"] != turn
        || params["tool"] != CONTRACTOR_ENVIRONMENT_TOOL
        || params["callId"] != CONTRACTOR_ENVIRONMENT_CALL
        || !params["namespace"].is_null()
    {
        return Err(super::invalid(
            "Contractor tool callback is outside the active turn",
        ));
    }
    Ok(&params["arguments"])
}

pub(crate) fn invoke(broker: &Mutex<impl Read + Write>, arguments: &Value) -> io::Result<String> {
    invoke_case(broker, arguments, ProbeKind::Checksum)
}

pub(crate) fn invoke_case(
    broker: &Mutex<impl Read + Write>,
    arguments: &Value,
    probe: ProbeKind,
) -> io::Result<String> {
    let request = request_for(arguments, probe)?;
    let mut wire = broker
        .lock()
        .map_err(|_| super::invalid("Contractor bridge stopped"))?;
    activate_case(&mut *wire, &request, probe)
}

/// Parse the guest-visible part of the request. Execution identity, OCI
/// selection and inference recipient are always owned by the host broker.
pub(crate) fn request_for(arguments: &Value, probe: ProbeKind) -> io::Result<Request> {
    let object = arguments
        .as_object()
        .filter(|object| object.len() == 2)
        .ok_or_else(|| {
            super::invalid("Contractor tool requires only a catalog key and a reason")
        })?;
    let key = object
        .get("catalog_key")
        .and_then(Value::as_str)
        .ok_or_else(|| super::invalid("invalid Contractor tool catalog key"))?;
    let reason = object
        .get("reason")
        .and_then(Value::as_str)
        .ok_or_else(|| super::invalid("invalid Contractor tool justification"))?;
    let request = Request::new(key, reason)?;
    if request.catalog_key() != probe.tool().key() {
        return Err(super::invalid(
            "Contractor tool is outside the reviewed catalog",
        ));
    }
    Ok(request)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn activate_case(
    wire: &mut (impl Read + Write),
    request: &Request,
    probe: ProbeKind,
) -> io::Result<String> {
    use area51::repository_native::GuestTools as _;
    if request.catalog_key() != probe.tool().key() {
        return Err(super::invalid(
            "tool request did not match the admitted Contractor case",
        ));
    }
    wire.write_all(&[CONTRACTOR_ENVIRONMENT_REQUEST])?;
    p::write_bounded_bytes(
        wire,
        &serde_json::to_vec(&json!({
            "catalog_key":request.catalog_key(),"reason":request.reason(),
        }))?,
    )?;
    p::expect(wire, CONTRACTOR_ENVIRONMENT_APPLY)?;
    if probe == ProbeKind::ElfHeader {
        let projection = crate::oci_backing::inspect_contractor_elf()?;
        area51::contractor_tool_result::CodexToolResult::elf_header(
            CONTRACTOR_ENVIRONMENT_CALL,
            &projection,
            probe.limit(),
        )?;
        wire.write_all(&[CONTRACTOR_ENVIRONMENT_RESULT])?;
        p::write_bounded_bytes(wire, projection.as_bytes())?;
        p::expect(wire, CONTRACTOR_ENVIRONMENT_CONFIRMED)?;
        return Ok(projection);
    }
    let mut tools = crate::oci_backing::ReviewedTools;
    tools.enable(BundledTool::Sha256, None)?;
    let digest: [u8; 32] = tools
        .run(BundledTool::Sha256, CONTRACTOR_ENVIRONMENT_INPUT)?
        .try_into()
        .map_err(|_| super::invalid("Contractor checksum receipt had the wrong length"))?;
    wire.write_all(&[CONTRACTOR_ENVIRONMENT_RESULT])?;
    wire.write_all(&digest)?;
    p::expect(wire, CONTRACTOR_ENVIRONMENT_CONFIRMED)?;
    Ok(p::contractor_environment_receipt(&digest))
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub(crate) fn activate_case(
    _: &mut (impl Read + Write),
    _: &Request,
    _: ProbeKind,
) -> io::Result<String> {
    Err(super::invalid(
        "shared Contractor tool activation is unavailable",
    ))
}

pub(super) fn require_advertised(request: &Value, probe: ProbeKind) -> io::Result<()> {
    let tools = request["tools"]
        .as_array()
        .ok_or_else(|| super::invalid("missing Contractor tools"))?;
    let mut reviewed = tools
        .iter()
        .filter(|tool| tool["name"] == CONTRACTOR_ENVIRONMENT_TOOL);
    let exact = reviewed.next().is_some_and(|tool| {
        tool["type"] == "function" && tool["parameters"] == tool_spec_for(probe)["inputSchema"]
    });
    if !exact || reviewed.next().is_some() {
        return Err(super::invalid(
            "Codex did not advertise the exact reviewed tool",
        ));
    }
    Ok(())
}

pub(super) fn require_follow_up(request: &Value, probe: ProbeKind) -> io::Result<Value> {
    require_advertised(request, probe)?;
    probe.normalize_guest_result(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_and_continuation_are_bound_to_the_tool_and_turn() -> io::Result<()> {
        let event = json!({"id":99,"params":{"threadId":"thread","turnId":"turn","tool":CONTRACTOR_ENVIRONMENT_TOOL,
            "callId":CONTRACTOR_ENVIRONMENT_CALL,"arguments":{"catalog_key":"checksum.sha256","reason":"Check input"}}});
        assert_eq!(
            callback(&event, "thread", "turn")?["catalog_key"],
            "checksum.sha256"
        );
        assert!(callback(&event, "thread", "another").is_err());
        assert!(callback(&event, "another", "turn").is_err());
        let pipe = Mutex::new(io::Cursor::new(Vec::new()));
        assert!(
            invoke(
                &pipe,
                &json!({"catalog_key":"build.c-object","reason":"Try another tool"})
            )
            .is_err()
        );
        assert!(invoke(&pipe,&json!({"catalog_key":"checksum.sha256","reason":"Read a path","path":"/etc/passwd"})).is_err());
        assert!(pipe.into_inner().unwrap().into_inner().is_empty());
        let receipt =
            p::contractor_environment_receipt(&Sha256::digest(CONTRACTOR_ENVIRONMENT_INPUT).into());
        let mut request = json!({"tools":[{"type":"function","name":CONTRACTOR_ENVIRONMENT_TOOL,
            "parameters":tool_spec()["inputSchema"]}],"input":[{"type":"function_call_output",
            "call_id":CONTRACTOR_ENVIRONMENT_CALL,"output":receipt}]});
        require_follow_up(&request, ProbeKind::Checksum)?;
        request["input"][0]["output"] = json!("wrong");
        assert!(require_follow_up(&request, ProbeKind::Checksum).is_err());
        Ok(())
    }
}
