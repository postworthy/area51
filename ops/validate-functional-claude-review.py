#!/usr/bin/env python3
"""Match an installed Director preview to the one authorized Functional MVP fixture."""

import hashlib
import json
import re
import struct
import sys
from pathlib import Path


def require(condition, description):
    if not condition:
        raise ValueError(description)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate review field")
        result[key] = value
    return result


def keys(value, required):
    require(isinstance(value, dict) and value.keys() == set(required.split()), "unknown or missing review fields")


def ishash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate(review_dir, state, assignment, org, manifest):
    require(0 < assignment <= 999999999, "invalid synthetic Assignment number")
    require(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", org), "invalid approved organization")
    require(state.is_absolute() and state.resolve() == state, "noncanonical retained Director state")
    fixture = Path(__file__).resolve().parent.parent / "fixtures" / "functional-claude"
    source = (fixture / "clamp-input.rs").read_bytes()
    brief = (fixture / "brief.txt").read_bytes()
    require(sha(source) == "d52e012f5a55a4fd535b54854744a1775c11b9419cf77ef34d36eea6e190fad2", "changed exact synthetic source")
    require(sha(brief) == "11f38359ddc405d67b0d9b588924720b7e19a1d0a0fd824b0a253f1b421b7cd7", "changed exact synthetic brief")

    with (review_dir / "claude.review").open("rb") as stream:
        raw = stream.read(65537)
    require(0 < len(raw) <= 65536 and raw.endswith(b"\n"), "invalid retained review size or encoding")
    review = json.loads(raw, object_pairs_hook=unique)
    keys(review, "schema authority director_state director_identity program cell assignment assignment_review_sha256 capsule_sha256 expires_utc_unix_seconds source recipient runtime request publication")
    require(
        review["schema"] == "area51-claude-retained-assignment-recipient-v1"
        and review["authority"] == "synthetic deployment only"
        and review["director_state"] == str(state)
        and re.fullmatch(r"[0-9a-f]{32}", review["director_identity"])
        and review["program"] == f"Functional MVP Claude {assignment}"
        and review["cell"] == "Isolated clamp"
        and type(review["assignment"]) is int
        and review["assignment"] == assignment
        and review["expires_utc_unix_seconds"] is None,
        "unexpected Director, Assignment or policy scope",
    )
    capsule = struct.pack(">IBIH", assignment, 1, 1, len(brief)) + brief
    wire = b"\x01" + capsule + struct.pack(">I", len(source)) + source
    require(review["capsule_sha256"] == sha(capsule), "wrong exact capsule")
    require(review["assignment_review_sha256"] == sha((review_dir / "assignment.review").read_bytes()), "wrong ordinary Assignment review")
    require(review["source"] == {"file": "clamp.rs", "revision": 1, "sha256": sha(source)}, "unexpected source")

    recipient = review["recipient"]
    keys(recipient, "provider work_organization model inference_authority profile_selection retained_profile local_managed_settings_sha256")
    require(
        recipient["provider"] == "Anthropic Claude Code"
        and recipient["work_organization"] == org
        and recipient["model"] == "organization-configured default"
        and recipient["inference_authority"] == "api.anthropic.com:443"
        and recipient["profile_selection"] == "this organization only; no browser, personal account or fallback"
        and ishash(recipient["local_managed_settings_sha256"]),
        "unexpected recipient or fallback",
    )
    keys(recipient["retained_profile"], "directory disk")
    for identity in recipient["retained_profile"].values():
        keys(identity, "device inode created_unix_seconds created_unix_nanoseconds")
        require(all(type(value) is int and value >= 0 for value in identity.values()), "invalid retained profile identity")

    runtime = review["runtime"]
    keys(runtime, "host_os host_architecture worker_os isolation_profile manifest_sha256 policy claude_code_version claude_code_sha256 claude_code_bytes musl_loader_sha256 musl_loader_bytes")
    require(
        runtime["host_os"] == "macos" and runtime["host_architecture"] == "aarch64"
        and runtime["worker_os"] == "linux" and runtime["manifest_sha256"] == sha(manifest.read_bytes())
        and runtime["claude_code_version"] == "2.1.332"
        and ishash(runtime["claude_code_sha256"]) and ishash(runtime["musl_loader_sha256"]),
        "unexpected retained runtime",
    )

    prompt = (
        "AREA51 reviewed single-file Rust assignment. Return only the complete replacement source for "
        "clamp.rs, revision 1. No explanation, Markdown, or tool use. Work only from the instruction and file below.\n\n"
        f"Instruction ({len(brief)} bytes):\n{brief.decode('ascii')}\n\n"
        f"Approved file clamp.rs ({len(source)} bytes):\n{source.decode('ascii')}"
    )
    require(review["request"] == {
        "exact_model_visible_prompt": prompt,
        "task_wire_sha256": sha(b"AREA51 Claude Assignment version 1\0" + wire),
        "max_turns": 1,
        "max_task_seconds": 40,
        "max_connections_per_task_phase": 4,
        "max_bytes_per_relay": 524288,
        "max_steps_per_relay": 4096,
        "cli_budget_usd": "0.10",
        "cli_budget_is_provider_hard_cap": False,
        "tools": [],
    }, "unexpected disclosure, tool permission, or budget")
    require(review["publication"] == {
        "only_file": "clamp.rs",
        "only_revision": 1,
        "max_artifact_bytes": 4064,
        "executes_generated_code": False,
        "requires_normal_managed_settlement": True,
    }, "unexpected artifact or execution authority")
    return sha(raw)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 6, "usage: validate-functional-claude-review.py REVIEW_DIR STATE ASSIGNMENT ORG INSTALL_MANIFEST")
        print(validate(Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4], Path(sys.argv[5])))
    except (ValueError, TypeError, KeyError, OSError) as error:
        print(f"Functional Claude reviewed fixture rejected ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
