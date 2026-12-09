#!/usr/bin/env python3
"""Verify a synthetic retained-Claude tool review and its single release.

Read-only. Never opens the account disk, starts a guest, or sends a provider
request. `preview` is safe before approval. `completed` additionally checks
the terminal CLI receipt and Director ledger without exposing profile data.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import struct
import sys
import time


SOURCE = b"pub fn score() -> u16 { 1729 }"
CHECKSUM_INPUT = b"AREA51 reviewed synthetic Contractor input\n"
ELF_SHA256 = "69e4ca56ba3d8ca74a0532062117306363994db93df85b767ba519da6979d399"
ELF_PROJECTION = '{"class":"ELF64","endianness":"little","kind":"relocatable","machine":"AArch64","program_headers":0}'
CHECKSUM_BRIEF = "Request the AREA51 checksum tool with a short justification. Use the tool result to return a single Rust source line declaring pub const REVIEWED_SHA256: &str equal to the received lowercase hexadecimal checksum, with no Markdown. Do not guess the checksum."
ELF_BRIEF = "Request the reviewed inspect.byte-window tool with a short justification. Use only the released ELF header facts to return one Rust source line declaring pub const REVIEWED_ELF_MACHINE: &str equal to the observed machine name. Do not guess or include the input bytes."
MAX_REVIEW = 64 * 1024
CLAUDE_ARM64 = "122dd3751257a9e769d8c08b19d16e45f3e86c43a09e18d7182fc01c81143246"
MUSL_ARM64 = "652a04bcb0326733f762eca799887bbc9e070df0a0d6668238769f6dfcdc77c2"


class EvidenceError(ValueError):
    pass


def require(ok, label):
    if not ok:
        raise EvidenceError(label)


def hex_sha(data):
    return sha256(data).hexdigest()


def digest(value, size=32):
    require(isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{2*size}}}", value), "invalid digest")
    return bytes.fromhex(value)


def exact_fields(value, names):
    require(isinstance(value, dict) and value.keys() == set(names.split()), "unknown or missing review fields")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique)


def read_review(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_REVIEW + 1)
    require(0 < len(raw) <= MAX_REVIEW and raw.endswith(b"\n"), "invalid review size or framing")
    return raw, parse(raw)


def fixture(case):
    if case == "elf":
        return ("inspect.byte-window", ELF_SHA256, ELF_PROJECTION, ELF_PROJECTION, 120,
                ELF_BRIEF, b'pub const REVIEWED_ELF_MACHINE: &str = "AArch64";')
    require(case == "checksum", "unknown fixture")
    checksum = hex_sha(CHECKSUM_INPUT)
    return ("checksum.sha256", checksum, checksum,
            f"Activated checksum.sha256 in the current Hangar. SHA-256 {checksum}", 64,
            CHECKSUM_BRIEF, f'pub const REVIEWED_SHA256: &str = "{checksum}";'.encode())


def verify_review(review, args, manifest_sha, *, before_launch):
    key, input_sha, projection, receipt, limit, brief, _ = fixture(args.case)
    assignment = args.assignment
    require(0 < assignment < 2**32, "invalid Assignment number")
    require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", args.organization), "invalid organization")
    require(args.state.is_absolute() and args.state.resolve() == args.state, "noncanonical Director state")
    exact_fields(review, "schema authority director_state director_identity program cell assignment assignment_review_sha256 capsule_sha256 expires_utc_unix_seconds source recipient runtime request publication tool_result")
    require(review["schema"] == f"area51-claude-retained-{args.case}-recipient-v1"
            and review["authority"] == "synthetic deployment only"
            and review["director_state"] == str(args.state)
            and review["assignment"] == assignment, "wrong Director or Assignment scope")
    digest(review["director_identity"], 16)
    digest(review["assignment_review_sha256"])
    require(review["source"] == {"file": "clamp.rs", "revision": 1, "sha256": hex_sha(SOURCE)}, "wrong reviewed source")
    expires = review["expires_utc_unix_seconds"]
    require(type(expires) is int and expires > (time.time() if before_launch else 0), "review expired or invalid")
    recipient = review["recipient"]
    exact_fields(recipient, "provider work_organization model inference_authority profile_selection retained_profile local_managed_settings_sha256 task_free_refresh")
    managed = {"forceLoginMethod": "claudeai", "forceLoginOrgUUID": [args.organization],
               "forceRemoteSettingsRefresh": True}
    settings = (json.dumps(managed, separators=(",", ":")) + "\n").encode("ascii")
    require(recipient["provider"] == "Anthropic Claude Code"
            and recipient["work_organization"] == args.organization
            and recipient["inference_authority"] == "api.anthropic.com:443"
            and recipient["model"] == "organization-configured default"
            and recipient["profile_selection"] == "this organization only; no browser, personal account or fallback"
            and recipient["local_managed_settings_sha256"] == hex_sha(settings)
            and recipient["task_free_refresh"] == {
                "authority": "platform.claude.com:443",
                "phase": "employer policy diagnostic before any task data", "max_connections": 1,
                "coding_connections_allowed": False, "tls_paths_visible_to_broker": False,
            }, "wrong provider, work organization or restricted route")
    profile = recipient["retained_profile"]
    exact_fields(profile, "directory disk")
    for file in profile.values():
        exact_fields(file, "device inode created_unix_seconds created_unix_nanoseconds")
        require(all(type(value) is int and value >= 0 for value in file.values()), "invalid retained profile identity")
        require(file["inode"] > 0 and file["created_unix_nanoseconds"] < 1_000_000_000, "invalid retained profile descriptor")
    require((profile["directory"]["device"], profile["directory"]["inode"])
            != (profile["disk"]["device"], profile["disk"]["inode"]), "profile and volume identities overlap")
    runtime = review["runtime"]
    require(runtime == {
        "host_os": "macos", "host_architecture": "aarch64", "worker_os": "linux",
        "isolation_profile": "synthetic-managed-native-libkrun-v3", "manifest_sha256": manifest_sha,
        "policy": 11, "claude_code_version": "2.1.332", "claude_code_sha256": CLAUDE_ARM64,
        "claude_code_bytes": 373_170_864, "musl_loader_sha256": MUSL_ARM64, "musl_loader_bytes": 723_480,
    }, "wrong installed runtime or pinned payload")
    require(review["publication"] == {
        "only_file": "clamp.rs", "only_revision": 1, "max_artifact_bytes": 4064,
        "executes_generated_code": False, "requires_normal_managed_settlement": True,
    }, "unreviewed publication capability")
    prompt = ("AREA51 reviewed single-file Rust assignment. Return only the complete replacement source for "
              "clamp.rs, revision 1. Use only the specified AREA51 MCP tool. No explanation or Markdown. "
              "Work only from the instruction and file below.\n\n"
              f"Instruction ({len(brief)} bytes):\n{brief}\n\n"
              f"Approved file clamp.rs ({len(SOURCE)} bytes):\n{SOURCE.decode('ascii')}")
    brief_bytes = brief.encode("ascii")
    capsule = struct.pack(">IBIH", assignment, 1, 1, len(brief_bytes)) + brief_bytes
    task = b"\x01" + capsule + struct.pack(">I", len(SOURCE)) + SOURCE
    require(review["capsule_sha256"] == hex_sha(capsule), "wrong capsule digest")
    require(review["request"] == {
        "exact_model_visible_prompt": prompt, "task_wire_sha256": hex_sha(b"AREA51 Claude Assignment version 1\0" + task),
        "max_turns": 2, "max_task_seconds": 100, "max_connections_per_task_phase": 4,
        "max_bytes_per_relay": 524288, "max_steps_per_relay": 4096, "cli_budget_usd": "0.10",
        "cli_budget_is_provider_hard_cap": False, "tools": ["mcp__area51__request_environment_tool"],
    }, "wrong initial context or request budget")
    require(review["tool_result"] == {
        "catalog_review_sha256": args.catalog, "tool_key": key, "input_revision": 1,
        "input_sha256": input_sha, "projection": projection, "model_visible_receipt": receipt,
        "max_projection_bytes": limit, "max_releases": 1, "in_run_director_grant_required": True,
        "provider_wire_is_opaque": True,
    }, "wrong mounted image, tool or result projection")


def verify_completed(db, review, review_sha, receipt, args):
    key, input_sha, projection, _, limit, _, artifact = fixture(args.case)
    require(type(receipt.get("execution_id")) is int and receipt["execution_id"] > 0, "missing execution receipt")
    execution = receipt["execution_id"]
    artifact_hash = sha256(artifact).digest()
    require(receipt == {
        "schema": "area51-retained-claude-assignment-receipt-v1", "assignment_id": args.assignment,
        "execution_id": execution, "artifact_sha256": artifact_hash.hex(),
        "review_sha256": review_sha.hex(), "terminal_state": "completed",
    }, "wrong terminal receipt")
    projection_bytes = projection.encode("ascii")
    catalog = digest(args.catalog)
    owner = digest(review["director_identity"], 16)
    approvals = db.execute("""SELECT director, recipient, catalog, tool, input_revision,
        input_sha256, projection_sha256, max_bytes, expires_at
        FROM claude_tool_approvals WHERE assignment=?""", (args.assignment,)).fetchall()
    require(approvals == [(owner, review_sha, catalog, key, 1, digest(input_sha),
                          sha256(projection_bytes).digest(), limit, review["expires_utc_unix_seconds"])],
            "result approval differs from the complete review")
    result = db.execute("""SELECT x.assignment, x.outcome, m.catalog_review, c.review_digest,
           h.catalog_key, h.requester, h.state, h.approval, h.execution, h.assignment,
           d.projection_bytes, a.digest, obj.contents,
           m.acknowledged_at <= s.acknowledged_at, s.acknowledged_at <= d.reserved_at
        FROM claude_tool_disclosures d
        JOIN director_contractor_runs r USING(execution, assignment)
        JOIN (SELECT e.assignment, run.execution, run.outcome FROM executions e
              JOIN director_execution_runs run ON run.execution=e.id) x USING(execution, assignment)
        JOIN director_claude_recipient_claims c USING(assignment)
        JOIN director_contractor_oci_mounts m USING(execution)
        JOIN hangar_environment_requests h ON h.request=d.activation
        JOIN director_source_disclosures s ON s.execution=d.execution AND s.assignment=d.assignment
        JOIN completed_artifacts a ON a.execution=d.execution
        JOIN artifact_objects obj ON obj.digest=a.digest
        WHERE d.execution=? AND d.assignment=?""", (execution, args.assignment)).fetchall()
    require(result == [(args.assignment, "completed", catalog, review_sha, key, "worker", "applied", "director",
                        execution, args.assignment, len(projection_bytes), artifact_hash, artifact, 1, 1)],
            "missing exact mount, source acknowledgment, grant, result or artifact")
    require(db.execute("SELECT count(*) FROM hangar_environment_requests WHERE execution=?", (execution,)).fetchone() == (1,),
            "unexpected additional tool request")
    require(db.execute("SELECT count(*) FROM inference_requests WHERE execution=?", (execution,)).fetchone() == (0,),
            "unexpected AREA51-native inference for the isolated CLI")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("checksum", "elf"))
    parser.add_argument("state", type=Path)
    parser.add_argument("assignment", type=int)
    parser.add_argument("organization")
    parser.add_argument("catalog")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("review", type=Path)
    parser.add_argument("--completed-log", type=Path)
    args = parser.parse_args()
    digest(args.catalog)
    raw, review = read_review(args.review)
    verify_review(review, args, hex_sha(args.manifest.read_bytes()), before_launch=args.completed_log is None)
    if args.completed_log is not None:
        with args.completed_log.open("r", encoding="utf-8") as stream:
            lines = stream.read(MAX_REVIEW + 1)
        require(len(lines) <= MAX_REVIEW, "run log exceeds evidence ceiling")
        require("Retained Claude Assignment: killed and reaped in " in lines, "missing supervised reap")
        receipts = []
        for line in lines.splitlines():
            if line.startswith("{"):
                value = parse(line)
                if isinstance(value, dict) and value.get("schema") == "area51-retained-claude-assignment-receipt-v1":
                    receipts.append(value)
        require(len(receipts) == 1, "missing or repeated terminal receipt")
        catalog = args.state / "disclosures.sqlite3"
        require(catalog.is_file() and not catalog.is_symlink(), "invalid Director ledger file")
        with sqlite3.connect(f"{catalog.as_uri()}?mode=ro", uri=True) as db:
            verify_completed(db, review, sha256(raw).digest(), receipts[0], args)
        require(not (args.state / f"claude-profile-{args.organization}" / "recovery-required").exists(), "retained profile not clean")
        print("Verified the exact Claude review, tool release, inert artifact and cleanup. TLS usage was not observed.")
    else:
        print("Verified exact synthetic review, bounded result, and approved recipient. No dispatch.")


if __name__ == "__main__":
    try:
        main()
    except EvidenceError as error:
        print(f"Claude evidence check failed. {error}", file=sys.stderr)
        sys.exit(1)
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error) as error:
        # Do not echo potentially private fields or account paths.
        print(f"Claude evidence check failed ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
