#!/usr/bin/env python3
"""Offline positive and negative fixtures for the read-only evidence tool."""

import copy
import importlib.util
import json
from pathlib import Path
import sqlite3
import struct
import tempfile
import time
from types import SimpleNamespace
import unittest


SPEC = importlib.util.spec_from_file_location(
    "claude_tool_evidence", Path(__file__).with_name("validate-claude-tool-evidence.py")
)
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


def review_fixture(args):
    key, input_sha, projection, receipt, limit, brief, _ = evidence.fixture(args.case)
    source = b"pub fn score() -> u16 { 1729 }"
    capsule = struct.pack(">IBIH", args.assignment, 1, 1, len(brief)) + brief.encode("ascii")
    task = b"\x01" + capsule + struct.pack(">I", len(source)) + source
    settings = json.dumps({"forceLoginMethod": "claudeai", "forceLoginOrgUUID": [args.organization],
                           "forceRemoteSettingsRefresh": True}, separators=(",", ":")).encode() + b"\n"
    directory = dict(device=2, inode=4, created_unix_seconds=5, created_unix_nanoseconds=0)
    return {
        "schema": f"area51-claude-retained-{args.case}-recipient-v1", "authority": "synthetic deployment only",
        "director_state": str(args.state), "director_identity": "11" * 16, "program": "Fixture", "cell": "Test",
        "assignment": args.assignment, "assignment_review_sha256": "22" * 32,
        "capsule_sha256": evidence.hex_sha(capsule), "expires_utc_unix_seconds": int(time.time()) + 60,
        "source": {"file": "clamp.rs", "revision": 1, "sha256": evidence.hex_sha(source)},
        "recipient": {
            "provider": "Anthropic Claude Code", "work_organization": args.organization,
            "inference_authority": "api.anthropic.com:443", "model": "organization-configured default",
            "profile_selection": "this organization only; no browser, personal account or fallback",
            "local_managed_settings_sha256": evidence.hex_sha(settings),
            "retained_profile": {"directory": directory, "disk": dict(directory, inode=5)},
            "task_free_refresh": {"authority": "platform.claude.com:443", "phase": "employer policy diagnostic before any task data",
                                  "max_connections": 1, "coding_connections_allowed": False, "tls_paths_visible_to_broker": False},
        },
        "runtime": {"host_os": "macos", "host_architecture": "aarch64", "worker_os": "linux",
                    "isolation_profile": "synthetic-managed-native-libkrun-v3", "policy": 11, "manifest_sha256": "33" * 32,
                    "claude_code_version": "2.1.332", "claude_code_sha256": evidence.CLAUDE_ARM64,
                    "claude_code_bytes": 373_170_864, "musl_loader_sha256": evidence.MUSL_ARM64, "musl_loader_bytes": 723_480},
        "request": {"exact_model_visible_prompt":
                    "AREA51 reviewed single-file Rust assignment. Return only the complete replacement source for "
                    "clamp.rs, revision 1. Use only the specified AREA51 MCP tool. No explanation or Markdown. "
                    "Work only from the instruction and file below.\n\n"
                    f"Instruction ({len(brief)} bytes):\n{brief}\n\n"
                    f"Approved file clamp.rs ({len(source)} bytes):\n{source.decode('ascii')}",
                    "task_wire_sha256": evidence.hex_sha(b"AREA51 Claude Assignment version 1\0" + task),
                    "max_turns": 2, "max_task_seconds": 100, "max_connections_per_task_phase": 4,
                    "max_bytes_per_relay": 524288, "max_steps_per_relay": 4096, "cli_budget_usd": "0.10",
                    "cli_budget_is_provider_hard_cap": False, "tools": ["mcp__area51__request_environment_tool"]},
        "publication": {"only_file": "clamp.rs", "only_revision": 1, "max_artifact_bytes": 4064,
                        "executes_generated_code": False, "requires_normal_managed_settlement": True},
        "tool_result": {"catalog_review_sha256": args.catalog, "tool_key": key, "input_revision": 1,
                        "input_sha256": input_sha, "projection": projection, "model_visible_receipt": receipt,
                        "max_projection_bytes": limit, "max_releases": 1, "in_run_director_grant_required": True,
                        "provider_wire_is_opaque": True},
    }


def ledger_fixture(case, args, review, receipt, db):
    key, input_sha, projection, _, limit, _, artifact = evidence.fixture(case)
    approval = bytes.fromhex(receipt["review_sha256"])
    catalog = bytes.fromhex(args.catalog)
    artifact_hash = bytes.fromhex(receipt["artifact_sha256"])
    assignment, execution = args.assignment, receipt["execution_id"]
    activation = bytes([26]) * 16
    db.executescript("""
        CREATE TABLE executions (id, assignment);
        CREATE TABLE director_execution_runs (execution, outcome);
        CREATE TABLE director_source_disclosures (execution, assignment, acknowledged_at);
        CREATE TABLE director_contractor_runs (execution, assignment);
        CREATE TABLE director_claude_recipient_claims (assignment, review_digest);
        CREATE TABLE director_contractor_oci_mounts (execution, catalog_review, acknowledged_at);
        CREATE TABLE completed_artifacts (execution, digest);
        CREATE TABLE artifact_objects (digest, contents);
        CREATE TABLE hangar_environment_requests (request, execution, assignment, catalog_key, requester, state, approval);
        CREATE TABLE claude_tool_approvals (assignment, director, recipient, catalog, tool, input_revision, input_sha256, projection_sha256, max_bytes, expires_at);
        CREATE TABLE claude_tool_disclosures (execution, assignment, activation, projection_bytes, reserved_at);
        CREATE TABLE inference_requests (execution);
    """)
    db.execute("INSERT INTO executions VALUES (?,?)", (execution, assignment))
    db.execute("INSERT INTO director_execution_runs VALUES (?,'completed')", (execution,))
    db.execute("INSERT INTO director_source_disclosures VALUES (?,?,51)", (execution, assignment))
    db.execute("INSERT INTO director_contractor_runs VALUES (?,?)", (execution, assignment))
    db.execute("INSERT INTO director_claude_recipient_claims VALUES (?,?)", (assignment, approval))
    db.execute("INSERT INTO director_contractor_oci_mounts VALUES (?,?,50)", (execution, catalog))
    db.execute("INSERT INTO completed_artifacts VALUES (?,?)", (execution, artifact_hash))
    db.execute("INSERT INTO artifact_objects VALUES (?,?)", (artifact_hash, artifact))
    db.execute("INSERT INTO hangar_environment_requests VALUES (?,?,?,?,'worker','applied','director')",
               (activation, execution, assignment, key))
    db.execute("INSERT INTO claude_tool_approvals VALUES (?,?,?,?,?,1,?,?,?,?)",
               (assignment, bytes.fromhex(review["director_identity"]), approval, catalog, key, bytes.fromhex(input_sha),
                evidence.sha256(projection.encode()).digest(), limit, review["expires_utc_unix_seconds"]))
    db.execute("INSERT INTO claude_tool_disclosures VALUES (?,?,?,?,52)", (execution, assignment, activation, len(projection)))


class AcceptedEvidence(unittest.TestCase):
    def test_review_is_exact_for_both_fixtures(self):
        with tempfile.TemporaryDirectory() as state:
            for case in ("checksum", "elf"):
                args = SimpleNamespace(case=case, assignment=27, state=Path(state).resolve(),
                                       organization="12345678-1234-4234-a234-123456789012", catalog="77" * 32)
                review = review_fixture(args)
                evidence.verify_review(review, args, "33" * 32, before_launch=True)
                for section, key, changed in [
                    ("recipient", "inference_authority", "other.example:443"),
                    ("recipient", "work_organization", "99999999-9999-4999-a999-999999999999"),
                    ("recipient", "local_managed_settings_sha256", "00" * 32),
                    ("recipient", "fallback", "other"),
                    ("runtime", "claude_code_sha256", "99" * 32),
                    ("runtime", "policy", 10),
                    ("publication", "executes_generated_code", True),
                    ("request", "max_turns", 3),
                    ("request", "exact_model_visible_prompt", "unreviewed source"),
                    ("tool_result", "input_revision", 2),
                    ("tool_result", "catalog_review_sha256", "78" * 32),
                    ("tool_result", "projection", "payload"),
                ]:
                    changed_review = copy.deepcopy(review)
                    changed_review[section][key] = changed
                    with self.subTest(case=case, field=key), self.assertRaises(evidence.EvidenceError):
                        evidence.verify_review(changed_review, args, "33" * 32, before_launch=True)
                review["expires_utc_unix_seconds"] = 1
                with self.assertRaises(evidence.EvidenceError):
                    evidence.verify_review(review, args, "33" * 32, before_launch=True)

    def test_completed_requires_mount_grant_projection_and_terminal_receipt(self):
        for case in ("checksum", "elf"):
            args = SimpleNamespace(case=case, assignment=23, catalog="77" * 32)
            approval = bytes.fromhex("44" * 32)
            review = {"director_identity": "11" * 16, "expires_utc_unix_seconds": 123}
            receipt = {"schema": "area51-retained-claude-assignment-receipt-v1", "assignment_id": args.assignment,
                       "execution_id": 7, "terminal_state": "completed", "review_sha256": approval.hex(),
                       "artifact_sha256": evidence.hex_sha(evidence.fixture(case)[-1])}
            with sqlite3.connect(":memory:") as db:
                ledger_fixture(case, args, review, receipt, db)
                evidence.verify_completed(db, review, approval, receipt, args)
                for changed in (
                    "UPDATE director_contractor_oci_mounts SET catalog_review=x'00'",
                    "UPDATE director_source_disclosures SET acknowledged_at=53",
                    "UPDATE hangar_environment_requests SET approval='policy'",
                    "UPDATE hangar_environment_requests SET execution=17",
                    "UPDATE claude_tool_disclosures SET projection_bytes=4096",
                    "UPDATE claude_tool_approvals SET projection_sha256=x'00'",
                    "DELETE FROM claude_tool_disclosures",
                    "INSERT INTO inference_requests VALUES (7)",
                ):
                    db.execute("SAVEPOINT changed")
                    db.execute(changed)
                    with self.subTest(case=case, sql=changed), self.assertRaises(evidence.EvidenceError):
                        evidence.verify_completed(db, review, approval, receipt, args)
                    db.execute("ROLLBACK TO changed")
                    db.execute("RELEASE changed")


if __name__ == "__main__":
    unittest.main()
