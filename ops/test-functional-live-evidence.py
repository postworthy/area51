#!/usr/bin/env python3
"""Offline hermetic tests for the functional live evidence collector."""

from argparse import Namespace
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

MODULE_PATH = Path(__file__).with_name("functional-live-evidence.py")
SPEC = importlib.util.spec_from_file_location("functional_live_evidence", MODULE_PATH)
live = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(live)


class AttachmentTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        archive = root / "archive"
        archive.write_bytes(b"test archive only")
        evidence = root / "evidence"
        evidence.mkdir()
        self.args = Namespace(source="1" * 64, archive=archive, review="2" * 64,
                              artifact="3" * 64, evidence=evidence)
        self.result = live.result_document(
            self.args.source, live.file_digest(archive), self.args.review, self.args.artifact,
            19, 27,
        )
        self.record = evidence / "mac-claude-result.json"
        self.manifest = evidence / "evidence.sha256"
        self.write_record(self.result)

    def write_record(self, result):
        raw = live.canonical_json(result)
        self.record.write_bytes(raw)
        self.manifest.write_text(f"{live.digest(raw)}  mac-claude-result.json\n", encoding="ascii")

    def test_pass(self):
        self.assertEqual(live.verify_attachment(self.args), self.result)

    def test_manifest_tamper(self):
        self.record.write_bytes(b"unmanifested content")
        with self.assertRaisesRegex(live.EvidenceError, "manifest digest differs"):
            live.verify_attachment(self.args)

    def test_semantic_tamper_even_if_rehashed(self):
        for changed in (
            {"terminal_state": "failed"},
            {"provider": "openai"},
            {"account_scope": "personal"},
            {"source_sha256": "9" * 64},
            {"review_sha256": "9" * 64},
            {"artifact_sha256": "9" * 64},
            {"exit_status": False},
            {"execution_id": True},
            {"assignment_id": 0},
            {"extra": "unapproved data"},
        ):
            with self.subTest(changed=changed):
                self.write_record({**self.result, **changed})
                with self.assertRaises(live.EvidenceError):
                    live.verify_attachment(self.args)

    def test_crossed_external_pin(self):
        for pin in ("source", "review", "artifact"):
            with self.subTest(pin=pin):
                other = Namespace(**vars(self.args))
                setattr(other, pin, "9" * 64)
                with self.assertRaises(live.EvidenceError):
                    live.verify_attachment(other)
        self.args.archive.write_bytes(b"crossed archive")
        with self.assertRaises(live.EvidenceError):
            live.verify_attachment(self.args)

    def test_deny_other_file_and_symlink(self):
        unexpected = self.args.evidence / "unreviewed"
        unexpected.write_text("synthetic canary")
        with self.assertRaisesRegex(live.EvidenceError, "exactly"):
            live.verify_attachment(self.args)
        unexpected.unlink()
        target = self.args.evidence.parent / "aliased"
        self.record.rename(target)
        self.record.symlink_to(target)
        with self.assertRaises(OSError):
            live.verify_attachment(self.args)

    def test_deny_duplicated_receipt_key(self):
        raw = self.record.read_bytes().replace(b'"exit_status": 0', b'"exit_status": 1, "exit_status": 0')
        self.assertEqual(json.loads(raw)["exit_status"], 0)
        self.record.write_bytes(raw)
        self.manifest.write_text(f"{live.digest(raw)}  mac-claude-result.json\n", encoding="ascii")
        with self.assertRaises(live.EvidenceError):
            live.verify_attachment(self.args)


class MacLaunchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.review = b'{"synthetic reviewed bytes":true}\n'
        self.review_file = root / "approved-review"
        self.review_file.write_bytes(self.review)
        state = root / "director-state"
        state.mkdir()
        self.binary = root / "area51"
        self.args = Namespace(source="1" * 64, archive_sha256="2" * 64,
                              review=live.digest(self.review), artifact="3" * 64,
                              execute_approved_work_claude=True,
                              organization="a270c934-1012-49b8-8228-ad080323ed39",
                              assignment=12, approved_review=self.review_file,
                              evidence=root / "evidence", state=state, install=root / "install")

    def mock_receipt(self, **overrides):
        result = {
            "artifact_sha256": self.args.artifact,
            "assignment_id": self.args.assignment,
            "execution_id": 52,
            "review_sha256": self.args.review,
            "schema": "area51-retained-claude-assignment-receipt-v1",
            "terminal_state": "completed",
            **overrides,
        }
        return (json.dumps(result, separators=(",", ":")) + "\n").encode("ascii")

    def launch_no_side_effects_except_fixtures(self, responses):
        with patch.object(live.platform, "system", return_value="Darwin"), \
             patch.object(live.platform, "machine", return_value="arm64"), \
             patch.object(live, "verify_mac_install", return_value=self.binary), \
             patch.object(live, "run_bounded", side_effect=responses) as called:
            try:
                return live.mac_launch(self.args)
            finally:
                self.calls = called.call_args_list

    def test_no_consent_or_wrong_platform_never_reaches_package_or_commands(self):
        self.args.execute_approved_work_claude = False
        with self.assertRaisesRegex(live.EvidenceError, "consent"):
            self.launch_no_side_effects_except_fixtures([])
        self.assertEqual(self.calls, [])
        with patch.object(live.platform, "system", return_value="Linux"), \
             patch.object(live, "verify_mac_install", side_effect=AssertionError), \
             self.assertRaisesRegex(live.EvidenceError, "Apple-silicon Mac"):
            live.mac_launch(self.args)

    def test_mismatched_preview_never_invokes_launch(self):
        with self.assertRaisesRegex(live.EvidenceError, "current scope differs"):
            self.launch_no_side_effects_except_fixtures([b"crossed exact review"])
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(self.args.evidence.exists())

    def test_one_invocation_exact_operand_binding_and_minimal_evidence(self):
        result = self.launch_no_side_effects_except_fixtures([
            self.review,
            b"Managed VMM closed its extra inherited descriptor.\n"
            b"App Sandbox denied the external Unix socket.\n"
            b"Retained Claude Assignment: killed and reaped in 2ms\n" + self.mock_receipt(),
        ])
        self.assertEqual(result["execution_id"], 52)
        self.assertEqual({path.name for path in self.args.evidence.iterdir()}, live.ATTACHMENT_FILES)
        base = [self.binary, "contractor"]
        operands = [self.args.state, str(self.args.assignment), self.args.organization]
        self.assertEqual(self.calls[0].args, (base + ["claude-assignment-preview"] + operands, self.args.state))
        self.assertEqual(self.calls[1].args, (base + ["claude-assignment-run"] + operands + [self.args.review], self.args.state))
        self.assertEqual(len(self.calls), 2)
        self.assertNotIn(self.args.organization, (self.args.evidence / "mac-claude-result.json").read_text())

    def test_wrong_terminal_payload_does_not_attach_or_retry(self):
        with self.assertRaisesRegex(live.EvidenceError, "terminal receipt differs"):
            self.launch_no_side_effects_except_fixtures([self.review, self.mock_receipt(review_sha256="4" * 64)])
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(list(self.args.evidence.iterdir()), [])

    def test_duplicate_or_unrecognized_terminal_output_never_attaches(self):
        for output in (self.mock_receipt() * 2,
                       b"unrecognized synthetic line\n" + self.mock_receipt()):
            with self.subTest(output=output):
                with self.assertRaises(live.EvidenceError):
                    live.receipt_execution(output, 12, self.args.review, self.args.artifact)


if __name__ == "__main__":
    unittest.main()
