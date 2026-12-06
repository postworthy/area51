"""Check reviewer phase binding without reading signing keys or large archives."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest


VERIFY = Path(__file__).resolve().with_name("verify.sh")
SOURCE_INVENTORY = "test source inventory"
SOURCE_ARCHIVE = "test transfer archive"
SOURCE = hashlib.sha256((SOURCE_INVENTORY + "\n").encode()).hexdigest()
TRANSFER = hashlib.sha256((SOURCE_ARCHIVE + "\n").encode()).hexdigest()
REHEARSAL = (
    "Synthetic protected Native rehearsal passed with three confirmed requests, "
    "the exact artifact and clean worker teardown. Protected qualification remains separate."
)


class PortableReviewVerification(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.batch = self.root / f"target/area51-final-{SOURCE[:8]}"
        self.write(self.root / "REVIEW-SOURCE.sha256", SOURCE)
        self.write(self.batch / "freeze/source-sha256", SOURCE)
        self.write(self.batch / "freeze/source-inventory", SOURCE_INVENTORY)
        self.write(self.batch / "freeze/source.tar.gz", SOURCE_ARCHIVE)
        self.write(self.batch / "freeze/transfer-sha256", TRANSFER)
        self.write(self.batch / "pair/source-sha256", SOURCE)
        self.write(self.batch / "pair/transfer-sha256", TRANSFER)
        self.write(self.batch / "pair/final-phase", "complete")
        self.write(self.batch / "pair/exit-status", "0")
        self.write(self.batch / "pair/host-outcomes.tsv", "\n".join([
            "host\tstage\tphase\texit",
            "linux-x86_64\twrapper\tcomplete\t0",
            "linux-x86_64\tqualification\tcomplete\t0",
            "macos-arm64\twrapper\tcomplete\t0",
            "macos-arm64\tqualification\tcomplete\t0",
        ]))
        for host in ("linux", "macos"):
            evidence = self.batch / host / "evidence"
            self.write(evidence / "source-sha256", SOURCE)
            self.write(evidence / "protected/source-sha256", SOURCE)
            self.write(evidence / "final-phase", "complete")
            self.write(evidence / "exit-status", "0")
            self.write(evidence / "protected-native.log", REHEARSAL)
        pins = self.root / "pins"
        self.write(pins / "linux-protected-release-sha256", "3" * 64)
        self.write(pins / "macos-protected-release-sha256", "4" * 64)
        self.verifier = self.root / "verifier"
        self.write(self.verifier, '#!/bin/sh\nprintf "%s %s\\n" "$1" "$2" >> invoked.log')
        self.verifier.chmod(0o700)

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n")

    def verify(self, omit=None):
        manifest = self.root / "REVIEW-BUNDLE.sha256"
        entries = [self.root / "REVIEW-SOURCE.sha256", *self.batch.rglob("*")]
        manifest.write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(self.root)}\n"
            for path in sorted(entries) if path.is_file() and path != omit
        ))
        return subprocess.run(["sh", VERIFY, self.verifier, self.root / "pins"],
                              cwd=self.root, capture_output=True, text=True)

    def test_complete_source_and_both_rehearsals_reach_archive_checks(self):
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "invoked.log").read_text().splitlines(), [
            "handoff verify-archived-pair", "package verify-protected-pair"
        ])

    def test_failed_run_does_not_reach_archive_checks(self):
        self.write(self.batch / "macos/evidence/exit-status", "101")
        self.assertIn("Unexpected or missing review record", self.verify().stderr)
        self.assertFalse((self.root / "invoked.log").exists())

    def test_absent_rehearsal_does_not_reach_archive_checks(self):
        self.write(self.batch / "linux/evidence/protected-native.log", "pending")
        self.assertIn("Missing protected Native rehearsal completion", self.verify().stderr)
        self.assertFalse((self.root / "invoked.log").exists())

    def test_unlisted_terminal_receipt_does_not_reach_archive_checks(self):
        result = self.verify(omit=self.batch / "linux/evidence/exit-status")
        self.assertIn("Missing, repeated, or mismatched review manifest member", result.stderr)
        self.assertFalse((self.root / "invoked.log").exists())

    def test_wrong_source_archive_does_not_reach_archive_checks(self):
        self.write(self.batch / "freeze/source.tar.gz", "wrong transfer")
        self.assertIn("Missing, repeated, or mismatched review manifest member", self.verify().stderr)
        self.assertFalse((self.root / "invoked.log").exists())

    def test_manifest_rehash_cannot_substitute_a_different_inventory(self):
        self.write(self.batch / "freeze/source-inventory", "a different reviewed source")
        self.assertIn("Missing, repeated, or mismatched review manifest member", self.verify().stderr)
        self.assertFalse((self.root / "invoked.log").exists())


if __name__ == "__main__":
    unittest.main()
