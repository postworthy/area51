"""Exercise frozen indexer replay and rejection without a provider or VM."""

import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


REPLAY = Path(__file__).with_name("replay-index.py")
CHECKER = b"print('exact reviewed index')\n"
MEMBER = "./ops/review-mvp-evidence.py"


class FrozenIndexReplay(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.candidate = Path(directory.name)
        self.freeze = self.candidate / "freeze"
        self.freeze.mkdir()
        self.inventory = self.freeze / "source-inventory"
        self.archive = self.freeze / "source.tar.gz"
        self.index = self.candidate / "mvp-evidence-index.json"
        self.index.write_text("exact reviewed index\n")
        self.inventory.write_text(f"{hashlib.sha256(CHECKER).hexdigest()}  {MEMBER[2:]}\n")
        self.source = self.digest(self.inventory)

    @staticmethod
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def bundle(self, *members):
        with tarfile.open(self.archive, mode="w:gz") as archive:
            for contents in members:
                member = tarfile.TarInfo(MEMBER)
                member.size = len(contents)
                archive.addfile(member, io.BytesIO(contents))
        return self.digest(self.archive)

    def run_replay(self, transfer):
        return subprocess.run([sys.executable, "-I", REPLAY, self.candidate, self.source, transfer],
                              capture_output=True, text=True)

    def test_exact_index(self):
        result = self.run_replay(self.bundle(CHECKER))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("byte for byte", result.stdout)

    def test_archived_answer_cannot_override_replay(self):
        self.index.write_text("substituted index\n")
        result = self.run_replay(self.bundle(CHECKER))
        self.assertEqual(result.returncode, 1)
        self.assertIn("differs from the archived index", result.stderr)

    def test_rehashed_transfer_does_not_allow_changed_indexer(self):
        result = self.run_replay(self.bundle(b"# different program\n" + CHECKER))
        self.assertEqual(result.returncode, 1)
        self.assertIn("frozen indexer differs from its reviewed SHA-256", result.stderr)

    def test_duplicate_indexer_denied(self):
        result = self.run_replay(self.bundle(CHECKER, CHECKER))
        self.assertEqual(result.returncode, 1)
        self.assertIn("repeated or nonregular frozen indexer", result.stderr)

    def test_transfer_pin_is_required(self):
        self.bundle(CHECKER)
        result = self.run_replay("0" * 64)
        self.assertEqual(result.returncode, 1)
        self.assertIn("frozen source transfer differs from its reviewed SHA-256", result.stderr)


if __name__ == "__main__":
    unittest.main()
