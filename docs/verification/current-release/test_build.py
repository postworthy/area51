"""Bootless tests for producing one complete, independently reviewable tar."""

import hashlib
from pathlib import Path
import tarfile
import tempfile
import unittest

from build import sha, write_bundle


class PortableReviewBundle(unittest.TestCase):
    def test_matching_bytes_and_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "smoke.log"
            log.write_bytes(b"synthetic host evidence\n")
            output = root / "review.tar"
            digest = sha(log)
            tar_digest = write_bundle(output, root, "review", b"source\n", [(Path("smoke.log"), digest)])
            self.assertEqual(sha(output), tar_digest)
            with tarfile.open(output) as archive:
                with archive.extractfile("review/smoke.log") as stream:
                    self.assertEqual(hashlib.sha256(stream.read()).hexdigest(), digest)
                with archive.extractfile("review/REVIEW-BUNDLE.sha256") as stream:
                    inventory = stream.read()
                    self.assertIn(f"{digest}  smoke.log\n".encode(), inventory)
                with archive.extractfile("review/REVIEW-START.md") as stream:
                    start = stream.read()
                    self.assertIn(b"The source selected for this bundle is `source`", start)
                    start_digest = hashlib.sha256(start).hexdigest()
                    self.assertIn(f"{start_digest}  REVIEW-START.md\n".encode(), inventory)
            self.assertFalse(list(root.glob(".area51-review-*")))

    def test_modified_member_is_never_published(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "smoke.log"
            log.write_bytes(b"reviewed")
            digest = sha(log)
            log.write_bytes(b"modified")
            output = root / "review.tar"
            with self.assertRaisesRegex(ValueError, "Evidence changed while packaging"):
                write_bundle(output, root, "review", b"source\n", [(Path("smoke.log"), digest)])
            self.assertFalse(output.exists())
            self.assertFalse(list(root.glob(".area51-review-*")))

    def test_existing_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "retained.tar"
            output.write_bytes(b"prior review")
            with self.assertRaises(FileExistsError):
                write_bundle(output, output.parent, "review", b"source\n", [])
            self.assertEqual(output.read_bytes(), b"prior review")
            self.assertFalse(list(output.parent.glob(".area51-review-*")))

    def test_symlink_instead_of_reviewed_file_is_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "actual"
            target.write_bytes(b"same bytes")
            pin = sha(target)
            (root / "alias").symlink_to(target)
            output = root / "review.tar"
            with self.assertRaises(OSError):
                write_bundle(output, root, "review", b"source\n", [(Path("alias"), pin)])
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
