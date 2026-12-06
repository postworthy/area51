#!/usr/bin/env python3
"""Assemble a completed AREA51 candidate and explicitly selected supplemental evidence."""

import argparse
import hashlib
import io
from pathlib import Path
import os
import re
import stat
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[3]
PIN = re.compile(r"([0-9a-f]{64})  ([a-zA-Z0-9_./-]+)")
DOCUMENTS = (
    "AUTHENTICATION.md", "BOOTSTRAP_HANDOFF.md", "DECISIONS.md", "DEPENDENCIES.md",
    "INSTALLATION.md", "OPERATOR_RUNBOOK.md", "PLATFORM_SUPPORT.md", "README.md",
    "SECURITY_INVARIANTS.md", "SECURITY_TEST_REPORT.md", "THREAT_MODEL.md",
    "GOALS/AREA51-MVP.md", "docs/man/man1/area51.1",
    "docs/verification/current-release/README.md", "docs/verification/current-release/build.py",
    "docs/verification/current-release/verify.sh",
    "docs/verification/current-release/replay-index.py",
)


def sha(path):
    with open_regular(path) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"Not a regular review file: {path}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def include(entries, path, expected=None):
    relative = path.relative_to(ROOT)
    if (path.resolve(strict=True) != path or not path.is_file()
            or not re.fullmatch(r"[a-zA-Z0-9_./-]+", relative.as_posix())
            or re.search(r"\.(key|pem|p12|sqlite3)(\.|$)", path.name)):
        raise ValueError(f"Unsupported evidence path {path}")
    if relative not in entries:
        entries[relative] = sha(path)
    if expected is not None and entries[relative] != expected:
        raise ValueError(f"Evidence digest differs for {path}")


def include_manifest(entries, path, base, seen):
    if path in seen:
        return
    seen.add(path)
    include(entries, path)
    for line in path.read_text().splitlines():
        row = PIN.fullmatch(line)
        if row is None:
            raise ValueError(f"Invalid manifest entry in {path}")
        member = base / row[2]
        include(entries, member, row[1])
        if member.suffix == ".sha256":
            include_manifest(entries, member, base, seen)


def member(folder, name, size):
    item = tarfile.TarInfo(f"{folder}/{name}")
    item.size = size
    item.mode = 0o600
    return item


class HashingRead:
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size):
        data = self.stream.read(size)
        self.digest.update(data)
        return data


def write_bundle(output, root, folder, selector, rows):
    """Publish only a complete tar of the same bytes that passed the review pins."""
    source = selector.decode("ascii").strip()
    candidate = f"target/area51-final-{source[:8]}"
    start = f"""# Review AREA51 candidate `{source[:8]}`

The source selected for this bundle is `{source}`. References to older
candidates in the background documentation are historical.

1. Independently obtain the expected outer tar digest, trusted AREA51
   verifier, and public trust pins. Follow the [portable verification
   procedure](docs/verification/current-release/README.md).
2. Read the [exact reviewer bindings]({candidate}/independent-review/review-bindings.json)
   and the [paired test index]({candidate}/mvp-evidence-index.json). Use the
   raw [Linux smoke]({candidate}/linux/evidence/smoke.log) and
   [Mac smoke]({candidate}/macos/evidence/smoke.log) to check the claims.
3. Copy the [unsigned review draft]({candidate}/independent-review/director-review-draft.md)
   to a separate review workspace and record the result in the copy.
   Do not edit any file bound by this bundle's manifest. Review of
   synthetic qualification is not authorization for protected commissioning,
   live account use, or deployment.

See the [eight acceptance criteria](GOALS/AREA51-MVP.md#acceptance) and
the [Linux manual](docs/man/man1/area51.1).
""".encode()
    display_inventory = (f"{hashlib.sha256(selector).hexdigest()}  REVIEW-SOURCE.sha256\n"
                         f"{hashlib.sha256(start).hexdigest()}  REVIEW-START.md\n"
                         + "".join(f"{digest}  {path.as_posix()}\n" for path, digest in rows)).encode()
    # The staging file stays beside the destination so that publication is
    # atomic and cannot affect a previous review file, even during a race.
    with tempfile.NamedTemporaryFile(mode="w+b", prefix=".area51-review-", dir=output.parent) as staging:
        with tarfile.open(fileobj=staging, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, data in (("REVIEW-SOURCE.sha256", selector), ("REVIEW-START.md", start),
                               ("REVIEW-BUNDLE.sha256", display_inventory)):
                archive.addfile(member(folder, name, len(data)), io.BytesIO(data))
            for path, expected in rows:
                with open_regular(root / path) as stream:
                    reader = HashingRead(stream)
                    item = member(folder, path.as_posix(), os.fstat(stream.fileno()).st_size)
                    archive.addfile(item, reader)
                    if stream.read(1) or reader.digest.hexdigest() != expected:
                        raise ValueError(f"Evidence changed while packaging: {path}")
        staging.flush()
        os.fsync(staging.fileno())
        staging.seek(0)
        digest = hashlib.file_digest(staging, "sha256").hexdigest()
        os.link(staging.name, output, follow_symlinks=False)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="reviewed 64-character source digest")
    parser.add_argument("output", type=Path, help="new tar file")
    parser.add_argument("--supplement", type=Path, action="append", default=[],
                        help="a supplemental manifest with paths relative to the checkout root")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.source):
        parser.error("source must be a lowercase SHA-256 digest")
    short = args.source[:8]
    folder = f"area51-{short}-review"
    candidate = ROOT / f"target/area51-final-{short}"
    source_path = candidate / "freeze/source-sha256"
    if source_path.read_text().strip() != args.source:
        raise ValueError("Frozen source differs from the requested digest")
    inventory = {}
    seen = set()
    include_manifest(inventory, candidate / "independent-review/review-evidence.sha256", candidate, seen)
    for supplement in args.supplement:
        include_manifest(inventory, ROOT / supplement, ROOT, seen)
    include(inventory, candidate / "freeze/source.tar.gz",
            (candidate / "freeze/transfer-sha256").read_text().strip())
    for path in DOCUMENTS:
        include(inventory, ROOT / path)

    selector = f"{args.source}\n".encode()
    rows = sorted(inventory.items())
    digest = write_bundle(args.output, ROOT, folder, selector, rows)
    print(f"{len(rows) + 2} inventoried files | SHA-256 {digest}")


if __name__ == "__main__":
    main()
