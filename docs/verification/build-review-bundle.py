#!/usr/bin/env python3
"""Assemble the frozen 73546aad evidence, with portable paths and no live state."""

import hashlib
import io
from pathlib import Path
import re
import sys
import tarfile


ROOT = Path(__file__).resolve().parents[2]
CANDIDATE = ROOT / "target/area51-final-73546aad"
SOURCE = "73546aaddbf31bf262f07c229525ba2a0e6ea899b901654d6d72b467110d7761"
NAME = "area51-73546aad-review"
PIN = re.compile(r"^([0-9a-f]{64})  ([a-zA-Z0-9_./-]+)$")
SUPPLEMENTS = (
    "supplemental-evidence.sha256", "checkout-ingress/evidence.sha256",
    "browser-source-scope/evidence.sha256", "volatile-backup/evidence.sha256",
    "portable-backup/evidence.sha256",
)
DOCUMENTS = (
    "BOOTSTRAP_HANDOFF.md", "DEPENDENCIES.md", "OPERATOR_RUNBOOK.md", "PLATFORM_SUPPORT.md",
    "SECURITY_INVARIANTS.md", "SECURITY_TEST_REPORT.md", "THREAT_MODEL.md",
    "GOALS/AREA51-MVP.md", "docs/man/man1/area51.1",
    "docs/verification/REVIEW_BUNDLE.md",
    "docs/verification/build-review-bundle.py", "docs/verification/verify-review-bundle.sh",
)


def sha(path):
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest()


def add_file(entries, path, expected=None):
    relative = path.relative_to(ROOT)
    assert path.resolve(strict=True) == path and path.is_file(), path
    assert not any(part in ("..", ".") for part in relative.parts), path
    assert not re.search(r"\.(key|pem|p12|sqlite3)(\.|$)", path.name), path
    if relative not in entries:
        entries[relative] = sha(path)
    assert expected is None or entries[relative] == expected, path


def bind_manifest(entries, path, base, seen):
    if path in seen:
        return
    seen.add(path)
    if path.name == "reference-pins.sha256":
        base = path.parent
    add_file(entries, path)
    for line in path.read_text().splitlines():
        row = PIN.fullmatch(line)
        assert row, (path, line)
        member = base / row[2]
        add_file(entries, member, row[1])
        if member.suffix == ".sha256":
            bind_manifest(entries, member, base, seen)


def info(name, size):
    member = tarfile.TarInfo(f"{NAME}/{name}")
    member.size = size
    member.mode = 0o600
    return member


def main(destination):
    assert (CANDIDATE / "freeze/source-sha256").read_text().strip() == SOURCE
    entries = {}
    seen = set()
    bind_manifest(entries, CANDIDATE / "independent-review/review-evidence.sha256", CANDIDATE, seen)
    for file in SUPPLEMENTS:
        bind_manifest(entries, CANDIDATE / file, ROOT, seen)
    add_file(entries, CANDIDATE / "freeze/source.tar.gz",
             (CANDIDATE / "freeze/transfer-sha256").read_text().strip())
    for path in DOCUMENTS:
        add_file(entries, ROOT / path)
    rows = sorted(entries.items())
    inventory = "".join(f"{digest}  {path.as_posix()}\n" for path, digest in rows).encode()
    with tarfile.open(destination, "x", format=tarfile.PAX_FORMAT) as archive:
        archive.addfile(info("REVIEW-BUNDLE.sha256", len(inventory)), io.BytesIO(inventory))
        for path, _ in rows:
            with (ROOT / path).open("rb") as stream:
                archive.addfile(info(path, (ROOT / path).stat().st_size), stream)
    print(f"{len(rows)} evidence files | SHA-256 {sha(destination)}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
