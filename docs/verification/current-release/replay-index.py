#!/usr/bin/env python3
"""Replay the exact frozen indexer after authenticating the review bundle."""

import argparse
import hashlib
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile


CHECKER = "ops/review-mvp-evidence.py"
MAX_TRANSFER = 64 * 1024 * 1024
MAX_TEXT = 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")


def read_bounded(stream, maximum):
    data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("oversized review input")
    return data


def require_pin(data, expected, name):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"{name} differs from its reviewed SHA-256")


def checker_bytes(freeze, source, transfer):
    with (freeze / "source-inventory").open("rb") as stream:
        inventory = read_bounded(stream, MAX_TEXT)
    require_pin(inventory, source, "frozen source inventory")
    pattern = re.compile(rb"([0-9a-f]{64})  " + re.escape(CHECKER.encode()))
    pins = [match[1].decode() for line in inventory.splitlines()
            if (match := pattern.fullmatch(line))]
    if len(pins) != 1:
        raise ValueError("source inventory must name one exact indexer")

    with (freeze / "source.tar.gz").open("rb") as stream:
        payload = read_bounded(stream, MAX_TRANSFER)
    require_pin(payload, transfer, "frozen source transfer")
    # Parse only the exact member. Never extract paths or trust tar metadata.
    found = None
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        for member in archive:
            if member.name not in {CHECKER, f"./{CHECKER}"}:
                continue
            if found is not None or member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}:
                raise ValueError("repeated or nonregular frozen indexer")
            if member.size > MAX_TEXT:
                raise ValueError("oversized frozen indexer")
            with archive.extractfile(member) as stream:
                found = read_bounded(stream, MAX_TEXT)
    if found is None:
        raise ValueError("missing frozen indexer")
    require_pin(found, pins[0], "frozen indexer")
    return found


def replay(candidate, source, transfer):
    checker = checker_bytes(candidate / "freeze", source, transfer)
    with (candidate / "mvp-evidence-index.json").open("rb") as stream:
        archived = read_bounded(stream, MAX_TEXT)
    with tempfile.TemporaryDirectory(prefix="a51-review-index.") as directory:
        path = Path(directory) / "indexer.py"
        path.write_bytes(checker)
        result = subprocess.run([
            sys.executable, "-I", path, source, candidate / "linux/evidence",
            candidate / "macos/evidence",
        ], check=False, capture_output=True, timeout=30, env={"PATH": "/usr/bin:/bin"})
    if result.returncode != 0:
        raise ValueError("frozen indexer did not confirm every required observation")
    if result.stdout != archived:
        raise ValueError("rebuilt evidence index differs from the archived index")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path, help="candidate directory in the authenticated bundle")
    parser.add_argument("source", help="independently reviewed source SHA-256")
    parser.add_argument("transfer", help="independently reviewed source transfer SHA-256")
    args = parser.parse_args()
    if not SHA256.fullmatch(args.source) or not SHA256.fullmatch(args.transfer):
        parser.error("source and transfer pins must be lowercase SHA-256 values")
    try:
        replay(args.candidate.resolve(strict=True), args.source, args.transfer)
    except (OSError, ValueError, tarfile.TarError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"AREA51 review replay: {error}\n")
    print("Rebuilt evidence index matches the archived index byte for byte.")


if __name__ == "__main__":
    main()
