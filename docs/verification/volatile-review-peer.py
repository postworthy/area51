#!/usr/bin/env python3
"""Verify the installed volatile snapshot commands' single-UID denials."""

import hashlib
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


def run(cli, expected_sha, fixture):
    assert hashlib.sha256(cli.read_bytes()).hexdigest() == expected_sha
    uid = os.geteuid()
    assert uid != 0
    other = 23456 if uid != 23456 else 23457
    state = fixture / "state"
    transport = fixture / "review"
    transport.mkdir()
    transport.chmod(0o750)
    path = transport / "peer"
    public = fixture / "reviewer.pub"
    private = fixture / "reviewer.key"
    recovery_key = fixture / "new-key"
    ciphertext = fixture / "new-backup"

    def invoke(*args, error=None):
        result = subprocess.run([cli, *args], capture_output=True, timeout=8)
        if error is None:
            assert result.returncode == 0, result
        else:
            assert result.returncode == 1 and result.stderr == error, result
            assert result.stdout == b"", result.stdout
            assert not recovery_key.exists() and not ciphertext.exists()
        return result.stdout

    identity = invoke("init", state)
    match = re.search(rb"Director ([0-9a-f]{32}) \| local UID (\d+) \| synthetic", identity)
    assert match and int(match[2]) == uid
    director = match[1].decode()
    invoke("program", "create", state, "Synthetic")
    invoke("package", "keygen-synthetic", private, public)
    database = state / "disclosures.sqlite3"
    before = database.read_bytes()

    def capture(capture_uid, reviewer_uid, error):
        invoke("snapshot", "capture-volatile-synthetic", state, path,
               str(capture_uid), str(reviewer_uid), public, recovery_key, ciphertext,
               error=error)

    capture(uid, uid, b"area51: volatile snapshot review requires distinct service UIDs\n")
    capture(other, uid, b"area51: volatile snapshot process is not its configured service UID\n")
    capture(uid, other, b"area51: reviewer socket directory requires canonical reviewer-owned mode 0750\n")
    print("Capture denied equal configured roles, a mismatched process UID and an incorrectly owned review directory.")

    arguments = [cli, "snapshot", "review-volatile-synthetic", path,
                 str(other), str(uid), director, public, private]
    with subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as reviewer:
        try:
            deadline = time.monotonic() + 5
            while not path.is_socket() or path.stat().st_mode & 0o777 != 0o666:
                assert reviewer.poll() is None and time.monotonic() < deadline
                time.sleep(0.025)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as candidate:
                candidate.settimeout(5)
                candidate.connect(str(path))
                # EOF is the only response before any protocol exchange.
                assert candidate.recv(256) == b""
            output, error = reviewer.communicate(timeout=5)
            assert reviewer.returncode == 1 and output == b""
            assert error == b"area51: volatile snapshot peer is not the independently configured service UID\n", error
        finally:
            if reviewer.poll() is None:
                reviewer.kill()
    assert not path.exists()
    assert not recovery_key.exists() and not ciphertext.exists()
    assert database.read_bytes() == before
    print("Reviewer rejected the connected same-UID process before any protocol bytes and removed its socket.")
    print("The synthetic ledger remained byte-identical with no recovery key or ciphertext published.")
    print(f"Verified installed CLI SHA-256 {expected_sha}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="a51-volatile-peer-") as workspace:
        run(Path(sys.argv[1]).resolve(strict=True), sys.argv[2], Path(workspace).resolve(strict=True))
