#!/usr/bin/env python3
"""Create or consume a synthetic two-generation backup on a signed installation."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def knowledge(host, revision):
    return (f"Synthetic {host} mission revision {revision}.\n".encode(),
            f"Synthetic {host} Director-only Archive revision {revision}.\n".encode())


def command(cli, *args, stdin=None, denial=None):
    result = subprocess.run([cli, *args], input=stdin, capture_output=True, timeout=12)
    if denial is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode == 1 and denial in result.stderr, result
        assert result.stdout == b"", result.stdout
    return result.stdout


def prepare(cli, transfer, host):
    for name in ("ciphertext", "recovery-keys", "reviewer"):
        (transfer / name).mkdir(mode=0o700)
    public = transfer / "reviewer" / "reviewer.pub"
    with tempfile.TemporaryDirectory(prefix="a51-snapshot-producer-") as workspace:
        workspace = Path(workspace).resolve(strict=True)
        state = workspace / "state"
        private = workspace / "reviewer.key"
        command(cli, "init", state)
        command(cli, "program", "create", state, "Portable")
        command(cli, "cell", "create", state, "Portable", "Knowledge")
        command(cli, "package", "keygen-synthetic", private, public)
        for revision in (1, 2):
            mission, archive = knowledge(host, revision)
            command(cli, "mission", "record", state, "Portable", str(revision - 1), stdin=mission)
            draft = workspace / "archive.json"
            draft.write_text(json.dumps({
                "page": 912, "revision": revision, "program": "Portable", "cell": "Knowledge",
                "director_only": True, "title": "Portable Knowledge", "markdown": archive.decode(),
            }))
            command(cli, "archive", "publish", state, draft)
            snapshot = workspace / f"snapshot-{revision}"
            receipt = workspace / f"receipt-{revision}"
            command(cli, "snapshot", "create", state, snapshot)
            command(cli, "snapshot", "sign-synthetic", snapshot, private, receipt)
            encrypted = transfer / "ciphertext" / f"generation-{revision}"
            key = transfer / "recovery-keys" / f"generation-{revision}.key"
            output = command(cli, "snapshot", "seal-synthetic", snapshot, public, receipt, key, encrypted)
            sha = digest(encrypted.read_bytes())
            assert output.strip().endswith(sha.encode()), output
            print(f"Ciphertext generation {revision} SHA-256 {sha}")
        assert (transfer / "recovery-keys" / "generation-1.key").read_bytes() != key.read_bytes()
    print(f"Reviewer public key SHA-256 {digest(public.read_bytes())}")
    print("Producer removed plaintext snapshots, detached receipts, live state and the reviewer signing key.")


def recover(cli, transfer, host, older_sha, selected_sha, public_sha, alternate_public):
    old = transfer / "ciphertext" / "generation-1"
    selected = transfer / "ciphertext" / "generation-2"
    old_key = transfer / "recovery-keys" / "generation-1.key"
    key = transfer / "recovery-keys" / "generation-2.key"
    public = transfer / "reviewer" / "reviewer.pub"
    assert digest(public.read_bytes()) == public_sha
    assert digest(old.read_bytes()) == older_sha and digest(selected.read_bytes()) == selected_sha
    assert older_sha != selected_sha and alternate_public.read_bytes() != public.read_bytes()
    for file in (old, selected, old_key, key):
        assert stat.S_IMODE(file.stat().st_mode) == 0o600 and file.stat().st_uid == os.geteuid()
    assert old_key.stat().st_size == key.stat().st_size == 32

    with tempfile.TemporaryDirectory(prefix="a51-snapshot-recovery-") as workspace:
        workspace = Path(workspace).resolve(strict=True)

        def verify(backup, reviewer, recovery_key, sha, revision, output, denial=None):
            command(cli, "snapshot", "verify-sealed", backup, reviewer, recovery_key, sha,
                    "recover-knowledge", "Portable", str(revision), "912", str(revision), output,
                    denial=denial)
            if denial is not None:
                assert not output.exists()
                return
            mission, archive = knowledge(host, revision)
            assert stat.S_IMODE(output.stat().st_mode) == 0o700
            assert sorted(item.name for item in output.iterdir()) == ["archive.md", "mission.md", "recovery.json"]
            for item in output.iterdir():
                assert stat.S_IMODE(item.stat().st_mode) == 0o600
            assert (output / "mission.md").read_bytes() == mission
            assert (output / "archive.md").read_bytes() == archive
            descriptor = json.loads((output / "recovery.json").read_bytes())
            assert descriptor["program"] == "Portable" and descriptor["director_only"]
            assert descriptor["reviewer_sha256"] == public_sha
            assert descriptor["mission"] == {"revision": revision, "bytes": len(mission), "sha256": digest(mission)}
            assert descriptor["archive"]["revision"] == revision and descriptor["archive"]["cell"] == "Knowledge"
            assert descriptor["archive"]["director_only"] and descriptor["archive"]["sha256"] == digest(archive)
            command(cli, "admission", output, denial=b"Director has not been initialized")
            print(f"Recovered {host} generation {revision} with exact mission and Archive bytes and inert provenance.")

        verify(old, public, old_key, older_sha, 1, workspace / "authentic-older")
        verify(old, public, old_key, selected_sha, 1, workspace / "substituted", b"independently selected backup digest")
        verify(selected, public, workspace / "missing-key", selected_sha, 2, workspace / "missing", b"recovery key is missing")
        verify(selected, alternate_public, key, selected_sha, 2, workspace / "wrong-reviewer", b"invalid synthetic snapshot reviewer signature")
        verify(selected, public, key, selected_sha, 2, workspace / "exact-successor")
        print("A valid older backup, a missing key and a different reviewer all left the selected recovery destination absent.")


if __name__ == "__main__":
    mode, binary, executable_sha, transfer, platform, *pins = sys.argv[1:]
    os.umask(0o077)
    cli = Path(binary).resolve(strict=True)
    assert re.fullmatch(r"[0-9a-f]{64}", executable_sha) and digest(cli.read_bytes()) == executable_sha
    assert platform in {"linux", "macos"}
    transfer = Path(transfer).resolve(strict=True)
    if mode == "prepare":
        assert not pins
        prepare(cli, transfer, platform)
    else:
        assert mode == "recover" and len(pins) == 4
        assert all(re.fullmatch(r"[0-9a-f]{64}", pin) for pin in pins[:3])
        recover(cli, transfer, platform, *pins[:3], Path(pins[3]))
    print(f"Verified installed CLI SHA-256 {executable_sha}")
