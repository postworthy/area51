#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 3 || $1 != /* || ! -f $1 || ! -x $1 || -L $1 || ! $2 =~ ^[0-9a-f]{64}$ ]]; then
    printf 'Usage: %s ABSOLUTE_INSTALLED_AREA51 EXPECTED_CLI_SHA256 NEW_EVIDENCE_DIRECTORY\n' "$0" >&2
    exit 2
fi

python=$(command -v python3)
mkdir -m 0700 -- "$3"
evidence=$(cd -- "$3" && pwd -P)
workspace=$(mktemp -d /tmp/area51-functional-backup.XXXXXXXX)
workspace=$(cd -- "$workspace" && pwd -P)

finish() {
    local status=$? phase=verification
    trap - EXIT
    if [[ $status == 0 ]]; then
        phase=complete
    fi
    if rm -rf -- "$workspace" && [[ ! -e $workspace && ! -L $workspace ]]; then
        printf 'Disposable state, snapshots, ciphertext, keys and exports removed.\n' >> "$evidence/run.log"
    else
        printf 'Disposable workspace cleanup failed.\n' >> "$evidence/run.log"
        status=1
        phase=cleanup
    fi
    printf '%s\n' "$status" > "$evidence/exit-status"
    printf '%s\n' "$phase" > "$evidence/final-phase"
    if ! "$python" -I - "$evidence" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys

root = Path(sys.argv[1])
with (root / "evidence.sha256").open("w", encoding="ascii") as evidence:
    for name in ("run.log", "exit-status", "final-phase"):
        evidence.write(f"{sha256((root / name).read_bytes()).hexdigest()}  {name}\n")
PY
    then
        printf '%s\n' 1 > "$evidence/exit-status"
        printf '%s\n' verification > "$evidence/final-phase"
        rm -f -- "$evidence/evidence.sha256"
        exit 1
    fi
    exit "$status"
}

trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

env -i PATH=/usr/bin:/bin "$python" -I - "$1" "$2" "$workspace" > "$evidence/run.log" 2>&1 <<'PY'
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

cli, expected_cli, root = sys.argv[1:]
cli = Path(cli).resolve(strict=True)
root = Path(root)

def digest(data):
    return sha256(data).hexdigest()

def run(*args, stdin=None, denial=None):
    result = subprocess.run([cli, *args], input=stdin, capture_output=True, timeout=30)
    if denial is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode == 1 and denial in result.stderr, result
        assert not result.stdout, result.stdout
    return result.stdout

def private(path, kind, mode):
    metadata = path.lstat()
    assert kind(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == mode, path.name
    assert metadata.st_uid == os.geteuid(), path.name

assert digest(cli.read_bytes()) == expected_cli, "installed CLI differs from the selected digest"
manifest = cli.with_name("PACKAGE-MANIFEST").read_text().splitlines()
entries = [line.split() for line in manifest if line.startswith("file ./area51 ")]
assert len(entries) == 1 and len(entries[0]) == 4 and entries[0][3] == expected_cli
print(f"Verified installed CLI SHA-256 {expected_cli}.", flush=True)

program = "Functional Backup"
cell = "Knowledge"
shelf = {}
for name in ("ciphertext", "keys", "trust", "exports"):
    shelf[name] = root / name
    shelf[name].mkdir(mode=0o700)
reviewer = shelf["trust"] / "reviewer.pub"
other_reviewer = shelf["trust"] / "other.pub"
generations = {}

with tempfile.TemporaryDirectory(dir=root, prefix="author.") as author_path:
    author = Path(author_path)
    state = author / "state"
    signing_key = author / "reviewer.key"
    director = run("init", state).splitlines()[0].split()[1].decode()
    run("program", "create", state, program)
    run("cell", "create", state, program, cell)
    run("package", "keygen-synthetic", signing_key, reviewer)
    run("package", "keygen-synthetic", author / "other.key", other_reviewer)
    assert reviewer.read_bytes() != other_reviewer.read_bytes()
    for revision in (1, 2):
        mission = f"Synthetic functional mission generation {revision}.\n".encode()
        archive = f"Synthetic Director-only Archive generation {revision}.\n".encode()
        run("mission", "record", state, program, str(revision - 1), stdin=mission)
        draft = author / "archive.json"
        draft.write_text(json.dumps({
            "page": 912, "revision": revision, "program": program, "cell": cell,
            "director_only": True, "title": "Functional Backup", "markdown": archive.decode(),
        }))
        run("archive", "publish", state, draft)
        snapshot = author / f"snapshot-{revision}"
        receipt = author / f"receipt-{revision}"
        run("snapshot", "create", state, snapshot)
        run("snapshot", "sign-synthetic", snapshot, signing_key, receipt)
        backup = shelf["ciphertext"] / f"generation-{revision}"
        key = shelf["keys"] / f"generation-{revision}.key"
        sealed = run("snapshot", "seal-synthetic", snapshot, reviewer, receipt, key, backup)
        pin = digest(backup.read_bytes())
        assert sealed.strip().endswith(pin.encode())
        for entry in (backup, key):
            private(entry, stat.S_ISREG, 0o600)
        assert key.stat().st_size == 32
        generations[revision] = (
            backup, key, pin, mission, archive, digest((snapshot / "snapshot.json").read_bytes()),
            digest((snapshot / "snapshot.sqlite3").read_bytes()),
        )
        print(f"Verified signed ciphertext generation {revision} SHA-256 {pin}.", flush=True)

assert not author.exists()
first, second = generations[1], generations[2]
assert first[2] != second[2] and first[1].read_bytes() != second[1].read_bytes()
reviewer_pin = digest(reviewer.read_bytes())

def recover(backup, public_key, key, pin, revision, name, denial=None):
    destination = shelf["exports"] / name
    run("snapshot", "verify-sealed", backup, public_key, key, pin, "recover-knowledge",
        program, str(revision), "912", str(revision), destination, denial=denial)
    if denial is not None:
        assert not destination.exists() and not destination.is_symlink()
    return destination

for revision, (backup, key, pin, mission, archive, signed_manifest, database) in generations.items():
    destination = recover(backup, reviewer, key, pin, revision, f"verified-{revision}")
    private(destination, stat.S_ISDIR, 0o700)
    assert sorted(p.name for p in destination.iterdir()) == ["archive.md", "mission.md", "recovery.json"]
    for entry in destination.iterdir():
        private(entry, stat.S_ISREG, 0o600)
    assert (destination / "mission.md").read_bytes() == mission
    assert (destination / "archive.md").read_bytes() == archive
    record = json.loads((destination / "recovery.json").read_bytes())
    assert record["source_director"] == director and record["program"] == program
    assert record["source_manifest_sha256"] == signed_manifest and record["source_snapshot_sha256"] == database
    assert record["reviewer_sha256"] == reviewer_pin and record["director_only"] is True
    assert record["mission"] == {"revision": revision, "bytes": len(mission), "sha256": digest(mission)}
    archive_record = record["archive"]
    assert archive_record["page"] == 912 and archive_record["revision"] == revision and archive_record["cell"] == cell
    assert archive_record["director_only"] is True and archive_record["sha256"] == digest(archive)
    assert archive_record["restrictions"] == [{"program": program, "cell": cell}]
    run("admission", destination, denial=b"Director has not been initialized")
    print(f"Generation {revision} recovered exact mission and Archive with inert provenance.", flush=True)

recover(first[0], reviewer, first[1], second[2], 1, "wrong-generation", b"independently selected backup digest")
recover(second[0], reviewer, root / "missing-key", second[2], 2, "missing-key", b"recovery key is missing")
recover(second[0], reviewer, first[1], second[2], 2, "wrong-key", b"encrypted snapshot authentication failed")
recover(second[0], other_reviewer, second[1], second[2], 2, "wrong-reviewer", b"invalid synthetic snapshot reviewer signature")
assert all(digest(generation[0].read_bytes()) == generation[2] for generation in generations.values())
print("Wrong generation, missing key, wrong genuine key and wrong reviewer denied without export.", flush=True)
PY
