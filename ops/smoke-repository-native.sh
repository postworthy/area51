#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 2 || $1 != /* || ! -x $1 || $2 != /* ]]; then
    printf 'Usage: %s ABSOLUTE_INSTALLED_AREA51 NEW_ABSOLUTE_EVIDENCE_DIRECTORY\n' "$0" >&2
    exit 2
fi

area51=$1
bin=(env -i PATH="$PATH" LC_ALL=C "$area51")
fixture=$(cd -- "$(dirname -- "$0")/../fixtures/three-locks" && pwd -P)
mkdir -m 0700 -- "$2"
evidence=$(cd -- "$2" && pwd -P)
phase=setup
workspace=
exec 3>&1
finish_evidence() {
    local result=$?
    if [[ -n $workspace ]] && ! rm -rf -- "$workspace"; then
        phase=cleanup
        result=1
    fi
    printf '%s\n' "$phase" > "$evidence/final-phase"
    printf '%s\n' "$result" > "$evidence/exit-status.tmp"
    if ! python3 -I - "$evidence" > "$evidence/evidence.sha256.tmp" <<'PY'
import hashlib
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
names = (
    "assignment.review", "cli-sha256", "controls.log", "exit-status",
    "final-phase", "ledger-summary.json", "replacement.review", "run.log", "sources.review",
)
for name in names:
    path = root / ("exit-status.tmp" if name == "exit-status" else name)
    if path.is_file():
        print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}")
PY
    then
        rm -f -- "$evidence/evidence.sha256.tmp"
        if [[ $result == 0 ]]; then
            printf 'manifest\n' > "$evidence/final-phase"
            printf '1\n' > "$evidence/exit-status.tmp"
            result=1
        fi
    else
        mv -- "$evidence/evidence.sha256.tmp" "$evidence/evidence.sha256"
    fi
    mv -- "$evidence/exit-status.tmp" "$evidence/exit-status"
    cat -- "$evidence/controls.log" >&3
    exit "$result"
}
exec > "$evidence/controls.log" 2>&1
trap finish_evidence EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
workspace=$(mktemp -d /tmp/a51-repository-rehearsal.XXXXXXXX)
state="$workspace/state"
checkout="$workspace/checkout"
mkdir -p -- "$checkout/src"
cp -- "$fixture/CONTRACT.md" "$checkout/"
cp -- "$fixture/src/contract.rs" "$fixture/src/rules.rs" "$checkout/src/"
python3 -I - "$area51" > "$evidence/cli-sha256" <<'PY'
import hashlib
import sys

digest = hashlib.sha256()
with open(sys.argv[1], "rb") as stream:
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
print(digest.hexdigest())
PY

cat > "$workspace/selection.json" <<'JSON'
{"program":"ThreeLocks","cell":"Rules","files":[{"path":"CONTRACT.md","name":"contract.md","revision":1},{"path":"src/contract.rs","name":"contract.rs","revision":1},{"path":"src/rules.rs","name":"rules.rs","revision":1}]}
JSON
cat > "$workspace/assignment.json" <<'JSON'
{"assignment":700,"program":"ThreeLocks","cell":"Rules","output":"src/rules.rs","output_revision":2,"brief":"Apply the checked synthetic transport change to the one approved file.","inputs":[{"path":"CONTRACT.md","name":"contract.md","revision":1},{"path":"src/contract.rs","name":"contract.rs","revision":1},{"path":"src/rules.rs","name":"rules.rs","revision":1}]}
JSON
cp -- "$checkout/src/rules.rs" "$workspace/replacement.rs"
printf '\n// Verified synthetic repository transport.\n' >> "$workspace/replacement.rs"

phase=approval
"${bin[@]}" init "$state"
"${bin[@]}" program create "$state" ThreeLocks
"${bin[@]}" cell create "$state" ThreeLocks Rules
"${bin[@]}" source checkout-preview "$state" "$checkout" "$workspace/selection.json" > "$evidence/sources.review"
"${bin[@]}" source checkout-approve "$state" "$checkout" "$workspace/selection.json" "$evidence/sources.review"
"${bin[@]}" assign repository-preview "$state" "$workspace/assignment.json" > "$evidence/assignment.review"
"${bin[@]}" assign repository-approve "$state" "$workspace/assignment.json" "$evidence/assignment.review"
phase=worker
"${bin[@]}" poc repository-native "$state" 700 "$workspace/replacement.rs" 2>&1 | tee "$evidence/run.log"
execution=$(sed -nE 's/^Repository execution ([1-9][0-9]*) published .*/\1/p' "$evidence/run.log")
[[ $execution =~ ^[1-9][0-9]*$ ]]
phase=receipts
"${bin[@]}" source checkout-patch "$state" "$checkout" "$execution" > "$evidence/replacement.review"
cmp -- "$checkout/src/rules.rs" "$fixture/src/rules.rs"

python3 -I - "$state" "$workspace/replacement.rs" "$evidence/replacement.review" "$execution" \
    > "$evidence/ledger-summary.json" <<'PY'
import hashlib
import json
import pathlib
import sqlite3
import sys

state, replacement, review = map(pathlib.Path, sys.argv[1:4])
execution = int(sys.argv[4])
replacement_bytes = replacement.read_bytes()
with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
    assert db.execute("SELECT id, assignment, outcome FROM executions JOIN director_execution_runs ON execution = id").fetchall() == [(execution, 700, "completed")]
    assert db.execute("SELECT path, revision, acknowledged_at IS NOT NULL FROM repository_source_disclosures ORDER BY path").fetchall() == [
        ("CONTRACT.md", 1, 1), ("src/contract.rs", 1, 1), ("src/rules.rs", 1, 1)
    ]
    assert db.execute("SELECT program, cell FROM artifact_cell_restrictions").fetchall() == [("ThreeLocks", "Rules")]
    assert db.execute("SELECT COUNT(*) FROM completed_artifacts").fetchone() == (1,)
    assert db.execute("SELECT COUNT(*) FROM inference_requests").fetchone() == (0,)
    scratch, = db.execute("SELECT scratch FROM director_execution_runs").fetchone()
    assert not (state / "runtime" / scratch).exists()
    assert not any(path.name == scratch for path in state.rglob(scratch))

patch = json.loads(review.read_bytes())
assert patch["path"] == "src/rules.rs" and patch["revision"] == 2
assert patch["new_contents"].encode() == replacement_bytes
assert patch["replacement_sha256"] == hashlib.sha256(replacement_bytes).hexdigest()
print(json.dumps({
    "assignment": 700,
    "completed_artifacts": 1,
    "execution": execution,
    "inference_requests": 0,
    "retained_worker_scratch": 0,
    "source_receipts": 3,
    "replacement_sha256": patch["replacement_sha256"],
}, sort_keys=True))
PY
printf 'Repository staging, artifact, and teardown receipts verified.\n'
phase=complete
