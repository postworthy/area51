#!/usr/bin/env bash
# Stages the exact public synthetic fixture. This does not authorize provider use.
set -euo pipefail
umask 077
export LC_ALL=C
fail() { printf 'prepare-functional-claude: %s\n' "$*" >&2; exit 1; }
[[ $# == 5 ]] || fail 'usage: prepare-functional-claude.sh ABSOLUTE_AREA51 STATE ASSIGNMENT ORG_UUID NEW_REVIEW_DIRECTORY'
binary=$1
state=$2
assignment=$3
org=$4
out=$5
[[ $binary == /* && $state == /* && $out == /* && -f $binary && -x $binary ]] || fail 'absolute installation, state and review paths are required'
[[ $assignment =~ ^[1-9][0-9]{0,8}$ ]] || fail 'Assignment must have a positive numeric ID'
[[ $org =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || fail 'organization must be a canonical lowercase UUID'
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
fixture=$repo/fixtures/functional-claude
mkdir -m 0700 -- "$out"
program="Functional MVP Claude $assignment"
cell="Isolated clamp"
python3 - "$fixture" "$out" "$assignment" "$program" "$cell" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

fixture, out = map(Path, sys.argv[1:3])
assignment, program, cell = sys.argv[3:]
files = {
    "brief.txt": "11f38359ddc405d67b0d9b588924720b7e19a1d0a0fd824b0a253f1b421b7cd7",
    "clamp-input.rs": "d52e012f5a55a4fd535b54854744a1775c11b9419cf77ef34d36eea6e190fad2",
    "clamp-expected.rs": "63da76ed55ec7a126ea123fd66eb7b5d774672d5366f82bc8d19af4e2af6dd99",
}
captured = {}
for name, expected in files.items():
    raw = (fixture / name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise SystemExit("reviewed public synthetic fixture differs")
    captured[name] = raw.decode("ascii")
common = dict(program=program, cell=cell, file="clamp.rs", revision=1)
(out / "source.json").write_text(json.dumps(
    dict(common, contents=captured["clamp-input.rs"]), sort_keys=True
) + "\n")
(out / "assignment.json").write_text(json.dumps(dict(
    common, assignment=int(assignment), brief=captured["brief.txt"],
    source_input=dict(file="clamp.rs", revision=1),
), sort_keys=True) + "\n")
(out / "expected-artifact-sha256").write_text(files["clamp-expected.rs"] + "\n")
PY
"$binary" program create "$state" "$program" >"$out/prepare.log"
"$binary" cell create "$state" "$program" "$cell" >>"$out/prepare.log"
"$binary" source publish "$state" "$out/source.json" >>"$out/prepare.log"
"$binary" assign preview "$state" "$out/assignment.json" >"$out/assignment.review"
"$binary" assign approve "$state" "$out/assignment.json" "$out/assignment.review" >>"$out/prepare.log"
"$binary" contractor claude-assignment-preview "$state" "$assignment" "$org" >"$out/claude.review"
printf '%s\n' "$out/claude.review"
