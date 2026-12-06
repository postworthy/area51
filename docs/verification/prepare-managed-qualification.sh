#!/usr/bin/env bash
# Stage the fixed synthetic live-account reviews without enrolling a profile.
set -euo pipefail
umask 077

if [[ $# != 4 ]]; then
    printf 'Usage: %s ABSOLUTE_BATCH ABSOLUTE_TRUSTED_AREA51 ABSOLUTE_NEW_PREFIX ABSOLUTE_NEW_EVIDENCE\n' "$0" >&2
    exit 2
fi
batch=$1
verifier=$2
prefix=$3
out=$4
for path in "$batch" "$verifier" "$prefix" "$out"; do [[ $path = /* ]]; done
test -x "$verifier"
evidence="$batch/linux/evidence"
handoff="$evidence/handoff"
archive="$evidence/area51-synthetic-linux-x86_64.tar.gz"
package="$batch/freeze/source/ops/package-synthetic.sh"
source=$(< "$batch/freeze/source-sha256")
archive_sha=$(< "$evidence/package-sha256")
[[ $source =~ ^[a-f0-9]{64}$ && $archive_sha =~ ^[a-f0-9]{64}$ ]]
[[ $(< "$batch/linux/exit-status") == 0 && $(< "$batch/linux/final-phase") == complete ]]
[[ $(< "$evidence/exit-status") == 0 && $(< "$evidence/final-phase") == complete ]]
[[ $(< "$evidence/source-sha256") == "$source" ]]
[[ ! -e $prefix && ! -e $out ]]
mkdir -m 0700 "$out"

env -i PATH=/usr/bin:/bin "$verifier" handoff verify-archived-package \
    "$handoff" "$archive" "$handoff/publisher.pub" "$handoff/reviewer.pub"
bash "$package" install "$archive" "$prefix" "$archive_sha" "$source"
bash "$package" verify "$prefix" "$source"
binary="$prefix/area51"
expected_binary=$(awk '$1 == "file" && $2 == "./area51" {print $4}' "$handoff/PACKAGE-MANIFEST")
printf '%s  %s\n' "$expected_binary" "$binary" | sha256sum --check

state_root=$(mktemp -d /tmp/area51-managed-qualification.XXXXXXXX)
finish() {
    local result=$?
    if ((result != 0)); then rm -rf -- "$state_root"; fi
    printf '%s\n' "$result" > "$out/exit-status"
    return "$result"
}
trap finish EXIT

area51() { env -i PATH=/usr/bin:/bin "$binary" "$@"; }
area51 --help > "$out/installed-help.txt"
for runtime in native contractor; do
    state="$state_root/$runtime"
    area51 init "$state"
    if [[ $runtime == native ]]; then
        assignment=106
        program='Synthetic live-account qualification'
        area51 auth managed-inference-draft > "$out/native-draft.json"
    else
        assignment=107
        program='Synthetic live-contractor qualification'
        area51 contractor live-draft > "$out/contractor-draft.json"
    fi
    area51 program create "$state" "$program"
    area51 cell create "$state" "$program" Clamp
    area51 assign preview "$state" "$out/$runtime-draft.json" > "$out/$runtime-assignment.review"
    area51 assign approve "$state" "$out/$runtime-draft.json" "$out/$runtime-assignment.review"
    if [[ $runtime == contractor ]]; then
        area51 contractor preview "$state" "$assignment" > "$out/contractor-runtime.review"
        area51 contractor approve "$state" "$assignment" "$out/contractor-runtime.review"
    fi
    python3 -I - "$state" "$assignment" "$runtime" <<'PY'
from pathlib import Path
import sqlite3
import sys

state = Path(sys.argv[1])
assignment = int(sys.argv[2])
runtime = sys.argv[3]
with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
    assert db.execute("SELECT assignment FROM director_assignment_reviews").fetchall() == [(assignment,)]
    expected = [] if runtime == "native" else [(assignment,)]
    assert db.execute("SELECT assignment FROM director_contractor_reviews").fetchall() == expected
    for table in ("executions", "inference_approvals", "inference_bindings", "inference_requests", "director_contractor_runs"):
        assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,), table
print(f"Verified {runtime} assignment {assignment} with exact review and zero provider authority or usage.")
PY
done
test ! -e "$state_root/profiles"
printf '%s\n' "$state_root" > "$out/private-state-root"
printf '%s\n' "$archive_sha" > "$out/package-sha256"
printf '%s\n' "$source" > "$out/source-sha256"
printf '%s\n' "$expected_binary" > "$out/binary-sha256"
