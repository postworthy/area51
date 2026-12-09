#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 7 && ( $# != 8 || ${8:-} != --director ) ]]; then
    printf '%s\n' 'Usage: smoke-claude-oci.sh INSTALLED_AREA51 LAYOUT IMAGE_TOOLS UNPACKER_SHA256_OR_DASH GUEST_CLAUDE MUSL_LOADER NEW_OUTPUT [--director]' >&2
    exit 64
fi
a=$1 layout=$2 tools=$3 tools_sha=$4 binary=$5 loader=$6 out=$7
mkdir -m 700 "$out"
mkdir -m 700 "$out/home"
export HOME="$out/home"
export CLAUDE_CONFIG_DIR="$out/home/claude"
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN OPENAI_API_KEY CODEX_API_KEY
state="$out/state"
printf '%s\n' "$state" >"$out/state.path"
manifest=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])' "$layout/index.json")
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) platform=linux/amd64 ;;
    Darwin:arm64) platform=linux/arm64 ;;
    *) printf '%s\n' "Unsupported Claude OCI smoke platform" >&2; exit 64 ;;
esac
deny() {
    local log=$1 pattern=$2
    shift 2
    if "$@" >"$out/$log" 2>&1; then
        printf 'Unexpected synthetic admission, see %s/%s\n' "$out" "$log" >&2
        return 1
    fi
    grep -Ei -- "$pattern" "$out/$log"
    if grep -q 'broker ready' "$out/$log"; then
        printf 'Denied invocation booted a guest, see %s/%s\n' "$out" "$log" >&2
        return 1
    fi
}

"$a" contractor import claude "$binary" "$loader"
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Build
"$a" cell create "$state" Synthetic Sibling
"$a" image source-policy "$state" offline-only
"$a" image offline-allowlist "$state" --set "$manifest"
"$a" image import-layout "$state" "$layout" "$manifest" "$platform" >"$out/import.json"
if [[ "$platform" == linux/amd64 ]]; then
    "$a" image materialize "$state" "$manifest" "$platform" "$tools" "sha256:$tools_sha" >"$out/materialize.json"
else
    "$a" image materialize-apple "$state" Synthetic Build "$manifest" "$tools" >"$out/materialize.log" 2>&1
fi
expires=$(( $(date +%s) + 1800 ))
for cell in Build Sibling; do
    "$a" image catalog-preview "$state" Synthetic "$cell" "$manifest" "$platform" "$expires" >"$out/$cell.review"
    "$a" image catalog-approve "$state" Synthetic "$cell" "$manifest" "$platform" "$expires" "$out/$cell.review"
done
fingerprint() {
    python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}
base=$(fingerprint "$out/Build.review")
sibling=$(fingerprint "$out/Sibling.review")
for assignment in 4301 4302; do
    "$a" contractor live-draft | python3 -I -c '
import json,sys
draft=json.load(sys.stdin)
draft.update(assignment=int(sys.argv[1]), program="Synthetic", cell="Build",
             brief="Synthetic AREA51 exercise. Request the reviewed checksum tool before proposing a one-line Rust replacement.")
if int(sys.argv[1]) == 4302:
    draft.update(brief="Unreviewed Claude OCI brief")
json.dump(draft, sys.stdout)
' "$assignment" >"$out/$assignment.json"
    "$a" assign preview "$state" "$out/$assignment.json" >"$out/$assignment.assignment-review"
    "$a" assign approve "$state" "$out/$assignment.json" "$out/$assignment.assignment-review"
done
deny unapproved.log 'current exact OCI review' "$a" contractor claude-oci-run "$state" 4301 "$base"
deny crossed.log 'OCI (catalog )?approval' "$a" contractor claude-oci-preview "$state" 4301 "$sibling"
deny different-brief.log 'fixed synthetic rehearsal capsule' "$a" contractor claude-oci-preview "$state" 4302 "$base"
"$a" contractor claude-oci-preview "$state" 4301 "$base" >"$out/claude.review"
grep -F "Catalog review SHA-256 $base" "$out/claude.review"
grep -F "Image manifest $manifest" "$out/claude.review"
cp "$out/claude.review" "$out/changed-review"
printf '\nchanged\n' >>"$out/changed-review"
deny changed.log 'differs from the exact current review' "$a" contractor claude-oci-approve "$state" 4301 "$base" "$out/changed-review"
if [[ ${8:-} == --director ]]; then
    python3 -I "$(dirname -- "$0")/smoke-director-shared-hangar.py" "$a" "$out" "$out/director" --claude-oci
else
    "$a" contractor claude-oci-approve "$state" 4301 "$base" "$out/claude.review"
    "$a" contractor claude-oci-run "$state" 4301 "$base" >"$out/oci.log" 2>&1
    grep -F "Mounted reviewed read-only OCI backing $manifest" "$out/oci.log"
    grep -F 'requested and used the reviewed checksum in the same Claude turn' "$out/oci.log"
    grep -F 'published the verified synthetic artifact' "$out/oci.log"
fi
"$a" image catalog-revoke "$state" "$base"
deny revoked.log 'OCI (catalog )?approval' "$a" contractor claude-oci-run "$state" 4301 "$base"
python3 -I - "$state" "$base" <<'PY'
import pathlib, sqlite3, sys
state=pathlib.Path(sys.argv[1])
with sqlite3.connect((state/"disclosures.sqlite3").as_uri()+"?mode=ro", uri=True) as db:
    assert db.execute("SELECT assignment FROM executions").fetchall()==[(4301,)]
    assert db.execute("""
        SELECT e.assignment,m.catalog_review,r.outcome,m.acknowledged_at <= d.recorded_at
        FROM director_contractor_oci_mounts m JOIN executions e ON m.execution=e.id
        JOIN director_execution_runs r USING(execution) JOIN disclosures d USING(execution)
        WHERE d.event='acknowledged'
        """).fetchall()==[(4301,bytes.fromhex(sys.argv[2]),"completed",1)]
    assert db.execute("SELECT count(*) FROM completed_artifacts").fetchone()==(1,)
    assert db.execute("SELECT count(*) FROM inference_requests").fetchone()==(0,)
    assert db.execute("""
       SELECT e.assignment,h.catalog_key,h.requester,h.state,h.approval
       FROM hangar_environment_requests h JOIN executions e ON h.execution=e.id
       """).fetchall()==[(4301,"checksum.sha256","worker","applied","policy")]
    assert db.execute("PRAGMA foreign_key_check").fetchall()==[]
assert not list(state.rglob("*.sock"))
print("Verified exact mount receipt, one worker tool activation, no external inference and no retained broker socket.")
PY
