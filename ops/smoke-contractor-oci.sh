#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 5 && $# != 6 ]]; then
    printf '%s\n' 'Usage: smoke-contractor-oci.sh INSTALLED_AREA51 LAYOUT UNPACKER_OR_TOOLS_EXT4 SHA256_OR_DASH NEW_OUTPUT [PINNED_GUEST_CODEX]' >&2
    exit 64
fi
a=$1 layout=$2 unpacker=$3 out=$5
mkdir -m 700 -- "$out"
out=$(cd -- "$out" && pwd -P)
mkdir -m 700 -- "$out/home"
export HOME="$out/home"
export CODEX_HOME="$HOME/.codex"
unset OPENAI_API_KEY CODEX_API_KEY ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
state="$out/state"
manifest=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])' "$layout/index.json")
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) platform=linux/amd64 ;;
    Darwin:arm64) platform=linux/arm64 ;;
    *) printf '%s\n' 'Unsupported Codex OCI smoke platform' >&2; exit 64 ;;
esac
if [[ $# == 6 ]]; then "$a" contractor import codex "$6"; fi
fingerprint() {
    python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
}

deny() {
    local log=$1 reason=$2
    shift 2
    if "$@" >"$out/$log" 2>&1; then
        printf 'Unexpected synthetic admission, see %s/%s\n' "$out" "$log" >&2
        return 1
    fi
    grep -Ei -- "$reason" "$out/$log"
    if grep -q 'broker ready' "$out/$log"; then
        printf 'Denied invocation booted a guest, see %s/%s\n' "$out" "$log" >&2
        return 1
    fi
}

"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Build
"$a" cell create "$state" Synthetic Sibling
"$a" image source-policy "$state" offline-only
"$a" image offline-allowlist "$state" --set "$manifest"
"$a" image import-layout "$state" "$layout" "$manifest" "$platform" >"$out/import.json"
if [[ "$platform" == linux/amd64 ]]; then
    "$a" image materialize "$state" "$manifest" "$platform" "$unpacker" "sha256:$4" >"$out/materialization.json"
else
    "$a" image materialize-apple "$state" Synthetic Build "$manifest" "$unpacker" >"$out/materialization.log" 2>&1
fi
expires=$(( $(date +%s) + 1800 ))
for cell in Build Sibling; do
    "$a" image catalog-preview "$state" Synthetic "$cell" "$manifest" "$platform" "$expires" >"$out/$cell.review"
    "$a" image catalog-approve "$state" Synthetic "$cell" "$manifest" "$platform" "$expires" "$out/$cell.review"
done
base=$(fingerprint "$out/Build.review")
sibling=$(fingerprint "$out/Sibling.review")
for assignment in 4301 4302; do
    "$a" contractor live-draft | python3 -I -c '
import json,sys
draft=json.load(sys.stdin)
draft.update(assignment=int(sys.argv[1]),program="Synthetic",cell="Build")
json.dump(draft,sys.stdout)
' "$assignment" >"$out/$assignment.json"
    "$a" assign preview "$state" "$out/$assignment.json" >"$out/$assignment.assignment-review"
    "$a" assign approve "$state" "$out/$assignment.json" "$out/$assignment.assignment-review"
done
deny unapproved.log 'current exact OCI review' "$a" contractor oci-run "$state" 4301 "$base"
deny crossed.log 'OCI (catalog )?approval' "$a" contractor oci-preview "$state" 4301 "$sibling"
"$a" contractor oci-preview "$state" 4301 "$base" >"$out/4301.contractor-review"
grep -F "Catalog review SHA-256 $base" "$out/4301.contractor-review"
grep -F "Image manifest $manifest" "$out/4301.contractor-review"
grep -F 'Bounded tool checksum.sha256 | one activation' "$out/4301.contractor-review"
cp "$out/4301.contractor-review" "$out/changed-review"
printf '\nchanged\n' >>"$out/changed-review"
deny changed.log 'differs from the exact current review' "$a" contractor oci-approve "$state" 4301 "$base" "$out/changed-review"
"$a" contractor oci-approve "$state" 4301 "$base" "$out/4301.contractor-review"
deny absent-backing.log 'no exact Director approval' "$a" contractor run "$state" 4301
"$a" contractor oci-run "$state" 4301 "$base" >"$out/oci.log" 2>&1
grep -F "Mounted reviewed read-only OCI backing $manifest" "$out/oci.log"
grep -F 'used the reviewed OCI checksum tool in its active Codex turn' "$out/oci.log"
grep -F 'published the verified synthetic artifact' "$out/oci.log"
"$a" image catalog-revoke "$state" "$base"
deny revoked.log 'OCI (catalog )?approval' "$a" contractor oci-run "$state" 4301 "$base"
"$a" contractor preview "$state" 4302 >"$out/4302.contractor-review"
"$a" contractor approve "$state" 4302 "$out/4302.contractor-review"
"$a" contractor run "$state" 4302 >"$out/plain.log" 2>&1
grep -F 'published the verified synthetic artifact' "$out/plain.log"
if grep -q 'Mounted reviewed read-only OCI' "$out/plain.log"; then
    printf 'The ordinary Contractor unexpectedly mounted OCI backing.\n' >&2
    exit 1
fi
python3 -I - "$state" "$base" <<'PY'
import pathlib, sqlite3, sys
state=pathlib.Path(sys.argv[1])
with sqlite3.connect((state/"disclosures.sqlite3").as_uri()+"?mode=ro", uri=True) as db:
    assert db.execute("SELECT assignment FROM executions ORDER BY id").fetchall()==[(4301,), (4302,)]
    assert db.execute("""
        SELECT e.assignment,m.catalog_review,r.outcome,m.acknowledged_at <= d.recorded_at
        FROM director_contractor_oci_mounts m JOIN executions e ON m.execution=e.id
        JOIN director_execution_runs r USING(execution) JOIN disclosures d USING(execution)
        WHERE d.event='acknowledged'
        """).fetchall()==[(4301,bytes.fromhex(sys.argv[2]),"completed",1)]
    assert db.execute("SELECT count(DISTINCT digest),count(*) FROM completed_artifacts").fetchone()==(1,2)
    assert db.execute("SELECT count(*) FROM inference_requests").fetchone()==(0,)
    assert db.execute("""
       SELECT e.assignment,h.catalog_key,h.requester,h.state,h.approval
       FROM hangar_environment_requests h JOIN executions e ON h.execution=e.id
       """).fetchall()==[(4301,"checksum.sha256","worker","applied","policy")]
    assert db.execute("PRAGMA foreign_key_check").fetchall()==[]
assert not list(state.rglob("*.sock"))
print("Verified exact mount receipt, equivalent artifacts, no external inference and no retained broker socket.")
PY
