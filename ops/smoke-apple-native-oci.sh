#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 5 || $(uname -sm) != 'Darwin arm64' ]]; then
    printf '%s\n' 'Usage (Apple silicon): smoke-apple-native-oci.sh AREA51 ARM64_OCI_LAYOUT TOOLS_EXT4 MANIFEST_DIGEST NEW_OUTPUT' >&2
    exit 64
fi
a=$1 layout=$2 tools=$3 manifest=$4 out=$5
mkdir -m 700 -- "$out"
out=$(cd -- "$out" && pwd -P)
state=$(mktemp -d /tmp/a51-arm-oci-native.XXXXXX)/state
printf '%s\n' "$state" >"$out/state.path"
deny() {
    local name=$1 reason=$2
    shift 2
    if "$@" >"$out/$name.log" 2>&1; then return 2; fi
    grep -F "$reason" "$out/$name.log"
    if grep -q 'broker ready' "$out/$name.log"; then return 3; fi
}
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Build
"$a" cell create "$state" Synthetic Sibling
deny not-offline 'requires the offline-only source policy' "$a" image materialize-apple "$state" Synthetic Build "$manifest" "$tools"
"$a" image source-policy "$state" offline-only
"$a" image offline-allowlist "$state" --set "$manifest"
"$a" image import-layout "$state" "$layout" "$manifest" linux/arm64 >"$out/import.json"
"$a" image materialize-apple "$state" Synthetic Build "$manifest" "$tools" >"$out/materialize.log" 2>&1
grep -F 'Apple offline OCI provisioner: killed and reaped' "$out/materialize.log"
grep -F '"launch_authorized": false' "$out/materialize.log"
deny duplicate 'already exists' "$a" image materialize-apple "$state" Synthetic Build "$manifest" "$tools"
expires=$(( $(date +%s) + 1800 ))
"$a" image catalog-preview "$state" Synthetic Build "$manifest" linux/arm64 "$expires" >"$out/image.review"
cp "$out/image.review" "$out/changed.review"
printf '\n' >>"$out/changed.review"
deny changed 'requires the byte-exact Director review' "$a" image catalog-approve "$state" Synthetic Build "$manifest" linux/arm64 "$expires" "$out/changed.review"
"$a" image catalog-approve "$state" Synthetic Build "$manifest" linux/arm64 "$expires" "$out/image.review"
review=$(shasum -a 256 "$out/image.review" | awk '{print $1}')
printf '%s\n' 'fn main() { println!("reviewed ARM64 fixture"); }' >"$out/replacement.rs"
for cell in Build Sibling; do
    printf '{"program":"Synthetic","cell":"%s","file":"fixture.rs","revision":1,"contents":"fn main() {}\\n"}\n' "$cell" >"$out/$cell.input"
    "$a" source publish-named "$state" "$out/$cell.input"
    printf '{"assignment":4501,"program":"Synthetic","cell":"%s","output":"src/fixture.rs","output_revision":2,"inputs":[{"path":"src/fixture.rs","name":"fixture.rs","revision":1}],"brief":"Edit one reviewed synthetic source file.","oci_catalog_review":"%s"}\n' "$cell" "$review" >"$out/$cell.draft"
done
deny crossed 'no current exact OCI approval' "$a" assign repository-preview "$state" "$out/Sibling.draft"
"$a" assign repository-preview "$state" "$out/Build.draft" >"$out/assignment.review"
"$a" assign repository-approve "$state" "$out/Build.draft" "$out/assignment.review"
"$a" poc repository-native "$state" 4501 "$out/replacement.rs" >"$out/native.log" 2>&1
grep -F "Mounted reviewed read-only OCI backing $manifest" "$out/native.log"
grep -F 'killed and reaped' "$out/native.log"
python3 -I - "$out" "$review" <<'PY'
import hashlib,json,pathlib,sys
out=pathlib.Path(sys.argv[1])
base="fn main() {}\n"
path="src/fixture.rs"
task=dict(assignment=4502,program="Synthetic",cell="Build",
          brief="Request the reviewed checksum tool before editing the synthetic source.",
          inputs=[dict(path=path,name="fixture.rs",revision=1)],paged_model_input_bytes=512,
          oci_catalog_review=sys.argv[2],oci_preapproved_tool="checksum.sha256",
          patch=dict(writes=[dict(path=path,base_revision=1,output_revision=3)],
                     initial_edit_bytes=64,max_edit_bytes=4096))
(out/"checksum.draft").write_text(json.dumps(task))
(out/"unsupported-tool.draft").write_text(json.dumps(dict(task,assignment=4503,oci_preapproved_tool="build.c-object")))
digest=hashlib.sha256(base.encode()).hexdigest()
fixture=dict(path=path,revision=1,offset=0,length=len(base),page=base,excluded=[],finish=True,checksum_sha256=digest,catalog_need=True,
             files=[dict(path=path,base_revision=1,base_sha256=digest,
                         hunks=[dict(offset=base.index("{}"),expected="{}",replacement='{ println!("verified"); }')])])
(out/"checksum.fixture").write_text(json.dumps(fixture))
PY
deny unsupported-tool 'only the optional checksum' "$a" assign repository-preview "$state" "$out/unsupported-tool.draft"
"$a" assign repository-preview "$state" "$out/checksum.draft" >"$out/checksum.review"
"$a" assign repository-approve "$state" "$out/checksum.draft" "$out/checksum.review"
"$a" poc repository-patch-inference "$state" 4502 "$out/checksum.fixture" >"$out/checksum.log" 2>&1
grep -F 'Execution 2 activated reviewed environment tool checksum.sha256' "$out/checksum.log"
grep -F 'Execution 2 used the reviewed environment tool on a staged revision' "$out/checksum.log"
grep -F 'Pinned loopback patch inference turn 5 checked.' "$out/checksum.log"
"$a" image tool-needs "$state" > "$out/catalog-needs.jsonl"
grep -F 'Repository patch execution 2 quarantined candidate' "$out/checksum.log"
python3 -I - "$state" <<'PY'
import json,pathlib,sqlite3,sys
state=pathlib.Path(sys.argv[1])
with sqlite3.connect((state/"disclosures.sqlite3").as_uri()+"?mode=ro",uri=True) as db:
    assert db.execute("SELECT id,assignment FROM executions ORDER BY id").fetchall()==[(1,4501),(2,4502)]
    request=db.execute("SELECT execution,requester,state,selection FROM hangar_environment_requests").fetchone()
    assert db.execute("SELECT capability FROM hangar_catalog_needs").fetchall()==[("format.json-formatter",)]
    assert request[:3]==(2,"worker","applied")
    assert json.loads(request[3])["platform"]=="linux-arm64"
    assert db.execute("SELECT execution FROM inference_requests ORDER BY id").fetchall()==[(2,)]*6
    assert db.execute("SELECT count(*) FROM repository_patch_candidate_files WHERE execution=2").fetchone()==(1,)
PY
"$a" image catalog-revoke "$state" "$review"
deny revoked 'no current exact OCI approval' "$a" poc repository-native "$state" 4501 "$out/replacement.rs"
"$a" recover "$state" | grep -F 'Worker scratch: removed 0, active 0, unrecognized 0.'
