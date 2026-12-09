#!/usr/bin/env bash
set -euo pipefail
umask 077
# Use a fresh output directory and a previously reviewed synthetic OCI layout.
if [[ $# != 5 && $# != 8 ]]; then
    printf '%s\n' 'Usage: smoke-native-oci.sh INSTALLED_AREA51 LAYOUT UNPACKER SHA256 OUTPUT [C_BUNDLE C_SOURCE EXPECTED_OBJECT]' >&2
    exit 64
fi
a=$(realpath -- "$1")
layout=$(realpath -- "$2")
unpacker=$(realpath -- "$3")
pin=$4
out=$(realpath -m -- "$5")
mkdir -m 700 -- "$out"
state=$(mktemp -d /tmp/a51-native-oci-state.XXXXXX)/state
printf '%s\n' "$state" > "$out/state.path"
manifest=$(jq -er '.manifests[0].digest' "$layout/index.json")
platform=linux/amd64
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Build
"$a" cell create "$state" Synthetic Other
"$a" image source-policy "$state" offline-only
"$a" image offline-allowlist "$state" --set "$manifest"
"$a" image import-layout "$state" "$layout" "$manifest" "$platform" > "$out/import.json"
"$a" image materialize "$state" "$manifest" "$platform" "$unpacker" "sha256:$pin" > "$out/materialization.json"
until_epoch=$(( $(date +%s) + 1800 ))
"$a" image catalog-preview "$state" Synthetic Build "$manifest" "$platform" "$until_epoch" > "$out/catalog.review"
"$a" image catalog-approve "$state" Synthetic Build "$manifest" "$platform" "$until_epoch" "$out/catalog.review"
read -r review _ < <(sha256sum "$out/catalog.review")
python3 -I - "$out" "$review" <<'PY'
import hashlib, json, pathlib, sys
d=pathlib.Path(sys.argv[1])
base="fn main() {}\n"
for cell in ("Build","Other"):
 (d/(cell+".json")).write_text(json.dumps(dict(program="Synthetic",cell=cell,file="fixture.rs",revision=1,contents=base)))
for i,cell,oci in ((3001,"Build",True),(3002,"Build",False),(3003,"Other",True),(3004,"Build",True)):
 task=dict(assignment=i,program="Synthetic",cell=cell,output="src/fixture.rs",output_revision=2,inputs=[dict(path="src/fixture.rs",name="fixture.rs",revision=1)],brief="Add a synthetic output line.")
 if oci: task["oci_catalog_review"]=sys.argv[2]
 (d/f"{i}.json").write_text(json.dumps(task))
(d/"replacement.rs").write_text('fn main() { println!("synthetic fixture"); }\n')
path="src/fixture.rs"
task=dict(assignment=3005,program="Synthetic",cell="Build",brief="Verify the staged base with the reviewed OCI tool and prepare a patch.",
          inputs=[dict(path=path,name="fixture.rs",revision=1)],paged_model_input_bytes=512,
          oci_catalog_review=sys.argv[2],oci_preapproved_tool="checksum.sha256",
          patch=dict(writes=[dict(path=path,base_revision=1,output_revision=2)],initial_edit_bytes=16,max_edit_bytes=4096))
(d/"3005.json").write_text(json.dumps(task))
(d/"unreviewed-tool.json").write_text(json.dumps(dict(task,assignment=3006,oci_preapproved_tool="shell.unreviewed")))
(d/"no-backing.json").write_text(json.dumps(dict(task,assignment=3007,oci_catalog_review=None)))
digest=hashlib.sha256(base.encode()).hexdigest()
fixture=dict(path=path,revision=1,offset=0,length=len(base),page=base,excluded=[],finish=True,checksum_sha256=digest,catalog_need=True,
    files=[dict(path=path,base_revision=1,base_sha256=digest,
        hunks=[dict(offset=base.index("{}"),expected="{}",replacement='{ println!("verified"); }')])])
(d/"3005.fixture").write_text(json.dumps(fixture))
PY
for cell in Build Other; do "$a" source publish-named "$state" "$out/$cell.json"; done
if "$a" assign repository-preview "$state" "$out/3003.json" > "$out/crossed.log" 2>&1; then exit 2; fi
rg 'OCI approval' "$out/crossed.log"
if "$a" assign repository-preview "$state" "$out/unreviewed-tool.json" > "$out/unreviewed-tool.log" 2>&1; then exit 4; fi
if "$a" assign repository-preview "$state" "$out/no-backing.json" > "$out/no-backing.log" 2>&1; then exit 5; fi
for id in 3001 3002 3004 3005; do
 "$a" assign repository-preview "$state" "$out/$id.json" > "$out/$id.review"
 "$a" assign repository-approve "$state" "$out/$id.json" "$out/$id.review"
done
jq -e --arg pin "$review" '.environment.catalog_review_sha256==$pin' "$out/3001.review"
jq -e 'has("environment") | not' "$out/3002.review"
"$a" poc repository-native "$state" 3001 "$out/replacement.rs" > "$out/native-oci.log" 2>&1
rg -F "Mounted reviewed read-only OCI backing $manifest" "$out/native-oci.log"
rg -F 'Verified Native cutover capture, freeze and thaw' "$out/native-oci.log"
rg 'killed and reaped|clean teardown' "$out/native-oci.log"
"$a" poc repository-native "$state" 3002 "$out/replacement.rs" > "$out/native-plain.log" 2>&1
! rg -q 'Mounted reviewed read-only OCI' "$out/native-plain.log"
rg 'killed and reaped|clean teardown' "$out/native-plain.log"
"$a" poc repository-patch-inference "$state" 3005 "$out/3005.fixture" > "$out/native-tool.log" 2>&1
rg -F 'activated reviewed environment tool checksum.sha256' "$out/native-tool.log"
rg -F 'used the reviewed environment tool on a staged revision' "$out/native-tool.log"
rg -F 'Pinned loopback patch inference turn 5 checked' "$out/native-tool.log"
rg -F 'quarantined candidate' "$out/native-tool.log"
"$a" image tool-needs "$state" > "$out/catalog-needs.jsonl"
jq -e 'select(.assignment==3005 and .capability=="format.json-formatter" and .status=="review_only_no_authority")' "$out/catalog-needs.jsonl"
if [[ $# == 8 ]]; then
    read -r bundle _ < <(sha256sum -- "$6")
    printf -v wrong '%064d' 0
    if "$a" image tool-import "$state" "$6" "$wrong" >"$out/altered-bundle.log" 2>&1; then exit 6; fi
    "$a" image tool-import "$state" "$6" "$bundle"
    python3 -I - "$out" "$review" "$bundle" "$7" "$8" <<'PY'
import hashlib,json,pathlib,sys
out=pathlib.Path(sys.argv[1])
source=pathlib.Path(sys.argv[4]).read_text()
object_bytes=pathlib.Path(sys.argv[5]).read_bytes()
path="src/unit.c"
json_write=lambda name,payload: (out/name).write_text(json.dumps(payload))
json_write("c-source.json",dict(program="Synthetic",cell="Build",file="unit.c",revision=1,contents=source))
json_write("c-assignment.json",dict(assignment=3008,program="Synthetic",cell="Build",
 brief="Build the reviewed C object and prepare a tiny source edit.",
 inputs=[dict(name="unit.c",path=path,revision=1)],paged_model_input_bytes=512,oci_catalog_review=sys.argv[2],
 oci_preapproved_tool="build.c-object",oci_tool_bundle_sha256=sys.argv[3],
 patch=dict(writes=[dict(path=path,base_revision=1,output_revision=2)],initial_edit_bytes=16,max_edit_bytes=4096)))
json_write("c.fixture",dict(path=path,revision=1,offset=0,length=len(source.encode()),page=source,excluded=[],finish=True,
 c_object=dict(bytes=len(object_bytes),sha256=hashlib.sha256(object_bytes).hexdigest()),
 files=[dict(path=path,base_revision=1,base_sha256=hashlib.sha256(source.encode()).hexdigest(),
 hunks=[dict(offset=len(source.encode()),expected="",replacement="/* reviewed candidate */\n")])]))
PY
    "$a" source publish-named "$state" "$out/c-source.json"
    "$a" assign repository-preview "$state" "$out/c-assignment.json" >"$out/c.review"
    "$a" assign repository-approve "$state" "$out/c-assignment.json" "$out/c.review"
    jq -e --arg bundle "$bundle" '.environment.preapproved_tool.bundle_sha256==$bundle' "$out/c.review"
    "$a" poc repository-patch-inference "$state" 3008 "$out/c.fixture" >"$out/c-build.log" 2>&1
    rg 'activated reviewed environment tool build.c-object|compiled a staged input|turn 5 checked|quarantined candidate' "$out/c-build.log"
fi
"$a" image catalog-revoke "$state" "$review"
if "$a" poc repository-native "$state" 3004 "$out/replacement.rs" > "$out/revoked.log" 2>&1; then exit 3; fi
rg 'OCI approval' "$out/revoked.log"
python3 -I - "$state" "$#" <<'PY'
import pathlib,sqlite3,sys
state=pathlib.Path(sys.argv[1])
with sqlite3.connect((state/"disclosures.sqlite3").as_uri()+"?mode=ro",uri=True) as db:
 build=len(sys.argv)>2 and sys.argv[2]=="8"
 assert db.execute("SELECT assignment FROM executions ORDER BY id").fetchall()==[(3001,), (3002,), (3005,)]+([(3008,)] if build else [])
 assert db.execute("""SELECT e.assignment,n.capability FROM hangar_catalog_needs n
      JOIN executions e ON e.id=n.execution""").fetchall()==[(3005,"format.json-formatter")]
 assert db.execute("""
  SELECT r.assignment,r.catalog_key,r.requester,r.state,r.approval,e.assignment,
    (SELECT count(*) FROM repository_patch_candidate_files AS f WHERE f.execution=e.id)
  FROM hangar_environment_requests AS r JOIN executions AS e ON e.id=r.execution
  ORDER BY r.assignment
 """).fetchall()==[(3005,"checksum.sha256","worker","applied","policy",3005,1)]+([(3008,"build.c-object","worker","applied","policy",3008,1)] if build else [])
assert not any(x.is_socket() for x in state.rglob("*"))
PY
"$a" cell create "$state" Synthetic Research
"$a" image catalog-preview "$state" Synthetic Research "$manifest" "$platform" "$until_epoch" > "$out/research.review"
"$a" image catalog-approve "$state" Synthetic Research "$manifest" "$platform" "$until_epoch" "$out/research.review"
read -r research_review _ < <(sha256sum "$out/research.review")
python3 -I - "$out" "$research_review" <<'PY'
import hashlib,json,pathlib,sys
out=pathlib.Path(sys.argv[1])
reference=b'\x00\xff\x80synthetic-opaque-marker\x00\x83' * 4096
(out/'reference.bin').write_bytes(reference)
source=json.loads((out/'Build.json').read_bytes())
source['cell']='Research'
(out/'research-source.json').write_text(json.dumps(source))
assignment=json.loads((out/'3001.json').read_bytes())
assignment.update(assignment=3009,cell='Research',oci_catalog_review=sys.argv[2],
    oci_preapproved_tool='checksum.sha256',opaque_input={
        'name':'opaque-fixture.bin','sha256':hashlib.sha256(reference).hexdigest(),
    })
(out/'opaque-assignment.json').write_text(json.dumps(assignment))
PY
"$a" source publish-named "$state" "$out/research-source.json"
"$a" source publish-opaque "$state" Synthetic Other "$out/reference.bin" >"$out/other-opaque.json"
if "$a" assign repository-preview "$state" "$out/opaque-assignment.json" >"$out/crossed-opaque.log" 2>&1; then exit 7; fi
rg -F 'opaque input is unavailable in this Cell' "$out/crossed-opaque.log"
"$a" source publish-opaque "$state" Synthetic Research "$out/reference.bin" >"$out/research-opaque.json"
"$a" assign repository-preview "$state" "$out/opaque-assignment.json" >"$out/opaque.review"
"$a" assign repository-approve "$state" "$out/opaque-assignment.json" "$out/opaque.review"
"$a" poc repository-opaque-inference "$state" 3009 "$out/replacement.rs" >"$out/opaque-run.log" 2>&1
python3 -I - "$state" "$out" <<'PY'
import hashlib,json,pathlib,sqlite3,sys
state,out=map(pathlib.Path,sys.argv[1:])
reference=(out/'reference.bin').read_bytes()
review=json.loads((out/'opaque.review').read_bytes())
sha=hashlib.sha256(reference).hexdigest()
assert (review['opaque_guest_input']['sha256'],review['opaque_guest_input']['bytes'])==(sha,len(reference))
log=(out/'opaque-run.log').read_text()
assert log.count('broker ready in')==1
assert log.index('Pinned loopback opaque inspection turn 1 checked.') < log.index('activated reviewed environment tool checksum.sha256')
assert 'Pinned loopback opaque inspection turn 4 checked.' in log
assert 'synthetic-opaque-marker' not in log
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    found=db.execute('SELECT d.cell,d.digest,d.bytes,d.acknowledged_at FROM repository_opaque_disclosures d JOIN executions e ON e.id=d.execution WHERE e.assignment=3009').fetchone()
    assert found[:3]==('Research',bytes.fromhex(sha),len(reference)) and found[3] is not None
    assert db.execute("SELECT requester,state FROM hangar_environment_requests WHERE assignment=3009").fetchall()==[('worker','applied')]
    assert db.execute('SELECT count(*) FROM inference_requests q JOIN executions e ON e.id=q.execution WHERE e.assignment=3009').fetchone()==(4,)
assert not any(p.is_socket() for p in state.rglob('*'))
PY
printf '%s\n' 'PASS installed Native OCI and worker-led opaque input checksum. No model received binary bytes.'

python3 -I - "$out" <<'PY'
import hashlib,json,pathlib,sys
out=pathlib.Path(sys.argv[1])
prefix=b'outside-window-canary:'
table=bytes([17,42,4,199,9,0,31,128])
ref=prefix+table+b'\x00\xffnot-for-release'
(out/'table.bin').write_bytes(ref)
task=json.loads((out/'opaque-assignment.json').read_bytes())
task.update(assignment=3010,brief="Describe the four unsigned-byte input/output pairs in the approved observation as a lookup-table-v1 spec.",
            oci_preapproved_tool='inspect.byte-window')
task['opaque_input'].update(name='private-table.bin',sha256=hashlib.sha256(ref).hexdigest(),
                            window=dict(offset=len(prefix),length=len(table)))
(out/'window-assignment.json').write_text(json.dumps(task))
task['opaque_input']['window']['length']=257
(out/'oversized-window.json').write_text(json.dumps(task))
source=json.loads((out/'research-source.json').read_bytes())
source['cell']='Implementation'
(out/'implementation-source.json').write_text(json.dumps(source))
recipient=json.loads((out/'3002.json').read_bytes())
recipient.update(assignment=3011,cell='Implementation',brief='Acknowledge the released interface contract only.')
(out/'implementation-assignment.json').write_text(json.dumps(recipient))
PY
"$a" source publish-opaque "$state" Synthetic Research "$out/table.bin" >"$out/table-publication.json"
if "$a" assign repository-preview "$state" "$out/oversized-window.json" >"$out/oversized-window.log" 2>&1; then exit 8; fi
rg -F 'observation window exceeds its byte bound' "$out/oversized-window.log"
"$a" assign repository-preview "$state" "$out/window-assignment.json" >"$out/window.review"
"$a" assign repository-approve "$state" "$out/window-assignment.json" "$out/window.review"
"$a" poc repository-observe-table "$state" 3010 >"$out/window-run.log" 2>&1
rg -F 'activated reviewed environment tool inspect.byte-window' "$out/window-run.log"
"$a" cell create "$state" Synthetic Implementation
"$a" source publish-named "$state" "$out/implementation-source.json"
"$a" assign repository-preview "$state" "$out/implementation-assignment.json" >"$out/implementation.review"
"$a" assign repository-approve "$state" "$out/implementation-assignment.json" "$out/implementation.review"
python3 -I - "$state" "$out" <<'PY'
import hashlib,json,pathlib,sqlite3,sys,time
state,out=map(pathlib.Path,sys.argv[1:3])
expected=b'lookup-table-v1\ninput,output\n4,199\n9,0\n17,42\n31,128\n'
review=json.loads((out/'window.review').read_bytes())
assert review['opaque_guest_input']['observation']['length']==8
assert review['opaque_guest_input']['observation']['sha256']==hashlib.sha256(bytes([17,42,4,199,9,0,31,128])).hexdigest()
log=(out/'window-run.log').read_text()
assert log.count('broker ready in')==1 and 'Pinned loopback opaque inspection turn 4 checked.' in log
assert 'outside-window-canary' not in log and 'not-for-release' not in log
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    source,digest,spec=db.execute("""SELECT e.id,a.digest,o.contents FROM executions e
        JOIN completed_artifacts a ON a.execution=e.id JOIN artifact_objects o ON o.digest=a.digest
        WHERE e.assignment=3010""").fetchone()
    assert spec==expected and digest==hashlib.sha256(expected).digest()
    assert db.execute('SELECT requester,state FROM hangar_environment_requests WHERE assignment=3010').fetchall()==[('worker','applied')]
draft=dict(source_execution=source,recipient_assignment=3011,first_line=1,line_count=6,
    purpose="Release only the derived synthetic lookup specification",expires_at=int(time.time())+300)
(out/'spec-clearance.json').write_text(json.dumps(draft))
PY
"$a" clearance repository-preview "$state" "$out/spec-clearance.json" >"$out/spec-clearance.review"
! rg -q 'outside-window-canary|not-for-release|private-table.bin' "$out/spec-clearance.review"
"$a" clearance repository-approve "$state" "$out/spec-clearance.json" "$out/spec-clearance.review" >"$out/spec-clearance.approved"
approval=$(awk '/^Approved repository Clearance /{ print $4 }' "$out/spec-clearance.approved")
"$a" clearance repository-check "$state" 3011 "$approval" >"$out/spec-delivery.log" 2>&1
rg -F 'after exact guest echo and worker reap' "$out/spec-delivery.log"
if "$a" clearance repository-check "$state" 3011 "$approval" >"$out/spec-replay.log" 2>&1; then exit 9; fi
if "$a" poc repository-native "$state" 3011 "$out/replacement.rs" >"$out/spec-bypass.log" 2>&1; then exit 10; fi
python3 -I - "$state" <<'PY'
import hashlib,pathlib,sqlite3,sys
state=pathlib.Path(sys.argv[1])
expected=b'lookup-table-v1\ninput,output\n4,199\n9,0\n17,42\n31,128\n'
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    receipt=db.execute('''SELECT payload_digest,a.acknowledged_at
            FROM repository_clearance_attempts a
            JOIN executions e ON e.id=a.recipient_execution WHERE e.assignment=3011''').fetchone()
    assert receipt[0]==hashlib.sha256(expected).digest() and receipt[1] is not None
    assert db.execute('SELECT count(*) FROM repository_opaque_disclosures d JOIN executions e ON e.id=d.execution WHERE e.assignment=3011').fetchone()==(0,)
    assert db.execute('SELECT count(*) FROM inference_requests q JOIN executions e ON e.id=q.execution WHERE e.assignment=3011').fetchone()==(0,)
assert not any(p.is_socket() for p in state.rglob('*'))
PY
printf '%s\n' 'PASS installed shared observation and spec-only Clearance to a fresh Cell.'

python3 -I - "$out" <<'PY'
import json,pathlib,sys
out=pathlib.Path(sys.argv[1])
target=json.loads((out/'implementation-assignment.json').read_bytes())
target['brief']='Implement the released lookup table as a Rust command that takes one unsigned byte.'
for label,identifier,cell in [('correct',3012,'Implementation'),('mismatch',3013,'Implementation'),('crossed',3014,'Other')]:
    (out/f'{label}-target.json').write_text(json.dumps(dict(target,assignment=identifier,cell=cell)))
PY
for kind in correct mismatch crossed; do
    "$a" assign repository-preview "$state" "$out/$kind-target.json" >"$out/$kind-target.review"
    "$a" assign repository-approve "$state" "$out/$kind-target.json" "$out/$kind-target.review"
done
if "$a" clearance implementation-preview "$state" "$approval" 3014 >"$out/crossed-release.log" 2>&1; then exit 11; fi
rg -F 'reviewed delivery Cell' "$out/crossed-release.log"
for item in 'correct 3012' 'mismatch 3013'; do
    read -r kind assignment <<<"$item"
    "$a" clearance implementation-preview "$state" "$approval" "$assignment" >"$out/$kind-release.review"
    if "$a" clearance implementation-approve "$state" "$approval" "$assignment" "$out/spec-clearance.review" >"$out/$kind-altered-release.log" 2>&1; then exit 12; fi
    "$a" clearance implementation-approve "$state" "$approval" "$assignment" "$out/$kind-release.review"
    if "$a" poc repository-native "$state" "$assignment" "$out/replacement.rs" >"$out/$kind-ordinary-bypass.log" 2>&1; then exit 13; fi
    flags=()
    if [[ $kind == mismatch ]]; then flags+=(--mismatch); fi
    "$a" poc repository-implement-table "$state" "$assignment" "${flags[@]}" >"$out/$kind-run.log" 2>&1
    rg -F 'Pinned loopback implementation turn 2 checked.' "$out/$kind-run.log"
    if "$a" poc repository-implement-table "$state" "$assignment" >"$out/$kind-implementation-replay.log" 2>&1; then exit 14; fi
done
python3 -I - "$state" "$out" <<'PY'
import hashlib,json,pathlib,sqlite3,sys,time
state,out=map(pathlib.Path,sys.argv[1:])
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    for kind,assignment in [('correct',3012),('mismatch',3013)]:
        execution,=db.execute('SELECT execution FROM repository_implementation_attempts WHERE assignment=?',(assignment,)).fetchone()
        assert db.execute('SELECT cell FROM artifact_cell_restrictions WHERE execution=? ORDER BY cell',(execution,)).fetchall()==[('Implementation',),('Research',)]
        assert db.execute('SELECT count(*) FROM repository_opaque_disclosures WHERE execution=?',(execution,)).fetchone()==(0,)
        assert db.execute('SELECT count(*) FROM inference_requests WHERE execution=?',(execution,)).fetchone()==(2,)
        # The expectations are independent of both Research and the fixture model.
        # This case exercises the row deliberately corrupted in the second build.
        expected=b'199\n'
        oracle=dict(argv=['4'],stdin=[],expected_stdout_bytes=len(expected),
                    expected_stdout_sha256=hashlib.sha256(expected).hexdigest(),expected_exit=0)
        draft=dict(program='Synthetic',nonce=f'{assignment:032x}',expires_at=int(time.time())+300,
                   entry='src/fixture.rs',inputs=[dict(path='src/fixture.rs',execution=execution)],oracle=oracle)
        (out/f'{kind}-oracle.json').write_text(json.dumps(draft))
PY
for kind in correct mismatch; do
    "$a" integrate repository-preview "$state" "$out/$kind-oracle.json" >"$out/$kind-oracle.review"
    "$a" integrate repository-approve "$state" "$out/$kind-oracle.json" "$out/$kind-oracle.review" >"$out/$kind-oracle.approved"
    oracle_id=$(sed -nE 's/^Approved Repository Assembly ([1-9][0-9]*)\.$/\1/p' "$out/$kind-oracle.approved")
    [[ $oracle_id =~ ^[1-9][0-9]*$ ]]
    if [[ $kind == correct ]]; then
        "$a" integrate repository-run "$state" "$out/$kind-oracle.json" "$oracle_id" >"$out/$kind-oracle.log" 2>&1
        rg -F 'Director-verified transcript pass' "$out/$kind-oracle.log"
    else
        if "$a" integrate repository-run "$state" "$out/$kind-oracle.json" "$oracle_id" >"$out/$kind-oracle.log" 2>&1; then exit 15; fi
        rg -F 'did not match the reviewed Oracle transcript' "$out/$kind-oracle.log"
    fi
done
python3 -I - "$state" <<'PY'
import pathlib,sqlite3,sys
state=pathlib.Path(sys.argv[1])
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    assert db.execute('SELECT outcome FROM repository_assembly_oracle_results ORDER BY run').fetchall()==[('oracle-pass',),('oracle-mismatch',)]
assert not any(p.is_socket() for p in state.rglob('*'))
PY
printf '%s\n' 'PASS separate implementation releases, isolated builds, and independent Assembly acceptance and mismatch.'
