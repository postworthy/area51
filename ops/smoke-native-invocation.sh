#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 6 ]]; then
    printf '%s\n' 'Usage: smoke-native-invocation.sh INSTALLED_AREA51 OCI_LAYOUT UNPACKER SHA256 FIXTURE_ELF NEW_OUTPUT' >&2
    exit 64
fi
a=$1 layout=$2 unpacker=$3 pin=$4 reference=$5 out=$6
mkdir -m 700 "$out"
out=$(cd -- "$out" && pwd -P)
state="$out/state"
manifest=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])' "$layout/index.json")
expires=$(( $(date +%s) + 1800 ))
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Research
"$a" image source-policy "$state" offline-only
"$a" image offline-allowlist "$state" --set "$manifest"
"$a" image import-layout "$state" "$layout" "$manifest" linux/amd64 >"$out/import.json"
"$a" image materialize "$state" "$manifest" linux/amd64 "$unpacker" "sha256:$pin" >"$out/materialization.json"
"$a" image catalog-preview "$state" Synthetic Research "$manifest" linux/amd64 "$expires" >"$out/catalog.review"
"$a" image catalog-approve "$state" Synthetic Research "$manifest" linux/amd64 "$expires" "$out/catalog.review"
"$a" source publish-opaque "$state" Synthetic Research "$reference" >"$out/opaque.json"

python3 -I - "$out" "$reference" <<'PY'
import hashlib,json,pathlib,sys
out,reference=map(pathlib.Path,sys.argv[1:])
sha=lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
def save(name, body):
    (out/name).write_text(json.dumps(body))
save('source.json',dict(program='Synthetic',cell='Research',file='base.rs',revision=1,contents='// Synthetic fixture only.\n'))
base=dict(program='Synthetic',cell='Research',inputs=[dict(name='base.rs',path='base.rs',revision=1)],
          output='base.rs',output_revision=2,brief='Observe the exact synthetic CLI invocation only.',
          oci_catalog_review=sha(out/'catalog.review'))
for assignment,args,stdin in ((8410,['two words','-flag'],[0,255,7]),(8411,['wait'],[]),(8412,[],[])):
    save(f'{assignment}.json',dict(base,assignment=assignment,
        opaque_input=dict(name='synthetic.elf',sha256=sha(reference),invocation=dict(args=args,stdin=stdin))))
changed=json.loads((out/'8410.json').read_bytes())
changed['opaque_input']['invocation']['stdin']=[7,255,0]
save('changed.json',changed)
PY
"$a" source publish-named "$state" "$out/source.json"
for id in 8410 8411 8412; do
    "$a" assign repository-preview "$state" "$out/$id.json" >"$out/$id.review"
    if [[ $id == 8410 ]]; then
        if "$a" assign repository-approve "$state" "$out/changed.json" "$out/8410.review" >"$out/changed.log" 2>&1; then exit 70; fi
        grep -F 'Assignment differs from the exact review' "$out/changed.log"
    fi
    "$a" assign repository-approve "$state" "$out/$id.json" "$out/$id.review"
done
for id in 8410 8411; do
    "$a" assign repository-invoke "$state" "$id" >"$out/$id.run" 2>&1
    execution=$(sed -nE 's/^Repository invocation ([0-9]+) recorded a Director-only result\..*/\1/p' "$out/$id.run")
    [[ $execution =~ ^[1-9][0-9]*$ ]]
    "$a" assign repository-invocation-result "$state" "$execution" >"$out/$id.result"
done
if "$a" assign repository-invoke "$state" 8410 >"$out/replay.log" 2>&1; then exit 71; fi
grep -F 'reviewed invocation already used' "$out/replay.log"
review_sha=$(sha256sum <"$out/catalog.review")
"$a" image catalog-revoke "$state" "${review_sha%% *}"
if "$a" assign repository-invoke "$state" 8412 >"$out/revoked.log" 2>&1; then exit 72; fi
! grep -F 'broker ready' "$out/revoked.log"
python3 -I - "$out" <<'PY'
import json,pathlib,sqlite3,sys
out=pathlib.Path(sys.argv[1])
first=json.loads((out/'8410.result').read_bytes())
second=json.loads((out/'8411.result').read_bytes())
assert first['exit_code']==77 and first['stdout_hex']=='ff0007',first
assert bytes.fromhex(first['stderr_hex'])==b'synthetic director stream\n',first
assert 'timed out' in second['rejected'],second
for id in (8410,8411):
    log=(out/f'{id}.run').read_bytes()
    assert log.count(b'broker ready in')==1 and b'synthetic director stream' not in log,log
with sqlite3.connect((out/'state'/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    assert db.execute('SELECT assignment,outcome FROM executions JOIN director_execution_runs ON id=execution ORDER BY id').fetchall()==[(8410,'completed'),(8411,'completed')]
    for table,count in [('completed_artifacts',0),('inference_requests',0),('repository_invocation_results',2)]:
        assert db.execute('SELECT count(*) FROM '+table).fetchone()==(count,),table
PY
printf '%s\n' 'PASS shared Native invocation, private receipts, bounded deadline and stale grant denials.'
