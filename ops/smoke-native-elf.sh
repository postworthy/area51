#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 6 && $# != 7 ]]; then
    printf '%s\n' 'Usage: smoke-native-elf.sh INSTALLED_AREA51 ANALYSIS_LAYOUT UNPACKER SHA256 SYNTHETIC_REFERENCE_ELF NEW_OUTPUT [LOCAL_RECIPIENT_JSON|--stage-only]' >&2
    exit 64
fi
a=$1 layout=$2 unpacker=$3 pin=$4 reference=$5 out=$6 recipient=${7:-}
mkdir -m 700 "$out"
out=$(cd -- "$out" && pwd -P)
state=$(mktemp -d /tmp/a51-native-elf-state.XXXXXX)/state
printf '%s\n' "$state" >"$out/state.path"
printf '%s\n' "$reference" >"$out/reference.path"
manifest=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])' "$layout/index.json")
expires=$(( $(date +%s) + 1800 ))
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Research
"$a" cell create "$state" Synthetic Implementation
"$a" image source-policy "$state" offline-only
"$a" image offline-allowlist "$state" --set "$manifest"
"$a" image import-layout "$state" "$layout" "$manifest" linux/amd64 >"$out/import.json"
"$a" image materialize "$state" "$manifest" linux/amd64 "$unpacker" "sha256:$pin" >"$out/materialization.json"
"$a" image catalog-preview "$state" Synthetic Research "$manifest" linux/amd64 "$expires" >"$out/catalog.review"
"$a" image catalog-approve "$state" Synthetic Research "$manifest" linux/amd64 "$expires" "$out/catalog.review"
python3 -I - "$out" "$reference" "$recipient" <<'PY'
import hashlib,json,pathlib,sys
out,reference=map(pathlib.Path,sys.argv[1:3])
pin=hashlib.sha256((out/'catalog.review').read_bytes()).hexdigest()
digest=hashlib.sha256(reference.read_bytes()).hexdigest()
def save(name, body):
    (out/name).write_text(json.dumps(body))
save('source.json',dict(program='Synthetic',cell='Research',file='fixture.rs',revision=1,contents='// Behavioral specification goes here.\n'))
draft=dict(assignment=7310,program='Synthetic',cell='Research',brief='Use the reviewed static analysis tool. Record only the synthetic program’s observable exit behavior and streams.',
   output='src/fixture.rs',output_revision=2,
   inputs=[dict(name='fixture.rs',path='src/fixture.rs',revision=1)],
   oci_catalog_review=pin,oci_preapproved_tool='inspect.elf-main',
   opaque_input=dict(name='reviewed-binary.elf',sha256=digest))
if sys.argv[3]:
    draft['brief'] += (' Write four plain lines with no Markdown or quotes. Use this heading and field names: '
                       'Behavioral specification; Process exit status: <decimal number>; '
                       'Standard output: <stream>; Standard error: <stream>. Use the word empty for an empty stream.')
save('draft.json',draft)
save('no-opaque.json',{key:val for key,val in draft.items() if key!='opaque_input'})
save('wrong-window.json',dict(draft,opaque_input=dict(draft['opaque_input'],window=dict(offset=0,length=8))))
PY
"$a" source publish-named "$state" "$out/source.json"
"$a" source publish-opaque "$state" Synthetic Implementation "$reference" >"$out/sibling.json"
if "$a" assign repository-preview "$state" "$out/draft.json" >"$out/crossed.log" 2>&1; then exit 70; fi
grep -F 'opaque input is unavailable in this Cell' "$out/crossed.log"
"$a" source publish-opaque "$state" Synthetic Research "$reference" >"$out/opaque.json"
for draft in no-opaque wrong-window; do
    if "$a" assign repository-preview "$state" "$out/$draft.json" >"$out/$draft.log" 2>&1; then exit 71; fi
    grep -E 'requires an exact opaque input|requires the exact reviewed OCI inspection profile' "$out/$draft.log"
done
"$a" assign repository-preview "$state" "$out/draft.json" >"$out/draft.review"
"$a" assign repository-approve "$state" "$out/draft.json" "$out/draft.review"
if [[ $recipient == --stage-only ]]; then
    python3 -I - "$out" <<'PY'
import json,pathlib,sys
out=pathlib.Path(sys.argv[1])
(out/'implementation-source.json').write_text(json.dumps(dict(program='Synthetic',cell='Implementation',
    file='fixture.rs',revision=1,contents='fn main() {}\n')))
(out/'7311.json').write_text(json.dumps(dict(assignment=7311,program='Synthetic',cell='Implementation',
    brief='Implement only the released process behavior in Rust.',output='src/fixture.rs',
    output_revision=2,inputs=[dict(name='fixture.rs',path='src/fixture.rs',revision=1)])))
PY
    "$a" source publish-named "$state" "$out/implementation-source.json"
    exit 0
fi
if [[ -n $recipient ]]; then
    "$a" assign repository-local-preview "$state" 7310 "$recipient" >"$out/local.review"
    cp -- "$out/local.review" "$out/local-altered.review"
    printf '\n' >>"$out/local-altered.review"
    if "$a" assign repository-local-run "$state" 7310 "$recipient" "$out/local-altered.review" >"$out/local-altered.log" 2>&1; then exit 74; fi
    grep -F 'local recipient review no longer matches the exact inputs' "$out/local-altered.log"
    "$a" assign repository-local-run "$state" 7310 "$recipient" "$out/local.review" >"$out/run.log" 2>&1
    if "$a" assign repository-local-run "$state" 7310 "$recipient" "$out/local.review" >"$out/local-replay.log" 2>&1; then exit 75; fi
    grep -F 'local repository inference review was already used' "$out/local-replay.log"
else
    "$a" poc repository-observe-opaque "$state" 7310 >"$out/run.log" 2>&1
fi
grep -E 'Completed local Native observation execution|activated reviewed environment tool inspect.elf-main|Pinned loopback opaque inspection turn [14] checked|broker ready|killed and reaped' "$out/run.log"
python3 -I - "$state" "$out" "$recipient" <<'PY'
import hashlib,json,pathlib,sqlite3,sys
state,out=map(pathlib.Path,sys.argv[1:3])
local=bool(sys.argv[3])
expected=b'Behavioral specification\nProcess exit status: 77\nStandard output: empty\nStandard error: empty\n'
single_line=expected.rstrip(b'\n').replace(b'\n', b'; ')+b'\n'
raw=(out/'run.log').read_bytes()
assert raw.count(b'broker ready in')==1 and b'opaque-elf-never-model-visible' not in raw
assert (b'Completed local Native observation execution' if local else b'Pinned loopback opaque inspection turn 4 checked.') in raw
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    assert db.execute('SELECT requester,catalog_key,state FROM hangar_environment_requests').fetchall()==[('worker','inspect.elf-main','applied')]
    assert db.execute('SELECT count(*) FROM repository_opaque_disclosures').fetchone()==(1,)
    assert db.execute('SELECT count(*) FROM inference_requests').fetchone()==(0 if local else 4,)
    outcome=db.execute('SELECT contents FROM completed_artifacts JOIN artifact_objects USING(digest)').fetchone()
    assert outcome==(expected,) or local and outcome==(single_line,), outcome
    if local:
        review=(out/'local.review').read_bytes()
        assert b'reviewed-binary.elf' not in review and b'opaque-elf-never-model-visible' not in review
        first=json.loads(review)['first_prompt'].encode()
        receipts=db.execute("""SELECT phase,execution,hex(review_digest),hex(prompt_digest),input_tokens,output_tokens
            FROM repository_local_disclosures ORDER BY phase""").fetchall()
        assert [row[0] for row in receipts]==[1,2] and receipts[0][1]==receipts[1][1]
        assert all(row[2].lower()==hashlib.sha256(review).hexdigest() and 0<row[4]+row[5]<=8192 for row in receipts)
        assert receipts[0][3].lower()==hashlib.sha256(first).hexdigest() and receipts[0][3]!=receipts[1][3]
assert not any(p.is_socket() for p in state.rglob('*'))
print('PASS shared Native ELF analysis derived the expected synthetic exit specification.')
PY

python3 -I - "$state" "$out" <<'PY'
import json,pathlib,sqlite3,sys,time
state,out=map(pathlib.Path,sys.argv[1:])
def save(name, body):
    (out/name).write_text(json.dumps(body))
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    producer, spec = db.execute('''SELECT e.id, o.contents FROM executions e
        JOIN completed_artifacts a ON a.execution=e.id JOIN artifact_objects o USING(digest)
        WHERE e.assignment=7310''').fetchone()
save('implementation-source.json',dict(program='Synthetic',cell='Implementation',file='fixture.rs',revision=1,contents='fn main() {}\n'))
base=dict(program='Synthetic',cell='Implementation',brief='Implement only the released process behavior in Rust.',
    output='src/fixture.rs',output_revision=2,inputs=[dict(name='fixture.rs',path='src/fixture.rs',revision=1)])
for assignment in (7311,7312,7313):
    save(f'{assignment}.json',dict(base,assignment=assignment))
save('spec-clearance.json',dict(source_execution=producer,recipient_assignment=7311,first_line=1,line_count=len(spec.splitlines()),
    purpose='Release only the derived synthetic process behavior',expires_at=int(time.time())+300))
PY
"$a" source publish-named "$state" "$out/implementation-source.json"
for id in 7311 7312 7313; do
    "$a" assign repository-preview "$state" "$out/$id.json" >"$out/$id.review"
    "$a" assign repository-approve "$state" "$out/$id.json" "$out/$id.review"
done
"$a" clearance repository-preview "$state" "$out/spec-clearance.json" >"$out/spec-clearance.review"
if grep -Eq 'reviewed-binary.elf|opaque-elf-never-model-visible|return 0x' "$out/spec-clearance.review"; then exit 72; fi
"$a" clearance repository-approve "$state" "$out/spec-clearance.json" "$out/spec-clearance.review" >"$out/spec-clearance.approved"
approval=$(awk '/^Approved repository Clearance /{print $4}' "$out/spec-clearance.approved")
"$a" clearance repository-check "$state" 7311 "$approval" >"$out/spec-delivery.log" 2>&1
for tuple in 'correct 7312' 'mismatch 7313'; do
    read -r kind id <<<"$tuple"
    "$a" clearance implementation-preview "$state" "$approval" "$id" >"$out/$kind-release.review"
    "$a" clearance implementation-approve "$state" "$approval" "$id" "$out/$kind-release.review"
    if [[ -n $recipient && $kind == correct ]]; then
        python3 -I - "$recipient" "$out" <<'PY'
import json,pathlib,sys
draft,out=map(pathlib.Path,sys.argv[1:])
body=json.loads(draft.read_bytes())
body['expires_at']=json.loads((out/'spec-clearance.json').read_bytes())['expires_at']
(out/'implementation-recipient.json').write_text(json.dumps(body))
PY
        draft="$out/implementation-recipient.json"
        "$a" assign repository-local-preview "$state" "$id" "$draft" >"$out/implementation-recipient.review"
        "$a" assign repository-local-run "$state" "$id" "$draft" "$out/implementation-recipient.review" >"$out/$kind-implementation.log" 2>&1
        grep -F 'Completed local Native Implementation execution' "$out/$kind-implementation.log"
        if "$a" assign repository-local-run "$state" "$id" "$draft" "$out/implementation-recipient.review" >"$out/implementation-replay.log" 2>&1; then exit 76; fi
        grep -F 'local repository inference review was already used' "$out/implementation-replay.log"
        continue
    fi
    flags=()
    if [[ $kind == mismatch ]]; then flags+=(--mismatch); fi
    "$a" poc repository-implement-spec "$state" "$id" "${flags[@]}" >"$out/$kind-implementation.log" 2>&1
    grep -F 'Pinned loopback implementation turn 2 checked.' "$out/$kind-implementation.log"
done

python3 -I - "$state" "$out" "$recipient" <<'PY'
import hashlib,json,pathlib,sqlite3,sys,time
state,out=map(pathlib.Path,sys.argv[1:3])
local=bool(sys.argv[3])
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    for kind,assignment in [('correct',7312),('mismatch',7313)]:
        execution,=db.execute('SELECT execution FROM repository_implementation_attempts WHERE assignment=?',(assignment,)).fetchone()
        assert db.execute('SELECT cell FROM artifact_cell_restrictions WHERE execution=? ORDER BY cell',(execution,)).fetchall()==[('Implementation',),('Research',)]
        assert db.execute('SELECT count(*) FROM repository_opaque_disclosures WHERE execution=?',(execution,)).fetchone()==(0,)
        if local and kind=='correct':
            review=(out/'implementation-recipient.review').read_bytes()
            prompt=json.loads(review)['exact_prompt']
            value=json.loads(prompt)
            assert set(value)=={'brief','approved_spec','instruction'}
            spec,=db.execute('''SELECT o.contents FROM executions e JOIN completed_artifacts a
                ON a.execution=e.id JOIN artifact_objects o USING(digest) WHERE e.assignment=7310''').fetchone()
            assert value['approved_spec'].encode()==spec
            assert b'opaque-elf-never-model-visible' not in review and b'reviewed-binary.elf' not in review
            pin,prompt_pin,result_pin,artifact,turns=db.execute('''SELECT l.recipient_review,d.prompt_digest,
                l.result_digest,a.digest,d.input_tokens+d.output_tokens FROM repository_local_implementation l
                JOIN repository_local_disclosures d USING(execution) JOIN completed_artifacts a USING(execution)
                WHERE l.execution=?''',(execution,)).fetchone()
            assert pin==hashlib.sha256(review).digest() and prompt_pin==hashlib.sha256(prompt.encode()).digest()
            assert result_pin==artifact and 0<turns<=8192
            assert db.execute('SELECT count(*) FROM inference_requests WHERE execution=?',(execution,)).fetchone()==(0,)
        # Known from the authored synthetic fixture, independently of either model.
        oracle=dict(argv=[],stdin=[],expected_stdout_bytes=0,
                    expected_stdout_sha256=hashlib.sha256(b'').hexdigest(),expected_exit=77)
        draft=dict(program='Synthetic',nonce=f'{assignment:032x}',expires_at=int(time.time())+300,
                   entry='src/fixture.rs',inputs=[dict(path='src/fixture.rs',execution=execution)],oracle=oracle)
        (out/f'{kind}-oracle.json').write_text(json.dumps(draft))
PY
for kind in correct mismatch; do
    "$a" integrate repository-preview "$state" "$out/$kind-oracle.json" >"$out/$kind-oracle.review"
    "$a" integrate repository-approve "$state" "$out/$kind-oracle.json" "$out/$kind-oracle.review" >"$out/$kind-oracle.approved"
    id=$(sed -nE 's/^Approved Repository Assembly ([1-9][0-9]*)\.$/\1/p' "$out/$kind-oracle.approved")
    [[ $id =~ ^[1-9][0-9]*$ ]]
    if [[ $kind == correct ]]; then
        "$a" integrate repository-run "$state" "$out/$kind-oracle.json" "$id" >"$out/$kind-oracle.log" 2>&1
        grep -F 'Director-verified transcript pass' "$out/$kind-oracle.log"
    else
        if "$a" integrate repository-run "$state" "$out/$kind-oracle.json" "$id" >"$out/$kind-oracle.log" 2>&1; then exit 73; fi
        grep -F 'did not match the reviewed Oracle transcript' "$out/$kind-oracle.log"
    fi
done
python3 -I - "$state" <<'PY'
import pathlib,sqlite3,sys
state=pathlib.Path(sys.argv[1])
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    assert db.execute('SELECT outcome FROM repository_assembly_oracle_results ORDER BY run').fetchall()==[('oracle-pass',),('oracle-mismatch',)]
assert not any(p.is_socket() for p in state.rglob('*'))
PY
printf '%s\n' 'PASS ELF spec-only release and separate Assembly acceptance and mismatch.'

# Each static operation gets its own ordinary reviewed Assignment. The
# worker cannot substitute one query for another on the opaque channel.
python3 -I - "$out" <<'PY'
import json,pathlib,sys
out=pathlib.Path(sys.argv[1])
base=json.loads((out/'draft.json').read_bytes())
for kind,ident in [('metadata',7314),('imports',7315)]:
    draft=dict(base,assignment=ident,oci_preapproved_tool=f'inspect.elf-{kind}',
               brief=f'Observe the reviewed synthetic ELF {kind} only.')
    (out/f'{kind}.json').write_text(json.dumps(draft))
PY
for mode in metadata imports; do
    if [[ $mode == metadata ]]; then id=7314; else id=7315; fi
    "$a" assign repository-preview "$state" "$out/$mode.json" >"$out/$mode.review"
    "$a" assign repository-approve "$state" "$out/$mode.json" "$out/$mode.review"
    "$a" poc repository-observe-opaque "$state" "$id" >"$out/$mode-run.log" 2>&1
    grep -F "activated reviewed environment tool inspect.elf-$mode" "$out/$mode-run.log"
done
python3 -I - "$state" <<'PY'
import pathlib,sqlite3,sys
state=pathlib.Path(sys.argv[1])
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    actual=db.execute("""
        SELECT e.assignment, h.catalog_key, h.state, o.contents FROM executions e
        JOIN hangar_environment_requests h ON h.execution=e.id
        JOIN completed_artifacts a ON a.execution=e.id JOIN artifact_objects o USING(digest)
        WHERE e.assignment IN (7314,7315) ORDER BY e.assignment
    """).fetchall()
    assert actual==[
        (7314,'inspect.elf-metadata','applied',b'ELF metadata\nArchitecture: x86\nBits: 64\n'),
        (7315,'inspect.elf-imports','applied',b'ELF imports\n__libc_start_main\n'),
    ], actual
assert not any(p.is_socket() for p in state.rglob('*'))
PY
printf '%s\n' 'PASS reviewed metadata and import observations through their own shared profiles.'
