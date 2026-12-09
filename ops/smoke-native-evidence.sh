#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 4 ]]; then
    echo 'Usage: smoke-native-evidence.sh INSTALLED_AREA51 SYNTHETIC_INVOCATION_OUTPUT NEW_OUTPUT LOCAL_RECIPIENT_JSON' >&2
    exit 64
fi
a=$1 baseline=$2 out=$3 recipient=$4
state="$baseline/state"
mkdir -m 700 "$out"
"$a" init "$state" >"$out/init.log"
"$a" cell create "$state" Synthetic EvidenceSibling >"$out/cell.log"
python3 -I - "$state" "$out" "$recipient" <<'PY'
import json,pathlib,sqlite3,sys,time
state,out,recipient=map(pathlib.Path,sys.argv[1:])
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    ids=dict(db.execute('SELECT assignment,id FROM executions JOIN repository_invocation_results ON execution=id').fetchall())
assert set((8410,8411)) <= set(ids)
def save(name,body):
    (out/name).write_text(json.dumps(body))
src=dict(program='Synthetic',cell='Research',file='evidence.txt',revision=1,contents='Pending evidence.\n')
for cell in ['Research','EvidenceSibling']:
    save(f'source-{cell}.json',dict(src,cell=cell))
base=dict(program='Synthetic',cell='Research',
    inputs=[dict(name='evidence.txt',path='evidence.txt',revision=1)],
    output='evidence.txt',output_revision=2)
save('producer.json',dict(base,assignment=8450,brief='Record independent approved engineering evidence.'))
brief=('Synthesize the evidence into three short lines. State the numeric exit status of the first '
       'invocation, the rejection reason of the second, and the quoted identifier from the text note.')
save('synthesis.json',dict(base,assignment=8451,brief=brief))
save('crossed.json',dict(base,assignment=8452,cell='EvidenceSibling',brief=brief))
(out/'producer.txt').write_text('Independent approved fixture identifier: copper-bird-17.\n')
draft=json.loads(recipient.read_bytes())
draft.update(expires_at=int(time.time())+800,evidence=[
    dict(kind='invocation',execution=ids[8410],include_stdout=False,include_stderr=False),
    dict(kind='invocation',execution=ids[8411],include_stdout=False,include_stderr=False),
])
save('recipient-unfinished.json',draft)
PY
for cell in Research EvidenceSibling; do
    "$a" source publish-named "$state" "$out/source-$cell.json"
done
for mode in producer synthesis crossed; do
    "$a" assign repository-preview "$state" "$out/$mode.json" >"$out/$mode.review"
    "$a" assign repository-approve "$state" "$out/$mode.json" "$out/$mode.review"
done
"$a" poc repository-native "$state" 8450 "$out/producer.txt" >"$out/producer.log" 2>&1
python3 -I - "$state" "$out" <<'PY'
import json,pathlib,sqlite3,sys
state,out=map(pathlib.Path,sys.argv[1:])
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    ident,=db.execute('SELECT id FROM executions WHERE assignment=8450').fetchone()
body=json.loads((out/'recipient-unfinished.json').read_bytes())
body['evidence'].append(dict(kind='text_artifact',execution=ident))
(out/'recipient.json').write_text(json.dumps(body))
PY
if "$a" assign repository-local-preview "$state" 8452 "$out/recipient.json" >"$out/crossed.log" 2>&1; then exit 70; fi
grep -F 'evidence is unavailable in the exact recipient Cell' "$out/crossed.log"
"$a" assign repository-local-preview "$state" 8451 "$out/recipient.json" >"$out/recipient.review"
python3 -I - "$out" <<'PY'
import json,pathlib,sys
out=pathlib.Path(sys.argv[1])
review=json.loads((out/'recipient.review').read_bytes())
prompt=json.loads(review['exact_prompt'])
assert prompt['evidence']==[
    {'kind':'invocation','exit_code':77},
    {'kind':'invocation','rejection':'deadline'},
    {'kind':'text_artifact','text':'Independent approved fixture identifier: copper-bird-17.\n'},
],prompt
assert len(review['evidence_provenance'])==3
assert set(prompt)=={'brief','instruction','evidence'}
assert not any(marker in review['exact_prompt'] for marker in ['ff0007','two words','synthetic.elf','source_sha256'])
body=json.loads((out/'recipient.json').read_bytes())
body['evidence'][0]['include_stdout']=True
(out/'changed-recipient.json').write_text(json.dumps(body))
PY
if "$a" assign repository-local-run "$state" 8451 "$out/changed-recipient.json" "$out/recipient.review" >"$out/changed.log" 2>&1; then exit 71; fi
grep -F 'local recipient review no longer matches the exact inputs' "$out/changed.log"
"$a" assign repository-local-run "$state" 8451 "$out/recipient.json" "$out/recipient.review" >"$out/synthesis.log" 2>&1
grep -F 'Completed local Native evidence synthesis execution' "$out/synthesis.log"
if "$a" assign repository-local-run "$state" 8451 "$out/recipient.json" "$out/recipient.review" >"$out/replay.log" 2>&1; then exit 72; fi
grep -F 'local repository inference review was already used' "$out/replay.log"
python3 -I - "$state" "$out" <<'PY'
import hashlib,json,pathlib,sqlite3,sys
state,out=map(pathlib.Path,sys.argv[1:])
review=(out/'recipient.review').read_bytes()
prompt=json.loads(review)['exact_prompt'].encode()
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    ident,=db.execute('SELECT id FROM executions WHERE assignment=8451').fetchone()
    marker,prompt_pin,output,artifact,content=db.execute('''SELECT l.recipient_review,d.prompt_digest,l.output_digest,a.digest,o.contents
        FROM repository_evidence_runs l JOIN repository_local_disclosures d USING(execution)
        JOIN completed_artifacts a USING(execution) JOIN artifact_objects o ON o.digest=a.digest
        WHERE l.execution=? AND d.phase=1 AND d.input_tokens IS NOT NULL''',(ident,)).fetchone()
    assert (marker,prompt_pin)==(hashlib.sha256(review).digest(),hashlib.sha256(prompt).digest())
    assert output==artifact and all(byte in content.lower() for byte in (b'77',b'deadline',b'copper-bird-17')),content
    assert db.execute('SELECT count(*) FROM repository_opaque_disclosures WHERE execution=?',(ident,)).fetchone()==(0,)
    assert db.execute('SELECT count(*) FROM inference_requests WHERE execution=?',(ident,)).fetchone()==(0,)
    assert db.execute('SELECT program,cell FROM artifact_cell_restrictions WHERE execution=?',(ident,)).fetchall()==[('Synthetic','Research')]
assert not any(p.is_socket() for p in state.rglob('*'))
print('PASS exact mixed evidence, omitted streams, scoped offline synthesis and isolated publication')
PY
