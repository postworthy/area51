#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 5 ]]; then
    printf '%s\n' 'Usage: smoke-oci-package-cutover.sh INSTALLED_AREA51 OCI_LAYOUT UNPACKER SHA256 NEW_OUTPUT' >&2
    exit 64
fi
a=$1 layout=$2 unpacker=$3 pin=$4 out=$5
ops=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
bash "$ops/smoke-oci-package-preparation.sh" "$a" "$layout" "$unpacker" "$pin" "$out"
out=$(cd -- "$out" && pwd -P)
state="$out/state"
read -r prepared _ < <(sha256sum "$out/packages.review")
read -r parent _ < <(sha256sum "$out/catalog.review")
expiry=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["expires_at"])' "$out/packages.review")
"$a" image package-catalog-preview "$state" Synthetic Build "$prepared" "$expiry" >"$out/packaged.review"
"$a" image package-catalog-approve "$state" Synthetic Build "$prepared" "$expiry" "$out/packaged.review"
read -r derived _ < <(sha256sum "$out/packaged.review")
python3 -I - "$out" "$parent" <<'PY'
import json,pathlib,sys
out=pathlib.Path(sys.argv[1])
def save(name,data):
    (out/name).write_text(json.dumps(data))
save('source.json',dict(program='Synthetic',cell='Build',file='fixture.rs',revision=1,contents='fn main() {}\n'))
for id in (8430,8431):
    save(f'{id}.json',dict(assignment=id,program='Synthetic',cell='Build',
        brief='Resume the exact staged edit after applying the reviewed package base.',
        inputs=[dict(name='fixture.rs',revision=1,path='src/fixture.rs')],
        output='src/fixture.rs',output_revision=2,oci_catalog_review=sys.argv[2]))
(out/'replacement.rs').write_text('fn main() { println!("resumed"); }\n')
(out/'note.txt').write_text('Verify the prepared source edit after moving to the reviewed package base.')
PY
"$a" source publish-named "$state" "$out/source.json"
for id in 8430 8431; do
    "$a" assign repository-preview "$state" "$out/$id.json" >"$out/$id.review"
    "$a" assign repository-approve "$state" "$out/$id.json" "$out/$id.review"
done
"$a" poc repository-model-cutover "$state" 8430 "$derived" "$out/replacement.rs" "$out/note.txt" >"$out/8430.run" 2>&1
if "$a" poc repository-model-cutover "$state" 8431 "$derived" "$out/replacement.rs" "$out/note.txt" --revoke-target-before-restore >"$out/8431.run" 2>&1; then exit 70; fi
"$a" hangar recovery-list "$state" >"$out/recovery-list.json"
seal=$(python3 -I -c 'import json,sys; rows=json.load(open(sys.argv[1])); assert len(rows)==1; print(rows[0]["seal"])' "$out/recovery-list.json")
"$a" hangar recover "$state" 3 "$seal" "$out/private-recovery.json"
python3 -I - "$out" "$derived" <<'PY'
import base64,hashlib,json,pathlib,sqlite3,stat,sys
out=pathlib.Path(sys.argv[1])
catalog=json.loads((out/'packaged.review').read_bytes())
disk=catalog['disk_sha256']
assert catalog['manifest']==json.loads((out/'catalog.review').read_bytes())['manifest']
log=(out/'8430.run').read_text()
events=('Started repository execution 1','Pinned loopback Native cutover turn 3 checked.',
        'Retired predecessor execution 1','Started repository execution 2',
        'Restored the sealed Native checkpoint on execution 2','Pinned loopback Native cutover turn 4 checked.',
        'Repository execution 2 published')
positions=list(map(log.index,events))
assert positions==sorted(positions) and log.count('broker ready in')==2
expected=(out/'replacement.rs').read_bytes()
assert hashlib.sha256(expected).hexdigest() in log
failed=(out/'8431.run').read_text()
assert 'Revoked synthetic OCI catalog review' in failed and 'no current exact OCI approval' in failed
assert 'Started repository execution 4' not in failed and failed.count('broker ready in')==1
assert 'Retired predecessor execution 3' in failed
recovery=json.loads((out/'private-recovery.json').read_bytes())
assert stat.S_IMODE((out/'private-recovery.json').stat().st_mode)==0o600
assert recovery['continuation_note']==(out/'note.txt').read_text()
assert len(recovery['files'])==1 and recovery['files'][0]['path']=='src/fixture.rs'
assert base64.b64decode(recovery['files'][0]['contents_base64'])==expected
with sqlite3.connect((out/'state'/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    for id,predecessor,successor,status in ((8430,1,2,'applied'),(8431,3,None,'failed')):
        row=db.execute('''SELECT q.state,q.selection,old.execution,new.execution
                          FROM hangar_environment_requests q
                          JOIN hangar_cutover_reaps old USING(request)
                          LEFT JOIN hangar_cutover_successors new USING(request)
                          WHERE q.assignment=? AND q.requester='worker' ''',(id,)).fetchone()
        assert row and row[0]==status and row[2:]==(predecessor,successor),row
        selection=json.loads(row[1])
        assert bytes(selection['base']).hex()==disk
        assert bytes(selection['configuration']).hex()==sys.argv[2]
        assert len(selection['objects'])==1 and bytes(selection['objects'][0]['digest']).hex()==disk
    assert db.execute('SELECT assignment FROM executions ORDER BY id').fetchall()==[(8430,),(8430,),(8431,)]
    assert db.execute('SELECT execution FROM repository_inference_cutover_dispatches').fetchall()==[(2,)]
assert not any(path.is_socket() for path in (out/'state').rglob('*'))
PY
printf '%s\n' 'PASS worker-staged Linux cutover to a packaged base and private recovery after a revoked target.'
