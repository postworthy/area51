#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 5 && $# != 6 ]]; then
    echo 'Usage: smoke-native-cutover.sh AREA51 SOURCE_LAYOUT UNPACKER_OR_TOOLS_DISK SHA256 NEW_OUTPUT [--model|--restage|--revoke-target-before-restore|--staged-only]' >&2
    exit 64
fi
a=$(realpath -- "$1")
layout=$(realpath -- "$2")
unpacker=$(realpath -- "$3")
pin=$4
mode=${6:-}
case "$mode" in
  ""|--model|--restage|--revoke-target-before-restore|--staged-only) ;;
  *) exit 64 ;;
esac
case "$(uname -sm)" in
  'Linux x86_64') platform=linux/amd64; digest=(sha256sum) ;;
  'Darwin arm64') platform=linux/arm64; digest=(shasum -a 256) ;;
  *) exit 64 ;;
esac
mkdir -m 700 -- "$5"
out=$(cd -- "$5" && pwd -P)
state=$(mktemp -d /tmp/a51-native-cutover-state.XXXXXX)/state
printf '%s\n' "$state" >"$out/state.path"
python3 -I - "$layout" "$out" <<'PY'
import copy,gzip,hashlib,io,json,pathlib,shutil,sys,tarfile
old,out=map(pathlib.Path,sys.argv[1:])
new=out/'target-layout'
shutil.copytree(old,new)
def get(d):
    return json.loads((new/'blobs'/'sha256'/d['digest'].split(':')[1]).read_bytes())
def put(media, body):
    sha=hashlib.sha256(body).hexdigest()
    target=new/'blobs'/'sha256'/sha
    if target.exists():
        assert target.read_bytes()==body
    else:
        target.write_bytes(body)
    return dict(mediaType=media,digest=f'sha256:{sha}',size=len(body))
index=json.loads((new/'index.json').read_bytes())
assert len(index['manifests'])==1
manifest=get(index['manifests'][0])
config=get(manifest['config'])
raw=io.BytesIO()
with tarfile.open(fileobj=raw,mode='w',format=tarfile.USTAR_FORMAT) as archive:
    name=tarfile.TarInfo('etc/area51-cutover-fixture')
    content=b'AREA51 synthetic successor root\n'
    name.size=len(content)
    name.mode=0o444
    archive.addfile(name,io.BytesIO(content))
layer=raw.getvalue()
config['rootfs']['diff_ids'].append('sha256:'+hashlib.sha256(layer).hexdigest())
config.setdefault('history',[]).append(dict(created_by='AREA51 offline synthetic fixture'))
encode=lambda value: json.dumps(value,separators=(',',':'),sort_keys=True).encode()
manifest['config']=put(manifest['config']['mediaType'],encode(config))
manifest['layers'].append(put(manifest['layers'][0]['mediaType'],gzip.compress(layer,mtime=0)))
target=put(index['manifests'][0]['mediaType'],encode(manifest))
target['platform']=copy.deepcopy(index['manifests'][0]['platform'])
target['annotations']={'org.opencontainers.image.ref.name':'cutover-fixture'}
index['manifests']=[target]
(new/'index.json').unlink()
(new/'index.json').write_bytes(encode(index))
base="fn main() {}\n"
(out/'source.json').write_text(json.dumps(dict(program='Synthetic',cell='Build',file='fixture.rs',revision=1,contents=base)))
(out/'replacement.rs').write_text('fn main() { println!("resumed"); }\n')
(out/'note.txt').write_text('Verify the prepared source edit after moving to the reviewed base.')
PY
from=$(jq -er '.manifests[0].digest' "$layout/index.json")
to=$(jq -er '.manifests[0].digest' "$out/target-layout/index.json")
[[ "$from" != "$to" ]]
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Build
"$a" image source-policy "$state" offline-only
"$a" image offline-allowlist "$state" --set "$from" "$to"
expires=$(( $(date +%s) + 1800 ))
for role in origin target; do
    if [[ "$role" == origin ]]; then
        selector=$from
        selected_layout=$layout
    else
        selector=$to
        selected_layout="$out/target-layout"
    fi
    "$a" image import-layout "$state" "$selected_layout" "$selector" "$platform" >"$out/$role.import"
    if [[ $platform == linux/arm64 ]]; then
        read -r actual _ < <("${digest[@]}" "$unpacker")
        [[ $actual == "$pin" ]]
        "$a" image materialize-apple "$state" Synthetic Build "$selector" "$unpacker" >"$out/$role.materialize" 2>&1
        sed -n '/^{/,$p' "$out/$role.materialize" >"$out/$role.disk"
    else
        "$a" image materialize "$state" "$selector" "$platform" "$unpacker" "sha256:$pin" >"$out/$role.disk"
    fi
    "$a" image catalog-preview "$state" Synthetic Build "$selector" "$platform" "$expires" >"$out/$role.review"
    "$a" image catalog-approve "$state" Synthetic Build "$selector" "$platform" "$expires" "$out/$role.review"
done
[[ $(jq -er '.disk_sha256' "$out/origin.disk") != "$(jq -er '.disk_sha256' "$out/target.disk")" ]]
read -r prior _ < <("${digest[@]}" "$out/origin.review")
read -r next _ < <("${digest[@]}" "$out/target.review")
jq -n --arg prior "$prior" \
  '{assignment:4010,program:"Synthetic",cell:"Build",brief:"Resume the staged edit after a reviewed OCI cutover.",
    inputs:[{path:"src/fixture.rs",name:"fixture.rs",revision:1}],output:"src/fixture.rs",output_revision:2,
    oci_catalog_review:$prior}' >"$out/assignment.json"
"$a" source publish-named "$state" "$out/source.json"
"$a" assign repository-preview "$state" "$out/assignment.json" >"$out/assignment.review"
"$a" assign repository-approve "$state" "$out/assignment.json" "$out/assignment.review"
if "$a" poc repository-base-cutover "$state" 4010 "$prior" "$out/replacement.rs" "$out/note.txt" >"$out/same-base.log" 2>&1; then
    exit 5
fi
grep -F 'requires a different reviewed image and disk' "$out/same-base.log"
case "$mode" in
  --model)
    "$a" poc repository-model-cutover "$state" 4010 "$next" "$out/replacement.rs" "$out/note.txt" >"$out/cutover.log" 2>&1 ;;
  --restage)
    "$a" poc repository-model-cutover "$state" 4010 "$next" "$out/replacement.rs" "$out/note.txt" "$mode" >"$out/cutover.log" 2>&1 ;;
  --revoke-target-before-restore|--staged-only)
    if "$a" poc repository-model-cutover "$state" 4010 "$next" "$out/replacement.rs" "$out/note.txt" "$mode" >"$out/cutover.log" 2>&1; then
        echo 'Unexpectedly completed interrupted cutover' >&2
        exit 5
    fi
    "$a" hangar recovery-list "$state" >"$out/recovery-list.json"
    seal=$(jq -er 'if length==1 then .[0].seal else error("expected one recoverable checkpoint") end' "$out/recovery-list.json")
    if "$a" hangar recover "$state" 2 "$seal" "$out/wrong-execution.json" >"$out/wrong-execution.log" 2>&1; then
        exit 5
    fi
    test ! -e "$out/wrong-execution.json"
    "$a" hangar recover "$state" 1 "$seal" "$out/private-export.json"
    if "$a" hangar recover "$state" 1 "$seal" "$out/private-export.json" >"$out/overwrite.log" 2>&1; then
        exit 5
    fi ;;
  "")
    "$a" poc repository-base-cutover "$state" 4010 "$next" "$out/replacement.rs" "$out/note.txt" >"$out/cutover.log" 2>&1 ;;
esac
python3 -I - "$state" "$out" "$from" "$to" "$mode" "$platform" <<'PY'
import base64,hashlib,json,pathlib,sqlite3,stat,sys
state,out=map(pathlib.Path,sys.argv[1:3])
log=(out/'cutover.log').read_text()
mode=sys.argv[5]
if mode in ('--revoke-target-before-restore','--staged-only'):
    revoked=mode=='--revoke-target-before-restore'
    assert 'Pinned loopback Native cutover turn 3 checked.' in log
    assert 'Restored the sealed' not in log and 'published' not in log
    assert 'Started repository execution 2' not in log
    assert ('Retired predecessor execution 1' in log)==revoked
    if revoked:
        assert 'Revoked synthetic OCI catalog review' in log
        assert 'no current exact OCI approval' in log
    else:
        assert 'did not explicitly trigger' in log
    only=json.loads((out/'recovery-list.json').read_bytes())[0]
    assert only['status']==('admission' if revoked else 'not_triggered')
    assert only['execution']==1 and only['assignment']==4010
    exported=out/'private-export.json'
    data=json.loads(exported.read_bytes())
    assert stat.S_IMODE(exported.stat().st_mode)==0o600
    assert data['seal']==only['seal'] and data['continuation_note']==(out/'note.txt').read_text()
    assert len(data['files'])==1 and data['files'][0]['path']=='src/fixture.rs'
    assert base64.b64decode(data['files'][0]['contents_base64'])==(out/'replacement.rs').read_bytes()
    with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute("SELECT state FROM hangar_environment_requests").fetchall()==[('failed',)]
        assert db.execute("SELECT execution FROM inference_requests ORDER BY id").fetchall()==[(1,)]*3
        assert db.execute("SELECT count(*) FROM repository_inference_cutover_dispatches").fetchone()==(0,)
        assert db.execute("SELECT count(*) FROM hangar_cutover_reaps").fetchone()==(int(revoked),)
        assert db.execute("SELECT count(*) FROM hangar_cutover_successors WHERE execution IS NOT NULL").fetchone()==(0,)
    assert not any(p.is_socket() for p in state.rglob("*"))
    print('PASS installed Native cutover: no successor or disclosure, exact private recovery.')
    sys.exit(0)
events=[f'Mounted reviewed read-only OCI backing {sys.argv[3]}','Started repository execution 1',
        'Retired predecessor execution 1',f'Mounted reviewed read-only OCI backing {sys.argv[4]}',
        'Started repository execution 2','Restored the sealed Native checkpoint on execution 2',
        'Repository execution 2 published']
positions=[log.index(event) for event in events]
assert positions==sorted(positions)
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    assert db.execute('SELECT e.id,e.assignment,r.outcome FROM executions e JOIN director_execution_runs r ON e.id=r.execution ORDER BY e.id').fetchall()==[(1,4010,'stopped'),(2,4010,'completed')]
    row=db.execute('SELECT q.state,q.selection,old.execution,new.execution,new.restored_at FROM hangar_environment_requests q JOIN hangar_cutover_reaps old USING(request) JOIN hangar_cutover_successors new USING(request)').fetchone()
    assert row[0]=='applied' and row[2:4]==(1,2) and row[4] is not None
    assert json.loads(row[1])['platform']==('linux-amd64' if sys.argv[6]=='linux/amd64' else 'linux-arm64')
    assert bytes(json.loads(row[1])['base']).hex()==sys.argv[4].split(':')[1]
    if mode in ('--model','--restage'):
        turns=6 if mode=='--restage' else 4
        assert log.index(f'Pinned loopback Native cutover turn {turns} checked.') > positions[5]
        assert db.execute('SELECT count(*) FROM hangar_cutover_checkpoints').fetchone()==(2 if mode=='--restage' else 1,)
        assert db.execute('SELECT requester FROM hangar_environment_requests').fetchone()==('worker',)
        assert db.execute('SELECT execution FROM inference_bindings').fetchall()==[(1,)]
        assert db.execute('SELECT q.execution,COALESCE(d.execution,q.execution),c.input_tokens,c.output_tokens FROM inference_requests q JOIN inference_completions c ON c.request=q.id LEFT JOIN repository_inference_cutover_dispatches d ON d.receipt=q.id ORDER BY q.id').fetchall()==[(1,1,11,7)]*(turns-1)+[(1,2,11,7)]
    else:
        assert db.execute('SELECT count(*) FROM inference_requests').fetchone()==(0,)
    expected=hashlib.sha256((out/'replacement.rs').read_bytes()).hexdigest()
    assert expected in log
assert not any(p.is_socket() for p in state.rglob("*"))
print('PASS installed Native cutover: predecessor reaped before different reviewed OCI base, exact staged edit resumed, same Assignment.')
PY
