#!/usr/bin/env bash
# Pinned loopback model evidence for reviewed v5 Native and Assembly guests.
set -euo pipefail
umask 077
if [[ $# != 4 || $1 != /* || $4 != /* ]]; then
    printf 'usage: %s <absolute-synthetic-archive> <archive-sha256> <source-sha256> <new-absolute-evidence-directory>\n' "$0" >&2
    exit 2
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
archive=$1
archive_sha=$2
source_sha=$3
root=$4
mkdir -m 700 -- "$root"
cd "$root"
bash "$repo/ops/package-synthetic.sh" install "$archive" "$root/installed" "$archive_sha" "$source_sha"
area="$root/installed/area51"
state="$root/director"
"$area" init "$state"
"$area" program create "$state" "Patch qualification"
"$area" cell create "$state" "Patch qualification" "One Cell"
mkdir -p checkout/src
python3 -I - <<'PY'
import hashlib, json
from pathlib import Path
def store(name, payload):
    Path(name).write_text(json.dumps(payload))
visible = 'VISIBLE-PATCH-SOURCE-41'
hidden = 'HIDDEN-PATCH-RANGE-CANARY'
sibling = 'UNGRANTED-SIBLING-CANARY'
old_transcript = 'OLD-ASSIGNMENT-TRANSCRIPT-CANARY'
head = f'// {visible}\npub fn answer() -> u8 {{ 41 }}\n#[cfg(test)] mod tests;\n// {hidden}\n'.encode()
source = head + b'//' + b'x' * (1024 * 1024 - len(head) - 3) + b'\n'
test = b'#[test] fn prior() { assert!(super::answer() > 0); }\n'
files = {
    'src/lib.rs':source, 'src/tests.rs':test,
    'five/entry.rs':b'mod loader; mod validator; mod cli; #[cfg(test)] mod tests;\n',
    'five/loader.rs':b'// VISIBLE-LOADER-FIELD-41\npub fn load() -> u32 { 41 }\n',
    'five/validator.rs':b'pub fn valid(n: u32) -> bool { n == 41 }\n',
    'five/cli.rs':b'pub fn summary() -> &\'static str { "mode=41" }\n',
    'five/tests.rs':b'#[test] fn coordinated() { assert_eq!(super::loader::load(), 41); assert!(super::validator::valid(41)); assert_eq!(super::cli::summary(), "mode=41"); }\n',
    'five/README.md':b'The mode field defaults to 41.\n',
    'five/sibling.rs':f'// {sibling}\n'.encode(),
}
def rows(paths):
    return [{'path':p,'name':p.lower().replace('/', '-'),'revision':1} for p in sorted(paths)]
store('checkout.json', {'program':'Patch qualification','cell':'One Cell','files':rows(files)})
for p, body in files.items():
    (Path('checkout') / p).parent.mkdir(parents=True, exist_ok=True)
    (Path('checkout') / p).write_bytes(body)
five_writes = [p for p in files if p.startswith('five/') and p not in ('five/sibling.rs', 'five/entry.rs')]
for number in [8311, 8312, 8313, 8314, 8315]:
    writes = five_writes if number >= 8314 else ['src/lib.rs', 'src/tests.rs']
    inputs = [*writes, 'five/entry.rs'] if number >= 8314 else writes
    store(f'{number}.draft', {
      'assignment':number,'program':'Patch qualification','cell':'One Cell',
      'brief':'Update the exact synthetic return value and add a regression test.'
              + (f' Synthetic old transcript marker {old_transcript}.' if number == 8311 else ''),
      'paged_model_input_bytes':512,'inputs':rows(inputs),
      'patch':{'writes':[{'path':p,'base_revision':1,'output_revision':2} for p in sorted(writes)],
               'initial_edit_bytes':16,'max_edit_bytes':4096}})
    offer = [
        {'path':'src/lib.rs','base_revision':1,'base_sha256':hashlib.sha256(source).hexdigest(),
         'hunks':[{'offset':head.index(b'41 }'),'expected':'41','replacement':'42'}]},
        {'path':'src/tests.rs','base_revision':2 if number==8312 else 1,
         'base_sha256':hashlib.sha256(test).hexdigest(),
         'hunks':[{'offset':len(test),'expected':'',
                   'replacement':f'#[test] fn regression() {{ assert_eq!(super::answer(), {42 if number!=8313 else 43}); }}\n'}]}
    ]
    path, page = 'src/lib.rs', visible
    if number >= 8314:
        path, page = 'five/loader.rs', 'VISIBLE-LOADER-FIELD-41'
        offer = []
        for p in sorted(writes):
            original = files[p]
            # Preserve the visible marker and replace only the code line.
            offset = original.index(b'\n') + 1 if p == path else 0
            exact = original[offset:].decode()
            offer.append({'path':p,'base_revision':1,'base_sha256':hashlib.sha256(original).hexdigest(),
                          'hunks':[{'offset':offset,'expected':exact,'replacement':exact.replace('41','42')}]})
        if number == 8315:
            p = 'five/sibling.rs'
            offer[-1] = {'path':p,'base_revision':1,'base_sha256':hashlib.sha256(files[p]).hexdigest(),
                         'hunks':[{'offset':0,'expected':'//','replacement':'// denied'}]}
    store(f'{number}.offer', {'path':path,'revision':1,'offset':files[path].index(page.encode()),
          'length':len(page),'page':page,'excluded':[hidden,sibling],'files':offer,
          'finish':number not in (8312,8315)})
base_lib = source.replace(b'41 }', b'42 }', 1)
base_test = test + b'#[test] fn regression() { assert_eq!(super::answer(), 42); }\n'
follow = {'src/lib.rs': ('carried-lib.rs', base_lib), 'src/tests.rs': ('carried-tests.rs', base_test)}
store('8316.draft', {
    'assignment':8316,'program':'Patch qualification','cell':'One Cell',
    'brief':'Use only the separately reviewed artifact revisions and update the answer again.',
    'paged_model_input_bytes':256,
    'inputs':[{'path':p,'name':name,'revision':2} for p, (name, _) in follow.items()],
    'patch':{'writes':[{'path':p,'base_revision':2,'output_revision':3} for p in follow],
             'initial_edit_bytes':16,'max_edit_bytes':4096}})
new_page = 'answer() -> u8 { 42 }'
store('8316.offer', {
    'path':'src/lib.rs','revision':2,'offset':base_lib.index(new_page.encode()),
    'length':len(new_page),'page':new_page,'excluded':[hidden,sibling,old_transcript],
    'files':[{'path':p,'base_revision':2,'base_sha256':hashlib.sha256(body).hexdigest(),
              'hunks':[{'offset':body.index(b'42 }' if p == 'src/lib.rs' else b'42);'),
                        'expected':'42','replacement':'43'}]}
             for p, (_, body) in follow.items()],
    'finish':True})
PY
"$area" source checkout-preview "$state" "$root/checkout" "$root/checkout.json" > checkout.review
"$area" source checkout-approve "$state" "$root/checkout" "$root/checkout.json" "$root/checkout.review"
for assignment in 8311 8312 8313 8314 8315 8316; do
    if [[ $assignment == 8316 ]]; then
        [[ $(find "$state/worker-runs" -mindepth 1 -print -quit) == "" ]]
        for suffix in lib tests; do
            "$area" source patch-handoff-preview "$state" "$first_execution" "src/$suffix.rs" "carried-$suffix.rs" > "8316.handoff-$suffix.review"
            "$area" source patch-handoff-approve "$state" "$first_execution" "src/$suffix.rs" "carried-$suffix.rs" "$root/8316.handoff-$suffix.review"
        done
    fi
    "$area" assign repository-preview "$state" "$root/$assignment.draft" > "$assignment.review"
    "$area" assign repository-approve "$state" "$root/$assignment.draft" "$root/$assignment.review"
    result=0
    "$area" poc repository-patch-inference "$state" "$assignment" "$root/$assignment.offer" > "$assignment.patch.log" 2>&1 || result=$?
    grep 'Pinned loopback patch inference turn 2 checked' "$assignment.patch.log"
    if [[ $assignment == 8312 || $assignment == 8315 ]]; then
        [[ $result != 0 ]]
        grep 'does not name an exact write grant' "$assignment.patch.log"
        continue
    fi
    [[ $result == 0 ]]
    execution=$(sed -nE 's/^Repository patch execution ([0-9]+) quarantined candidate .*/\1/p' "$assignment.patch.log")
    [[ $execution =~ ^[1-9][0-9]*$ ]]
    if [[ $assignment == 8311 ]]; then first_execution=$execution; fi
    count=2
    entry=src/lib.rs
    sources=(src/lib.rs src/tests.rs)
    if [[ $assignment == 8314 ]]; then
        count=5
        entry=five/entry.rs
        sources=(five/cli.rs five/entry.rs five/loader.rs five/tests.rs five/validator.rs)
    fi
    python3 -I - "$execution" "$count" <<'PY'
import sqlite3, sys
from pathlib import Path
db = sqlite3.connect(Path('director/disclosures.sqlite3').resolve().as_uri() + '?mode=ro', uri=True)
execution = int(sys.argv[1])
assert db.execute('SELECT count(*) FROM repository_patch_candidate_files WHERE execution=?', (execution,)).fetchone() == (int(sys.argv[2]),)
assert db.execute('SELECT count(*) FROM repository_patch_publications WHERE execution=?', (execution,)).fetchone() == (0,)
PY
    "$area" integrate patch-verifier-preview "$state" "$execution" "$entry" "${sources[@]}" > "$assignment.verifier.review"
    "$area" integrate patch-verifier-approve "$state" "$execution" "$root/$assignment.verifier.review" "$entry" "${sources[@]}"
    result=0
    "$area" integrate patch-verifier-run "$state" "$execution" "$entry" "${sources[@]}" > "$assignment.verifier.log" 2>&1 || result=$?
    if [[ $assignment != 8313 ]]; then
        [[ $result == 0 ]]
        grep 'Batch published' "$assignment.verifier.log"
    else
        [[ $result != 0 ]]
        grep 'guest failure' "$assignment.verifier.log"
    fi
done
python3 -I - <<'PY'
from pathlib import Path
import sqlite3, hashlib
databases = [p for p in Path('director').iterdir() if p.is_file() and p.suffix in ('.db', '.sqlite', '.sqlite3')]
assert len(databases) == 1, [p.name for p in databases]
db = sqlite3.connect(databases[0].resolve().as_uri() + '?mode=ro', uri=True)
rows = db.execute("""
SELECT e.assignment, run.outcome, count(files.path), count(DISTINCT public.manifest), verify.outcome
FROM executions e JOIN director_execution_runs run ON e.id=run.execution
LEFT JOIN repository_patch_candidate_files files ON files.execution=e.id
LEFT JOIN repository_patch_publications public ON public.execution=e.id
LEFT JOIN repository_patch_verifications verify ON verify.execution=e.id
GROUP BY e.assignment ORDER BY e.assignment
""").fetchall()
assert rows == [
    (8311,'completed',2,1,'passed'),(8312,'failed',0,0,None),(8313,'failed',2,0,'failed'),
    (8314,'completed',5,1,'passed'),(8315,'failed',0,0,None),
    (8316,'completed',2,1,'passed'),
], rows
for row in rows:
    print('Ledger:', *row)
assert db.execute('SELECT count(*) FROM repository_patch_verifier_leases WHERE phase=2 AND finished=1').fetchone() == (4,)
assert db.execute("""
SELECT count(*) FROM repository_patch_verifier_leases v JOIN director_execution_runs r USING(execution)
WHERE v.scratch <> r.scratch
""").fetchone() == (4,)
turns = db.execute("""
SELECT e.assignment,count(c.request) FROM executions e JOIN inference_requests r ON e.id=r.execution
JOIN inference_completions c ON c.request=r.id GROUP BY e.assignment ORDER BY e.assignment
""").fetchall()
assert turns == [(8311,3),(8312,2),(8313,3),(8314,3),(8315,2),(8316,3)], turns
assert db.execute("""
SELECT count(*) FROM repository_patch_handoffs h
JOIN repository_patch_candidate_files f ON f.execution=h.execution AND f.path=h.path
JOIN repository_source_disclosures d ON d.program=h.program AND d.cell=h.cell
  AND d.name=h.name AND d.revision=h.revision AND d.path=h.path
JOIN executions previous ON previous.id=h.execution
JOIN executions next ON next.id=d.execution
JOIN director_execution_runs old_run ON old_run.execution=previous.id
JOIN director_execution_runs new_run ON new_run.execution=next.id
WHERE previous.assignment=8311 AND next.assignment=8316 AND old_run.scratch<>new_run.scratch
  AND h.source_digest=f.digest AND d.digest=f.digest AND d.acknowledged_at IS NOT NULL
""").fetchone() == (2,), 'follow-on did not acknowledge both exact prior digests in fresh scratch'
assert not list(Path('director/worker-runs').iterdir())
for assignment, path, body, digest in db.execute("""
SELECT e.assignment,path,contents,digest FROM repository_patch_candidate_files
JOIN repository_patch_publications USING(execution)
JOIN executions e ON e.id=execution ORDER BY assignment,path
"""):
    assert hashlib.sha256(body).digest() == digest
    expected = b'43' if assignment == 8316 else b'42'
    if path == 'src/lib.rs':
        assert len(body) == 1024 * 1024 and b'answer() -> u8 { ' + expected + b' }' in body
    elif path == 'src/tests.rs':
        assert b'assert_eq!(super::answer(), ' + expected + b')' in body
    elif path in ('five/loader.rs', 'five/validator.rs', 'five/cli.rs', 'five/tests.rs', 'five/README.md'):
        assert b'42' in body
    else:
        raise AssertionError(path)
    print('Published:', path, len(body), digest.hex())
PY
