#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 5 ]]; then
    printf '%s\n' 'Usage: smoke-oci-package-native.sh INSTALLED_AREA51 OCI_LAYOUT UNPACKER SHA256 NEW_OUTPUT' >&2
    exit 64
fi
a=$1 layout=$2 unpacker=$3 pin=$4 out=$5
ops=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
bash "$ops/smoke-oci-package-preparation.sh" "$a" "$layout" "$unpacker" "$pin" "$out"
out=$(cd -- "$out" && pwd -P)
state="$out/state"
"$a" cell create "$state" Synthetic Sibling
read -r prepared _ < <(sha256sum "$out/packages.review")
read -r parent _ < <(sha256sum "$out/catalog.review")
expiry=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["expires_at"])' "$out/packages.review")
if "$a" image package-catalog-preview "$state" Synthetic Sibling "$prepared" "$expiry" >"$out/sibling.log" 2>&1; then exit 70; fi
grep -F 'not the exact scoped quarantined result' "$out/sibling.log"
if "$a" image package-catalog-preview "$state" Synthetic Build "$prepared" "$((expiry+1))" >"$out/expiry.log" 2>&1; then exit 71; fi
grep -F 'no longer matches its parent, builder or expiry' "$out/expiry.log"
"$a" image package-catalog-preview "$state" Synthetic Build "$prepared" "$expiry" >"$out/packaged.review"
read -r derived _ < <(sha256sum "$out/packaged.review")
gcc -x c -std=c11 -Wall -Wextra -Werror -O2 -o "$out/probe.elf" - <<'C'
#include <stdio.h>
#include <string.h>
#include <sys/statvfs.h>

int main(void) {
    const char *path = "/usr/share/area51-package-fixture/marker";
    const char expected[] = "AREA51 synthetic tool base fixture\n";
    char buf[80];
    struct statvfs root;
    if (statvfs("/", &root) != 0 || !(root.f_flag & ST_RDONLY))
        return 2;
    FILE *marker = fopen(path, "r");
    if (!marker || !fgets(buf, sizeof buf, marker) || strcmp(buf, expected) != 0)
        return 3;
    if (fgetc(marker) != EOF || fclose(marker) != 0)
        return 4;
    FILE *unexpected = fopen(path, "r+");
    if (unexpected) {
        fclose(unexpected);
        return 5;
    }
    return puts("read-only package marker matched") == EOF ? 6 : 0;
}
C
"$a" source publish-opaque "$state" Synthetic Build "$out/probe.elf" >"$out/probe-publish.json"
python3 -I - "$out" "$parent" "$derived" <<'PY'
import hashlib,json,pathlib,sys
out=pathlib.Path(sys.argv[1])
def save(name,body):
    (out/name).write_text(json.dumps(body))
save('source.json',dict(program='Synthetic',cell='Build',file='marker.rs',revision=1,contents='// synthetic acceptance\n'))
digest=hashlib.sha256((out/'probe.elf').read_bytes()).hexdigest()
base=dict(program='Synthetic',cell='Build',inputs=[dict(name='marker.rs',revision=1,path='marker.rs')],
    brief='Verify the authored synthetic package marker in a read-only mount.',
    output='marker.rs',output_revision=2,
    opaque_input=dict(name='probe.elf',sha256=digest,invocation=dict(args=[],stdin=[])))
for id,catalog in ((8420,sys.argv[2]),(8421,sys.argv[3]),(8422,sys.argv[3])):
    save(f'{id}.json',dict(base,assignment=id,oci_catalog_review=catalog))
PY
"$a" source publish-named "$state" "$out/source.json"
if "$a" assign repository-preview "$state" "$out/8421.json" >"$out/unapproved.log" 2>&1; then exit 72; fi
grep -F 'no current exact OCI approval' "$out/unapproved.log"
"$a" image package-catalog-approve "$state" Synthetic Build "$prepared" "$expiry" "$out/packaged.review"
for id in 8420 8421 8422; do
    "$a" assign repository-preview "$state" "$out/$id.json" >"$out/$id.review"
    "$a" assign repository-approve "$state" "$out/$id.json" "$out/$id.review"
done
for id in 8420 8421; do
    "$a" assign repository-invoke "$state" "$id" >"$out/$id.run" 2>&1
    execution=$(sed -nE 's/^Repository invocation ([0-9]+) recorded a Director-only result\..*/\1/p' "$out/$id.run")
    [[ $execution =~ ^[1-9][0-9]*$ ]]
    "$a" assign repository-invocation-result "$state" "$execution" >"$out/$id.result"
done
"$a" image catalog-revoke "$state" "$parent"
if "$a" assign repository-invoke "$state" 8422 >"$out/revoked.log" 2>&1; then exit 73; fi
grep -F 'no current exact OCI approval' "$out/revoked.log"
if grep -F 'broker ready' "$out/revoked.log"; then exit 74; fi
python3 -I - "$out" <<'PY'
import json,pathlib,sqlite3,sys
out=pathlib.Path(sys.argv[1])
first=json.loads((out/'8420.result').read_bytes())
second=json.loads((out/'8421.result').read_bytes())
assert first['exit_code']==3 and first['stdout_hex']=='',first
assert second['exit_code']==0 and bytes.fromhex(second['stdout_hex'])==b'read-only package marker matched\n',second
for id in (8420,8421):
    log=(out/f'{id}.run').read_bytes()
    assert log.count(b'broker ready in')==1 and b'killed and reaped' in log,log
with sqlite3.connect((out/'state'/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    assert db.execute('SELECT assignment FROM executions ORDER BY id').fetchall()==[(8420,),(8421,)]
    assert db.execute('SELECT count(*) FROM inference_requests').fetchone()==(0,)
PY
printf '%s\n' 'PASS separately approved package base in a fresh read-only Native worker, including crossed scope, prior review and parent revocation denials.'
