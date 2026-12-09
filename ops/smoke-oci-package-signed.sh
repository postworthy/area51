#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# == 3 && $2 == --checked-default ]]; then
    a=$1 out=$3 source_kind=checked_default
elif [[ $# == 5 ]]; then
    a=$1 layout=$2 unpacker=$3 pin=$4 out=$5 source_kind=offline_import
else
    printf '%s\n' 'Usage: smoke-oci-package-signed.sh INSTALLED_AREA51 OCI_LAYOUT UNPACKER SHA256 NEW_OUTPUT' \
        '       smoke-oci-package-signed.sh INSTALLED_AREA51 --checked-default NEW_OUTPUT' >&2
    exit 64
fi
mkdir -m 700 "$out"
out=$(cd -- "$out" && pwd -P)
state="$out/state"
expires=$(( $(date +%s) + 1800 ))
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Build
"$a" cell create "$state" Synthetic Sibling
if [[ $source_kind == checked_default ]]; then
    "$a" image source-policy "$state" public-docker-hub
    "$a" image default-prepare "$state" Synthetic Build >"$out/default-prepare.log" 2>&1
    "$a" image default-catalog-preview "$state" Synthetic Build "$expires" >"$out/catalog.review"
    "$a" image default-catalog-approve "$state" Synthetic Build "$expires" "$out/catalog.review"
    manifest=$(jq -er '.manifest' "$out/catalog.review")
    public_pin=$(jq -er '.manifest + "@hub:" + .hub_source' "$out/catalog.review")
    "$a" image catalog-preview "$state" Synthetic Build "$public_pin" linux/amd64 "$expires" >"$out/plain-public.review"
    "$a" image catalog-approve "$state" Synthetic Build "$public_pin" linux/amd64 "$expires" "$out/plain-public.review"
    read -r ordinary_public _ < <(sha256sum "$out/plain-public.review")
else
    manifest=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])' "$layout/index.json")
    "$a" image source-policy "$state" offline-only
    "$a" image offline-allowlist "$state" --set "$manifest"
    "$a" image import-layout "$state" "$layout" "$manifest" linux/amd64 >"$out/import.json"
    "$a" image materialize "$state" "$manifest" linux/amd64 "$unpacker" "sha256:$pin" >"$out/materialization.json"
    "$a" image catalog-preview "$state" Synthetic Build "$manifest" linux/amd64 "$expires" >"$out/catalog.review"
    "$a" image catalog-approve "$state" Synthetic Build "$manifest" linux/amd64 "$expires" "$out/catalog.review"
fi
read -r parent _ < <(sha256sum "$out/catalog.review")
printf '{"expires_at":%s,"allow":["hello"]}\n' "$expires" >"$out/policy.json"
printf '%s\n' '{"packages":["hello"],"justification":"Install the benign signed Debian hello fixture."}' >"$out/request.json"
printf '%s\n' '{"packages":["tree"],"justification":"Mismatched allowlist canary."}' >"$out/wrong-request.json"
"$a" image source-policy "$state" public-docker-hub
if [[ $source_kind == checked_default ]]; then
    if "$a" image package-policy-preview "$state" Synthetic Build "$ordinary_public" "$out/policy.json" >"$out/ordinary-public-denied.log" 2>&1; then exit 76; fi
    rg -F 'only offline imports or the checked official default' "$out/ordinary-public-denied.log"
fi
"$a" image package-policy-preview "$state" Synthetic Build "$parent" "$out/policy.json" >"$out/policy.review"
policy=$("$a" image package-policy-approve "$state" Synthetic Build "$parent" "$out/policy.json" "$out/policy.review")
[[ $policy =~ ^[0-9a-f]{64}$ ]]
if "$a" image package-acquire "$state" Synthetic Build "$parent" "$policy" "$out/wrong-request.json" >"$out/wrong.log" 2>&1; then exit 70; fi
grep -F 'outside the exact Director allowlist' "$out/wrong.log"
"$a" image package-acquire "$state" Synthetic Build "$parent" "$policy" "$out/request.json" >"$out/acquire.log" 2>&1
receipt=$(tail -n 1 "$out/acquire.log")
[[ $receipt =~ ^[0-9a-f]{64}$ ]]
"$a" image source-policy "$state" offline-only
if "$a" image package-acquire "$state" Synthetic Build "$parent" "$policy" "$out/request.json" >"$out/offline-acquire.log" 2>&1; then exit 71; fi
grep -F 'OCI source policy is offline-only' "$out/offline-acquire.log"
printf '{"reason":"Build from the exact cached signed fixture archive.","acquisition_receipt":"%s"}\n' "$receipt" >"$out/packages.json"
if [[ $source_kind == checked_default ]]; then
    if "$a" image package-preview "$state" Synthetic Build "$parent" "$out/packages.json" >"$out/offline-prepare-denial.log" 2>&1; then exit 77; fi
    rg -F 'OCI source policy is offline-only' "$out/offline-prepare-denial.log"
    "$a" image source-policy "$state" public-docker-hub
fi
"$a" image package-preview "$state" Synthetic Build "$parent" "$out/packages.json" >"$out/packages.review"
"$a" image package-prepare "$state" Synthetic Build "$parent" "$out/packages.json" "$out/packages.review" >"$out/prepare.log" 2>&1
read -r prepared _ < <(sha256sum "$out/packages.review")
"$a" image package-catalog-preview "$state" Synthetic Build "$prepared" "$expires" >"$out/packaged.review"
"$a" image package-catalog-approve "$state" Synthetic Build "$prepared" "$expires" "$out/packaged.review"
read -r derived _ < <(sha256sum "$out/packaged.review")
gcc -x c -std=c11 -Wall -Wextra -Werror -O2 -o "$out/probe.elf" - <<'C'
#include <stdio.h>
#include <string.h>

int main(void) {
    FILE *file = fopen("/usr/bin/hello", "rb");
    char signature[4];
    if (!file || fread(signature, 1, 4, file) != 4 || fclose(file) != 0)
        return 2;
    if (memcmp(signature, "\177ELF", 4) != 0)
        return 3;
    return puts("signed Debian fixture present") == EOF ? 4 : 0;
}
C
"$a" source publish-opaque "$state" Synthetic Build "$out/probe.elf" >"$out/opaque.json"
python3 -I - "$out" "$derived" <<'PY'
import hashlib,json,pathlib,sys
out=pathlib.Path(sys.argv[1])
def save(name,body):
    (out/name).write_text(json.dumps(body))
save('source.json',dict(program='Synthetic',cell='Build',file='fixture.rs',revision=1,contents='// signed acceptance\n'))
for id in (8440,8441):
    save(f'{id}.json',dict(assignment=id,program='Synthetic',cell='Build',
        inputs=[dict(name='fixture.rs',revision=1,path='fixture.rs')],
        brief='Verify the signed fixture inside the reviewed image.',output='fixture.rs',output_revision=2,
        oci_catalog_review=sys.argv[2],opaque_input=dict(name='probe.elf',
            sha256=hashlib.sha256((out/'probe.elf').read_bytes()).hexdigest(),invocation=dict(args=[],stdin=[]))))
PY
"$a" source publish-named "$state" "$out/source.json"
for id in 8440 8441; do
    "$a" assign repository-preview "$state" "$out/$id.json" >"$out/$id.review"
    "$a" assign repository-approve "$state" "$out/$id.json" "$out/$id.review"
done
"$a" assign repository-invoke "$state" 8440 >"$out/8440.run" 2>&1
execution=$(sed -nE 's/^Repository invocation ([0-9]+) recorded a Director-only result\..*/\1/p' "$out/8440.run")
"$a" assign repository-invocation-result "$state" "$execution" >"$out/8440.result"
if [[ $source_kind == checked_default ]]; then
    "$a" image source-policy "$state" offline-only
    if "$a" assign repository-invoke "$state" 8441 >"$out/offline-launch-denial.log" 2>&1; then exit 78; fi
    rg -F 'OCI source policy is offline-only' "$out/offline-launch-denial.log"
    "$a" image source-policy "$state" public-docker-hub
fi
"$a" image package-policy-revoke "$state" "$policy"
if "$a" assign repository-invoke "$state" 8441 >"$out/revoked.log" 2>&1; then exit 72; fi
grep -F 'Debian package policy has been revoked' "$out/revoked.log"
if grep -F 'broker ready' "$out/revoked.log"; then exit 73; fi
if [[ $source_kind == checked_default ]]; then
    "$a" image default-revoke "$state" "$manifest"
    if "$a" assign repository-invoke "$state" 8441 >"$out/default-revoked.log" 2>&1; then exit 79; fi
    rg -F 'default OCI manifest has been revoked' "$out/default-revoked.log"
fi
python3 -I - "$out" "$receipt" "$policy" "$parent" "$source_kind" <<'PY'
import json,pathlib,sqlite3,sys
out=pathlib.Path(sys.argv[1])
def read(path):
    return json.loads(path.read_bytes())
result=read(out/'8440.result')
assert result['exit_code']==0 and bytes.fromhex(result['stdout_hex'])==b'signed Debian fixture present\n',result
acquisition=read(out/'packages.review')['signed_acquisition']
assert acquisition['receipt_sha256']==sys.argv[2] and acquisition['policy_sha256']==sys.argv[3]
assert len(acquisition['release_sha256'])==64
assert read(out/'packaged.review')['package']['acquisition_policy']==sys.argv[3]
marker = "checked_default" if sys.argv[5]=="checked_default" else None
assert read(out/'packages.review').get('parent_source')==marker
assert read(out/'packaged.review')['package'].get('parent_source')==marker
identity=read(out/'policy.review')['identity']
assert identity['parent_review']==sys.argv[4] and set(identity)=={'director','program','cell','parent_review'}
with sqlite3.connect((out/'state'/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    assert db.execute('SELECT assignment FROM executions').fetchall()==[(8440,)]
    assert db.execute('SELECT count(*) FROM inference_requests').fetchone()==(0,)
assert not any(path.is_socket() for path in (out/'state').rglob('*'))
PY
printf '%s\n' 'PASS signed Debian acquisition, offline preparation and Native admission, and acquisition-policy revocation.'
