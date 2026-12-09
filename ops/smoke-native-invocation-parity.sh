#!/usr/bin/env bash
# Use a separate synthetic catalog. Only the legacy built-in Debian resolver
# may acquire its base. The existing shared-run catalog stays offline-only.
set -euo pipefail
umask 077
if [[ $# != 4 ]]; then
    printf '%s\n' 'Usage: smoke-native-invocation-parity.sh INSTALLED_AREA51 FIXTURE_ELF SHARED_EVIDENCE NEW_OUTPUT' >&2
    exit 64
fi
a=$1 reference=$2 shared=$3 evidence=$4
mkdir -m 700 "$evidence"
evidence=$(cd -- "$evidence" && pwd -P)
state="$evidence/state"
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Research
"$a" image source-policy "$state" public-docker-hub
python3 -I - "$evidence" <<'PY'
import json,pathlib,sys,time
out=pathlib.Path(sys.argv[1])
def save(name,body):
    (out/name).write_text(json.dumps(body))
save('reference.json',dict(program='Synthetic',cell='Research',name='invocation',revision=1,assignment=8410,expires_at=int(time.time())+1800))
save('exact.json',dict(request=1,args=['two words','-flag'],stdin=[0,255,7]))
save('deadline.json',dict(request=2,args=['wait'],stdin=[]))
PY
"$a" source reference-preview "$state" "$evidence/reference.json" "$reference" >"$evidence/reference.review"
"$a" source reference-approve "$state" "$evidence/reference.json" "$reference" "$evidence/reference.review"
for case in exact deadline; do
    "$a" source reference-prepare-observe-preview "$state" "$evidence/reference.json" "$evidence/reference.review" "$evidence/$case.json" >"$evidence/$case.review"
done
"$a" source reference-observe-prepared "$state" "$evidence/reference.json" "$evidence/reference.review" "$evidence/exact.json" "$evidence/exact.review" "$evidence/exact.receipt" >"$evidence/exact.run" 2>&1
if "$a" source reference-observe-prepared "$state" "$evidence/reference.json" "$evidence/reference.review" "$evidence/deadline.json" "$evidence/deadline.review" "$evidence/deadline.receipt" >"$evidence/deadline.run" 2>&1; then exit 70; fi
grep -F 'Research probe timed out' "$evidence/deadline.run"
test ! -s "$evidence/deadline.receipt"
python3 -I - "$shared" "$evidence" <<'PY'
import json,pathlib,sys
shared,legacy=map(pathlib.Path,sys.argv[1:])
def read(root,name):
    return json.loads((root/name).read_bytes())
standard=read(shared,'8410.result')
previous=read(legacy,'exact.receipt')
assert previous['exit_code']==standard['exit_code']==77
assert bytes(previous['stdout'])==bytes.fromhex(standard['stdout_hex'])==bytes([255,0,7])
assert bytes(previous['stderr'])==bytes.fromhex(standard['stderr_hex'])
assert 'Research probe timed out' == read(shared,'8411.result')['rejected']
assert (legacy/'exact.receipt').stat().st_mode & 0o777 == 0o600
PY
printf '%s\n' 'PASS legacy and shared synthetic dynamic invocation agree on exit, binary streams and deadline.'
