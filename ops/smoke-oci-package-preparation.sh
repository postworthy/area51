#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 5 ]]; then
    printf '%s\n' 'Usage: smoke-oci-package-preparation.sh INSTALLED_AREA51 OCI_LAYOUT UNPACKER SHA256 NEW_OUTPUT' >&2
    exit 64
fi
a=$1 layout=$2 unpacker=$3 pin=$4 out=$5
mkdir -m 700 "$out"
out=$(cd -- "$out" && pwd -P)
state="$out/state"
manifest=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])' "$layout/index.json")
expires=$(( $(date +%s) + 1800 ))
"$a" init "$state"
"$a" program create "$state" Synthetic
"$a" cell create "$state" Synthetic Build
"$a" image source-policy "$state" offline-only
"$a" image offline-allowlist "$state" --set "$manifest"
"$a" image import-layout "$state" "$layout" "$manifest" linux/amd64 >"$out/import.json"
"$a" image materialize "$state" "$manifest" linux/amd64 "$unpacker" "sha256:$pin" >"$out/materialization.json"
"$a" image catalog-preview "$state" Synthetic Build "$manifest" linux/amd64 "$expires" >"$out/catalog.review"
"$a" image catalog-approve "$state" Synthetic Build "$manifest" linux/amd64 "$expires" "$out/catalog.review"
parent=$(sha256sum <"$out/catalog.review")
parent=${parent%% *}

mkdir -p "$out/deb/DEBIAN" "$out/deb/usr/share/area51-package-fixture"
chmod 0755 "$out/deb" "$out/deb/DEBIAN" "$out/deb/usr" "$out/deb/usr/share" "$out/deb/usr/share/area51-package-fixture"
cat > "$out/deb/DEBIAN/control" <<'CONTROL'
Package: area51-package-fixture
Version: 1.0-1
Architecture: all
Maintainer: AREA51 synthetic fixture
Description: Inert marker used to qualify offline package preparation
CONTROL
printf '%s\n' 'AREA51 synthetic tool base fixture' > "$out/deb/usr/share/area51-package-fixture/marker"
chmod 0644 "$out/deb/DEBIAN/control" "$out/deb/usr/share/area51-package-fixture/marker"
dpkg-deb --root-owner-group --build "$out/deb" "$out/fixture.deb" >"$out/deb.log"
python3 -I - "$out" <<'PY'
import hashlib,json,pathlib,sys
out=pathlib.Path(sys.argv[1])
pkg=out/'fixture.deb'
draft=dict(reason='Install an inert synthetic marker package before staging any Assignment.',
           archives=[dict(path=str(pkg),sha256=hashlib.sha256(pkg.read_bytes()).hexdigest())])
(out/'packages.json').write_text(json.dumps(draft))
(out/'changed.json').write_text(json.dumps(dict(draft,reason='Different reviewed reason')))
PY
"$a" image package-preview "$state" Synthetic Build "$parent" "$out/packages.json" >"$out/packages.review"
if "$a" image package-prepare "$state" Synthetic Build "$parent" "$out/changed.json" "$out/packages.review" >"$out/changed.log" 2>&1; then exit 70; fi
grep -F 'differs from its exact Director review' "$out/changed.log"
! grep -F 'broker ready' "$out/changed.log"
"$a" image package-prepare "$state" Synthetic Build "$parent" "$out/packages.json" "$out/packages.review" >"$out/build.log" 2>&1
python3 -I - "$out" <<'PY'
import hashlib,json,pathlib,sqlite3,sys
out=pathlib.Path(sys.argv[1])
def sha(path):
    with path.open('rb') as data:
        return hashlib.file_digest(data, 'sha256').hexdigest()
state=out/'state'
fingerprint=sha(out/'packages.review')
build=state/'oci-package-build-v1'/fingerprint
receipt=json.loads((build/'receipt.json').read_bytes())
assert receipt['status']=='packaged-awaiting-catalog-review' and receipt['launch_authorized'] is False,receipt
base=next(path for path in state.rglob('root.ext4') if path.parent.name=='materialized-v1')
assert receipt['disk_sha256']==sha(build/'root.ext4')!=sha(base)
assert sha(base)==json.loads((out/'materialization.json').read_bytes())['disk_sha256']
assert receipt['disk_bytes']==base.stat().st_size==(build/'root.ext4').stat().st_size
assert (build/'root.ext4').stat().st_mode & 0o777==0o400
assert (build/'review.json').read_bytes()==(out/'packages.review').read_bytes()
log=(out/'build.log').read_bytes()
assert log.count(b'broker ready in')==1 and b'killed and reaped' in log,log
with sqlite3.connect((state/'disclosures.sqlite3').as_uri()+'?mode=ro',uri=True) as db:
    for table in ('executions','inference_requests','completed_artifacts'):
        assert db.execute('SELECT count(*) FROM '+table).fetchone()==(0,),table
assert not any(p.is_socket() for p in state.rglob('*'))
PY
printf '%s\n' 'PASS offline package preparation on a private disk copy, no workload launch or authority.'
