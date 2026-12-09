#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 2 && ( $# != 3 || $3 != --director-chat ) ]]; then
    printf '%s\n' 'Usage: smoke-native-default-oci.sh INSTALLED_AREA51 NEW_OUTPUT_DIRECTORY [--director-chat]' >&2
    exit 64
fi
a=$(realpath -- "$1")
out=$(realpath -m -- "$2")
mkdir -m 700 -- "$out"
state=$(mktemp -d /tmp/a51-default-oci-state.XXXXXX)/state
printf '%s\n' "$state" > "$out/state.path"
expires=$(( $(date +%s) + 3600 ))
deny() {
    local name=$1
    local pattern=$2
    shift 2
    if "$a" "$@" > "$out/$name.log" 2>&1; then
        printf 'Unexpected success in %s\n' "$name" >&2
        exit 1
    fi
    rg -i "$pattern" "$out/$name.log"
}

"$a" init "$state"
"$a" program create "$state" Synthetic
for cell in Build Other; do "$a" cell create "$state" Synthetic "$cell"; done
"$a" image source-policy "$state" offline-only
deny offline-prepare 'offline.only|public Docker Hub' image default-prepare "$state" Synthetic Build
deny offline-preview 'offline.only|public Docker Hub' image default-catalog-preview "$state" Synthetic Build "$expires"
[[ ! -e "$state/oci-default-v1/active.json" ]]
"$a" image source-policy "$state" public-docker-hub
deny unprepared-preview 'prepare the default OCI base' image default-catalog-preview "$state" Synthetic Build "$expires"
"$a" image default-prepare "$state" Synthetic Build > "$out/prepare.log" 2>&1
"$a" image default-catalog-preview "$state" Synthetic Build "$expires" > "$out/catalog.review"
manifest=$(jq -er '.manifest | select(test("^sha256:[0-9a-f]{64}$"))' "$out/catalog.review")
jq -e '.default_checked_installation | test("^[0-9a-f]{64}$")' "$out/catalog.review"
read -r review _ < <(sha256sum "$out/catalog.review")
python3 -I - "$out" "$review" <<'PY'
import json, pathlib, sys

d = pathlib.Path(sys.argv[1])
for cell, assignment in (("Build", 4801), ("Other", 4802)):
    source = dict(program="Synthetic", cell=cell, file="fixture.rs", revision=1, contents="fn main() {}\n")
    (d / f"{cell}-source.json").write_text(json.dumps(source))
    draft = dict(assignment=assignment, program="Synthetic", cell=cell, output="src/fixture.rs",
                 output_revision=2, inputs=[dict(path="src/fixture.rs", name="fixture.rs", revision=1)],
                 brief="Add a synthetic output line.", oci_catalog_review=sys.argv[2])
    (d / f"{cell}-assignment.json").write_text(json.dumps(draft))
(d / "replacement.rs").write_text('fn main() { println!("synthetic Stable Slim"); }\n')
PY
for cell in Build Other; do "$a" source publish-named "$state" "$out/$cell-source.json"; done
deny prepared-is-not-approved 'OCI approval' assign repository-preview "$state" "$out/Build-assignment.json"
cp "$out/catalog.review" "$out/changed.review"
printf '\n' >> "$out/changed.review"
deny changed-review 'byte-exact' image default-catalog-approve "$state" Synthetic Build "$expires" "$out/changed.review"
deny crossed-review 'byte-exact' image default-catalog-approve "$state" Synthetic Other "$expires" "$out/catalog.review"
"$a" image default-catalog-approve "$state" Synthetic Build "$expires" "$out/catalog.review"
deny crossed-assignment 'OCI approval' assign repository-preview "$state" "$out/Other-assignment.json"
"$a" assign repository-preview "$state" "$out/Build-assignment.json" > "$out/assignment.review"
"$a" assign repository-approve "$state" "$out/Build-assignment.json" "$out/assignment.review"
jq -e --arg pin "$review" '.environment.catalog_review_sha256 == $pin' "$out/assignment.review"
"$a" poc repository-native "$state" 4801 "$out/replacement.rs" > "$out/native.log" 2>&1
rg -F "Mounted reviewed read-only OCI backing $manifest" "$out/native.log"
rg 'killed and reaped|clean teardown' "$out/native.log"
if [[ ${3-} == --director-chat ]]; then
    python3 -I "$(dirname -- "$0")/smoke-director-shared-hangar.py" "$a" "$out" "$out/chat" --default-catalog
fi
"$a" image source-policy "$state" offline-only
deny policy-revoked 'offline.only|public Docker Hub' poc repository-native "$state" 4801 "$out/replacement.rs"
"$a" image source-policy "$state" public-docker-hub
"$a" image default-revoke "$state" "$manifest"
deny default-revoked 'default OCI manifest has been revoked' poc repository-native "$state" 4801 "$out/replacement.rs"
deny revoked-preview 'default OCI manifest has been revoked' image default-catalog-preview "$state" Synthetic Build "$expires"
python3 -I - "$state" <<'PY'
import pathlib, sqlite3, sys

state = pathlib.Path(sys.argv[1])
with sqlite3.connect((state / "disclosures.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("SELECT assignment FROM executions ORDER BY id").fetchall() == [(4801,)]
assert not any(x.is_socket() for x in state.rglob("*"))
PY
