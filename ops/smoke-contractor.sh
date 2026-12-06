#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
bundle=${1:-"$repo/target/area51-bundle"}
area51="$bundle/area51"
worker="$bundle/area51-worker"
payload=codex-0.173.0
state=$(mktemp -d /tmp/a51-contractor.XXXXXX)
trap 'rm -rf -- "$state"' EXIT

case "$(uname -s)" in
    Linux) cp -P "$bundle/runtime"/libkrun*.so* "$state/" ;;
    Darwin) cp -P "$bundle/runtime"/libkrun*.dylib "$state/" ;;
    *) exit 2 ;;
esac

reject() {
    local expected=$1
    local output
    if output=$("$area51" poc codex-contractor "$state" "$worker" 2>&1) ||
        [[ "$output" != *"$expected"* || "$output" == *"broker ready"* ]]; then
        printf 'Unexpected contractor preflight result\n%s\n' "$output" >&2
        return 1
    fi
    printf 'Verified rejection before guest connection of %s\n' "$expected"
}

reject 'pinned Codex payload is missing'
printf 'changed synthetic payload\n' > "$state/$payload"
reject 'Codex payload digest does not match the pinned release'
ln "$state/$payload" "$state/second-name"
reject 'Codex payload must be an owned, bounded regular file'
rm -- "$state/$payload"
ln -s second-name "$state/$payload"
reject 'pinned Codex payload must be a regular file without links'

"$area51" poc codex-contractor "$bundle/runtime" "$worker"

mkdir -m 0700 "$state/ledger"
"$area51" poc preview > "$state/native-review"
"$area51" poc approve "$state/ledger" "$state/native-review"
if output=$("$area51" poc contractor-artifact "$state/ledger" "$bundle/runtime" "$worker" 2>&1) ||
    [[ "$output" != *'missing approved capsule for assignment 107'* || "$output" == *'broker ready'* ]]; then
    printf 'Unexpected contractor admission result\n%s\n' "$output" >&2
    exit 1
fi
"$area51" poc contractor-artifact-preview > "$state/review"
sed 's/clamp_percent/clamp_changed/g' "$state/review" > "$state/changed-review"
if output=$("$area51" poc contractor-artifact-approve "$state/ledger" "$state/changed-review" 2>&1) ||
    [[ "$output" != *'reviewed contractor preview differs'* ]]; then
    printf 'Unexpected contractor approval result\n%s\n' "$output" >&2
    exit 1
fi
"$area51" poc contractor-artifact-approve "$state/ledger" "$state/review"
"$area51" poc contractor-artifact "$state/ledger" "$bundle/runtime" "$worker"
"$area51" poc artifacts "$state/ledger" > "$state/artifacts"
test "$(grep -c '^Execution ' "$state/artifacts")" = 1
grep -E '^Execution 3 \| assignment 107 \| clamp\.rs rev 5 \| [0-9]+ bytes \| sha256 [0-9a-f]{64}$' "$state/artifacts"
grep -Fx '  Requires Program Synthetic status monitor | Cell Clamp' "$state/artifacts"
