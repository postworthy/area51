#!/usr/bin/env bash
set -euo pipefail
umask 077

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
bundle=${1:-"$repo/target/area51-bundle"}
area51="$bundle/area51"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/a51-inference.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

"$area51" poc subscription "$bundle/runtime" "$bundle/area51-worker" --ledger "$scratch/ledger"
"$area51" poc inference-usage "$scratch/ledger" > "$scratch/usage"
test "$(grep -Fc ' | confirmed | input 10 | output 4' "$scratch/usage")" = 5
test "$(grep -Fc ' | unconfirmed' "$scratch/usage")" = 1
grep -Fx 'Inference request 4 | execution 2 | approval 2 | unconfirmed' "$scratch/usage"

mkdir "$scratch/profiles"
printf '%s\n' '{"issuer":"https://auth.openai.com","subject":"synthetic-subject","client":"oaiapp_area51_synthetic"}' \
    > "$scratch/profiles/profile-fixture.json"
arguments=("$scratch/ledger" "$scratch/profiles" fixture 101 synthetic-model 3 8192)
"$area51" auth inference-preview "${arguments[@]}" > "$scratch/review"
grep -Fx 'Destination "https://api.openai.com/v1/responses"' "$scratch/review"
printf '%s\n' '{"issuer":"https://auth.openai.com","subject":"synthetic-subject","client":"oaiapp_area51_alternate"}' \
    > "$scratch/profiles/profile-alternate.json"
registration=$("$area51" auth registration "$scratch/profiles" fixture)
alternate_registration=$("$area51" auth registration "$scratch/profiles" alternate)
[[ $registration =~ ^Director\ profile\ fixture\ \|\ registration\ ([a-zA-Z0-9_-]{43})$ ]]
registration_id=${BASH_REMATCH[1]}
[[ $alternate_registration =~ ^Director\ profile\ alternate\ \|\ registration\ ([a-zA-Z0-9_-]{43})$ ]]
test "$registration_id" != "${BASH_REMATCH[1]}"
grep -Fx "Account \"$registration_id\"" "$scratch/review"
if "$area51" auth registration "$scratch/profiles" absent > "$scratch/absent-registration" 2>&1; then
    printf 'A missing profile returned a registration fingerprint.\n' >&2
    exit 1
fi
grep -Fx 'area51: selected Director profile does not exist' "$scratch/absent-registration"
cp "$scratch/review" "$scratch/altered"
printf '%s\n' altered >> "$scratch/altered"
if "$area51" auth inference-approve "${arguments[@]}" "$scratch/altered" > "$scratch/error" 2>&1; then
    printf '%s\n' 'Altered inference preview was accepted.' >&2
    exit 1
fi
grep -F 'inference approval differs from reviewed preview' "$scratch/error"
"$area51" auth inference-approve "${arguments[@]}" "$scratch/review"
"$area51" poc inference-usage "$scratch/ledger" > "$scratch/approved"
grep -Fx 'Inference approval 4' "$scratch/approved"
test "$(grep -c '^Inference request ' "$scratch/approved")" = 6
printf '%s\n' 'Inference smoke passed across separate Director processes.'

if "$area51" poc live-subscription absent-runtime absent-worker absent-ledger absent-profiles fixture synthetic-model 3 42 > "$scratch/consent" 2>&1; then
    printf '%s\n' 'Live qualification ran without explicit consent.' >&2
    exit 1
fi
grep -F 'requires explicit --accept-provider-usage-without-hard-cap' "$scratch/consent"
"$area51" poc live-subscription-gate "$bundle/runtime" "$bundle/area51-worker"
