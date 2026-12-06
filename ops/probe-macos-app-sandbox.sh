#!/usr/bin/env bash
set -euo pipefail

if [[ $(uname -s) != Darwin || $(uname -m) != arm64 || $# != 1 ]]; then
    printf 'Usage on Apple-silicon macOS: bash ops/probe-macos-app-sandbox.sh <native-bundle>\n' >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
bundle=$(cd -- "$1" && pwd -P)
[[ -d "$repo/target" ]]
umask 077
fixture=$(mktemp -d "$repo/target/app-sandbox.XXXXXX")
trap 'rm -rf -- "$fixture"' EXIT
app="$fixture/AREA51 Synthetic VMM.app"
mkdir "$fixture/private"
bash "$repo/ops/stage-macos-vmm.sh" "$bundle" "$app" "${fixture##*.}"
"$bundle/area51" poc app-sandbox "$app" "$fixture/private"

/usr/bin/codesign --force --sign - --entitlements "$repo/ops/hypervisor.entitlements.plist" "$app"
/usr/bin/codesign --verify --strict "$app"
if "$bundle/area51" poc app-sandbox "$app" "$fixture/private" > "$fixture/unconfined.log" 2>&1 ||
    ! grep -qF 'VMM helper opened a host file outside the allowed profile' "$fixture/unconfined.log"; then
    cat "$fixture/unconfined.log" >&2
    exit 1
fi
printf 'The helper without App Sandbox was rejected by the canary check.\n'
