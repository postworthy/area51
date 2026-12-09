#!/usr/bin/env bash
set -euo pipefail
umask 077

# Qualification of one pinned offline disk, not an image import workflow.
if [[ $# != 3 || $(uname -sm) != 'Darwin arm64' ]]; then
    printf '%s\n' 'Usage (Apple silicon): smoke-apple-oci.sh INSTALLED_AREA51 FIXTURE_EXT4 NEW_EVIDENCE_DIR' >&2
    exit 64
fi
bin=$1
disk=$2
out=$3
mkdir -m 700 -- "$out"
out=$(cd -- "$out" && pwd -P)
state=$(mktemp -d /tmp/a51-apple-state.XXXXXX)/state
printf '%s\n' "$state" >"$out/state.path"
expected=38578af4087e439e132ccc074f70c98f0cd108f7b85ad52c4048b25dfd73255a
disk_digest() {
    shasum -a 256 "$1" | awk '{print $1}'
}
[[ $(disk_digest "$disk") == "$expected" ]]
"$bin" init "$state"
"$bin" program create "$state" Synthetic
"$bin" cell create "$state" Synthetic OciProbe

deny() {
    local name=$1 message=$2 input=$3
    if "$bin" poc oci-apple-fixture "$state" "$input" >"$out/$name.log" 2>&1; then
        printf 'Unexpected admission for %s\n' "$name" >&2
        return 1
    fi
    grep -F "$message" "$out/$name.log"
    if grep -q 'broker ready' "$out/$name.log"; then
        printf 'Denied invocation booted a guest for %s\n' "$name" >&2
        return 1
    fi
}

cp -p "$disk" "$out/writable.ext4"
chmod 600 "$out/writable.ext4"
deny writable 'private read-only backing disk' "$out/writable.ext4"
printf '\001' | dd of="$out/writable.ext4" bs=1 seek=183500799 conv=notrunc 2>/dev/null
[[ $(disk_digest "$out/writable.ext4") != "$expected" ]]
chmod 400 "$out/writable.ext4"
deny changed 'OCI backing disk differs from the verified digest' "$out/writable.ext4"

"$bin" poc oci-apple-fixture "$state" "$disk" >"$out/probe.log" 2>&1
grep -F 'App Sandbox authenticated the Director and attached the dedicated virtio broker port.' "$out/probe.log"
grep -F 'IPv4 and IPv6 UDP route lookups denied fixed non-loopback destinations' "$out/probe.log"
grep -F 'ARM64 userspace | read-only disk | private virtio broker' "$out/probe.log"
grep -F 'guest reaped' "$out/probe.log"
[[ $(disk_digest "$disk") == "$expected" ]]
if [[ -n $(find "$state" -type s -print -quit) ]]; then
    printf '%s\n' 'Guest broker socket was retained' >&2
    exit 1
fi
printf '%s\n' 'Verified the pinned ARM64 OCI disk and inherited broker. No task or account data was used.'
