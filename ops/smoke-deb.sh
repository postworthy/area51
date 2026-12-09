#!/usr/bin/env bash
# Test the installed file layout with dpkg extraction, without changing the host.
set -euo pipefail
umask 077
[[ $# == 1 || ( $# == 2 && $2 == --with-kvm ) ]]
[[ $EUID != 0 ]] || { printf '%s\n' 'Run this smoke as a normal user.' >&2; exit 1; }
package=$1
[[ $(dpkg-deb -f "$package" Package) == area51 ]]
[[ $(dpkg-deb -f "$package" Architecture) == amd64 ]]
[[ $(dpkg-deb -f "$package" Depends) == *'libc6 (>= '* ]]
[[ $(dpkg-deb -f "$package" Depends) != *bubblewrap* ]]
[[ $(dpkg-deb -f "$package" Suggests) == *bubblewrap* ]]
temp=$(mktemp -d "${TMPDIR:-/tmp}/a51-deb-test.XXXXXX")
trap 'rm -rf -- "$temp"' EXIT
dpkg-deb -x "$package" "$temp/root"
cli="$temp/root/usr/bin/area51"
resources="$temp/root/usr/share/area51"
read -r archive_sha source_sha < "$resources/runtime.pin"
export XDG_DATA_HOME="$temp/data"
prefix="$XDG_DATA_HOME/area51-installations/$archive_sha"
gzip -t "$temp/root/usr/share/man/man1/area51.1.gz"
"$cli" --version
[[ -f $prefix/PACKAGE-MANIFEST ]]
grep -Fxq "source-sha256 $source_sha" "$prefix/PACKAGE-MANIFEST"
"$cli" --version
"$cli" init "$temp/state"
if [[ ${2:-} == --with-kvm ]]; then
    "$cli" doctor --managed
    "$cli" poc managed-run "$temp/state" "$prefix/runtime" "$prefix/area51-worker"
fi
# Tampering with the distribution archive must not create a new cached runtime.
export XDG_DATA_HOME="$temp/tampered"
printf '\0' >> "$resources/runtime.tar.gz"
if "$cli" --version >"$temp/unexpected" 2>"$temp/rejection"; then
    printf '%s\n' 'The launcher accepted a corrupted archive.' >&2
    exit 1
fi
grep -Fq 'archive SHA-256 differs' "$temp/rejection"
[[ ! -e $XDG_DATA_HOME/area51-installations/$archive_sha ]]
printf '%s\n' 'Debian package metadata, extraction, CLI, cache reuse, state initialization and tamper denial passed.'
