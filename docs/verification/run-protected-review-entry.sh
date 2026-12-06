#!/usr/bin/env bash
set -euo pipefail
umask 077

host=$1
fixture=$2
repo=$(pwd -P)
source=73546aaddbf31bf262f07c229525ba2a0e6ea899b901654d6d72b467110d7761
case "$host:$(uname -s):$(uname -m)" in
    linux:Linux:x86_64)
        platform=linux-x86_64
        checksum=(sha256sum)
        receipt=44066fe23030f01153510f76f447d2257287154b093b5173427013cf2386c1df
        publisher_pin=83d1f6fd3c6a783e72fac400e82fa5cb290beb2a920025f6090b6801a5fe726b
        verifier_pin=0670b1883bf9cce697ae853a7f92c6ec40419c5e1de16407834fb4c7e8bc3f3a
        ;;
    macos:Darwin:arm64)
        platform=macos-arm64
        checksum=(shasum -a 256)
        receipt=7dd92a531b2d1c167148b92e3e6475dc480a68d06d831a8350d154c9896fac79
        publisher_pin=cd37186089201c1784468f9bb265f0d2f5753987de161fbe22b966057b32b208
        verifier_pin=7092fc453852d83be1dffcb268e0175e12d04bad545f5bb47f8e15bcaf141566
        ;;
    *) exit 2 ;;
esac

evidence="$repo/target/area51-final-73546aad/$host/evidence"
protected="$evidence/protected"
publisher="$protected/signer/publisher.pub"
verifier="$repo/target/73546aad-$host-ready/area51"
actual=$("${checksum[@]}" < "$verifier")
test "${actual%% *}" = "$verifier_pin"
actual=$("${checksum[@]}" < "$publisher")
test "${actual%% *}" = "$publisher_pin"
test "$(< "$evidence/exit-status")" = 0
test "$(< "$evidence/source-sha256")" = "$source"
test "$(< "$protected/release-sha256")" = "$receipt"

root=$(mktemp -d /tmp/area51-review-entry.XXXXXXXX)
trap 'rm -rf -- "$root"' EXIT
bash "$fixture/package.sh" install-protected-signed \
    "$protected/area51-protected-$platform.tar.gz" "$root/installed" "$verifier" \
    "$publisher" "$protected/archive.release" "$protected/signer/release.sig" "$source" "$receipt"
actual=$("${checksum[@]}" < "$root/installed/area51")
printf 'Protected package executable SHA-256 %s\n' "${actual%% *}"
python3 -I "$fixture/check.py" "$root/installed/area51" "$publisher" "$fixture" "$root" "$host"
printf '%s\n' 'Seven protected entry denials passed with the exact signed image, no VM or provider requests.'
