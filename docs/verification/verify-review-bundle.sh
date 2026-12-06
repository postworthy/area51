#!/bin/sh
# Run from the extracted review bundle with independently obtained review pins.
set -eu

if [ "$#" -ne 2 ]; then
    printf 'Usage: %s /absolute/path/to/trusted/area51 /absolute/path/to/review-pins\n' "$0" >&2
    exit 2
fi
verifier=$1
pins=$2
case "$verifier" in /*) ;; *) exit 2 ;; esac
case "$pins" in /*) ;; *) exit 2 ;; esac

if command -v sha256sum >/dev/null 2>&1; then
    sha256sum --quiet --check REVIEW-BUNDLE.sha256
else
    shasum -a 256 -c REVIEW-BUNDLE.sha256
fi

candidate=target/area51-final-73546aad
source=$(cat "$candidate/freeze/source-sha256")
linux=$candidate/linux/evidence
macos=$candidate/macos/evidence
"$verifier" handoff verify-archived-pair \
    "$linux/handoff" "$linux/area51-synthetic-linux-x86_64.tar.gz" \
    "$pins/linux-publisher.pub" "$pins/linux-reviewer.pub" \
    "$macos/handoff" "$macos/area51-synthetic-macos-arm64.tar.gz" \
    "$pins/macos-publisher.pub" "$pins/macos-reviewer.pub"
"$verifier" package verify-protected-pair "$source" \
    "$linux/protected" "$pins/linux-protected-publisher.pub" \
    "$(cat "$pins/linux-protected-release-sha256")" \
    "$macos/protected" "$pins/macos-protected-publisher.pub" \
    "$(cat "$pins/macos-protected-release-sha256")"
