#!/bin/sh
# Verify a portable AREA51 review from the extracted directory.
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

source=$(cat REVIEW-SOURCE.sha256)
if [ "${#source}" -ne 64 ]; then exit 2; fi
case "$source" in *[!0-9a-f]*) exit 2 ;; esac
short=$(printf '%.8s' "$source")
candidate=target/area51-final-$short
linux=$candidate/linux/evidence
macos=$candidate/macos/evidence

require_listed() {
    if ! awk -v path="$1" -v expected="${2:-}" 'substr($0, 67) == path {
        count++
        if (length($1) != 64 || $1 ~ /[^0-9a-f]/ || (expected != "" && $1 != expected)) bad=1
    } END { exit (count != 1 || bad) }' REVIEW-BUNDLE.sha256; then
        printf 'Missing, repeated, or mismatched review manifest member: %s\n' "$1" >&2
        exit 1
    fi
}

require_record() {
    require_listed "$1"
    if ! { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(cat "$1")" = "$2" ]; }; then
        printf 'Unexpected or missing review record: %s\n' "$1" >&2
        exit 1
    fi
}

require_listed REVIEW-SOURCE.sha256
require_record "$candidate/freeze/source-sha256" "$source"
require_listed "$candidate/freeze/source-inventory" "$source"
require_record "$candidate/pair/final-phase" complete
require_record "$candidate/pair/exit-status" 0
require_record "$candidate/pair/source-sha256" "$source"
require_listed "$candidate/freeze/transfer-sha256"
transfer=$(cat "$candidate/freeze/transfer-sha256")
if [ "${#transfer}" -ne 64 ]; then exit 2; fi
case "$transfer" in *[!0-9a-f]*) exit 2 ;; esac
require_listed "$candidate/freeze/source.tar.gz" "$transfer"
require_record "$candidate/pair/transfer-sha256" "$transfer"
require_record "$candidate/pair/host-outcomes.tsv" "$(printf '%s\t%s\t%s\t%s\n' \
    host stage phase exit \
    linux-x86_64 wrapper complete 0 \
    linux-x86_64 qualification complete 0 \
    macos-arm64 wrapper complete 0 \
    macos-arm64 qualification complete 0)"

rehearsal='Synthetic protected Native rehearsal passed with three confirmed requests, the exact artifact and clean worker teardown. Protected qualification remains separate.'
for evidence in "$linux" "$macos"; do
    require_record "$evidence/final-phase" complete
    require_record "$evidence/exit-status" 0
    require_record "$evidence/source-sha256" "$source"
    require_record "$evidence/protected/source-sha256" "$source"
    require_listed "$evidence/protected-native.log"
    if ! grep -Fxq "$rehearsal" "$evidence/protected-native.log"; then
        printf 'Missing protected Native rehearsal completion: %s\n' "$evidence" >&2
        exit 1
    fi
done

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
