#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'qualify-synthetic.sh: %s\n' "$*" >&2
    exit 1
}

[[ $# -ge 2 && $# -le 4 ]] ||
    fail 'usage: qualify-synthetic.sh <reviewed-source-sha256> <new-evidence-directory> [--with-protected-rehearsal] [--functional-mvp]'
expected=$1
destination=$2
[[ $expected =~ ^[0-9a-f]{64}$ ]] || fail 'provide the reviewed source SHA-256'
package_flag=--package
functional=false
shift 2
for flag in "$@"; do
    case $flag in
        --with-protected-rehearsal)
            [[ $package_flag == --package ]] || fail 'duplicate --with-protected-rehearsal'
            package_flag=--package-all
            ;;
        --functional-mvp)
            [[ $functional == false ]] || fail 'duplicate --functional-mvp'
            functional=true
            ;;
        *) fail "unknown qualification option: $flag" ;;
    esac
done

umask 077
mkdir -m 0700 -- "$destination"
evidence=$(cd -- "$destination" && pwd -P)
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
phase=source
protected_run=
finish() {
    local result=$?
    if [[ -n $protected_run ]]; then rm -rf -- "$protected_run" || :; fi
    printf '%s\n' "$phase" > "$evidence/final-phase"
    printf '%s\n' "$result" > "$evidence/exit-status.tmp"
    mv -- "$evidence/exit-status.tmp" "$evidence/exit-status"
    printf 'Synthetic qualification evidence: %s (exit %s)\n' "$evidence" "$result" >&2
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

record_command() {
    printf '%q ' "$@" >> "$evidence/commands.log"
    printf '\n' >> "$evidence/commands.log"
}

run_logged() {
    phase=$1
    shift
    record_command "$@"
    if "$@" > "$evidence/$phase.log" 2>&1; then
        return
    else
        local result=$?
        printf 'Qualification stopped during %s. See %s/%s.log\n' "$phase" "$evidence" "$phase" >&2
        exit "$result"
    fi
}

reject() {
    local expected=$1 output
    shift
    if output=$("$@" 2>&1) || [[ $output != *"$expected"* ]]; then
        printf 'Expected rejection containing %s. Actual output:\n%s\n' "$expected" "$output" >&2
        return 1
    fi
    printf '%s\n' "$output"
}

hash_file() {
    local line
    line=$("${checksum[@]}" < "$1") || return
    printf '%s\n' "${line%% *}"
}

cd -- "$repo"
source_inventory=(bash ops/package-synthetic.sh source-id)
record_command "${source_inventory[@]}"
source=$("${source_inventory[@]}")
printf '%s\n' "$source" > "$evidence/source-sha256"
[[ $source == "$expected" ]] || fail 'source differs from reviewed inventory'
{
    uname -srm
    if [[ $(uname -s) == Darwin ]]; then sw_vers; fi
} > "$evidence/host"

case "$(uname -s):$(uname -m)" in
    Linux:x86_64) platform=linux-x86_64; checksum=(sha256sum) ;;
    Darwin:arm64) platform=macos-arm64; checksum=(shasum -a 256) ;;
    *) fail 'supported qualification hosts are Linux x86-64 and Apple-silicon macOS' ;;
esac

run_logged source-check bash ops/smoke-package.sh --source-check-only "$source"
run_logged build ./build.sh --assembly-compiler --codex-contractor "$package_flag"

phase=package
built_archive="$repo/target/packages/area51-synthetic-$platform.tar.gz"
archive="$evidence/${built_archive##*/}"
read -r sha _ < "$built_archive.sha256"
[[ $sha =~ ^[0-9a-f]{64}$ ]] || fail 'invalid package checksum sidecar'
cp -- "$built_archive" "$archive"
cp -- "$built_archive.release" "$archive.release"
chmod 0400 "$archive" "$archive.release"
actual=$("${checksum[@]}" < "$archive")
[[ ${actual%% *} == "$sha" ]] || fail 'retained package bytes differ from their checksum sidecar'
grep -Fxq "source-sha256 $source" "$archive.release" || fail 'retained release differs from reviewed source'
grep -Fxq "archive-sha256 $sha" "$archive.release" || fail 'retained release differs from archive checksum'
printf '%s\n' "$sha" > "$evidence/package-sha256"
wc -c < "$archive" > "$evidence/package-bytes"
cp -- "$archive.release" "$evidence/package.release"

if [[ $package_flag == --package-all ]]; then
    phase=protected-package
    protected="$evidence/protected"
    mkdir -m 0700 -- "$protected"
    built_protected="$repo/target/packages/area51-protected-$platform.tar.gz"
    protected_archive="$protected/${built_protected##*/}"
    protected_release="$protected/archive.release"
    verifier="$repo/target/area51-bundle/area51"
    read -r protected_sha _ < "$built_protected.sha256"
    [[ $protected_sha =~ ^[0-9a-f]{64}$ ]] || fail 'invalid protected package checksum sidecar'
    cp -- "$built_protected" "$protected_archive"
    cp -- "$built_protected.release" "$protected_release"
    chmod 0400 "$protected_archive" "$protected_release"
    [[ $(hash_file "$protected_archive") == "$protected_sha" ]] ||
        fail 'retained protected package differs from its checksum sidecar'
    IFS= read -r protected_header < "$protected_release"
    [[ $protected_header == 'AREA51 protected release v1' ]] ||
        fail 'retained protected release header differs'
    grep -Fxq "platform $platform" "$protected_release" || fail 'retained protected release differs from host'
    grep -Fxq "source-sha256 $source" "$protected_release" || fail 'retained protected release differs from reviewed source'
    grep -Fxq "archive-sha256 $protected_sha" "$protected_release" || fail 'retained protected release differs from archive checksum'
    protected_release_sha=$(hash_file "$protected_release")
    verifier_sha=$(hash_file "$verifier")
    printf '%s\n' "$protected_sha" > "$protected/package-sha256"
    printf '%s\n' "$protected_release_sha" > "$protected/release-sha256"
    printf '%s\n' "$verifier_sha" > "$protected/verifier-sha256"
    printf '%s\n' "$source" > "$protected/source-sha256"
    wc -c < "$protected_archive" > "$protected/package-bytes"
    printf '%s\n' 'Synthetic protected Native rehearsal with disposable state only. This evidence grants no operational activation.' > "$protected/scope"
fi

source "$repo/ops/build-rustup.sh"
area51_use_existing_rustup "$repo" || fail 'Rustup used by the build is unavailable'
run_logged rust-version rustup run 1.96.0 rustc -vV
run_logged prepare-tests rustup run 1.96.0 cargo clean --offline --locked --release -p area51
run_logged tests rustup run 1.96.0 cargo test --locked --release --all-targets
if [[ $platform == linux-x86_64 ]]; then
    rss_test=poc::measurements::tests::zero_stat_fallback_reads_a_live_linux_process
    run_logged linux-rss-fallback rustup run 1.96.0 cargo test --locked --release \
        --bin area51 "$rss_test" -- --exact --ignored --show-output
    grep -Fxq "test $rss_test ... ok" "$evidence/linux-rss-fallback.log" &&
        grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$evidence/linux-rss-fallback.log" &&
        grep -Eq '^Current test process RSS [1-9][0-9]* KiB from linux-proc-smaps-rollup$' \
            "$evidence/linux-rss-fallback.log" ||
        fail 'Linux live RSS fallback did not run and pass exactly one test'
fi

smoke_arguments=("$archive" "$sha" "$source" "$evidence/handoff")
if "$functional"; then smoke_arguments+=(--functional-mvp "$evidence/functional"); fi
run_logged smoke /usr/bin/time -p bash ops/smoke-package.sh "${smoke_arguments[@]}"
phase=final-checks
record_command "${source_inventory[@]}"
[[ $("${source_inventory[@]}") == "$expected" ]] || fail 'source changed during qualification'
actual=$("${checksum[@]}" < "$archive")
[[ ${actual%% *} == "$sha" ]] || fail 'package changed during qualification'
receipt="$evidence/handoff/.area51-release"
grep -Fxq "source-sha256 $source" "$receipt" || fail 'signed handoff release differs from reviewed source'
grep -Fxq "archive-sha256 $sha" "$receipt" || fail 'signed handoff release differs from retained package'
run_logged verify-retained "$repo/target/area51-bundle/area51" handoff verify-archived-package \
    "$evidence/handoff" "$archive" "$evidence/handoff/publisher.pub" "$evidence/handoff/reviewer.pub"
if [[ $package_flag == --package-all ]]; then
    phase=protected-verifier
    [[ $(hash_file "$verifier") == "$verifier_sha" ]] ||
        fail 'protected rehearsal verifier changed after the build'
    protected_signer="$protected/signer"
    run_logged protected-sign "$verifier" poc sign-protected-rehearsal \
        "$protected_archive" "$protected_release" "$protected_signer"
    protected_run=$(mktemp -d /tmp/a51-protected-qualification.XXXXXX)
    protected_install="$protected_run/installed"
    run_logged protected-install bash ops/package-synthetic.sh install-protected-signed \
        "$protected_archive" "$protected_install" "$verifier" "$protected_signer/publisher.pub" \
        "$protected_release" "$protected_signer/release.sig" "$source" "$protected_release_sha"
    protected_binary="$protected_install/area51"
    publisher="$protected_signer/publisher.pub"
    wrong_digest=$(printf '%064d' 0)
    if [[ $wrong_digest == "$protected_release_sha" ]]; then wrong_digest=$(printf '%064d' 1); fi
    run_logged protected-crossed-release reject \
        'installed protected publisher receipt differs from the reviewed digest' \
        "$protected_binary" poc protected-native "$publisher" "$wrong_digest"
    run_logged protected-downgrade reject 'managed workers require a current, unchanged v2 package manifest' \
        "$protected_binary" doctor --managed native
    run_logged protected-qualification-input "$protected_binary" admission qualification-input \
        "$publisher" "$protected_release_sha"
    run_logged protected-input-denial reject 'invalid protected deployment document or purpose' \
        "$protected_binary" admission preview-deployment "$protected_run/uninitialized-state" \
        "$publisher" "$evidence/handoff/reviewer.pub" "$protected_release_sha" \
        "$evidence/protected-qualification-input.log" "$wrong_digest" 1
    run_logged protected-native /usr/bin/time -p "$protected_binary" poc protected-native \
        "$publisher" "$protected_release_sha"
    grep -Fxq 'Synthetic protected Native rehearsal passed with three confirmed requests, the exact artifact and clean worker teardown. Protected qualification remains separate.' \
        "$evidence/protected-native.log" || fail 'protected Native rehearsal did not report completion'
    run_logged protected-verify-retained "$verifier" package verify-protected \
        "$protected_signer/publisher.pub" "$protected_release" "$protected_signer/release.sig" \
        "$protected_archive" "$source" "$protected_release_sha"
    phase=protected-final-checks
    record_command "${source_inventory[@]}"
    [[ $("${source_inventory[@]}") == "$expected" ]] || fail 'source changed during protected rehearsal'
    [[ $(hash_file "$protected_archive") == "$protected_sha" &&
       $(hash_file "$protected_release") == "$protected_release_sha" &&
       $(hash_file "$verifier") == "$verifier_sha" ]] ||
        fail 'protected rehearsal evidence changed during qualification'
    inventory_sha=$(< "$evidence/protected-verify-retained.log")
    [[ $inventory_sha =~ ^[0-9a-f]{64}$ ]] || fail 'invalid retained protected inventory digest'
    printf '%s\n' "$inventory_sha" > "$protected/inventory-sha256"
    run_logged protected-cleanup rm -rf -- "$protected_run"
    protected_run=
fi
phase=complete
