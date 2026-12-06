#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

fail() {
    printf 'qualify-pair.sh: %s\n' "$*" >&2
    exit 1
}

usage() {
    fail 'usage: qualify-pair.sh freeze <source-sha256> <new-freeze-dir> | run <source-sha256> <transfer-sha256> <archive> <new-run-dir> [build-target-dir] [--functional-mvp] | verify <source-sha256> <trusted-verifier> <linux-run-dir> <macos-run-dir> <review-pins-dir> <new-pair-dir>'
}

repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) checksum=(sha256sum) ;;
    Darwin:arm64) checksum=(shasum -a 256) ;;
    *) fail 'supported hosts are Linux x86-64 and Apple-silicon macOS' ;;
esac

digest() {
    local line
    line=$("${checksum[@]}" < "$1") || return
    printf '%s\n' "${line%% *}"
}

require_digest() {
    [[ $1 =~ ^[0-9a-f]{64}$ ]] || fail 'expected a lowercase SHA-256 digest'
}

start_record() {
    mkdir -m 0700 -- "$1"
    outcome=$(cd -- "$1" && pwd -P)
    phase=$2
    trap finish EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

finish() {
    local result=$?
    printf '%s\n' "$phase" > "$outcome/final-phase"
    printf '%s\n' "$result" > "$outcome/exit-status.tmp"
    mv -- "$outcome/exit-status.tmp" "$outcome/exit-status"
    printf '%s: %s (exit %s)\n' "$outcome" "$phase" "$result" >&2
}

freeze() {
    local expected=$1 tree file_hash file
    start_record "$2" inventory
    bash "$repo/ops/package-synthetic.sh" source-inventory > "$outcome/source-inventory"
    [[ $(digest "$outcome/source-inventory") == "$expected" ]] ||
        fail 'current inventory differs from the reviewed source'
    printf '%s\n' "$expected" > "$outcome/source-sha256"

    phase=stage
    tree="$outcome/source"
    mkdir -- "$tree"
    while read -r file_hash file; do
        [[ -f "$repo/$file" && ! -L "$repo/$file" ]] || fail "reviewed source changed: $file"
        if [[ $file == */* ]]; then mkdir -p -- "$tree/${file%/*}"; fi
        cp -p -- "$repo/$file" "$tree/$file"
        [[ $(digest "$tree/$file") == "$file_hash" ]] || fail "reviewed source changed: $file"
    done < "$outcome/source-inventory"
    [[ $(bash "$tree/ops/package-synthetic.sh" source-id) == "$expected" ]] ||
        fail 'staged source differs from the reviewed inventory'

    phase=archive
    COPYFILE_DISABLE=1 tar -czf "$outcome/source.tar.gz" -C "$tree" .
    digest "$outcome/source.tar.gz" > "$outcome/transfer-sha256"
    phase=complete
}

run_host() {
    local expected=$1 transfer=$2 archive=$3 destination=$4 stage cache=
    local flags=(--with-protected-rehearsal)
    require_digest "$transfer"
    shift 4
    if [[ $# -gt 0 && $1 != --functional-mvp ]]; then
        [[ -d $1 && ! -L $1 && -O $1 ]] || fail 'build target must be an existing owned directory'
        cache=$(cd -- "$1" && pwd -P)
        shift
    fi
    if [[ $# == 1 && $1 == --functional-mvp ]]; then
        flags+=(--functional-mvp)
    elif [[ $# != 0 ]]; then
        usage
    fi
    start_record "$destination" transfer
    printf '%s\n' "$expected" > "$outcome/source-sha256"
    printf '%s\n' "$transfer" > "$outcome/transfer-sha256"
    [[ -f $archive && ! -L $archive ]] || fail 'source archive must be a regular file'
    cp -- "$archive" "$outcome/source.tar.gz"
    chmod 0400 "$outcome/source.tar.gz"
    [[ $(digest "$outcome/source.tar.gz") == "$transfer" ]] ||
        fail 'source archive differs from the reviewed transfer digest'

    phase=source
    stage="$outcome/source"
    mkdir -- "$stage"
    COPYFILE_DISABLE=1 tar -xzf "$outcome/source.tar.gz" -C "$stage"
    [[ $(bash "$stage/ops/package-synthetic.sh" source-id) == "$expected" ]] ||
        fail 'extracted tree differs from the reviewed source inventory'
    if [[ -n $cache ]]; then
        # The build deliberately refuses to bootstrap Rustup through a symlink.
        # Provision its pinned toolchain in a real, private directory before
        # joining the optional target cache to the frozen tree.
        source "$stage/ops/build-rustup.sh"
        if ! area51_use_existing_rustup "$stage"; then
            phase=toolchain
            mkdir -m 0700 -- "$outcome/bootstrap"
            area51_bootstrap_rustup "$outcome/bootstrap" > "$outcome/toolchain.log" 2>&1
            area51_use_pinned_rustup "$outcome/bootstrap" || fail 'verified attempt-local Rustup is unavailable'
        fi
        ln -s -- "$cache" "$stage/target"
    fi

    phase=qualification
    bash "$stage/ops/qualify-synthetic.sh" "$expected" "$outcome/evidence" \
        "${flags[@]}" > "$outcome/qualification.log" 2>&1
    phase=complete
}

record_host() {
    local platform=$1 run=$2 step dir terminal exit_code ok=yes
    for step in wrapper qualification; do
        dir=$run
        if [[ $step == qualification ]]; then dir="$run/evidence"; fi
        terminal=unrecorded
        exit_code=unrecorded
        if [[ -f $dir/final-phase && ! -L $dir/final-phase ]]; then
            terminal=$(< "$dir/final-phase")
            if [[ ! $terminal =~ ^[a-z0-9-]+$ ]]; then terminal=invalid; fi
        fi
        if [[ -f $dir/exit-status && ! -L $dir/exit-status ]]; then
            exit_code=$(< "$dir/exit-status")
            if [[ ! $exit_code =~ ^[0-9]+$ ]]; then exit_code=invalid; fi
        fi
        printf '%s\t%s\t%s\t%s\n' "$platform" "$step" "$terminal" "$exit_code"
        if [[ $terminal != complete || $exit_code != 0 ]]; then ok=no; fi
    done
    [[ $ok == yes ]]
}

verify_pair() {
    local expected=$1 verifier=$2 linux=$3 mac=$4 pins=$5 host dir ok=yes linux_pin mac_pin transfer
    [[ -f $verifier && -x $verifier ]] || fail 'provide an executable trusted AREA51 verifier'
    start_record "$6" host-outcomes
    printf 'host\tstage\tphase\texit\n' > "$outcome/host-outcomes.tsv"
    record_host linux-x86_64 "$linux" >> "$outcome/host-outcomes.tsv" || ok=no
    record_host macos-arm64 "$mac" >> "$outcome/host-outcomes.tsv" || ok=no
    [[ $ok == yes ]] || fail 'both hosts must complete; see host-outcomes.tsv and their qualification logs'

    phase=review-pins
    for host in "$linux" "$mac"; do
        dir="$host/evidence"
        [[ $(< "$host/source-sha256") == "$expected" &&
           $(< "$dir/source-sha256") == "$expected" &&
           $(< "$dir/protected/source-sha256") == "$expected" ]] ||
            fail 'both archive families must report the same reviewed source'
        grep -Fxq 'Synthetic protected Native rehearsal passed with three confirmed requests, the exact artifact and clean worker teardown. Protected qualification remains separate.' \
            "$dir/protected-native.log" || fail 'protected rehearsal completion record is missing'
    done
    transfer=$(< "$linux/transfer-sha256")
    require_digest "$transfer"
    [[ $(< "$mac/transfer-sha256") == "$transfer" ]] ||
        fail 'both hosts must use the same reviewed transfer archive'
    linux_pin=$(< "$pins/linux-protected-release-sha256")
    mac_pin=$(< "$pins/macos-protected-release-sha256")
    require_digest "$linux_pin"
    require_digest "$mac_pin"
    [[ $(< "$linux/evidence/protected/release-sha256") == "$linux_pin" &&
       $(< "$mac/evidence/protected/release-sha256") == "$mac_pin" ]] ||
        fail 'retained protected receipts differ from independently reviewed pins'

    phase=synthetic-pair
    "$verifier" handoff verify-archived-pair \
        "$linux/evidence/handoff" "$linux/evidence/area51-synthetic-linux-x86_64.tar.gz" \
        "$pins/linux-publisher.pub" "$pins/linux-reviewer.pub" \
        "$mac/evidence/handoff" "$mac/evidence/area51-synthetic-macos-arm64.tar.gz" \
        "$pins/macos-publisher.pub" "$pins/macos-reviewer.pub" > "$outcome/synthetic-pair.log" 2>&1
    grep -Eq "^Source SHA-256 $expected [|] Conformance policy [1-9][0-9]*$" "$outcome/synthetic-pair.log" ||
        fail 'authenticated synthetic receipts differ from the reviewed source'

    phase=protected-pair
    "$verifier" package verify-protected-pair "$expected" \
        "$linux/evidence/protected" "$pins/linux-protected-publisher.pub" "$linux_pin" \
        "$mac/evidence/protected" "$pins/macos-protected-publisher.pub" "$mac_pin" \
        > "$outcome/protected-pair.log" 2>&1
    printf '%s\n' "$expected" > "$outcome/source-sha256"
    printf '%s\n' "$transfer" > "$outcome/transfer-sha256"
    phase=complete
}

[[ $# -ge 2 ]] || usage
require_digest "$2"
case $1 in
    freeze) [[ $# == 3 ]] || usage; freeze "$2" "$3" ;;
    run) [[ $# -ge 5 && $# -le 7 ]] || usage; shift; run_host "$@" ;;
    verify) [[ $# == 7 ]] || usage; shift; verify_pair "$@" ;;
    *) usage ;;
esac
