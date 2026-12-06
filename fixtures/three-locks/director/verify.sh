#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -lt 1 || $# -gt 2 ]]; then
    printf 'Usage: verify.sh ASSEMBLED_CHECKOUT [SEED]\n' >&2
    exit 2
fi

fixture=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
assembled=$(cd -- "$1" && pwd -P)
stage=$(mktemp -d "${TMPDIR:-/tmp}/three-locks-verify.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir -- "$stage/src" "$stage/tests"

for input in rules.rs puzzles.rs terminal.rs; do
    file="$assembled/src/$input"
    if [[ ! -f $file || -L $file ]]; then
        printf 'Expected a regular assembled source file: %s\n' "$input" >&2
        exit 2
    fi
    cp -- "$file" "$stage/src/$input"
done

cp -- "$fixture/Cargo.toml" "$fixture/Cargo.lock" "$stage/"
cp -- "$fixture/src/main.rs" "$fixture/src/contract.rs" "$stage/src/"
cp -- "$fixture/director/checks.rs" "$stage/tests/director.rs"

if [[ $# == 2 ]]; then
    seed=$2
else
    read -r seed _ <<< "$(od -An -N 8 -t u8 /dev/urandom)"
fi
if [[ ! $seed =~ ^[0-9]+$ ]]; then
    printf 'Expected an unsigned decimal seed.\n' >&2
    exit 2
fi

cd -- "$stage"
export CARGO_TARGET_DIR="$stage/target"
cargo build --offline --locked --bin three-locks
rustc --edition 2021 "$fixture/director/transcript-oracle.rs" -o "$stage/transcript-oracle"
"$stage/transcript-oracle" "$seed" "$stage/target/debug/three-locks"
THREE_LOCKS_TEST_SEED="$seed" cargo test --offline --locked
