#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $# == 2 ]]
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) platform=linux-x86_64; hash=(sha256sum) ;;
    Darwin:arm64) platform=macos-arm64; hash=(shasum -a 256) ;;
    *) exit 1 ;;
esac
archive="$1/area51-synthetic-$platform.tar.gz"
read -r digest _ < <("${hash[@]}" < "$archive")
parent="$repo/target/area51-source-installations"
mkdir -p -m 700 -- "$parent"
prefix="$parent/$digest"
if [[ ! -e $prefix ]]; then
    bash "$repo/ops/package-synthetic.sh" install "$archive" "$prefix" "$digest" "$2"
else
    bash "$repo/ops/package-synthetic.sh" verify "$prefix" "$2"
fi
"$prefix/area51" --version
if ! "$prefix/area51" doctor --managed; then
    printf '%s\n' 'Installed CLI, but the managed Hangar preflight did not pass.' >&2
    printf 'Check with: %q doctor --managed\n' "$prefix/area51" >&2
    exit 1
fi
printf '\nInitialize once with: %q init\nLaunch with: %q\n' "$prefix/area51" "$prefix/area51"
