#!/bin/bash
# dpkg owns the archive. Managed workers use an owner-only installation.
set -euo pipefail
umask 077
caller_path=$PATH
export PATH=/usr/bin:/bin
fail() { printf 'area51: %s\n' "$*" >&2; exit 1; }
[[ $EUID != 0 ]] || fail 'run area51 as your normal user, without sudo'
bin=$(dirname -- "$(readlink -f -- "$0")")
resources="$bin/../share/area51"
read -r archive_sha source_sha extra < "$resources/runtime.pin"
[[ $archive_sha =~ ^[a-f0-9]{64}$ && $source_sha =~ ^[a-f0-9]{64}$ && -z $extra ]] ||
    fail 'invalid system package runtime pin'
[[ ${HOME:-} == /* ]] || fail 'HOME must be an absolute path'
cache="${XDG_DATA_HOME:-$HOME/.local/share}/area51-installations"
[[ $cache == /* ]] || fail 'XDG_DATA_HOME must be an absolute path'
mkdir -p -m 700 -- "$cache"
[[ -d $cache && ! -L $cache && -O $cache && $(stat -c %a "$cache") == 700 ]] ||
    fail 'runtime cache must be a private user-owned directory (mode 0700)'
prefix="$cache/$archive_sha"
# Cooperating first launches serialize. Older package versions in use are not moved.
exec 9<"$cache"
flock -x 9
if [[ ! -e $prefix && ! -L $prefix ]]; then
    bash "$resources/ops/package-synthetic.sh" install "$resources/runtime.tar.gz" \
        "$prefix" "$archive_sha" "$source_sha" >&2
fi
[[ -d $prefix && ! -L $prefix && -O $prefix && $(stat -c %a "$prefix") == 700 &&
    -f $prefix/area51 && ! -L $prefix/area51 && -O $prefix/area51 && -x $prefix/area51 ]] ||
    fail 'invalid private runtime installation'
export PATH=$caller_path
exec "$prefix/area51" "$@" 9<&-
