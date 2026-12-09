#!/usr/bin/env bash
# Wrap the verified Linux synthetic archive without changing its inventory.
set -euo pipefail
umask 077
export LC_ALL=C
fail() { printf 'area51 deb: %s\n' "$*" >&2; exit 1; }
[[ $(uname -s):$(uname -m) == Linux:x86_64 && $# == 2 ]] ||
    fail 'usage on Linux x86-64: package-deb.sh SYNTHETIC_ARCHIVE OUTPUT_DIRECTORY'
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
archive=$1
[[ -f $archive && -f $archive.release ]] || fail 'missing archive or release metadata'
source=$(bash "$repo/ops/package-synthetic.sh" source-id)
read -r digest _ < <(sha256sum -- "$archive")
IFS= read -r header < "$archive.release"
[[ $header == 'AREA51 synthetic release v1' ]] &&
    grep -Fxq "platform linux-x86_64" "$archive.release" &&
    grep -Fxq "source-sha256 $source" "$archive.release" &&
    grep -Fxq "archive-sha256 $digest" "$archive.release" ||
    fail 'archive does not match the synthetic Linux release metadata and this checkout'
version=$(sed -n 's/^version = "\([0-9][0-9.]*\)"$/\1/p' "$repo/Cargo.toml")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'unexpected Cargo package version'
mkdir -p -- "$2"
output=$(cd -- "$2" && pwd -P)
work=$(mktemp -d "$output/.area51-deb.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
bash "$repo/ops/package-synthetic.sh" install "$archive" "$work/check" "$digest" "$source" >/dev/null
root="$work/root"
resources="$root/usr/share/area51"
mkdir -m 755 -p -- "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/man/man1" "$resources/ops"
chmod 755 "$root" "$root/usr" "$root/usr/share" "$root/usr/share/man" "$resources"
install -m 755 "$repo/ops/launch-deb.sh" "$root/usr/bin/area51"
install -m 644 "$repo/ops/package-synthetic.sh" "$resources/ops/package-synthetic.sh"
install -m 644 "$archive" "$resources/runtime.tar.gz"
printf '%s %s\n' "$digest" "$source" > "$resources/runtime.pin"
chmod 644 "$resources/runtime.pin"
gzip -n -c -- "$work/check/share/man/man1/area51.1" > "$root/usr/share/man/man1/area51.1.gz"
chmod 644 "$root/usr/share/man/man1/area51.1.gz"
# Fail if a host ELF pulls in a library not represented in Depends.
host_elf=("$work/check/area51" "$work/check/runtime/libkrun.so.1.19.8" "$work/check/runtime/libkrunfw.so.5.6.2")
if [[ -e $work/check/runtime/umoci-0.4.7-noble.3 ]]; then host_elf+=("$work/check/runtime/umoci-0.4.7-noble.3"); fi
for file in "${host_elf[@]}"; do
    needed=$(readelf -dW "$file")
    while IFS= read -r lib; do
        case "$lib" in
            libc.so.6|libgcc_s.so.1|libm.so.6|libpthread.so.0|libdl.so.2|librt.so.1|ld-linux-x86-64.so.2) ;;
            *) fail "unmapped host shared library: $lib" ;;
        esac
    done < <(sed -n '/(NEEDED)/s/.*\[\([^]]*\)\].*/\1/p' <<< "$needed")
done
glibc=$(readelf --version-info --wide "${host_elf[@]}" | grep -oE 'Name: GLIBC_[0-9]+(\.[0-9]+)+' |
    sed 's/Name: GLIBC_//' | sort -V | tail -1)
[[ $glibc =~ ^[0-9]+(\.[0-9]+)+$ ]] || fail 'could not determine host glibc requirement'
cat > "$root/DEBIAN/control" <<CONTROL
Package: area51
Version: $version
Architecture: amd64
Section: utils
Priority: optional
Maintainer: AREA51 maintainers <area51@localhost>
Depends: libc6 (>= $glibc), libgcc-s1, bash, coreutils, diffutils, findutils, grep, sed, tar, gzip, util-linux, awk
Suggests: bubblewrap, zstd, e2fsprogs, xdg-utils, gnome-keyring
Homepage: https://github.com/postworthy/area51
Description: Native compartmented agent harness
 Includes the pinned synthetic AREA51 Linux runtime. Protected
 deployment is not enabled. Isolated execution requires a compatible
 kernel, hardware virtualization, and access to /dev/kvm.
CONTROL
chmod 644 "$root/DEBIAN/control"
name="area51_${version}_amd64.deb"
# The runtime is already compressed. Do not spend time recompressing it.
dpkg-deb --root-owner-group -Znone --build "$root" "$work/$name"
(cd "$work" && sha256sum -- "$name" > "$name.sha256")
mv -f -- "$work/$name" "$work/$name.sha256" "$output/"
printf 'Debian package: %s/%s\n' "$output" "$name"
