#!/usr/bin/env bash
# Stage trusted build tooling for the synthetic Linux x86-64 package only.
set -euo pipefail
umask 077
[[ $# == 1 || $# == 2 ]]
[[ $(uname -s):$(uname -m) == Linux:x86_64 ]]
stage=$1
version=0.4.7+ds-4ubuntu0.24.04.3
origin=https://archive.ubuntu.com/ubuntu/pool/universe/u/umoci
archive="umoci_${version}_amd64.deb"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
if [[ $# == 2 ]]; then
    cp -- "$2" "$temp/$archive"
else
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --retry 1 \
        --max-time 60 --max-filesize 2203364 "$origin/$archive" -o "$temp/$archive"
fi
(
    cd -- "$temp"
    printf '%s  %s\n' 3e943ee618a610c8fec181c7f2aa06f149e5292dfe73b70bf64901db744a776d "$archive" | sha256sum -c -
)
dpkg-deb --extract "$temp/$archive" "$temp/unpacked"
printf '%s  %s\n' 1d322e1f1d8b5c23991b76c390fc35d1cabbbac06cd553d0a4eaf37510c75cb8 "$temp/unpacked/usr/bin/umoci" | sha256sum -c -
notices="$stage/notices/umoci-0.4.7-noble.3"
mkdir -m 700 -p "$stage/runtime" "$notices"
install -m 500 "$temp/unpacked/usr/bin/umoci" "$stage/runtime/umoci-0.4.7-noble.3"
install -m 400 "$temp/unpacked/usr/share/doc/umoci/copyright" "$notices/COPYRIGHT"
printf '%s  %s\n' cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 /usr/share/common-licenses/Apache-2.0 | sha256sum -c -
install -m 400 /usr/share/common-licenses/Apache-2.0 "$notices/LICENSE"
printf 'Ubuntu package %s\n%s/%s\n%s\n' "$version" "$origin" "$archive" \
    'Corresponding distro source: https://packages.ubuntu.com/source/noble/umoci' > "$notices/SOURCE.txt"
