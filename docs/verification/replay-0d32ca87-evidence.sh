#!/bin/sh
# Replay the raw-evidence review from an already authenticated 0d32ca87 tar.
set -eu
umask 077
if [ "$#" -ne 2 ]; then
    printf '%s\n' 'Usage: sh review-raw-evidence.sh /absolute/extracted-review /absolute/new-output' >&2
    exit 2
fi
case "$1" in /*) ;; *) exit 2 ;; esac
case "$2" in /*) ;; *) exit 2 ;; esac
review_root=$1
output=$2
candidate=$review_root/target/area51-final-0d32ca87
source=0d32ca87d3d9d04209a5bda1785addb8cda65d0faccb88bbcb9433e97a97fbc5
transfer=3d0325be095b998b9650bd7deeb5784003827fe903731a6ebcd85ba65b08fb65
review_manifest=488c5635493487c864ab9c6a9a95f77985804658174dcf5c3b4868d20d8a1e4f

hash256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}

mkdir -- "$output"
mkdir -- "$output/frozen-source"
printf '%s  %s\n' "$transfer" "$candidate/freeze/source.tar.gz" |
    hash256 -c > "$output/source-transfer.log"
tar -xzf "$candidate/freeze/source.tar.gz" -C "$output/frozen-source"
bash "$output/frozen-source/ops/package-synthetic.sh" source-id > "$output/source-sha256"
test "$source" = "$(cat "$output/source-sha256")"
(
    cd "$candidate"
    printf '%s  %s\n' "$review_manifest" independent-review/review-evidence.sha256 |
        hash256 -c > "$output/review-manifest-pin.log"
    hash256 -c independent-review/review-evidence.sha256 > "$output/review-manifest.log"
)
python3 "$output/frozen-source/ops/review-mvp-evidence.py" "$source" \
    "$candidate/linux/evidence" "$candidate/macos/evidence" > "$output/rebuilt-index.json"
cmp "$candidate/mvp-evidence-index.json" "$output/rebuilt-index.json"
printf '%s\n' 'Frozen source, 100-entry review manifest, and rebuilt 35/34-observation index verified.'
