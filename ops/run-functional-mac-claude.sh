#!/usr/bin/env bash
# Remote half of the Functional MVP's explicitly authorized retained-work fixture.
# The caller must first verify the exact Linux and Mac pair and authorize this scope.
set -euo pipefail
umask 077
export LC_ALL=C
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin

fail() { printf 'run-functional-mac-claude: %s\n' "$*" >&2; exit 1; }
[[ $# == 13 && ${13} == --execute-approved-work-claude ]] ||
    fail 'usage: run-functional-mac-claude.sh TRUSTED_MAC_CHECKOUT TRUSTED_MAC_AREA51 RETAINED_STATE WORK_ORG_UUID ASSIGNMENT SOURCE_SHA MAC_ARCHIVE_SHA MAC_ARCHIVE MAC_HANDOFF MAC_PUBLISHER_KEY MAC_REVIEWER_KEY NEW_LIVE_PARENT --execute-approved-work-claude'
[[ $(uname -s):$(uname -m) == Darwin:arm64 ]] || fail 'approved route requires the Apple-silicon work Mac'

checkout=$1
verifier=$2
state=$3
org=$4
assignment=$5
source_sha=$6
archive_sha=$7
archive=$8
handoff=$9
publisher=${10}
reviewer=${11}
out=${12}
fixture_result=63da76ed55ec7a126ea123fd66eb7b5d774672d5366f82bc8d19af4e2af6dd99

for path in "$checkout" "$verifier" "$state" "$archive" "$handoff" "$publisher" "$reviewer" "$out"; do
    [[ $path == /* && $path != */ && ! -L $path ]] || fail 'absolute, non-symlink input paths are required'
done
[[ $assignment =~ ^[1-9][0-9]{0,8}$ ]] || fail 'invalid Assignment ID'
[[ $org =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ &&
   $org != 00000000-0000-0000-0000-000000000000 ]] || fail 'invalid approved work organization UUID'
for pin in "$source_sha" "$archive_sha"; do
    [[ $pin =~ ^[0-9a-f]{64}$ ]] || fail 'expected independently selected SHA-256 pins'
done

clean() { /usr/bin/env -i PATH="$PATH" LC_ALL=C "$@" </dev/null; }
hash() { /usr/bin/shasum -a 256 < "$1" | /usr/bin/cut -d ' ' -f 1; }
home=$(clean python3 -I -c 'import os, pwd; print(os.path.realpath(pwd.getpwuid(os.geteuid()).pw_dir))' 2>/dev/null) ||
    fail 'could not determine the local operator home'
[[ $checkout == "$home/code/area51" && $state == "$home/.area51-retained-claude-work" ]] ||
    fail 'only the fixed authorized checkout and retained work Claude state are permitted'
[[ -d $checkout && -O $checkout && $(cd -- "$checkout" && pwd -P) == "$checkout" &&
   -d $state && -O $state && $(cd -- "$state" && pwd -P) == "$state" &&
   $(/usr/bin/stat -f '%Lp' "$state") == 700 ]] ||
    fail 'authorized checkout or existing private Director state is unavailable'

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
[[ $repo == "$checkout/target/functional-mvp/"*/run/source &&
   $handoff == "${repo%/source}/evidence/handoff" &&
   $archive == "${repo%/source}/evidence/area51-synthetic-macos-arm64.tar.gz" &&
   $out == "${repo%/run/source}/live/result" ]] ||
    fail 'selected frozen Mac attempt and evidence paths do not match'
out_parent=${out%/*}
[[ -d $out_parent && ! -L $out_parent && -O $out_parent &&
   $(cd -- "$out_parent" && pwd -P) == "$out_parent" &&
   $(/usr/bin/stat -f '%Lp' "$out_parent") == 700 ]] ||
    fail 'coordinator must reserve a private live parent for the exact attempt'
[[ -f $verifier && -x $verifier && -O $verifier && -d $handoff && -O $handoff ]] ||
    fail 'trusted Mac verifier or archive handoff is unavailable'
for file in "$archive" "$handoff/.area51-release" "$handoff/.area51-release.sig" "$publisher" "$reviewer"; do
    [[ -f $file && ! -L $file && -O $file ]] || fail 'missing approved regular archive or signing input'
done
claude="$checkout/target/claude-preflight-2.1.332/claude-linux-arm64-musl"
loader="$checkout/target/area51-bundle/runtime/compiler-1.96.0/lib/ld-musl-aarch64.so.1"
for file in "$claude" "$loader"; do
    [[ -f $file && ! -L $file && -O $file ]] || fail 'approved local Claude/loader inputs are unavailable'
done

[[ $(clean /bin/bash "$repo/ops/package-synthetic.sh" source-id 2>/dev/null) == "$source_sha" ]] ||
    fail 'frozen Mac checkout does not match reviewed source'
[[ $(hash "$archive") == "$archive_sha" ]] || fail 'selected Mac archive bytes differ'
clean "$verifier" handoff verify-archived-package "$handoff" "$archive" "$publisher" "$reviewer" >/dev/null 2>&1 ||
    fail 'selected Mac signed handoff verification failed'

mkdir -m 0700 -- "$out" || fail 'a new dedicated live directory is required; no retries or overwrite'
install=$out/install
review_dir=$out/review-private
# The archived signature is for the final upgrade, so its mandatory
# predecessor is not present in this disposable prefix. The handoff above
# authenticates these archive bytes; restore by that exact digest without
# replaying the upgrade receipt or creating any deployment authority.
clean /bin/bash "$repo/ops/package-synthetic.sh" install "$archive" "$install" "$archive_sha" "$source_sha" >/dev/null 2>&1 ||
    fail 'could not restore the exact authenticated Mac archive'
binary=$install/area51
clean /bin/bash "$repo/ops/package-synthetic.sh" verify "$install" "$source_sha" >/dev/null 2>&1 ||
    fail 'installed Mac inventory or code signature differs'
/usr/bin/cmp -s "$install/PACKAGE-MANIFEST" "$handoff/PACKAGE-MANIFEST" ||
    fail 'installed Mac inventory differs from signed handoff'
clean "$binary" director status "$state" >/dev/null 2>&1 ||
    fail 'existing retained Director identity did not verify'
# Upgrade only the already verified existing Director catalog to the selected candidate.
clean "$binary" init "$state" >/dev/null 2>&1 || fail 'existing authorized Director state could not be migrated'
clean "$binary" contractor import claude "$claude" "$loader" >/dev/null 2>&1 ||
    fail 'could not import the locally pinned Claude and musl payload'

clean /bin/bash "$repo/ops/prepare-functional-claude.sh" "$binary" "$state" "$assignment" "$org" "$review_dir" >/dev/null 2>&1 ||
    fail 'could not stage the exact synthetic Assignment, no provider contacted'
review_sha=$(clean python3 -I "$repo/ops/validate-functional-claude-review.py" "$review_dir" "$state" "$assignment"     "$org" "$install/PACKAGE-MANIFEST" 2>/dev/null) ||
    fail 'candidate preview is outside the independently approved fixture scope'
[[ $review_sha =~ ^[0-9a-f]{64}$ && $review_sha == "$(hash "$review_dir/claude.review")" &&
   $(< "$review_dir/expected-artifact-sha256") == "$fixture_result" ]] ||
    fail 'review bytes or expected artifact do not match the independent validation'
chmod 0400 "$review_dir/claude.review"
clean "$binary" contractor claude-assignment-approve "$state" "$assignment" "$org" "$review_dir/claude.review" >/dev/null 2>&1 ||
    fail 'product rejected the exact recipient approval, no provider contacted'
receipt=$out/approved-review-sha256
(set -o noclobber; printf '%s\n' "$review_sha" > "$receipt") ||
    fail 'could not stage the distinct pre-dispatch approval receipt'
chmod 0400 "$receipt"

clean python3 -I "$repo/ops/functional-live-evidence.py" run-approved-mac-claude \
    --verifier "$verifier" --install "$install" --archive "$archive" --handoff "$handoff" \
    --publisher "$publisher" --reviewer "$reviewer" --source "$source_sha" --archive-sha256 "$archive_sha" \
    --state "$state" --assignment "$assignment" --organization "$org" --approved-review "$review_dir/claude.review" \
    --review "$review_sha" --artifact "$fixture_result" --evidence "$out/evidence" --execute-approved-work-claude ||
    fail 'the single approved attempt did not produce a verified result; no automatic retry'
