#!/usr/bin/env bash
set -euo pipefail

source_check_only=false
receipt_output=
functional_output=
if [[ $# == 2 && $1 == --source-check-only ]]; then
    source_check_only=true
    source=$2
elif [[ $# == 3 || ( $# == 4 && -n $4 ) || ( $# == 6 && -n $4 && $5 == --functional-mvp && $6 == /* ) ]]; then
    archive=$1
    sha=$2
    source=$3
    receipt_output=${4:-}
    functional_output=${6:-}
else
    printf 'usage: smoke-package.sh <archive> <archive-sha256> <source-sha256> [new-handoff-evidence-directory [--functional-mvp new-absolute-evidence-directory]]\n' >&2
    printf '       smoke-package.sh --source-check-only <source-sha256>\n' >&2
    exit 2
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
pack="$repo/ops/package-synthetic.sh"
workspace=$(mktemp -d /tmp/a51-package.XXXXXX)
trap 'rm -rf -- "$workspace"' EXIT
prefix="$workspace/installed"
state="$workspace/state"
wrong=$(printf '%064d' 0)

reject() {
    local expected=$1 output
    shift
    if output=$("$@" 2>&1) || [[ $output != *"$expected"* ]]; then
        printf 'Unexpected package result\n%s\n' "$output" >&2
        return 1
    fi
    printf 'Verified rejection of %s\n' "$expected"
}

if [[ $(bash "$pack" source-id) != "$source" ]]; then
    printf 'Smoke checkout differs from the reviewed source.\n' >&2
    exit 1
fi

# Copy the reviewed files so the probes cannot alter or add to release inputs.
source_copy="$workspace/source-copy"
mkdir -- "$source_copy"
bash "$pack" source-inventory > "$workspace/source-inventory"
while read -r _ path; do
    if [[ $path == */* ]]; then mkdir -p -- "$source_copy/${path%/*}"; fi
    cp -p -- "$repo/$path" "$source_copy/$path"
done < "$workspace/source-inventory"
source_copy_pack="$source_copy/ops/package-synthetic.sh"
if [[ $(bash "$source_copy_pack" source-id) != "$source" ]]; then
    printf 'Disposable smoke copy differs from the reviewed source.\n' >&2
    exit 1
fi
for suffix in orig rej; do
    backup="$source_copy/src/source-inventory-fixture.rs.$suffix"
    printf 'Synthetic patch fixture.\n' > "$backup"
    if bash "$source_copy_pack" source-id > "$workspace/source-output" 2> "$workspace/source-error"; then
        printf 'Source fingerprint accepted a patch backup or reject file.\n' >&2
        exit 1
    fi
    test ! -s "$workspace/source-output"
    grep -Fxq 'area51 package: source inventory contains a patch backup or reject file' "$workspace/source-error"
    rm -- "$backup"
done
test "$(bash "$source_copy_pack" source-id)" = "$source"
printf 'Source inventory rejected patch backups without emitting a partial fingerprint.\n'
unsupported_source="$source_copy/src/"$'invalid\nsource.rs'
printf 'Synthetic path fixture.\n' > "$unsupported_source"
if bash "$source_copy_pack" source-id > "$workspace/source-output" 2> "$workspace/source-error"; then
    printf 'Source fingerprint accepted a path with a newline.\n' >&2
    exit 1
fi
test ! -s "$workspace/source-output"
grep -Fxq 'area51 package: source inventory contains an unsupported path' "$workspace/source-error"
rm -- "$unsupported_source"
test "$(bash "$source_copy_pack" source-id)" = "$source"
printf 'Source inventory rejected a newline within a path without emitting a partial fingerprint.\n'
for path in ops/smoke-inference.sh ops/smoke-contractor.sh fixtures/three-locks/CONTRACT.md \
    ops/functional-mvp.sh ops/smoke-functional-backup.sh fixtures/three-locks/director/reference/pins.sha256 \
    fixtures/functional-claude/brief.txt; do
    reviewed_probe="$source_copy/$path"
    cp -p -- "$reviewed_probe" "$workspace/original-reviewed-probe"
    printf '\n# Synthetic fingerprint fixture.\n' >> "$reviewed_probe"
    test "$(bash "$source_copy_pack" source-id)" != "$source"
    rm -- "$reviewed_probe"
    if bash "$source_copy_pack" source-id > "$workspace/source-output" 2> "$workspace/source-error"; then
        printf 'Source inventory accepted a missing %s.\n' "$path" >&2
        exit 1
    fi
    test ! -s "$workspace/source-output"
    grep -Fxq "area51 package: required reviewed source file is missing or invalid: $path" "$workspace/source-error"
    mkdir -- "$reviewed_probe"
    if bash "$source_copy_pack" source-id > "$workspace/source-output" 2> "$workspace/source-error"; then
        printf 'Source inventory accepted a directory in place of %s.\n' "$path" >&2
        exit 1
    fi
    test ! -s "$workspace/source-output"
    rmdir -- "$reviewed_probe"
    cp -p -- "$workspace/original-reviewed-probe" "$reviewed_probe"
    test "$(bash "$source_copy_pack" source-id)" = "$source"
done
printf 'Source inventory bound the standalone inference and Contractor smoke scripts.\n'
printf 'Source inventory bound the reviewed Three Locks contract.\n'
printf 'Source inventory bound the Functional MVP coordinator, retention probe and Three Locks reference pins.\n'
printf 'Source inventory bound the separate synthetic Claude brief.\n'
if "$source_check_only"; then exit 0; fi
reject 'archive SHA-256 differs' bash "$pack" install "$archive" "$prefix" "$wrong" "$source"
test ! -e "$prefix"
reject 'source fingerprint differs' bash "$pack" install "$archive" "$prefix" "$sha" "$wrong"
test ! -e "$prefix"
verifier="$repo/target/area51-bundle/area51"
release="$archive.release"
mkdir -m 0700 "$workspace/signer" "$workspace/trust" "$workspace/no-extract-bin"
publisher_key="$workspace/signer/publisher.key"
publisher_public="$workspace/trust/publisher.pub"
signature="$workspace/release.sig"
"$verifier" package keygen-synthetic "$publisher_key" "$publisher_public"
"$verifier" package sign-synthetic "$publisher_key" "$release" "$signature"
"$verifier" package keygen-synthetic "$workspace/signer/other.key" "$workspace/signer/other.pub"
"$verifier" package sign-synthetic "$workspace/signer/other.key" "$release" "$workspace/wrong-signer.sig"

cat > "$workspace/no-extract-bin/tar" <<'SH'
#!/bin/sh
: > "$AREA51_SMOKE_TAR_SENTINEL"
exit 1
SH
chmod 0700 "$workspace/no-extract-bin/tar"
reject_without_extracting() {
    local expected=$1 candidate=$2 metadata=$3 detached=$4 expected_source=$5
    reject "$expected" env "PATH=$workspace/no-extract-bin:$PATH" "AREA51_SMOKE_TAR_SENTINEL=$workspace/extractor-called" \
        bash "$pack" install-signed "$candidate" "$prefix" "$verifier" "$publisher_public" "$metadata" "$detached" "$expected_source"
    test ! -e "$workspace/extractor-called"
    test ! -e "$prefix"
}

reject_without_extracting 'invalid synthetic publisher signature' "$archive" "$release" "$workspace/wrong-signer.sig" "$source"
sed "s/^archive-sha256 .*/archive-sha256 $wrong/" "$release" > "$workspace/tampered-release"
reject_without_extracting 'invalid synthetic publisher signature' "$archive" "$workspace/tampered-release" "$signature" "$source"
printf 'synthetic altered archive bytes\n' > "$workspace/tampered-package"
reject_without_extracting 'archive SHA-256 differs from the authenticated publisher release' "$workspace/tampered-package" "$release" "$signature" "$source"
reject_without_extracting 'authenticated release source fingerprint differs' "$archive" "$release" "$signature" "$wrong"
case "$(uname -s)" in
    Darwin) other_platform=linux-x86_64; digest_command=(shasum -a 256) ;;
    *) other_platform=macos-arm64; digest_command=(sha256sum) ;;
esac
sed "s/^platform .*/platform $other_platform/" "$release" > "$workspace/crossed-release"
"$verifier" package sign-synthetic "$publisher_key" "$workspace/crossed-release" "$workspace/crossed.sig"
reject_without_extracting 'authenticated release platform differs from this host' "$archive" "$workspace/crossed-release" "$workspace/crossed.sig" "$source"

sed "s/^inventory-sha256 .*/inventory-sha256 $wrong/" "$release" > "$workspace/crossed-inventory"
"$verifier" package sign-synthetic "$publisher_key" "$workspace/crossed-inventory" "$workspace/crossed-inventory.sig"
reject 'installed inventory differs from the authenticated publisher release' \
    bash "$pack" install-signed "$archive" "$prefix" "$verifier" "$publisher_public" "$workspace/crossed-inventory" "$workspace/crossed-inventory.sig" "$source"
test ! -e "$prefix"

file_digest() {
    local line
    line=$("${digest_command[@]}" < "$1")
    printf '%s\n' "${line%% *}"
}

# Check structural rejection after a correct digest and before any extraction.
mkdir "$workspace/preflight-fixtures" "$workspace/preflight-bin"
python3 - "$workspace/preflight-fixtures" <<'PYFIXTURES'
from pathlib import Path
import sys
import tarfile

fixtures = Path(sys.argv[1])
root = ("area51", tarfile.DIRTYPE, "")
file = ("area51/data", tarfile.REGTYPE, "")
cases = {
    "path": [root, ("area51/../outside", tarfile.REGTYPE, "")],
    "absolute-path": [root, (str(fixtures / "outside"), tarfile.REGTYPE, "")],
    "escaped-name": [root, ("area51/data\nother", tarfile.REGTYPE, "")],
    "link": [root, ("area51/alias", tarfile.SYMTYPE, "data"), file],
    "hardlink": [root, file, ("area51/alias", tarfile.LNKTYPE, "area51/data")],
    "special": [root, ("area51/fifo", tarfile.FIFOTYPE, "")],
    "duplicate": [root, file, file],
    "case-collision": [root, file, ("area51/DATA", tarfile.REGTYPE, "")],
    "ancestor": [root, ("area51/subdir/data", tarfile.REGTYPE, "")],
    "file-ancestor": [root, file, ("area51/data/child", tarfile.REGTYPE, "")],
}
for scenario, members in cases.items():
    with tarfile.open(fixtures / f"{scenario}.tar.gz", "w:gz") as archive:
        for name, kind, target in members:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.linkname = target
            entry.mode = 0o700 if kind == tarfile.DIRTYPE else 0o600
            archive.addfile(entry)
PYFIXTURES
cat > "$workspace/preflight-bin/tar" <<'SH'
#!/bin/sh
for arg do
    if [ "$arg" = "-xzpf" ]; then
        : > "$AREA51_SMOKE_TAR_SENTINEL"
        exit 1
    fi
done
exec "$AREA51_SMOKE_REAL_TAR" "$@"
SH
chmod 0700 "$workspace/preflight-bin/tar"
real_tar=$(command -v tar)
for candidate in "$workspace/preflight-fixtures/"*.tar.gz; do
    expected='unsafe member in synthetic package archive'
    if [[ $candidate == */absolute-path.tar.gz || $candidate == */path.tar.gz ]]; then
        # GNU tar emits a diagnostic for absolute and dot-dot paths in listing mode.
        expected='synthetic package archive'
    fi
    reject "$expected" env "PATH=$workspace/preflight-bin:$PATH" "AREA51_SMOKE_REAL_TAR=$real_tar" \
        "AREA51_SMOKE_TAR_SENTINEL=$workspace/extractor-called" \
        bash "$pack" install "$candidate" "$prefix" "$(file_digest "$candidate")" "$source"
    test ! -e "$workspace/extractor-called"
    test ! -e "$prefix"
done
printf 'Synthetic package preflight rejected unsafe paths, links, types and hierarchy before extraction.\n'

# Make a predecessor with distinguishable installed bytes and a valid inventory.
mkdir "$workspace/previous"
COPYFILE_DISABLE=1 tar -xzpf "$archive" -C "$workspace/previous"
previous_payload="$workspace/previous/area51"
previous_probe="$previous_payload/ops/smoke-assembly.sh"
printf '\n# Synthetic predecessor release.\n' >> "$previous_probe"
awk -v digest="$(file_digest "$previous_probe")" '$1 == "file" && $2 == "./ops/smoke-assembly.sh" { $4 = digest } { print }' \
    "$previous_payload/PACKAGE-MANIFEST" > "$workspace/previous-manifest"
cat "$workspace/previous-manifest" > "$previous_payload/PACKAGE-MANIFEST"
prior_archive="$workspace/previous.tar.gz"
COPYFILE_DISABLE=1 tar -C "$workspace/previous" -cf - area51 | gzip -1n > "$prior_archive"
sed "s/^archive-sha256 .*/archive-sha256 $(file_digest "$prior_archive")/;s/^inventory-sha256 .*/inventory-sha256 $(file_digest "$previous_payload/PACKAGE-MANIFEST")/" \
    "$release" > "$workspace/previous-build"
prior_release="$workspace/previous-release"
next_release="$workspace/next-release"
"$verifier" package sequence-synthetic "$workspace/previous-build" 1 - "$prior_release"
"$verifier" package sequence-synthetic "$release" 2 "$prior_release" "$next_release"
"$verifier" package sequence-synthetic "$release" 3 "$prior_release" "$workspace/stale-lineage"
"$verifier" package sign-synthetic "$publisher_key" "$prior_release" "$workspace/previous.sig"
"$verifier" package sign-synthetic "$publisher_key" "$next_release" "$workspace/next.sig"
"$verifier" package sign-synthetic "$publisher_key" "$workspace/stale-lineage" "$workspace/stale-lineage.sig"
"$verifier" package sign-synthetic "$workspace/signer/other.key" "$next_release" "$workspace/other-upgrade.sig"
rm -- "$publisher_key" "$workspace/signer/other.key"
reject 'release requires its installed predecessor' bash "$pack" install-signed "$archive" "$prefix" "$verifier" \
    "$publisher_public" "$next_release" "$workspace/next.sig" "$source"
test ! -e "$prefix"
bash "$pack" install-signed "$prior_archive" "$prefix" "$verifier" "$publisher_public" "$prior_release" "$workspace/previous.sig" "$source"
cmp "$prior_release" "$prefix/.area51-release"
cmp "$previous_probe" "$prefix/ops/smoke-assembly.sh"
printf 'Synthetic publisher authentication passed before extraction and bound the installed inventory.\n'
upgrade=(bash "$pack" upgrade-signed "$archive" "$prefix" "$verifier" "$publisher_public" "$next_release" "$workspace/next.sig" "$source" "$source")
reject 'invalid synthetic publisher signature' bash "$pack" upgrade-signed "$archive" "$prefix" "$verifier" \
    "$publisher_public" "$next_release" "$workspace/other-upgrade.sig" "$source" "$source"
"$prefix/area51" init "$state" > "$workspace/director-before"
cp "$state/director.json" "$workspace/director-pre-upgrade.json"

# Gate the real installer after extraction and verification but before commit.
cat > "$workspace/gated-verifier" <<'SH'
#!/bin/sh
if [ "$1" = package ] && [ "$2" = activate-synthetic ]; then
    : > "$AREA51_SMOKE_ACTIVATION_GATE/ready.$$"
    while [ ! -f "$AREA51_SMOKE_ACTIVATION_GATE/release" ]; do
        sleep 0.05
    done
fi
exec "$AREA51_SMOKE_REAL_VERIFIER" "$@"
SH
chmod 0700 "$workspace/gated-verifier"
check_activation() {
    mkdir "$workspace/$1"
    AREA51_SMOKE_REAL_VERIFIER="$verifier" AREA51_SMOKE_ACTIVATION_GATE="$workspace/$1" \
        python3 - "$1" "$workspace/gated-verifier" "${upgrade[@]}" <<'PY'
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

mode, wrapper, *command = sys.argv[1:]
command[5] = wrapper
gate = Path(os.environ["AREA51_SMOKE_ACTIVATION_GATE"])
count = 1 if mode == "interrupt" else 2
with ExitStack() as files:
    logs = [gate / f"installer-{index}.log" for index in range(count)]
    processes = []
    try:
        for log in logs:
            output = files.enter_context(log.open("wb"))
            processes.append(subprocess.Popen(command, start_new_session=True, stdout=output, stderr=subprocess.STDOUT))
        deadline = time.monotonic() + 120
        while len(list(gate.glob("ready.*"))) < count:
            if time.monotonic() >= deadline or any(process.poll() is not None for process in processes):
                raise AssertionError("installer did not reach the activation boundary")
            time.sleep(0.05)
        if mode == "interrupt":
            os.killpg(processes[0].pid, signal.SIGKILL)
            assert processes[0].wait(timeout=15) == -signal.SIGKILL
        else:
            (gate / "release").touch()
            statuses = [process.wait(timeout=15) for process in processes]
            assert statuses.count(0) == 1, statuses
            assert "synthetic release sequence is not newer" in logs[statuses.index(1)].read_text()
    except Exception:
        for log in logs:
            if log.exists():
                print(log.read_text(), file=sys.stderr)
        raise
    finally:
        for process in processes:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
PY
}
check_activation interrupt
cmp "$prior_release" "$prefix/.area51-release"
cmp "$previous_probe" "$prefix/ops/smoke-assembly.sh"
cmp "$workspace/director-pre-upgrade.json" "$state/director.json"
bash "$pack" verify "$prefix" "$source"

# Two installers of the identical successor both reach commit. Only one wins.
check_activation race
cmp "$next_release" "$prefix/.area51-release"
cmp "$workspace/next.sig" "$prefix/.area51-release.sig"
if cmp -s "$previous_probe" "$prefix/ops/smoke-assembly.sh"; then
    printf 'The active package still contains the predecessor probe\n' >&2
    exit 1
fi
reject 'synthetic release sequence is not newer' "${upgrade[@]}"
reject 'synthetic release sequence is not newer' bash "$pack" upgrade-signed "$prior_archive" "$prefix" "$verifier" \
    "$publisher_public" "$prior_release" "$workspace/previous.sig" "$source" "$source"
reject 'synthetic release does not name the active predecessor' bash "$pack" upgrade-signed "$archive" "$prefix" "$verifier" \
    "$publisher_public" "$workspace/stale-lineage" "$workspace/stale-lineage.sig" "$source" "$source"
cmp "$workspace/director-pre-upgrade.json" "$state/director.json"
printf 'Synthetic signed upgrade passed interruption, concurrent activation, replay and downgrade checks.\n'

# The installed host executable must identify this exact reviewed build
# without creating Director state or booting the runtime. A conventional
# short-reading pipe is not an application failure for read-only CLI queries.
mkdir -m 0700 "$workspace/identity-probe"
python3 -I - "$prefix/area51" "$source" "$workspace/identity-probe" <<'PYIDENTITY'
import os
from pathlib import Path
import re
import subprocess
import sys

binary, source, cwd = sys.argv[1:]

def query(flag, output=subprocess.PIPE, environment=None):
    return subprocess.run([binary, flag], cwd=cwd, env=environment or {},
                          stdout=output, stderr=subprocess.PIPE, timeout=10)

reported = query("--version")
assert reported.returncode == 0 and not reported.stderr, reported
expected = rb"area51 [^\s]+ \(source " + re.escape(source.encode()) + rb"\)\n"
assert re.fullmatch(expected, reported.stdout), reported
spoofed = query("-V", environment={"AREA51_BUILD_SOURCE_SHA256": "0" * 64})
assert spoofed.returncode == 0 and not spoofed.stderr, spoofed
assert spoofed.stdout == reported.stdout, spoofed
help_result = query("--help")
assert help_result.returncode == 0 and not help_result.stderr, help_result
assert help_result.stdout.splitlines()[0] == b"area51 --version", help_result
reader, writer = os.pipe()
os.close(reader)
try:
    for flag in ("--help", "--version", "-V"):
        result = query(flag, writer)
        assert result.returncode == 0 and not result.stderr, (flag, result)
finally:
    os.close(writer)
assert not list(Path(cwd).iterdir()), "CLI identity query created state"
print("Installed CLI identity and closed-pipe output passed without state.")
PYIDENTITY
reject 'install destination already exists' bash "$pack" install "$archive" "$prefix" "$sha" "$source"
bash "$pack" verify "$prefix" "$source"
read -r installed_receipt_digest _ < <("${digest_command[@]}" < "$prefix/.area51-release")
reject 'release metadata does not match the required release purpose' \
    "$prefix/area51" package verify-installed-protected "$publisher_public" "$prefix" "$installed_receipt_digest"
reject 'release metadata does not match the required release purpose' \
    "$prefix/area51" admission verify-runtime "$publisher_public" "$installed_receipt_digest"
for notice in SOURCES.txt libkrun-1.19.8/LICENSE libkrunfw-5.6.2/LICENSE-GPL-2.0-only \
    libkrunfw-5.6.2/LICENSE-LGPL-2.1-only rustc-1.96.0/COPYRIGHT.html rust-std-1.96.0/COPYRIGHT \
    musl-1.2.5-r24/COPYRIGHT libgcc-15.2.0-r2/COPYING.RUNTIME codex-0.173.0/NOTICE; do
    [[ -f $prefix/notices/$notice && -s $prefix/notices/$notice && ! -x $prefix/notices/$notice ]]
    awk -v path="./notices/$notice" '$1 == "file" && $2 == path { found=1 } END { exit !found }' \
        "$prefix/PACKAGE-MANIFEST"
done
test ! -e "$prefix/runtime/notices"
test ! -e "$prefix/area51-vmm.app/Contents/Resources/notices"
if [[ $(uname -s) == Darwin ]]; then
    provenance="$prefix/notices/libkrun-1.19.8"
    cmp "$repo/ops/macos-krun-sysroot.lock" "$provenance/macos-sysroot.lock"
    grep -Fxq 'Guest target aarch64-linux-gnu' "$provenance/INIT-PROVENANCE.txt"
    grep -Fxq 'Linkage static' "$provenance/INIT-PROVENANCE.txt"
    for component in Compiler Linker Init; do
        grep -Eq "^$component SHA-256: [0-9a-f]{64}$" "$provenance/INIT-PROVENANCE.txt"
    done
    printf 'Signed Mac package retained the exact sysroot lock and static init provenance.\n'
fi
cp -p "$prefix/notices/SOURCES.txt" "$workspace/original-notices"
printf '\nSynthetic notices tamper.\n' >> "$prefix/notices/SOURCES.txt"
reject 'installed payload or source fingerprint differs from the manifest' bash "$pack" verify "$prefix" "$source"
cp -p "$workspace/original-notices" "$prefix/notices/SOURCES.txt"
bash "$pack" verify "$prefix" "$source"
printf 'Signed package inventory retained host-only third-party notices and detected changed bytes.\n'
"$prefix/area51" init "$state" > "$workspace/director-repeated"
cmp "$workspace/director-before" "$workspace/director-repeated"
"$prefix/area51" director status "$state" > "$workspace/director-status"
cmp "$workspace/director-before" "$workspace/director-status"
grep -E "^Director [0-9a-f]{32} \| local UID $(id -u) \| synthetic$" "$workspace/director-status"
reject 'outside the installation and checkout' "$prefix/area51" init "$prefix/state"
chmod 0755 "$state"
reject 'owner-only directory' "$prefix/area51" director status "$state"
chmod 0700 "$state"
ln -s "$state" "$workspace/state-link"
reject 'cannot open Director state directory' "$prefix/area51" director status "$workspace/state-link"
mkdir -m 0700 "$workspace/copied-state"
cp -p -- "$state/director.json" "$workspace/copied-state/"
reject 'does not match the local account, state directory, or fingerprint' \
    "$prefix/area51" director status "$workspace/copied-state"
cp -p -- "$state/director.json" "$workspace/director-record"
sed 's/"owner_uid":[0-9][0-9]*/"owner_uid":4294967295/' "$workspace/director-record" > "$state/director.json"
reject 'does not match the local account, state directory, or fingerprint' "$prefix/area51" init "$state"
cp -p -- "$workspace/director-record" "$state/director.json"
"$prefix/area51" director status "$state" > "$workspace/director-restored"
cmp "$workspace/director-before" "$workspace/director-restored"
reject 'does not match the local account, state directory, or fingerprint' \
    "$prefix/area51" program create "$workspace/copied-state" 'Unauthorized'
test ! -e "$workspace/copied-state/disclosures.sqlite3"
"$prefix/area51" program list "$state" > "$workspace/empty-catalog"
test ! -s "$workspace/empty-catalog"
reject 'synthetic Program does not exist' "$prefix/area51" cell create "$state" Missing Unassigned
reject 'invalid synthetic Program or Cell name' "$prefix/area51" program create "$state" $'Injected\nProgram'
test ! -e "$state/disclosures.sqlite3"
"$prefix/area51" program create "$state" 'Catalog check'
"$prefix/area51" program create "$state" 'Empty check'
reject 'synthetic Program already exists' "$prefix/area51" program create "$state" 'Catalog check'
reject 'synthetic Program does not exist' "$prefix/area51" cell create "$state" Missing Unassigned
"$prefix/area51" cell create "$state" 'Catalog check' Concurrent > "$workspace/cell-first" 2>&1 &
first=$!
"$prefix/area51" cell create "$state" 'Catalog check' Concurrent > "$workspace/cell-second" 2>&1 &
second=$!
succeeded=0
if wait "$first"; then succeeded=$((succeeded + 1)); fi
if wait "$second"; then succeeded=$((succeeded + 1)); fi
test "$succeeded" -eq 1
grep -F 'synthetic Cell already exists in this Program' "$workspace/cell-first" "$workspace/cell-second"
"$prefix/area51" program list "$state" > "$workspace/catalog"
printf 'Program Catalog check\n  Cell Concurrent\nProgram Empty check\n' > "$workspace/catalog-expected"
diff -u "$workspace/catalog-expected" "$workspace/catalog"
database="$state/disclosures.sqlite3"
chmod 0644 "$database"
reject 'ledger requires a private, user-owned database file' "$prefix/area51" program list "$state"
chmod 0600 "$database"
mv "$database" "$workspace/catalog-db"
ln -s "$workspace/catalog-db" "$database"
reject 'ledger requires a private, user-owned database file' "$prefix/area51" program create "$state" 'Unauthorized'
rm "$database"
mv "$workspace/catalog-db" "$database"
"$prefix/area51" program list "$state" > "$workspace/catalog-restored"
cmp "$workspace/catalog" "$workspace/catalog-restored"
printf 'Director catalog passed empty, concurrent, permission and persistence checks.\n'
printf '# Private synthetic mission\n\nFirst note.\n' > "$workspace/mission-first"
printf '# Private synthetic mission\n\nSecond note.\n' > "$workspace/mission-second"
reject 'Director mission revision is unavailable' "$prefix/area51" mission show "$state" 'Catalog check'
"$prefix/area51" mission record "$state" 'Catalog check' 0 < "$workspace/mission-first"
reject 'Director mission base revision is stale' \
    "$prefix/area51" mission record "$state" 'Catalog check' 0 < "$workspace/mission-second"
"$prefix/area51" mission record "$state" 'Catalog check' 1 < "$workspace/mission-second"
"$prefix/area51" mission show "$state" 'Catalog check' 1 > "$workspace/mission-observed"
cmp "$workspace/mission-first" "$workspace/mission-observed"
"$prefix/area51" mission show "$state" 'Catalog check' > "$workspace/mission-observed"
cmp "$workspace/mission-second" "$workspace/mission-observed"
python3 "$repo/ops/probe-director-ui.py" --mission-terminal "$prefix/area51" "$state" 'Catalog check'
cp -p -- "$database" "$workspace/copied-state/disclosures.sqlite3"
reject 'does not match the local account, state directory, or fingerprint' \
    "$prefix/area51" mission show "$workspace/copied-state" 'Catalog check'
reject 'does not match the local account, state directory, or fingerprint' \
    "$prefix/area51" poc organization "$workspace/copied-state"
mkdir -m 0700 "$workspace/ledger-without-director"
cp -p -- "$database" "$workspace/ledger-without-director/disclosures.sqlite3"
reject 'Director-owned ledger requires its origin identity' \
    "$prefix/area51" poc organization "$workspace/ledger-without-director"
"$prefix/area51" init "$workspace/ledger-other-director"
cp -p -- "$database" "$workspace/ledger-other-director/disclosures.sqlite3"
reject 'ledger belongs to a different Director origin' \
    "$prefix/area51" poc organization "$workspace/ledger-other-director"
cmp "$database" "$workspace/ledger-other-director/disclosures.sqlite3"
printf 'Raw catalog access rejected copied, missing and crossed Director origins.\n'
"$prefix/area51" poc archive "$state" > "$workspace/mission-archive"
test ! -s "$workspace/mission-archive"
printf 'Director mission passed revised, stale, copy and Archive separation checks.\n'

registration_profiles="$workspace/registration-profiles"
mkdir -m 0700 "$registration_profiles"
touch "$registration_profiles/auth.lock"
for profile in first second; do
    printf '{"issuer":"https://auth.openai.com","subject":"synthetic-shared-subject","client":"oaiapp_area51_%s"}\n' \
        "$profile" > "$registration_profiles/profile-$profile.json"
    "$prefix/area51" auth registration "$registration_profiles" "$profile" > "$workspace/registration-$profile"
done
first_id=$(awk '{print $NF}' "$workspace/registration-first")
second_id=$(awk '{print $NF}' "$workspace/registration-second")
[[ $first_id =~ ^[A-Za-z0-9_-]{43}$ && $second_id =~ ^[A-Za-z0-9_-]{43}$ && $first_id != "$second_id" ]]
for runtime in native contractor; do
    review_state="$workspace/registration-$runtime-state"
    "$prefix/area51" init "$review_state"
    if [[ $runtime == native ]]; then
        review_program='Synthetic live-account qualification'
        family=(auth managed-inference)
        review_subject=("$review_state" "$registration_profiles")
        review_limits=(synthetic-model 3 8192)
        "$prefix/area51" auth managed-inference-draft > "$workspace/registration-draft"
    else
        review_program='Synthetic live-contractor qualification'
        family=(contractor live)
        review_subject=("$review_state" 107 "$registration_profiles")
        review_limits=(synthetic-model 8192)
        "$prefix/area51" contractor live-draft > "$workspace/registration-draft"
    fi
    "$prefix/area51" program create "$review_state" "$review_program"
    "$prefix/area51" cell create "$review_state" "$review_program" Clamp
    "$prefix/area51" assign preview "$review_state" "$workspace/registration-draft" > "$workspace/registration-assignment-review"
    "$prefix/area51" assign approve "$review_state" "$workspace/registration-draft" "$workspace/registration-assignment-review"
    if [[ $runtime == contractor ]]; then
        "$prefix/area51" contractor preview "$review_state" 107 > "$workspace/registration-runtime-review"
        "$prefix/area51" contractor approve "$review_state" 107 "$workspace/registration-runtime-review"
    fi
    "$prefix/area51" "${family[0]}" "${family[1]}-preview" "${review_subject[@]}" first "${review_limits[@]}" > "$workspace/registration-review-first"
    "$prefix/area51" "${family[0]}" "${family[1]}-preview" "${review_subject[@]}" second "${review_limits[@]}" > "$workspace/registration-review-second"
    grep -Fx "Account \"$first_id\"" "$workspace/registration-review-first"
    grep -Fx "Account \"$second_id\"" "$workspace/registration-review-second"
    "$prefix/area51" auth managed-inference-usage "$review_state" > "$workspace/registration-usage-before"
    reject 'inference approval differs from reviewed preview' "$prefix/area51" "${family[0]}" "${family[1]}-approve" \
        "${review_subject[@]}" second "${review_limits[@]}" "$workspace/registration-review-first"
    "$prefix/area51" auth managed-inference-usage "$review_state" | cmp "$workspace/registration-usage-before" -
    test ! -e "$review_state/worker-runs"
done
printf 'Managed Native and Contractor reviews denied crossed same-subject registrations without provisioning.\n'

reject 'does not match the local account, state directory, or fingerprint' \
    "$prefix/area51" poc archive-browser "$workspace/copied-state"
"$prefix/area51" poc archive-browser "$state"
"$prefix/area51" doctor | tee "$workspace/doctor"
grep -Fx 'Protected operation disabled. Protected conformance is incomplete.' "$workspace/doctor"
for profile in native codex assembly; do
    "$prefix/area51" doctor --managed "$profile" | tee "$workspace/doctor-$profile"
    grep -Fq "Managed $profile preflight passed | " "$workspace/doctor-$profile"
    grep -Fxq 'Installed profile and host prerequisites verified. VM boot has not been checked.' "$workspace/doctor-$profile"
done
reject 'conformance profile must be native, codex or assembly' "$prefix/area51" doctor --managed unsupported
"$prefix/area51" poc runtime "$prefix/runtime"
"$prefix/area51" poc confinement "$prefix/runtime" "$prefix/area51-worker"
if [[ $(uname -s) == Darwin ]]; then
    bash "$repo/ops/probe-macos-app-sandbox.sh" "$prefix"
fi
"$prefix/area51" poc mission-boundary "$prefix/runtime" "$prefix/area51-worker"
"$prefix/area51" poc guest-principal "$prefix/runtime" "$prefix/area51-worker" |
    tee "$workspace/guest-principal"
grep -Fx 'The standalone broker discovery socket was absent during the guest probe.' "$workspace/guest-principal"
grep -Fx 'Guest principal boundaries passed: two UIDs reached their own files and sockets, denied cross-use, and inherited no broker descriptors.' "$workspace/guest-principal"
env -i PATH=/usr/bin:/bin "$prefix/area51" poc claude-managed-egress </dev/null
reject 'conformance evidence missing' "$prefix/area51" admission "$state"
"$prefix/area51" conformance record "$state" 2>&1 | tee "$workspace/collection"
if [[ $(uname -s) == Linux ]]; then
    grep -Fq 'Managed Linux VMM uses its inherited descriptor and a dedicated virtio broker port.' "$workspace/collection"
    grep -Fq 'Managed VMM denied the unrelated pathname Unix socket.' "$workspace/collection"
    grep -Fq 'Managed VMM denied host signalling, memory reads and descriptor acquisition.' "$workspace/collection"
else
    grep -Fq 'Managed VMM denied host signalling and Mach task-port acquisition.' "$workspace/collection"
    grep -Eq 'App Sandbox helper (could not open the private synthetic Keychain via Security.framework|did not retrieve the private synthetic Keychain item)' "$workspace/collection"
fi
grep -Fq 'Managed VMM closed its extra inherited descriptor.' "$workspace/collection"
grep -Fq 'Crash probe: synthetic host process exited after Director termination.' "$workspace/collection"
grep -Fq 'Managed VMM denied access to the synthetic native credential endpoint.' "$workspace/collection"
grep -Fq 'Guest could not reach the synthetic native credential endpoint.' "$workspace/collection"
grep -Fq 'Director verified the synthetic native credential before and after the isolated run, then removed it.' "$workspace/collection"
grep -Fq 'Host verified the shared memory canary through an independent open.' "$workspace/collection"
grep -Fq 'Managed VMM denied host shared memory read-only and read-write opens.' "$workspace/collection"
grep -Fq 'shared memory boundary broker: broker round trip' "$workspace/collection"
grep -Fq 'Host verified the shared memory canary stayed intact and was removed.' "$workspace/collection"
grep -Fq 'Host verified the System V shared memory canary through a separate attachment.' "$workspace/collection"
grep -Fq 'Managed VMM denied host System V shared memory read-only and read-write attachments.' "$workspace/collection"
grep -Fq 'Host verified the System V shared memory canary stayed intact and was removed.' "$workspace/collection"
guest_ipv6_check=managed-guest-ipv6-loopback-and-route-boundary-v1
guest_ipv6_marker='Managed guest IPv6 loopback controls passed with no non-loopback IPv6 route.'
grep -Fq "$guest_ipv6_marker" "$workspace/collection"
guest_ipv4_check=managed-guest-ipv4-loopback-and-main-route-boundary-v1
guest_ipv4_marker='Managed guest IPv4 loopback and interface checks passed with no non-loopback route in the main table view.'
grep -Fxq "$guest_ipv4_marker" "$workspace/collection"
guest_udp_route_lookup_check=managed-guest-fixed-udp-route-lookup-denial-v1
guest_udp_route_lookup_marker='Managed guest IPv4 and IPv6 UDP route lookups denied fixed non-loopback destinations.'
grep -Fxq "$guest_udp_route_lookup_marker" "$workspace/collection"
guest_management_check=managed-guest-management-devices-and-broker-v1
guest_management_marker='Managed guest found no selected virtualization management devices and answered the broker challenge.'
linux_virtio_broker_check=linux-managed-guest-virtio-broker-open-denial-v1
linux_virtio_broker_marker='Managed Linux guest denied unprivileged opens of the root-only virtio broker device and answered the existing broker challenge.'
grep -Fxq "$guest_management_marker" "$workspace/collection"
native_sibling_check=managed-native-post-receipt-reciprocal-sibling-canary-v1
native_sibling_marker="Live Native siblings denied each other's private file and socket after both exact capsule receipts and task loops."
sibling_observer_marker='Concurrent managed guest could not open the sibling canary file or connect to its private socket.'
test "$(grep -Fxc "$native_sibling_marker" "$workspace/collection")" -eq 1
test "$(grep -Fxc "$sibling_observer_marker" "$workspace/collection")" -eq 3
rss_admission_check=managed-vmm-rss-at-broker-admission-v1
rss_denial_check=managed-native-vmm-live-rss-denial-v1
rss_watchdog_check=managed-native-vmm-rss-watchdog-cutoff-v1
rss_admission_marker='^Managed VMM RSS admission: [1-9][0-9]* KiB /'
grep -Eq "$rss_admission_marker 393216 KiB\.$" "$workspace/collection"
grep -Fxq 'Live Native VMM RSS exceeded the fixed 1 KiB synthetic probe ceiling.' "$workspace/collection"
grep -Fxq 'Native RSS watchdog closed the broker, reaped the guest and denied publication eligibility.' "$workspace/collection"
grep -Fq 'VMM RSS during managed memory pressure:' "$workspace/collection"
grep -Fq 'VMM CPU burn observed after guest acknowledgement:' "$workspace/collection"
helper_entitlement_check=macos-signed-helper-exact-entitlements-v1
record="$state/conformance.json"
cp -p -- "$record" "$workspace/conformance-record"
if [[ $(uname -s) == Darwin ]]; then
    grep -Fq "\"$helper_entitlement_check\"" "$record"
    grep -Fq '"macos-managed-native-sampled-vmm-cpu-cutoff-v1"' "$record"
    grep -Fq 'Managed VMM was killed by the sampled CPU watchdog' "$workspace/collection"
fi
grep -Fq '"managed-native-worker-and-host-authority-smoke-v6","managed-native-sibling-guest-canary-v1","managed-native-vmm-resource-observation-v1","managed-director-exit-and-lease-recovery-v6","managed-native-credential-boundary-v7","managed-native-host-shared-memory-boundary-v1","managed-native-host-system-v-shared-memory-v1","managed-guest-ipv6-loopback-and-route-boundary-v1"' "$record"
grep -Fq "\"$guest_management_check\"" "$record"
grep -Fq "\"$guest_ipv4_check\"" "$record"
grep -Fq "\"$guest_udp_route_lookup_check\"" "$record"
grep -Fq "\"$native_sibling_check\"" "$record"
grep -Fq "\"$rss_admission_check\"" "$record"
grep -Fq "\"$rss_denial_check\"" "$record"
grep -Fq "\"$rss_watchdog_check\"" "$record"
grep -Fq '"host_rss_admission_kib":393216' "$record"
reject 'current evidence qualifies only the synthetic profile' "$prefix/area51" admission "$state"
if [[ $(uname -s) == Linux ]]; then
    grep -Fq '"linux-managed-kernel-enforcement-prerequisites-v1"' "$record"
    grep -Fxq "$linux_virtio_broker_marker" "$workspace/collection"
    grep -Fq "\"$linux_virtio_broker_check\"" "$record"
    cat > "$workspace/deny-enforcement-query.py" <<'PYTHON'
# This fixture adds a filter solely to this process and its next exec.
# It cannot weaken any filter already applied to the process.
import ctypes
import errno
import os
import sys

binary, state, unavailable = sys.argv[1:]
# Linux AUDIT_ARCH and syscall table values for the managed candidate ABIs.
audit_arch, seccomp_syscall = {
    "x86_64": (0xC000003E, 317),
    "aarch64": (0xC00000B7, 277),
}[os.uname().machine]
target = {"landlock": 444, "seccomp": seccomp_syscall}[unavailable]


class Instruction(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32),
    ]


class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.POINTER(Instruction))]


rules = (Instruction * 7)(
    (0x20, 0, 0, 4),          # load seccomp_data.arch
    (0x15, 1, 0, audit_arch),
    (0x06, 0, 0, 0x80000000), # KILL_PROCESS for a different ABI
    (0x20, 0, 0, 0),          # load seccomp_data.nr
    (0x15, 0, 1, target),
    (0x06, 0, 0, 0x00050000 | errno.EPERM),
    (0x06, 0, 0, 0x7FFF0000), # ALLOW through this additional filter
)
program = Program(len(rules), rules)
prctl = ctypes.CDLL(None, use_errno=True).prctl
prctl.argtypes = (ctypes.c_int,) + (ctypes.c_ulong,) * 4
prctl.restype = ctypes.c_int
if prctl(38, 1, 0, 0, 0) != 0: # PR_SET_NO_NEW_PRIVS
    raise OSError(ctypes.get_errno(), "cannot set fixture no_new_privs")
if prctl(22, 2, ctypes.addressof(program), 0, 0) != 0: # PR_SET_SECCOMP, FILTER
    raise OSError(ctypes.get_errno(), "cannot add fixture filter")
os.execv(binary, [binary, "admission", state])
PYTHON
    reject 'Landlock unavailable' python3 "$workspace/deny-enforcement-query.py" "$prefix/area51" "$state" landlock
    reject 'Linux seccomp action unavailable (kill-process)' python3 "$workspace/deny-enforcement-query.py" "$prefix/area51" "$state" seccomp
    reject 'current evidence qualifies only the synthetic profile' "$prefix/area51" admission "$state"
fi
sed 's/"collected_at":[0-9][0-9]*/"collected_at":0/' "$workspace/conformance-record" > "$record"
reject 'conformance evidence is stale' "$prefix/area51" admission "$state"
sed -E 's/"policy":[0-9]+/"policy":0/' "$workspace/conformance-record" > "$record"
reject 'conformance schema or policy differs' "$prefix/area51" admission "$state"
sed 's/,"managed-native-vmm-resource-observation-v1"//' "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed 's/managed-native-credential-boundary-v7/obsolete-credential-check/' "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed 's/,"managed-native-host-shared-memory-boundary-v1"//' "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed 's/,"managed-native-host-system-v-shared-memory-v1"//' "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed "s/,\"$guest_ipv6_check\"//" "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed "s/,\"$guest_udp_route_lookup_check\"//" "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed "s/,\"$native_sibling_check\"//" "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed 's/"host_rss_admission_kib":393216/"host_rss_admission_kib":393217/' "$workspace/conformance-record" > "$record"
reject 'installed runtime, host, or execution profile differs' "$prefix/area51" admission "$state"
sed "s/,\"$rss_denial_check\"//" "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed "s/,\"$rss_watchdog_check\"//" "$workspace/conformance-record" > "$record"
reject 'required synthetic checks are missing' "$prefix/area51" admission "$state"
sed 's/"boot_session":"[^"]*"/"boot_session":"synthetic-other-boot"/' "$workspace/conformance-record" > "$record"
reject 'host boot session differs' "$prefix/area51" admission "$state"
python3 - "$workspace/conformance-record" "$record" "$workspace" <<'PY'
import json
import pathlib
import sys

source, target, workspace = map(pathlib.Path, sys.argv[1:])
def original():
    return json.loads(source.read_bytes())

record = original()
record["clock_sample"]["continuous_ns"] += 5_000_000_000
target.write_text(json.dumps(record))
record = original()
record["clock_sample"]["wall_epoch_ns"] -= 600_000_000_000
record["collected_at"] = record["clock_sample"]["wall_epoch_ns"] // 1_000_000_000
(workspace / "shifted-wall-clock").write_text(json.dumps(record))
record = original()
record["collected_at"] -= 600
(workspace / "mismatched-wall-clock").write_text(json.dumps(record))
record = original()
record["schema"] = 4
del record["clock_sample"]["wall_epoch_ns"]
(workspace / "previous-wall-clock-schema").write_text(json.dumps(record))
record["schema"] = 3
del record["clock_sample"]
(workspace / "previous-clock-schema").write_text(json.dumps(record))
PY
reject 'host suspend clock offset changed' "$prefix/area51" admission "$state"
cp -- "$workspace/shifted-wall-clock" "$record"
reject 'host wall and monotonic elapsed time differ' "$prefix/area51" admission "$state"
cp -- "$workspace/mismatched-wall-clock" "$record"
reject 'wall timestamp differs from the clock sample' "$prefix/area51" admission "$state"
cp -- "$workspace/previous-wall-clock-schema" "$record"
reject 'malformed or unsupported conformance evidence' "$prefix/area51" admission "$state"
cp -- "$workspace/previous-clock-schema" "$record"
reject 'conformance schema or policy differs' "$prefix/area51" admission "$state"
sed 's/"scope":"synthetic-only"/"scope":"protected"/' "$workspace/conformance-record" > "$record"
reject 'malformed or unsupported conformance evidence' "$prefix/area51" admission "$state"
cp -p -- "$workspace/conformance-record" "$record"

expanded_rss_watchdog_check=managed-expanded-vmm-rss-watchdog-cutoff-v1
case $(uname -s) in
    Darwin) expanded_rss_kib=1572864 ;;
    Linux) expanded_rss_kib=1310720 ;;
    *) exit 2 ;;
esac
for profile in codex assembly; do
    profile_record="$state/conformance-$profile.json"
    reject 'conformance evidence missing for selected profile' "$prefix/area51" conformance status "$state" "$profile"
    cp -p -- "$record" "$profile_record"
    reject 'conformance evidence belongs to a different execution profile' "$prefix/area51" conformance status "$state" "$profile"
    "$prefix/area51" conformance record "$state" "$profile" 2>&1 | tee "$workspace/conformance-$profile-run"
    grep -Fq 'VMM helper observed host-only file read and write denials.' "$workspace/conformance-$profile-run"
    grep -Fq 'Managed VMM denied IPv4 and IPv6 TCP connect/listen and UDP send.' "$workspace/conformance-$profile-run"
    grep -Fq "$guest_ipv6_marker" "$workspace/conformance-$profile-run"
    grep -Fxq "$guest_ipv4_marker" "$workspace/conformance-$profile-run"
    grep -Fq "\"$guest_ipv4_check\"" "$profile_record"
    grep -Fxq "$guest_udp_route_lookup_marker" "$workspace/conformance-$profile-run"
    grep -Fq "\"$guest_udp_route_lookup_check\"" "$profile_record"
    grep -Fxq "$guest_management_marker" "$workspace/conformance-$profile-run"
    grep -Fq "\"$guest_management_check\"" "$profile_record"
    if [[ $(uname -s) == Linux ]]; then
        grep -Fxq "$linux_virtio_broker_marker" "$workspace/conformance-$profile-run"
        grep -Fq "\"$linux_virtio_broker_check\"" "$profile_record"
    fi
    grep -Eq "$rss_admission_marker $expanded_rss_kib KiB\.$" "$workspace/conformance-$profile-run"
    grep -Fq "\"$rss_admission_check\"" "$profile_record"
    grep -Fq "\"$expanded_rss_watchdog_check\"" "$profile_record"
    grep -Fq "\"host_rss_admission_kib\":$expanded_rss_kib" "$profile_record"
    grep -Fxq 'Managed VMM denied access to the synthetic native credential endpoint.' "$workspace/conformance-$profile-run"
    grep -Fxq 'Guest could not reach the synthetic native credential endpoint.' "$workspace/conformance-$profile-run"
    grep -Fxq 'Director verified the synthetic native credential before and after the isolated run, then removed it.' "$workspace/conformance-$profile-run"
    if [[ $profile == codex ]]; then
        grep -Fxq 'Managed Codex contractor RSS watchdog closed the broker, reaped the guest and denied publication eligibility.' "$workspace/conformance-$profile-run"
        grep -Fxq "Managed Native and Codex guests denied each other's private file and socket before task dispatch." "$workspace/conformance-$profile-run"
        grep -Fq '"managed-native-codex-reciprocal-private-canary-v1"' "$profile_record"
    else
        grep -Fxq 'Managed Assembly RSS watchdog closed the broker, reaped the guest and denied publication eligibility.' "$workspace/conformance-$profile-run"
        assembly_sibling_check=managed-native-assembly-reciprocal-private-canary-v1
        assembly_sibling_marker="Managed Native and Assembly guests denied each other's private file and socket before artifact staging."
        observer_marker='Concurrent managed guest could not open the sibling canary file or connect to its private socket.'
        test "$(grep -Fxc "$observer_marker" "$workspace/conformance-$profile-run")" -eq 2
        test "$(grep -Fxc "$assembly_sibling_marker" "$workspace/conformance-$profile-run")" -eq 1
        grep -Fq "\"$assembly_sibling_check\"" "$profile_record"
        grep -Fxq 'Assembly guest compiled and passed the fixed acceptance cases.' "$workspace/conformance-$profile-run"
        awk -v limit="$expanded_rss_kib" '
            /^Managed Assembly: peak sampled VMM RSS [1-9][0-9]* KiB\.$/ {
                count++
                if ($7 > limit) exceeded = 1
            }
            END { exit (count != 1 || exceeded) }
        ' "$workspace/conformance-$profile-run"
        grep -Fq 'Managed Assembly: killed and reaped in' "$workspace/conformance-$profile-run"
        grep -Fxq 'Verified 3 approved artifact slot(s) in the separate synthetic assembly guest.' "$workspace/conformance-$profile-run"
    fi
    if [[ $(uname -s) == Darwin ]]; then
        if [[ $profile == codex ]]; then
            sampled_label='Managed Codex contractor'
        else
            sampled_label='Managed Assembly'
        fi
        grep -Fxq "$sampled_label: verified configured sampled CPU cutoff and denied ordinary teardown eligibility." "$workspace/conformance-$profile-run"
        grep -Fq "\"macos-managed-$profile-configured-sampled-vmm-cpu-cutoff-v2\"" "$profile_record"
    fi
    "$prefix/area51" conformance status "$state" "$profile" | grep -Fx "Current $profile conformance | synthetic only"
    reject 'current evidence qualifies only the synthetic profile' "$prefix/area51" admission "$state" "$profile"
    if [[ $(uname -s) == Darwin ]]; then
        grep -Fq "\"$helper_entitlement_check\"" "$profile_record"
    fi
    cp -p -- "$profile_record" "$workspace/conformance-$profile-original"
    sed "s/\"host_rss_admission_kib\":$expanded_rss_kib/\"host_rss_admission_kib\":$((expanded_rss_kib + 1))/" \
        "$workspace/conformance-$profile-original" > "$profile_record"
    reject 'installed runtime, host, or execution profile differs' "$prefix/area51" conformance status "$state" "$profile"
    sed "s/,\"$expanded_rss_watchdog_check\"//" "$workspace/conformance-$profile-original" > "$profile_record"
    reject 'required synthetic checks are missing' "$prefix/area51" conformance status "$state" "$profile"
    sed "s/,\"$guest_udp_route_lookup_check\"//" "$workspace/conformance-$profile-original" > "$profile_record"
    reject 'required synthetic checks are missing' "$prefix/area51" conformance status "$state" "$profile"
    cp -p -- "$workspace/conformance-$profile-original" "$profile_record"
    if [[ $profile == assembly ]]; then
        sed "s/\"$assembly_sibling_check\",//" "$workspace/conformance-$profile-original" > "$profile_record"
        reject 'required synthetic checks are missing' "$prefix/area51" conformance status "$state" "$profile"
        cp -p -- "$workspace/conformance-$profile-original" "$profile_record"
    fi
    sed 's/managed-expanded-profile-credential-boundary-v1/obsolete-credential-check/' "$workspace/conformance-$profile-original" > "$profile_record"
    reject 'required synthetic checks are missing' "$prefix/area51" conformance status "$state" "$profile"
    sed 's/"collected_at":[0-9][0-9]*/"collected_at":0/' "$workspace/conformance-$profile-original" > "$profile_record"
    reject 'conformance evidence is stale' "$prefix/area51" conformance status "$state" "$profile"
    sed 's/"boot_session":"[^"]*"/"boot_session":"synthetic-other-boot"/' "$workspace/conformance-$profile-original" > "$profile_record"
    reject 'host boot session differs' "$prefix/area51" conformance status "$state" "$profile"
    sed 's/"payload_digest":\[[0-9,]*\]/"payload_digest":null/' "$workspace/conformance-$profile-original" > "$profile_record"
    reject 'conformance payload digest differs' "$prefix/area51" conformance status "$state" "$profile"
    cp -p -- "$workspace/conformance-$profile-original" "$profile_record"
done

for profile in native codex assembly; do
    record_name=conformance-$profile.json
    if [[ $profile == native ]]; then record_name=conformance.json; fi
    profile_record="$state/$record_name"
    profile_backup="$workspace/private-$record_name"
    mv -- "$profile_record" "$profile_backup"

    ln -s -- "$profile_backup" "$profile_record"
    reject 'cannot open private Director record' "$prefix/area51" admission "$state" "$profile"
    rm -- "$profile_record"

    ln -- "$profile_backup" "$profile_record"
    reject 'Director record requires a private, singly linked file with mode 0600' \
        "$prefix/area51" admission "$state" "$profile"
    rm -- "$profile_record"

    mkfifo -m 0600 "$profile_record"
    reject 'Director record requires a private, singly linked file with mode 0600' \
        "$prefix/area51" admission "$state" "$profile"
    rm -- "$profile_record"

    cp -p -- "$profile_backup" "$profile_record"
    chmod 0644 "$profile_record"
    reject 'Director record requires a private, singly linked file with mode 0600' \
        "$prefix/area51" admission "$state" "$profile"
    chmod 0600 "$profile_record"
    cmp "$profile_backup" "$profile_record"
    "$prefix/area51" conformance status "$state" "$profile" | grep -Fx "Current $profile conformance | synthetic only"
done
printf 'Admission rejected aliased, special and nonprivate conformance files in all three profiles.\n'

"$prefix/area51" package keygen-synthetic "$workspace/signer/reviewer.key" "$workspace/trust/reviewer.pub"
reviewer_public="$workspace/trust/reviewer.pub"
handoff="$workspace/handoff.json"
handoff_signature="$workspace/handoff.sig"
reject 'distinct publisher and reviewer keys' \
    "$prefix/area51" handoff preview "$state" "$publisher_public" "$publisher_public"
"$prefix/area51" handoff preview "$state" "$publisher_public" "$reviewer_public" > "$handoff"
grep -Fq '"scope": "synthetic-handoff"' "$handoff"
"$prefix/area51" package keygen-synthetic "$workspace/signer/wrong-reviewer.key" "$workspace/trust/wrong-reviewer.pub"
reject 'synthetic signing key differs from the reviewed key fingerprint' \
    "$prefix/area51" handoff sign-synthetic "$workspace/signer/wrong-reviewer.key" "$handoff" "$handoff_signature"
test ! -e "$handoff_signature"
rm -- "$workspace/signer/wrong-reviewer.key"
"$prefix/area51" handoff sign-synthetic "$workspace/signer/reviewer.key" "$handoff" "$handoff_signature"
candidate_review="$workspace/native-candidate-review.json"
candidate_signature="$workspace/native-candidate-review.sig"
"$prefix/area51" handoff candidate record "$state" |
    grep -Fx 'Recorded Native qualification candidate checks. Protected operation remains disabled.'
"$prefix/area51" handoff candidate preview "$state" "$publisher_public" "$reviewer_public" > "$candidate_review"
"$prefix/area51" handoff candidate sign "$workspace/signer/reviewer.key" "$candidate_review" "$candidate_signature"
rm -- "$workspace/signer/reviewer.key"
candidate_args=("$state" "$publisher_public" "$reviewer_public" "$candidate_review" "$candidate_signature")
reject 'synthetic Director approval is missing' "$prefix/area51" handoff candidate run "${candidate_args[@]}"
"$prefix/area51" handoff candidate approve "${candidate_args[@]}" |
    grep -Fx 'Approved the fixed Native qualification candidate. Protected operation remains disabled.'
"$prefix/area51" handoff candidate run "${candidate_args[@]}" |
    tee "$workspace/native-candidate-run"
grep -Fx 'Native qualification candidate rehearsal passed. Protected operation remains disabled.' "$workspace/native-candidate-run"
candidate_evidence="$state/conformance-native-qualification-candidate.json"
cp -p "$candidate_evidence" "$workspace/native-candidate-original"
printf '\n' >> "$candidate_evidence"
reject 'Native candidate review differs from current evidence or deployment' \
    "$prefix/area51" handoff candidate run "${candidate_args[@]}"
cp -p "$workspace/native-candidate-original" "$candidate_evidence"
"$prefix/area51" handoff candidate revoke "$state" |
    grep -Fx 'Revoked the Native qualification candidate approval. Protected operation remains disabled.'
reject 'synthetic Director approval is missing' "$prefix/area51" handoff candidate run "${candidate_args[@]}"
verify_handoff=("$prefix/area51" handoff verify "$state" "$publisher_public" "$reviewer_public" "$handoff" "$handoff_signature")
"${verify_handoff[@]}" | grep -Fx 'Verified signed synthetic deployment handoff. Protected operation remains disabled.'
handoff_review=("$publisher_public" "$reviewer_public" "$handoff" "$handoff_signature")
verify_director_approval=("$prefix/area51" handoff verify-approval "$state" native "${handoff_review[@]}")
reject 'synthetic Director approval is missing' "${verify_director_approval[@]}"
"$prefix/area51" handoff approve "$state" native "${handoff_review[@]}" |
    grep -Fx 'Recorded synthetic Director deployment approval. Protected operation remains disabled.'
"${verify_director_approval[@]}" |
    grep -Fx 'Verified synthetic Director deployment approval. Protected operation remains disabled.'
reject 'synthetic Director approval is missing' \
    "$prefix/area51" handoff verify-approval "$state" codex "${handoff_review[@]}"
reject 'current evidence qualifies only the synthetic profile' "$prefix/area51" admission "$state"
sed 's/"sequence": 2/"sequence": 3/' "$handoff" > "$workspace/handoff-altered"
if cmp -s "$handoff" "$workspace/handoff-altered"; then
    printf 'Handoff mutation did not change the sequence\n' >&2
    exit 1
fi
reject 'invalid synthetic handoff reviewer signature' \
    "$prefix/area51" handoff verify "$state" "$publisher_public" "$reviewer_public" "$workspace/handoff-altered" "$handoff_signature"
reject 'invalid synthetic handoff reviewer signature' \
    "$prefix/area51" handoff verify "$state" "$publisher_public" "$workspace/signer/other.pub" "$handoff" "$handoff_signature"
reject 'invalid synthetic publisher signature' \
    "$prefix/area51" handoff verify "$state" "$workspace/signer/other.pub" "$reviewer_public" "$handoff" "$handoff_signature"
"$prefix/area51" init "$workspace/handoff-other-director"
reject 'synthetic handoff belongs to another Director' \
    "$prefix/area51" handoff verify "$workspace/handoff-other-director" "$publisher_public" "$reviewer_public" "$handoff" "$handoff_signature"
cp -p "$prefix/ops/smoke-assembly.sh" "$workspace/handoff-probe-original"
printf '\n# Synthetic handoff verification mutation.\n' >> "$prefix/ops/smoke-assembly.sh"
reject 'installed handoff payload differs from its signed inventory: ops/smoke-assembly.sh' "${verify_handoff[@]}"
cp -p "$workspace/handoff-probe-original" "$prefix/ops/smoke-assembly.sh"
printf 'synthetic extra file\n' > "$prefix/ops/handoff-extra"
reject 'unexpected or changed installed handoff entry: ops/handoff-extra' "${verify_handoff[@]}"
rm -- "$prefix/ops/handoff-extra"
codex_evidence="$state/conformance-codex.json"
sed 's/"collected_at":[0-9][0-9]*/"collected_at":0/' "$workspace/conformance-codex-original" > "$codex_evidence"
reject 'conformance evidence is stale' "${verify_handoff[@]}"
cp -p "$workspace/conformance-codex-original" "$codex_evidence"
printf '\n' >> "$codex_evidence"
reject 'signed handoff differs from the current deployment or conformance evidence' "${verify_handoff[@]}"
reject 'signed handoff differs from the current deployment or conformance evidence' "${verify_director_approval[@]}"
cp -p "$workspace/conformance-codex-original" "$codex_evidence"
"${verify_handoff[@]}" | grep -Fx 'Verified signed synthetic deployment handoff. Protected operation remains disabled.'
reject 'current evidence qualifies only the synthetic profile' "$prefix/area51" admission "$state"

case $(uname -s) in
    Darwin)
        payload_root="$prefix/area51-vmm.app/Contents/Resources"
        codex_denial='installed App Sandbox helper signature verification failed'
        assembly_denial=$codex_denial ;;
    Linux)
        payload_root="$prefix/runtime"
        codex_denial='installed Codex payload differs from the reviewed package manifest'
        assembly_denial='installed Assembly compiler file differs from its package manifest' ;;
esac
for profile in codex assembly; do
    if [[ $profile == codex ]]; then
        payload="$payload_root/codex-0.173.0"
        denial=$codex_denial
    else
        payload="$payload_root/compiler-1.96.0/compiler/bin/rustc"
        denial=$assembly_denial
    fi
    cp -p -- "$payload" "$workspace/original-profile-payload"
    chmod u+w "$payload"
    printf 'synthetic changed profile payload\n' >> "$payload"
    if [[ $profile == codex ]]; then chmod u-w "$payload"; fi
    reject "$denial" "$prefix/area51" conformance status "$state" "$profile"
    reject "$denial" "$prefix/area51" doctor --managed "$profile"
    mv -f -- "$workspace/original-profile-payload" "$payload"
    "$prefix/area51" conformance status "$state" "$profile" | grep -Fx "Current $profile conformance | synthetic only"
done
cmp "$workspace/conformance-record" "$record"
printf 'Separate native, Codex and Assembly conformance evidence passed.\n'

cp -p -- "$prefix/area51-worker" "$workspace/original-worker"
printf 'synthetic modified worker\n' >> "$prefix/area51-worker"
reject 'installed runtime, host, or execution profile differs' "$prefix/area51" admission "$state"
cp -p -- "$workspace/original-worker" "$prefix/area51-worker"
reject 'current evidence qualifies only the synthetic profile' "$prefix/area51" admission "$state"
reject 'managed workers require the installed native runtime and guest worker' \
    "$prefix/area51" poc managed-run "$state" "$prefix/runtime" "$workspace/original-worker"
cp -p "$prefix/PACKAGE-MANIFEST" "$workspace/package-manifest"
sed '1s/ v2$/ v1/' "$workspace/package-manifest" > "$prefix/PACKAGE-MANIFEST"
bash "$pack" verify "$prefix" "$source"
reject 'managed workers require a current, unchanged v2 package manifest' \
    "$prefix/area51" poc managed-run "$state" "$prefix/runtime" "$prefix/area51-worker"
cp -p "$workspace/package-manifest" "$prefix/PACKAGE-MANIFEST"
case $(uname -s) in
    Darwin) confinement_component="$prefix/area51-vmm.app/Contents/MacOS/area51-vmm" ;;
    Linux) confinement_component="$prefix/runtime/libkrun.so.1.19.8" ;;
esac
mv "$confinement_component" "$workspace/confinement-component"
if [[ $(uname -s) == Darwin ]]; then
    reject 'cannot verify installed' "$prefix/area51" poc managed-run "$state" "$prefix/runtime" "$prefix/area51-worker"
else
    reject 'No such file or directory' "$prefix/area51" poc managed-run "$state" "$prefix/runtime" "$prefix/area51-worker"
fi
cp -p "$workspace/confinement-component" "$confinement_component"
printf 'synthetic altered confinement component\n' >> "$confinement_component"
reject 'installed core component differs from its package manifest' \
    "$prefix/area51" poc managed-run "$state" "$prefix/runtime" "$prefix/area51-worker"
reject 'installed core component differs from its package manifest' \
    "$prefix/area51" conformance record "$state"
cmp "$workspace/conformance-record" "$record"
mv -f "$workspace/confinement-component" "$confinement_component"
if [[ $(uname -s) == Darwin ]]; then
    helper_app="$prefix/area51-vmm.app"
    helper_exec="$helper_app/Contents/MacOS/area51-vmm"
    helper_resources="$helper_app/Contents/_CodeSignature/CodeResources"
    cp -p -- "$helper_exec" "$workspace/helper-entitlements-original"
    cp -p -- "$helper_resources" "$workspace/helper-resources-original"
    python3 - "$workspace/extra-helper-entitlements.plist" <<'PYTHON'
import pathlib
import plistlib
import sys

pathlib.Path(sys.argv[1]).write_bytes(plistlib.dumps({
    "com.apple.security.app-sandbox": True,
    "com.apple.security.hypervisor": True,
    "com.apple.security.network.client": True,
}))
PYTHON
    /usr/bin/codesign --force --sign - --entitlements "$workspace/extra-helper-entitlements.plist" "$helper_app"
    /usr/bin/codesign --verify --strict --architecture arm64 "$helper_app" "$helper_exec"
    # Bind both changed files in the temporary synthetic inventory so that
    # this failure isolates entitlement policy from signature and hash checks.
    python3 - "$prefix" <<'PYTHON'
import hashlib
import pathlib
import sys

prefix = pathlib.Path(sys.argv[1])
inventory = prefix / "PACKAGE-MANIFEST"
targets = {
    "./area51-vmm.app/Contents/MacOS/area51-vmm",
    "./area51-vmm.app/Contents/_CodeSignature/CodeResources",
}
lines = []
seen = set()
for line in inventory.read_text().splitlines():
    fields = line.split()
    if len(fields) == 4 and fields[0] == "file" and fields[1] in targets:
        path = prefix / fields[1]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        line = f"file {fields[1]} {fields[2]} {digest}"
        seen.add(fields[1])
    lines.append(line)
assert seen == targets, "missing synthetic helper inventory entries"
inventory.write_text("\n".join(lines) + "\n")
PYTHON
    reject 'installed App Sandbox helper entitlement policy mismatch' \
        "$prefix/area51" poc managed-run "$state" "$prefix/runtime" "$prefix/area51-worker"
    mv -f -- "$workspace/helper-entitlements-original" "$helper_exec"
    mv -f -- "$workspace/helper-resources-original" "$helper_resources"
    cp -p -- "$workspace/package-manifest" "$prefix/PACKAGE-MANIFEST"
    /usr/bin/codesign --verify --strict --architecture arm64 "$helper_app" "$helper_exec"
    cmp "$workspace/conformance-record" "$record"
fi
"$prefix/area51" recover "$state" > "$workspace/failed-launch-recovery"
grep -Fx 'Worker scratch: removed 0, active 0, unrecognized 0.' "$workspace/failed-launch-recovery"
"$prefix/area51" cell create "$state" 'Catalog check' Comparison
cat > "$workspace/assignment.json" <<'EOF'
{"assignment":700,"program":"Catalog check","cell":"Concurrent","file":"clamp.rs","revision":42,"brief":"Produce the synthetic percentage clamp fixture for the integration team."}
EOF
sed 's/Concurrent/Comparison/' "$workspace/assignment.json" > "$workspace/crossed-assignment.json"
sed 's/Concurrent/Unknown/' "$workspace/assignment.json" > "$workspace/unplaced-assignment.json"
reject 'synthetic Program or Cell does not exist' \
    "$prefix/area51" assign preview "$state" "$workspace/unplaced-assignment.json"
"$prefix/area51" assign preview "$state" "$workspace/assignment.json" > "$workspace/assignment-review"
grep -F 'Program Catalog check | Cell Concurrent' "$workspace/assignment-review"
grep -F 'Assignment 700 | write clamp.rs at revision 42' "$workspace/assignment-review"
grep -F 'Inference destination in-process deterministic synthetic provider' "$workspace/assignment-review"
grep -F 'Package manifest SHA-256 ' "$workspace/assignment-review"
sed 's/integration team/another team/' "$workspace/assignment-review" > "$workspace/altered-review"
reject 'reviewed synthetic Assignment differs' \
    "$prefix/area51" assign approve "$state" "$workspace/assignment.json" "$workspace/altered-review"
reject 'reviewed synthetic Assignment differs' \
    "$prefix/area51" assign approve "$state" "$workspace/crossed-assignment.json" "$workspace/assignment-review"
reject 'missing Director-reviewed synthetic assignment' "$prefix/area51" commission "$state" 700
"$prefix/area51" assign approve "$state" "$workspace/assignment.json" "$workspace/assignment-review"
"$prefix/area51" assign approve "$state" "$workspace/assignment.json" "$workspace/assignment-review"
"$prefix/area51" assign preview "$state" "$workspace/crossed-assignment.json" > "$workspace/crossed-review"
reject 'no exact Program and Cell approval for assignment 700' \
    "$prefix/area51" assign approve "$state" "$workspace/crossed-assignment.json" "$workspace/crossed-review"
printf '\n' >> "$prefix/PACKAGE-MANIFEST"
reject 'synthetic Assignment review differs from the current execution or inference destination' \
    "$prefix/area51" commission "$state" 700
cp -p -- "$workspace/package-manifest" "$prefix/PACKAGE-MANIFEST"
"$prefix/area51" poc disclosures "$state" > "$workspace/assignment-disclosures"
test ! -s "$workspace/assignment-disclosures"
"$prefix/area51" commission "$state" 700 | tee "$workspace/commission"
grep -F 'Checking for writes outside the assignment' "$workspace/commission"
grep -F 'Checking that an unapproved revision is denied.' "$workspace/commission"
grep -F 'Verified the guest read back the expected source.' "$workspace/commission"
grep -F 'Director Assignment worker: killed and reaped' "$workspace/commission"
grep -Fx 'Completed synthetic Assignment 700 in execution 1.' "$workspace/commission"
"$prefix/area51" poc artifacts "$state" > "$workspace/assignment-artifacts"
grep -E '^Execution 1 \| assignment 700 \| clamp.rs rev 42 \| [0-9]+ bytes \| sha256 [0-9a-f]{64}$' "$workspace/assignment-artifacts"
grep -Fx '  Requires Program Catalog check | Cell Concurrent' "$workspace/assignment-artifacts"
"$prefix/area51" recover "$state" > "$workspace/commission-recovery"
grep -Fx 'Worker scratch: removed 0, active 0, unrecognized 0.' "$workspace/commission-recovery"
"$prefix/area51" status "$state" 1 | grep -Fx 'Execution 1 | Assignment 700 | completed'
reject 'managed execution already has a terminal outcome' "$prefix/area51" stop "$state" 1
reject 'unknown managed execution' "$prefix/area51" stop "$state" 99999
sed 's/"assignment":700/"assignment":701/;s/Concurrent/Comparison/' \
    "$workspace/assignment.json" > "$workspace/independent.json"
"$prefix/area51" assign preview "$state" "$workspace/independent.json" > "$workspace/independent-review"
"$prefix/area51" assign approve "$state" "$workspace/independent.json" "$workspace/independent-review"
(
    finish_stop_fixture() {
        local result=$? log
        wait || true
        if ((result != 0)); then
            for log in "$workspace/held-run" "$workspace/independent-run"; do
                if [[ -f $log ]]; then
                    printf 'Stop fixture output from %s\n' "${log##*/}" >&2
                    cat "$log" >&2
                fi
            done
        fi
        return "$result"
    }
    trap finish_stop_fixture EXIT
    running_execution() {
        local assignment=$1 log=$2 id attempt
        for ((attempt=0; attempt<200; attempt++)); do
            id=$(sed -n "s/^Started managed execution \([0-9][0-9]*\) for synthetic Assignment $assignment\.$/\1/p" "$log")
            # A running ledger entry can precede the receipt required by
            # the stop audit. Wait for the guest's acknowledgement as well.
            if [[ -n $id ]] &&
                grep -Fxq "Holding managed execution $id at the synthetic gate." "$log" &&
                "$prefix/area51" status "$state" "$id" |
                grep -Fqx "Execution $id | Assignment $assignment | running"; then
                printf '%s\n' "$id"
                return
            fi
            sleep 0.01
        done
        printf 'Timed out observing managed synthetic Assignment %s\n' "$assignment" >&2
        cat "$log" >&2
        return 1
    }
    "$prefix/area51" poc commission-gated "$state" 700 "$workspace/held-gate" > "$workspace/held-run" 2>&1 &
    held=$!
    "$prefix/area51" poc commission-gated "$state" 701 "$workspace/independent-gate" > "$workspace/independent-run" 2>&1 &
    independent=$!
    halted_id=$(running_execution 700 "$workspace/held-run")
    independent_id=$(running_execution 701 "$workspace/independent-run")
    test "$halted_id" != "$independent_id"
    "$prefix/area51" stop "$state" "$halted_id"
    wait "$held" || { cat "$workspace/held-run" >&2; exit 1; }
    grep -F 'Director Assignment worker: killed and reaped' "$workspace/held-run"
    grep -Fx "Stopped synthetic Assignment 700 in execution $halted_id." "$workspace/held-run"
    "$prefix/area51" status "$state" "$halted_id" | grep -Fx "Execution $halted_id | Assignment 700 | stopped"
    "$prefix/area51" status "$state" "$independent_id" | grep -Fx "Execution $independent_id | Assignment 701 | running"
    touch "$workspace/independent-gate"
    wait "$independent" || { cat "$workspace/independent-run" >&2; exit 1; }
    grep -Fx "Completed synthetic Assignment 701 in execution $independent_id." "$workspace/independent-run"
    "$prefix/area51" status "$state" "$independent_id" | grep -Fx "Execution $independent_id | Assignment 701 | completed"
    "$prefix/area51" poc artifacts "$state" > "$workspace/stop-artifacts"
    test "$(grep -c '^Execution ' "$workspace/stop-artifacts")" -eq 2
    grep -F "Execution $independent_id | assignment 701 | clamp.rs rev 42" "$workspace/stop-artifacts"
    if grep -q "^Execution $halted_id |" "$workspace/stop-artifacts"; then exit 1; fi
    "$prefix/area51" log "$state" --execution "$halted_id" > "$workspace/stop-audit"
    test "$(wc -l < "$workspace/stop-audit")" -eq 4
    grep -F "\"id\":\"capsule:$halted_id:sending\"" "$workspace/stop-audit"
    grep -F "\"id\":\"capsule:$halted_id:acknowledged\"" "$workspace/stop-audit"
    grep -F "\"id\":\"revocation:$halted_id:recorded\"" "$workspace/stop-audit"
    grep -F "\"id\":\"managed:$halted_id:stopped\"" "$workspace/stop-audit"
    "$prefix/area51" log "$state" --execution "$halted_id" > "$workspace/stop-audit-reopened"
    cmp "$workspace/stop-audit" "$workspace/stop-audit-reopened"
    "$prefix/area51" log "$state" --execution "$independent_id" > "$workspace/completed-audit"
    test "$(wc -l < "$workspace/completed-audit")" -eq 4
    grep -F "\"id\":\"managed:$independent_id:completed\"" "$workspace/completed-audit"
    grep -F "\"id\":\"artifact:$independent_id:published\"" "$workspace/completed-audit" |
        grep -F '"file":"clamp.rs","restrictions":[{"cell":"Comparison","program":"Catalog check"}],"revision":42'
    reject 'unknown Operations Log execution' "$prefix/area51" log "$state" --execution 99999
)
"$prefix/area51" recover "$state" | grep -Fx 'Worker scratch: removed 0, active 0, unrecognized 0.'
cp -p -- "$database" "$workspace/copied-state/disclosures.sqlite3"
reject 'does not match the local account, state directory, or fingerprint' \
    "$prefix/area51" log "$workspace/copied-state"

cat > "$workspace/archive-grant.json" <<'EOF'
{"page":90,"revision":1,"program":"Catalog check","cell":"Concurrent","director_only":false,"title":"Clamp contract","markdown":"Use the approved synthetic percentage contract.\n"}
EOF
sed 's/"page":90/"page":91/;s/Concurrent/Comparison/' "$workspace/archive-grant.json" > "$workspace/archive-foreign.json"
sed 's/"page":90/"page":92/;s/"director_only":false/"director_only":true/' \
    "$workspace/archive-grant.json" > "$workspace/archive-private.json"
for draft in archive-grant archive-foreign archive-private; do
    "$prefix/area51" archive publish "$state" "$workspace/$draft.json"
done
reject 'does not match the local account, state directory, or fingerprint' \
    "$prefix/area51" archive publish "$workspace/copied-state" "$workspace/archive-grant.json"
cat > "$workspace/with-archive.json" <<'EOF'
{"assignment":702,"program":"Catalog check","cell":"Concurrent","file":"clamp.rs","revision":43,"brief":"Read the reviewed contract, then return the clamp fixture.","archive":{"page":90,"revision":1}}
EOF
sed 's/"page":90/"page":91/' "$workspace/with-archive.json" > "$workspace/with-foreign.json"
sed 's/"page":90/"page":92/' "$workspace/with-archive.json" > "$workspace/with-private.json"
sed 's/"page":90,"revision":1/"page":90,"revision":2/' "$workspace/with-archive.json" > "$workspace/with-newer.json"
for draft in with-foreign with-private with-newer; do
    reject 'exact Archive revision is unavailable for this Assignment Cell' \
        "$prefix/area51" assign preview "$state" "$workspace/$draft.json"
done
"$prefix/area51" assign preview "$state" "$workspace/with-archive.json" > "$workspace/archive-review"
grep -Fx 'Archive retrieval 90@1 | title "Clamp contract"' "$workspace/archive-review"
grep -F 'Exact Markdown "Use the approved synthetic percentage contract.\n"' "$workspace/archive-review"
sed 's/approved synthetic/altered synthetic/' "$workspace/archive-review" > "$workspace/altered-archive-review"
reject 'reviewed synthetic Assignment differs' \
    "$prefix/area51" assign approve "$state" "$workspace/with-archive.json" "$workspace/altered-archive-review"
"$prefix/area51" assign approve "$state" "$workspace/with-archive.json" "$workspace/archive-review"
"$prefix/area51" assign approve "$state" "$workspace/with-archive.json" "$workspace/archive-review"
sed 's/"revision":1/"revision":2/;s/approved synthetic/newer synthetic/' \
    "$workspace/archive-grant.json" > "$workspace/archive-newer.json"
"$prefix/area51" archive publish "$state" "$workspace/archive-newer.json"
reject 'reviewed synthetic Assignment differs' \
    "$prefix/area51" assign approve "$state" "$workspace/with-newer.json" "$workspace/archive-review"
"$prefix/area51" assign preview "$state" "$workspace/with-newer.json" > "$workspace/newer-review"
reject 'assignment already has a different approval' \
    "$prefix/area51" assign approve "$state" "$workspace/with-newer.json" "$workspace/newer-review"
"$prefix/area51" commission "$state" 702 | tee "$workspace/archive-commission"
grep -Fx 'Denied Archive retrieval 90@2.' "$workspace/archive-commission"
grep -E '^Acknowledged Archive revision 90@1 in execution [1-9][0-9]*\.$' "$workspace/archive-commission"
grep -E '^Denied Archive proposal for 90@1 in execution [1-9][0-9]*\.$' "$workspace/archive-commission"
archive_execution=$(awk '/^Completed synthetic Assignment 702 in execution / {sub(/\.$/, "", $7); print $7}' "$workspace/archive-commission")
[[ $archive_execution =~ ^[1-9][0-9]*$ ]]
"$prefix/area51" poc archive-disclosures "$state" > "$workspace/archive-receipts"
grep -Fx "Archive disclosure 1 | execution $archive_execution | markdown | acknowledged" "$workspace/archive-receipts"
grep -Fx "Archive disclosure 2 | execution $archive_execution | metadata | acknowledged" "$workspace/archive-receipts"
test "$(grep -c '^Archive disclosure ' "$workspace/archive-receipts")" -eq 2
grep -Fx '  Revision 90@1' "$workspace/archive-receipts"
grep -F 'Exact payload "Use the approved synthetic percentage contract.\n"' "$workspace/archive-receipts"
"$prefix/area51" log "$state" --execution "$archive_execution" > "$workspace/archive-disclosure-log"
grep -F '"id":"archive-disclosure:1:acknowledged"' "$workspace/archive-disclosure-log"
reject 'Archive proposal is unavailable' "$prefix/area51" archive review "$state" 1
printf 'Exact reviewed Archive grant passed in the managed native model/tool loop.\n'

sed 's/"assignment":701/"assignment":703/' "$workspace/independent.json" > "$workspace/clearance-peer.json"
"$prefix/area51" assign preview "$state" "$workspace/clearance-peer.json" > "$workspace/clearance-peer-review"
"$prefix/area51" assign approve "$state" "$workspace/clearance-peer.json" "$workspace/clearance-peer-review"
expiry=$(( $(date +%s) + 300 ))
printf '{"source_execution":1,"recipient_assignment":701,"payload":"Use this exact synthetic range contract.","purpose":"Verify cross-Cell contract use","expires_at":%s}\n' \
    "$expiry" > "$workspace/clearance-draft"
sed "s/\"expires_at\":$expiry/\"expires_at\":1/" "$workspace/clearance-draft" > "$workspace/expired-clearance"
reject 'Clearance expiry must be in the next 600 seconds' "$prefix/area51" clearance preview "$state" "$workspace/expired-clearance"
sed 's/"recipient_assignment":701/"recipient_assignment":703/' "$workspace/clearance-draft" > "$workspace/crossed-clearance"
"$prefix/area51" clearance preview "$state" "$workspace/clearance-draft" > "$workspace/clearance-review"
grep -Fx 'Source execution 1 | Assignment 700 | Cell "Concurrent" | clamp.rs revision 42' "$workspace/clearance-review"
grep -Fx 'Purpose "Verify cross-Cell contract use"' "$workspace/clearance-review"
grep -Fx "Expires at Unix time $expiry" "$workspace/clearance-review"
grep -Fx 'Exact payload "Use this exact synthetic range contract."' "$workspace/clearance-review"
sed 's/Verify cross-Cell/Change cross-Cell/' "$workspace/clearance-review" > "$workspace/altered-clearance-review"
reject 'reviewed synthetic Clearance differs' \
    "$prefix/area51" clearance approve "$state" "$workspace/clearance-draft" "$workspace/altered-clearance-review"
reject 'reviewed synthetic Clearance differs' \
    "$prefix/area51" clearance approve "$state" "$workspace/crossed-clearance" "$workspace/clearance-review"
"$prefix/area51" clearance approve "$state" "$workspace/clearance-draft" "$workspace/clearance-review" |
    grep -Fx 'Approved synthetic Clearance 1.'
"$prefix/area51" commission "$state" 703 --clearance 1 | tee "$workspace/clearance-wrong-recipient"
test "$(grep -c '^Denied synthetic Clearance from execution 1 to execution ' "$workspace/clearance-wrong-recipient")" -eq 2
"$prefix/area51" commission "$state" 701 --clearance 1 | tee "$workspace/clearance-run"
clearance_execution=$(awk '/^Completed synthetic Assignment 701 in execution / {sub(/\.$/, "", $7); print $7}' "$workspace/clearance-run")
[[ $clearance_execution =~ ^[1-9][0-9]*$ ]]
grep -Fx "Acknowledged synthetic Clearance from execution 1 in execution $clearance_execution." "$workspace/clearance-run"
test "$(grep -c '^Denied synthetic Clearance from execution 1 to execution ' "$workspace/clearance-run")" -eq 1
"$prefix/area51" clearance approve "$state" "$workspace/clearance-draft" "$workspace/clearance-review" |
    grep -Fx 'Approved synthetic Clearance 1.'
"$prefix/area51" commission "$state" 701 --clearance 1 | tee "$workspace/clearance-replay"
test "$(grep -c '^Denied synthetic Clearance from execution 1 to execution ' "$workspace/clearance-replay")" -eq 2
"$prefix/area51" poc releases "$state" > "$workspace/clearance-receipts"
test "$(grep -c '| acknowledged$' "$workspace/clearance-receipts")" -eq 1
grep -F "source execution 1 | recipient execution $clearance_execution | acknowledged" "$workspace/clearance-receipts"
"$prefix/area51" log "$state" --execution "$clearance_execution" > "$workspace/clearance-log"
grep -F '"kind":"clearance-denial"' "$workspace/clearance-log"
grep -F '"kind":"clearance","phase":"acknowledged"' "$workspace/clearance-log"
grep -F "\"id\":\"artifact:$clearance_execution:published\"" "$workspace/clearance-log" |
    grep -F '"restrictions":[{"cell":"Comparison","program":"Catalog check"},{"cell":"Concurrent","program":"Catalog check"}]'
printf 'Exact synthetic Clearance passed authorized delivery, wrong recipient and replay checks.\n'

for assignment in 704 705 706 707; do
    cell=Concurrent
    revision=44
    if [[ $assignment == 706 ]]; then cell=Comparison; fi
    if [[ $assignment == 707 ]]; then revision=45; fi
    printf '{"assignment":%s,"program":"Catalog check","cell":"%s","file":"clamp.rs","revision":%s,"brief":"Synthetic Commission task for Assignment %s."}\n' \
        "$assignment" "$cell" "$revision" "$assignment" > "$workspace/commission-$assignment.json"
    "$prefix/area51" assign preview "$state" "$workspace/commission-$assignment.json" > "$workspace/commission-$assignment-review"
    "$prefix/area51" assign approve "$state" "$workspace/commission-$assignment.json" "$workspace/commission-$assignment-review"
done
reject 'Commission requires a distinct child in the same Program and Cell' \
    "$prefix/area51" commission preview "$state" 704 706
reject 'Commission child requires the same exact source grant and no Archive grant' \
    "$prefix/area51" commission preview "$state" 704 707
"$prefix/area51" commission preview "$state" 704 705 > "$workspace/subagent-review"
grep -F 'one separately isolated child per active parent execution' "$workspace/subagent-review"
grep -F 'Child Assignment 705 | write clamp.rs at revision 44' "$workspace/subagent-review"
sed 's/Child result stays with the Director/Child result becomes public/' "$workspace/subagent-review" > "$workspace/altered-subagent-review"
reject 'reviewed synthetic Commission differs' \
    "$prefix/area51" commission approve "$state" 704 705 "$workspace/altered-subagent-review"
"$prefix/area51" commission approve "$state" 704 705 "$workspace/subagent-review"
"$prefix/area51" commission approve "$state" 704 705 "$workspace/subagent-review"
reject 'a Commission-only assignment requires its authorized parent execution' "$prefix/area51" commission "$state" 705
"$prefix/area51" commission "$state" 704 | tee "$workspace/subagent-run"
parent_execution=$(awk '/^Completed synthetic Assignment 704 in execution / {sub(/\.$/, "", $7); print $7}' "$workspace/subagent-run")
child_execution=$(awk '/^Completed synthetic Assignment 705 in execution / {sub(/\.$/, "", $7); print $7}' "$workspace/subagent-run")
[[ $parent_execution =~ ^[1-9][0-9]*$ && $child_execution =~ ^[1-9][0-9]*$ ]]
test "$parent_execution" != "$child_execution"
grep -Fx "Denied Commission from execution $parent_execution to Assignment 706 revision 44." "$workspace/subagent-run"
grep -Fx "Denied Commission from execution $parent_execution to Assignment 705 revision 45." "$workspace/subagent-run"
grep -Fx "Managed execution $child_execution was commissioned by execution $parent_execution." "$workspace/subagent-run"
grep -F 'Director Commission child: killed and reaped' "$workspace/subagent-run"
"$prefix/area51" poc disclosures "$state" > "$workspace/subagent-disclosures"
parent_pid=$(awk -v id="$parent_execution" '$1 == "Execution" && $2 == id {print $6}' "$workspace/subagent-disclosures")
child_pid=$(awk -v id="$child_execution" '$1 == "Execution" && $2 == id {print $6}' "$workspace/subagent-disclosures")
[[ $parent_pid =~ ^[1-9][0-9]*$ && $child_pid =~ ^[1-9][0-9]*$ ]]
test "$parent_pid" != "$child_pid"
"$prefix/area51" log "$state" --execution "$child_execution" > "$workspace/subagent-log"
grep -F "\"id\":\"commission:$child_execution:issued\"" "$workspace/subagent-log" |
    grep -F "\"related_execution\":$parent_execution"
grep -F "\"id\":\"managed:$child_execution:completed\"" "$workspace/subagent-log"
grep -F "\"id\":\"artifact:$child_execution:published\"" "$workspace/subagent-log"
"$prefix/area51" log "$state" --execution "$parent_execution" > "$workspace/subagent-parent-log"
test "$(grep -Fc '"kind":"commission-denial"' "$workspace/subagent-parent-log")" -eq 2
"$prefix/area51" recover "$state" | grep -Fx 'Worker scratch: removed 0, active 0, unrecognized 0.'
printf 'The reviewed Commission ran a separate managed child and persisted its lineage.\n'
bash "$repo/ops/smoke-managed-assembly.sh" "$prefix"
bash "$prefix/ops/smoke-assembly.sh" --with-contractor "$prefix"

"$prefix/area51" poc preview > "$state/review"
"$prefix/area51" poc approve "$state" "$state/review"
# These installed probes use isolated fixture stores and loopback HTTPS only.
"$prefix/area51" poc refresh | tee "$workspace/credential-refresh"
grep -Fxq 'Refresh identity denial passed: forged signatures and sibling audiences left the prior generation blocked without replay.' "$workspace/credential-refresh"
grep -Fxq 'Same-subject refresh isolation passed: selected client rotated or removed, sibling credential unchanged and current.' "$workspace/credential-refresh"
"$prefix/area51" poc signout | tee "$workspace/credential-signout"
grep -Fxq 'Same-subject sign-out isolation passed: selected client revoked or removed, sibling credential unchanged and current.' "$workspace/credential-signout"

if [[ -n $functional_output ]]; then
    # Run the reviewed source copies against the authenticated installed CLI.
    # Each probe uses only disposable synthetic state and fixture authority.
    mkdir -m 0700 -- "$functional_output"
    functional_output=$(cd -- "$functional_output" && pwd -P)
    bash "$pack" verify "$prefix" "$source"
    cli_sha=$(awk '$1 == "file" && $2 == "./area51" { print $4 }' "$prefix/PACKAGE-MANIFEST")
    [[ $cli_sha =~ ^[0-9a-f]{64}$ && $(file_digest "$prefix/area51") == "$cli_sha" ]]
    bash "$source_copy/ops/smoke-functional-backup.sh" "$prefix/area51" "$cli_sha" "$functional_output/retention"
    bash "$source_copy/ops/smoke-repository-native.sh" "$prefix/area51" "$functional_output/repository-native"
    bash "$source_copy/ops/smoke-three-locks-controls.sh" --installed-evidence "$prefix/area51" "$functional_output/three-locks"
    for fixture in retention repository-native three-locks; do
        result="$functional_output/$fixture"
        if [[ $(< "$result/exit-status") != 0 || $(< "$result/final-phase") != complete ]] ||
            ! (cd -- "$result" && "${digest_command[@]}" -c evidence.sha256); then
            printf 'Incomplete installed Functional MVP evidence for %s.\n' "$fixture" >&2
            exit 1
        fi
    done
    bash "$pack" verify "$prefix" "$source"
    printf 'Installed Functional MVP retention, repository Native and Three Locks checks passed before uninstall.\n'
fi

cp -- "$state/disclosures.sqlite3" "$workspace/state-before"
if [[ -n $receipt_output ]]; then
    retained="$workspace/retained-handoff"
    mkdir -m 0700 -- "$retained"
    cp -- "$handoff" "$handoff_signature" "$publisher_public" "$reviewer_public" \
        "$prefix/.area51-release" "$prefix/.area51-release.sig" "$prefix/PACKAGE-MANIFEST" \
        "$record" "$state/conformance-codex.json" "$state/conformance-assembly.json" "$retained/"
fi
printf 'synthetic file outside the manifest\n' > "$prefix/marker"
reject 'unexpected package entry' bash "$pack" uninstall "$prefix" "$source"
test -f "$prefix/marker"
rm -- "$prefix/marker"
bash "$pack" uninstall "$prefix" "$source"
test ! -e "$prefix"
cmp "$workspace/state-before" "$state/disclosures.sqlite3"
cmp "$workspace/director-record" "$state/director.json"
cmp "$workspace/conformance-record" "$record"
for profile in codex assembly; do
    cmp "$workspace/conformance-$profile-original" "$state/conformance-$profile.json"
done
printf 'Uninstall preserved the Director identity, conformance evidence, and separate synthetic state byte for byte.\n'

if [[ -n $receipt_output ]]; then
    verify_archived=("$verifier" handoff verify-archived "$retained" \
        "$retained/publisher.pub" "$retained/reviewer.pub")
    reject 'invalid synthetic handoff reviewer signature' \
        "$verifier" handoff verify-archived "$retained" "$retained/publisher.pub" "$workspace/signer/other.pub"
    reject 'invalid synthetic publisher signature' \
        "$verifier" handoff verify-archived "$retained" "$workspace/signer/other.pub" "$retained/reviewer.pub"
    cp -- "$retained/conformance-codex.json" "$workspace/retained-codex-original"
    printf '\n' >> "$retained/conformance-codex.json"
    reject 'archived codex conformance digest differs from signed handoff' "${verify_archived[@]}"
    cp -- "$workspace/retained-codex-original" "$retained/conformance-codex.json"
    "${verify_archived[@]}"
    (
        umask 077
        mkdir -m 0700 -- "$receipt_output"
        cp -- "$retained/handoff.json" "$retained/handoff.sig" \
            "$retained/publisher.pub" "$retained/reviewer.pub" \
            "$retained/.area51-release" "$retained/.area51-release.sig" "$retained/PACKAGE-MANIFEST" \
            "$retained/conformance.json" "$retained/conformance-codex.json" \
            "$retained/conformance-assembly.json" "$receipt_output/"
    )
    printf 'Retained independently verifiable synthetic handoff evidence after uninstall.\n'
fi
