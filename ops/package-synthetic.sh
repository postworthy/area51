#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

fail() {
    printf 'area51 package: %s\n' "$*" >&2
    exit 1
}

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
case "$(uname -s):$(uname -m)" in
    Linux:x86_64)
        platform=linux-x86_64
        sha=(sha256sum)
        permissions=(stat -c %a)
        alias_path=./runtime/libkrunfw.so.5
        firmware=libkrunfw.so.5.6.2
        krun=libkrun.so.1.19.8
        ;;
    Darwin:arm64)
        platform=macos-arm64
        sha=(shasum -a 256)
        permissions=(stat -f %Lp)
        alias_path=./runtime/libkrunfw.5.dylib
        firmware=libkrunfw.5.6.2.dylib
        krun=libkrun.1.19.8.dylib
        ;;
    *) fail 'unsupported package platform' ;;
esac

digest() {
    local line
    line=$("${sha[@]}" < "$1") || return
    printf '%s\n' "${line%% *}"
}

require_digest() {
    [[ $1 =~ ^[0-9a-f]{64}$ ]] || fail 'expected a lowercase SHA-256 digest'
}

source_inventory() (
    local file_digest
    cd -- "$repo"
    {
        for path in Cargo.toml Cargo.lock build.rs build.sh docs/man/man1/area51.1 docs/director-skills/contractors.md ops/build-assembly-compiler.sh ops/build-assembly-python.sh \
            ops/build-macos-krun-sysroot.sh ops/build-rustup.sh ops/build-host-tools.sh ops/package-deb.sh ops/launch-deb.sh ops/setup-source.sh ops/smoke-deb.sh ops/macos-krun-sysroot.lock \
            ops/hypervisor.entitlements.plist ops/notices/musl-1.2.5-COPYRIGHT.txt ops/package-synthetic.sh \
            ops/functional-mvp.sh ops/functional-mvp.py ops/functional-live-evidence.py ops/test-functional-live-evidence.py \
            ops/probe-director-assistant.py ops/probe-director-ui.py ops/probe-macos-app-sandbox.sh ops/qualify-pair.sh ops/qualify-synthetic.sh \
            ops/review-mvp-evidence.py \
            ops/smoke-assembly.sh ops/smoke-contractor.sh ops/smoke-functional-backup.sh ops/smoke-inference.sh \
            ops/smoke-managed-assembly.sh ops/smoke-package.sh ops/smoke-repository-native.sh ops/smoke-repository-patch.sh ops/smoke-offline-cargo.sh ops/smoke-python-assembly.sh \
            ops/smoke-repository-queue.py ops/smoke-director-alerts.py ops/smoke-director-clean-room.py \
            ops/smoke-three-locks-controls.sh ops/smoke-research-staging.sh ops/smoke-native-oci.sh ops/smoke-native-default-oci.sh ops/smoke-native-cutover.sh \
            ops/stage-elf-analysis-fixture.py ops/smoke-native-elf.sh ops/smoke-native-invocation.sh ops/smoke-native-invocation-parity.sh ops/smoke-native-evidence.sh ops/smoke-oci-package-preparation.sh ops/smoke-oci-package-native.sh ops/smoke-oci-package-cutover.sh ops/smoke-oci-package-signed.sh ops/smoke-director-shared-hangar.py \
            ops/smoke-contractor-oci.sh ops/smoke-claude-oci.sh ops/smoke-apple-native-oci.sh \
            ops/prepare-functional-claude.sh ops/run-functional-mac-claude.sh ops/validate-functional-claude-review.py \
            ops/prepare-three-locks.sh ops/run-three-locks-native.sh \
            ops/stage-macos-vmm.sh ops/stage-notices.sh ops/stage-oci-unpacker.sh \
            fixtures/functional-claude/brief.txt fixtures/functional-claude/clamp-input.rs fixtures/functional-claude/clamp-expected.rs \
            fixtures/clean-room/reference.rs fixtures/clean-room/check-reference.py \
            fixtures/hangar/offline-c-object.c fixtures/hangar/opaque-invocation.c \
            fixtures/three-locks/Cargo.toml fixtures/three-locks/Cargo.lock fixtures/three-locks/CONTRACT.md \
            fixtures/three-locks/src/contract.rs fixtures/three-locks/src/main.rs fixtures/three-locks/src/rules.rs \
            fixtures/three-locks/src/puzzles.rs fixtures/three-locks/src/terminal.rs \
            fixtures/three-locks/director/assembly-checks.rs fixtures/three-locks/director/checks.rs fixtures/three-locks/director/verify.sh \
            fixtures/three-locks/director/transcript-oracle.rs fixtures/three-locks/director/reference/pins.sha256 \
            fixtures/three-locks/director/reference/src/rules.rs fixtures/three-locks/director/reference/src/puzzles.rs \
            fixtures/three-locks/director/reference/src/terminal.rs; do
            [[ -f $path && ! -L $path ]] || fail "required reviewed source file is missing or invalid: $path"
            printf '%s\0' "$path"
        done
        [[ -d src && ! -L src ]] || fail 'required reviewed src directory is missing or invalid'
        find src -print0
    } | while IFS= read -r -d '' path; do
        [[ $path =~ ^[a-zA-Z0-9_./-]+$ && ! -L $path ]] ||
            fail 'source inventory contains an unsupported path'
        if [[ -d $path ]]; then continue; fi
        [[ -f $path ]] || fail 'source inventory contains a special file'
        [[ $path != *.orig && $path != *.rej ]] ||
            fail 'source inventory contains a patch backup or reject file'
        printf '%s\n' "$path"
    done | sort | while IFS= read -r path; do
        file_digest=$(digest "$path") || fail 'could not read a reviewed source file'
        printf '%s  %s\n' "$file_digest" "$path"
    done
)

source_id() {
    local fingerprint
    fingerprint=$(source_inventory | "${sha[@]}" | awk '{print $1}') || return
    printf '%s\n' "$fingerprint"
}

manifest() {
    local source=$2 version=$3 purpose=${4:-synthetic}
    require_digest "$source"
    printf 'AREA51 %s package %s\nplatform %s\nsource-sha256 %s\n' "$purpose" "$version" "$platform" "$source"
    (
        cd -- "$1"
        for required in area51 area51-worker runtime/"$firmware" runtime/"$krun" ops/smoke-assembly.sh; do
            [[ -f $required && ! -L $required ]] || fail "missing package file $required"
        done
        [[ -x area51 && -x area51-worker && -L $alias_path ]] || fail 'missing package executable or firmware alias'
        local mac_app=./area51-vmm.app
        local mac_alias="$mac_app/Contents/Frameworks/libkrunfw.5.dylib"
        local managed_app=false
        if [[ $platform == macos-arm64 && ( $purpose == protected || $version == v2 || -e $mac_app || -L $mac_app ) ]]; then
            [[ -d $mac_app && ! -L $mac_app ]] || fail 'missing App Sandbox helper bundle'
            managed_app=true
            [[ -x $mac_app/Contents/MacOS/area51-vmm && -L $mac_alias ]] || fail 'missing App Sandbox helper or firmware alias'
            for required in MacOS/area51-vmm Info.plist _CodeSignature/CodeResources Resources/area51-worker "Frameworks/$krun" "Frameworks/$firmware"; do
                [[ -f $mac_app/Contents/$required && ! -L $mac_app/Contents/$required ]] || fail "missing App Sandbox helper file $required"
            done
        fi
        find . -print0 | while IFS= read -r -d '' entry; do
            case "$entry" in
                .|./PACKAGE-MANIFEST) continue ;;
                ./.area51-release|./.area51-release.sig)
                    for receipt in .area51-release .area51-release.sig; do
                        [[ -f $receipt && ! -L $receipt && -O $receipt &&
                           $("${permissions[@]}" "$receipt") == 600 ]] ||
                            fail 'invalid installed publisher receipt'
                    done
                    continue ;;
                ./area51|./area51-worker|./runtime|./ops|./ops/smoke-assembly.sh|\
                ./share|./share/man|./share/man/man1|./share/man/man1/area51.1|\
                "./runtime/$krun"|"./runtime/$firmware"|"$alias_path"|\
                ./runtime/codex-0.173.0|./runtime/compiler-1.96.0|./runtime/compiler-1.96.0/*) ;;
                ./runtime/umoci-0.4.7-noble.3)
                    [[ $purpose == synthetic && $platform == linux-x86_64 && -f $entry && -x $entry ]] ||
                        fail 'unexpected OCI unpacker' ;;
                ./notices|./notices/*)
                    [[ -d $entry || ( -f $entry && ! -x $entry ) ]] || fail 'package notice is not inert' ;;
                "$mac_app"|"$mac_app/Contents"|"$mac_app/Contents/Info.plist"|\
                "$mac_app/Contents/MacOS"|"$mac_app/Contents/MacOS/area51-vmm"|\
                "$mac_app/Contents/Resources"|"$mac_app/Contents/Resources/area51-worker"|"$mac_app/Contents/Resources/codex-0.173.0"|\
                "$mac_app/Contents/Resources/compiler-1.96.0"|"$mac_app/Contents/Resources/compiler-1.96.0/"*|\
                "$mac_app/Contents/Frameworks"|"$mac_app/Contents/Frameworks/$krun"|\
                "$mac_app/Contents/Frameworks/$firmware"|"$mac_alias"|\
                "$mac_app/Contents/_CodeSignature"|"$mac_app/Contents/_CodeSignature/CodeResources")
                    "$managed_app" || fail 'unexpected macOS helper' ;;
                *) fail "unexpected package entry $entry" ;;
            esac
            [[ $entry =~ ^[a-zA-Z0-9_./+-]+$ ]] || fail 'unsupported package entry name'
            [[ -O $entry ]] || fail 'package contains an entry owned by another user'
            if [[ -L $entry ]]; then
                [[ ( $entry == "$alias_path" || $entry == "$mac_alias" ) && $(readlink "$entry") == "$firmware" ]] ||
                    fail 'unexpected package link'
                printf 'link %s %s\n' "$entry" "$firmware"
            elif [[ -f $entry || -d $entry ]]; then
                mode=$("${permissions[@]}" "$entry")
                if ((8#$mode & 07022)); then fail 'unsafe package permissions'; fi
                if [[ -d $entry ]]; then
                    printf 'directory %s %s\n' "$entry" "$mode"
                    continue
                fi
                entry_sha=$(digest "$entry")
                printf 'file %s %s %s\n' "$entry" "$mode" "$entry_sha"
            else
                fail 'unexpected package file type'
            fi
        done | sort
    )
}

verify() {
    local payload=$1 source=$2 purpose=${3:-synthetic} expected header version
    [[ -d $payload && ! -L $payload && -O $payload &&
       -f $payload/PACKAGE-MANIFEST && ! -L $payload/PACKAGE-MANIFEST ]] ||
        fail "$purpose package manifest is missing"
    IFS= read -r header < "$payload/PACKAGE-MANIFEST" || fail "$purpose package manifest header is missing"
    case "$purpose:$header" in
        'synthetic:AREA51 synthetic package v1'|'protected:AREA51 protected package v1') version=v1 ;;
        'synthetic:AREA51 synthetic package v2') version=v2 ;;
        *) fail "unsupported $purpose package manifest version" ;;
    esac
    expected=$(manifest "$payload" "$source" "$version" "$purpose")
    printf '%s\n' "$expected" | cmp -s - "$payload/PACKAGE-MANIFEST" ||
        fail 'installed payload or source fingerprint differs from the manifest'
    if [[ $platform == macos-arm64 ]]; then
        codesign --verify --strict "$payload/area51"
        if [[ $purpose == protected || $version == v2 || -d $payload/area51-vmm.app ]]; then
            codesign --verify --strict "$payload/area51-vmm.app"
        fi
    fi
}

# Keep the parser options identical for listings and extraction.
package_tar() (
    unset TAR_OPTIONS TAR_READER_OPTIONS
    COPYFILE_DISABLE=1 tar "$@"
)

preflight_archive() {
    local archive=$1 staging=$2 purpose=${3:-synthetic}
    local names="$staging/members" details="$staging/member-types" warnings="$staging/tar-warnings"
    local quoting=()
    if [[ $platform == linux-x86_64 ]]; then
        quoting=(--quoting-style=escape)
    fi
    # Use the extractor's resolved names, including any extended tar headers.
    # Name-only output protects against whitespace ambiguity in verbose output.
    if ! package_tar ${quoting[@]+"${quoting[@]}"} -tzf "$archive" > "$names" 2> "$warnings" ||
       [[ -s $warnings ]] ||
       ! package_tar ${quoting[@]+"${quoting[@]}"} --numeric-owner -tvzf "$archive" > "$details" 2> "$warnings" ||
       [[ -s $warnings ]]; then
        fail "cannot list $purpose package archive safely"
    fi
    if ! awk -v platform="$platform" -v firmware="$firmware" -v purpose="$purpose" \
        -v alias="area51/${alias_path#./}" '
        function key(path) {
            return tolower(path)
        }
        function parent(path) {
            sub(/\/[^\/]+$/, "", path)
            return path
        }
        FILENAME == ARGV[1] {
            if ($0 !~ /^area51(\/[A-Za-z0-9_.+-]+)*\/?$/ ||
                $0 ~ /\/(\.|\.\.)(\/|$)/ ||
                $0 ~ /^area51\/\.area51-release(\.sig)?(\/|$)/ ||
                (purpose == "protected" && tolower($0) ~ /^area51\/\.area51-release(\.sig)?(\/|$)/))
                exit 1
            member[++count] = $0
            next
        }
        {
            if (FNR > count)
                exit 1
            name = member[FNR]
            path = name
            sub(/\/$/, "", path)
            id = key(path)
            type = substr($0, 1, 1)
            is_alias = path == alias || (platform == "macos-arm64" &&
                path == "area51/area51-vmm.app/Contents/Frameworks/libkrunfw.5.dylib")
            if (id in kinds || (name ~ /\/$/ && type != "d"))
                exit 1
            if (is_alias) {
                if (type != "l")
                    exit 1
                suffix = name " -> " firmware
                aliases[id] = parent(path) "/" firmware
            } else {
                if (type != "-" && type != "d")
                    exit 1
                suffix = name
            }
            # Match the exact name and optional link target after the
            # platform-specific numeric-owner metadata, never via field splitting.
            start = length($0) - length(suffix) + 1
            if (start <= 10 || substr($0, start) != suffix)
                exit 1
            mode = substr($0, 2, 9)
            if (type == "l" && mode !~ /^[rwx-]+$/)
                exit 1
            if (type != "l" && mode !~ /^[r-][w-][x-][r-]-[x-][r-]-[x-]$/)
                exit 1
            metadata = substr($0, 11, start - 11)
            if (platform == "linux-x86_64") {
                if (metadata !~ /^ +[0-9]+\/[0-9]+ +[0-9]+ +[0-9]+-[0-9]+-[0-9]+ +[0-9]+:[0-9]+ +$/)
                    exit 1
            } else {
                if (metadata !~ /^ +[0-9]+ +[0-9]+ +[0-9]+ +[0-9]+ +([A-Z][a-z][a-z] +[0-9]+|[0-9]+ +[A-Z][a-z][a-z]) +[0-9]+(:[0-9]+)? +$/)
                    exit 1
            }
            kinds[id] = type
            paths[id] = path
            verified++
        }
        END {
            if (count != verified || kinds["area51"] != "d")
                exit 1
            for (id in paths) {
                ancestor = parent(paths[id])
                if (id != "area51" && (kinds[key(ancestor)] != "d" || paths[key(ancestor)] != ancestor))
                    exit 1
            }
            for (id in aliases)
                if (kinds[key(aliases[id])] != "-" || paths[key(aliases[id])] != aliases[id])
                    exit 1
        }
        ' "$names" "$details"; then
        fail "unsafe member in $purpose package archive"
    fi
}

install_package() (
    local operation=$1 archive=$2 prefix=$3 source=$4 parent leaf dest temp inventory= mode
    local current_source= verifier= activation=() manifest_path purpose=synthetic reviewed_release= active_release=
    shift 4
    require_digest "$source"
    if [[ $operation == protected || $operation == upgrade-protected ]]; then
        purpose=protected
        reviewed_release=$5
        require_digest "$reviewed_release"
    fi
    parent=$(cd -- "$(dirname -- "$prefix")" && pwd -P)
    leaf=$(basename -- "$prefix")
    [[ $leaf =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ && -O $parent ]] ||
        fail 'install requires a new directory under a user-owned parent'
    mode=$("${permissions[@]}" "$parent")
    if ((8#$mode & 022)); then fail 'install parent must be writable only by its owner'; fi
    dest="$parent/$leaf"
    if [[ $operation == upgrade ]]; then
        current_source=$5
        require_digest "$current_source"
        verify "$dest" "$current_source"
        activation=("$dest")
    elif [[ $operation == upgrade-protected ]]; then
        active_release=$6
        require_digest "$active_release"
        [[ -d $dest && ! -L $dest && -O $dest ]] || fail 'protected upgrade requires an existing owned directory'
        activation=("$dest" "$active_release")
    else
        [[ ! -e $dest && ! -L $dest ]] || fail 'install destination already exists'
    fi
    temp=$(mktemp -d "$parent/.area51-install.XXXXXX")
    trap 'rm -rf -- "$temp"' EXIT
    if [[ $purpose == synthetic ]]; then
        cp -- "$archive" "$temp/package.tar.gz"
    fi
    case "$operation" in
        digest)
            [[ $(digest "$temp/package.tar.gz") == "$1" ]] || fail 'archive SHA-256 differs from the trusted digest'
            ;;
        protected|upgrade-protected)
            verifier=$1
            "$verifier" package stage-protected "$2" "$3" "$4" "$temp" "$archive"
            inventory=$("$verifier" package verify-protected "$temp/publisher.pub" "$temp/release" "$temp/release.sig" \
                "$temp/package.tar.gz" "$source" "$reviewed_release" ${activation[@]+"${activation[@]}"})
            require_digest "$inventory"
            ;;
        *)
            verifier=$1
            "$verifier" package stage-synthetic "$2" "$3" "$4" "$temp"
            inventory=$("$verifier" package verify-synthetic "$temp/publisher.pub" "$temp/release" "$temp/release.sig" \
                "$temp/package.tar.gz" "$source" ${activation[@]+"${activation[@]}"})
            require_digest "$inventory"
            ;;
    esac
    preflight_archive "$temp/package.tar.gz" "$temp" "$purpose"
    package_tar --no-same-owner -xzpf "$temp/package.tar.gz" -C "$temp"
    for receipt in .area51-release .area51-release.sig; do
        [[ ! -e $temp/area51/$receipt && ! -L $temp/area51/$receipt ]] || fail 'archive contains an installer receipt'
    done
    if [[ -n $inventory ]]; then
        manifest_path="$temp/area51/PACKAGE-MANIFEST"
        [[ -f $manifest_path && ! -L $manifest_path && $(digest "$manifest_path") == "$inventory" ]] ||
            fail 'installed inventory differs from the authenticated publisher release'
    fi
    verify "$temp/area51" "$source" "$purpose"
    if [[ $operation == digest ]]; then
        mv -- "$temp/area51" "$dest"
    else
        mv -- "$temp/release" "$temp/area51/.area51-release"
        mv -- "$temp/release.sig" "$temp/area51/.area51-release.sig"
        if [[ $purpose == protected ]]; then
            "$verifier" package activate-protected "$temp/publisher.pub" "$temp/area51" "$dest" "$source" \
                "$reviewed_release" ${active_release:+"$active_release"}
        else
            "$verifier" package activate-synthetic "$temp/publisher.pub" "$temp/area51" "$dest" "$source" "$operation"
        fi
    fi
    if [[ $operation == upgrade ]]; then
        printf 'Upgraded verified synthetic package at %s\n' "$dest"
    elif [[ $operation == upgrade-protected ]]; then
        printf 'Upgraded verified protected package at %s\n' "$dest"
    else
        printf 'Installed verified %s package at %s\n' "$purpose" "$dest"
    fi
)

case "${1:-}" in
    source-id)
        [[ $# == 1 ]] || fail 'usage: source-id'
        source_id
        ;;
    source-inventory)
        [[ $# == 1 ]] || fail 'usage: source-inventory'
        inventory=$(source_inventory) || exit 1
        printf '%s\n' "$inventory"
        ;;
    pack-build|pack-build-protected)
        [[ $# == 4 ]] || fail "usage: $1 <build-stage> <output-directory> <source-sha256>"
        purpose=synthetic
        version=v2
        if [[ $1 == pack-build-protected ]]; then
            purpose=protected
            version=v1
        fi
        [[ $(source_id) == "$4" ]] || fail 'source fingerprint changed during build'
        mkdir -p -- "$3"
        output=$(cd -- "$3" && pwd -P)
        temp=$(mktemp -d "$output/.area51-pack.XXXXXX")
        trap 'rm -rf -- "$temp"' EXIT
        payload="$temp/area51"
        mkdir -p -- "$payload/ops" "$payload/share/man/man1"
        cp -p -- "$repo/docs/man/man1/area51.1" "$payload/share/man/man1/"
        cp -p -- "$2/area51" "$2/area51-worker" "$payload/"
        cp -PRp -- "$2/runtime" "$payload/runtime"
        for notice in SOURCES.txt libkrun-1.19.8/LICENSE libkrunfw-5.6.2/LICENSE-GPL-2.0-only libkrunfw-5.6.2/LICENSE-LGPL-2.1-only; do
            [[ -f $2/notices/$notice && ! -L $2/notices/$notice && -s $2/notices/$notice ]] ||
                fail "missing staged package notice: $notice"
        done
        cp -PRp -- "$2/notices" "$payload/notices"
        if [[ $purpose == protected ]]; then
            rm -f -- "$payload/runtime/umoci-0.4.7-noble.3"
            rm -rf -- "$payload/notices/umoci-0.4.7-noble.3"
        fi
        if [[ $platform == macos-arm64 ]]; then
            cp -PRp -- "$2/area51-vmm.app" "$payload/area51-vmm.app"
            if [[ -f $payload/area51-vmm.app/Contents/Resources/codex-0.173.0 ]]; then
                rm -- "$payload/runtime/codex-0.173.0"
            fi
            if [[ -d $payload/area51-vmm.app/Contents/Resources/compiler-1.96.0 ]]; then
                rm -rf -- "$payload/runtime/compiler-1.96.0"
            fi
        fi
        cp -p -- "$repo/ops/smoke-assembly.sh" "$payload/ops/"
        manifest "$payload" "$4" "$version" "$purpose" > "$payload/PACKAGE-MANIFEST"
        verify "$payload" "$4" "$purpose"
        archive="area51-$purpose-$platform.tar.gz"
        COPYFILE_DISABLE=1 tar -C "$temp" -cf - area51 | gzip -1n > "$temp/$archive"
        archive_sha=$(digest "$temp/$archive")
        printf '%s  %s\n' "$archive_sha" "$archive" > "$temp/$archive.sha256"
        inventory_sha=$(digest "$payload/PACKAGE-MANIFEST")
        {
            printf 'AREA51 %s release v1\nplatform %s\nsource-sha256 %s\narchive-sha256 %s\ninventory-sha256 %s\n' \
                "$purpose" "$platform" "$4" "$archive_sha" "$inventory_sha"
            if [[ $purpose == protected ]]; then printf 'sequence 1\nprevious-sha256 -\n'; fi
        } > "$temp/$archive.release"
        mv -f -- "$temp/$archive" "$temp/$archive.sha256" "$temp/$archive.release" "$output/"
        if [[ $purpose == protected ]]; then
            printf 'Unsigned protected package: %s/%s\nSource SHA-256: %s\nPackage SHA-256: %s\nRelease SHA-256: %s\n' \
                "$output" "$archive" "$4" "$archive_sha" "$(digest "$output/$archive.release")"
        else
            printf 'Synthetic package: %s/%s\nSource SHA-256: %s\nPackage SHA-256: %s\n' "$output" "$archive" "$4" "$archive_sha"
        fi
        ;;
    install)
        [[ $# == 5 ]] || fail 'usage: install <archive> <new-prefix> <archive-sha256> <source-sha256>'
        require_digest "$4"
        install_package digest "$2" "$3" "$5" "$4"
        ;;
    install-signed)
        [[ $# == 8 ]] || fail 'usage: install-signed <archive> <new-prefix> <trusted-verifier> <trusted-public-key> <release-metadata> <signature> <reviewed-source-sha256>'
        [[ $4 == /* && -f $4 && -x $4 ]] || fail 'install-signed requires an absolute path to a trusted verifier'
        install_package install "$2" "$3" "$8" "$4" "$5" "$6" "$7"
        ;;
    install-protected-signed)
        [[ $# == 9 ]] || fail 'usage: install-protected-signed <archive> <new-prefix> <trusted-verifier> <trusted-public-key> <release-metadata> <signature> <reviewed-source-sha256> <reviewed-release-sha256>'
        [[ $4 == /* && -f $4 && -x $4 ]] || fail 'install-protected-signed requires an absolute path to a trusted verifier'
        install_package protected "$2" "$3" "$8" "$4" "$5" "$6" "$7" "$9"
        ;;
    upgrade-protected-signed)
        [[ $# == 10 ]] || fail 'usage: upgrade-protected-signed <archive> <prefix> <trusted-verifier> <trusted-public-key> <release-metadata> <signature> <reviewed-source-sha256> <reviewed-release-sha256> <active-release-sha256>'
        [[ $4 == /* && -f $4 && -x $4 ]] || fail 'upgrade-protected-signed requires an absolute path to a trusted verifier'
        install_package upgrade-protected "$2" "$3" "$8" "$4" "$5" "$6" "$7" "$9" "${10}"
        ;;
    upgrade-signed)
        [[ $# == 9 ]] || fail 'usage: upgrade-signed <archive> <prefix> <trusted-verifier> <trusted-public-key> <release-metadata> <signature> <reviewed-source-sha256> <active-source-sha256>'
        [[ $4 == /* && -f $4 && -x $4 ]] || fail 'upgrade-signed requires an absolute path to a trusted verifier'
        install_package upgrade "$2" "$3" "$8" "$4" "$5" "$6" "$7" "$9"
        ;;
    verify)
        [[ $# == 3 ]] || fail 'usage: verify <prefix> <source-sha256>'
        verify "$2" "$3"
        ;;
    uninstall)
        [[ $# == 3 && $2 != */ ]] || fail 'usage: uninstall <prefix> <source-sha256>'
        verify "$2" "$3"
        rm -rf -- "$2"
        printf 'Removed synthetic binaries at %s\n' "$2"
        ;;
    *) fail 'usage: source-id | source-inventory | install | install-signed | install-protected-signed | upgrade-protected-signed | upgrade-signed | verify | uninstall' ;;
esac
