#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'build.sh: %s\n' "$*" >&2
    exit 1
}

require() {
    command -v "$1" >/dev/null || fail "required build tool is missing: $1"
}

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
repo=$(pwd -P)
build_root="$repo/target/area51-build"
bundle="$repo/target/area51-bundle"
krun_source="$build_root/libkrun"
krun_tag=v1.19.8
krun_commit=c4d283c233bc0ae1993c289ec2a1b4da2242f1f8
firmware_tag=v5.6.2
export RUSTUP_TOOLCHAIN=1.96.0
assembly_compiler=false
assembly_python=false
codex_contractor=false
package=false
package_command=
build_args=("$@")
setup=false
deb=false
install_deps=false
deps_reconciled=false
for option in "$@"; do
    case "$option" in
        --setup) setup=true ;;
        --deb) deb=true ;;
        --install-deps) install_deps=true ;;
        --deps-reconciled) deps_reconciled=true ;;
        -h|--help)
            printf '%s\n' 'Usage: ./build.sh [--setup] [--install-deps] [--deb] [--assembly-compiler|--assembly-python] [--codex-contractor] [--package|--package-protected|--package-all]'
            exit 0 ;;
        --assembly-compiler) assembly_compiler=true ;;
        --assembly-python) assembly_compiler=true; assembly_python=true ;;
        --codex-contractor) codex_contractor=true ;;
        --package|--package-protected|--package-all)
            case "$option" in
                --package) selected_package_command=pack-build ;;
                --package-protected) selected_package_command=pack-build-protected ;;
                --package-all) selected_package_command=pack-all ;;
            esac
            [[ -z $package_command || $package_command == "$selected_package_command" ]] ||
                fail 'choose one of --package, --package-protected, or --package-all'
            package_command=$selected_package_command
            package=true
            ;;
        *) fail "unknown option: $option (see ./build.sh --help)" ;;
    esac
done

if "$setup" || "$deb"; then
    [[ $package_command != pack-build-protected ]] || fail '--setup and --deb require a synthetic package'
    package=true
    package_command=${package_command:-pack-build}
fi
if "$deb" && [[ $(uname -s):$(uname -m) != Linux:x86_64 ]]; then
    fail '--deb requires a Linux x86-64 build host'
fi
source "$repo/ops/build-host-tools.sh"
area51_host_tools
source "$repo/ops/build-rustup.sh"
rustup_available=false
if area51_use_existing_rustup "$repo"; then
    rustup_available=true
fi

case "$(uname -s):$(uname -m)" in
    Linux:x86_64)
        guest_target=x86_64-unknown-linux-musl
        codex_sha=9f2e6e3cc1979d74c262aab702db9c1140d3c7480594e7bc02955544ccd24619
        krun_library=libkrun.so.1.19.8
        firmware_library=libkrunfw.so.5.6.2
        firmware_alias=libkrunfw.so.5
        firmware_archive=libkrunfw-x86_64.tgz
        firmware_sha=016c32ddb2a28aa300382cab33352d63a41a901eb36ee8d1ca24b389791c8b91
        checksum=(sha256sum)
        ;;
    Darwin:arm64)
        guest_target=aarch64-unknown-linux-musl
        codex_sha=a85c2cbc13783d191e1828c2474e86099a6d9350dddff42aa5fd88b6d07c39cc
        krun_library=libkrun.1.19.8.dylib
        firmware_library=libkrunfw.5.6.2.dylib
        firmware_alias=libkrunfw.5.dylib
        firmware_archive=libkrunfw-prebuilt-aarch64.tgz
        firmware_sha=adef6739cc3bda2a1b57f04c08ccbfdf206a6c831d76b32de1beddc0e7984e86
        checksum=(shasum -a 256)
        ;;
    *)
        fail "build targets are Linux x86-64 and Apple-silicon macOS"
        ;;
esac

if ! "$rustup_available"; then
    area51_bootstrap_rustup "$repo"
    area51_use_pinned_rustup "$repo" || fail 'checkout-local Rustup bootstrap is unavailable'
fi
require rustup

mkdir -p "$build_root"
stage=$(mktemp -d "$build_root/stage.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/runtime"
if "$package"; then
    source_sha=$(bash ops/package-synthetic.sh source-id)
else
    source_sha=$(bash ops/package-synthetic.sh source-id 2>/dev/null) || source_sha=
fi

printf 'Building AREA51 and the %s worker\n' "$guest_target"
if ! rustup target list --installed --toolchain "$RUSTUP_TOOLCHAIN" 2>/dev/null | grep -Fx "$guest_target" >/dev/null; then
    rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --no-self-update --target "$guest_target"
fi
export CARGO_TARGET_DIR="$build_root/area51-target"
rust_host=$(rustc -vV | sed -n 's/^host: //p')
if "$package"; then
    # Cargo clean resolves the workspace even when there is nothing to clean.
    # Populate a fresh private Cargo cache before the offline cleanup.
    cargo fetch --locked --target "$rust_host" --target "$guest_target"
    # Cargo's shared target cache can reuse binaries from another checkout
    # with older source mtimes. An archive must contain this reviewed source.
    cargo clean --offline --locked --release -p area51
    cargo clean --offline --locked --release --target "$guest_target" -p area51
fi
AREA51_BUILD_SOURCE_SHA256="$source_sha" cargo build --locked --release --bin area51

# Rust ships a linker and static C runtime for the Linux guest targets.
rust_lld="$(rustc --print sysroot)/lib/rustlib/$rust_host/bin/rust-lld"
cargo rustc --locked --release --target "$guest_target" --bin area51-worker -- \
    -C "linker=$rust_lld" -C linker-flavor=ld.lld
cp "$CARGO_TARGET_DIR/release/area51" "$stage/area51"
cp "$CARGO_TARGET_DIR/$guest_target/release/area51-worker" "$stage/area51-worker"

printf 'Building libkrun %s\n' "$krun_tag"
if [[ ! -d "$krun_source" ]]; then
    git clone --quiet --depth 1 --branch "$krun_tag" \
        https://github.com/libkrun/libkrun.git "$stage/libkrun"
    [[ "$(git -C "$stage/libkrun" rev-parse HEAD)" == "$krun_commit" ]] ||
        fail "libkrun tag does not match the pinned commit"
    mv "$stage/libkrun" "$krun_source"
fi
[[ "$(git -C "$krun_source" rev-parse HEAD)" == "$krun_commit" ]] ||
    fail "cached libkrun source does not match the pinned commit: $krun_source"
[[ -z "$(git -C "$krun_source" status --porcelain --untracked-files=all)" ]] ||
    fail "cached libkrun source has local changes: $krun_source"

case "$guest_target" in
    x86_64-*)
        (
            cd "$krun_source"
            CARGO_TARGET_DIR="$krun_source/target" CC_LINUX="$CC_LINUX" \
                cargo build --locked --release -p libkrun --features blk
        )
        cp "$krun_source/target/release/libkrun.so" "$stage/runtime/$krun_library"
        ;;
    aarch64-*)
        source "$repo/ops/build-macos-krun-sysroot.sh"
        sysroot="$stage/krun-linux-sysroot"
        provision_macos_krun_sysroot "$sysroot"
        gcc_runtime="$sysroot/usr/lib/gcc/aarch64-linux-gnu/12"
        init_source="$krun_source/src/init_blob/init"
        krun_init="$stage/krun-init"
        clang=$(xcrun --find clang)
        linker=$(command -v ld.lld)
        "$clang" --target=aarch64-linux-gnu --ld-path="$linker" \
            --sysroot="$sysroot" -B"$gcc_runtime" -L"$gcc_runtime" \
            -Wno-c23-extensions -O2 -static -Wall -o "$krun_init" \
            "$init_source/init.c" "$init_source/dhcp.c"
        record_macos_krun_init "$clang" "$linker" "$krun_init"
        (
            cd "$krun_source"
            CARGO_TARGET_DIR="$krun_source/target" KRUN_INIT_BINARY_PATH="$krun_init" \
                cargo build --locked --release -p libkrun --features blk
        )
        cp "$krun_source/target/release/libkrun.dylib" "$stage/runtime/$krun_library"
        codesign --force --sign - --entitlements ops/hypervisor.entitlements.plist "$stage/area51"
        ;;
esac

printf 'Preparing libkrunfw %s\n' "$firmware_tag"
curl --fail --silent --show-error --location --retry 2 \
    "https://github.com/libkrun/libkrunfw/releases/download/$firmware_tag/$firmware_archive" \
    --output "$stage/$firmware_archive"
(
    cd "$stage"
    printf '%s  %s\n' "$firmware_sha" "$firmware_archive" | "${checksum[@]}" -c -
)
case "$guest_target" in
    x86_64-*)
        tar -xOzf "$stage/$firmware_archive" "lib/x86_64-linux-gnu/$firmware_library" \
            > "$stage/runtime/$firmware_library"
        ;;
    aarch64-*)
        tar -xzf "$stage/$firmware_archive" -C "$stage"
        make -C "$stage/libkrunfw"
        cp "$stage/libkrunfw/$firmware_alias" "$stage/runtime/$firmware_library"
        ;;
esac
ln -s "$firmware_library" "$stage/runtime/$firmware_alias"

"$stage/area51" poc runtime "$stage/runtime"

if "$assembly_compiler"; then
    source "$repo/ops/build-assembly-compiler.sh"
    provision_assembly_compiler
    if "$assembly_python"; then
        source "$repo/ops/build-assembly-python.sh"
        provision_assembly_python
    fi
    mv "$stage/compiler-1.96.0" "$stage/runtime/"
fi

if "$codex_contractor"; then
    codex_version=0.173.0
    codex_archive="codex-$guest_target.tar.gz"
    codex_cache="$repo/target/contractor-cache"
    mkdir -p "$codex_cache"
    if [[ ! -f "$codex_cache/$codex_archive" ]]; then
        curl --fail --silent --show-error --location --retry 2 \
            "https://github.com/openai/codex/releases/download/rust-v$codex_version/$codex_archive" \
            --output "$stage/$codex_archive"
        printf '%s  %s\n' "$codex_sha" "$stage/$codex_archive" | "${checksum[@]}" -c -
        mv "$stage/$codex_archive" "$codex_cache/"
    fi
    printf '%s  %s\n' "$codex_sha" "$codex_cache/$codex_archive" | "${checksum[@]}" -c -
    tar -xOzf "$codex_cache/$codex_archive" "codex-$guest_target" > "$stage/runtime/codex-$codex_version"
    chmod 0500 "$stage/runtime/codex-$codex_version"
fi
if "$package"; then
    source "$repo/ops/stage-notices.sh"
    stage_notices
    if [[ $guest_target == x86_64-unknown-linux-musl && $package_command != pack-build-protected ]]; then
        bash "$repo/ops/stage-oci-unpacker.sh" "$stage"
    fi
    if [[ $(uname -s) == Darwin ]]; then
        bash ops/stage-macos-vmm.sh "$stage" "$stage/area51-vmm.app" "${source_sha:0:10}"
    fi
    if [[ $package_command == pack-all ]]; then
        bash ops/package-synthetic.sh pack-build "$stage" "$repo/target/packages" "$source_sha"
        bash ops/package-synthetic.sh pack-build-protected "$stage" "$repo/target/packages" "$source_sha"
    else
        bash ops/package-synthetic.sh "$package_command" "$stage" "$repo/target/packages" "$source_sha"
    fi
    if [[ $package_command == pack-build-protected ]]; then exit 0; fi
    if "$deb"; then
        bash ops/package-deb.sh "$repo/target/packages/area51-synthetic-linux-x86_64.tar.gz" "$repo/target/packages"
    fi
    if "$setup"; then
        bash ops/setup-source.sh "$repo/target/packages" "$source_sha"
    fi
fi
mkdir -p "$bundle/runtime"
if "$assembly_compiler" && [[ ! -e "$bundle/runtime/compiler-1.96.0" ]]; then
    mv "$stage/runtime/compiler-1.96.0" "$bundle/runtime/"
elif "$assembly_python" && [[ ! -e "$bundle/runtime/compiler-1.96.0/compiler/python" ]]; then
    mv "$stage/runtime/compiler-1.96.0/compiler/python" "$bundle/runtime/compiler-1.96.0/compiler/"
fi
if "$codex_contractor"; then
    mv -f "$stage/runtime/codex-$codex_version" "$bundle/runtime/"
fi
mv -f "$stage/runtime/$krun_library" "$stage/runtime/$firmware_library" \
    "$stage/runtime/$firmware_alias" "$bundle/runtime/"
mv -f "$stage/area51" "$stage/area51-worker" "$bundle/"
printf '\nBuild complete. Bundle: %s\n' "$bundle"
printf 'Run the synthetic test: %q poc run %q %q\n' \
    "$bundle/area51" "$bundle/runtime" "$bundle/area51-worker"
