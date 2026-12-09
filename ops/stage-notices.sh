# Sourced by build.sh only when creating a synthetic package.
fetch_notice() {
    local url=$1 expected=$2 destination=$3
    curl -fLsS --retry 2 --max-time 30 --max-filesize 2097152 "$url" -o "$destination"
    printf '%s  %s\n' "$expected" "$destination" | "${checksum[@]}" -c -
}

copy_notice() {
    [[ -f $1 && ! -L $1 && -s $1 ]] || fail "missing third-party notice: $1"
    cp -- "$1" "$2"
}

stage_notices() (
    umask 077
    local notices="$stage/notices"
    local firmware_commit=f14ac64ca8a04c6c9d76cac1c61ee050809c88c9
    local firmware_raw="https://raw.githubusercontent.com/libkrun/libkrunfw/$firmware_commit"
    local name path
    mkdir -p -- "$notices/libkrun-${krun_tag#v}" "$notices/libkrunfw-${firmware_tag#v}"
    local krun_notices="$notices/libkrun-${krun_tag#v}"
    local firmware_notices="$notices/libkrunfw-${firmware_tag#v}"
    git -C "$krun_source" show "$krun_commit:LICENSE" > "$krun_notices/LICENSE"
    git -C "$krun_source" show "$krun_commit:src/init_blob/init/jsmn.h" > "$krun_notices/jsmn-header.txt"

    if [[ $guest_target == aarch64-* ]]; then
        copy_notice "$repo/ops/macos-krun-sysroot.lock" "$krun_notices/macos-sysroot.lock"
        copy_notice "$stage/macos-krun-init-provenance.txt" "$krun_notices/INIT-PROVENANCE.txt"
        for name in LICENSE-GPL-2.0-only LICENSE-LGPL-2.1-only; do
            tar -xOzf "$stage/$firmware_archive" "libkrunfw/$name" > "$firmware_notices/$name"
        done
    else
        fetch_notice "$firmware_raw/LICENSE-GPL-2.0-only" \
            f6b78c087c3ebdf0f3c13415070dd480a3f35d8fc76f3d02180a407c1c812f79 "$firmware_notices/LICENSE-GPL-2.0-only"
        fetch_notice "$firmware_raw/LICENSE-LGPL-2.1-only" \
            dc626520dcd53a22f727af3ee42c770e56c97a64fe3adb063799d8ab032fe551 "$firmware_notices/LICENSE-LGPL-2.1-only"
    fi

    cat > "$notices/SOURCES.txt" <<EOF
AREA51 synthetic package third-party notices
Guest target: $guest_target

libkrun $krun_tag at $krun_commit
https://github.com/libkrun/libkrun/tree/$krun_commit
The VMM includes a statically linked Linux init. The Linux build uses
the local C toolchain. Apple-silicon packages include the exact locked
Debian sysroot records and the cross-compiler, linker, and init digests
in libkrun-${krun_tag#v}/. Corresponding source and toolchain review
remain open.

libkrunfw $firmware_tag at $firmware_commit, with Linux 6.12.109
https://github.com/libkrun/libkrunfw/tree/$firmware_commit
https://github.com/libkrun/libkrunfw/releases/tag/$firmware_tag
https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.109.tar.xz
Release input: $firmware_archive
SHA-256: $firmware_sha

The texts in this directory are available for offline review. The
package does not include complete corresponding source, a source
offer, or a complete notice inventory for linked dependencies.
EOF

    if "$assembly_compiler"; then
        local version=1.96.0 arch="${guest_target%%-*}"
        local rustc_root="$stage/rustc-$version-$guest_target"
        local rust_std_root="$stage/rust-std-$version-$guest_target"
        local cargo_root="$stage/cargo-$version-$guest_target"
        local rust_notices="$notices/rustc-$version"
        local std_notices="$notices/rust-std-$version"
        local cargo_notices="$notices/cargo-$version"
        local musl_notices="$notices/musl-1.2.5-r24"
        local gcc_notices="$notices/libgcc-15.2.0-r2"
        mkdir -p -- "$rust_notices/licenses" "$std_notices" "$cargo_notices" "$musl_notices" "$gcc_notices"
        for name in LICENSE-APACHE LICENSE-MIT COPYRIGHT git-commit-hash; do
            copy_notice "$rustc_root/$name" "$rust_notices/"
            copy_notice "$rust_std_root/$name" "$std_notices/"
        done
        for name in LICENSE-APACHE LICENSE-MIT git-commit-hash; do
            copy_notice "$cargo_root/$name" "$cargo_notices/"
        done
        local rust_doc="$rustc_root/rustc/share/doc/rust"
        for name in COPYRIGHT.html COPYRIGHT-library.html; do
            copy_notice "$rust_doc/$name" "$rust_notices/"
        done
        for path in "$rust_doc"/licenses/*.txt; do
            copy_notice "$path" "$rust_notices/licenses/"
        done

        tar -xOzf "$build_root/compiler-downloads/$arch-musl-1.2.5-r24.apk" .PKGINFO > "$musl_notices/PKGINFO.txt"
        tar -xOzf "$build_root/compiler-downloads/$arch-libgcc-15.2.0-r2.apk" .PKGINFO > "$gcc_notices/PKGINFO.txt"
        # Original COPYRIGHT member from the SHA-256 verified musl 1.2.5 source release.
        local musl_copyright="$repo/ops/notices/musl-1.2.5-COPYRIGHT.txt"
        printf '%s  %s\n' f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af "$musl_copyright" |
            "${checksum[@]}" -c -
        copy_notice "$musl_copyright" "$musl_notices/COPYRIGHT"
        local gcc_raw=https://raw.githubusercontent.com/gcc-mirror/gcc/releases/gcc-15.2.0
        fetch_notice "$gcc_raw/COPYING" \
            231f7edcc7352d7734a96eef0b8030f77982678c516876fcb81e25b32d68564c "$gcc_notices/COPYING"
        fetch_notice "$gcc_raw/COPYING.LIB" \
            a9bdde5616ecdd1e980b44f360600ee8783b1f99b8cc83a2beb163a0a390e861 "$gcc_notices/COPYING.LIB"
        fetch_notice "$gcc_raw/COPYING3" \
            8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903 "$gcc_notices/COPYING3"
        fetch_notice "$gcc_raw/COPYING.RUNTIME" \
            9d6b43ce4d8de0c878bf16b54d8e7a10d9bd42b75178153e3af6a815bdc90f74 "$gcc_notices/COPYING.RUNTIME"
        cat >> "$notices/SOURCES.txt" <<EOF

Optional compiler: Rust $version, Cargo, and target standard library
https://github.com/rust-lang/rust/tree/$version
https://static.rust-lang.org/dist/2026-05-28/
Distributions: rustc-$version-$guest_target, rust-std-$version-$guest_target,
and cargo-$version-$guest_target
Compiler copyright reports include constituent dependency and LLVM terms.

Alpine v3.23 musl 1.2.5-r24 and libgcc 15.2.0-r2
https://gitlab.alpinelinux.org/alpine/aports/-/tree/fd05fc094264bce4fb76efc6c7f61ba4abfcb609/main/musl
https://gitlab.alpinelinux.org/alpine/aports/-/tree/7fa6e7fd3465c5ff89cc33a56d20bf4d59105aaf/main/gcc
https://musl.libc.org/releases/musl-1.2.5.tar.gz
Source archive SHA-256: a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
https://gcc.gnu.org/pub/gcc/releases/gcc-15.2.0/
PKGINFO files record the actual selected Alpine binaries. The upstream
GCC texts accompany that metadata pending review of the exact runtime
and patched source.
EOF
    fi

    if "${assembly_python:-false}"; then
        local python_notices="$notices/python-3.13.18"
        mkdir -p "$python_notices"
        copy_notice "$stage/python-dist/python/PYTHON.json" "$python_notices/"
        for path in "$stage/python-dist/python/licenses"/LICENSE.*.txt; do
            copy_notice "$path" "$python_notices/"
        done
        cat >> "$notices/SOURCES.txt" <<EOF

Optional Assembly Python: CPython 3.13.18, python-build-standalone 20261201
https://github.com/astral-sh/python-build-standalone/releases/tag/20261201
Static musl interpreter and a standard-library source zip, no site packages.
EOF
    fi

    if "$codex_contractor"; then
        local codex_commit=fcff6f6317b59220fa4a928b10c8f75cc706960d
        local codex_raw="https://raw.githubusercontent.com/openai/codex/$codex_commit"
        local codex_notices="$notices/codex-$codex_version"
        mkdir -- "$codex_notices"
        fetch_notice "$codex_raw/LICENSE" \
            d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc "$codex_notices/LICENSE"
        fetch_notice "$codex_raw/NOTICE" \
            9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915 "$codex_notices/NOTICE"
        cat >> "$notices/SOURCES.txt" <<EOF

Optional Codex $codex_version at $codex_commit
https://github.com/openai/codex/releases/tag/rust-v$codex_version
https://github.com/openai/codex/tree/$codex_commit
Release input: $codex_archive
SHA-256: $codex_sha
EOF
    fi
)
