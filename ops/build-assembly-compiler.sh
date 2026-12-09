# Sourced by build.sh for the optional synthetic compile profile.
provision_assembly_compiler() {
    local arch=${guest_target%%-*}
    local rustc_sha std_sha cargo_sha musl_sha gcc_sha
    local version=1.96.0
    local dist=https://static.rust-lang.org/dist/2026-05-28
    local alpine="https://dl-cdn.alpinelinux.org/alpine/v3.23/main/$arch"
    local tree="$stage/compiler-$version"
    local name url hash cache
    case "$arch" in
        x86_64)
            cargo_sha=8e2765c5815437c238b3bd37787398ada85f0cb41482a17f6f792036138387e5
            rustc_sha=550670a3ed467fbcf989f6f3f3649bb590658fc9490206f56bcbdf943f3c8e34
            std_sha=4db24564076c243b377585bec0b938388638301ea5003d6245c4cbf9d86b11d0
            musl_sha=d49d703392f1a6d2fe822db1b57e61735063077e1ad846d5f40d79fe507ec727
            gcc_sha=4279d14cbf43311312d3a7d43619f4c15ede2e46d5608ba421ed157ded57c700
            ;;
        aarch64)
            cargo_sha=0929d05e23137ff432e5a486c741421d69e30eb6d3f9e3c8606303574db2d662
            rustc_sha=3c4cab44cb4a531cf7a71a02ee64f33e4370adacdf839673615ddfa8ff0f9608
            std_sha=e7d89a29abcc2cf2f31cfe3d898c1713fb12f395e788809d3b01b23fdd5813b4
            musl_sha=d7043c549029c98d438e9bc94213b006e5c88540eb58d1f5b0f0d1d56dbf9c98
            gcc_sha=eaaafda78fde1c904e1741680ddea91649f051e29a343152c8a4327605704b0f
            ;;
        *) fail "unsupported assembly compiler architecture: $arch" ;;
    esac
    mkdir -p "$build_root/compiler-downloads"
    while read -r url hash; do
        name=${url##*/}
        cache="$build_root/compiler-downloads/$arch-$name"
        if [[ ! -f "$cache" ]]; then
            curl -fLsS --retry 2 "$url" -o "$stage/$name"
            (cd "$stage" && printf '%s  %s\n' "$hash" "$name" | "${checksum[@]}" -c -)
            mv "$stage/$name" "$cache"
        else
            printf '%s  %s\n' "$hash" "$cache" | "${checksum[@]}" -c -
        fi
    done <<EOF
$dist/rustc-$version-$guest_target.tar.xz $rustc_sha
$dist/rust-std-$version-$guest_target.tar.xz $std_sha
$dist/cargo-$version-$guest_target.tar.xz $cargo_sha
$alpine/musl-1.2.5-r24.apk $musl_sha
$alpine/libgcc-15.2.0-r2.apk $gcc_sha
EOF
    mkdir -p "$tree/lib" "$tree/compiler/bin" "$tree/compiler/lib/rustlib/$guest_target/bin"
    tar -xf "$build_root/compiler-downloads/$arch-rustc-$version-$guest_target.tar.xz" -C "$stage"
    tar -xf "$build_root/compiler-downloads/$arch-rust-std-$version-$guest_target.tar.xz" -C "$stage"
    tar -xf "$build_root/compiler-downloads/$arch-cargo-$version-$guest_target.tar.xz" -C "$stage"
    local compiler="$stage/rustc-$version-$guest_target/rustc"
    cp "$compiler/bin/rustc" "$tree/compiler/bin/"
    cp "$stage/cargo-$version-$guest_target/cargo/bin/cargo" "$tree/compiler/bin/"
    cp "$compiler/lib/rustlib/$guest_target/bin/rust-lld" "$tree/compiler/lib/rustlib/$guest_target/bin/"
    cp "$compiler"/lib/*.so* "$tree/compiler/lib/"
    cp -R "$stage/rust-std-$version-$guest_target/rust-std-$guest_target/lib/rustlib/$guest_target/lib" \
        "$tree/compiler/lib/rustlib/$guest_target/"
    tar -xOzf "$build_root/compiler-downloads/$arch-musl-1.2.5-r24.apk" \
        "lib/ld-musl-$arch.so.1" > "$tree/lib/ld-musl-$arch.so.1"
    tar -xOzf "$build_root/compiler-downloads/$arch-libgcc-15.2.0-r2.apk" \
        usr/lib/libgcc_s.so.1 > "$tree/lib/libgcc_s.so.1"
    chmod 755 "$tree/lib/ld-musl-$arch.so.1"
}
