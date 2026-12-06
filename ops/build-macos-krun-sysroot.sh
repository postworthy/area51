# Sourced by build.sh for libkrun's Linux init on Apple silicon.
provision_macos_krun_sysroot() (
    umask 077
    local sysroot=$1
    local cache="$build_root/macos-krun-sysroot-debs"
    local snapshot=https://snapshot.debian.org/archive/debian/20260712T000000Z
    local package version hash pool extra name archive input cached position=0
    local -a packages=() expected=(libc6 libc6-dev libgcc-12-dev linux-libc-dev)
    mkdir -p -- "$cache"
    while read -r package version hash pool extra; do
        [[ -n $package && $package != \#* ]] || continue
        [[ $position -lt ${#expected[@]} && $package == "${expected[$position]}" &&
           $version =~ ^[0-9][A-Za-z0-9.+~-]+$ && $hash =~ ^[0-9a-f]{64}$ &&
           $pool =~ ^pool/main/[a-z]/[a-z0-9.+-]+/[A-Za-z0-9_+.~-]+\.deb$ &&
           ${pool##*/} == "${package}_${version}_arm64.deb" && -z $extra ]] ||
            fail 'invalid pinned macOS libkrun sysroot record'
        name=${pool##*/}
        archive="$cache/$name"
        input="$stage/$name"
        cached=false
        if [[ -e $archive || -L $archive ]]; then
            [[ -f $archive && ! -L $archive ]] || fail "invalid cached sysroot archive: $name"
            cp -- "$archive" "$input"
            cached=true
        else
            curl -fLsS --retry 2 --max-time 40 --max-filesize 4194304 "$snapshot/$pool" -o "$input"
        fi
        printf '%s  %s\n' "$hash" "$input" | "${checksum[@]}" -c -
        if ! "$cached"; then
            cp -- "$input" "$stage/cache-$name"
            mv -f -- "$stage/cache-$name" "$archive"
        fi
        packages[$position]=$input
        position=$((position + 1))
    done < "$repo/ops/macos-krun-sysroot.lock"
    [[ $position -eq ${#expected[@]} ]] || fail 'incomplete pinned macOS libkrun sysroot'

    mkdir -m 0700 -- "$sysroot"
    for archive in "${packages[@]}"; do
        # Extract only the verified data member, without package installation.
        ar -p "$archive" data.tar.xz | xzcat | tar -xf - -C "$sysroot"
    done
)

record_macos_krun_init() {
    local compiler=$1 linker=$2 init=$3
    {
        printf 'libkrun source %s\nGuest target aarch64-linux-gnu\nLinkage static\n' "$krun_commit"
        printf 'Compiler: '
        "$compiler" --version | sed -n '1p'
        printf 'Compiler SHA-256: '
        "${checksum[@]}" < "$compiler" | awk '{print $1}'
        printf 'Linker: '
        "$linker" --version | sed -n '1p'
        printf 'Linker SHA-256: '
        "${checksum[@]}" < "$linker" | awk '{print $1}'
        printf 'Init SHA-256: '
        "${checksum[@]}" < "$init" | awk '{print $1}'
    } > "$stage/macos-krun-init-provenance.txt"
}
