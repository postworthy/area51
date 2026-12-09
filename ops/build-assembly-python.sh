# Sourced for the optional standalone CPython synthetic Assembly payload.
provision_assembly_python() {
    local version=3.13.18 date=20261201 archive pin
    case "$guest_target" in
        x86_64-unknown-linux-musl) pin=8d1371b31a52545c079c9fb8a652cfe3dab83936a3bead0cb562dc214b9f38ea ;;
        aarch64-unknown-linux-musl) pin=60e4f1fafa3d38abf6941d003a28277a380ae6020b2f5ea3b59e9035fd10dc32 ;;
        *) fail 'unsupported Python Assembly target' ;;
    esac
    require zstd
    require zip
    archive="cpython-$version+$date-$guest_target-noopt+static-full.tar.zst"
    local cache="$build_root/compiler-downloads/$archive"
    mkdir -p "$build_root/compiler-downloads"
    if [[ ! -f $cache ]]; then
        curl -fLsS --retry 2 --max-filesize 100000000 \
            "https://github.com/astral-sh/python-build-standalone/releases/download/$date/$archive" \
            -o "$stage/$archive"
        printf '%s  %s\n' "$pin" "$stage/$archive" | "${checksum[@]}" -c -
        mv "$stage/$archive" "$cache"
    else
        printf '%s  %s\n' "$pin" "$cache" | "${checksum[@]}" -c -
    fi
    local unpack="$stage/python-dist" dest="$stage/compiler-1.96.0/compiler/python"
    mkdir -p "$unpack" "$dest/bin" "$dest/lib/python3.13/lib-dynload"
    zstd -qdc "$cache" | tar -xf - -C "$unpack" \
        python/install/bin/python3.13 python/install/lib/python3.13 python/licenses python/PYTHON.json
    install -m 755 "$unpack/python/install/bin/python3.13" "$dest/bin/python3.13"
    local stdlib="$unpack/python/install/lib/python3.13"
    # Keep the standard-library landmark CPython uses to find its prefix.
    # The zip contains source only. No site packages or package installer.
    install -m 644 "$stdlib/os.py" "$dest/lib/python3.13/os.py"
    (
        cd "$stdlib"
        LC_ALL=C find . -type f -name '*.py' ! -path './site-packages/*' \
            ! -path './ensurepip/*' ! -path './test/*' ! -path './idlelib/*' |
            LC_ALL=C sort | zip -q -X -0 "$dest/lib/python313.zip" -@
    )
}
