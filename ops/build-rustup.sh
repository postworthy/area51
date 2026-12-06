# Shared Rustup lookup for build.sh and ops/qualify-synthetic.sh.

area51_rustup_pin() {
    # From static.rust-lang.org/rustup/archive/1.29.3/<host>/rustup-init.sha256.
    case "$(uname -s):$(uname -m)" in
        Linux:x86_64)
            printf '%s\n' '1.29.3 x86_64-unknown-linux-gnu b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55'
            ;;
        Darwin:arm64)
            printf '%s\n' '1.29.3 aarch64-apple-darwin 63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f'
            ;;
        *) return 1 ;;
    esac
}

area51_check_rustup() {
    local file=$1 host=$2 expected=$3 actual
    [[ -f $file && ! -L $file && -O $file ]] || return 1
    case "$host" in
        x86_64-unknown-linux-gnu) actual=$(sha256sum < "$file") || return ;;
        aarch64-apple-darwin) actual=$(shasum -a 256 < "$file") || return ;;
        *) return 1 ;;
    esac
    [[ ${actual%% *} == "$expected" ]]
}

area51_use_pinned_rustup() {
    local checkout=$1 pin version host expected root rustup
    pin=$(area51_rustup_pin) || return
    read -r version host expected <<< "$pin"
    root="$checkout/target/area51-rustup-$version-$host"
    rustup="$root/cargo/bin/rustup"
    [[ ! -L "$checkout/target" && -d $root && ! -L $root && -O $root &&
       -f "$root/ready" && ! -L "$root/ready" &&
       ! -L "$root/rustup" && ! -L "$root/cargo" && ! -L "$root/cargo/bin" &&
       -x $rustup && "$root/cargo/bin/cargo" -ef $rustup &&
       "$root/cargo/bin/rustc" -ef $rustup ]] || return 1
    area51_check_rustup "$rustup" "$host" "$expected" || return
    export CARGO_HOME="$root/cargo" RUSTUP_HOME="$root/rustup"
    export RUSTUP_DIST_SERVER=https://static.rust-lang.org
    export RUSTUP_UPDATE_ROOT=https://static.rust-lang.org/rustup
    export PATH="$CARGO_HOME/bin:$PATH"
}

area51_use_existing_rustup() {
    local checkout=$1
    if command -v rustup >/dev/null; then
        return 0
    fi
    if [[ -x "$checkout/target/macos-tools/cargo/bin/rustup" ]]; then
        export CARGO_HOME="$checkout/target/macos-tools/cargo"
        export RUSTUP_HOME="$checkout/target/macos-tools/rustup"
        export PATH="$CARGO_HOME/bin:$PATH"
        return 0
    fi
    area51_use_pinned_rustup "$checkout"
}

area51_bootstrap_rustup() (
    local checkout=$1 pin version host expected root launcher
    pin=$(area51_rustup_pin) || fail 'no pinned Rustup launcher for this host'
    read -r version host expected <<< "$pin"
    umask 077
    [[ ! -L "$checkout/target" ]] || fail 'Rustup bootstrap requires a local target directory'
    mkdir -p -- "$checkout/target" || fail 'could not create the target directory'
    [[ -d "$checkout/target" && ! -L "$checkout/target" && -O "$checkout/target" ]] ||
        fail 'Rustup bootstrap requires an owned target directory'
    root="$checkout/target/area51-rustup-$version-$host"
    # Exclusive creation prevents readers and concurrent installers using a partial tree.
    mkdir -m 0700 -- "$root" ||
        fail "Rustup bootstrap path already exists or is unavailable: $root"
    trap 'rm -rf -- "$root"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    launcher="$root/rustup-init"
    printf 'Preparing checkout-local Rustup %s for %s\n' "$version" "$host"
    curl --disable --proto '=https' --tlsv1.2 --fail --silent --show-error --retry 2 \
        --max-time 120 --max-filesize 33554432 \
        --output "$launcher" "https://static.rust-lang.org/rustup/archive/$version/$host/rustup-init" ||
        fail 'could not download the pinned Rustup launcher'
    area51_check_rustup "$launcher" "$host" "$expected" ||
        fail 'downloaded Rustup launcher differs from the pinned SHA-256'
    chmod 0700 "$launcher" || fail 'could not make the verified Rustup launcher executable'
    CARGO_HOME="$root/cargo" RUSTUP_HOME="$root/rustup" \
        "$launcher" -y --no-modify-path --profile minimal --default-toolchain none --default-host "$host" ||
        fail 'could not install checkout-local Rustup'
    area51_check_rustup "$root/cargo/bin/rustup" "$host" "$expected" ||
        fail 'installed Rustup differs from the pinned launcher'
    rm -- "$launcher" || fail 'could not remove the Rustup launcher'
    : > "$root/ready" || fail 'could not record successful Rustup bootstrap'
    trap - EXIT
)
