# Source-only dependency reconciliation. Called by build.sh before fetching.
area51_host_tools() {
    local tool compiler candidate setup_cmd distro
    local -a missing=() apt=() brew=() manager=()
    for tool in git curl tar gzip; do
        command -v "$tool" >/dev/null || missing+=("$tool")
    done
    case "$(uname -s)" in
        Linux)
            for tool in sha256sum cc ar make cmake; do
                command -v "$tool" >/dev/null || missing+=("$tool")
            done
            if [[ -n ${CC_LINUX:-} ]]; then
                # Accept the same whitespace-delimited compiler command as libkrun.
                read -r compiler _ <<< "$CC_LINUX"
                command -v "$compiler" >/dev/null || fail "CC_LINUX compiler not found: $compiler"
            else
                for candidate in clang-18 clang gcc; do
                    if command -v "$candidate" >/dev/null; then compiler=$candidate; break; fi
                done
                if [[ -n ${compiler:-} ]]; then export CC_LINUX=$compiler
                else missing+=(clang); fi
            fi
            if command -v cc >/dev/null; then
                if ! printf '#include <stdlib.h>\nint main(void) { return 0; }\n' |
                    cc -static -x c - -o /dev/null >/dev/null 2>&1; then
                    missing+=(static-libc)
                fi
            fi
            if "$package" && [[ $package_command != pack-build-protected ]]; then
                command -v dpkg-deb >/dev/null || missing+=(dpkg-deb)
                [[ -r /usr/share/common-licenses/Apache-2.0 ]] || missing+=(apache-license)
            fi
            if "$deb"; then command -v readelf >/dev/null || missing+=(readelf); fi
            for tool in "${missing[@]}"; do
                case "$tool" in
                    cc|make) apt+=(build-essential) ;;
                    ar) apt+=(binutils) ;;
                    static-libc) apt+=(libc6-dev) ;;
                    sha256sum) apt+=(coreutils) ;;
                    dpkg-deb) apt+=(dpkg) ;;
                    apache-license) apt+=(base-files) ;;
                    readelf) apt+=(binutils) ;;
                    *) apt+=("$tool") ;;
                esac
            done
            distro=$(sed -n 's/^ID=//p; s/^ID_LIKE=//p' /etc/os-release 2>/dev/null || true)
            case " $distro " in
                *debian*|*ubuntu*) if command -v apt-get >/dev/null; then manager=(apt-get install -- "${apt[@]}"); fi ;;
            esac
            ;;
        Darwin)
            if [[ -d /opt/homebrew/bin ]]; then export PATH="$PATH:/opt/homebrew/bin"; fi
            for tool in ar codesign make shasum xcrun; do
                command -v "$tool" >/dev/null || fail "missing $tool; install the macOS command line tools with: xcode-select --install"
            done
            xcrun --find clang >/dev/null 2>&1 || fail 'Apple Clang unavailable; run xcode-select --install'
            command -v ld.lld >/dev/null || { missing+=(ld.lld); brew+=(lld); }
            command -v xzcat >/dev/null || { missing+=(xzcat); brew+=(xz); }
            command -v cmake >/dev/null || { missing+=(cmake); brew+=(cmake); }
            if command -v brew >/dev/null && (( ${#missing[@]} == ${#brew[@]} )); then manager=(brew install "${brew[@]}"); fi
            ;;
    esac
    if "$assembly_python"; then
        for tool in zip zstd; do
            command -v "$tool" >/dev/null && continue
            missing+=("$tool")
            case "${manager[0]:-}" in
                apt-get|brew) manager+=("$tool") ;;
            esac
        done
    fi
    (( ${#missing[@]} )) || return 0
    printf 'Missing source-build requirements: %s\n' "${missing[*]}" >&2
    (( ${#manager[@]} )) || fail 'install these tools using your system package manager, then rerun the build'
    if [[ ${manager[0]} == apt-get && $(id -u) != 0 ]]; then manager=(sudo "${manager[@]}"); fi
    printf 'System install command:' >&2
    printf ' %q' "${manager[@]}" >&2
    printf '\n' >&2
    "$deps_reconciled" && fail 'the package manager did not provide usable tools'
    if ! "$install_deps"; then
        [[ -t 0 ]] || fail 'rerun with --install-deps to authorize this command'
        read -r -p 'Run this system package-manager command? [y/N] ' setup_cmd
        [[ $setup_cmd == y || $setup_cmd == Y ]] || fail 'system package installation declined'
    fi
    "${manager[@]}"
    # Recheck without offering a second package-manager invocation.
    exec bash "$repo/build.sh" "${build_args[@]}" --deps-reconciled
}
