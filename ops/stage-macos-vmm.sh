#!/usr/bin/env bash
set -euo pipefail

[[ $# == 3 && $(uname -s) == Darwin && $3 =~ ^[a-zA-Z0-9]{6,12}$ ]] || {
    printf 'Usage on macOS: bash ops/stage-macos-vmm.sh <native-bundle> <new-app-path> <identity-suffix>\n' >&2
    exit 2
}
bundle=$1
app=$2
suffix=$3
[[ ! -e $app && ! -L $app ]]
entitlements=$(mktemp "${app%/*}/vmm-entitlements.XXXXXX")
trap 'rm -f -- "$entitlements"' EXIT
contents="$app/Contents"
mkdir -p "$contents/MacOS" "$contents/Frameworks" "$contents/Resources"
cp "$bundle/area51" "$contents/MacOS/area51-vmm"
cp "$bundle/area51-worker" "$contents/Resources/area51-worker"
if [[ -f $bundle/runtime/codex-0.173.0 ]]; then
    cp -p "$bundle/runtime/codex-0.173.0" "$contents/Resources/codex-0.173.0"
fi
if [[ -d $bundle/runtime/compiler-1.96.0 ]]; then
    cp -PRp "$bundle/runtime/compiler-1.96.0" "$contents/Resources/compiler-1.96.0"
fi
cp "$bundle/runtime/libkrun.1.19.8.dylib" "$bundle/runtime/libkrunfw.5.6.2.dylib" "$contents/Frameworks/"
ln -s libkrunfw.5.6.2.dylib "$contents/Frameworks/libkrunfw.5.dylib"

cat > "$contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.area51.vmm</string>
<key>CFBundleExecutable</key><string>area51-vmm</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>
PLIST
/usr/bin/plutil -replace CFBundleIdentifier -string "org.area51.vmm.$suffix" "$contents/Info.plist"
cat > "$entitlements" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.security.hypervisor</key><true/>
</dict></plist>
PLIST

/usr/bin/codesign --force --sign - --entitlements "$entitlements" "$app"
/usr/bin/codesign --verify --strict "$app"
