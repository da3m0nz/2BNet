#!/usr/bin/env bash
# Builds dist/2BNet-mac.dmg (Intel and Apple Silicon). Needs macOS.
set -euo pipefail
cd "$(dirname "$0")/.."
V=${1:-0.0.0}
APP=dist/dmg/2BNet.app
rm -rf dist/dmg; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" dist/icon.iconset
for arch in amd64 arm64; do
  GOOS=darwin GOARCH=$arch CGO_ENABLED=0 go build -trimpath -tags with_gvisor -ldflags "-s -w -X main.version=$V" -o "dist/mac-$arch" .
done
lipo -create -output "$APP/Contents/MacOS/2BNet" dist/mac-amd64 dist/mac-arm64
sed "s/VERSION/$V/" packaging/Info.plist >"$APP/Contents/Info.plist"
for s in 16 32 128 256 512; do
  sips -z $s $s assets/icon-mac.png --out "dist/icon.iconset/icon_${s}x$s.png" >/dev/null
  sips -z $((s * 2)) $((s * 2)) assets/icon-mac.png --out "dist/icon.iconset/icon_${s}x$s@2x.png" >/dev/null
done
iconutil -c icns dist/icon.iconset -o "$APP/Contents/Resources/icon.icns"
codesign --force --deep --sign - "$APP" # ad-hoc: free, but Gatekeeper still asks once
codesign --verify --strict "$APP"
ln -s /Applications dist/dmg/Applications
hdiutil create -quiet -volname 2BNet -srcfolder dist/dmg -ov -format UDZO dist/2BNet-mac.dmg
