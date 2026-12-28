#!/usr/bin/env bash
# Builds dist/2BNet-windows-*.exe. Works on any OS with Go.
set -euo pipefail
cd "$(dirname "$0")/.."
V=${1:-0.0.0}
mkdir -p dist
go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64,arm64 --icon assets/icon-256.png --manifest gui \
  --product-name 2BNet --file-description 2BNet --product-version "$V" --file-version "$V"
for arch in amd64 arm64; do
  GOOS=windows GOARCH=$arch CGO_ENABLED=0 go build -trimpath -tags with_gvisor \
    -ldflags "-s -w -H windowsgui -X main.version=$V" -o "dist/2BNet-windows-$arch.exe" .
done
rm -f rsrc_windows_*.syso
