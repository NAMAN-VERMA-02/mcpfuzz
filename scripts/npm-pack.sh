#!/usr/bin/env bash
# Builds dist/mcpfuzz-<version>.tgz, the npm package behind `npx mcpfuzz`. It holds the
# binary for every platform. Run it on Linux or macOS for a release: a package made on
# Windows has no executable bit.
# shortcut: one package with all six binaries, split it per platform when the download gets slow.
set -eu
cd "$(dirname "$0")/.."
version=$(go run ./cmd/mcpfuzz --version | cut -d' ' -f2)
rm -rf dist/npm && mkdir -p dist/npm
cp -r npm/. LICENSE README.md dist/npm/
for target in linux/amd64/linux-x64 linux/arm64/linux-arm64 darwin/amd64/darwin-x64 darwin/arm64/darwin-arm64 windows/amd64/win32-x64 windows/arm64/win32-arm64; do
  IFS=/ read -r os arch node <<< "$target"
  mkdir -p "dist/npm/bin/$node"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "dist/npm/bin/$node/" ./cmd/mcpfuzz
done
cd dist/npm
npm version --no-git-tag-version --allow-same-version "$version" > /dev/null
npm pack --pack-destination ..
