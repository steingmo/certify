#!/bin/zsh
# Downloads the official Node.js 22 macOS binaries (arm64 + x64) and merges
# them into a universal binary at assets/node. The ~110 MB result is not
# committed to git — run this once after cloning.
set -euo pipefail
cd "$(dirname "$0")"

TARBALL=$(curl -fsSL https://nodejs.org/dist/latest-v22.x/ \
    | grep -oE 'node-v22\.[0-9.]+-darwin-arm64\.tar\.gz' | head -1)
VERSION=${TARBALL#node-}
VERSION=${VERSION%-darwin-arm64.tar.gz}

STAGE=$(mktemp -d /tmp/certify-node.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT

echo "==> Downloading Node ${VERSION} (arm64 + x64)"
curl -fsSL "https://nodejs.org/dist/v${VERSION}/SHASUMS256.txt" -o "$STAGE/SHASUMS256.txt"
for arch in arm64 x64; do
    curl -fSL --retry 2 "https://nodejs.org/dist/v${VERSION}/node-v${VERSION}-darwin-${arch}.tar.gz" \
        -o "$STAGE/node-${arch}.tar.gz"
    expected=$(awk -v f="node-v${VERSION}-darwin-${arch}.tar.gz" '$2 == f {print $1}' "$STAGE/SHASUMS256.txt")
    echo "$expected  $STAGE/node-${arch}.tar.gz" | shasum -a 256 -c -
    tar xzf "$STAGE/node-${arch}.tar.gz" -C "$STAGE" "node-v${VERSION}-darwin-${arch}/bin/node"
done

lipo -create \
    "$STAGE/node-v${VERSION}-darwin-arm64/bin/node" \
    "$STAGE/node-v${VERSION}-darwin-x64/bin/node" \
    -output node
lipo -info node
./node --version
