#!/bin/zsh
set -euo pipefail
[[ -x "${0:A:h}/../build/tools/go/bin/go" ]] && export PATH="${0:A:h}/../build/tools/go/bin:$PATH"
cd "${0:A:h}/../dns-helper"
export CGO_ENABLED=0
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
if [[ ${1:-} == universal ]]; then
    for arch in arm64 amd64; do
        GOARCH=$arch go build -trimpath -ldflags='-s -w' -o "$stage/$arch" .
    done
    lipo -create "$stage/arm64" "$stage/amd64" -output "$stage/certify-dns"
else
    go build -trimpath -ldflags='-s -w' -o "$stage/certify-dns" .
fi
mv "$stage/certify-dns" ../server/certify-dns
