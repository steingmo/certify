#!/bin/zsh
# Dev build: assembles Certify.app (current arch, ad-hoc signed) into ./build
set -euo pipefail
cd "$(dirname "$0")"

SERVER_SRC="${CERTIFY_SERVER_SRC:-$PWD/server}"
[ -d "$SERVER_SRC/node_modules/nodemailer" ] || (cd "$SERVER_SRC" && npm ci --omit=dev)
arch_flags=()
if [[ "${1:-}" == "--universal" ]]; then
    arch_flags=(--arch arm64 --arch x86_64)
    ./assets/build-dns.sh universal
else
    ./assets/build-dns.sh
fi
[ -f assets/node ] || ./assets/fetch-node.sh

SCRATCH="${CERTIFY_SCRATCH:-.build/desktop}"
swift build --scratch-path "$SCRATCH" -c release "${arch_flags[@]}"
BIN_DIR=$(swift build --scratch-path "$SCRATCH" -c release "${arch_flags[@]}" --show-bin-path)

# Assemble and sign outside iCloud-synced folders (the file provider
# re-stamps xattrs that break codesign), then copy back.
STAGE=$(mktemp -d /tmp/certify-build.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT
STAGED_APP="$STAGE/Certify.app"

mkdir -p "$STAGED_APP/Contents/MacOS" "$STAGED_APP/Contents/Resources/server"
cp "$BIN_DIR/Certify" "$STAGED_APP/Contents/MacOS/Certify"
cp Info.plist "$STAGED_APP/Contents/Info.plist"
cp AppIcon.icns "$STAGED_APP/Contents/Resources/AppIcon.icns"
cp assets/node "$STAGED_APP/Contents/Resources/node"

cp "$SERVER_SRC/server.js" "$SERVER_SRC/automation.js" "$SERVER_SRC/dns-providers.js" "$SERVER_SRC/extra-dns.js" \
    "$SERVER_SRC/state.js" "$SERVER_SRC/files.js" "$SERVER_SRC/delivery.js" "$SERVER_SRC/winrm.js" "$SERVER_SRC/platform.js" "$SERVER_SRC/native.js" "$SERVER_SRC/operations.js" "$SERVER_SRC/connectors.js" "$SERVER_SRC/destinations.json" "$SERVER_SRC/integrations.js" "$SERVER_SRC/team.js" "$SERVER_SRC/enrollment.js" "$SERVER_SRC/renewal.js" \
    "server/certify-dns" "$SERVER_SRC/package.json" "$STAGED_APP/Contents/Resources/server/"
cp -R "$SERVER_SRC/public" "$STAGED_APP/Contents/Resources/server/public"
cp -R "$SERVER_SRC/node_modules" "$STAGED_APP/Contents/Resources/server/node_modules"

mkdir -p "$STAGED_APP/Contents/Frameworks"
ditto "$BIN_DIR/Sparkle.framework" "$STAGED_APP/Contents/Frameworks/Sparkle.framework"
install_name_tool -add_rpath @executable_path/../Frameworks "$STAGED_APP/Contents/MacOS/Certify"
xattr -cr "$STAGED_APP"

codesign --force --deep --sign - "$STAGED_APP/Contents/Frameworks/Sparkle.framework"
codesign --force --sign - "$STAGED_APP/Contents/Resources/node"
codesign --force --sign - "$STAGED_APP/Contents/Resources/server/certify-dns"
codesign --force --sign - "$STAGED_APP"

codesign --verify --deep --strict "$STAGED_APP"
mkdir -p build
if [[ "${1:-}" == "--universal" ]]; then
    for binary in MacOS/Certify Resources/node Resources/server/certify-dns; do
        lipo "$STAGED_APP/Contents/$binary" -verify_arch arm64
        lipo "$STAGED_APP/Contents/$binary" -verify_arch x86_64
    done
    VERSION=$(plutil -extract CFBundleShortVersionString raw Info.plist)
    ditto -c -k --keepParent "$STAGED_APP" "build/Certify-$VERSION-universal.zip"
fi
APP=build/Certify.app
rm -rf "$APP"
ditto "$STAGED_APP" "$APP"

echo "Built $APP"
