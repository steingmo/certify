#!/bin/zsh
# Builds a signed, notarized, universal Certify.app ready to share.
# Uses the same Developer ID certificate and notary profile as KeyType.
set -euo pipefail
cd "$(dirname "$0")"

IDENTITY="${CERTIFY_IDENTITY:-Developer ID Application}"
PROFILE="${CERTIFY_NOTARY_PROFILE:-keytype-notary}"
SERVER_SRC="${CERTIFY_SERVER_SRC:-$PWD/server}"
APP=build/Certify.app
ZIP=build/Certify.zip

[ -d "$SERVER_SRC/node_modules/nodemailer" ] || (cd "$SERVER_SRC" && npm ci --omit=dev)
./assets/build-dns.sh universal
[ -f assets/node ] || ./assets/fetch-node.sh

SCRATCH="${CERTIFY_SCRATCH:-.build}"
echo "==> Building universal binary (arm64 + x86_64)"
swift build --scratch-path "$SCRATCH" -c release --arch arm64 --arch x86_64

# Ask SwiftPM where the product landed rather than hardcoding it. A toolchain update
# moved the universal build from .build/apple to .build/out; because the old directory
# still held an outdated binary, a hardcoded path silently ships stale code under a
# fresh version number.
BIN_DIR=$(swift build --scratch-path "$SCRATCH" -c release --arch arm64 --arch x86_64 --show-bin-path)
PRODUCT="$BIN_DIR/Certify"
[ -x "$PRODUCT" ] || { echo "error: no product at $PRODUCT" >&2; exit 1; }

ARCHS=$(lipo -archs "$PRODUCT")
case "$ARCHS" in
    *arm64*x86_64* | *x86_64*arm64*) ;;
    *) echo "error: $PRODUCT is '$ARCHS', expected a universal binary" >&2; exit 1 ;;
esac

# Assemble and sign outside iCloud-synced folders (the file provider
# re-stamps xattrs that break codesign).
STAGE=$(mktemp -d /tmp/certify-release.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT
STAGED_APP="$STAGE/Certify.app"
STAGED_ZIP="$STAGE/Certify.zip"

echo "==> Assembling ${STAGED_APP}"
mkdir -p "$STAGED_APP/Contents/MacOS" "$STAGED_APP/Contents/Resources/server"
cp "$PRODUCT" "$STAGED_APP/Contents/MacOS/Certify"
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

echo "==> Signing with '${IDENTITY}' (hardened runtime)"
# Sparkle's nested helpers must each carry a hardened-runtime signature.
SPARKLE="$STAGED_APP/Contents/Frameworks/Sparkle.framework"
codesign --force --options runtime --timestamp --preserve-metadata=entitlements \
    --sign "$IDENTITY" "$SPARKLE/Versions/B/XPCServices/Downloader.xpc"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$SPARKLE/Versions/B/XPCServices/Installer.xpc"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$SPARKLE/Versions/B/Autoupdate"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$SPARKLE/Versions/B/Updater.app"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$SPARKLE"
# The bundled Node runtime is a nested executable: sign it first, with the
# JIT entitlements V8 needs under the hardened runtime.
codesign --force --options runtime --timestamp \
    --entitlements node.entitlements \
    --sign "$IDENTITY" "$STAGED_APP/Contents/Resources/node"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$STAGED_APP/Contents/Resources/server/certify-dns"
codesign --force --options runtime --timestamp --sign "$IDENTITY" "$STAGED_APP"
codesign --verify --strict --verbose=2 "$STAGED_APP"

echo "==> Notarizing (profile: ${PROFILE})"
ditto -c -k --keepParent "$STAGED_APP" "$STAGED_ZIP"
xcrun notarytool submit "$STAGED_ZIP" --keychain-profile "$PROFILE" --wait

echo "==> Stapling notarization ticket"
xcrun stapler staple "$STAGED_APP"

rm -f "$STAGED_ZIP"
ditto -c -k --keepParent "$STAGED_APP" "$STAGED_ZIP"
rm -rf "$APP" "$ZIP"
mkdir -p build
ditto "$STAGED_APP" "$APP"
cp "$STAGED_ZIP" "$ZIP"

echo "==> Generating appcast.xml"
VERSION=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" Info.plist)
# Sparkle compares sparkle:version against the installed app's CFBundleVersion, so
# it has to be the build number, not the marketing string. They happen to be equal
# here; emitting the build number keeps that from mattering.
BUILD=$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" Info.plist)
SIGNATURE=$("$SCRATCH/artifacts/sparkle/Sparkle/bin/sign_update" "$ZIP" | tr -d '\n')
PUBDATE=$(LC_ALL=C date "+%a, %d %b %Y %H:%M:%S %z")
cat > appcast.xml <<APPCAST
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <title>Certify</title>
    <item>
      <title>Version ${VERSION}</title>
      <pubDate>${PUBDATE}</pubDate>
      <sparkle:version>${BUILD}</sparkle:version>
      <sparkle:shortVersionString>${VERSION}</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>13.0</sparkle:minimumSystemVersion>
      <enclosure
        url="https://github.com/steingmo/certify/releases/download/macos-${VERSION}/Certify.zip"
        ${SIGNATURE}
        type="application/octet-stream"/>
    </item>
  </channel>
</rss>
APPCAST

echo ""
echo "Done. Share ${ZIP} — it opens on any Mac (macOS 13+) with no warnings."
echo "Publish in this order — the appcast advertises the release URL, so the"
echo "release has to exist before the feed points anyone at it:"
echo "  1. gh release create v${VERSION} ${ZIP} --title \"Certify ${VERSION}\" --notes \"...\""
echo "  2. git add appcast.xml && git commit -m \"Certify ${VERSION}\" && git push"
echo "  3. /opt/homebrew/Library/Taps/steingmo/homebrew-tap/bump-cask.sh certify ${VERSION}"
spctl --assess --type execute --verbose "$APP" || true
