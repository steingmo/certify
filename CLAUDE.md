# Certify — project context

Native macOS app for requesting Let's Encrypt certificates with DNS-01
validation (including wildcards) — manual, or automatic through a DNS
provider API with scheduled renewal. Writes certbot-style PEM files
and exports password-protected PFX bundles for Windows/IIS/RDS.
Distributed via GitHub Releases and a Homebrew tap (`steingmo/tap`,
cask `certify`); auto-updates via Sparkle.

## Architecture

**SwiftUI desktop client with a local Node.js backend.** Swift sources
in `Sources/Certify/` use Swift Package Manager.

- `CertifyApp.swift` — sidebar, dashboard, menu bar and application lifecycle.
  Closing the window keeps the menu bar available. Quit stops the server.
- `ServerManager.swift` — launches bundled Node on a free loopback port,
  passes a fresh per-launch `CERTIFY_SESSION` and sets `CERTIFY_DATA_DIR` to
  `~/Library/Application Support/Certify`. For UI tests `CERTIFY_TEST_DIR`
  changes the data directory and disables scheduling. Keychain remains shared.
- `Library.swift` — API calls, job polling and dashboard state.
- `Requests.swift`, `CertificateView.swift` and `Tools.swift` — native forms.
- `Updater.swift` — Sparkle `SPUStandardUpdaterController` + "Check for
  Updates…" menu item; automatic background checks start with the app.

`server/` — the actual application (Node/Express + `acme-client` +
`node-forge`, standalone browser UI in `public/index.html`). Endpoints mirror the user flow:
`POST /api/order` (create ACME order, return `_acme-challenge` TXT
records) → `GET /api/check-dns` (resolve via 1.1.1.1/8.8.8.8 to bypass
local caches) → `POST /api/issue` (complete challenges, finalize, write
`cert/chain/fullchain/privkey.pem` to `<folder>/<domain>/`) →
`POST /api/export-pfx` / `GET /api/download`. Design decisions baked in:

- Pending manual orders live in an in-memory `Map` — single-user local
  tool, state is lost on restart by design. Only automation state
  and the certificate library, including manual issues and imports, are persisted.
- ACME account keys are per-environment (`account-staging.pem` /
  `account-production.pem`) in the data dir, created once and reused.
- Certificate keys are RSA 2048 and the PFX uses **3DES/SHA1
  deliberately** — maximum import compatibility on Windows Server
  2012R2–2025 (OpenSSL 3's AES-256 default breaks older importers).
- The server binds to 127.0.0.1 only, and a middleware rejects any `Host`
  header that isn't loopback (DNS-rebinding guard — the API can reach stored
  DNS credentials).
- Runs standalone without the app: `cd server && npm install && npm
  start` → http://127.0.0.1:8443 (data dir defaults to `server/data/`).
  Use `CERTIFY_NO_SCHEDULER=1` to avoid changing the desktop LaunchAgent.
- Both Mac build scripts copy an explicit list of server files — add new
  server modules to `build.sh` and `release.sh`.
- `native.js` registers desktop-only endpoints. `files.js` handles backups
  and conversions. `delivery.js` handles deployments, TLS checks and alerts.
- The `tomcat` destination (4.3.1) updates a JKS/PKCS12 keystore over SSH
  with `keytool`, restarts Tomcat via `bin/shutdown.sh`/`startup.sh` and
  restores the old keystore on failure. Non-root logins use `sudo -n` for
  only `cat`/`tee` on the keystore and the two scripts.
- `extra-dns.js` provides eight additional DNS adapters. Five call the Go
  helper in `dns-helper/` with a single JSON request on stdin.
- Production files use the domain folder. New staging writes use a separate
  `.staging` parent, including on first renewal of legacy staging entries.

**Automation** (`server/automation.js`, `server/dns-providers.js`):

- DNS providers (DNS Made Easy, Cloudflare, Azure DNS) each implement
  `present`/`cleanup` with plain `fetch` — no SDKs. The zone apex is found
  via public SOA lookup (`findZone`), not provider APIs. Fields marked
  `secret` go to the **Keychain** (service `Certify`, account = provider id)
  via `/usr/bin/security -i` on stdin, base64-encoded — never argv, never
  JSON files. `providers.json` / `certificates.json` in the data dir hold
  only non-secret config. Remembered PFX passwords: account `pfx-<certId>`.
- `issueWithProvider` uses acme-client's `auto()` with
  `skipChallengeVerification` and its own `waitForTxt`, which polls every
  authoritative name server directly (public resolvers negative-cache).
  `auto()` runs challenges concurrently; provider calls go through a global
  `serial()` lock because Azure read-modify-writes one record set per name
  (wildcard + apex share `_acme-challenge.<domain>`).
- Provider issuance runs as a polled job (`/api/auto-issue`,
  `/api/jobs/:id`) — it takes minutes, longer than a web-view request.
- Renewal: `node server.js --renew` renews auto-renew certificates with
  under a third of their lifetime left (read from `cert.pem` on disk),
  or earlier when the CA's ARI window says so, posts a notification via
  `osascript`, exits. The agent runs every 15 minutes; the lifetime check
  runs once a day, a reached ARI moment or a due retry on any run.
  `syncScheduler()` (called on server start and when certificates
  change) installs
  `~/Library/LaunchAgents/com.steingrimosa.certify.renew.plist` — every
  15 minutes (`StartInterval` 900), at the daily check time from Settings
  (`StartCalendarInterval`, default 03:17) and at load, pointing at
  `process.execPath` and this `server.js` —
  while renewal, monitoring or warnings are enabled, and leaves an unchanged,
  loaded agent alone so an in-flight renewal isn't killed.
- `renewal.js` (4.3): ARI (RFC 9773) — `certIdentifier()` builds the
  `<AKI keyid>.<serial>` ID, `refresh()` stores the window plus a random
  moment inside it on the certificate (`ari`) and honours Retry-After;
  renewals send `replaces`. ACME profiles come from the directory's
  `meta.profiles`. `orderOptions()` wraps `client.createOrder` on one
  client instance because acme-client 5.4 `auto()` builds the newOrder
  payload itself and has no ARI/profile support — keep using its API
  rather than hand-rolling requests. Failed automatic renewals back off
  1, 2, 4, 8, 16 hours (`renewRetry`), then wait for the daily check.
- AD CS certificates (`ca: 'adcs'`) can renew automatically
  (`enrollment.renew`): the Windows login lives in the Keychain under
  `adcs-<certId>`, a request awaiting approval is kept as `adcsPending`
  with its key in `<data>/adcs/renew-<certId>/` and retrieved daily.
- Deployment preview (`manage/:id/preview`) checks names, chain, key and
  saved logins locally and never contacts a destination.
- `node server/test-providers.js` checks provider request shapes against a
  mocked fetch. No provider can be tested live without real credentials —
  test new providers with a Staging certificate.

`assets/node` — universal (arm64+x64) Node 22 runtime bundled into the
app so users install nothing. Not committed (~110 MB);
`assets/fetch-node.sh` downloads both official binaries and `lipo`s them
together. Build scripts fetch it automatically if missing.

`node.entitlements` — JIT + unsigned-executable-memory entitlements
that V8 needs under the hardened runtime; applied when release.sh signs
the bundled `node` binary.

## Building

Go 1.27.5 or a compatible automatic toolchain is needed to build
`server/certify-dns`. Both build scripts compile and sign the helper.
`./build.sh --universal` also creates an ad-hoc ZIP before copying to iCloud.

- Dev: `./build.sh` — release build for the current arch, assembles
  `build/Certify.app` by hand (binary + Info.plist + icon + node +
  server files + embedded Sparkle.framework, rpath added via
  `install_name_tool`), ad-hoc signs. There is no Xcode project; the
  scripts *are* the bundle definition.
- Both scripts stage and sign in a temp dir under `/tmp` — iCloud's
  file provider re-stamps FinderInfo xattrs that codesign rejects as
  detritus. Never sign in place.
- `swift build` alone only checks the Swift shell compiles; it does not
  produce a runnable app (the server and node runtime are required).

## Releasing

Bump `CFBundleVersion` and `CFBundleShortVersionString` in `Info.plist`
first — release.sh reads the version from there, it does not take an
argument. Then `./release.sh`: universal (arm64+x86_64) build,
Developer ID signing with hardened runtime (Sparkle's nested XPC
services/Autoupdate/Updater.app each signed individually, `node` signed
with `node.entitlements`), notarization + stapling, packages
`build/Certify.zip`, and regenerates `appcast.xml` with the Sparkle
EdDSA signature. Unlike some sibling projects, release.sh does **not**
touch git/GitHub — it prints the remaining manual steps: commit + push
`appcast.xml`, `gh release create v<version> build/Certify.zip`, and
bump the Homebrew cask via the tap's `bump-cask.sh`.

The Sparkle feed is `appcast.xml` served raw from the main branch
(`SUFeedURL` in Info.plist); the release asset must be named exactly
`Certify.zip` to match the enclosure URL.

Machine requirements for releasing (not needed for code changes): a
Developer ID Application certificate in the keychain (override with
`CERTIFY_IDENTITY`), a notarytool keychain profile (default
`keytype-notary`, override with `CERTIFY_NOTARY_PROFILE`), the Sparkle
EdDSA private key in the login keychain (**never regenerate it** —
shipped apps only trust updates signed by the key matching
`SUPublicEDKey` in Info.plist), and an authenticated `gh` CLI.

## Testing

Run `(cd server && npm test)` and `(cd dns-helper && go test ./...)`.
The suites use local fixtures and mocks. Practical verification:

- Server logic: run it standalone (`cd server && npm start`) and
  exercise the API/UI at http://127.0.0.1:8443. Always use the
  **Staging** environment — Production issuance counts against Let's
  Encrypt rate limits.
- Full app: `./build.sh && open build/Certify.app`. Note the app
  discards server stdout/stderr; when debugging server startup, run the
  server standalone to see its output.

## Conventions

- Keep the public repo free of personal identifiers (team IDs, Apple
  IDs, credential names beyond what already appears in the scripts).
- ACME behavior should match Let's Encrypt / RFC 8555; `acme-client`
  does the heavy lifting — don't hand-roll protocol steps.
- Error messages surfaced to the UI go through `friendlyError()` in
  server.js, which trims ACME problem-document noise to the detail text.
- Desktop UI uses SwiftUI and system appearance. CSS in
  `server/public/index.html` affects only the standalone browser interface.
