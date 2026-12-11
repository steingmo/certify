# Certify

A native macOS app for requesting Let's Encrypt certificates with DNS-01
validation — like a mini Certify The Web / Certbot with a GUI. Issues
certificates (including wildcards), saves certbot-style PEM files, exports
password-protected PFX bundles for Windows/IIS/RDS, and — with a DNS provider
connected — handles the DNS records and renews certificates automatically.

## Install

With [Homebrew](https://brew.sh):

```sh
brew install --cask steingmo/tap/certify
```

Or grab the latest notarized build from the
[Releases page](https://github.com/steingmo/certify/releases), unzip, and drag
**Certify.app** to Applications. The app is signed and notarized with a
Developer ID, so it runs without Gatekeeper warnings.

Requires macOS 13 (Ventura) or newer, Intel or Apple silicon. Nothing else to
install — the Node.js runtime is bundled inside the app.

The app checks for updates via [Sparkle](https://sparkle-project.org)
(or on demand from the app menu) and can install them in place. Homebrew
installs can also update with `brew upgrade --cask certify`.

## Using Certify 2.1

Certify uses a native SwiftUI interface. Closing the window keeps
the menu bar monitor running. Quit with ⌘Q. The login agent can still run
scheduled tasks after you quit.

**Certificates** shows expiration, validation method and health. Search by
domain, provider or environment. Click a row to see certificate details,
history, automation, export and deployment. Press ⌘R to refresh.

### Requesting or importing a certificate

1. Press ⌘N and enter one domain per line, including wildcards such as
   `*.example.com`. Enter your contact email and choose a save folder.
2. Start with **Staging**. For manual validation, publish each indicated
   TXT value, check DNS, then verify. For automatic validation, first add
   an account in **DNS providers** and select it in the request.
3. Production writes `cert.pem`, `chain.pem`, `fullchain.pem` and
   `privkey.pem` in `<folder>/<primary-domain>/`. Staging uses
   `<folder>/.staging/<primary-domain>/`. Older staging entries switch
   paths on their next successful renewal. The wildcard prefix is omitted
   from directory names. Use distinct parent folders for separate orders
   sharing a primary domain. A new request to the same destination resets
   automation settings. Use **Renew now** to keep them.
4. To track existing files, select **Certificate tools → Import to dashboard**.
   Older manually issued certificates need this step. Imports copy the files
   into Application Support. They support monitoring and manual deployment.
   Request a new ACME certificate for automatic renewal.

**Certificate tools** also inspects dropped files, checks a supplied private
key, verifies chains against `/etc/ssl/cert.pem`, generates RSA CSRs with a
sibling `.key`, checks a remote TLS server, and converts formats. DER and CER
export the leaf. PEM exports the chain and optionally the unencrypted key.
Windows PFX export requires an RSA key and uses 3DES for compatibility.
Certificate details can remember a PFX password in Keychain for renewals.

### DNS accounts and renewal

DNS Made Easy, Cloudflare, Azure DNS, AWS Route 53, DigitalOcean, GoDaddy,
Hetzner Cloud, Google Cloud DNS, Namecheap, OVHcloud and RFC 2136 appear
in **DNS providers**. Provide the credentials requested for the selected
account. Secrets go into macOS Keychain. Google Cloud uses a local service
account JSON file whose path is stored in Keychain. The file must remain
accessible. Namecheap rewrites the host list, so avoid concurrent DNS edits.

**Test** creates and removes a temporary TXT record at the supplied domain.
**Test saved settings** runs real staging validation in a temporary directory
without deploying or replacing the current certificate. Verify a staging
order before production. Production issuance is subject to rate limits.

Under **Automation**, save a provider, email and renewal preference. The
user LaunchAgent checks at login and daily at 03:17 when renewal, warnings
or monitoring are enabled. Renewal starts in the last third of the lifetime.
Check `~/Library/Application Support/Certify/renew.log` and the certificate's
last 100 events. Prior files, including private keys and old PFX bundles,
are retained in timestamped `.backups` subfolders. Protect the output folder
and remove obsolete backups according to your retention needs.

**Revoke** contacts Let's Encrypt using the saved account key and stops
automation. Removing a row only stops tracking and removes its associated
stored passwords. Certificate files remain on disk.

### Deployment

In the **Deployments** sidebar, choose **Add destination** next to a
production or imported certificate. Use **Import certificate** for an
existing PFX or PEM with a matching key. These settings are also available
in the certificate’s **Deployment** tab. Staging and revoked certificates
cannot deploy.

You can save multiple servers for each certificate. Certify keeps existing
2.0 destinations and their Keychain credentials. **Deploy now** sends the
current certificate and key to the selected server after confirmation.
Imported certificates use manual deployment. For certificates renewed by
Certify, saving a destination enables delivery after renewal. If a server
fails, Certify continues with the remaining servers. Use **Retry** on the
failed server to avoid reissuing the certificate. Removing a destination
leaves files on that server in place.

| Destination | Setup |
| --- | --- |
| SFTP | Preconfigure noninteractive SSH and trust the host key. Specify an existing writable remote directory. The server must support rename over existing files. |
| Nginx or Apache | Same file transfer, then SSH configuration test and systemd reload via noninteractive sudo. Service names are nginx and apache2. Configure the server to read the uploaded PEMs first. |
| IIS | Windows OpenSSH, PowerShell, WebAdministration, administrative permissions and a unique existing HTTPS hostname binding. |
| Remote Desktop Services | Windows OpenSSH and the RemoteDesktop module on the broker. Select the role to update. |
| Azure Key Vault | Install and authenticate Azure CLI for the same macOS user. Enter the vault and certificate names. |
| Synology DSM | Trusted HTTPS endpoint, existing unique certificate description and a DSM account that can perform API password login and certificate import. Interactive MFA is unsupported. |
| Custom executable | Select a trusted executable. It receives the output directory and primary domain as separate arguments. Exit zero for success. |

External commands time out after two minutes. Remote operations can
partially complete. Verify service configuration and keep a remote rollback
copy before first deployment.

### Monitoring and notifications

Set a warning period per certificate (zero disables expiry alerts).
An optional TLS hostname and port, such as `www.example.com:443`, checks
trust, hostname and the exact leaf fingerprint at each scheduled run.
This intentionally reports a mismatch if a CDN serves a different leaf.
The menu bar reflects the last recorded checks.

macOS notifications are local. Optional destinations are stored together
in Keychain and replaced as a set. Webhooks receive JSON with a `text`
field. Configure Slack, a Teams workflow accepting that payload, or another
HTTPS endpoint. SMTP uses the sender address as the login name and requires
TLS. Port 465 uses direct TLS and the default port 587 uses STARTTLS.
Use the test button to check the saved destinations.

## Architecture and build

SwiftUI renders the app. A bundled Node.js 22 process handles ACME, file
operations, notifications and deployment on loopback. Desktop requests use
a random session token. The standalone browser UI has a smaller feature
set. A Go helper handles Route 53, Google Cloud DNS, Namecheap, OVHcloud
and RFC 2136. It reads one request on stdin and exits.

Build on macOS with Xcode, Node/npm and Go 1.27.5 or compatible automatic
toolchain selection. The build scripts fetch the Node runtime and install
missing server dependencies. Go is only needed at build time.

```sh
./build.sh                  # local ad-hoc build in build/Certify.app
./build.sh --universal      # ad-hoc Apple silicon and Intel build
(cd server && npm ci && npm test)
(cd dns-helper && go test ./...)
```

Tests use generated certificates, mock integrations and a local signed DNS
update server. They do not validate live provider credentials, public ACME
issuance or remote infrastructure. Before distributing, test against your
own staging zones and dedicated deployment targets.

For distribution, `./release.sh` requires a Developer ID Application
certificate, a notarytool profile and the existing Sparkle signing key.
