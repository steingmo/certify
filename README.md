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

## Create a certificate signing request

Choose **New certificate → Create CSR** or **Certificate tools → Create CSR**.
Enter the common name, any additional DNS names or IP addresses, and the
organization details your issuer requires. Choose an RSA key size and an
optional key password. Save to a new name, for example `example.csr`.

Submit only the `.csr` file or use **Copy CSR**. Keep the adjacent
`.csr.key` private. Without a password this file is unencrypted. When your
issuer returns a certificate with a DNS alternative name, import the signed
certificate and matching key under **Certificate tools**. Enter the key
password if you set one. Certify stores its imported key copy unencrypted
in the local certificate folder.

## Export a certificate

Select the export button on a dashboard row, or right-click the row and choose
**Export…**. Save it as PFX, PEM, DER or CER. PFX needs a password. PEM leaves
the private key out unless you include it, and that key is unencrypted.

**Certificate tools** can use the same certificates: set **Certificate from**
to one on your dashboard instead of a file, then inspect or export it.

## Certify 4.4 and 4.5

On macOS and Windows, open **Deployments** and select a certificate. Use the
setup guide to add a destination and test the connection. The **Rehearse**
action checks the certificate and target access without activating changes.
For Tomcat it sends a password-protected bundle through SSH and tests the
import in a temporary keystore. Other services use their connection tests.
Scripts are checked for availability and never executed during rehearsal.

- **Deployment schedule** controls automatic deliveries and retries for this
  certificate. Times are local to the computer running Certify. Windows may
  cross midnight. Allow at least one 15-minute scheduler interval. A pause
  leaves renewal, monitoring and manual deployments available. Sequential
  mode processes one destination at a time within that certificate’s batch.
- **Verify TLS at** checks the certificate served by the specified host.
  An optional **HTTPS health path** such as `/health` requires HTTP 2xx
  without redirects. Choose a direct address for the server being updated.
  Tomcat, nginx, Apache, Docker, HAProxy and QNAP keep a backup during
  verification and attempt rollback on failure. Other destinations report
  errors without reverting the server. Check the service after any rollback.
- **Previous versions** offers matching, unexpired local backups. Restoring
  and deploying sends the old key to all saved destinations immediately.
- **Renewal calendar** shows estimated renewals, queued work and expiry.
  **Servers** checks live services on demand. Deployment previews compare
  against recorded deployment data, not a fresh remote read. Open the
  deployment timeline to see elapsed time for the last attempt.
- **Notifications** can test saved Slack and Teams webhooks independently.
  Use a Teams workflow that accepts a JSON object with a text field.

## Certify 4.2

Open **Deployments → Add destination** or save a reusable connection in
**Servers → New server profile**. Use **Test connection** first. It checks
access without uploading files. Write, reload and restart permissions require
a deployment. Use a non-production target first. Add **Verify TLS at** to
compare the certificate actually served with the one on disk. Saving a target
on an automatically renewed certificate enables delivery on future renewals.

| Destination | Prerequisites and target |
| --- | --- |
| Microsoft Exchange Server | Connect to an on-premises Exchange host through WinRM HTTPS. Select IIS, SMTP or both. Requires the management snap-in. Enabling SMTP may replace the default transport certificate. |
| Remote Desktop Gateway | Connect to the RDS deployment's connection broker via WinRM HTTPS. The role is fixed to RDGateway. Other roles remain in the RDS destination. |
| VMware vCenter | Enter the vCenter DNS name and SSO login. Replaces Machine SSL through the vSphere API. The issuer must already be trusted. Services can restart. |
| Proxmox VE | Use a privileged SSH login on each node. Runs pvenode to replace the proxy certificate and restart pveproxy. |
| HAProxy | Supply an existing combined PEM path. Requires the standard /etc/haproxy/haproxy.cfg configuration and noninteractive sudo for validation and systemd reload. |
| Traefik | Choose a dedicated YAML path in a watched file-provider directory. Certify creates a sibling .certify directory with versioned PEM files. Traefik must have access to those exact paths. Remove unused older versions after verifying the new one. |
| Docker | Enter container:host-directory for a directory bind mount with existing fullchain.pem and privkey.pem files. Certify replaces those files and restarts the container. |
| Kubernetes | Specify a kubectl context and namespace/secret. Updates only tls.crt and tls.key in an existing kubernetes.io/tls Secret. Application reload behavior depends on the workload. |
| Azure Application Gateway | Sign in to Azure CLI. Enter subscription GUID/resource group/gateway and an existing uploaded SSL certificate name. Requires RSA. Key Vault references are excluded. |
| AWS Certificate Manager | Configure AWS CLI v2 and enter a profile plus an existing imported certificate ARN. The ARN determines the region. |
| QNAP | Requires a QTS NAS with /etc/stunnel/stunnel.pem, uca.pem and the Qthttpd, thttpd and stunnel service scripts. Include an intermediate chain. Admin SSH access is required. |
| Plesk for Linux | Enter domain/certificate name. Updates the existing entry using Plesk CLI over SSH. Keep it assigned to the site. |
| cPanel | Use a cPanel user and API token over HTTPS. Port 2083 is the default. Set the target to a domain owned by the account. |
| Custom REST API | Provide a trusted HTTPS host and path. GET tests access. PUT sends JSON with certificate, chain, fullchain and privateKey as PEM strings. Return HTTP 204 or HTTP 200 with a JSON success or ok flag set to true. Redirects are rejected. |

SSH connections require trusted host keys and noninteractive authentication.
Install local CLIs for the account running Certify and verify that scheduled
jobs can access their configuration. Remote services receive private keys.
Restrict destination and API permissions accordingly.

## Certify 4.0

Open **Team & fleet** on either desktop.

- **Server fleet** lets you test connections, verify configured TLS endpoints
  and review a deployment across several certificates. The app checks that
  each destination and certificate still match the reviewed selection.
- **Microsoft AD CS** generates a local RSA key and submits a CSR directly to
  the issuing CA over WinRM HTTPS. Enter the CA common name and template short
  name. Use a template that accepts the requested DNS names. Return here to
  retrieve pending requests. Issued certificates appear as manual imports.
- **Team access** starts a separate HTTPS dashboard for the current app session.
  Choose a private interface for LAN access, or keep 127.0.0.1 for local access.
  Point a DNS name at the chosen address, select its trusted certificate and
  give each member their own 30-day token through a private channel. Viewers
  see the non-staging, non-revoked inventory and server status. Operators can
  also check the live TLS fingerprint of existing endpoints. Administration and
  deployment stay on the desktop. Revoke tokens in Team access. Stop and restart
  sharing after rotating the dashboard certificate.
- **Deployment audit** shows recent attempts and results. Verify and export
  the full local SHA-256-linked history as JSON Lines. Keep separate exports
  for independent retention. A local administrator can rewrite or delete the
  database. The log begins with 4.0.

Under **Deployments**, choose a saved profile or a custom destination.
HTTPS devices must present a trusted certificate. Test with a non-production
target first. Configure a TLS verification address to check the live result.

| Destination | Target and behavior |
| --- | --- |
| Cloudflare | Zone ID, existing custom SSL certificate ID and API token with custom certificate access. Updates that certificate. |
| FortiGate | FortiOS API token and a local certificate name. Imports into global scope without deleting existing objects. Assign services separately. |
| pfSense | Requires the pfSense REST API v2 package. Enter its API key and an existing server certificate reference ID. Reload affected services separately. |
| UniFi Network | Self-hosted Linux server with a Java keystore, SSH, keytool, RSA key, keystore password and restart permission for the unifi service. Does not target UniFi OS consoles. |

## Certify 3.4 on macOS and Windows

Open **Action center** for the setup guide, background checks, issues, retry times,
website monitoring and the expiry timeline. The Windows installer supports scheduled
checks. Portable mode leaves existing scheduled tasks alone. Open the installed
app after upgrading to register the task using its permanent path.

In Deployments, use **Discover targets** for a WinRM server. IIS bindings need a
unique hostname. Deployment checks certificate dates, key, chain order, IIS host
and optional TLS address. It cannot infer the expected name of a file-only target.
Drop a certificate onto a linked destination on the dashboard to review delivery.
**Previous versions** restores local files before offering a separate deployment.

Settings offers a password-encrypted archive for migration. It includes current
production and imported certificates, available private keys, email, reminders
and non-script targets. Staging and revoked entries, credentials, scripts, monitors,
history and older versions are excluded. Choose a new filename and keep the
password safe. Restore adds manual imports in a new directory. Review targets
and reconnect logins before deploying. The original installation-specific
settings backup remains separate.

## Using Certify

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
   paths on their next successful renewal. If another entry uses the new
   folder or it already contains files, migration stops. Choose a separate
   parent folder for a new staging request. The wildcard prefix is omitted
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
user LaunchAgent checks at login and daily at the local time in Settings (03:17 by default) when renewal, warnings
or monitoring are enabled. Renewal starts in the last third of the lifetime.
Check `~/Library/Application Support/Certify/renew.log` and the certificate's
last 100 events. Prior files, including private keys and old PFX bundles,
are retained in timestamped `.backups` subfolders. Protect the output folder
and remove obsolete backups according to your retention needs.

**Revoke** contacts the issuing authority using the saved account key and stops
automation. Certify records the revoked certificate's SHA-256 fingerprint
locally and blocks rollback and deployment of that certificate even after
reissue or a settings restore. This record covers revocations known to this
installation. Removing a row only stops tracking and removes its associated
stored passwords. Certificate files remain on disk.

### Replacing an imported certificate

Choose **Replace** on the imported certificate, or select replacement in
**Certificate tools**. Drop or choose a PFX, P12 or PEM and supply the password
or separate private key if needed. Compare the old and new fingerprints, dates
and DNS names. The new certificate must include the original primary name.
Confirm any lost names explicitly. The replacement preserves bindings, monitoring,
reminders and history. Deploy the new files separately after review.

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

Create reusable connections in **Servers**. Host and type stay fixed to avoid
redirecting existing bindings. DSM credentials are shared through Keychain.
SSH uses your SSH configuration and Azure uses the signed-in CLI. Use **Test
connection** to check access before saving. It does not write a certificate
or execute a custom script and cannot guarantee every required permission.

Use **By server** to audit bindings. **Deploy all** and **Retry failed** show
the targets before sending private keys. Add a TLS endpoint per destination
to check trust and the live fingerprint after delivery and daily. **Verify all**
checks configured endpoints without uploading files. A successful upload is
shown as deployed until a live check confirms the fingerprint. Older records
without a known fingerprint may show as out of date until verified or deployed.

After renewal, PFX export and delivery run independently. Failed work is
checked every 15 minutes with retry delays of 15, 30, 60, 120 and 240 minutes
while logged in. Retries apply only to the same certificate fingerprint.
Script retries require explicit opt-in. Review unresolved errors in Activity.
For nginx and Apache, Certify backs up remote files and attempts to restore
them if the configuration test or reload fails.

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

### Administration

**Expiry calendar** groups expirations by date. **Activity** searches local
events recorded from version 3 onward. **Export CSV** saves inventory and
deployment status. Protect reports and backups because they include hostnames,
paths and configuration details.

In **Settings**, save or restore a settings backup on the same installation.
Restore replaces the current inventory and schedule and can reactivate saved
scripts. Certify saves the previous settings first. Keep separate backups of
certificate files and keys. The settings file excludes those files, Keychain
credentials and the activity log. Recheck credentials and bindings after restore.

### Monitoring and notifications

Set comma-separated reminder days per certificate. Leave the field blank to disable expiry alerts.
Daily reminders continue while renewal is failing or awaiting AD CS approval.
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
