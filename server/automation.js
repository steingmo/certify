/*
 * Shared certificate plumbing + automation: DNS provider accounts,
 * provider-driven issuance, auto-renewal, and the launchd schedule.
 *
 * State in DATA_DIR: providers.json and certificates.json (no secrets —
 * provider secrets and remembered PFX passwords live in the Keychain).
 */

const path = require('path');
const fs = require('fs');
const { atomic, replaceSet } = require('./files');
const os = require('os');
const crypto = require('crypto');
const dns = require('dns');
const { execFileSync } = require('child_process');
const acme = require('acme-client');
const forge = require('node-forge');
const { providers: dnsProviders, findZone, publicResolver } = require('./dns-providers');

const DATA_DIR = process.env.CERTIFY_DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------------------------------------------ basics */

const baseDomain = (domain) => domain.replace(/^\*\./, '');
const sanitizeFolderName = (domain) => baseDomain(domain).replace(/[^a-zA-Z0-9.\-_]/g, '_');

async function getAccountKey(env) {
  const keyPath = path.join(DATA_DIR, `account-${env}.pem`);
  if (fs.existsSync(keyPath)) return fs.readFileSync(keyPath);
  const key = await acme.crypto.createPrivateRsaKey(2048);
  try { fs.writeFileSync(keyPath, key, { mode: 0o600, flag: 'wx' }); }
  catch (err) {
    if (err.code === 'EEXIST') return fs.readFileSync(keyPath);
    throw err;
  }
  return key;
}

function friendlyError(err) {
  const msg = err && err.message ? err.message : String(err);
  if (/urn:ietf:params:acme:error/.test(msg)) {
    // Trim ACME problem-document noise down to the detail text
    const m = msg.match(/detail":\s*"([^"]+)/) || msg.match(/: (.+)$/);
    if (m) return m[1];
  }
  return msg;
}

/** Writes certbot-style PEM files and returns what the UI shows. */
function writeCertFiles(folder, domains, certKey, certChainPem) {
  const chainParts = acme.crypto.splitPemChain(certChainPem);
  const outDir = path.join(folder, sanitizeFolderName(domains[0]));
  const leaf = new crypto.X509Certificate(chainParts[0]);
  if (!leaf.checkPrivateKey(crypto.createPrivateKey(certKey))) throw new Error('Certificate and key do not match.');
  const files = {
    'privkey.pem': certKey.toString(),
    'cert.pem': chainParts[0].trim() + '\n',
    'chain.pem': chainParts.slice(1).join('\n').trim() + '\n',
    'fullchain.pem': certChainPem.trim() + '\n',
  };
  const info = acme.crypto.readCertificateInfo(chainParts[0]);
  replaceSet(outDir, files, sanitizeFolderName(domains[0]) + '.pfx');
  return {
    outDir,
    files: Object.keys(files),
    notAfter: info.notAfter,
    notBefore: info.notBefore,
    domains: [info.domains.commonName, ...(info.domains.altNames || [])].filter((v, i, a) => v && a.indexOf(v) === i),
    certKey: certKey.toString(),
    certChainPem,
  };
}

/** Password-protected PKCS#12; 3DES/SHA1 for import on older Windows Server/RDS/IIS. */
function buildPfx(certKeyPem, certChainPem, password, friendlyName) {
  const privateKey = forge.pki.privateKeyFromPem(certKeyPem);
  const certs = acme.crypto.splitPemChain(certChainPem).map((p) => forge.pki.certificateFromPem(p));
  const p12 = forge.pkcs12.toPkcs12Asn1(privateKey, certs, password, { algorithm: '3des', friendlyName });
  return Buffer.from(forge.asn1.toDer(p12).getBytes(), 'binary');
}

/* ---------------------------------------------------------- Keychain */

// Secrets go to `security` on stdin (never argv, which other processes can
// read) and base64-encoded, so no quoting can break the command line.
const KEYCHAIN_SERVICE = 'Certify';

function keychainSet(account, value) {
  const b64 = Buffer.from(JSON.stringify(value)).toString('base64');
  execFileSync('/usr/bin/security', ['-i'], {
    input: `add-generic-password -U -s ${KEYCHAIN_SERVICE} -a ${account} -w ${b64}\n`,
    stdio: ['pipe', 'ignore', 'pipe'],
  });
}

function keychainGet(account) {
  try {
    const out = execFileSync('/usr/bin/security', ['find-generic-password', '-s', KEYCHAIN_SERVICE, '-a', account, '-w'], {
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return JSON.parse(Buffer.from(out.toString().trim(), 'base64').toString());
  } catch {
    return null;
  }
}

function keychainDelete(account) {
  try {
    execFileSync('/usr/bin/security', ['delete-generic-password', '-s', KEYCHAIN_SERVICE, '-a', account], { stdio: 'ignore' });
  } catch { /* already gone */ }
}

/* ------------------------------------------------------------ stores */

function readJson(name) {
  try { return JSON.parse(fs.readFileSync(path.join(DATA_DIR, name), 'utf8')); } catch (err) { if (err.code === 'ENOENT') return []; throw err; }
}
function writeJson(name, value) {
  atomic(path.join(DATA_DIR, name), JSON.stringify(value, null, 2) + '\n');
}

const listProviders = () => readJson('providers.json');
const listCertificates = () => readJson('certificates.json');

function addProvider({ type, name, values }) {
  const def = Object.hasOwn(dnsProviders, type) && dnsProviders[type];
  if (!def) throw new Error('Unknown DNS provider.');
  const config = {};
  const secrets = {};
  for (const f of def.fields) {
    const v = String((values || {})[f.key] || '').trim();
    if (!v) throw new Error(`${f.label} is required.`);
    (f.secret ? secrets : config)[f.key] = v;
  }
  const entry = { id: crypto.randomUUID(), type, name: String(name || '').trim() || def.label, config };
  keychainSet(entry.id, secrets);
  writeJson('providers.json', [...listProviders(), entry]);
  return entry;
}

function removeProvider(id) {
  const user = listCertificates().find((c) => c.providerId === id);
  if (user) throw new Error(`Used by ${user.domains[0]} — remove that certificate first.`);
  writeJson('providers.json', listProviders().filter((p) => p.id !== id));
  keychainDelete(id);
}

function directory(cert) {
  return path.join(cert.folder, sanitizeFolderName(cert.domains[0]));
}

function addCertificate(fields) {
  const list = listCertificates();
  const prior = list.find(c => directory(c) === directory(fields) && c.env === fields.env);
  const entry = { id: prior?.id || crypto.randomUUID(), history: prior?.history || [], autoRenew: false, ...fields };
  writeJson('certificates.json', [...list.filter(c => c !== prior), entry]);
  syncScheduler();
  return entry;
}

function record(id, action, error = null, extra = {}) {
  const cert = listCertificates().find(c => c.id === id);
  if (!cert) return;
  const at = new Date().toISOString();
  const history = [{ at, action, error }, ...(cert.history || [])].slice(0, 100);
  updateCertificate(id, { history, ...extra });
}

function updateCertificate(id, patch) {
  writeJson('certificates.json', listCertificates().map((c) => (c.id === id ? { ...c, ...patch } : c)));
}

function removeCertificate(id) {
  const cert = listCertificates().find(c => c.id === id);
  if (cert) for (const dest of destinations(cert)) {
    if (dest.kind === 'synology') keychainDelete(delivery.account(id, dest.id));
  }
  writeJson('certificates.json', listCertificates().filter((c) => c.id !== id));

  keychainDelete(`pfx-${id}`);
  syncScheduler();
}

function rememberPfxPassword(certificateId, password) {
  keychainSet(`pfx-${certificateId}`, password);
  updateCertificate(certificateId, { pfx: true });
}

/** Reads validity from the PEM on disk, so replaced files are respected. */
function certificateInfo(cert) {
  try {
    const pem = fs.readFileSync(path.join(cert.folder, sanitizeFolderName(cert.domains[0]), 'cert.pem'));
    const info = acme.crypto.readCertificateInfo(pem);
    return { notBefore: info.notBefore, notAfter: info.notAfter };
  } catch {
    return null;
  }
}

/** Renew once less than a third of the lifetime is left (30 days for 90-day certs). */
function isDue(info) {
  if (!info) return true;
  const start = new Date(info.notBefore).getTime();
  const end = new Date(info.notAfter).getTime();
  return Date.now() > start + ((end - start) * 2) / 3;
}

/* ------------------------------------------------ provider issuance */

// ponytail: one global lock around provider calls — Azure's read-modify-write
// of a shared record set needs it; per-zone locks if many parallel jobs appear.
let providerChain = Promise.resolve();
function serial(fn) {
  const run = providerChain.then(fn);
  providerChain = run.catch(() => {});
  return run;
}

/** Waits until every authoritative name server of the zone serves the TXT value. */
async function waitForTxt(fqdn, value, zone, log) {
  const nsNames = await publicResolver.resolveNs(zone);
  const ips = (await Promise.all(nsNames.map((n) => publicResolver.resolve4(n).catch(() => [])))).flat();
  if (!ips.length) throw new Error(`Could not resolve the name servers of ${zone}.`);
  log(`Waiting for ${fqdn} on ${nsNames.length} name servers…`);
  for (let attempt = 0; attempt < 60; attempt++) { // 10 minutes
    const seen = await Promise.all(ips.map(async (ip) => {
      const r = new dns.promises.Resolver({ timeout: 3000, tries: 1 });
      r.setServers([ip]);
      try { return (await r.resolveTxt(fqdn)).some((chunks) => chunks.join('') === value); } catch { return false; }
    }));
    if (seen.every(Boolean)) return;
    await sleep(10_000);
  }
  throw new Error(`The TXT record ${fqdn} did not appear on all name servers within 10 minutes.`);
}

async function issueWithProvider({ domains, email, env, folder, providerId }, log = () => {}) {
  const account = listProviders().find((p) => p.id === providerId);
  if (!account) throw new Error('The DNS provider for this certificate no longer exists.');
  const provider = dnsProviders[account.type];
  const secrets = module.exports.keychainGet(account.id);
  if (!secrets) throw new Error(`The API credentials for "${account.name}" are missing from the Keychain.`);
  const cfg = { ...account.config, ...secrets };

  const client = new acme.Client({ directoryUrl: acme.directory.letsencrypt[env], accountKey: await getAccountKey(env) });
  // RSA 2048 keeps the resulting PFX importable everywhere (incl. older Windows).
  const [certKey, csr] = await acme.crypto.createCsr({ commonName: domains[0], altNames: domains }, await acme.crypto.createPrivateRsaKey(2048));
  const created = new Map();

  log(`Ordering a certificate from Let's Encrypt (${env})…`);
  const chain = await client.auto({
    csr,
    email,
    termsOfServiceAgreed: true,
    challengePriority: ['dns-01'],
    skipChallengeVerification: true, // waitForTxt below checks the authoritative servers instead
    challengeCreateFn: async (authz, challenge, value) => {
      const fqdn = `_acme-challenge.${authz.identifier.value}`;
      const zone = await findZone(fqdn);
      await serial(async () => {
        log(`Adding TXT record ${fqdn} at ${account.name}…`);
        created.set(value, { zone, handle: await provider.present(cfg, fqdn, value, zone) });
      });
      await waitForTxt(fqdn, value, zone, log);
      log(`${fqdn} is live — Let's Encrypt is validating…`);
    },
    challengeRemoveFn: async (authz, challenge, value) => {
      const entry = created.get(value);
      if (!entry) return;
      const fqdn = `_acme-challenge.${authz.identifier.value}`;
      try {
        await serial(() => provider.cleanup(cfg, fqdn, value, entry.zone, entry.handle));
        log(`Removed TXT record ${fqdn}.`);
      } catch {
        log(`Cleanup failed at ${fqdn}. Remove TXT value ${value} manually.`);
      }
    },
  });

  const result = writeCertFiles(folder, domains, certKey, chain);
  log(`Issued — valid until ${new Date(result.notAfter).toDateString()}.`);
  return result;
}

/* ----------------------------------------------------------- renewal */

function pfxPassword(cert) {
  const password = module.exports.keychainGet('pfx-' + cert.id);
  if (!password) throw new Error('PFX password unavailable in Keychain. Export a PFX again and remember its password.');
  return password;
}

function exportPfx(cert, password, remember) {
  if (!password) throw new Error('Enter a password.');
  const dir = directory(cert);
  const read = name => fs.readFileSync(path.join(dir, name), 'utf8');
  const key = read('privkey.pem');
  const chain = read('fullchain.pem');
  if (!new crypto.X509Certificate(chain).checkPrivateKey(crypto.createPrivateKey(key))) throw new Error('The key does not match.');
  const file = path.join(dir, sanitizeFolderName(cert.domains[0]) + '.pfx');
  atomic(file, buildPfx(key, chain, password, cert.domains[0]));
  if (remember) rememberPfxPassword(cert.id, password);
  return file;
}

const delivery = require('./delivery');
// 2.0 saved one destination and keyed its DSM password by certificate.
function destinations(cert) {
  if (Array.isArray(cert.destinations)) return cert.destinations;
  if (!cert.delivery?.kind) return [];
  return [{ ...cert.delivery, id: 'legacy', error: cert.deploymentError || null }];
}

function deliveryFields(rows) {
  const errors = rows.filter(d => d.error);
  return { delivery: undefined, destinations: rows,
    deploymentError: errors.map(d => d.error).join(' · ') || null };
}

function configureDestination(cert, input, remove = false) {
  const rows = destinations(cert);
  const previous = rows.find(d => d.id === input.destinationId);
  if ((remove || input.destinationId) && !previous) throw new Error('Destination no longer exists.');
  const id = previous?.id || crypto.randomUUID();
  const account = delivery.account(cert.id, id);
  const { kind, host, target, user, password } = input;
  if (!remove) {
    if (!kind || cert.env === 'staging' || cert.revoked) throw new Error('Choose a destination for an active production or imported certificate.');
    const next = { id, kind, host, target };
    delivery.validate(next);
    if (rows.some(d => d.id !== id && d.kind === kind && d.host === host && d.target === target)) throw new Error('This destination already exists.');
    if (kind === 'synology') {
      if (user && password) module.exports.keychainSet(account, { user, password });
      else if (user || password || previous?.kind !== kind || host !== previous.host || !module.exports.keychainGet(account)) {
        throw new Error('Enter both DSM username and password for this host.');
      }
    }
    if (previous) rows[rows.indexOf(previous)] = next;
    else rows.push(next);
  } else rows.splice(rows.indexOf(previous), 1);
  updateCertificate(cert.id, deliveryFields(rows));
  if (previous?.kind === 'synology' && (remove || kind !== 'synology')) module.exports.keychainDelete(account);
}

async function deliver(cert, destinationId) {
  const selected = destinations(cert).filter(d => !destinationId || d.id === destinationId);
  if (!selected.length) throw new Error('Choose a saved destination.');
  const errors = [];
  for (const dest of selected) {
    // Never deploy to a destination removed or edited during renewal.
    const current = listCertificates().find(c => c.id === cert.id);
    const unchanged = d => d.id === dest.id && d.kind === dest.kind && d.host === dest.host && d.target === dest.target;
    if (!current || current.revoked || !destinations(current).some(unchanged)) {
      errors.push('Destination changed. Check the saved settings.');
      continue;
    }
    let error = null;
    const name = dest.host || dest.target || dest.kind;
    try { await delivery.deploy({ ...current, delivery: dest }, module.exports); }
    catch (err) {
      error = friendlyError(err);
      errors.push(name + ' — ' + error);
    }
    const latest = listCertificates().find(c => c.id === cert.id);
    if (!latest) continue;
    const rows = destinations(latest).map(d => unchanged(d) ? { ...d, error, lastRun: new Date().toISOString() } : d);
    record(cert.id, 'Deployment · ' + name, error, deliveryFields(rows));
  }
  if (errors.length) throw new Error(errors.join(' · '));
}

async function checkRemote(cert) {
  const at = new Date().toISOString();
  try {
    const leaf = new crypto.X509Certificate(fs.readFileSync(path.join(directory(cert), 'cert.pem')));
    const result = await delivery.monitor(cert.monitor, leaf.fingerprint256);
    updateCertificate(cert.id, { checkedAt: at, monitorError: null });
    return result;
  } catch (err) {
    updateCertificate(cert.id, { checkedAt: at, monitorError: friendlyError(err) });
    throw err;
  }
}

async function renewCertificate(cert, log = () => {}) {
  let result;
  try {
    if (cert.revoked || cert.env === 'imported' || !cert.providerId) throw new Error('Select a DNS provider for an active certificate.');
    const password = cert.pfx && pfxPassword(cert);
    // Older staging entries point at the production directory. Only read
    // there until the first successful renewal into the isolated folder.
    const folder = cert.env === 'staging' && !cert.isolated ? path.join(cert.folder, '.staging') : cert.folder;
    result = await module.exports.issueWithProvider({ ...cert, folder }, log);
    cert = { ...cert, folder, isolated: true };
    record(cert.id, 'Renewal', null, { folder, isolated: true, lastRun: new Date().toISOString(), lastError: null });
    if (password) {
      exportPfx(cert, password, false);
      record(cert.id, 'PFX export', null, { exportError: null });
    }
  } catch (err) {
    const error = friendlyError(err);
    record(cert.id, result ? 'PFX export' : 'Renewal', error, result ? { exportError: error } : { lastRun: new Date().toISOString(), lastError: error });
    return { cert, ok: false, error: result ? 'Renewed, but PFX export failed: ' + error : error };
  }
  if (destinations(cert).length) {
    try { await deliver(cert); }
    catch (err) { return { cert, ok: false, error: 'Renewed, but deployment failed: ' + friendlyError(err) }; }
  }
  return { cert, ok: true, notAfter: result.notAfter };
}

async function renewDue(log = () => {}) {
  const results = [];
  for (const cert of listCertificates()) {
    if (cert.revoked) continue;
    const info = certificateInfo(cert);
    const messages = [];
    if (cert.autoRenew && isDue(info)) {
      const result = await renewCertificate(cert, log);
      results.push(result);
      messages.push(result.ok ? 'Renewed until ' + new Date(result.notAfter).toLocaleDateString() : result.error);
    } else if (cert.warnDays && (!info || Date.parse(info.notAfter) - Date.now() <= cert.warnDays * 86400000)) {
      messages.push(info ? 'Expires ' + new Date(info.notAfter).toLocaleDateString() : 'Certificate files are missing.');
    }
    if (cert.monitor) {
      try { await checkRemote(cert); } catch (err) { messages.push('TLS check: ' + friendlyError(err)); }
    }
    for (const message of messages) {
      const text = cert.domains[0] + ' — ' + message;
      log(text);
      try { await delivery.alert(module.exports, text); }
      catch (err) { record(cert.id, 'Notification', friendlyError(err)); log(friendlyError(err)); }
    }
  }
  return results;
}

function notify(message) {
  try {
    // argv keeps the message out of AppleScript's quoting rules
    execFileSync('/usr/bin/osascript', ['-e', 'on run argv', '-e', 'display notification (item 1 of argv) with title "Certify"', '-e', 'end run', message]);
  } catch { /* notifications are best effort */ }
}

/* ---------------------------------------------------------- schedule */

const AGENT_LABEL = 'com.steingrimosa.certify.renew';
const AGENT_PLIST = path.join(os.homedir(), 'Library', 'LaunchAgents', `${AGENT_LABEL}.plist`);
let schedulerStatus = { installed: false, error: null };

const xml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function agentPlist() {
  const log = path.join(DATA_DIR, 'renew.log');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${xml(process.execPath)}</string>
    <string>${xml(path.join(__dirname, 'server.js'))}</string>
    <string>--renew</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>CERTIFY_DATA_DIR</key><string>${xml(DATA_DIR)}</string></dict>
  <key>StartCalendarInterval</key>
  <dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>17</integer></dict>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>${xml(log)}</string>
  <key>StandardErrorPath</key><string>${xml(log)}</string>
</dict>
</plist>
`;
}

/**
 * Installs the daily launchd agent while any certificate auto-renews, and
 * removes it otherwise. Leaves a loaded, unchanged agent alone so a renewal
 * that is running right now is not killed.
 */
function syncScheduler() {
  const domain = `gui/${process.getuid()}`;
  if (process.env.CERTIFY_NO_SCHEDULER) return schedulerStatus;
  const wanted = listCertificates().some(c => !c.revoked && (c.autoRenew || c.monitor || c.warnDays));
  const loaded = () => {
    try { execFileSync('/bin/launchctl', ['print', `${domain}/${AGENT_LABEL}`], { stdio: 'ignore' }); return true; } catch { return false; }
  };
  try {
    const plist = agentPlist();
    const current = fs.existsSync(AGENT_PLIST) ? fs.readFileSync(AGENT_PLIST, 'utf8') : null;
    if (wanted && current === plist && loaded()) {
      schedulerStatus = { installed: true, error: null };
      return schedulerStatus;
    }
    if (loaded()) execFileSync('/bin/launchctl', ['bootout', `${domain}/${AGENT_LABEL}`], { stdio: 'ignore' });
    if (!wanted) {
      fs.rmSync(AGENT_PLIST, { force: true });
      schedulerStatus = { installed: false, error: null };
      return schedulerStatus;
    }
    fs.mkdirSync(path.dirname(AGENT_PLIST), { recursive: true });
    fs.writeFileSync(AGENT_PLIST, plist);
    execFileSync('/bin/launchctl', ['bootstrap', domain, AGENT_PLIST], { stdio: 'ignore' });
    schedulerStatus = { installed: true, error: null };
  } catch (err) {
    schedulerStatus = { installed: false, error: `Could not install the renewal schedule: ${err.message}` };
  }
  return schedulerStatus;
}

module.exports = {
  DATA_DIR, directory, updateCertificate, record, keychainGet, keychainSet, keychainDelete, isDue, serial, findZone,
  dnsProviders,
  getAccountKey,
  friendlyError,
  writeCertFiles,
  buildPfx,
  sanitizeFolderName,
  listProviders,
  addProvider,
  removeProvider,
  listCertificates,
  addCertificate,
  removeCertificate,
  rememberPfxPassword,
  certificateInfo,
  issueWithProvider,
  renewCertificate,
  renewDue, deliver, destinations, configureDestination, checkRemote, exportPfx,
  notify,
  syncScheduler,
  getSchedulerStatus: () => schedulerStatus,
};
