/*
 * Shared certificate plumbing + automation: DNS provider accounts,
 * provider-driven issuance, auto-renewal, and the launchd schedule.
 *
 * State in DATA_DIR: providers.json and certificates.json (no secrets —
 * provider secrets and remembered PFX passwords live in the Keychain).
 */

const state = require('./state');
const path = require('path');
const fs = require('fs');
const { atomic, replaceSet } = require('./files');
const os = require('os');
const crypto = require('crypto');
const dns = require('dns');
const platform = require('./platform');
let _acme;
let _forge;
const getAcme = () => (_acme ||= require('acme-client'));
const getForge = () => (_forge ||= require('node-forge'));
const { providers: dnsProviders, findZone, publicResolver } = require('./dns-providers');
const renewal = require('./renewal');

const DATA_DIR = process.env.CERTIFY_DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------------------------------------------ basics */

const baseDomain = (domain) => domain.replace(/^\*\./, '');
const sanitizeFolderName = (domain) => baseDomain(domain).replace(/[^a-zA-Z0-9.\-_]/g, '_');
const normalizeCa = (ca) => (ca === 'zerossl' ? 'zerossl' : 'letsencrypt');
const caLabel = (ca) => (normalizeCa(ca) === 'zerossl' ? 'ZeroSSL' : "Let's Encrypt");

async function getAccountKey(env, ca = 'letsencrypt') {
  const file = normalizeCa(ca) === 'zerossl' ? 'account-zerossl.pem' : `account-${env}.pem`;
  const keyPath = path.join(DATA_DIR, file);
  if (fs.existsSync(keyPath)) return fs.readFileSync(keyPath);
  const key = await getAcme().crypto.createPrivateRsaKey(2048);
  try { fs.writeFileSync(keyPath, key, { mode: 0o600, flag: 'wx' }); }
  catch (err) {
    if (err.code === 'EEXIST') return fs.readFileSync(keyPath);
    throw err;
  }
  return key;
}

async function acmeClientOptions(env, ca = 'letsencrypt') {
  const acme = getAcme();
  const authority = normalizeCa(ca);
  if (authority === 'zerossl') {
    if (env === 'staging') throw new Error('ZeroSSL only supports production certificates.');
    const eab = module.exports.keychainGet('ca-zerossl');
    if (!eab?.kid || !eab?.hmacKey) {
      throw new Error('Save your ZeroSSL EAB KID and HMAC Key in Settings first.');
    }
    return {
      directoryUrl: acme.directory.zerossl.production,
      accountKey: await getAccountKey('production', 'zerossl'),
      externalAccountBinding: { kid: eab.kid, hmacKey: eab.hmacKey },
    };
  }
  return {
    directoryUrl: acme.directory.letsencrypt[env],
    accountKey: await getAccountKey(env, 'letsencrypt'),
  };
}

function friendlyError(err) {
  const msg = err && err.message ? err.message : String(err);
  if (err?.code === 'ENOTFOUND') return 'Cannot find the server. Check the hostname and DNS settings.';
  if (err?.code === 'ECONNREFUSED') return 'Connection refused. Check the service and port on the server.';
  if (err?.code === 'CERT_HAS_EXPIRED') return 'The server certificate has expired. Deploy a renewed certificate.';
  if (err?.code === 'ETIMEDOUT') return 'Connection timed out. Check your network and server availability.';
  if (/urn:ietf:params:acme:error/.test(msg)) {
    // Trim ACME problem-document noise down to the detail text
    const m = msg.match(/detail":\s*"([^"]+)/) || msg.match(/: (.+)$/);
    if (m) return m[1];
  }
  return msg;
}

// Older installations only marked the inventory row. Preserve that evidence
// while the original leaf is still available, before replacing or removing it.
function rememberLegacyRevocation(cert) {
  if (!cert?.revoked || cert.revokedFingerprint) return;
  const fingerprint = certificateInfo(cert)?.fingerprint;
  if (fingerprint) state.rememberRevocation(fingerprint);
}

/** Writes certbot-style PEM files and returns what the UI shows. */
function writeCertFiles(folder, domains, certKey, certChainPem) {
  const acme = getAcme();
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
  rememberLegacyRevocation(listCertificates().find(c => c.revoked && directory(c).toLowerCase() === outDir.toLowerCase()));
  if (state.revokedFingerprints().has(leaf.fingerprint256)) throw new Error('Cannot restore a revoked certificate.');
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
  const forge = getForge();
  const acme = getAcme();
  const privateKey = forge.pki.privateKeyFromPem(certKeyPem);
  const certs = acme.crypto.splitPemChain(certChainPem).map((p) => forge.pki.certificateFromPem(p));
  const p12 = forge.pkcs12.toPkcs12Asn1(privateKey, certs, password, { algorithm: '3des', friendlyName });
  return Buffer.from(forge.asn1.toDer(p12).getBytes(), 'binary');
}

/* ---------------------------------------------------------- Keychain / DPAPI */

function keychainSet(account, value) {
  platform.secretSet(DATA_DIR, account, value);
}

function keychainGet(account) {
  return platform.secretGet(DATA_DIR, account);
}

function keychainDelete(account) {
  platform.secretDelete(DATA_DIR, account);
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
  return state.transaction(() => {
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
  });
}

function removeProvider(id) {
  return state.transaction(() => {
    const user = listCertificates().find((c) => c.providerId === id);
    if (user) throw new Error(`Used by ${user.domains[0]} — remove that certificate first.`);
    writeJson('providers.json', listProviders().filter((p) => p.id !== id));
    keychainDelete(id);
  });
}

function directory(cert) {
  return path.join(cert.folder, sanitizeFolderName(cert.domains[0]));
}

function addCertificate(fields) {
  return state.transaction(() => {
    const list = listCertificates();
    const prior = list.find(c => directory(c) === directory(fields) && c.env === fields.env);
    const reminders = fields.warnDays !== undefined ? (fields.warnDays ? [fields.warnDays] : []) : state.settings().reminders;
    const entry = { reminders, warnDays: reminders[0] || 0, id: prior?.id || crypto.randomUUID(), history: prior?.history || [], autoRenew: false, ...fields };
    writeJson('certificates.json', [...list.filter(c => c !== prior), entry]);
    state.audit(fields.env === 'imported' ? 'Imported certificate' : 'Registered certificate', fields.domains[0]);
    syncScheduler();
    return entry;
  });
}

function record(id, action, error = null, extra = {}, detail = "") {
  return state.transaction(() => {
    const cert = listCertificates().find(c => c.id === id);
    if (!cert) return;
    const at = new Date().toISOString();
    state.audit(action, cert.domains[0], error, detail);
    const history = [{ at, action, error, detail }, ...(cert.history || [])].slice(0, 100);
    updateCertificate(id, { history, ...extra });
  });
}

function updateCertificate(id, patch) {
  return state.transaction(() => {
    writeJson('certificates.json', listCertificates().map((c) => (c.id === id ? { ...c, ...patch } : c)));
  });
}

function removeCertificate(id) {
  return state.transaction(() => {
    const cert = listCertificates().find(c => c.id === id);
    rememberLegacyRevocation(cert);
    if (cert) for (const dest of destinations(cert)) {
      if (delivery.usesLogin(dest.kind)) keychainDelete(delivery.account(id, dest.id, dest.kind));
    }
    writeJson('certificates.json', listCertificates().filter((c) => c.id !== id));

    keychainDelete(`pfx-${id}`);
    if (cert?.ca === 'adcs') keychainDelete('adcs-' + id);
    syncScheduler();
  });
}

function rememberPfxPassword(certificateId, password) {
  keychainSet(`pfx-${certificateId}`, password);
  updateCertificate(certificateId, { pfx: true });
}

/** Reads validity from the PEM on disk, caching by mtime+size so unchanged certs aren't re-parsed. */
const certInfoCache = new Map();
function certificateInfo(cert) {
  try {
    const file = path.join(cert.folder, sanitizeFolderName(cert.domains[0]), 'cert.pem');
    const stat = fs.statSync(file);
    const cached = certInfoCache.get(file);
    if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) {
      return cached.info;
    }
    const pem = fs.readFileSync(file);
    const x509 = new crypto.X509Certificate(pem);
    const info = {
      notBefore: new Date(x509.validFrom),
      notAfter: new Date(x509.validTo),
      fingerprint: x509.fingerprint256,
    };
    if (certInfoCache.size > 500) certInfoCache.clear();
    certInfoCache.set(file, { mtimeMs: stat.mtimeMs, size: stat.size, info });
    return info;
  } catch {
    return null;
  }
}

/**
 * Renew once less than a third of the lifetime is left (30 days for 90-day
 * certs), or earlier when the CA's ARI window says so (see renewal.js).
 */
function isDue(info, cert = {}) {
  return renewal.due(cert, info);
}

/* ------------------------------------------------ provider issuance */

// ponytail: one global lock around provider calls — Azure's read-modify-write
// of a shared record set needs it; per-zone locks if many parallel jobs appear.
let providerChain = Promise.resolve();
function serial(fn) {
  const run = providerChain.then(() => state.exclusive('DNS', fn, 120000));
  providerChain = run.catch(() => {});
  return run;
}

/** Waits until every authoritative name server of the zone serves the TXT value. */
async function waitForTxt(fqdn, value, zone, log) {
  const nsNames = await publicResolver.resolveNs(zone);
  const ips = (await Promise.all(nsNames.map((n) => publicResolver.resolve4(n).catch(() => [])))).flat();
  if (!ips.length) throw new Error(`Could not resolve the name servers of ${zone}.`);
  log(`Waiting for ${fqdn} on ${nsNames.length} name servers…`);
  const deadline = Date.now() + 600_000; // 10 minutes
  const backoff = [2000, 3000, 5000, 8000, 10_000];
  for (let attempt = 0; Date.now() < deadline; attempt++) {
    const seen = await Promise.all(ips.map(async (ip) => {
      const r = new dns.promises.Resolver({ timeout: 3000, tries: 1 });
      r.setServers([ip]);
      try { return (await r.resolveTxt(fqdn)).some((chunks) => chunks.join('') === value); } catch { return false; }
    }));
    if (seen.every(Boolean)) return;
    await sleep(backoff[Math.min(attempt, backoff.length - 1)]);
  }
  throw new Error(`The TXT record ${fqdn} did not appear on all name servers within 10 minutes.`);
}

async function issueWithProvider({ domains, email, env, folder, providerId, ca = 'letsencrypt', profile = '', replaces = '' }, log = () => {}) {
  const account = listProviders().find((p) => p.id === providerId);
  if (!account) throw new Error('The DNS provider for this certificate no longer exists.');
  const provider = dnsProviders[account.type];
  const secrets = module.exports.keychainGet(account.id);
  if (!secrets) throw new Error(`The API credentials for "${account.name}" are missing from the Keychain.`);
  const cfg = { ...account.config, ...secrets };

  const acme = getAcme();
  const authority = normalizeCa(ca);
  const client = new acme.Client(await acmeClientOptions(env, authority));
  const chosen = await renewal.checkProfile(env, authority, profile);
  renewal.orderOptions(client, { profile: chosen, replaces }, log);
  // RSA 2048 keeps the resulting PFX importable everywhere (incl. older Windows).
  const [certKey, csr] = await acme.crypto.createCsr({ commonName: domains[0], altNames: domains }, await acme.crypto.createPrivateRsaKey(2048));
  const created = new Map();

  log(`Ordering a certificate from ${caLabel(authority)} (${env})${chosen ? ' with the ' + chosen + ' profile' : ''}…`);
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
  return state.transaction(() => {
    const rows = destinations(cert);
    const previous = rows.find(d => d.id === input.destinationId);
    if ((remove || input.destinationId) && !previous) throw new Error('Destination no longer exists.');
    const id = previous?.id || crypto.randomUUID();
    const { kind, host, target, user, password } = input;
    const account = delivery.account(cert.id, id, kind);
    const previousAccount = previous ? delivery.account(cert.id, id, previous.kind) : account;
    if (!remove) {
      if (!kind || cert.env === 'staging' || cert.revoked) throw new Error('Choose a destination for an active production or imported certificate.');
      const next = { id, kind, host, target, endpoint: input.endpoint || '', retryScript: kind === 'script' && input.retryScript === true };
      if (next.endpoint) delivery.endpoint(next.endpoint);
      next.healthPath = input.healthPath || '';
      if (next.healthPath && (!next.endpoint || !/^\/(?!\/)[a-zA-Z0-9._~%/-]{0,255}$/.test(next.healthPath))) {
        throw new Error('Enter a TLS address and a path such as /health without a query.');
      }
      if (input.profileId) {
        const profile = state.profiles().find(p => p.id === input.profileId && p.host === host && p.kind === kind);
        if (!profile) throw new Error('Select a valid server profile.');
        next.profileId = profile.id;
      }
      if (previous && previous.kind === kind && previous.host === host && previous.target === target) {
        Object.assign(next, { lastRun: previous.lastRun, fingerprint: previous.fingerprint, deployedInfo: previous.deployedInfo, timeline: previous.timeline });
        if ((previous.endpoint || '') === next.endpoint && (previous.healthPath || '') === next.healthPath) {
          Object.assign(next, { verified: previous.verified, checkedAt: previous.checkedAt, error: previous.error });
          if (kind !== 'script' || next.retryScript) next.retry = previous.retry;
        }
      }
      delivery.validate(next);
      if (rows.some(d => d.id !== id && d.kind === kind && d.host === host && d.target === target)) throw new Error('This destination already exists.');
      if (delivery.usesLogin(kind) && !next.profileId) {
        if ((user || kind === 'tomcat') && password) module.exports.keychainSet(account, { user, password });
        else if (user || password || previous?.kind !== kind || host !== previous.host || !module.exports.keychainGet(account)) {
          throw new Error(require('./integrations').has(kind) ? 'Complete the credentials for this destination.' : require('./connectors').isConnector(kind) ? 'Enter the API token or keystore password.' : kind === 'synology' ? 'Enter both DSM username and password for this host.' : 'Enter both WinRM username and password for this host.');
        }
      }
      if (previous) rows[rows.indexOf(previous)] = next;
      else rows.push(next);
    } else rows.splice(rows.indexOf(previous), 1);
    updateCertificate(cert.id, deliveryFields(rows));
    state.audit(remove ? 'Removed destination' : 'Saved destination', cert.domains[0], null, remove ? previous.host : host);
    if (previous && delivery.usesLogin(previous.kind) && !previous.profileId && (remove || kind !== previous.kind || input.profileId)) {
      module.exports.keychainDelete(previousAccount);
    }
  });
}

function retryState(previous, fingerprint) {
  const count = (previous?.count || 0) + 1;
  const minutes = [15, 30, 60, 120, 240][count - 1];
  return { count, fingerprint, at: minutes ? new Date(Date.now() + minutes * 60000).toISOString() : null };
}

function locked(cert, work) {
  return state.exclusive('certificate:' + directory(cert), async () => {
    const current = listCertificates().find(c => c.id === cert.id);
    if (!current || directory(current) !== directory(cert)) throw new Error('The certificate changed. Refresh and try again.');
    return work(current);
  });
}

function deploymentPolicy(input) {
  const { start = '', end = '' } = input;
  if ((start || end) && (start === end || ![start,end].every(t => typeof t === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(t)))) {
    throw new Error('Use two different 24-hour times or leave both blank.');
  }
  return { start, end, paused: input.paused === true, sequential: input.sequential === true };
}

function allowed(policy, now = new Date()) {
  if (!policy) return true;
  if (policy.paused) return false;
  if (!policy.start) return true;
  const time = [now.getHours(),now.getMinutes()].map(n => String(n).padStart(2,'0')).join(':');
  return policy.start < policy.end ? time >= policy.start && time < policy.end : time >= policy.start || time < policy.end;
}

async function rehearse(cert, log) {
  const plan = preview(cert);
  if (plan.blockers.length) throw new Error(plan.blockers.join(' '));
  const errors = [];
  for (const dest of destinations(cert)) {
    const name = dest.host || dest.target;
    log('Checking ' + name);
    try {
      const warnings = plan.items.find(i => i.id === dest.id).warnings.filter(w => !w.startsWith('Last attempt failed'));
      if (warnings.length) throw new Error(warnings.join(' '));
      if (dest.kind === 'tomcat') {
        await delivery.deploy({...cert,delivery:{...dest,rehearsal:true}}, module.exports);
      } else await delivery.preflight(cert,{...dest,destinationId:dest.id},module.exports);
      record(cert.id,'Rehearsal · ' + name);
    } catch (err) {
      errors.push(name + ' — ' + friendlyError(err));
      record(cert.id,'Rehearsal · ' + name, friendlyError(err));
    }
  }
  if (errors.length) throw new Error(errors.join(' · '));
}

async function checkEndpoint(address, fingerprint, attempts = 1, healthPath) {
  for (let i = 1; ; i++) {
    try {
      const result = await delivery.monitor(address, fingerprint);
      if (healthPath) await delivery.application(address, healthPath, fingerprint);
      return result;
    }
    catch (err) {
      if (i >= attempts) throw err;
      await sleep(2000 * i);
    }
  }
}

async function rollout(cert, ids, { verify = false, automatic = false, retry = false, log = () => {} } = {}) {
  const rows = destinations(cert);
  const selected = ids ? ids.map(id => rows.find(d => d.id === id)) : rows;
  if (!selected.length || selected.some(d => !d)) throw new Error('Choose a saved destination.');
  if (cert.revoked || cert.env === 'staging') throw new Error('Cannot deploy staging or revoked certificates.');
  const fingerprint = certificateInfo(cert)?.fingerprint;
  if (!fingerprint) throw new Error('Certificate is missing.');
  const errors = [];
  const concurrency = cert.policy?.sequential ? 1 : Math.min(4, selected.length);
  let queued = 0;
  let cursor = 0;
  async function worker() {
    while (cursor < selected.length) {
      const dest = selected[cursor++];
      const name = (dest.host || dest.target || dest.kind) + (dest.host && dest.target ? ' · ' + dest.target : '');
      if (automatic && !verify && !allowed(cert.policy)) {
        dest.retry = { ...dest.retry, at:new Date().toISOString(), fingerprint, queued:true };
        queued++;
        record(cert.id, 'Deployment queued · ' + name, null, deliveryFields(rows));
        log('Queued ' + name);
        continue;
      }
      const started = Date.now();
      const steps = [];
      const step = label => {
        steps.push({label, elapsed:Date.now()-started});
        log(label + ' · ' + name);
      };
      const next = { ...dest, verified: null };
      const onlyCheck = verify || (retry && dest.fingerprint === fingerprint && dest.endpoint);
      const entry = {domain:cert.domains[0],host:dest.host || 'Local',target:dest.target,kind:dest.kind,
        action:onlyCheck?'Verify':'Deploy',fingerprint, previousFingerprint:dest.fingerprint || null,
        source:retry?'Retry':automatic?'Renewal':'Manual',operationId:crypto.randomUUID()};
      require('./team').record(module.exports,{...entry,result:'Started'});
      log((onlyCheck ? 'Checking ' : 'Deploying to ') + name);
      try {
        step('Checking certificate');
        if (certificateInfo(cert)?.fingerprint !== fingerprint) throw new Error('Certificate changed during deployment.');
        const check = async () => {
          step('Checking TLS at ' + dest.endpoint + (dest.healthPath || ''));
          await checkEndpoint(dest.endpoint, fingerprint, onlyCheck ? 1 : dest.kind === 'tomcat' ? 8 : 3, dest.healthPath);
          next.checkedAt = new Date().toISOString();
        };
        if (!onlyCheck) {
          const guard = dest.endpoint && ['tomcat','nginx','apache','haproxy','docker','qnap'].includes(dest.kind);
          await state.exclusive('destination:' + JSON.stringify([dest.host, dest.target]), async () => {
            step('Sending certificate');
            await delivery.deploy({ ...cert, delivery: dest }, module.exports, undefined, guard ? check : undefined);
            next.lastRun = new Date().toISOString();
            next.fingerprint = fingerprint;
            next.deployedInfo = require('./files').describe(new crypto.X509Certificate(fs.readFileSync(path.join(directory(cert),'cert.pem'))));
            if (dest.endpoint && !guard) await check();
          }, 120000);
        } else if (dest.endpoint) await check();
        else throw new Error('Set a TLS address first.');
        if (dest.endpoint) next.verified = fingerprint;
        next.error = null;
        next.retry = null;
      } catch (err) {
        next.error = friendlyError(err);
        if (onlyCheck || next.fingerprint === fingerprint) next.checkedAt = new Date().toISOString();
        errors.push(name + ' — ' + next.error);
        if (automatic && (dest.kind !== 'script' || dest.retryScript)) next.retry = retryState(retry ? dest.retry : null, fingerprint);
        else if (!onlyCheck) next.retry = null;
      }
      step(next.error ? 'Failed' : next.verified ? 'Verified live' : 'Deployed');
      const trace = {at:new Date(started).toISOString(),steps};
      if (onlyCheck) next.lastVerification = trace;
      else { next.timeline = trace; next.lastVerification = null; }
      require('./team').record(module.exports,{...entry,result:next.error ? 'Failed' : next.verified ? 'Verified live' : 'Deployed',error:next.error});
      rows[rows.findIndex(d => d.id === dest.id)] = next;
      record(cert.id, (onlyCheck ? 'Verify' : 'Deploy') + ' · ' + name, next.error, deliveryFields(rows),
        [fingerprint, next.verified ? 'Verified live' : '', next.retry?.at ? 'Retry ' + next.retry.at : ''].filter(Boolean).join(' · '));
      log(name + (next.error ? ' — ' + next.error : next.verified ? ' — Verified live' : ' — Deployed'));
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker));
  if (queued) syncScheduler();
  if (errors.length) throw new Error(errors.join(' · '));
}

const EFFECTS = {
  nginx: 'Uploads the four PEM files over SFTP, tests nginx and reloads it. Restores the previous files on failure.',
  apache: 'Uploads the four PEM files over SFTP, tests Apache and reloads it. Restores the previous files on failure.',
  sftp: 'Uploads cert, chain, fullchain and privkey PEM files over SFTP.',
  script: 'Runs your deployment script with the certificate folder and domain.',
  synology: 'Replaces the DSM certificate with this description.',
  iis: 'Imports a PFX over SSH and rebinds the IIS HTTPS site.',
  rds: 'Imports a PFX over SSH and assigns it to the RDS role.',
  'winrm-iis': 'Imports a PFX over WinRM HTTPS and rebinds the IIS HTTPS site.',
  'winrm-rds': 'Imports a PFX over WinRM HTTPS and assigns it to the RDS role.',
  azure: 'Imports a new version into the Azure Key Vault certificate.',
  cloudflare: 'Updates the existing Cloudflare custom certificate.',
  fortigate: 'Imports a local certificate on the FortiGate.',
  pfsense: 'Updates the certificate through the pfSense REST API.',
  unifi: 'Replaces the UniFi Network keystore and restarts the service.',
};

function effect(kind) {
  return EFFECTS[kind] || require('./destinations.json')[kind]?.note || 'Sends the certificate and private key to this destination.';
}

/**
 * Describes what a deployment would change without contacting any server:
 * which destinations receive the key, whether each already has this
 * certificate, and local problems (names, chain, logins) that would fail it.
 */
function preview(cert, ids) {
  const rows = destinations(cert);
  const selected = Array.isArray(ids) && ids.length ? ids.map(id => rows.find(d => d.id === id)) : rows;
  if (!selected.length || selected.some(d => !d)) throw new Error('Choose a saved destination.');
  const info = certificateInfo(cert);
  const blockers = [];
  if (cert.revoked || cert.env === 'staging') blockers.push('Staging and revoked certificates cannot be deployed.');
  let leaf, full;
  try {
    const dir = directory(cert);
    leaf = new crypto.X509Certificate(fs.readFileSync(path.join(dir, 'cert.pem')));
    full = fs.readFileSync(path.join(dir, 'fullchain.pem'));
    if (!leaf.checkPrivateKey(crypto.createPrivateKey(fs.readFileSync(path.join(dir, 'privkey.pem'))))) blockers.push('The private key does not match the certificate.');
  } catch { blockers.push('The certificate, chain or private key file is missing.'); leaf = null; }
  if (leaf && state.revokedFingerprints().has(leaf.fingerprint256)) blockers.push('The certificate was revoked.');
  if (leaf && Date.parse(leaf.validTo) <= Date.now()) blockers.push('The certificate has expired.');
  const profiles = state.profiles();
  const compare = leaf ? require('./operations').comparison(module.exports,cert,leaf,selected) : () => [];
  const items = selected.map(dest => {
    const warnings = [];
    if (leaf) { try { delivery.validateBundle(leaf, full, dest); } catch (err) { warnings.push(friendlyError(err)); } }
    if (dest.profileId && !profiles.some(p => p.id === dest.profileId)) warnings.push('The linked server profile no longer exists.');
    else if (delivery.usesLogin(dest.kind) && !dest.profileId && !keychainGet(delivery.account(cert.id, dest.id, dest.kind))) warnings.push('The saved login for this destination is missing.');
    if (dest.error) warnings.push('Last attempt failed: ' + dest.error);
    return {
      id: dest.id, kind: dest.kind, host: dest.host || '', target: dest.target || '',
      comparison:compare(dest),
      change: !dest.fingerprint ? 'First deployment' : dest.fingerprint === info?.fingerprint ? 'Already has this certificate — sends it again' : 'Replaces an older certificate',
      effect: effect(dest.kind),
      verify: dest.endpoint ? 'Then checks that ' + dest.endpoint + ' serves this certificate.' + (dest.healthPath ? ' Also requires HTTP 2xx at '+dest.healthPath+'.' : '') : 'No live TLS check is configured.',
      lastRun: dest.lastRun || null,
      warnings,
    };
  });
  return {
    domain: cert.domains[0], fingerprint: info?.fingerprint || null, notAfter: info?.notAfter || null,
    blockers, items, ready: !blockers.length && items.every(i => !i.warnings.length),
  };
}

function deliver(cert, destinationId) {
  return locked(cert, c => rollout(c, destinationId ? [destinationId] : null));
}

async function checkRemote(cert) {
  const at = new Date().toISOString();
  try {
    const leaf = new crypto.X509Certificate(fs.readFileSync(path.join(directory(cert), 'cert.pem')));
    const result = await delivery.monitor(cert.monitor, leaf.fingerprint256);
    record(cert.id, 'TLS check', null, { checkedAt: at, monitorError: null }, cert.monitor);
    return result;
  } catch (err) {
    record(cert.id, 'TLS check', friendlyError(err), { checkedAt: at, monitorError: friendlyError(err) }, cert.monitor);
    throw err;
  }
}

function attemptExport(cert, retry = false) {
  const fingerprint = certificateInfo(cert)?.fingerprint;
  try {
    exportPfx(cert, pfxPassword(cert), false);
    record(cert.id, 'PFX export', null, { exportError: null, exportRetry: null });
    return null;
  } catch (err) {
    const error = friendlyError(err);
    record(cert.id, 'PFX export', error, { exportError: error, exportRetry: retryState(retry ? cert.exportRetry : null, fingerprint) });
    return error;
  }
}

/** The ARI identifier of the certificate being replaced, when the CA supports ARI. */
function replacesId(cert) {
  if (!cert.ari || cert.ari.unsupported) return '';
  try { return renewal.certIdentifier(fs.readFileSync(path.join(directory(cert), 'cert.pem'))); } catch { return ''; }
}

async function renew(cert, log, automatic = false) {
  const adcs = cert.ca === 'adcs';
  if (cert.revoked || (!adcs && (cert.env === 'imported' || !cert.providerId))) throw new Error('Select a DNS provider for an active certificate.');
  const folder = cert.env === 'staging' && !cert.isolated ? path.join(cert.folder, '.staging') : cert.folder;
  const fingerprint = certificateInfo(cert)?.fingerprint || null;
  let release;
  try {
    let result;
    try {
      if (cert.env === 'staging') {
        // locked() owns the old path. Hold the new one through registration too.
        const target = directory({ ...cert, folder });
        const migrating = folder !== cert.folder;
        if (migrating) release = state.acquire('certificate:' + target);
        const occupied = listCertificates().some(c => c.id !== cert.id && directory(c).toLowerCase() === target.toLowerCase());
        if (occupied || (migrating && fs.existsSync(target) && fs.readdirSync(target).length)) {
          throw new Error('The staging folder is already in use. Request a staging certificate in a separate folder.');
        }
      }
      result = adcs ? await require('./enrollment').renew(module.exports, cert, log)
        : await module.exports.issueWithProvider({ ...cert, folder, replaces: replacesId(cert) }, log);
    } catch (err) {
      const error = friendlyError(err);
      const renewRetry = automatic ? renewal.failedRetry(cert.renewRetry, fingerprint) : cert.renewRetry || null;
      record(cert.id, 'Renewal', error, { lastRun: new Date().toISOString(), lastError: error, renewRetry },
        renewRetry?.at ? 'Retry ' + renewRetry.at : '');
      return { cert, ok: false, error, retryAt: renewRetry?.at || null };
    }
    return await finishRenewal(cert, folder, result, log);
  } finally { release?.(); }
}

async function finishRenewal(cert, folder, result, log) {
  if (result.pending) {
    record(cert.id, 'Renewal requested', null, { lastRun: new Date().toISOString(), lastError: null, renewRetry: null }, result.detail || '');
    return { cert, ok: true, pending: true, message: result.message };
  }
  cert = { ...cert, folder, isolated: true };
  record(cert.id, 'Renewal', null, { folder, isolated: true, lastRun: new Date().toISOString(), lastError: null, renewRetry: null, ari: null });
  const errors = [];
  if (cert.pfx) {
    const error = attemptExport(cert);
    if (error) errors.push('PFX export failed: ' + error);
  }
  if (destinations(cert).length) {
    try { await rollout(cert, null, { automatic: true, log }); }
    catch (err) { errors.push('deployment failed: ' + friendlyError(err)); }
  }
  if (errors.length) {
    syncScheduler();
    return { cert, ok: false, error: 'Renewed, but ' + errors.join(' · ') };
  }
  return { cert, ok: true, notAfter: result.notAfter };
}

function renewCertificate(cert, log = () => {}) {
  return locked(cert, current => renew(current, log));
}

function retryDue(task, info) {
  return task?.at && info?.fingerprint && task.fingerprint === info.fingerprint && Date.parse(task.at) <= Date.now();
}

/** Fetches the CA's renewal window for active ACME certificates that renew automatically. */
async function refreshRenewalInfo(cert, info, messages) {
  if (!cert.autoRenew || !info || cert.revoked || !['production', 'staging'].includes(cert.env)) return cert;
  let pem;
  try { pem = fs.readFileSync(path.join(directory(cert), 'cert.pem')); } catch { return cert; }
  const { ari, early } = await renewal.refresh(module.exports, cert, pem, info.fingerprint);
  if (early) messages.push(`${caLabel(cert.ca)} moved the renewal window forward to ${new Date(ari.start).toLocaleString()}.` +
    (ari.explanationURL ? ' Details: ' + ari.explanationURL : ''));
  return { ...cert, ari };
}

/** Whether to renew now: a due retry, the daily lifetime check, or a reached ARI moment. */
function renewalWanted(cert, info, daily) {
  if (!cert.autoRenew) return false;
  if (cert.ca === 'adcs' && cert.adcsPending) return daily;
  const retry = renewal.retryStatus(cert, info?.fingerprint || null);
  if (retry) return retry === 'now';
  if (!info) return daily;
  // After the backoff is used up, failures wait for the daily check.
  const exhausted = cert.renewRetry && cert.renewRetry.fingerprint === info.fingerprint;
  const plan = renewal.renewAt(cert, info);
  return plan.at.getTime() <= Date.now() && (daily || (plan.source === 'ari' && !exhausted));
}

async function scheduled(cert, daily, log, results, messages) {
  if (cert.revoked) return;
  let info = certificateInfo(cert);
  cert = await refreshRenewalInfo(cert, info, messages);
  if (renewalWanted(cert, info, daily)) {
    const result = await renew(cert, log, true);
    // Approval can be pending, or issuance can succeed while delivery fails.
    // Check the leaf that is actually installed, including after migration.
    cert = result.cert;
    info = certificateInfo(cert);
    results.push(result);
    messages.push(result.pending ? result.message : result.ok ? 'Renewed until ' + new Date(result.notAfter).toLocaleDateString() :
      result.error + (result.retryAt ? ' — retrying ' + new Date(result.retryAt).toLocaleString() : ''));
  } else {
    if (cert.pfx && retryDue(cert.exportRetry, info)) messages.push(attemptExport(cert, true) || 'PFX export recovered.');
    const ids = destinations(cert).filter(d => retryDue(d.retry, info)).map(d => d.id);
    if (ids.length && allowed(cert.policy)) {
      try {
        await rollout(cert, ids, { automatic: true, retry: true, log });
        messages.push('Completed ' + ids.length + ' scheduled deliveries.');
      } catch (err) { messages.push(friendlyError(err)); }
    }
    if (daily) {
      const checks = destinations(cert).filter(d => d.endpoint && !d.retry?.at && !ids.includes(d.id)).map(d => d.id);
      if (checks.length) {
        try { await rollout(cert, checks, { verify: true, log }); } catch (err) { messages.push(friendlyError(err)); }
      }
    }
  }
  if (!daily) return;
  const days = info ? Math.ceil((Date.parse(info.notAfter) - Date.now()) / 86400000) : -1;
  const thresholds = cert.reminders || (cert.warnDays ? [cert.warnDays] : []);
  const milestone = thresholds.filter(n => days <= n).sort((a,b) => a-b)[0];
  const marker = [info?.fingerprint, days <= 0 ? 'expired' : milestone].join('/');
  if (milestone && cert.lastReminder !== marker) {
    messages.push(info ? (days <= 0 ? 'Expired ' : 'Expires ') + new Date(info.notAfter).toLocaleDateString() : 'Certificate files are missing.');
    updateCertificate(cert.id, { lastReminder: marker });
  }
  if (cert.monitor) {
    try { await checkRemote(cert); } catch (err) { messages.push('TLS check: ' + friendlyError(err)); }
  }
}

async function renewDue(log = () => {}, timed = false) {
  const results = [];
  const now = new Date();
  const [h, m] = state.settings().time.split(':').map(Number);
  const boundary = new Date(now);
  boundary.setHours(h, m, 0, 0);
  if (boundary > now) boundary.setDate(boundary.getDate() - 1);
  for (const cert of listCertificates()) {
    if (cert.revoked) continue;
    const messages = [];
    try {
      await locked(cert, async current => {
        const daily = !timed || !current.lastScheduled || Date.parse(current.lastScheduled) < boundary.getTime();
        await scheduled(current, daily, log, results, messages);
        if (daily && timed) updateCertificate(current.id, { lastScheduled: new Date().toISOString() });
      });
    } catch (err) {
      if (err.code === 'BUSY') { log('Busy, will check again: ' + cert.domains[0]); continue; }
      messages.push(friendlyError(err));
    }
    for (const message of messages) {
      const advice = /fail|error|denied|refused|timed out|different certificate|does not cover|restored|keystore|HTTP [45]/i.test(message) ? require('./operations').advice(message) : '';
      const text = cert.domains[0] + ' — ' + message + (advice ? '\n' + advice : '');
      log(text);
      try { await delivery.alert(module.exports, text); state.audit('Notification', cert.domains[0], null, message); }
      catch (err) { record(cert.id, 'Notification', friendlyError(err)); log(friendlyError(err)); }
    }
  }
  return results;
}

function notify(message) {
  platform.notify(message);
}

/* ---------------------------------------------------------- schedule */

let schedulerStatus = { installed: false, error: null };

function schedulerWanted() {
  return require('./operations').sites().length > 0 || listCertificates().some(c => !c.revoked && (c.autoRenew || c.monitor || c.warnDays || c.reminders?.length || c.exportRetry?.at || destinations(c).some(d => d.endpoint || d.retry?.at)));
}

function syncScheduler() {
  if (process.env.CERTIFY_NO_SCHEDULER || process.argv.includes('--renew')) return schedulerStatus;
  schedulerStatus = platform.syncSchedulerSync({
    dataDir: DATA_DIR,
    serverScript: path.join(__dirname, 'server.js'),
    time: state.settings().time,
    wanted: schedulerWanted(),
  });
  return schedulerStatus;
}

async function syncSchedulerAsync() {
  if (process.env.CERTIFY_NO_SCHEDULER || process.argv.includes('--renew')) return schedulerStatus;
  schedulerStatus = await platform.syncSchedulerAsync({
    dataDir: DATA_DIR,
    serverScript: path.join(__dirname, 'server.js'),
    time: state.settings().time,
    wanted: schedulerWanted(),
  });
  return schedulerStatus;
}

module.exports = {
  deploymentPolicy, allowed, rehearse, DATA_DIR, schedulerWanted, renewal, renewalWanted, attemptExport, locked, rollout, directory, updateCertificate, record, keychainGet, keychainSet, keychainDelete, isDue, serial, findZone,
  dnsProviders,
  normalizeCa,
  caLabel,
  getAccountKey,
  acmeClientOptions,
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
  renewDue, deliver, preview, destinations, configureDestination, checkRemote, exportPfx,
  notify,
  syncScheduler,
  syncSchedulerAsync,
  getSchedulerStatus: () => schedulerStatus,
};
