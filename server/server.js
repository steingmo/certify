/*
 * Certify — a small local ACME (Let's Encrypt) certificate tool
 *
 * Flow:
 *   1. POST /api/order        -> creates ACME order, returns DNS-01 TXT records to add
 *   2. GET  /api/check-dns    -> checks the TXT records are visible in public DNS
 *   3. POST /api/issue        -> asks Let's Encrypt to validate, finalizes, writes PEM files
 *   4. POST /api/export-pfx   -> builds a password-protected PKCS#12 (.pfx) from the issued cert
 *
 * PEM files are written to <saveFolder>/<domain>/{cert,chain,fullchain,privkey}.pem
 * just like certbot, so they drop straight into Caddy/HAProxy/etc.
 *
 * With a DNS provider configured the same happens unattended
 * (POST /api/auto-issue, see automation.js), and `node server.js --renew`
 * — run daily by a launchd agent — renews certificates that are due.
 */

// Fast path for scheduled launchd renewals: skip loading Express entirely.
if (require.main === module && process.argv.includes('--renew')) {
  const auto = require('./automation');
  const log = (line) => console.log(`${new Date().toISOString()} ${line}`);
  require('./operations').background(auto, log).then((results) => {
    log('Renewals attempted: ' + results.length);
    process.exit(results.some(r => !r.ok) ? 1 : 0);
  });
  return;
}

const path = require('path');
const fs = require('fs');
const dns = require('dns');
const express = require('express');
let _acme;
const getAcme = () => (_acme ||= require('acme-client'));
const auto = require('./automation');
const state = require('./state');
const { getAccountKey, friendlyError, sanitizeFolderName } = auto;

const app = express();
// Only answer requests addressed to loopback: a DNS-rebinding page could
// otherwise reach this API (and the stored DNS credentials) from a browser.
app.use((req, res, next) => (/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(req.headers.host || '') ? next() : res.status(403).end()));
const token = process.env.CERTIFY_SESSION;
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (token && req.headers.authorization !== 'Bearer ' + token) return res.sendStatus(403);
  if (req.headers.origin && req.headers.origin !== 'http://' + req.headers.host) return res.sendStatus(403);
  next();
});
app.use((req, res, next) => {
  if (req.method !== 'GET' && req.path.startsWith('/api/')) {
    res.on('finish', () => {
      try { state.audit(req.method + ' ' + req.path.slice(5), '', res.statusCode >= 400 ? 'HTTP ' + res.statusCode : null); }
      catch (err) { console.error('Activity log write failed:', err.code); }
    });
  }
  next();
});
app.use(express.json());
app.use((err, req, res, next) => res.status(400).json({ error: 'Invalid input.' }));
if (token) app.get('/', (req, res) => res.send('Certify'));
else app.use(express.static(path.join(__dirname, 'public')));

// In-memory store of pending orders (this is a local single-user tool)
const orders = new Map();
let orderSeq = 1;

/* ---------------------------------------------------------------- helpers */

function validateDomain(d) {
  return /^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(d);
}

/* ------------------------------------------------------ 1. create order */

/** Validates the Step 1 form; returns { list, email, env, folder } or throws a user-facing Error. */
function parseRequest({ domains, email, environment, saveFolder, ca, profile } = {}) {
  const list = String(domains || '')
    .split(/\r?\n/)
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
  if (!list.length) throw new Error('Enter at least one domain.');
  const bad = list.find((d) => !validateDomain(d));
  if (bad) throw new Error(`"${bad}" is not a valid domain name.`);
  if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new Error('Enter a valid contact email.');
  const authority = auto.normalizeCa(ca);
  const env = authority === 'zerossl' || environment === 'production' ? 'production' : 'staging';
  const folder = saveFolder && saveFolder.trim() ? path.resolve(saveFolder.trim()) : path.join(process.cwd(), 'certs');
  const dest = env === 'staging' ? path.join(folder, '.staging') : folder;
  const existing = auto.listCertificates().find(c => auto.directory(c) === path.join(dest, sanitizeFolderName(list[0])));
  if (existing && (existing.env !== env || existing.domains[0] !== list[0])) throw new Error('Another certificate uses this folder. Choose a separate folder.');
  return { list, email, env, folder: dest, ca: authority, profile: auto.renewal.profileName(profile) };
}

app.post('/api/order', async (req, res) => {
  let parsed;
  try { parsed = parseRequest(req.body); } catch (err) { return res.status(400).json({ error: err.message }); }
  try {
    const { list, email, env, folder, ca } = parsed;
    const profile = await auto.renewal.checkProfile(env, ca, parsed.profile);

    const acme = getAcme();
    const client = new acme.Client(await auto.acmeClientOptions(env, ca));
    auto.renewal.orderOptions(client, { profile });

    await client.createAccount({
      termsOfServiceAgreed: true,
      contact: [`mailto:${email}`],
    });

    const order = await client.createOrder({
      identifiers: list.map((d) => ({ type: 'dns', value: d })),
    });

    const authorizations = await client.getAuthorizations(order);

    const records = [];
    const pending = [];
    for (const authz of authorizations) {
      const challenge = authz.challenges.find((c) => c.type === 'dns-01');
      if (!challenge) {
        return res.status(400).json({
          error: `No DNS-01 challenge offered for ${authz.identifier.value}.`,
        });
      }
      const value = await client.getChallengeKeyAuthorization(challenge);
      records.push({
        domain: (authz.wildcard ? '*.' : '') + authz.identifier.value,
        type: 'TXT',
        name: `_acme-challenge.${authz.identifier.value}`,
        value,
        status: authz.status,
      });
      pending.push({ authz, challenge });
    }

    const id = String(orderSeq++);
    orders.set(id, { client, order, pending, records, list, env, folder, email, ca, profile });

    res.json({ id, environment: env, ca, saveFolder: folder, records });
  } catch (err) {
    res.status(500).json({ error: friendlyError(err) });
  }
});

/* ------------------------------------------------------ 2. check DNS */

app.get('/api/check-dns', async (req, res) => {
  const entry = orders.get(String(req.query.id));
  if (!entry) return res.status(404).json({ error: 'Order not found. Start over.' });

  const resolver = new dns.promises.Resolver();
  resolver.setServers(['1.1.1.1', '8.8.8.8']);

  const results = await Promise.all(entry.records.map(async (rec) => {
    let found = rec.status === 'valid';
    let seen = [];
    try {
      const txt = await resolver.resolveTxt(rec.name);
      seen = txt.map((chunks) => chunks.join(''));
      found ||= seen.includes(rec.value);
    } catch (e) {
      /* NXDOMAIN / no data -> not found yet */
    }
    return { name: rec.name, value: rec.value, found, seen };
  }));
  res.json({ results, allFound: results.every((r) => r.found) });
});

/* ------------------------------------------------------ 3. verify & issue */

app.post('/api/issue', async (req, res) => {
  const entry = orders.get(String(req.body.id));
  if (!entry) return res.status(404).json({ error: 'Order not found. Start over.' });

  try {
    await state.exclusive('certificate:' + auto.directory({ folder: entry.folder, domains: entry.list }), async () => {
      const { client, order, pending, list, folder } = entry;

      // Tell the CA each pending challenge is ready, then wait for validation
      for (const { authz, challenge } of pending) {
        if (authz.status === 'valid') continue;
        await client.completeChallenge(challenge);
        await client.waitForValidStatus(challenge);
      }

      // RSA 2048 keeps the resulting PFX importable everywhere (incl. older Windows).
      const acme = getAcme();
      const [certKey, csr] = await acme.crypto.createCsr(
        { commonName: list[0], altNames: list },
        await acme.crypto.createPrivateRsaKey(2048)
      );
      const finalized = await client.finalizeOrder(order, csr);
      const issued = auto.writeCertFiles(folder, list, certKey, await client.getCertificate(finalized));
      entry.issued = issued;
      const cert = auto.addCertificate({ domains: list, email: entry.email, env: entry.env, ca: entry.ca || 'letsencrypt', profile: entry.profile || '', folder, isolated: true });
      entry.certificateId = cert.id;
      if (token) orders.delete(String(req.body.id));
      auto.record(cert.id, 'Issued manually');
      res.json({ ...issuedResponse(issued), certificateId: entry.certificateId });
    });
  } catch (err) {
    res.status(500).json({ error: friendlyError(err) });
  }
});

/* ------------------------------------------------------ 4. export PFX */

app.post('/api/export-pfx', async (req, res) => {
  const entry = orders.get(String(req.body.id));
  if (!entry || !entry.issued) {
    return res.status(404).json({ error: 'No issued certificate for this session.' });
  }
  const password = String(req.body.password || '');
  if (!password) return res.status(400).json({ error: 'Enter a password for the PFX file.' });

  try {
    const { certKey, certChainPem, outDir } = entry.issued;
    const buf = auto.buildPfx(certKey, certChainPem, password, entry.list[0]);
    if (req.body.remember && entry.certificateId) auto.rememberPfxPassword(entry.certificateId, password);

    const fileName = `${sanitizeFolderName(entry.list[0])}.pfx`;
    require('./files').atomic(path.join(outDir, fileName), buf);

    res.setHeader('Content-Type', 'application/x-pkcs12');
    res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
    res.send(buf);
  } catch (err) {
    res.status(500).json({ error: friendlyError(err) });
  }
});

/* ------------------------------------------------ download issued PEMs */

app.get('/api/download', (req, res) => {
  const entry = orders.get(String(req.query.id));
  const file = String(req.query.file || '');
  if (!entry || !entry.issued) return res.status(404).send('Not found');
  if (!['cert.pem', 'chain.pem', 'fullchain.pem', 'privkey.pem'].includes(file)) {
    return res.status(400).send('Bad file');
  }
  res.download(path.join(entry.issued.outDir, file), file);
});


const issuedResponse = ({ outDir, files, notAfter, notBefore, domains }) => ({ outDir, files, notAfter, notBefore, domains });

/* ------------------------------------------ background jobs (polled) */

// Provider issuance takes minutes (DNS propagation), longer than a web view
// request should stay open, so it runs as a job the UI polls.
const jobs = new Map();
function startJob(work) {
  const id = String(orderSeq++);
  const job = { status: 'running', log: [], result: null, error: null, listeners: new Set() };
  const notifyListeners = () => {
    const payload = JSON.stringify({ status: job.status, log: job.log, result: job.result, error: job.error });
    for (const res of job.listeners) {
      try { res.write(`data: ${payload}\n\n`); if (job.status !== 'running') res.end(); } catch {}
    }
    if (job.status !== 'running') job.listeners.clear();
  };
  jobs.set(id, job);
  work((line) => { job.log.push(line); notifyListeners(); })
    .then((result) => { Object.assign(job, { status: 'done', result }); notifyListeners(); })
    .catch((err) => { Object.assign(job, { status: 'error', error: friendlyError(err) }); notifyListeners(); })
    .finally(() => setTimeout(() => jobs.delete(id), 3600000).unref());
  return id;
}

app.get('/api/jobs/:id', (req, res) => {
  const job = jobs.get(req.params.id);
  job ? res.json({ status: job.status, log: job.log, result: job.result, error: job.error }) : res.status(404).json({ error: 'Job not found.' });
});

app.get('/api/jobs/:id/stream', (req, res) => {
  const job = jobs.get(req.params.id);
  if (!job) return res.status(404).json({ error: 'Job not found.' });
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();
  const payload = JSON.stringify({ status: job.status, log: job.log, result: job.result, error: job.error });
  res.write(`data: ${payload}\n\n`);
  if (job.status !== 'running') return res.end();
  job.listeners.add(res);
  req.on('close', () => job.listeners.delete(res));
});

/* ------------------------------------------------- DNS provider accounts */

app.get('/api/providers', (req, res) => {
  res.json({
    types: Object.entries(auto.dnsProviders).map(([type, p]) => ({ type, label: p.label, hint: p.hint, fields: p.fields })),
    providers: auto.listProviders(), // config only — secrets stay in the Keychain
  });
});

app.post('/api/providers', (req, res) => {
  try { res.json(auto.addProvider(req.body || {})); } catch (err) { res.status(400).json({ error: err.message }); }
});

app.delete('/api/providers/:id', (req, res) => {
  try { auto.removeProvider(req.params.id); res.json({ ok: true }); } catch (err) { res.status(400).json({ error: err.message }); }
});

/* ------------------------------------------ issue through a DNS provider */

app.post('/api/auto-issue', (req, res) => {
  let parsed;
  try { parsed = parseRequest(req.body); } catch (err) { return res.status(400).json({ error: err.message }); }
  const { list, email, env, folder, ca, profile } = parsed;
  const providerId = String(req.body.providerId || '');
  if (!auto.listProviders().some((p) => p.id === providerId)) return res.status(400).json({ error: 'Choose a DNS provider.' });

  const jobId = startJob(log => state.exclusive('certificate:' + auto.directory({ folder, domains: list }), async () => {
    const issued = await auto.issueWithProvider({ domains: list, email, env, folder, providerId, ca, profile }, log);
    const cert = auto.addCertificate({ domains: list, email, env, ca, profile, folder, isolated: true, providerId, autoRenew: !!req.body.autoRenew, lastRun: new Date().toISOString(), lastError: null });
    auto.record(cert.id, 'Issued');
    if (cert.autoRenew) log('Automatic renewal is on.');
    // Register like a manual order so Step 3 downloads / PFX export work unchanged.
    const id = String(orderSeq++);
    if (!token) orders.set(id, { list, env, folder, email, issued, certificateId: cert.id });
    return { id, certificateId: cert.id, autoRenew: cert.autoRenew, ...issuedResponse(issued) };
  }));
  res.json({ jobId });
});

/* ------------------------------------------------ managed certificates */

function serializeCertificates(providers = auto.listProviders()) {
  const byId = new Map(providers.map((p) => [p.id, p.name]));
  return auto.listCertificates().map((c) => {
    const info = auto.certificateInfo(c);
    return {
      ...c,
      destinations: auto.destinations(c).map(d=>({...d, advice:require('./operations').advice(d.error)})),
      outDir: auto.directory(c),
      ...(() => { const plan = auto.renewal.renewAt(c, info); return { calendar: require("./operations").calendar(auto,c,info,plan), renewAt: plan?.at || null, renewSource: plan?.source || null }; })(),
      renewalWindow: c.ari?.start && info && c.ari.fingerprint === info.fingerprint ? { start: c.ari.start, end: c.ari.end, explanationURL: c.ari.explanationURL || '' } : null,
      adcsLogin: c.ca === 'adcs' ? !!(c.adcs && c.autoRenew) : undefined,
      guidance: c.revoked ? 'Remove the revoked entry after replacing it.' :
        !info ? 'Check the certificate folder or restore a backup.' :
        c.exportError ? 'Export the PFX again with a new password.' :
        c.deploymentError ? 'Check the destination login and verify its live TLS certificate.' :
        c.monitorError ? 'Check the TLS address and the certificate served there.' :
        c.lastError ? 'Check the DNS provider and try a staging test.' :
        auto.destinations(c).some(d => d.lastRun && d.fingerprint !== info.fingerprint) ? 'Review servers still using an older certificate.' :
        c.ca === 'adcs' && c.adcsPending ? 'Approve the pending renewal request on the CA.' :
        c.ca === 'adcs' && c.autoRenew ? 'Check the automatic renewal date below.' :
        c.env === 'imported' ? 'Use Replace to import a renewed certificate.' :
        c.autoRenew ? 'Check the automatic renewal date below.' : 'Renew or request a new certificate before expiry.',
      due: auto.isDue(info, c),
      provider: byId.get(c.providerId) || (c.providerId ? 'Missing provider' : 'Manual'),
      ...info,
    };
  });
}

app.get('/api/certificates', (req, res) => {
  res.json({
    scheduler: auto.getSchedulerStatus(),
    certificates: serializeCertificates(),
  });
});

app.get('/api/acme-profiles', async (req, res) => {
  const ca = auto.normalizeCa(req.query.ca);
  const env = ca === 'zerossl' || req.query.env === 'production' ? 'production' : 'staging';
  try { res.json({ profiles: await auto.renewal.profiles(env, ca) }); }
  catch (err) { res.json({ profiles: [], error: friendlyError(err) }); }
});

app.post('/api/certificates/:id/renew', (req, res) => {
  const cert = auto.listCertificates().find((c) => c.id === req.params.id);
  if (!cert) return res.status(404).json({ error: 'Certificate not found.' });
  res.json({
    jobId: startJob(async (log) => {
      const r = await auto.renewCertificate(cert, log);
      if (!r.ok) throw new Error(r.error);
      return r;
    }),
  });
});

app.delete('/api/certificates/:id', async (req, res) => {
  const cert = auto.listCertificates().find(c => c.id === req.params.id);
  if (cert) await auto.locked(cert, () => auto.removeCertificate(cert.id));
  res.json({ ok: true });
});

/* --------------------------------------------------------------- start */

if (token) require('./native')(app, auto, startJob, serializeCertificates);
app.use((err, req, res, next) => res.status(400).json({ error: friendlyError(err) }));

if (require.main !== module) {
  module.exports = { app, parseRequest };
} else {
  const PORT = process.env.PORT || 8443;
  app.listen(PORT, '127.0.0.1', () => {
    console.log(`CERTIFY_READY http://127.0.0.1:${PORT}`);
    setImmediate(() => auto.syncSchedulerAsync());
  });
  // If the app is killed (not quit), it can't stop us: exit once reparented.
  const parent = process.ppid;
  setInterval(() => process.ppid !== parent && process.exit(0), 5000).unref();
}
