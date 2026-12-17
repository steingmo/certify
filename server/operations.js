const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
const state = require('./state');
const delivery = require('./delivery');
const { atomic } = require('./files');
const sites = () => state.read('websites.json');
const now = () => new Date().toISOString();

function address(value) {
  if (!value || (/^[a-z]+:\/\//i.test(value) && !/^https:\/\//i.test(value))) throw new Error('Enter an HTTPS hostname.');
  const url = new URL(/^https:\/\//i.test(value) ? value : 'https://' + value);
  if (url.username || url.password) throw new Error('Use a hostname without credentials.');
  delivery.endpoint(url.host);
  return url.host;
}

async function checkSite(auto, host, scheduled = false) {
  return state.exclusive('website:' + host, async () => {
    const prior = sites().find(s => s.host === host);
    if (!prior) return;
    const row = { host, checked: now() };
    try {
      const peer = await delivery.monitor(host);
      row.expires = new Date(peer.validUntil).toISOString();
      row.fingerprint = peer.fingerprint;
      const days = Math.ceil((Date.parse(row.expires) - Date.now()) / 86400000);
      if (days <= 14) row.error = 'TLS certificate expires in ' + days + ' days.';
    } catch (err) { row.error = auto.friendlyError(err); }
    const send = scheduled && row.error && row.error !== prior.notified;
    if (row.error) row.notified = prior.notified;
    if (send) {
      try { await delivery.alert(auto, host + ' — ' + row.error); row.notified = row.error; }
      catch (err) { state.audit('Website notification', host, auto.friendlyError(err)); }
    }
    state.transaction(() => state.write('websites.json', sites().map(s => s.host === host ? row : s)));
    state.audit('Website TLS check', host, row.error);
    return row;
  });
}

async function background(auto, log) {
  const results = await auto.renewDue(log, true);
  const time = state.settings().time.split(':').map(Number);
  const boundary = new Date();
  boundary.setHours(...time, 0, 0);
  if (boundary > new Date()) boundary.setDate(boundary.getDate() - 1);
  for (const s of sites()) {
    if (!s.checked || Date.parse(s.checked) < +boundary || (s.error && !s.notified)) {
      await checkSite(auto, s.host, true);
    }
  }
  const previous = state.read('heartbeat.json', {});
  const failed = results.some(r => !r.ok) || sites().some(s => s.error) ||
    auto.listCertificates().some(c => !c.revoked && (c.lastError || c.deploymentError || c.monitorError || c.exportError));
  const at = now();
  state.write('heartbeat.json', { at, success: failed ? previous.success : at, failed });
  return results;
}

function health(auto) {
  const heartbeat = state.read('heartbeat.json', {});
  const installed = auto.getSchedulerStatus().installed;
  const stale = installed && heartbeat.at && Date.now() - Date.parse(heartbeat.at) > 60 * 60000;
  return { sites: sites(), heartbeat, stale: !!stale,
    portable: !!process.env.PORTABLE_EXECUTABLE_FILE,
    needed: auto.schedulerWanted() };
}

function bundle(dir) {
  const read = name => fs.readFileSync(path.join(dir, name + '.pem'), 'utf8');
  const pem = read('fullchain');
  const leaf = new crypto.X509Certificate(pem);
  if (leaf.fingerprint256 !== new crypto.X509Certificate(read('cert')).fingerprint256) throw new Error('Certificate files disagree.');
  const key = fs.existsSync(path.join(dir, 'privkey.pem')) ? read('privkey') : null;
  if (key && !leaf.checkPrivateKey(crypto.createPrivateKey(key))) throw new Error('Private key mismatch.');
  return { pem, key, leaf };
}

function versions(auto, cert) {
  const base = path.join(auto.directory(cert), '.backups');
  if (cert.revoked || !fs.existsSync(base)) return [];
  const revoked = state.revokedFingerprints();
  return fs.readdirSync(base).sort().reverse().flatMap(id => {
    if (!/^[\dT.Za-f-]+$/.test(id)) return [];
    try {
      const dir = path.join(base, id);
      if (!fs.lstatSync(dir).isDirectory()) return [];
      const { leaf, key } = bundle(dir);
      if (!key || revoked.has(leaf.fingerprint256) || !(leaf.subjectAltName || '').split(', ').includes('DNS:' + cert.domains[0]) || Date.parse(leaf.validTo) <= Date.now() ||
          Date.parse(leaf.validFrom) > Date.now() || leaf.fingerprint256 === auto.certificateInfo(cert)?.fingerprint) return [];
      return [{ id, saved: id.slice(0,16).replace('T',' ').replace(/-(\d\d)$/, ':$1') + ' UTC',
        expires: new Date(leaf.validTo).toISOString(), fingerprint: leaf.fingerprint256 }];
    } catch { return []; }
  });
}

function rollback(auto, cert, input) {
  const version = versions(auto, cert).find(v => v.id === input.id);
  if (!version || version.fingerprint !== input.fingerprint || input.before !== auto.certificateInfo(cert)?.fingerprint)
    throw new Error('Files changed. Refresh the previous versions.');
  const { pem, key, leaf } = bundle(path.join(auto.directory(cert), '.backups', version.id));
  if (leaf.fingerprint256 !== version.fingerprint) throw new Error('Backup changed.');
  const names = (leaf.subjectAltName || '').split(', ').filter(n => n.startsWith('DNS:')).map(n => n.slice(4));
  if (!names.includes(cert.domains[0])) throw new Error('The backup lacks the primary DNS name.');
  const domains = [cert.domains[0], ...names.filter(n => n !== cert.domains[0])];
  auto.writeCertFiles(cert.folder, domains, key, pem);
  auto.record(cert.id, 'Restored previous version', null, { domains, lastReminder: null, checkedAt: null,
    monitorError: null, deploymentError: null, exportRetry: null, exportError: null, delivery: undefined,
    destinations: auto.destinations(cert).map(d => ({ ...d, error: null, verified: null, retry: null })) }, version.fingerprint);
  if (cert.pfx) auto.attemptExport(auto.listCertificates().find(c => c.id === cert.id));
}

// Portable archives contain no executable hooks, local paths or account credentials.
// Restore under fresh UUIDs and derive names from the certificate, never archive paths.
const magic = Buffer.from('CERTIFY1');
const limit = 64 * 1024 * 1024;
const derive = (password, salt) => require('node:util').promisify(crypto.scrypt)(password, salt, 32,
  { N: 65536, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });

async function archive(auto, { action, password, file }) {
  if (typeof password !== 'string' || password.length < 12) throw new Error('Use a password of at least 12 characters.');
  if (action === 'backup') {
    const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', await derive(password, salt), iv);
    const entries = [];
    for (const c of auto.listCertificates().filter(c => !c.revoked && c.env !== 'staging')) {
      await auto.locked(c, current => {
        if (current.revoked || current.env === 'staging') return;
        const { pem, key } = bundle(auto.directory(current));
        entries.push({ pem, key, reminders: current.reminders, email: current.email,
          destinations: auto.destinations(current).filter(d => d.kind !== 'script').map(({ kind, host, target }) =>
            ({ kind, host, target })) });
      });
    }
    if (!entries.length) throw new Error('No active production or imported certificates to back up.');
    const data = Buffer.concat([magic, salt, iv, cipher.update(JSON.stringify(entries)), cipher.final(), cipher.getAuthTag()]);
    if (data.length > limit) throw new Error('Archive exceeds 64 MB.');
    fs.writeFileSync(file, data, { flag: 'wx', mode: 0o600 });
    state.audit('Created encrypted archive');
    return { message: 'Backed up ' + entries.length + ' certificates.' };
  }
  if (action !== 'restore' || fs.statSync(file).size > limit) throw new Error('Choose a Certify archive up to 64 MB.');
  const data = fs.readFileSync(file);
  let entries;
  try {
    if (!data.subarray(0,8).equals(magic)) throw new Error();
    const cipher = crypto.createDecipheriv('aes-256-gcm', await derive(password, data.subarray(8,24)), data.subarray(24,36));
    cipher.setAuthTag(data.subarray(-16));
    entries = JSON.parse(Buffer.concat([cipher.update(data.subarray(36,-16)), cipher.final()]));
  } catch { throw new Error('Incorrect password or damaged Certify archive.'); }
  const folders = [];
  let added = 0;
  try {
    const records = entries.map(e => {
      const certs = require('acme-client').crypto.splitPemChain(e.pem).map(s => new crypto.X509Certificate(s));
      const leaf = certs[0];
      const domains = leaf.subjectAltName.split(', ').filter(s => s.startsWith('DNS:')).map(s => s.slice(4));
      if (!domains.length || domains.some(n => !/^(\*\.)?([a-z0-9-]+\.)+[a-z0-9-]+$/i.test(n))) throw new Error('Invalid DNS name in archive.');
      const folder = path.join(auto.DATA_DIR, 'imports', crypto.randomUUID());
      const dir = auto.directory({ folder, domains });
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      folders.push(folder);
      atomic(path.join(dir,'cert.pem'), leaf.toString());
      atomic(path.join(dir,'fullchain.pem'), certs.join('\n'));
      atomic(path.join(dir,'chain.pem'), certs.slice(1).join('\n'));
      if (e.key) {
        const key = crypto.createPrivateKey(e.key);
        if (!leaf.checkPrivateKey(key)) throw new Error('Key mismatch in archive.');
        atomic(path.join(dir,'privkey.pem'), key.export({ type:'pkcs8', format:'pem' }));
      }
      const destinations = e.destinations.map(({ kind, host, target }) => {
        if (![kind,host,target].every(v => typeof v === 'string') || !kind || kind === 'script') throw new Error('Scripts cannot be restored.');
        delivery.validate({ kind, host, target });
        return { kind, host, target, id: crypto.randomUUID() };
      });
      const reminders = (e.reminders || []).filter(n => Number.isInteger(n) && n > 0 && n <= 365);
      return { id: crypto.randomUUID(), domains, folder, env:'imported', autoRenew:false, history:[], destinations,
        email: typeof e.email === 'string' ? e.email : '', reminders, warnDays: reminders[0] || 0 };
    });
    state.transaction(() => {
      state.write('certificates.json', [...auto.listCertificates(), ...records]);
      added = records.length;
    });
  } catch (err) {
    for (const folder of folders) fs.rmSync(folder, { recursive:true, force:true });
    throw err;
  }
  state.audit('Restored encrypted archive');
  auto.syncScheduler();
  return { message: 'Restored ' + added + ' imported copies. Review destinations and reconnect credentials before deploying.' };
}

module.exports = { health, sites, background, archive, versions, rollback, checkSite,
  register(app, auto) {
    app.post('/api/archive', async (req,res) => res.json(await archive(auto, req.body)));
    app.post('/api/websites', async (req,res) => {
      const host = address(String(req.body.host || '').trim());
      state.transaction(() => {
        const rows = sites().filter(s => s.host !== host);
        if (!req.body.remove) rows.push(sites().find(s => s.host === host) || { host });
        state.write('websites.json', rows);
      });
      auto.syncScheduler();
      if (!req.body.remove) await checkSite(auto, host);
      res.json({ ok:true });
    });
  }
};

// Show the previous certificate only when it matches the deployment record.
function comparison(auto, cert, leaf, rows) {
  const describe = require('./files').describe;
  const current = describe(leaf);
  const known = new Map([[current.fingerprint, current]]);
  for (const d of rows) if (d.deployedInfo?.fingerprint && d.deployedInfo.fingerprint === d.fingerprint) known.set(d.fingerprint,d.deployedInfo);
  const missing = new Set(rows.map(d=>d.fingerprint).filter(f=>f && !known.has(f)));
  const base = path.join(auto.directory(cert), '.backups');
  if (missing.size && fs.existsSync(base)) {
    for (const name of fs.readdirSync(base).sort().reverse().slice(0,20)) {
      if (!/^[\dT.Za-f-]+$/.test(name)) continue;
      try {
        const previous = describe(new crypto.X509Certificate(fs.readFileSync(path.join(base,name,'cert.pem'))));
        if (missing.delete(previous.fingerprint)) known.set(previous.fingerprint,previous);
        if (!missing.size) break;
      } catch { /* An incomplete backup isn't evidence of what was deployed. */ }
    }
  }
  return d => {
    const old = known.get(d.fingerprint);
    const fields = [['DNS names','names'],['Expires','validUntil'],['Issuer','issuer'],['Key type','algorithm'],['SHA-256','fingerprint']];
    return fields.map(([label,key])=>({label, before:old?.[key] || (key==='fingerprint' && d.fingerprint) || '', after:current[key], changed:!!old && old[key]!==current[key]}));
  };
}

function advice(error) {
  if (!error) return '';
  for (const [pattern,tip] of [
    [/rollback needs attention/i,'Check the live service and restore the previous files before retrying.'],
    [/previous files restored/i,'Check the service logs and verify the restored certificate before retrying.'],
    [/host key verification/i,'Confirm the SSH host fingerprint with the server administrator and check your known hosts.'],
    [/sudo|password is required/i,'Check the deployment account’s non-interactive permissions for the listed commands.'],
    [/keytool|keystore/i,'Check Java on the SSH path, the keystore alias and the saved password.'],
    [/permission denied/i,'Test the SSH login, then check write access to the target directory.'],
    [/health check|HTTP 5/i,'Open the health path directly and check that it returns HTTP 2xx without a redirect or sign-in.'],
    [/different certificate|does not cover/i,'Check the TLS hostname, load balancer and certificate binding.'],
    [/timed out|refused|unreachable|resolve|ENOTFOUND/i,'Check DNS, VPN connectivity, the service port and server availability.'],
    [/password|credential|login|401|403/i,'Update the saved login and run Test connection.']
  ]) if (pattern.test(error)) return tip;
  return 'Open Deployments, review the target and run a rehearsal before retrying.';
}

function calendar(auto, cert, info, plan) {
  const events = [];
  const add = (at,label) => { if (at && Number.isFinite(+new Date(at))) events.push({at:new Date(at).toISOString(),label}); };
  add(info?.notAfter,'Expires');
  if (!cert.revoked && cert.autoRenew) add(cert.renewRetry?.at || plan?.at,cert.renewRetry?.at?'Retry renewal':'Renew');
  if (!cert.revoked && !cert.policy?.paused) {
    const now = new Date();
    for (const d of auto.destinations(cert)) {
      const task = d.retry;
      if (!task?.at || task.fingerprint !== info?.fingerprint) continue;
      const date = new Date(Math.max(+now,Date.parse(task.at)));
      if (!auto.allowed(cert.policy,date)) {
        const [hour,minute] = cert.policy.start.split(':').map(Number);
        const before = +date;
        date.setHours(hour,minute,0,0);
        if (+date < before) date.setDate(date.getDate()+1);
      }
      add(date,(task.queued?'Deploy':'Retry')+' · '+(d.host || d.kind));
    }
  }
  return events;
}

Object.assign(module.exports,{comparison,advice,calendar});
