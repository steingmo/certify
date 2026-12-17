// SQLite holds OS-backed locks. Closing a connection (including a crash)
// releases its transaction without PID files or stale lock timeouts.
const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const { atomic } = require('./files');
const root = process.env.CERTIFY_DATA_DIR || path.join(__dirname, 'data');
const locks = path.join(root, 'locks');
fs.mkdirSync(locks, { recursive: true, mode: 0o700 });

function acquire(name, wait = 0) {
  const hash = crypto.createHash('sha256').update(name.toLowerCase()).digest('hex');
  const db = new DatabaseSync(path.join(locks, hash + '.sqlite'));
  try {
    db.exec('PRAGMA busy_timeout=' + wait + '; BEGIN IMMEDIATE');
    return () => db.close();
  } catch (err) {
    db.close();
    if (err.errcode !== 5) throw err;
    throw Object.assign(new Error('Another operation is running for this ' + name.split(':')[0] + '. Try again shortly.'), { code: 'BUSY' });
  }
}

async function exclusive(name, work, wait = 0) {
  const until = Date.now() + wait;
  let release;
  while (!release) {
    try { release = acquire(name); }
    catch (err) {
      if (err.code !== 'BUSY' || Date.now() >= until) throw err;
      await new Promise(resolve => setTimeout(resolve, 200));
    }
  }
  try { return await work(); } finally { release(); }
}

let writing = false;
function transaction(work) {
  if (writing) return work();
  const release = acquire('settings', 5000);
  writing = true;
  try { return work(); } finally { writing = false; release(); }
}

function read(file, fallback = []) {
  try { return JSON.parse(fs.readFileSync(path.join(root, file), 'utf8')); }
  catch (err) { if (err.code === 'ENOENT') return fallback; throw err; }
}
function write(file, data) {
  atomic(path.join(root, file), JSON.stringify(data, null, 2) + '\n');
}

// Revocation follows the leaf, even after reissue, removal or settings restore.
// Keep this installation-local record outside the restorable configuration.
const revokedFingerprints = () => new Set(read('revocations.json'));
function rememberRevocation(fingerprint) {
  transaction(() => {
    const known = revokedFingerprints();
    if (!known.has(fingerprint)) write('revocations.json', [...known, fingerprint]);
  });
}
let auditCount = 0;
const ACTIVITY_MAX_LINES = 2000;
const ACTIVITY_TRIM_AT = 2500;

function trimActivity(file) {
  try {
    const raw = fs.readFileSync(file, 'utf8');
    const lines = raw.trim().split('\n');
    if (lines.length > ACTIVITY_TRIM_AT) {
      atomic(file, lines.slice(-ACTIVITY_MAX_LINES).join('\n') + '\n');
    }
  } catch { /* best effort */ }
}

function audit(action, domain = '', error = null, detail = '') {
  const file = path.join(root, 'activity.jsonl');
  const entry = { at: new Date().toISOString(), action, domain, error, detail };
  fs.appendFileSync(file, JSON.stringify(entry) + '\n', { mode: 0o600 });
  if (++auditCount % 50 === 0) trimActivity(file);
}
function activity(limit = 500) {
  const file = path.join(root, 'activity.jsonl');
  if (!fs.existsSync(file)) return [];
  const raw = fs.readFileSync(file, 'utf8').trim();
  if (!raw) return [];
  const lines = raw.split('\n');
  const slice = limit > 0 && lines.length > limit ? lines.slice(-limit) : lines;
  return slice.reverse().flatMap(line => {
    try { return [JSON.parse(line)]; } catch { return []; }
  });
}
const profiles = () => read('servers.json');
const settings = () => read('schedule.json', { time: '03:17', reminders: [30, 14, 7, 1] });
const profileAccount = id => 'server-' + id;
function profile(input, auto) {
  return transaction(() => {
    const rows = profiles();
    const old = rows.find(r => r.id === input.id);
    if (input.id && !old) throw new Error('Server profile not found.');
    const id = old?.id || crypto.randomUUID();
    const linked = auto.listCertificates().some(c => auto.destinations(c).some(d => d.profileId === id));
    if (input.remove) {
      if (!old || linked) throw new Error('Detach this profile from every destination before removing it.');
      write('servers.json', rows.filter(r => r.id !== id));
      if (require('./delivery').usesLogin(old.kind)) auto.keychainDelete(profileAccount(id));
      audit('Removed server', old.name);
      return;
    }
    const { kind, host, user, password } = input;
    const name = String(input.name || '').trim();
    if (!host || !name || rows.some(r => r.id !== id && r.name === name)) throw new Error('Enter a unique profile name and host.');
    if (old && (kind !== old.kind || host !== old.host)) throw new Error('Create a new profile to change the host or type.');
    const del = require('./delivery');
    del.validate({ kind, host, target: ({ ...require('./connectors').samples, ...require('./integrations').samples, iis: 'test.example', rds: 'RDGateway', 'winrm-iis': 'test.example', 'winrm-rds': 'RDGateway', azure: 'example', synology: 'test' })[kind] || '/srv' });
    if (del.usesLogin(kind)) {
      if ((user || kind === 'tomcat') && password) auto.keychainSet(profileAccount(id), { user, password });
      else if (!old || user || password) throw new Error('Enter a username and password.');
    }
    write('servers.json', [...rows.filter(r => r.id !== id), { name, kind, host, id }]);
    audit(old ? 'Updated server' : 'Added server', name, null, host);
  });
}

// A settings file contains trusted paths and executable hooks. Authenticate
// it with an installation-local key before allowing it to control delivery.
const configFiles = ['providers.json', 'certificates.json', 'servers.json', 'schedule.json'];
function snapshot() {
  return Object.fromEntries(configFiles.map(name => [name, name === 'schedule.json' ? settings() : read(name)]));
}
function signature(payload) {
  const keyPath = path.join(root, 'settings.key');
  if (!fs.existsSync(keyPath)) fs.writeFileSync(keyPath, crypto.randomBytes(32), { flag: 'wx', mode: 0o600 });
  return crypto.createHmac('sha256', fs.readFileSync(keyPath)).update(JSON.stringify(payload)).digest('hex');
}
function backup(file) {
  transaction(() => {
    const payload = snapshot();
    atomic(file, JSON.stringify({ payload, signature: signature(payload) }));
    audit('Backed up settings');
  });
}
function restore(file, auto) {
  const { payload, signature: tag } = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!payload || signature(payload) !== tag) throw new Error('Choose an unmodified backup made by this installation.');
  const current = snapshot();
  const certs = [...current['certificates.json'], ...payload['certificates.json']];
  const releases = [];
  try {
    for (const key of new Set(certs.map(c => auto.directory(c).toLowerCase()))) releases.push(acquire('certificate:' + key));
    transaction(() => {
      if (JSON.stringify(current) !== JSON.stringify(snapshot())) throw new Error('Settings changed. Try again.');
      backup(path.join(root, 'before-restore-' + Date.now() + '.json'));
      // Restoring configuration must never replay an old queued delivery.
      for (const c of payload['certificates.json']) {
        delete c.exportRetry;
        const existing = current['certificates.json'].find(row => row.id === c.id);
        if (existing?.revoked) { c.revoked = true; c.autoRenew = false; }
        for (const d of c.destinations || []) { delete d.retry; delete d.verified; delete d.fingerprint; }
      }
      try { for (const name of configFiles) write(name, payload[name]); }
      catch (err) { for (const name of configFiles) write(name, current[name]); throw err; }
      audit('Restored settings');
    });
  } finally { for (const release of releases) release(); }
  auto.syncScheduler();
}
module.exports = { acquire, exclusive, transaction, read, write, revokedFingerprints, rememberRevocation,
  audit, activity, profiles, settings, profileAccount, profile, backup, restore };
