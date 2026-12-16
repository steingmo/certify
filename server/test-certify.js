const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'certify-test-'));
process.env.CERTIFY_DATA_DIR = root;
process.env.CERTIFY_NO_SCHEDULER = '1';
process.env.CERTIFY_SESSION = crypto.randomUUID();
const auto = require('./automation');
const { utility } = require('./files');
const delivery = require('./delivery');
const { app, parseRequest } = require('./server');
const domains = ['example.org', '*.example.org'];
const file = path.join(root, 'test.crt');
const keyFile = path.join(root, 'test.key');
const config = path.join(root, 'test.cnf');
fs.writeFileSync(config, '[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nsubjectAltName=DNS:example.org,DNS:*.example.org\n');
execFileSync('/usr/bin/openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-x509', '-config', config, '-subj', '/CN=example.org', '-days', '90', '-keyout', keyFile, '-out', file], { stdio: 'ignore' });
const key = fs.readFileSync(keyFile);
const pem = fs.readFileSync(file, 'utf8');
const cert = { domains, folder: root, env: 'production' };
const dir = auto.directory(cert);
after(() => fs.rmSync(root, { recursive: true, force: true }));

test('staging and production use separate paths and reject malformed domains', () => {
  const input = { domains: domains.join('\n'), saveFolder: root, email: 'admin@example.org' };
  assert.equal(parseRequest(input).folder, path.join(root, '.staging'));
  assert.equal(parseRequest({ ...input, environment: 'production' }).folder, root);
  assert.throws(() => parseRequest({ ...input, domains: '../bad' }));
});

test('backups, file permissions, PFX rotation and key match', () => {
  auto.writeCertFiles(root, domains, key, pem);
  const pfx = auto.exportPfx(cert, 'test', false);
  auto.writeCertFiles(root, domains, key, pem);
  assert(!fs.existsSync(pfx));
  const backups = path.join(dir, '.backups');
  assert(fs.existsSync(path.join(backups, fs.readdirSync(backups)[0], 'example.org.pfx')));
  assert.equal(fs.statSync(path.join(dir, 'privkey.pem')).mode & 0o777, 0o600);
  const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  assert.throws(() => auto.writeCertFiles(root, domains, other, pem), /do not match/);
  assert.equal(fs.readFileSync(path.join(dir, 'privkey.pem'), 'utf8'), key.toString());
});

test('inspect, export, reimport, verify and generate a CSR', async () => {
  const inspect = options => utility({ action: 'inspect', ...options }, auto);
  const original = await inspect({ file, keyFile });
  assert.equal(original.keyMatch, 'Matches');
  assert.match(original.trust, /Could not verify/);
  for (const action of ['pfx', 'der', 'cer', 'pem']) {
    const output = path.join(root, 'out.' + action);
    await utility({ file, keyFile, action, output, exportPassword: 'test', includeKey: true }, auto);
    const info = await inspect({ file: output, password: 'test' });
    assert.equal(info.fingerprint, original.fingerprint);
    if (['pfx', 'pem'].includes(action)) assert.equal(info.keyMatch, 'Matches');
  }
  await assert.rejects(inspect({ file: path.join(root, 'out.pfx'), password: 'wrong' }));
  await utility({ file: path.join(root, 'out.pfx'), password: 'test', action: 'import' }, auto);
  const imported = auto.listCertificates()[0];
  assert.equal(imported.autoRenew, false);
  assert.equal(auto.isDue(auto.certificateInfo(imported)), false);
  const output = path.join(root, 'out.csr');
  await utility({ action: 'csr', domains: domains.join(','), output }, auto);
  execFileSync('/usr/bin/openssl', ['req', '-in', output, '-verify', '-noout'], { stdio: 'ignore' });
  assert.equal((await inspect({ file, keyFile: output + '.key' })).keyMatch, 'Mismatch');
});

test('missing PFX password queues export without blocking renewal', async t => {
  const c = auto.addCertificate({ ...cert, providerId: 'test', pfx: true });
  t.mock.method(auto, 'keychainGet', () => null);
  t.mock.method(auto, 'issueWithProvider', async () => ({ notAfter: new Date() }));
  const result = await auto.renewCertificate(c);
  assert.match(result.error, /PFX password/);
  assert.match(auto.listCertificates().find(v => v.id === c.id).history[0].error, /Keychain/);
});

test('deployment validates destinations, avoids staging and passes Windows secrets over stdin', async () => {
  const calls = [];
  const run = async (...args) => calls.push(args);
  const deploy = (kind, target, env = 'production') => delivery.deploy({ ...cert, env, delivery: { kind, host: 'example.org', target } }, auto, run);
  await assert.rejects(deploy('nginx', '/tmp', 'staging'));
  await assert.rejects(deploy('nginx', '/tmp;bad'));
  await deploy('nginx', '/etc/certs');
  assert.equal(calls.length, 2);
  assert.match(calls[0][2], /chmod 600/);
  assert.match(calls[1][1].at(-1), /nginx -t/);
  await deploy('iis', 'www.example.org');
  const [, args, data] = calls.at(-1);
  const parsed = JSON.parse(data);
  assert(parsed.pfx && parsed.password && !args.join(' ').includes(parsed.password));
  await deploy('rds', 'RDGateway');
  await deploy('script', '/usr/bin/true');
  assert.deepEqual(calls.at(-1)[1], [dir, 'example.org']);
  await delivery.deploy({ ...cert, delivery: { kind: 'azure', host: 'myvault', target: 'example' } }, auto, run);
  assert(!fs.existsSync(calls.at(-1)[1].at(-1)));
});

test('DNS mutations retain unrelated values and clean up exact records', async t => {
  const calls = [];
  t.mock.method(global, 'fetch', async (url, opts) => {
    calls.push({ url, ...opts });
    const result = url.includes('godaddy') ? [{ data: 'other', ttl: 600 }, { data: 'mine', ttl: 600 }] : { domain_record: { id: 42 } };
    return { ok: true, text: async () => JSON.stringify(result) };
  });
  for (const name of ['godaddy', 'digitalocean', 'hetzner']) {
    const provider = auto.dnsProviders[name];
    const args = [{ token: 'token' }, '_acme-challenge.example.org', 'mine', 'example.org'];
    const handle = await provider.present(...args);
    await provider.cleanup(...args, handle);
    if (name === 'godaddy') assert.deepEqual(JSON.parse(calls.at(-1).body), [{ data: 'other', ttl: 600 }]);
    if (name === 'digitalocean') assert.match(calls.at(-1).url, /records\/42$/);
    if (name === 'hetzner') assert.match(calls.at(-1).url, /remove_records$/);
  }
});

test('only authenticated desktop requests can inspect files or change settings', async t => {
  const server = app.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise(resolve => server.once('listening', resolve));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  const headers = { Authorization: 'Bearer ' + process.env.CERTIFY_SESSION, 'Content-Type': 'application/json' };
  assert.equal((await fetch(base + 'certificates')).status, 403);
  assert.equal((await fetch(base + 'providers', { headers: { ...headers, Origin: 'https://other.example' } })).status, 403);
  const rows = await (await fetch(base + 'certificates', { headers })).json();
  assert.equal(rows.certificates.length, 2);
  const id = rows.certificates[0].id;
  const post = (route, body) => fetch(base + route, { method: 'POST', headers, body: JSON.stringify(body) });
  assert.equal((await post('tools', { action: 'inspect', file })).status, 200);
  assert.equal((await post('manage/' + id + '/save', { warnDays: -1 })).status, 400);
  assert.equal((await post('manage/' + id + '/save', { warnDays: 14, monitor: 'example.org', kind: '', autoRenew: false })).status, 200);
  assert.equal(auto.listCertificates()[0].warnDays, 14);
});

test('a legacy staging renewal migrates without touching production files', async t => {
  const staging = auto.addCertificate({ ...cert, env: 'staging', autoRenew: true, providerId: 'fake' });
  const before = fs.statSync(path.join(dir, 'cert.pem')).ino;
  t.mock.method(auto, 'issueWithProvider', async entry => {
    assert.equal(entry.folder, path.join(root, '.staging'));
    return auto.writeCertFiles(entry.folder, entry.domains, key, pem);
  });
  assert.equal((await auto.renewCertificate(staging)).ok, true);
  assert.equal(fs.statSync(path.join(dir, 'cert.pem')).ino, before);
  const updated = auto.listCertificates().find(c => c.id === staging.id);
  assert(updated.isolated);
  assert.equal(auto.directory(updated), path.join(root, '.staging', 'example.org'));
  assert.equal((await auto.renewCertificate(updated)).ok, true);
});

test('failed deployment can be retried without repeating issuance', async t => {
  let issued = 0;
  t.mock.method(auto, 'issueWithProvider', async () => {
    issued++;
    return { notAfter: new Date() };
  });
  const attempt = t.mock.method(delivery, 'deploy', async () => { throw new Error('offline'); });
  const managed = auto.addCertificate({ ...cert, autoRenew: true, providerId: 'fake', delivery: { kind: 'script' } });
  const result = await auto.renewCertificate(managed);
  assert.equal(result.ok, false);
  const current = () => auto.listCertificates().find(c => c.id === managed.id);
  assert.equal(current().lastError, null);
  assert.equal(current().deploymentError, 'offline');
  attempt.mock.mockImplementation(async () => {});
  await auto.deliver(managed);
  assert.equal(current().deploymentError, null);
  assert.equal(issued, 1);
});

test('scheduled expiry alerts and TLS mismatch produce distinct notifications', async t => {
  const notices = [];
  const monitored = auto.addCertificate({ ...cert, warnDays: 95, monitor: 'example.org' });
  t.mock.method(delivery, 'alert', async (_, msg) => notices.push(msg));
  t.mock.method(delivery, 'monitor', async (address, fingerprint) => {
    assert.equal(address, 'example.org');
    assert.equal(fingerprint, new crypto.X509Certificate(pem).fingerprint256);
    throw new Error('Mismatch');
  });
  const results = await auto.renewDue();
  assert.deepEqual(results, []);
  assert(notices.some(v => v.includes('Expires')));
  assert(notices.some(v => v.includes('Mismatch')));
  assert.equal(auto.listCertificates().find(c => c.id === monitored.id).monitorError, 'Mismatch');
});

test('SMTP and webhooks deliver independently even if one webhook fails', async t => {
  const calls = [];
  const settings = { slack: 'https://slack.example', teams: 'https://teams.example', webhook: 'https://hook.example',
    smtp: 'smtp.example:465', user: 'a@example.org', password: 'fake', to: 'b@example.org' };
  t.mock.method(global, 'fetch', async (url, options) => {
    calls.push(url);
    assert.equal(JSON.parse(options.body).text, 'renewal');
    return { ok: url !== settings.teams, status: 403 };
  });
  t.mock.method(require('nodemailer'), 'createTransport', options => {
    assert.equal(options.secure, true);
    return { sendMail: async msg => calls.push(msg.to) };
  });
  await assert.rejects(delivery.alert({ notify: () => {}, keychainGet: () => settings }, 'renewal'), /teams HTTP 403/);
  assert.deepEqual(calls, [settings.slack, settings.teams, settings.webhook, settings.to]);
});

test('DSM replaces only the exact named certificate and logs out', async t => {
  const calls = [];
  t.mock.method(global, 'fetch', async (url, { body }) => {
    const action = body.get('method') || new URL(url).searchParams.get('method');
    calls.push(action);
    if (action === 'import') {
      assert.equal(body.get('id'), 'correct');
      assert.equal(await body.get('key').text(), key.toString());
    }
    return { json: async () => ({ success: true, data: { sid: 'test', certificates: [{ desc: 'target', id: 'correct' }] } }) };
  });
  await delivery.deploy({ ...cert, delivery: { kind: 'synology', host: 'nas.example.org:5001', target: 'target' } },
    { ...auto, keychainGet: () => ({ user: 'fake', password: 'fake' }) });
  assert.deepEqual(calls, ['login', 'list', 'import', 'logout']);
});

test('manual issuance, staging test and revocation use separate ACME actions', async t => {
  const acme = require('acme-client');
  const calls = [];
  class FakeACME {
    constructor({ directoryUrl }) { assert.equal(directoryUrl, acme.directory.letsencrypt.staging); }
    async createAccount() {}
    async createOrder() { return {}; }
    async getAuthorizations() { return [{ identifier: { value: 'example.org' }, challenges: [{ type: 'dns-01' }], status: 'pending' }]; }
    async getChallengeKeyAuthorization() { return 'fake-token'; }
    async completeChallenge() { calls.push('validated'); }
    async waitForValidStatus() {}
    async finalizeOrder() { return {}; }
    async getCertificate() { return pem; }
    async revokeCertificate(content) { assert.equal(new crypto.X509Certificate(content).subject, 'CN=example.org'); calls.push('revoked'); }
  }
  const client = acme.Client;
  acme.Client = FakeACME;
  t.after(() => { acme.Client = client; });
  t.mock.method(acme.crypto, 'createCsr', async () => [key, 'fake-csr']);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise(resolve => server.once('listening', resolve));
  const request = async (route, body) => {
    const response = await fetch('http://127.0.0.1:' + server.address().port + '/api/' + route, {
      headers: { Authorization: 'Bearer ' + process.env.CERTIFY_SESSION, 'Content-Type': 'application/json' },
      method: body ? 'POST' : 'GET', body: JSON.stringify(body),
    });
    const result = await response.json();
    assert.equal(response.status, 200, result.error);
    return result;
  };
  const order = await request('order', { domains: 'example.org', email: 'a@example.org', saveFolder: path.join(root, 'manual') });
  assert.equal(order.records[0].name, '_acme-challenge.example.org');
  const issued = await request('issue', { id: order.id });
  const id = issued.certificateId;
  const current = () => auto.listCertificates().find(c => c.id === id);
  assert.equal(current().autoRenew, false);
  auto.updateCertificate(id, { providerId: 'test' });
  let temp;
  t.mock.method(auto, 'issueWithProvider', async options => {
    assert.equal(options.env, 'staging');
    temp = options.folder;
    assert.notEqual(temp, current().folder);
    calls.push('tested');
  });
  const job = await request('manage/' + id + '/dry', {});
  assert.equal((await request('jobs/' + job.jobId)).status, 'done');
  assert(!fs.existsSync(temp));
  await request('manage/' + id + '/revoke', {});
  assert(current().revoked);
  assert.deepEqual(calls, ['validated', 'tested', 'revoked']);
});

test('legacy destination survives adding a second server, partial delivery and individual retry', async t => {
  const saved = auto.addCertificate({ ...cert, providerId: 'example', autoRenew: true,
    delivery: { kind: 'sftp', host: 'admin@one.example', target: '/srv/certs' } });
  const current = () => auto.listCertificates().find(c => c.id === saved.id);
  const rows = () => auto.destinations(current());
  const second = { kind: 'nginx', host: 'two.example', target: '/srv/tls' };
  auto.configureDestination(saved, second);
  assert.equal(rows().length, 2);
  assert.equal(rows()[0].host, 'admin@one.example');
  assert.throws(() => auto.configureDestination(current(), second), /already exists/);
  const calls = [];
  t.mock.method(delivery, 'deploy', async c => {
    calls.push(c.delivery.host);
    if (calls.length === 1) throw new Error('Unavailable');
  });
  await assert.rejects(auto.deliver(current()), /Unavailable/);
  assert.deepEqual(calls, ['admin@one.example', 'two.example']);
  assert.equal(rows()[0].error, 'Unavailable');
  assert.equal(rows()[1].error, null);
  assert(rows()[1].lastRun);
  await auto.deliver(current(), rows()[0].id);
  assert.equal(calls.length, 3);
  assert.equal(current().deploymentError, null);
  auto.configureDestination(current(), { ...second, destinationId: rows()[1].id, host: 'new.example' });
  assert.equal(rows()[1].host, 'new.example');
  assert(!rows()[1].lastRun);
  auto.configureDestination(current(), { destinationId: 'legacy' }, true);
  assert.equal(rows().length, 1);
  await assert.rejects(auto.deliver(current(), 'legacy'), /saved destination/);
  assert.throws(() => auto.configureDestination({ ...current(), env: 'staging' }, second), /active/);
  assert.throws(() => auto.configureDestination({ ...current(), revoked: true }, second), /active/);
});

test('DSM credentials stay separate and are never copied into destination JSON', t => {
  const saved = auto.addCertificate({ ...cert, delivery: { kind: 'synology', host: 'nas.example', target: 'Original' } });
  const logins = new Map([['dsm-' + saved.id, { user: 'old', password: 'old password' }]]);
  t.mock.method(auto, 'keychainSet', (k, v) => logins.set(k, v));
  t.mock.method(auto, 'keychainGet', k => logins.get(k));
  t.mock.method(auto, 'keychainDelete', k => logins.delete(k));
  const current = () => auto.listCertificates().find(c => c.id === saved.id);
  auto.configureDestination(saved, { kind: 'synology', host: 'second.example', target: 'Other', user: 'test', password: 'new password' });
  const id = current().destinations[1].id;
  assert.equal(logins.get(delivery.account(saved.id, id)).password, 'new password');
  assert.equal(logins.get(delivery.account(saved.id, 'legacy')).password, 'old password');
  assert(!JSON.stringify(current()).includes('new password'));
  assert.throws(() => auto.configureDestination(current(), { destinationId: id, kind: 'synology', host: 'changed.example', target: 'Other' }), /username/);
  auto.configureDestination(current(), { destinationId: id }, true);
  assert.equal(logins.size, 1);
});

const state = require('./state');

test('another process cannot renew while locked and its exit releases locks', () => {
  const run = () => execFileSync(process.execPath, ['-e', "require('./state').acquire('certificate:example')"], { cwd: __dirname, stdio: 'pipe' });
  const release = state.acquire('certificate:example');
  try { assert.throws(run, /Another operation/); } finally { release(); }
  run();
  state.acquire('certificate:example')();
});

test('replacement requires approval for removed names and keeps bindings and history', () => {
  const { replaceImported } = require('./files');
  const folder = path.join(root, 'rotate');
  auto.writeCertFiles(folder, domains, key, pem);
  const current = auto.addCertificate({ ...cert, folder, env: 'imported', monitor: 'example.org', warnDays: 21,
    destinations: [{ id: 'keep', kind: 'sftp', host: 'example.org', target: '/srv' }], history: [{ action: 'first' }] });
  const cfg = path.join(root, 'rotate.cnf');
  fs.writeFileSync(cfg, fs.readFileSync(config, 'utf8').replace(',DNS:*.example.org', ''));
  const next = execFileSync('/usr/bin/openssl', ['req', '-key', keyFile, '-new', '-x509', '-config', cfg, '-subj', '/CN=example.org', '-days', '180']);
  const input = { file: path.join(root, 'new.pfx'), password: 'password' };
  fs.writeFileSync(input.file, auto.buildPfx(key, next.toString(), input.password, 'rotation'));
  const preview = replaceImported(auto, current, input);
  assert.deepEqual(preview.removed, ['*.example.org']);
  Object.assign(input, { apply: true, before: preview.current.fingerprint, after: preview.replacement.fingerprint });
  assert.throws(() => replaceImported(auto, current, input), /removed DNS/);
  assert.throws(() => replaceImported(auto, current, { ...input, before: 'changed' }), /Files changed/);
  replaceImported(auto, current, { ...input, acceptRemoved: true });
  const saved = auto.listCertificates().find(c => c.id === current.id);
  assert.equal(saved.monitor, 'example.org');
  assert.equal(saved.warnDays, 21);
  assert.equal(saved.history[1].action, 'first');
  assert.equal(saved.destinations[0].id, 'keep');
  assert.equal(auto.certificateInfo(saved).fingerprint, input.after);
});

test('scheduled recovery retries only failed work without issuing again', async t => {
  const saved = auto.listCertificates();
  t.after(() => state.write('certificates.json', saved));
  state.write('certificates.json', []);
  const c = auto.addCertificate({ ...cert, providerId: 'provider', pfx: true, destinations:
    ['first','second'].map(id => ({ id, kind: 'sftp', host: id, target: '/srv', endpoint: id + '.example.org' })) });
  let online = false;
  const issued = t.mock.method(auto, 'issueWithProvider', async () => ({ notAfter: new Date() }));
  t.mock.method(auto, 'keychainGet', () => online ? 'secret' : null);
  t.mock.method(delivery, 'alert', async () => {});
  t.mock.method(delivery, 'monitor', async () => {});
  const calls = [];
  t.mock.method(delivery, 'deploy', async row => {
    calls.push(row.delivery.id);
    if (!online && row.delivery.id === 'second') throw new Error('offline');
  });
  assert.equal((await auto.renewCertificate(c)).ok, false);
  const [failed] = auto.listCertificates();
  assert(failed.exportRetry.at && failed.destinations[1].retry.at);
  assert.equal(failed.destinations[0].verified, auto.certificateInfo(c).fingerprint);
  await auto.renewDue();
  assert.deepEqual(calls, ['first','second']);
  online = true;
  failed.exportRetry.at = failed.destinations[1].retry.at = new Date(0).toISOString();
  auto.updateCertificate(c.id, { exportRetry: failed.exportRetry, destinations: failed.destinations });
  await auto.renewDue();
  const [done] = auto.listCertificates();
  assert.equal(done.exportError, null);
  assert.equal(done.destinations[1].retry, null);
  assert.deepEqual(calls, ['first','second','second']);
  assert.equal(issued.mock.callCount(), 1);
});

test('server profile links, read-only preflight and authenticated settings restore', async () => {
  state.profile({ name: 'Server', kind: 'sftp', host: 'backup.example.org' }, auto);
  const [profile] = state.profiles();
  const c = auto.addCertificate({ ...cert, folder: path.join(root, 'linked') });
  const dest = { profileId: profile.id, kind: profile.kind, host: profile.host, target: '/srv' };
  auto.configureDestination(c, dest);
  assert.throws(() => state.profile({ id: profile.id, remove: true }, auto), /Detach/);
  await delivery.preflight(c, dest, auto, async (bin, args, input) => assert.equal(input, 'cd /srv\npwd\n'));
  const out = path.join(root, 'settings.json');
  state.backup(out);
  const original = fs.readFileSync(out, 'utf8');
  fs.writeFileSync(out, original.replace('backup.example.org', 'untrusted.example.org'));
  assert.throws(() => state.restore(out, auto), /unmodified/);
  fs.writeFileSync(out, original);
  state.write('schedule.json', { time: '11:11' });
  state.restore(out, auto);
  assert.equal(state.settings().time, '03:17');
});

test('nginx test and Apache reload failures roll back the entire file set', () => {
  for (const kind of ['nginx', 'apache']) {
    const folder = path.join(root, kind);
    fs.mkdirSync(folder);
    const files = ['cert.pem', 'chain.pem', 'fullchain.pem', 'privkey.pem'];
    for (const name of files) {
      fs.writeFileSync(path.join(folder, name), 'old');
      fs.writeFileSync(path.join(folder, name + '.new'), 'new');
    }
    fs.writeFileSync(path.join(folder, 'sudo'), '#!/bin/sh\n[ "$2" != "' + (kind === 'nginx' ? 'nginx' : 'systemctl') + '" ] || grep -q old cert.pem\n', { mode: 0o700 });
    assert.throws(() => execFileSync('/bin/sh', ['-c', delivery.activate(kind, '.', '.new')],
      { cwd: folder, env: { PATH: folder + ':/usr/bin:/bin' }, stdio: 'pipe' }), /Previous files restored/);
    for (const name of files) assert.equal(fs.readFileSync(path.join(folder, name), 'utf8'), 'old');
  }
});

test('desktop batch API verifies each live endpoint and does not resend keys', async t => {
  const folder = path.join(root, 'batch');
  auto.writeCertFiles(folder, domains, key, pem);
  const destinations = ['one', 'two'].map(id => ({ id, host: id, kind: 'sftp', target: '/srv', endpoint: id + '.example.org' }));
  const current = auto.addCertificate({ ...cert, folder, destinations });
  const deploy = t.mock.method(delivery, 'deploy', async () => {});
  const check = t.mock.method(delivery, 'monitor', async host => {
    if (host.startsWith('two')) throw new Error('Certificate mismatch');
  });
  const server = app.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise(resolve => server.once('listening', resolve));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  const headers = { Authorization: 'Bearer ' + process.env.CERTIFY_SESSION, 'Content-Type': 'application/json' };
  const get = async route => (await fetch(base + route, { headers })).json();
  const post = async (route, data) => (await fetch(base + route, { headers, method: 'POST', body: JSON.stringify(data) })).json();
  const { jobId } = await post('manage/' + current.id + '/batch', { ids: ['one', 'two'], verify: true });
  assert(jobId);
  let job;
  for (let i = 0; i < 100; i++) {
    job = await get('jobs/' + jobId);
    if (job.status !== 'running') break;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(job.status, 'error');
  assert.match(job.error, /mismatch/);
  const row = (await get('certificates')).certificates.find(c => c.id === current.id);
  assert.equal(row.destinations[0].verified, row.fingerprint);
  assert.match(row.destinations[1].error, /mismatch/);
  assert.equal(deploy.mock.callCount(), 0);
  assert.equal(check.mock.callCount(), 2);
  assert((await get('activity')).events.some(e => e.error === 'Certificate mismatch'));
  await post('settings', { action: 'schedule', time: '09:41', reminders: '7, 30, 7' });
  assert.deepEqual((await get('control')).schedule, { time: '09:41', reminders: [30, 7] });
});

test('bootstrap endpoint, SSE job stream, parallel rollout and activity limit', async t => {
  const folder = path.join(root, 'perf');
  auto.writeCertFiles(folder, domains, key, pem);
  const destinations = ['a', 'b', 'c', 'd'].map(id => ({ id, host: id + '.example.org', kind: 'sftp', target: '/srv' }));
  const current = auto.addCertificate({ ...cert, folder, destinations });
  let inFlight = 0;
  let maxConcurrent = 0;
  t.mock.method(delivery, 'deploy', async () => {
    inFlight++;
    maxConcurrent = Math.max(maxConcurrent, inFlight);
    await new Promise(resolve => setTimeout(resolve, 60));
    inFlight--;
  });
  const server = app.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise(resolve => server.once('listening', resolve));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  const headers = { Authorization: 'Bearer ' + process.env.CERTIFY_SESSION, 'Content-Type': 'application/json' };
  const bootstrap = await (await fetch(base + 'bootstrap', { headers })).json();
  assert(Array.isArray(bootstrap.certificates) && Array.isArray(bootstrap.types) && bootstrap.schedule);
  assert(bootstrap.certificates.some(c => c.id === current.id));

  const { jobId } = await (await fetch(base + 'manage/' + current.id + '/batch', {
    headers, method: 'POST', body: JSON.stringify({ ids: ['a', 'b', 'c', 'd'] }),
  })).json();
  const streamText = await (await fetch(base + 'jobs/' + jobId + '/stream', { headers })).text();
  const frames = streamText.trim().split('\n\n').map(f => JSON.parse(f.replace(/^data:\s*/, '')));
  assert.equal(frames.at(-1).status, 'done');
  assert(maxConcurrent >= 2, 'expected concurrent deployments, got ' + maxConcurrent);

  const limited = await (await fetch(base + 'activity?limit=2', { headers })).json();
  assert.equal(limited.events.length, 2);
});

test('WinRM HTTPS client supports NTLMv2, Basic auth, stdin PFX delivery and server profiles', async t => {
  const https = require('node:https');
  const winrm = require('./winrm');
  assert.equal(winrm.md4(Buffer.from('')).toString('hex'), '31d6cfe0d16ae931b73c59d7e0c089c0');
  assert.equal(winrm.md4(Buffer.from('abc')).toString('hex'), 'a448017aaf21d8525fc10ae87aa6729d');

  let receivedStdin = '';
  let deletedShell = false;
  let authed = false;
  const type2 = Buffer.alloc(32);
  Buffer.from('NTLMSSP\0', 'ascii').copy(type2, 0);
  type2.writeUInt32LE(2, 8);
  Buffer.from('0123456789abcdef', 'hex').copy(type2, 24);

  const server = https.createServer({ key, cert: pem }, (req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const auth = req.headers.authorization || '';
      if (!authed) {
        if (!auth) {
          res.writeHead(401, { 'WWW-Authenticate': 'NTLM' });
          return res.end();
        }
        if (auth.startsWith('NTLM ')) {
          const raw = Buffer.from(auth.slice(5), 'base64');
          const msgType = raw.readUInt32LE(8);
          if (msgType === 1) {
            res.writeHead(401, { 'WWW-Authenticate': 'NTLM ' + type2.toString('base64') });
            return res.end();
          }
          if (msgType === 3) authed = true;
        }
      }
      res.writeHead(200, { 'Content-Type': 'application/soap+xml;charset=UTF-8' });
      if (body.includes('/transfer/Create')) {
        return res.end('<s:Envelope><s:Body><rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>');
      }
      if (body.includes('/shell/Command')) {
        return res.end('<s:Envelope><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>');
      }
      if (body.includes('/shell/Send')) {
        const m = body.match(/<rsp:Stream[^>]*>([^<]+)<\/rsp:Stream>/);
        if (m) receivedStdin += Buffer.from(m[1], 'base64').toString('utf8');
        return res.end('<s:Envelope><s:Body><rsp:SendResponse/></s:Body></s:Envelope>');
      }
      if (body.includes('/shell/Receive')) {
        return res.end('<s:Envelope><s:Body><rsp:ReceiveResponse><rsp:CommandState State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>');
      }
      if (body.includes('/transfer/Delete')) {
        deletedShell = true;
        return res.end('<s:Envelope><s:Body/></s:Envelope>');
      }
      res.end('<s:Envelope><s:Body/></s:Envelope>');
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const host = '127.0.0.1:' + server.address().port;
  const payload = JSON.stringify({ kind: 'iis', target: 'www.example.org', password: 'secret', pfx: 'UEZY' });
  const res = await winrm.runPowerShell(host, { user: 'CORP\\admin', password: 'pw' }, 'Write-Output ok', payload, { agentOptions: { rejectUnauthorized: false } });
  assert.equal(res.exitCode, 0);
  assert.equal(receivedStdin, payload);
  assert.equal(deletedShell, true);

  // Validation, profile credentials and Keychain separation
  delivery.validate({ kind: 'winrm-iis', host: 'win.example.org:5986', target: 'www.example.org' });
  delivery.validate({ kind: 'winrm-rds', host: 'win.example.org', target: 'RDGateway' });
  assert.throws(() => delivery.validate({ kind: 'winrm-rds', host: 'win.example.org', target: 'BadRole' }));
  state.profile({ name: 'WinRM IIS', kind: 'winrm-iis', host: 'win.example.org:5986', user: 'Administrator', password: 'pw' }, auto);
  const savedProfile = state.profiles().find(p => p.name === 'WinRM IIS');
  assert(savedProfile && !JSON.stringify(savedProfile).includes('pw'));
  const psMock = t.mock.method(winrm, 'runPowerShell', async () => ({ stdout: '', stderr: '', exitCode: 0 }));
  const msg = await delivery.preflight(cert, { kind: 'winrm-iis', host: 'win.example.org:5986', target: 'www.example.org', profileId: savedProfile.id }, auto);
  assert.match(msg, /WinRM HTTPS/);
  assert.equal(psMock.mock.callCount(), 1);
  await delivery.deploy({ ...cert, delivery: { kind: 'winrm-iis', host: 'win.example.org:5986', target: 'www.example.org', profileId: savedProfile.id } }, auto);
  assert.equal(psMock.mock.callCount(), 2);
  const deployStdin = JSON.parse(psMock.mock.calls[1].arguments[3]);
  assert.equal(deployStdin.kind, 'iis');
  assert.equal(deployStdin.target, 'www.example.org');
  assert(deployStdin.pfx && deployStdin.password);
});

test('ZeroSSL CA uses production directory, separate account key and Keychain EAB credentials', async t => {
  const { parseRequest } = require('./server');
  const parsed = parseRequest({ domains: 'zero.example.org', email: 'ops@example.org', environment: 'staging', ca: 'zerossl' });
  assert.equal(parsed.ca, 'zerossl');
  assert.equal(parsed.env, 'production');

  await assert.rejects(() => auto.acmeClientOptions('production', 'zerossl'), /EAB KID/);
  await assert.rejects(() => auto.acmeClientOptions('staging', 'zerossl'), /production/);

  const server = app.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await new Promise(resolve => server.once('listening', resolve));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  const headers = { Authorization: 'Bearer ' + process.env.CERTIFY_SESSION, 'Content-Type': 'application/json' };
  const post = async (route, data) => (await fetch(base + route, { headers, method: 'POST', body: JSON.stringify(data) })).json();
  const get = async route => (await fetch(base + route, { headers })).json();

  await post('settings', { action: 'zerossl', kid: 'kid-123', hmacKey: 'hmac-secret-456' });
  const boot = await get('bootstrap');
  assert.equal(boot.zerosslConfigured, true);
  assert(!JSON.stringify(boot).includes('hmac-secret-456'));

  const opts = await auto.acmeClientOptions('production', 'zerossl');
  assert.equal(opts.directoryUrl, 'https://acme.zerossl.com/v2/DV90');
  assert.deepEqual(opts.externalAccountBinding, { kid: 'kid-123', hmacKey: 'hmac-secret-456' });
  assert(fs.existsSync(path.join(auto.DATA_DIR, 'account-zerossl.pem')));

  await post('settings', { action: 'zerossl', clear: true });
  assert.equal((await get('bootstrap')).zerosslConfigured, false);
});

test('Windows PFX decoder reads encrypted bundles without an OpenSSL executable', () => {
  const { decodePfx } = require('./files');
  const encrypted = auto.buildPfx(key, pem, 'private', 'test');
  const decoded = decodePfx(encrypted, 'private');
  const leaf = new crypto.X509Certificate(decoded.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)[0]);
  assert.equal(leaf.fingerprint256, new crypto.X509Certificate(pem).fingerprint256);
  assert(leaf.checkPrivateKey(crypto.createPrivateKey(decoded)));
  assert.throws(() => decodePfx(encrypted, 'wrong'), /password/);
});

test('archive round-trip, wrong password and tampering, no external hooks', async () => {
  const ops = require('./operations');
  const state = require('./state');
  const saved = auto.listCertificates();
  const tmp = fs.mkdtempSync(path.join(root,'vault-'));
  const source = { ...cert, folder: tmp, id: crypto.randomUUID(), reminders: [10],
    destinations: [{ kind:'script',target:'/bin/false' }, { kind:'sftp', host:'server', target:'/srv' }] };
  auto.writeCertFiles(tmp,domains,key,pem);
  state.write('certificates.json',[source]);
  try {
    const input = {file:path.join(tmp,'backup.certify'),password:'test-only-password'};
    await ops.archive(auto,{...input,action:'backup'});
    const data = fs.readFileSync(input.file);
    assert(!data.includes('PRIVATE KEY'));
    await assert.rejects(ops.archive(auto,{...input,action:'restore',password:'wrong-password'}),/Incorrect/);
    await ops.archive(auto,{...input,action:'restore'});
    const restored = auto.listCertificates()[1];
    assert.equal(restored.env,'imported');
    assert.equal(restored.autoRenew,false);
    assert.equal(restored.destinations.length,1);
    assert.equal(restored.destinations[0].kind,'sftp');
    assert.notEqual(restored.folder,source.folder);
    assert.equal(auto.certificateInfo(restored).fingerprint,auto.certificateInfo(source).fingerprint);
    assert(new crypto.X509Certificate(pem).checkPrivateKey(crypto.createPrivateKey(fs.readFileSync(path.join(auto.directory(restored),'privkey.pem')))));
    data[45] ^= 1;
    fs.writeFileSync(input.file,data);
    await assert.rejects(ops.archive(auto,{...input,action:'restore'}),/damaged/);
    assert.equal(auto.listCertificates().length,2);
  } finally { state.write('certificates.json',saved); }
});

test('rollback binds approval to both fingerprints and clears old retries', async () => {
  const ops = require('./operations');
  const folder = fs.mkdtempSync(path.join(root,'rollback-'));
  auto.writeCertFiles(folder,domains,key,pem);
  const c = auto.addCertificate({folder,domains,env:'imported',destinations:[{retry:{count:1}}]});
  const first = auto.certificateInfo(c).fingerprint;
  const next = execFileSync('/usr/bin/openssl',['req','-key',keyFile,'-new','-x509','-config',config,'-subj','/CN=example.org','-days','180']);
  auto.writeCertFiles(folder,domains,key,next.toString());
  const v = ops.versions(auto,c)[0];
  assert.equal(v.fingerprint,first);
  assert.throws(()=>ops.rollback(auto,c,{...v,before:first}),/changed/);
  ops.rollback(auto,c,{...v,before:auto.certificateInfo(c).fingerprint});
  assert.equal(auto.certificateInfo(c).fingerprint,first);
  assert.equal(auto.listCertificates().find(x=>x.id===c.id).destinations[0].retry,null);
});

test('discovery lists only unique selectable bindings, wrong endpoint rejected before deployment',async t=>{
  const winrm = require('./winrm');
  const rows = ['www.example.org','other.example.org','other.example.org',''].map(target=>({target,label:target}));
  t.mock.method(winrm,'runPowerShell',async (host,login,script)=>{
    assert.match(script,/Get-Website/);
    return {stdout:Buffer.from(JSON.stringify(rows)).toString('base64')};
  });
  const targets = await delivery.discover(cert,{kind:'winrm-iis',host:'test.example.org',user:'user',password:'test'},auto);
  assert.deepEqual(targets.map(d=>d.available),[true,false,false,false]);
  const leaf = new crypto.X509Certificate(pem);
  delivery.validateBundle(leaf,pem,{kind:'iis',target:'www.example.org'});
  assert.throws(()=>delivery.validateBundle(leaf,pem,{kind:'iis',target:'foo.www.example.org'}),/does not cover/);
  assert.throws(()=>delivery.validateBundle(leaf,pem+'\n'+pem,{kind:'sftp'}),/chain/);
});

test('independent website checks persist results, deduplicate alerts and track a healthy run',async t=>{
  const ops = require('./operations');
  const state = require('./state');
  const host = 'web.example.org';
  state.write('websites.json',[{host}]);
  assert(auto.schedulerWanted());
  const monitor = t.mock.method(delivery,'monitor',async()=>{throw new Error('TLS issue')});
  const alert = t.mock.method(delivery,'alert',async()=>{});
  await ops.checkSite(auto,host,true);
  await ops.checkSite(auto,host,true);
  assert.equal(alert.mock.callCount(),1);
  monitor.mock.mockImplementation(async()=>({validUntil:new Date(Date.now()+30*86400000),fingerprint:'current'}));
  await ops.checkSite(auto,host,true);
  await ops.background({...auto,renewDue:async()=>[],listCertificates:()=>[]},()=>{});
  assert(ops.health(auto).heartbeat.success);
  assert(!ops.sites()[0].error);
  state.write('websites.json',[]);
});

test('AD CS pending approval retrieves a certificate for the original local CSR',async t=>{
  const enrollment=require('./enrollment'),winrm=require('./winrm'),forge=require('node-forge');
  let csr;
  t.mock.method(winrm,'runPowerShell',async(host,login,script,stdin)=>{
    const data=JSON.parse(Buffer.from(stdin,'base64').toString());
    assert(!JSON.stringify(data).includes('PRIVATE KEY'));
    if (!data.requestId) {
      csr=forge.pki.certificationRequestFromAsn1(forge.asn1.fromDer(Buffer.from(data.csr,'base64').toString('binary')));
      assert(csr.verify());
      return {stdout:JSON.stringify({requestId:31,status:5})};
    }
    assert.equal(data.requestId,31);
    const leaf=forge.pki.createCertificate();
    leaf.publicKey=csr.publicKey;
    leaf.serialNumber='0a';
    leaf.validity.notBefore=new Date(Date.now()-1000);
    leaf.validity.notAfter=new Date(Date.now()+86400000);
    leaf.setSubject(csr.subject.attributes);
    leaf.setIssuer([{name:'commonName',value:'Example CA'}]);
    leaf.setExtensions([{name:'subjectAltName',altNames:[{type:2,value:'office.example.org'}]}]);
    leaf.sign(forge.pki.privateKeyFromPem(key.toString()),forge.md.sha256.create());
    const bundle=forge.pkcs7.createSignedData();
    bundle.addCertificate(leaf);
    const encode=asn=>forge.util.encode64(forge.asn1.toDer(asn).getBytes());
    return {stdout:JSON.stringify({requestId:31,status:3,leaf:encode(forge.pki.certificateToAsn1(leaf)),chain:encode(bundle.toAsn1())})};
  });
  const input={host:'ca.example.org',ca:'Example CA',user:'test',password:'temporary-test',template:'WebServer',domains:'office.example.org'};
  await enrollment.enroll(auto,input);
  const pending=enrollment.pending()[0];
  assert(!JSON.stringify(pending).includes(input.password));
  await enrollment.enroll(auto,{id:pending.id,user:input.user,password:input.password});
  assert.equal(enrollment.pending().length,0);
  const added=auto.listCertificates().find(c=>c.ca==='adcs');
  assert.equal(added.domains[0],input.domains);
  assert(auto.certificateInfo(added).fingerprint);
});

test('device connectors restrict targets, keep credentials off command lines and validate acknowledgements',async t=>{
  const connectors=require('./connectors');
  const login={password:'not-a-real-token'};
  const files={key:key.toString(),cert:pem,full:pem};
  const zone='a'.repeat(32),id='b'.repeat(32);
  const sent=[];
  t.mock.method(global,'fetch',async(url,opts)=>{
    sent.push({url,opts});
    assert.equal(opts.redirect,'error');
    assert(!url.includes(login.password));
    const data=url.endsWith('limit=0')?[{id:2,type:'server',refid:'office'}]:{refid:'office'};
    return {ok:true,json:async()=>({success:true,status:'success',data,result:{id}})};
  });
  await connectors.send({kind:'cloudflare',host:zone,target:id},login,files);
  assert.equal(sent[0].opts.method,'PATCH');
  assert.equal(JSON.parse(sent[0].opts.body).certificate,pem);
  await connectors.send({kind:'fortigate',host:'gw.example.org',target:'office'},login,files);
  assert.equal(sent[1].opts.method,'POST');
  await connectors.send({kind:'pfsense',host:'pf.example.org',target:'office'},login,files);
  assert.equal(JSON.parse(sent[3].opts.body).id,2);
  await assert.rejects(connectors.send({kind:'fortigate',host:'gw.example.org/path',target:'office'},login,files));
  const ssh=async(host,cmd,data)=>{
    assert(!cmd.includes(login.password));
    assert.match(cmd,/systemctl restart unifi/);
    assert.equal(Buffer.from(data.split('\n')[0],'base64').toString(),login.password);
    execFileSync('/bin/sh',['-n'],{input:cmd});
  };
  await connectors.send({kind:'unifi',host:'user@linux',target:'/var/lib/unifi/keystore'},login,files,ssh,auto);
});

test('team dashboard isolates desktop routes, limits roles, supports revocation and audits fleet actions',async t=>{
  const team=require('./team'),https=require('node:https'),state=require('./state');
  const folder=fs.mkdtempSync(path.join(root,'share-'));
  auto.writeCertFiles(folder,domains,key,pem);
  const c=auto.addCertificate({folder,domains,env:'production',destinations:[{id:'one',kind:'nginx',host:'user@linux',target:'/srv/site',endpoint:'www.example.org'}]});
  const row=team.inventory(auto).find(r=>r.certificate===c.id);
  const viewer=team.member({name:'Reader',role:'Viewer'}).token;
  const op=team.member({name:'Tester',role:'Operator'}).token;
  assert(!JSON.stringify(team.summary(auto)).includes(viewer));
  assert(!JSON.stringify(state.read('members.json')).includes(viewer));
  assert.throws(()=>team.member({name:'Owner',role:'Admin'}));
  t.mock.method(delivery,'monitor',async()=>({}));
  t.mock.method(delivery,'deploy',async()=>{});
  const port=30000+crypto.randomInt(18000);
  await team.share(auto,{address:'127.0.0.1',port,hostname:'example.org',id:c.id});
  t.after(()=>team.share(auto,{stop:true}));
  const get=(route,token,method='GET')=>new Promise((resolve,reject)=>{
    const req=https.request({host:'127.0.0.1',port,servername:'example.org',ca:pem,method,path:route,
      headers:{Host:'example.org:'+port,Authorization:'Bearer '+token}},res=>{
      let body='';res.on('data',d=>body+=d);res.on('end',()=>resolve({status:res.statusCode,body}));
    });
    req.on('error',reject);req.end();
  });
  assert.equal((await get('/inventory','')).status,401);
  assert.equal((await get('/api/bootstrap',op)).status,404);
  const list=await get('/inventory',viewer);
  assert.equal(list.status,200);
  assert(!list.body.includes(folder) && !list.body.includes('user@linux'));
  assert.equal((await get('/verify/'+row.id,viewer,'POST')).status,403);
  assert.equal((await get('/verify/'+row.id,op,'POST')).status,200);
  team.member({remove:true,id:team.summary(auto).members.find(m=>m.name==='Tester').id});
  assert.equal((await get('/inventory',op)).status,401);
  await team.batch(auto,[row.id],'deploy',()=>{});
  assert.equal(delivery.deploy.mock.callCount(),1);
  assert.equal(team.events(auto)[0].result,'Verified live');
  const dest=path.join(folder,'events.jsonl');
  team.events(auto,dest);
  assert(fs.readFileSync(dest,'utf8').includes('Tester'));
  auto.updateCertificate(c.id,{destinations:[{...c.destinations[0],host:'other'}]});
  await assert.rejects(team.batch(auto,[row.id],'deploy',()=>{}),/Refresh/);
  assert.equal(delivery.deploy.mock.callCount(),1);
  auto.updateCertificate(c.id,{revoked:true});
  assert.equal((await get('/inventory',viewer)).status,503);
});

const integrations = require('./integrations');
const specs = require('./destinations.json');
const login42 = {user:'manager', password:'test-secret-42'};
const files42 = {cert:pem,key:key.toString(),full:pem+'\n'+pem};
function target42(kind) {
  const spec=specs[kind];
  const host=kind==='appgateway'?'00000000-0000-0000-0000-000000000001/group/gateway':spec.hint;
  return {kind,host,target:spec.example};
}

test('4.2 destinations validate profile examples and reject unsafe or mismatched targets',()=>{
  for (const [kind,spec] of Object.entries(specs)) {
    const dest=target42(kind);
    delivery.validate(dest);
    assert.equal(delivery.usesLogin(kind),!!spec.secret,kind);
    assert.throws(()=>delivery.validate({...dest,target:'../other;invalid'}));
    assert.throws(()=>delivery.validate({...dest,host:'-wrong host'}));
  }
  for (const kind of ['vcenter','plesk','cpanel']) {
    assert.throws(()=>delivery.validateBundle(new crypto.X509Certificate(pem),pem,target42(kind)),/does not cover/);
  }
});

test('WinRM delivers the PFX only after preflight for Exchange and RD Gateway', async t=>{
  const run=t.mock.method(require('./winrm'),'runPowerShell',async()=>({}));
  for (const kind of ['exchange','rdgateway']) {
    const dest=target42(kind);
    await delivery.preflight(cert,{...dest,...login42},auto);
    const check=run.mock.calls.at(-1).arguments;
    assert(!JSON.parse(check[3]).pfx);
    await integrations.send(dest,login42,files42,null,auto);
    const [, ,script,input]=run.mock.calls.at(-1).arguments;
    const data=JSON.parse(input);
    assert(data.pfx && data.password);
    assert(!script.includes(data.password));
    assert.match(script,kind==='exchange'?/Enable-ExchangeCertificate/:/Set-RDCertificate -Role RDGateway/);
    assert.equal(data.services,dest.target);
  }
});

test('vCenter, cPanel and REST use HTTPS and never forward secrets across redirects',async t=>{
  const calls=[];
  t.mock.method(global,'fetch',async(url,options)=>{
    const {method,headers,body,redirect}=options;
    calls.push({url,method,body});
    assert.equal(redirect,'error');
    assert(url.startsWith('https://'));
    assert(!url.includes(login42.password));
    if (url.endsWith('/api/session')) return method==='POST'?Response.json('session',{status:201}):new Response(null,{status:204});
    if (url.includes('/api/vcenter/')) {
      assert.equal(headers['vmware-api-session-id'],'session');
      return method==='PUT'?new Response(null,{status:204}):Response.json({});
    }
    if (url.includes('/execute/SSL/')) return Response.json({result:{status:1}});
    return Response.json({success:true});
  });
  for (const kind of ['vcenter','cpanel','rest']) {
    const dest=target42(kind);
    const start=calls.length;
    await integrations.send(dest,login42,null);
    assert(!calls.slice(start).some(c=>c.body));
    await integrations.send(dest,login42,files42);
    const changes=calls.slice(start).filter(c=>c.body);
    assert.equal(changes.length,1);
    const update=changes[0];
    if (kind==='cpanel') {
      assert.equal(update.body.get('domain'),dest.target);
      assert.equal(update.body.get('key').trim(),key.toString().trim());
      assert(update.body.get('cabundle'));
    } else {
      const data=JSON.parse(update.body);
      assert.equal((data.key || data.privateKey).trim(),key.toString().trim());
    }
  }
  global.fetch.mock.mockImplementation(async()=>new Response(login42.password,{status:200}));
  await assert.rejects(integrations.send(target42('rest'),login42,files42),e=>e.message.includes('invalid JSON') && !e.message.includes(login42.password));
  global.fetch.mock.mockImplementation(async()=>new Response(login42.password,{status:403}));
  await assert.rejects(integrations.send(target42('rest'),login42,files42),e=>e.message.includes('403') && !e.message.includes(login42.password));
});

test('cloud and Kubernetes updates scope the command and always remove temporary secrets',async()=>{
  for (const kind of ['acm','kubernetes','appgateway']) {
    const dest=target42(kind);
    let writes=0, temp;
    const execute=async(bin,args,input,capture)=>{
      assert(!args.join(' ').includes('PRIVATE KEY'));
      if (capture) return {aws:'IMPORTED',kubectl:'kubernetes.io/tls',az:JSON.stringify({name:dest.target,vault:null})}[bin];
      writes++;
      const get=name=>args[args.indexOf(name)+1];
      if (kind==='acm') {
        assert.equal(get('--region'),'us-east-1');
        temp=get('--private-key').slice('fileb://'.length);
        assert.equal(fs.readFileSync(temp,'utf8').trim(),key.toString().trim());
      } else if (kind==='kubernetes') {
        assert.equal(get('--context'),dest.host);
        temp=get('--patch-file');
        const patch=JSON.parse(fs.readFileSync(temp,'utf8'));
        assert.equal(patch[0].op,'test');
        assert.equal(patch[2].path,'/data/tls.key');
      } else {
        temp=get('--cert-file');
        assert(fs.statSync(temp).size>0);
        assert(get('--cert-password').startsWith('@'));
        assert(!args.includes(fs.readFileSync(get('--cert-password').slice(1),'utf8')));
      }
      throw new Error('simulated update failure');
    };
    await integrations.send(dest,null,null,null,auto,execute);
    assert.equal(writes,0);
    await assert.rejects(integrations.send(dest,null,files42,null,auto,execute),/simulated/);
    assert.equal(writes,1);
    assert(!fs.existsSync(path.dirname(temp)));
  }
  await assert.rejects(integrations.send(target42('appgateway'),null,files42,null,auto,async()=>JSON.stringify({name:'public-listener',vault:'secret'})),/Key Vault/);
});

test('SSH destinations use fixed commands and stdin, with no key material during connection tests',async()=>{
  for (const kind of ['proxmox','docker','traefik','qnap','plesk','haproxy']) {
    const dest=target42(kind);
    for (const f of [null,files42]) {
      await integrations.send(dest,null,f,async(host,script,input)=>{
        assert.equal(host,dest.host);
        assert(!script.includes('PRIVATE KEY'));
        execFileSync('/bin/sh',['-n'],{input:script});
        if (f) assert.equal(Buffer.from(input.trim().split('\n')[3],'base64').toString().trim(),key.toString().trim());
        else assert.equal(input,undefined);
      });
    }
  }
});

test('Docker rolls back both PEM files on restart failure, Traefik protects unrelated configuration',async()=>{
  const folder=fs.mkdtempSync('/tmp/ct-deployment-');
  try {
    const docker=path.join(folder,'docker');
    const config=path.join(folder,'site.yml');
    const full=path.join(folder,'fullchain.pem'),priv=path.join(folder,'privkey.pem');
    fs.writeFileSync(full,'previous chain');fs.writeFileSync(priv,'previous key',{mode:0o600});
    fs.writeFileSync(docker,'#!/bin/sh\nif [ "$1" = inspect ]; then echo "$MOUNT"; exit 0; fi\ntest "$FAIL" = no\n',{mode:0o700});
    let fail='yes';
    const local=async(host,script,input)=>execFileSync('/bin/sh',['-c',script],{input,stdio:'pipe',env:{PATH:folder+':/usr/bin:/bin',MOUNT:folder,FAIL:fail}});
    const dest={kind:'docker',host:'host',target:'web:'+folder};
    await assert.rejects(integrations.send(dest,null,files42,local));
    assert.equal(fs.readFileSync(full,'utf8'),'previous chain');
    assert.equal(fs.readFileSync(priv,'utf8'),'previous key');
    fail='no';
    await integrations.send(dest,null,files42,local);
    assert.equal(fs.readFileSync(priv,'utf8').trim(),key.toString().trim());
    const traefik={kind:'traefik',host:'host',target:config};
    fs.writeFileSync(config,'existing config');
    await assert.rejects(integrations.send(traefik,null,files42,local));
    assert.equal(fs.readFileSync(config,'utf8'),'existing config');
    fs.unlinkSync(config);
    await integrations.send(traefik,null,files42,local);
    const yaml=fs.readFileSync(config,'utf8');
    const keyPath=yaml.match(/keyFile: "([^"]+)"/)[1];
    assert.equal(fs.readFileSync(keyPath,'utf8').trim(),key.toString().trim());
  } finally {fs.rmSync(folder,{recursive:true,force:true});}
});
