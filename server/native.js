// These routes can read local files or configure executable hooks. Register
// only in a desktop session authenticated by the per-launch random secret.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
let _acme;
const getAcme = () => (_acme ||= require('acme-client'));
const state = require('./state');
function parseDays(text) {
  if (!text?.trim()) return [];
  const values = text.split(',').map(v => Number(v.trim()));
  if (values.some(n => !Number.isInteger(n) || n < 1 || n > 365)) throw new Error('Use comma-separated days from 1 to 365.');
  return [...new Set(values)].sort((a,b) => b-a);
}
const files = require('./files');
const delivery = require('./delivery');

module.exports = function native(app, auto, startJob, serializeCertificates) {
  const ops = require('./operations');
  ops.register(app, auto);
  const team = require('./team');
  team.register(app,auto,startJob);
  const providerTypes = Object.entries(auto.dnsProviders).map(([type, p]) => ({ type, label: p.label, hint: p.hint, fields: p.fields }));
  app.get('/api/bootstrap', (req, res) => {
    const providers = auto.listProviders();
    res.json({
      integrations: require('./destinations.json'),
      team: team.summary(auto),
      health: ops.health(auto),
      profiles: state.profiles(),
      schedule: state.settings(),
      zerosslConfigured: !!auto.keychainGet('ca-zerossl'),
      providers,
      types: providerTypes,
      scheduler: auto.getSchedulerStatus(),
      certificates: serializeCertificates ? serializeCertificates(providers) : [],
    });
  });
  app.get('/api/control', (req, res) => res.json({ profiles: state.profiles(), schedule: state.settings(), zerosslConfigured: !!auto.keychainGet('ca-zerossl') }));
  app.get('/api/activity', (req, res) => {
    const limit = Number(req.query.limit);
    res.json({ events: state.activity(Number.isInteger(limit) && limit > 0 ? limit : 500) });
  });
  app.post('/api/profiles', (req, res) => {
    state.profile(req.body, auto);
    res.json({ ok: true });
  });
  app.post('/api/settings', (req, res) => {
    const { action, file, time } = req.body;
    if (action === 'backup') state.backup(file);
    else if (action === 'restore') state.restore(file, auto);
    else if (action === 'schedule') {
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) throw new Error('Enter a valid local time.');
      state.transaction(() => state.write('schedule.json', { time, reminders: parseDays(req.body.reminders) }));
      auto.syncScheduler();
      state.audit('Changed daily check time', '', null, time);
    } else if (action === 'zerossl') {
      if (req.body.clear) {
        auto.keychainDelete('ca-zerossl');
        state.audit('Cleared ZeroSSL EAB credentials');
      } else {
        const kid = String(req.body.kid || '').trim();
        const hmacKey = String(req.body.hmacKey || '').trim();
        if (!kid || !hmacKey) throw new Error('Enter both ZeroSSL EAB KID and HMAC Key.');
        auto.keychainSet('ca-zerossl', { kid, hmacKey });
        state.audit('Saved ZeroSSL EAB credentials');
      }
    } else throw new Error('Unknown settings operation.');
    res.json({ ok: true });
  });
  app.post('/api/manage/:id/batch', (req, res) => {
    const cert = auto.listCertificates().find(c => c.id === req.params.id);
    const { ids, verify } = req.body;
    if (!cert || !Array.isArray(ids) || !ids.length || new Set(ids).size !== ids.length) throw new Error('Choose destinations.');
    res.json({ jobId: startJob(log => auto.locked(cert, async current => {
      if (req.body.rehearse === true) await auto.rehearse(current, log);
      else await auto.rollout(current, ids, { verify: verify === true, log });
      return { ok: true };
    })) });
  });
  app.post('/api/tools', async (req, res) => {
    res.json(req.body.action === 'tls' ? await delivery.monitor(req.body.host) : await files.utility(req.body, auto));
  });

  app.post('/api/notifications', async (req, res) => {
    if (req.body.test) await delivery.alert(auto, 'Certify test notification', true, req.body.channel);
    else if (req.body.clear) auto.keychainDelete('notifications');
    else {
      const fields = Object.fromEntries(Object.entries(req.body).filter(([k, v]) => ['slack', 'teams', 'webhook', 'smtp', 'user', 'password', 'to'].includes(k) && v));
      for (const key of ['slack', 'teams', 'webhook']) {
        if (fields[key] && new URL(fields[key]).protocol !== 'https:') throw new Error('Use HTTPS webhook URLs.');
      }
      if (fields.smtp && !(fields.user && fields.password && fields.to)) throw new Error('Complete the SMTP settings.');
      if (!fields.smtp && !fields.webhook && !fields.teams && !fields.slack) throw new Error('Enter at least one destination.');
      auto.keychainSet('notifications', fields);
    }
    res.json({ ok: true });
  });

  app.post('/api/providers/:id/test', async (req, res) => {
    const account = auto.listProviders().find(p => p.id === req.params.id);
    const secrets = account && auto.keychainGet(account.id);
    if (!secrets) throw new Error('Credentials unavailable.');
    const domain = req.body.domain;
    if (!/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(domain)) throw new Error('Enter a domain without a wildcard.');
    const name = '_certify-test-' + crypto.randomBytes(6).toString('hex') + '.' + domain;
    const value = crypto.randomUUID();
    const zone = await auto.findZone(name);
    const p = auto.dnsProviders[account.type];
    const cfg = { ...account.config, ...secrets };
    await auto.serial(async () => {
      const handle = await p.present(cfg, name, value, zone);
      try { await p.cleanup(cfg, name, value, zone, handle); }
      catch { throw new Error('Created TXT but cleanup failed. Remove ' + name); }
    });
    res.json({ message: 'Created and removed a test TXT record in ' + zone });
  });

  app.post('/api/manage/:id/:action', async (req, res) => {
    let cert = auto.listCertificates().find(c => c.id === req.params.id);
    if (!cert) throw new Error('Certificate not found.');
    const input = req.body;
    const dir = auto.directory(cert);
    const read = () => fs.readFileSync(path.join(dir, 'cert.pem'));
    const { id, action } = req.params;
    if (action === 'deploy') {
      if (!input.destinationId) throw new Error('Choose a destination.');
      await auto.deliver(cert, input.destinationId);
      return res.json({ ok: true });
    }
    return auto.locked(cert, async current => {
      cert = current;
      switch (action) {
        case 'discover': return res.json({ targets: await delivery.discover(cert, input, auto) });
        case 'policy':
          auto.record(id, 'Updated deployment schedule', null, { policy: auto.deploymentPolicy(input) });
          auto.syncScheduler();
          break;
        case 'versions': return res.json({ versions: ops.versions(auto, cert) });
        case 'rollback': ops.rollback(auto, cert, input); break;
        case 'replacement': return res.json(files.replaceImported(auto, cert, input));
        case 'preflight': {
          let message;
          try { message = await delivery.preflight(cert, input, auto); }
          catch (error) { throw new Error(error.message + ' ' + ops.advice(error.message)); }
          auto.record(id, 'Connection test', null, {}, message);
          return res.json({ message });
        }
        case 'inspect':
          return res.json(files.describe(new crypto.X509Certificate(read())));
        case 'save': {
          const adcs = cert.ca === 'adcs';
          const { monitor, warnDays } = input;
          // AD CS renewal has its own settings (adcs-renewal); keep its provider and switch untouched.
          const providerId = adcs ? null : input.providerId;
          const email = adcs ? cert.email : input.email;
          const autoRenew = adcs ? !!cert.autoRenew : input.autoRenew;
          if (monitor) delivery.endpoint(monitor);
          if (!Number.isInteger(warnDays) || warnDays < 0 || warnDays > 365) throw new Error('Warning days must be between 0 and 365.');
          if (providerId && (!auto.listProviders().some(p => p.id === providerId) || !/^\S+@\S+\.\S+$/.test(email))) throw new Error('Choose a provider and valid email.');
          if (!adcs && autoRenew && (!providerId || cert.revoked || cert.env === 'imported')) throw new Error('Automatic renewal requires an active ACME certificate and DNS provider.');
          let profile = cert.profile || '';
          if (input.profile !== undefined && !adcs && cert.env !== 'imported') {
            profile = auto.renewal.profileName(input.profile);
            if (profile !== (cert.profile || '')) await auto.renewal.checkProfile(cert.env, auto.normalizeCa(cert.ca), profile);
          }
          const reminders = input.reminders === undefined ? (warnDays ? [warnDays] : []) : parseDays(input.reminders);
          auto.record(id, 'Updated automation', null, { providerId, email, autoRenew, profile, monitor, warnDays: reminders[0] || 0, reminders,
            ...(JSON.stringify(reminders) !== JSON.stringify(cert.reminders) && { lastReminder: null }),
            ...(monitor !== cert.monitor && { monitorError: null, checkedAt: null }) });
          auto.syncScheduler();
          break;
        }
        case 'export': {
          const file = auto.exportPfx(cert, input.password, input.remember);
          auto.record(id, 'PFX export', null, { exportError: null, exportRetry: null });
          return res.json({ file });
        }
        case 'forget':
          auto.updateCertificate(id, { pfx: false, exportError: null, exportRetry: null });
          auto.keychainDelete('pfx-' + id);
          break;
        case 'monitor': return res.json(await auto.checkRemote(cert));
        case 'annotate': {
          const tags = [...new Set((Array.isArray(input.tags) ? input.tags : String(input.tags || '').split(','))
            .map(t => String(t).trim()).filter(Boolean))];
          if (tags.length > 12 || tags.some(t => !/^[\p{L}\p{N}][\p{L}\p{N} ._&/-]{0,31}$/u.test(t))) throw new Error('Use up to 12 tags of 32 characters: letters, numbers, spaces and . _ - & /');
          const notes = String(input.notes || '').replace(/\r\n/g, '\n');
          if (notes.length > 4000) throw new Error('Notes can be up to 4,000 characters.');
          auto.updateCertificate(id, { tags, notes });
          require('./state').audit('Updated tags and notes', cert.domains[0], null, tags.join(', '));
          break;
        }
        case 'preview': return res.json(auto.preview(cert, input.ids));
        case 'adcs-renewal': require('./enrollment').configure(auto, cert, input); break;
        case 'destination': auto.configureDestination(cert, input); auto.syncScheduler(); break;
        case 'remove-destination': auto.configureDestination(cert, input, true); auto.syncScheduler(); break;
        case 'dry':
          if (!cert.providerId || cert.env === 'imported' || cert.revoked) throw new Error('Choose a DNS provider for an active ACME certificate.');
          return res.json({ jobId: startJob(async log => {
            const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'certify-'));
            try {
              await auto.issueWithProvider({ ...cert, ca: 'letsencrypt', env: 'staging', folder }, log);
              auto.record(id, 'Staging test');
              return { ok: true };
            } catch (err) { auto.record(id, 'Staging test', auto.friendlyError(err)); throw err; }
            finally { fs.rmSync(folder, { recursive: true, force: true }); }
          }) });
        case 'revoke': {
          if (!['production', 'staging'].includes(cert.env) || cert.revoked) throw new Error('Cannot revoke this certificate.');
          const acme = getAcme();
          const client = new acme.Client(await auto.acmeClientOptions(cert.env, cert.ca || 'letsencrypt'));
          await client.createAccount({ onlyReturnExisting: true });
          const pem = read();
          const fingerprint = new crypto.X509Certificate(pem).fingerprint256;
          await client.revokeCertificate(pem);
          state.rememberRevocation(fingerprint);
          auto.record(id, 'Revoked', null, { revoked: true, revokedFingerprint: fingerprint, autoRenew: false, monitor: '', warnDays: 0 }, fingerprint);
          auto.syncScheduler();
          break;
        }
        default: throw new Error('Unknown operation.');
      }
      res.json({ ok: true });
    });
  });
};
