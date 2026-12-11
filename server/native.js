// These routes can read local files or configure executable hooks. Register
// only in a desktop session authenticated by the per-launch random secret.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const acme = require('acme-client');
const files = require('./files');
const delivery = require('./delivery');

module.exports = function native(app, auto, startJob) {
  app.post('/api/tools', async (req, res) => {
    res.json(req.body.action === 'tls' ? await delivery.monitor(req.body.host) : await files.utility(req.body, auto));
  });

  app.post('/api/notifications', async (req, res) => {
    if (req.body.test) await delivery.alert(auto, 'Certify test notification', true);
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
    const cert = auto.listCertificates().find(c => c.id === req.params.id);
    if (!cert) throw new Error('Certificate not found.');
    const input = req.body;
    const dir = auto.directory(cert);
    const read = () => fs.readFileSync(path.join(dir, 'cert.pem'));
    const { id, action } = req.params;
    switch (action) {
      case 'inspect':
        return res.json(files.describe(new crypto.X509Certificate(read())));
      case 'save': {
        const { providerId, email, monitor, warnDays, autoRenew, kind, host, target, user, password } = input;
        if (monitor) delivery.endpoint(monitor);
        if (!Number.isInteger(warnDays) || warnDays < 0 || warnDays > 365) throw new Error('Warning days must be between 0 and 365.');
        if (providerId && (!auto.listProviders().some(p => p.id === providerId) || !/^\S+@\S+\.\S+$/.test(email))) throw new Error('Choose a provider and valid email.');
        if (autoRenew && (!providerId || cert.revoked || cert.env === 'imported')) throw new Error('Automatic renewal requires an active ACME certificate and DNS provider.');
        if (kind && (cert.env === 'staging' || cert.revoked)) throw new Error('Cannot deploy staging or revoked certificates.');
        delivery.validate({ kind, host, target });
        if (kind === 'synology') {
          if (user && password) auto.keychainSet('dsm-' + id, { user, password });
          else if (host !== cert.delivery?.host || !auto.keychainGet('dsm-' + id)) throw new Error('Enter DSM credentials for this host.');
        }
        auto.updateCertificate(id, { providerId, email, autoRenew, monitor, warnDays, delivery: { kind, host, target },
          ...(monitor !== cert.monitor && { monitorError: null, checkedAt: null }),
          ...(kind !== cert.delivery?.kind && { deploymentError: null }) });
        auto.syncScheduler();
        break;
      }
      case 'export': {
        const file = auto.exportPfx(cert, input.password, input.remember);
        auto.record(id, 'PFX export', null, { exportError: null });
        return res.json({ file });
      }
      case 'forget':
        auto.updateCertificate(id, { pfx: false, exportError: null });
        auto.keychainDelete('pfx-' + id);
        break;
      case 'monitor': return res.json(await auto.checkRemote(cert));
      case 'deploy': await auto.deliver(cert); break;
      case 'dry':
        if (!cert.providerId || cert.env === 'imported' || cert.revoked) throw new Error('Choose a DNS provider for an active ACME certificate.');
        return res.json({ jobId: startJob(async log => {
          const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'certify-'));
          try {
            await auto.issueWithProvider({ ...cert, env: 'staging', folder }, log);
            auto.record(id, 'Staging test');
            return { ok: true };
          } catch (err) { auto.record(id, 'Staging test', auto.friendlyError(err)); throw err; }
          finally { fs.rmSync(folder, { recursive: true, force: true }); }
        }) });
      case 'revoke': {
        if (!['production', 'staging'].includes(cert.env) || cert.revoked) throw new Error('Cannot revoke this certificate.');
        const client = new acme.Client({ directoryUrl: acme.directory.letsencrypt[cert.env], accountKey: await auto.getAccountKey(cert.env) });
        await client.createAccount({ onlyReturnExisting: true });
        await client.revokeCertificate(read());
        auto.record(id, 'Revoked', null, { revoked: true, autoRenew: false, monitor: '', warnDays: 0 });
        auto.syncScheduler();
        break;
      }
      default: throw new Error('Unknown operation.');
    }
    res.json({ ok: true });
  });
};
