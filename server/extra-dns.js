const { spawn } = require('node:child_process');
const path = require('node:path');

function definition(type, label, fields, hint, change = helper) {
  return {
    label, hint,
    fields: Object.entries(fields).map(([key, label]) => ({
      key, label: label.replace(/^!/, ''), secret: label.startsWith('!'),
    })),
    present: (config, fqdn, value, zone) => change({ type, config, zone, name: fqdn.slice(0, -zone.length - 1), value, action: 'add' }),
    cleanup: (config, fqdn, value, zone, handle) => change({ type, config, zone, name: fqdn.slice(0, -zone.length - 1), value, action: 'remove', handle }),
  };
}

function helper(input) {
  return new Promise((resolve, reject) => {
    const bin = process.platform === 'win32' ? 'certify-dns.exe' : 'certify-dns';
    const child = spawn(path.join(__dirname, bin), [], {
      stdio: ['pipe', 'ignore', 'ignore'], timeout: 100000,
    });
    child.on('error', reject);
    child.stdin.on('error', reject);
    child.on('close', code => code === 0 ? resolve() :
      reject(new Error(input.type + ': could not ' + input.action + ' TXT in ' + input.zone + '. Check credentials and zone permissions.')));
    child.stdin.end(JSON.stringify(input));
  });
}

function api(base, authorization) {
  return async (method, resource, body, missingOK = false) => {
    const r = await fetch(base + resource, {
      method, headers: { Authorization: authorization, 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(30000), redirect: 'error', body: JSON.stringify(body),
    });
    if (missingOK && r.status === 404) return null;
    if (!r.ok) throw new Error(new URL(base).hostname + ': ' + method + ' failed (HTTP ' + r.status + ')');
    const text = await r.text();
    return text ? JSON.parse(text) : {};
  };
}

async function digitalOcean({ config, zone, name, value, action, handle }) {
  const call = api('https://api.digitalocean.com/v2/domains/' + zone + '/records', 'Bearer ' + config.token);
  if (action === 'remove') return call('DELETE', '/' + handle);
  return (await call('POST', '', { type: 'TXT', name, data: value, ttl: 120 })).domain_record.id;
}

async function godaddy({ config, zone, name, value, action }) {
  const call = api('https://api.godaddy.com/v1/domains/' + zone + '/records/TXT/' + name, 'sso-key ' + config.token);
  const rows = await call('GET', '');
  const keep = rows.filter(r => r.data !== value).map(({ data, ttl }) => ({ data, ttl }));
  if (action === 'add') keep.push({ data: value, ttl: 600 });
  else if (keep.length === rows.length) return;
  return keep.length ? call('PUT', '', keep) : call('DELETE', '');
}

async function hetzner({ config, zone, name, value, action }) {
  const call = api('https://api.hetzner.cloud/v1/zones/' + zone + '/rrsets', 'Bearer ' + config.token);
  const resource = '/' + name + '/TXT';
  const records = [{ value: JSON.stringify(value) }];
  if (action === 'add' && !(await call('GET', resource, undefined, true))) {
    return call('POST', '', { name, type: 'TXT', records, ttl: 120 });
  }
  return call('POST', resource + '/actions/' + action + '_records', { records });
}

module.exports = {
  route53: definition('route53', 'AWS Route 53', { access_key_id: 'Access key ID', secret_access_key: '!Secret access key' }),
  digitalocean: definition('digitalocean', 'DigitalOcean', { token: '!API token' }, '', digitalOcean),
  godaddy: definition('godaddy', 'GoDaddy', { token: '!API key:secret' }, 'Enter the production key and secret separated by a colon.', godaddy),
  hetzner: definition('hetzner', 'Hetzner Cloud', { token: '!Cloud API token' }, '', hetzner),
  google: definition('google', 'Google Cloud DNS', { gcp_project: 'Project ID', gcp_application_default: '!Service account JSON file path' }, 'Use an absolute path to a protected service account file. Keep it available for renewals.'),
  namecheap: definition('namecheap', 'Namecheap', { user: 'Username', api_key: '!API key', client_ip: 'Allowlisted IPv4' }, 'Namecheap updates the full host list. Avoid concurrent DNS changes.'),
  ovh: definition('ovh', 'OVHcloud', { endpoint: 'Endpoint (e.g. ovh-eu)', application_key: 'App key', application_secret: '!App secret', consumer_key: '!Consumer key' }),
  rfc2136: definition('rfc2136', 'RFC 2136', { server: 'Server (host:port)', key_name: 'TSIG name', key_alg: 'Algorithm (e.g. hmac-sha256)', key: '!TSIG secret' }),
};
