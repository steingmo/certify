const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { describe } = require('./files');

const sshOptions = ['-oBatchMode=yes', '-oStrictHostKeyChecking=yes', '-oConnectTimeout=15'];
const formats = ['cert.pem', 'chain.pem', 'fullchain.pem', 'privkey.pem'];

function run(bin, args, input = '') {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { timeout: 120000, stdio: ['pipe', 'ignore', 'ignore'],
      env: { HOME: process.env.HOME, PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', SSH_AUTH_SOCK: process.env.SSH_AUTH_SOCK } });
    child.on('error', reject);
    child.stdin.on('error', reject);
    child.stdin.end(input);
    child.on('close', code => code === 0 ? resolve() : reject(new Error(path.basename(bin) + ' failed. Check permissions, connection and target configuration.')));
  });
}

function validate({ kind, host, target }) {
  if (!kind) return;
  if (kind === 'script') {
    if (!path.isAbsolute(target) || !fs.statSync(target).isFile()) throw new Error('Select a trusted executable.');
    fs.accessSync(target, fs.constants.X_OK);
    return;
  }
  if (kind === 'azure') {
    if (![host, target].every(v => /^[a-z0-9-]+$/i.test(v))) throw new Error('Enter a vault and certificate name.');
    return;
  }
  if (kind === 'synology') {
    if (!/^[a-z0-9.-]+(:\d+)?$/i.test(host) || !target) throw new Error('Enter DSM host:port and an existing certificate description.');
    return;
  }
  if (!/^(?:[\w.]+@)?[a-z0-9][a-z0-9.-]*$/i.test(host)) throw new Error('Enter an SSH host or user@host.');
  if (['sftp', 'nginx', 'apache'].includes(kind)) {
    if (!/^\/[a-z0-9._/-]+$/i.test(target) || target.includes('..')) throw new Error('Enter an absolute remote directory without spaces or ..');
  } else if (kind === 'iis') {
    if (!/^[a-z0-9.-]+$/i.test(target)) throw new Error('Enter an IIS HTTPS binding hostname.');
  } else if (kind !== 'rds' || !['RDGateway', 'RDWebAccess', 'RDPublishing', 'RDRedirector'].includes(target)) throw new Error('Select a valid RDS role.');
}

async function synology(host, target, dir, login) {
  if (!login?.user || !login.password) throw new Error('Save DSM credentials first.');
  const base = 'https://' + host + '/webapi/entry.cgi';
  const post = async (params, body) => {
    const resp = await fetch(base + (body ? '?' + new URLSearchParams(params) : ''), {
      method: 'POST', redirect: 'error', body: body || new URLSearchParams(params), signal: AbortSignal.timeout(45000),
    });
    const result = await resp.json();
    if (!result.success) throw new Error('DSM rejected ' + params.method + ' (code ' + result.error?.code + ').');
    return result.data;
  };
  const { sid } = await post({ api: 'SYNO.API.Auth', version: 6, method: 'login', account: login.user, passwd: login.password, format: 'sid' });
  try {
    const { certificates } = await post({ api: 'SYNO.Core.Certificate.CRT', method: 'list', version: 1, _sid: sid });
    const matches = certificates.filter(c => c.desc === target);
    if (matches.length !== 1) throw new Error('Expected one DSM certificate with this description.');
    const form = new FormData();
    for (const [field, file] of [['key', 'privkey.pem'], ['cert', 'cert.pem'], ['inter_cert', 'chain.pem']]) {
      form.append(field, new Blob([fs.readFileSync(path.join(dir, file))]), file);
    }
    form.append('id', matches[0].id);
    form.append('desc', target);
    form.append('as_default', String(matches[0].is_default === true));
    await post({ api: 'SYNO.Core.Certificate', method: 'import', version: 1, _sid: sid }, form);
  } finally { await post({ api: 'SYNO.API.Auth', version: 6, method: 'logout', _sid: sid }).catch(() => {}); }
}

// Windows OpenSSH runs a fixed PowerShell command. Neither password nor
// certificate travels in command arguments.
const windows = String.raw`
$ErrorActionPreference = 'Stop'
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
$file = [IO.Path]::GetTempFileName()
try {
  [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String($data.pfx))
  $password = ConvertTo-SecureString $data.password -AsPlainText -Force
  if ($data.kind -eq 'iis') {
    Import-Module WebAdministration
    $binding = @(Get-WebBinding -Protocol https -HostHeader $data.target)
    if ($binding.Count -ne 1) { throw 'Expected one HTTPS binding' }
    $cert = Import-PfxCertificate -FilePath $file -Password $password -CertStoreLocation Cert:\LocalMachine\My
    $binding[0].AddSslCertificate($cert.Thumbprint, 'My')
  } else {
    Import-Module RemoteDesktop
    Set-RDCertificate -Role $data.target -ImportPath $file -Password $password -Force
  }
} finally { Remove-Item $file -Force }
`;

function account(certId, destinationId) {
  return 'dsm-' + certId + (destinationId && destinationId !== 'legacy' ? '-' + destinationId : '');
}

async function deploy(cert, auto, execute = run) {
  const { kind, host, target } = cert.delivery || {};
  if (!kind || cert.env === 'staging' || cert.revoked) throw new Error('Deployment requires a non-staging, active certificate and a saved destination.');
  validate(cert.delivery);
  const dir = auto.directory(cert);
  const read = file => fs.readFileSync(path.join(dir, file));
  const leaf = new crypto.X509Certificate(read('cert.pem'));
  const key = read('privkey.pem');
  if (!leaf.checkPrivateKey(crypto.createPrivateKey(key)) || Date.parse(leaf.validTo) <= Date.now() ||
      new crypto.X509Certificate(read('fullchain.pem')).fingerprint256 !== leaf.fingerprint256) throw new Error('Check certificate validity and key before deploying.');
  if (kind === 'script') return execute(target, [dir, cert.domains[0]]);
  if (kind === 'synology') return synology(host, target, dir, auto.keychainGet(account(cert.id, cert.delivery.id)));
  if (kind === 'azure') {
    const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'certify-'));
    const file = path.join(tmp, 'bundle.pem');
    try {
      const pkcs8 = crypto.createPrivateKey(key).export({ format: 'pem', type: 'pkcs8' });
      fs.writeFileSync(file, read('fullchain.pem') + '\n' + pkcs8, { mode: 0o600 });
      await execute('az', ['keyvault', 'certificate', 'import', '--vault-name', host, '--name', target, '--file', file]);
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
    return;
  }
  if (kind === 'iis' || kind === 'rds') {
    const password = crypto.randomBytes(32).toString('hex');
    const pfx = auto.buildPfx(key.toString(), read('fullchain.pem').toString(), password, cert.domains[0]).toString('base64');
    return execute('/usr/bin/ssh', [...sshOptions, host, 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' +
      Buffer.from(windows, 'utf16le').toString('base64')], JSON.stringify({ kind, target, password, pfx }));
  }
  if (/["\\\r\n]/.test(dir)) throw new Error('Unsupported character in local SFTP path.');
  const suffix = '.' + crypto.randomUUID();
  const batch = formats.flatMap(f => ['put "' + dir + '/' + f + '" ' + target + '/' + f + suffix,
    'chmod ' + (f === 'privkey.pem' ? '600' : '644') + ' ' + target + '/' + f + suffix])
    .concat(formats.map(f => 'rename ' + target + '/' + f + suffix + ' ' + target + '/' + f)).join('\n');
  await execute('/usr/bin/sftp', [...sshOptions, '-b', '-', host], batch + '\n');
  const reload = { nginx: 'sudo -n nginx -t && sudo -n systemctl reload nginx', apache: 'sudo -n apachectl configtest && sudo -n systemctl reload apache2' };
  if (reload[kind]) await execute('/usr/bin/ssh', [...sshOptions, host, reload[kind]]);
}

function endpoint(address) {
  if (!/^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?$/i.test(address)) throw new Error('Enter a TLS hostname and optional port.');
  const [host, port = '443'] = address.split(':');
  if (+port < 1 || +port > 65535) throw new Error('Invalid TLS port.');
  return { host, port: +port };
}

function monitor(address, expected) {
  const { host, port } = endpoint(address);
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host, port, servername: host, rejectUnauthorized: true });
    const timer = setTimeout(() => socket.destroy(new Error('TLS check timed out.')), 12000);
    socket.once('close', () => clearTimeout(timer));
    socket.once('error', reject);
    socket.once('secureConnect', () => {
      const peer = socket.getPeerX509Certificate();
      socket.end();
      if (!peer || (expected && expected !== peer.fingerprint256)) return reject(new Error('The server is serving a different certificate.'));
      resolve(describe(peer));
    });
  });
}

async function alert(auto, message, test = false) {
  auto.notify(message);
  const settings = auto.keychainGet('notifications');
  if (!settings) {
    if (test) throw new Error('Save notification settings first.');
    return;
  }
  const errors = [];
  for (const key of ['slack', 'teams', 'webhook']) {
    if (!settings[key]) continue;
    try {
      const response = await fetch(settings[key], { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: message }) });
      if (!response.ok) errors.push(key + ' HTTP ' + response.status);
    } catch { errors.push(key + ' delivery failed'); }
  }
  if (settings.smtp) {
    try {
      const { smtp, user, password, to } = settings;
      const { host, port } = endpoint(smtp.includes(':') ? smtp : smtp + ':587');
      const mail = require('nodemailer').createTransport({ host, port, secure: port === 465, requireTLS: true, auth: { user, pass: password }, connectionTimeout: 15000 });
      await mail.sendMail({ from: user, to, subject: 'Certify notification', text: message });
    } catch { errors.push('SMTP delivery failed'); }
  }
  if (errors.length) throw new Error(errors.join(', '));
}

module.exports = { account, validate, deploy, monitor, endpoint, alert };
