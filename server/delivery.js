const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { describe } = require('./files');
const integrations = require('./integrations');
const connectors = require('./connectors');
const winrm = require('./winrm');
const platform = require('./platform');

const isWinrm = (kind) => kind === 'winrm-iis' || kind === 'winrm-rds';
const usesLogin = (kind) => integrations.needsLogin(kind) || connectors.isConnector(kind) || kind === 'synology' || isWinrm(kind);
const sshBin = () => platform.sshBinary('ssh');
const sftpBin = () => platform.sshBinary('sftp');

const sshOptions = ['-oBatchMode=yes', '-oStrictHostKeyChecking=yes', '-oConnectTimeout=15'];
const formats = ['cert.pem', 'chain.pem', 'fullchain.pem', 'privkey.pem'];

function run(bin, args, input = '', capture = false, verify) {
  return new Promise((resolve, reject) => {
    const env = platform.isWin
      ? process.env
      : { HOME: process.env.HOME, PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', SSH_AUTH_SOCK: process.env.SSH_AUTH_SOCK };
    const child = spawn(bin, args, { timeout: verify ? 520000 : 120000, stdio: ['pipe', capture || verify ? 'pipe' : 'ignore', 'pipe'], env, windowsHide: true });
    let output = '';
    if (capture) child.stdout.on('data',chunk=>{ if (output.length < 4096) output += chunk.toString(); });
    let diagnostic = '';
    const base = path.basename(bin).toLowerCase();
    child.stderr.on('data', chunk => {
      if (!['ssh', 'sftp', 'ssh.exe', 'sftp.exe'].includes(base)) return;
      const allowed = /permission denied|host key verification failed|connection (refused|timed out)|could not resolve hostname|no such file|configuration file .* test failed|syntax error|previous files restored|rollback needs attention|a password is required|keytool was not found[^\n]*|tomcat (?:bin|did not)[^\n]*|sudo is not allowed without a password for: [^\n]*|the keystore (?:could not|password was incorrect)[^\n]*|keytool could not import[^\n]*|the updated keystore does not contain[^\n]*/ig;
      const messages = chunk.toString().replace(/configuration file .* test failed/ig, 'configuration file test failed').match(allowed);
      if (messages) diagnostic = (diagnostic + ' ' + messages.join('. ')).slice(-300);
    });
    child.on('error', err => reject(err.code === 'ENOENT'
      ? new Error(path.basename(bin) + ' is unavailable. Install the CLI and make it available to Certify.')
      : err));
    child.stdin.on('error', reject);
    let verificationError, acknowledged = false;
    if (verify) {
      // Keep the rollback trap armed until the desktop verifies the live endpoint.
      child.stdin.write(input);
      const lines = require('node:readline').createInterface({ input: child.stdout });
      lines.on('line', async line => {
        if (line !== 'CERTIFY_READY' || acknowledged) return;
        acknowledged = true;
        try { await verify(); child.stdin.end('commit\n'); }
        catch (error) { verificationError = error; child.stdin.end('rollback\n'); }
      });
    } else child.stdin.end(input);
    child.on('close', code => code === 0 && (!verify || acknowledged && !verificationError) ? resolve(capture ? output.trim() : undefined) : reject(new Error((verificationError ? verificationError.message + ' ' : '') + path.basename(bin) + ' failed.' + (diagnostic || ' Check permissions, connection and target configuration.'))));
  });
}

function validate({ kind, host, target }) {
  if (!kind) return;
  if (integrations.has(kind)) return integrations.validate({kind,host,target});
  if (connectors.isConnector(kind)) return connectors.validate({kind,host,target});
  if (kind === 'script') {
    if (!path.isAbsolute(target) || !fs.statSync(target).isFile()) throw new Error('Select a trusted executable.');
    if (!platform.isWin) fs.accessSync(target, fs.constants.X_OK);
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
  if (isWinrm(kind)) {
    if (!/^[a-z0-9.-]+(:\d+)?$/i.test(host)) throw new Error('Enter a WinRM host or host:port (default 5986).');
    winrm.parseHost(host);
    if (kind === 'winrm-iis') {
      if (!/^[a-z0-9.-]+$/i.test(target)) throw new Error('Enter an IIS HTTPS binding hostname.');
    } else if (!['RDGateway', 'RDWebAccess', 'RDPublishing', 'RDRedirector'].includes(target)) {
      throw new Error('Select a valid RDS role.');
    }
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
    if (!dir) return;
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

function account(certId, destinationId, kind = 'synology') {
  const prefix = (integrations.has(kind) || connectors.isConnector(kind)) ? kind + '-' : isWinrm(kind) ? 'winrm-' : 'dsm-';
  return prefix + certId + (destinationId && destinationId !== 'legacy' ? '-' + destinationId : '');
}

function serviceLogin(cert, dest, auto) {
  if (dest.profileId) {
    const state = require('./state');
    if (!state.profiles().some(p => p.id === dest.profileId && p.host === dest.host && p.kind === dest.kind)) {
      throw new Error('Missing server profile.');
    }
    return auto.keychainGet(state.profileAccount(dest.profileId));
  }
  return auto.keychainGet(account(cert.id, dest.id, dest.kind));
}

const services = {
  nginx: ['nginx -t', 'systemctl reload nginx'],
  apache: ['apachectl configtest', 'systemctl reload apache2'],
};

function connectorSSH(execute) {
  return (host,command,input) => execute(sshBin(),[...sshOptions,host,command],input);
}

async function preflight(cert, dest, auto, execute = run) {
  const { host, kind, target } = dest;
  if (!kind) throw new Error('Choose a destination type.');
  validate(dest);
  if (connectors.isConnector(kind) || integrations.has(kind)) {
    const previous = auto.destinations(cert).find(d => d.host === host && d.id === dest.destinationId && d.kind === kind);
    const login = !usesLogin(kind) ? null : dest.profileId ? serviceLogin(cert,dest,auto) : dest.password ? dest : previous && serviceLogin(cert,previous,auto);
    if (integrations.has(kind)) {
      await integrations.send(dest,login,null,connectorSSH(execute),auto,execute);
      return 'Target checked. No certificate was written. Deployment may require additional permissions.';
    }
    await connectors.send(dest,login,null,connectorSSH(execute),auto);
    return 'Connection succeeded. Write and restart permissions are only checked during deployment.';
  }
  if (kind === 'script') return 'Executable is accessible. It was not run.';
  if (kind === 'synology') {
    const previous = auto.destinations(cert).find(d => d.host === host && d.id === dest.destinationId && d.kind === kind);
    const login = dest.profileId ? serviceLogin(cert, dest, auto) : dest.user && dest.password ?
      { user: dest.user, password: dest.password } : previous && serviceLogin(cert, previous, auto);
    await synology(host, target, null, login);
    return 'DSM login and certificate description verified.';
  }
  if (isWinrm(kind)) {
    const previous = auto.destinations(cert).find(d => d.host === host && d.id === dest.destinationId && d.kind === kind);
    const login = dest.profileId ? serviceLogin(cert, dest, auto) : dest.user && dest.password ?
      { user: dest.user, password: dest.password } : previous && serviceLogin(cert, previous, auto);
    const check = kind === 'winrm-iis'
      ? "Import-Module WebAdministration; if (@(Get-WebBinding -Protocol https -HostHeader '" + target + "').Count -ne 1) {exit 1}"
      : "Import-Module RemoteDesktop; Get-RDCertificate -Role " + target;
    await winrm.runPowerShell(host, login, "$ErrorActionPreference='Stop'; " + check);
    return 'WinRM HTTPS and Windows target verified. No certificate was written.';
  }
  if (kind === 'azure') {
    await execute('az', ['keyvault', 'certificate', 'list', '--vault-name', host, '--query', '[0].id']);
    return 'Azure vault listing succeeded. Import rights require a live deployment.';
  }
  if (kind === 'sftp') {
    await execute(sftpBin(), [...sshOptions, '-b', '-', host], 'cd ' + target + '\npwd\n');
    return 'SFTP directory is accessible. No files were written.';
  }
  let command;
  if (services[kind]) {
    const [test, reload] = services[kind];
    command = 'test -d ' + target + ' && test -w ' + target + ' && sudo -n -l ' + test + ' && sudo -n -l ' + reload;
  } else {
    const check = kind === 'iis'
      ? "Import-Module WebAdministration; if (@(Get-WebBinding -Protocol https -HostHeader '" + target + "').Count -ne 1) {exit 1}"
      : "Import-Module RemoteDesktop; Get-RDCertificate -Role " + target;
    command = 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + Buffer.from("$ErrorActionPreference='Stop'; " + check, 'utf16le').toString('base64');
  }
  await execute(sshBin(), [...sshOptions, host, command]);
  return services[kind] ? 'SSH, writable directory and sudo permissions verified.' : 'SSH and Windows target verified. No certificate was written.';
}

// The four uploads remain staged until all backups exist. Restore on a
// failed move, configuration test or reload, including a partial first install.
function activate(kind, target, suffix) {
  const [test, reload] = services[kind];
  return [
    'set -eu', 'umask 077', 'cd ' + target, 'backup=.certify-backup' + suffix,
    'mkdir "$backup"', 'files="' + formats.join(' ') + '"',
    'for f in $files; do test -f "$f"' + suffix + '; test ! -L "$f"; if test -e "$f"; then test -f "$f"; cp -p "$f" "$backup/$f"; fi; done',
    'rollback() { trap - EXIT HUP INT TERM; set +e; failed=0;',
    'for f in $files; do if test -f "$backup/$f"; then cp -p "$backup/$f" "$f" || failed=1; else rm -f "$f" || failed=1; fi; rm -f "$f"' + suffix + '; done;',
    'sudo -n ' + test + ' && sudo -n ' + reload + ' || failed=1;',
    'if test "$failed" = 0; then echo "Previous files restored" >&2; else echo "Rollback needs attention" >&2; fi; exit 1; }',
    'trap rollback EXIT HUP INT TERM',
    'for f in $files; do mv -f "$f"' + suffix + ' "$f"; done',
    'sudo -n ' + test, 'sudo -n ' + reload,
    'trap - EXIT HUP INT TERM', 'rm -rf "$backup"',
  ].join('\n');
}

// Run a two-phase SSH activation. EOF, an invalid response or a negative
// response exits with the original rollback trap still armed.
function guarded(execute, verify) {
  return (bin, args, input) => {
    if (bin !== sshBin()) return execute(bin, args, input);
    const script = args.at(-1);
    const offset = script.lastIndexOf('trap - EXIT HUP INT TERM');
    if (offset < script.indexOf('trap rollback EXIT') || offset < 0 || !script.includes('trap rollback EXIT')) throw new Error('Missing rollback guard.');
    const gate = 'echo CERTIFY_READY\nIFS= read -r decision && test "$decision" = commit || exit 1\n';
    return execute(bin, [...args.slice(0,-1), script.slice(0,offset) + gate + script.slice(offset)], input, false, verify);
  };
}

function application(address, healthPath, expected) {
  const { host, port } = endpoint(address);
  return new Promise((resolve, reject) => {
    const request = require('node:https').get({host, port, path:healthPath, agent:false, servername:host}, response => {
      const fingerprint = response.socket.getPeerX509Certificate()?.fingerprint256;
      response.destroy();
      if (fingerprint !== expected) reject(new Error('The application served a different certificate.'));
      else if (response.statusCode < 200 || response.statusCode >= 300) reject(new Error('Application health check returned HTTP ' + response.statusCode));
      else resolve();
    });
    const timer = setTimeout(() => request.destroy(new Error('Application health check timed out.')), 10000);
    request.on('close', () => clearTimeout(timer));
    request.on('error', reject);
  });
}

async function deploy(cert, auto, execute = run, verify) {
  if (verify) execute = guarded(execute, verify);
  const { kind, host, target } = cert.delivery || {};
  if (!kind || cert.env === 'staging' || cert.revoked) throw new Error('Deployment requires a non-staging, active certificate and a saved destination.');
  validate(cert.delivery);
  const dir = auto.directory(cert);
  const read = file => fs.readFileSync(path.join(dir, file));
  const leaf = new crypto.X509Certificate(read('cert.pem'));
  if (require('./state').revokedFingerprints().has(leaf.fingerprint256)) throw new Error('Cannot deploy a revoked certificate.');
  if (!fs.existsSync(path.join(dir, 'privkey.pem'))) throw new Error('Missing private key. Import the certificate with its matching key before deploying.');
  const key = read('privkey.pem');
  if (!leaf.checkPrivateKey(crypto.createPrivateKey(key)) || Date.parse(leaf.validTo) <= Date.now() ||
      new crypto.X509Certificate(read('fullchain.pem')).fingerprint256 !== leaf.fingerprint256) throw new Error('Check certificate validity and key before deploying.');
  validateBundle(leaf, read('fullchain.pem'), cert.delivery);
  if (integrations.has(kind)) return integrations.send(cert.delivery, usesLogin(kind) ? serviceLogin(cert,cert.delivery,auto) : null,
    {key:key.toString(),full:read('fullchain.pem').toString(),cert:read('cert.pem').toString()},connectorSSH(execute),auto,execute);
  if (connectors.isConnector(kind)) return connectors.send(cert.delivery,serviceLogin(cert,cert.delivery,auto),
    { key:key.toString(), full:read('fullchain.pem').toString(), cert:read('cert.pem').toString() },connectorSSH(execute),auto);
  if (kind === 'script') return execute(target, [dir, cert.domains[0]]);
  if (kind === 'synology') return synology(host, target, dir, serviceLogin(cert, cert.delivery, auto));
  if (isWinrm(kind)) {
    const password = crypto.randomBytes(32).toString('hex');
    const pfx = auto.buildPfx(key.toString(), read('fullchain.pem').toString(), password, cert.domains[0]).toString('base64');
    const winKind = kind === 'winrm-iis' ? 'iis' : 'rds';
    return winrm.runPowerShell(host, serviceLogin(cert, cert.delivery, auto), windows, JSON.stringify({ kind: winKind, target, password, pfx }));
  }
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
    return execute(sshBin(), [...sshOptions, host, 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' +
      Buffer.from(windows, 'utf16le').toString('base64')], JSON.stringify({ kind, target, password, pfx }));
  }
  if (/["\r\n]/.test(dir) || (!platform.isWin && /\\/.test(dir))) throw new Error('Unsupported character in local SFTP path.');
  const sftpDir = platform.isWin ? dir.replace(/\\/g, '/') : dir;
  const suffix = '.' + crypto.randomUUID();
  const batch = formats.flatMap(f => ['put "' + sftpDir + '/' + f + '" ' + target + '/' + f + suffix,
    'chmod ' + (f === 'privkey.pem' ? '600' : '644') + ' ' + target + '/' + f + suffix])
    .concat(services[kind] ? [] : formats.map(f => 'rename ' + target + '/' + f + suffix + ' ' + target + '/' + f)).join('\n');
  let muxOpts = [];
  if (services[kind] && platform.supportsSshMux()) {
    const sockHash = crypto.createHash('sha256').update(host + ':' + suffix).digest('hex').slice(0, 16);
    const controlPath = path.join(require('node:os').tmpdir(), 'certify-ssh-' + sockHash);
    muxOpts = ['-oControlMaster=auto', '-oControlPath=' + controlPath, '-oControlPersist=15'];
  }
  await execute(sftpBin(), [...sshOptions, ...muxOpts, '-b', '-', host], batch + '\n');
  if (services[kind]) await execute(sshBin(), [...sshOptions, ...muxOpts, host, activate(kind, target, suffix)]);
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

async function alert(auto, message, test = false, channel = '') {
  if (channel && (!test || !['teams','slack'].includes(channel))) throw new Error('Choose Slack or Teams.');
  if (!channel) auto.notify(message);
  const settings = auto.keychainGet('notifications');
  if (!settings) {
    if (test) throw new Error('Save notification settings first.');
    return;
  }
  if (channel && !settings[channel]) throw new Error('Save the ' + channel + ' webhook first.');
  const errors = [];
  for (const key of ['slack', 'teams', 'webhook']) {
    if (!settings[key] || (channel && channel !== key)) continue;
    try {
      const response = await fetch(settings[key], { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: message }) });
      if (!response.ok) errors.push(key + ' HTTP ' + response.status);
    } catch { errors.push(key + ' delivery failed'); }
  }
  if (settings.smtp && !channel) {
    try {
      const { smtp, user, password, to } = settings;
      const { host, port } = endpoint(smtp.includes(':') ? smtp : smtp + ':587');
      const mail = require('nodemailer').createTransport({ host, port, secure: port === 465, requireTLS: true, auth: { user, pass: password }, connectionTimeout: 15000 });
      await mail.sendMail({ from: user, to, subject: 'Certify notification', text: message });
    } catch { errors.push('SMTP delivery failed'); }
  }
  if (errors.length) throw new Error(errors.join(', '));
}

module.exports = { guarded, application, preflight, activate, account, validate, deploy, monitor, endpoint, alert, isWinrm, usesLogin };

async function discover(cert, dest, auto) {
  const { kind, host, user, password } = dest;
  if (!isWinrm(kind)) throw new Error('Select a WinRM connection.');
  validate({ host, kind, target: kind === 'winrm-iis' ? 'test.example' : 'RDGateway' });
  const previous = auto.destinations(cert).find(d => d.host === host && d.id === dest.destinationId && d.kind === kind);
  const login = dest.profileId ? serviceLogin(cert, dest, auto) :
    user && password ? { user, password } : previous && serviceLogin(cert, previous, auto);
  if (!login) throw new Error('Enter your Windows username and password or choose a saved profile.');
  const query = kind === 'winrm-iis' ? `
    Import-Module WebAdministration
    $rows = @(foreach ($site in Get-Website) {
      foreach ($b in $site.bindings.Collection) {
        if ($b.protocol -eq 'https') {
          $name = ($b.bindingInformation -split ':')[-1]
          [pscustomobject]@{target=$name; label=($site.name + ' · ' + $b.bindingInformation)}
        }
      }
    })` : `
    Import-Module RemoteDesktop
    $rows = @(Get-RDCertificate | ForEach-Object {
      [pscustomobject]@{target=[string]$_.Role; label=([string]$_.Role + ' · ' + $_.Subject)}
    })`;
  const { stdout } = await winrm.runPowerShell(host, login, "$ErrorActionPreference='Stop'; $WarningPreference='SilentlyContinue';" +
    query + '\n[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $rows -Compress)))');
  const rows = JSON.parse(Buffer.from(stdout.trim(), 'base64').toString());
  return rows.map(({target, label}) => {
    let available = !!target && rows.filter(r => r.target.toLowerCase() === target.toLowerCase()).length === 1;
    try { validate({kind,host,target}); } catch { available = false; }
    return { target, label, available };
  });
}

function validateBundle(leaf, full, dest) {
  if (Date.parse(leaf.validFrom) > Date.now()) throw new Error('Certificate is not valid yet. Check your clock.');
  const names = [];
  if (['iis','winrm-iis'].includes(dest.kind)) names.push(dest.target);
  if (dest.kind === 'cpanel') names.push(dest.target);
  if (dest.kind === 'plesk') names.push(dest.target.split('/')[0]);
  if (dest.kind === 'vcenter') names.push(dest.host.split(':')[0]);
  if (dest.endpoint) names.push(endpoint(dest.endpoint).host);
  for (const host of names) {
    if (!(require('node:net').isIP(host) ? leaf.checkIP(host) : leaf.checkHost(host)))
      throw new Error('Certificate does not cover ' + host + '. Check the binding or verification address.');
  }
  const chain = require('acme-client').crypto.splitPemChain(full.toString()).map(p => new crypto.X509Certificate(p));
  for (let i = 1; i < chain.length; i++) {
    const ca = chain[i], child = chain[i-1];
    if (!ca.ca || !child.checkIssued(ca) || !child.verify(ca.publicKey) ||
        Date.parse(ca.validFrom) > Date.now() || Date.parse(ca.validTo) <= Date.now())
      throw new Error('Invalid certificate chain. Check intermediate order and validity.');
  }
  const last = chain.at(-1);
  if (last.subject !== last.issuer && /CA Issuers - URI:/.test(last.infoAccess || '') &&
      !tls.rootCertificates.some(p => { const ca = new crypto.X509Certificate(p); return last.checkIssued(ca) && last.verify(ca.publicKey); }))
    throw new Error('Incomplete chain. Include the issuing intermediate or private root certificate.');
}
module.exports.discover = discover;
module.exports.validateBundle = validateBundle;
