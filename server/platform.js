// OS-specific adapters for macOS (Keychain, launchd, osascript, /usr/bin/ssh)
// and Windows (DPAPI, Task Scheduler, PowerShell Toast, OpenSSH).
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { execFileSync, execFile } = require('node:child_process');

const isWin = process.platform === 'win32';
const isMac = process.platform === 'darwin';

const KEYCHAIN_SERVICE = 'Certify';
const AGENT_LABEL = 'com.steingrimosa.certify.renew';
const AGENT_PLIST = path.join(os.homedir(), 'Library', 'LaunchAgents', `${AGENT_LABEL}.plist`);
const WIN_TASK_NAME = 'Certify Renewal';

function execFileAsync(bin, args) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { encoding: 'utf8' }, (err, stdout) => (err ? reject(err) : resolve(stdout)));
  });
}

/* ----------------------------------------------------------- Secrets */
function winSecretPath(dataDir, account) {
  const dir = path.join(dataDir, 'secrets');
  fs.mkdirSync(dir, { recursive: true });
  const hash = crypto.createHash('sha256').update(String(account)).digest('hex');
  return path.join(dir, hash + '.dpapi');
}

function runPsEncoded(script, input = '') {
  const encoded = Buffer.from("$ErrorActionPreference='Stop'; " + script, 'utf16le').toString('base64');
  return execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], {
    input,
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function secretSet(dataDir, account, value) {
  const json = JSON.stringify(value);
  if (isWin) {
    const file = winSecretPath(dataDir, account);
    const encrypted = runPsEncoded(
      'Add-Type -AssemblyName System.Security; ' +
      '$raw = [Text.Encoding]::UTF8.GetBytes([Console]::In.ReadToEnd()); ' +
      '$enc = [Security.Cryptography.ProtectedData]::Protect($raw, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser); ' +
      '[Convert]::ToBase64String($enc)',
      json
    ).trim();
    fs.writeFileSync(file, encrypted, 'utf8');
    return;
  }
  const b64 = Buffer.from(json).toString('base64');
  execFileSync('/usr/bin/security', ['-i'], {
    input: `add-generic-password -U -s ${KEYCHAIN_SERVICE} -a ${account} -w ${b64}\n`,
    stdio: ['pipe', 'ignore', 'pipe'],
  });
}

function secretGet(dataDir, account) {
  if (isWin) {
    try {
      const file = winSecretPath(dataDir, account);
      if (!fs.existsSync(file)) return null;
      const encrypted = fs.readFileSync(file, 'utf8').trim();
      const plain = runPsEncoded(
        'Add-Type -AssemblyName System.Security; ' +
        '$enc = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); ' +
        '$raw = [Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser); ' +
        '[Text.Encoding]::UTF8.GetString($raw)',
        encrypted
      );
      return JSON.parse(plain);
    } catch {
      return null;
    }
  }
  try {
    const out = execFileSync('/usr/bin/security', ['find-generic-password', '-s', KEYCHAIN_SERVICE, '-a', account, '-w'], {
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return JSON.parse(Buffer.from(out.toString().trim(), 'base64').toString());
  } catch {
    return null;
  }
}

function secretDelete(dataDir, account) {
  if (isWin) {
    try { fs.rmSync(winSecretPath(dataDir, account), { force: true }); } catch {}
    return;
  }
  try {
    execFileSync('/usr/bin/security', ['delete-generic-password', '-s', KEYCHAIN_SERVICE, '-a', account], { stdio: 'ignore' });
  } catch { /* already gone */ }
}

/* ----------------------------------------------------- Notifications */
function notify(message) {
  try {
    if (isMac) {
      execFileSync('/usr/bin/osascript', ['-e', 'on run argv', '-e', 'display notification (item 1 of argv) with title "Certify"', '-e', 'end run', message]);
    } else if (isWin) {
      // Best-effort Windows BalloonTip notification without external modules
      const script =
        '$msg = [Console]::In.ReadToEnd(); ' +
        'Add-Type -AssemblyName System.Windows.Forms; ' +
        '$n = New-Object System.Windows.Forms.NotifyIcon; ' +
        '$n.Icon = [System.Drawing.SystemIcons]::Information; ' +
        '$n.Visible = $true; ' +
        '$n.ShowBalloonTip(5000, "Certify", $msg, [System.Windows.Forms.ToolTipIcon]::Info); ' +
        'Start-Sleep -Milliseconds 500; $n.Dispose()';
      const encoded = Buffer.from(script, 'utf16le').toString('base64');
      const child = execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-EncodedCommand', encoded]);
      child.stdin?.end(String(message));
      child.unref?.();
    }
  } catch { /* notifications are best effort */ }
}

/* --------------------------------------------------------- SSH paths */
function sshBinary(name) {
  if (isWin) {
    const sys = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'OpenSSH', name + '.exe');
    return fs.existsSync(sys) ? sys : name + '.exe';
  }
  return '/usr/bin/' + name;
}

function supportsSshMux() {
  return !isWin;
}

/* --------------------------------------------------------- Scheduler */
const xml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function macAgentPlist(dataDir, serverScript, time) {
  const [hour, minute] = time.split(':').map(Number);
  const log = path.join(dataDir, 'renew.log');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${xml(process.execPath)}</string>
    <string>${xml(serverScript)}</string>
    <string>--renew</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>CERTIFY_DATA_DIR</key><string>${xml(dataDir)}</string></dict>
  <key>StartInterval</key><integer>900</integer>
  <key>StartCalendarInterval</key>
  <dict><key>Hour</key><integer>${hour}</integer><key>Minute</key><integer>${minute}</integer></dict>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>${xml(log)}</string>
  <key>StandardErrorPath</key><string>${xml(log)}</string>
</dict>
</plist>
`;
}

function winTaskCommand(dataDir, serverScript) {
  // Wrapper .cmd sets ELECTRON_RUN_AS_NODE=1 & CERTIFY_DATA_DIR cleanly for Task Scheduler.
  const cmdPath = path.join(dataDir, 'renew-task.cmd');
  const log = path.join(dataDir, 'renew.log');
  const body = [
    '@echo off',
    'set ELECTRON_RUN_AS_NODE=1',
    `set "CERTIFY_DATA_DIR=${dataDir}"`,
    `"${process.execPath}" "${serverScript}" --renew >> "${log}" 2>&1`,
    '',
  ].join('\r\n');
  fs.writeFileSync(cmdPath, body, 'utf8');
  return cmdPath;
}

function syncWindowsScheduler(dataDir, serverScript, wanted) {
  if (process.env.PORTABLE_EXECUTABLE_FILE) return { installed: false,
    error: wanted ? 'Portable mode cannot register background checks. Run the installed app to enable scheduling.' : null };
  try {
    if (!wanted) {
      try { execFileSync('schtasks.exe', ['/Delete', '/TN', WIN_TASK_NAME, '/F'], { stdio: 'ignore' }); } catch {}
      return { installed: false, error: null };
    }
    const cmdPath = winTaskCommand(dataDir, serverScript);
    execFileSync('schtasks.exe', [
      '/Create', '/F', '/TN', WIN_TASK_NAME,
      '/SC', 'MINUTE', '/MO', '15',
      '/TR', `"${cmdPath}"`,
    ], { stdio: 'ignore' });
    return { installed: true, error: null };
  } catch (err) {
    return { installed: false, error: `Could not install Windows scheduled task: ${err.message}` };
  }
}

function syncSchedulerSync({ dataDir, serverScript, time, wanted }) {
  if (isWin) return syncWindowsScheduler(dataDir, serverScript, wanted);
  if (!isMac) return { installed: false, error: null };
  const domain = `gui/${process.getuid()}`;
  const loaded = () => {
    try { execFileSync('/bin/launchctl', ['print', `${domain}/${AGENT_LABEL}`], { stdio: 'ignore' }); return true; } catch { return false; }
  };
  try {
    const plist = macAgentPlist(dataDir, serverScript, time);
    const current = fs.existsSync(AGENT_PLIST) ? fs.readFileSync(AGENT_PLIST, 'utf8') : null;
    if (wanted && current === plist && loaded()) return { installed: true, error: null };
    if (loaded()) {
      const job = execFileSync('/bin/launchctl', ['print', domain + '/' + AGENT_LABEL], { encoding: 'utf8' });
      if (/state = running/.test(job)) throw new Error('A scheduled check is running. Save settings again when it finishes.');
      execFileSync('/bin/launchctl', ['bootout', `${domain}/${AGENT_LABEL}`], { stdio: 'ignore' });
    }
    if (!wanted) {
      fs.rmSync(AGENT_PLIST, { force: true });
      return { installed: false, error: null };
    }
    fs.mkdirSync(path.dirname(AGENT_PLIST), { recursive: true });
    fs.writeFileSync(AGENT_PLIST, plist);
    execFileSync('/bin/launchctl', ['bootstrap', domain, AGENT_PLIST], { stdio: 'ignore' });
    return { installed: true, error: null };
  } catch (err) {
    return { installed: false, error: `Could not install the renewal schedule: ${err.message}` };
  }
}

async function syncSchedulerAsync({ dataDir, serverScript, time, wanted }) {
  if (isWin) return syncWindowsScheduler(dataDir, serverScript, wanted);
  if (!isMac) return { installed: false, error: null };
  const domain = `gui/${process.getuid()}`;
  const loaded = async () => {
    try { await execFileAsync('/bin/launchctl', ['print', `${domain}/${AGENT_LABEL}`]); return true; } catch { return false; }
  };
  try {
    const plist = macAgentPlist(dataDir, serverScript, time);
    const current = fs.existsSync(AGENT_PLIST) ? fs.readFileSync(AGENT_PLIST, 'utf8') : null;
    const isLoaded = await loaded();
    if (wanted && current === plist && isLoaded) return { installed: true, error: null };
    if (isLoaded) {
      const job = await execFileAsync('/bin/launchctl', ['print', domain + '/' + AGENT_LABEL]);
      if (/state = running/.test(job)) throw new Error('A scheduled check is running. Save settings again when it finishes.');
      await execFileAsync('/bin/launchctl', ['bootout', `${domain}/${AGENT_LABEL}`]);
    }
    if (!wanted) {
      fs.rmSync(AGENT_PLIST, { force: true });
      return { installed: false, error: null };
    }
    fs.mkdirSync(path.dirname(AGENT_PLIST), { recursive: true });
    fs.writeFileSync(AGENT_PLIST, plist);
    await execFileAsync('/bin/launchctl', ['bootstrap', domain, AGENT_PLIST]);
    return { installed: true, error: null };
  } catch (err) {
    return { installed: false, error: `Could not install the renewal schedule: ${err.message}` };
  }
}

module.exports = {
  isWin,
  isMac,
  secretSet,
  secretGet,
  secretDelete,
  notify,
  sshBinary,
  supportsSshMux,
  syncSchedulerSync,
  syncSchedulerAsync,
};
