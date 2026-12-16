const { app, BrowserWindow, Tray, Menu, ipcMain, dialog, shell, nativeImage } = require('electron');
const path = require('node:path');
const fs = require('node:fs');
const net = require('node:net');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

let autoUpdater = null;
try { ({ autoUpdater } = require('electron-updater')); } catch {}

const token = crypto.randomUUID() + crypto.randomUUID();
let mainWindow = null;
let tray = null;
let serverProc = null;
let serverUrl = null;
let isQuitting = false;
let traySummary = 'Starting Certify…';

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function getServerPath() {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'server', 'server.js');
  }
  return path.join(__dirname, '..', 'server', 'server.js');
}

function getIconPath() {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'icon.png');
  }
  return path.join(__dirname, 'icon.png');
}

async function startBackend() {
  const port = await getFreePort();
  const dataDir = process.env.CERTIFY_TEST_DIR || path.join(app.getPath('appData'), 'Certify');
  fs.mkdirSync(dataDir, { recursive: true });

  const serverScript = getServerPath();
  const env = {
    ...process.env,
    ELECTRON_RUN_AS_NODE: '1',
    CERTIFY_SESSION: token,
    CERTIFY_DATA_DIR: dataDir,
    PORT: String(port),
  };
  if (process.env.CERTIFY_TEST_DIR) env.CERTIFY_NO_SCHEDULER = '1';

  const target = `http://127.0.0.1:${port}`;
  serverProc = spawn(process.execPath, [serverScript], {
    cwd: dataDir,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });

  await new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      err ? reject(err) : resolve();
    };
    const timer = setTimeout(() => finish(new Error('Timed out waiting for local Certify backend.')), 20000);

    let reason = '';
    let output = '';
    serverProc.stderr.on('data', chunk => {
      if (settled) return;
      // Surface only missing package names and error codes, never raw stderr.
      const line = chunk.toString('utf8');
      const missing = line.match(/Cannot find module '([@a-zA-Z0-9_./-]+)'/);
      const code = line.match(/\b(?:EADDRINUSE|EACCES|EPERM|ENOSPC|ERR_UNKNOWN_BUILTIN_MODULE)\b/);
      if (missing) reason = ' Missing module ' + missing[1] + '. Reinstall Certify.';
      else if (code) reason = ' ' + code[0] + '.';
    });
    serverProc.stdout.on('data', (chunk) => {
      output = (output + chunk.toString('utf8')).slice(-1024);
      if (output.includes('CERTIFY_READY')) finish();
    });
    serverProc.on('error', (err) => finish(err));
    serverProc.on('close', (code) => {
      if (!settled) finish(new Error(`Local Certify backend exited (${code}).${reason}`));
    });
  });

  serverUrl = target;
}

function stopBackend() {
  if (serverProc) {
    try { serverProc.kill(); } catch {}
    serverProc = null;
  }
}

function showMainWindow() {
  if (!mainWindow) return;
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

function rebuildTrayMenu() {
  if (!tray) return;
  const menu = Menu.buildFromTemplate([
    { label: traySummary, enabled: false },
    { type: 'separator' },
    { label: 'Show Certify', click: showMainWindow },
    {
      label: 'Check for Updates…',
      click: () => checkForUpdates(true),
    },
    { type: 'separator' },
    {
      label: 'Quit Certify',
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setToolTip(`Certify — ${traySummary}`);
  tray.setContextMenu(menu);
}

function createTray() {
  const iconPath = getIconPath();
  const img = fs.existsSync(iconPath)
    ? nativeImage.createFromPath(iconPath).resize({ width: 16, height: 16 })
    : nativeImage.createEmpty();
  tray = new Tray(img);
  tray.on('double-click', showMainWindow);
  tray.on('click', showMainWindow);
  rebuildTrayMenu();
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1120,
    height: 780,
    minWidth: 920,
    minHeight: 640,
    title: 'Certify',
    icon: getIconPath(),
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));

  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      e.preventDefault();
      mainWindow.hide();
    }
  });
}

async function checkForUpdates(interactive = false) {
  if (!autoUpdater || !app.isPackaged) {
    if (interactive && mainWindow) {
      dialog.showMessageBox(mainWindow, {
        type: 'info',
        title: 'Certify Updates',
        message: 'Automatic updates are available in packaged Windows releases.',
      });
    }
    return;
  }
  try {
    const result = await autoUpdater.checkForUpdatesAndNotify();
    if (interactive && !result?.updateInfo?.version && mainWindow) {
      dialog.showMessageBox(mainWindow, {
        type: 'info',
        title: 'Certify Updates',
        message: `Certify ${app.getVersion()} is up to date.`,
      });
    }
  } catch (err) {
    if (interactive && mainWindow) {
      dialog.showMessageBox(mainWindow, {
        type: 'warning',
        title: 'Certify Updates',
        message: 'Could not check for updates: ' + err.message,
      });
    }
  }
}

/* --------------------------------------------------------------- IPC */
// Keep the loopback session in the main process. A file:// renderer
// cannot perform an authenticated cross-origin fetch to the local server.
async function requestBackend(route, body, method) {
  if (!/^[a-zA-Z0-9_?=&/-]+$/.test(route) || ![null, 'GET', 'POST', 'DELETE'].includes(method)) throw new Error('Invalid local request.');
  const headers = { Authorization: 'Bearer ' + token };
  if (body !== null) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${serverUrl}/api/${route}`, {
    method: method || (body === null ? 'GET' : 'POST'),
    redirect: 'error',
    headers,
    body: body === null ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  if (data.jobId) return streamJob(data.jobId);
  return data;
}

async function streamJob(jobId) {
  const res = await fetch(`${serverUrl}/api/jobs/${jobId}/stream`, {
    redirect: 'error',
    headers: { Authorization: 'Bearer ' + token },
  });
  if (!res.ok || !res.body) throw new Error('Could not stream job progress.');
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let idx;
    while ((idx = buf.indexOf('\n\n')) !== -1) {
      const frame = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 2);
      if (!frame.startsWith('data:')) continue;
      const job = JSON.parse(frame.slice(5).trim());
      if (job.log?.length) {
        mainWindow.webContents.send('certify:progress', job.log[job.log.length - 1]);
      }
      if (job.status === 'error') throw new Error(job.error || 'Operation failed.');
      if (job.status === 'done') return job.result || {};
    }
  }
  throw new Error('Job progress stream closed unexpectedly.');
}

ipcMain.handle('certify:request', async (event, route, body, method) => {
  if (event.senderFrame !== mainWindow?.webContents.mainFrame) throw new Error('Unknown window.');
  try { return { data: await requestBackend(route, body, method) }; }
  catch (err) { return { error: err.message }; }
});

ipcMain.handle('certify:config', () => ({
  version: app.getVersion(),
  platform: process.platform,
}));

ipcMain.handle('certify:choose-file', async (_e, { folder = false } = {}) => {
  const res = await dialog.showOpenDialog(mainWindow, {
    properties: folder ? ['openDirectory', 'createDirectory'] : ['openFile'],
  });
  return res.canceled ? null : res.filePaths[0];
});

ipcMain.handle('certify:save-file', async (_e, { defaultPath = 'certify-export.csv' } = {}) => {
  const res = await dialog.showSaveDialog(mainWindow, { defaultPath });
  return res.canceled ? null : res.filePath;
});

ipcMain.handle('certify:write-text', async (_e, { filePath, content }) => {
  if (!filePath) return false;
  fs.writeFileSync(filePath, String(content || ''), 'utf8');
  return true;
});

ipcMain.handle('certify:copy-csr', (_event, request) => {
  if (typeof request !== 'string' || !/^-----BEGIN CERTIFICATE REQUEST-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\s*$/.test(request)) {
    throw new Error('Invalid signing request.');
  }
  require('electron').clipboard.writeText(request);
});

ipcMain.handle('certify:show-file', (_e, targetPath) => {
  if (targetPath) shell.showItemInFolder(targetPath);
});

ipcMain.on('certify:tray-summary', (_e, summary) => {
  traySummary = String(summary || 'Certify');
  rebuildTrayMenu();
});

ipcMain.handle('certify:check-updates', () => checkForUpdates(true));

/* --------------------------------------------------------- Lifecycle */
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', showMainWindow);

  app.whenReady().then(async () => {
    try {
      await startBackend();
      createWindow();
      createTray();
      setTimeout(() => checkForUpdates(false), 15000);
    } catch (err) {
      dialog.showErrorBox('Certify Failed to Start', err.message);
      app.quit();
    }
  });

  app.on('before-quit', () => {
    isQuitting = true;
    stopBackend();
  });

  app.on('window-all-closed', () => {
    // Keep running in system tray until Quit is chosen.
  });
}
