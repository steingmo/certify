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

    serverProc.stdout.on('data', (chunk) => {
      if (chunk.toString('utf8').includes('CERTIFY_READY')) finish();
    });
    serverProc.on('error', (err) => finish(err));
    serverProc.on('exit', (code) => {
      if (!settled) finish(new Error(`Local Certify backend exited (${code}).`));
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
ipcMain.handle('certify:config', () => ({
  url: serverUrl,
  token,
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
