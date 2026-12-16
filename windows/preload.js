const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('certify', {
  request: (route, body, method) => ipcRenderer.invoke('certify:request', route, body, method),
  onProgress: callback => { ipcRenderer.on('certify:progress', (_event, line) => callback(line)); },
  getConfig: () => ipcRenderer.invoke('certify:config'),
  chooseFile: (folder = false) => ipcRenderer.invoke('certify:choose-file', { folder }),
  saveFile: (defaultPath) => ipcRenderer.invoke('certify:save-file', { defaultPath }),
  writeText: (filePath, content) => ipcRenderer.invoke('certify:write-text', { filePath, content }),
  copyCSR: request => ipcRenderer.invoke('certify:copy-csr', request),
  showFile: (targetPath) => ipcRenderer.invoke('certify:show-file', targetPath),
  setTraySummary: (summary) => ipcRenderer.send('certify:tray-summary', summary),
  checkUpdates: () => ipcRenderer.invoke('certify:check-updates'),
});
