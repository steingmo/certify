const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('certify', {
  getConfig: () => ipcRenderer.invoke('certify:config'),
  chooseFile: (folder = false) => ipcRenderer.invoke('certify:choose-file', { folder }),
  saveFile: (defaultPath) => ipcRenderer.invoke('certify:save-file', { defaultPath }),
  writeText: (filePath, content) => ipcRenderer.invoke('certify:write-text', { filePath, content }),
  showFile: (targetPath) => ipcRenderer.invoke('certify:show-file', targetPath),
  setTraySummary: (summary) => ipcRenderer.send('certify:tray-summary', summary),
  checkUpdates: () => ipcRenderer.invoke('certify:check-updates'),
});
