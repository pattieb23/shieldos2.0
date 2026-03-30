const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('shieldOS', {

  // Window controls
  minimize: () => ipcRenderer.send('window-minimize'),
  maximize: () => ipcRenderer.send('window-maximize'),
  close:    () => ipcRenderer.send('window-close'),

  // System functions
  runScan:    () => ipcRenderer.invoke('run-scan'),
  cancelScan: () => ipcRenderer.invoke('cancel-scan'),
  getDrivers: () => ipcRenderer.invoke('get-drivers'),

  // Open a URL in the system's default browser
  openExternal: (url) => ipcRenderer.invoke('open-external', url),

  // Scan history  ← ADD THESE TWO
  saveScanHistory: (entry) => ipcRenderer.invoke('save-scan-history', entry),
  loadScanHistory: ()      => ipcRenderer.invoke('load-scan-history'),

  // Listen for scan progress updates (streaming from main process)
  onScanProgress: (callback) => {
    ipcRenderer.on('scan-progress', (event, data) => callback(data));
  },

  // Remove all scan-progress listeners (call when leaving scan page)
  offScanProgress: () => {
    ipcRenderer.removeAllListeners('scan-progress');
  }
});
