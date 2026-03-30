const { app, BrowserWindow, ipcMain, shell } = require('electron');
const path = require('path');
const scanner = require('./system/scanner');
const drivers = require('./system/drivers');
const fs = require('fs');

let mainWindow;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 800,
    height: 600,
    minWidth: 760,
    minHeight: 560,
    frame: false,
    backgroundColor: '#1a1660',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    },
    icon: path.join(__dirname, 'public/icon.png')
  });

  mainWindow.loadFile(path.join(__dirname, 'public/index.html'));
  mainWindow.webContents.openDevTools();
}

app.whenReady().then(createWindow);

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

// ─── Window controls ───────────────────────────────────────
ipcMain.on('window-minimize', () => mainWindow.minimize());
ipcMain.on('window-maximize', () => {
  mainWindow.isMaximized() ? mainWindow.unmaximize() : mainWindow.maximize();
});
ipcMain.on('window-close', () => mainWindow.close());

// ─── Open URL in default system browser ───────────────────
ipcMain.handle('open-external', async (event, url) => {
  if (typeof url === 'string' && url.startsWith('https://')) {
    await shell.openExternal(url);
    return { ok: true };
  }
  return { ok: false, error: 'Invalid URL' };
});

// ─── System scan ──────────────────────────────────────────
ipcMain.handle('run-scan', async () => {
  return await scanner.runFullScan();
});

// Cancel an in-progress scan
ipcMain.handle('cancel-scan', async () => {
  scanner.cancelScan();
  return { ok: true };
});

// ─── Drivers ──────────────────────────────────────────────
ipcMain.handle('get-drivers', async () => {
  return await drivers.getDriverList();
});
// ─── Scan History ──────────────────────────────────────────
const historyPath = path.join(app.getPath('userData'), 'scan-history.json');

ipcMain.handle('save-scan-history', async (event, entry) => {
  try {
    let history = [];
    if (fs.existsSync(historyPath)) {
      history = JSON.parse(fs.readFileSync(historyPath, 'utf8'));
    }
    history.unshift(entry); // add newest at top
    if (history.length > 50) history = history.slice(0, 50); // keep last 50
    fs.writeFileSync(historyPath, JSON.stringify(history, null, 2));
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('load-scan-history', async () => {
  try {
    if (!fs.existsSync(historyPath)) return [];
    return JSON.parse(fs.readFileSync(historyPath, 'utf8'));
  } catch (err) {
    return [];
  }
});
