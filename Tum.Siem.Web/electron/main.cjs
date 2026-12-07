// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

const { app, BrowserWindow, ipcMain, Notification, shell } = require('electron');
const path = require('path');
const { pathToFileURL } = require('url');
const { allowedOrigins, isNavigationAllowed, windowOpenDecision, loadOrder } = require('./navigation-policy.cjs');

const devUrl = process.env.VITE_DEV_SERVER_URL || 'http://localhost:5173';
const backendUrl = process.env.SIEM_URL || 'http://localhost:5200';
const consoleOrigins = allowedOrigins(devUrl, backendUrl);
const packagedEntryPath = app.isPackaged ? path.join(process.resourcesPath, 'wwwroot', 'index.html') : null;
const packagedEntryUrl = packagedEntryPath ? pathToFileURL(packagedEntryPath).href : null;
const isConsoleUrl = (url) => isNavigationAllowed(url, consoleOrigins, packagedEntryUrl);

let mainWindow = null;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1024,
    minHeight: 700,
    title: 'TUM-OpenSIEM — Sovereign Cyber Defense Console',
    backgroundColor: '#030712',
    icon: path.join(__dirname, '../public/icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      nodeIntegration: false,
      contextIsolation: true,
      // The renderer displays attacker-influenced data (log payloads, rule text): keep it sandboxed. The preload only
      // uses contextBridge/ipcRenderer and process.platform, which a sandboxed preload can access.
      sandbox: true,
      webSecurity: true,
    },
    show: false,
  });

  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });

  // Never leave the console's own origins (or its packaged entry file), and never open extra Electron windows.
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!isConsoleUrl(url)) {
      event.preventDefault();
    }
  });
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (windowOpenDecision(url) === 'external') {
      shell.openExternal(url);
    }
    return { action: 'deny' };
  });

  // Load from the server's origin first, so the console's root-relative /api calls reach the backend; fall back in order.
  const [first, fallback] = loadOrder({ packagedEntryPath, devUrl, backendUrl });
  const load = (step) => (step.kind === 'file' ? mainWindow.loadFile(step.target) : mainWindow.loadURL(step.target));
  load(first).catch(() => load(fallback));

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

// Handle native OS Notifications
ipcMain.handle('show-notification', async (event, { title, body, isCritical } = {}) => {
  // Only the console itself may raise OS notifications.
  if (!isConsoleUrl(event.senderFrame?.url ?? '')) {
    return false;
  }

  if (Notification.isSupported()) {
    const notif = new Notification({
      title: String(title || 'TUM-OpenSIEM Security Alert').slice(0, 200),
      body: String(body || 'Threat alert detected').slice(0, 1000),
      urgency: isCritical ? 'critical' : 'normal',
      icon: path.join(__dirname, '../public/icon.png'),
    });
    notif.show();
    return true;
  }
  return false;
});

// App Lifecycle
app.whenReady().then(() => {
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
