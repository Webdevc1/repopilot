const { app, BrowserWindow, ipcMain, shell } = require('electron');
const { exec } = require('child_process');
const fs = require('fs');

function createWindow() {
  const win = new BrowserWindow({
    width: 800,
    webPreferences: {
      nodeIntegration: true,  // expect: CWE-693
      contextIsolation: false,  // expect: CWE-693
    },
  });
  win.loadFile('index.html');
}

const safeWindow = () => new BrowserWindow({ webPreferences: { contextIsolation: true, sandbox: true } });

ipcMain.handle('open-app', async (event, appName) => {
  exec(`start ${appName}`);  // expect: CWE-78
});

ipcMain.on('open-link', (event, url) => {
  shell.openExternal(url);  // expect: CWE-78
});

ipcMain.handle('save-note', (event, name, text) => {
  fs.writeFileSync(`notes/${name}.txt`, text);  // expect: CWE-22
});

ipcMain.handle('open-docs', () => shell.openExternal('https://example.com/docs'));

app.whenReady().then(createWindow);
