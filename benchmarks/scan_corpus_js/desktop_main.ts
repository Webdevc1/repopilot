import { app, BrowserWindow, ipcMain, shell } from 'electron';
import { execSync } from 'child_process';
import { promises as fsp } from 'fs';

let win: BrowserWindow;

app.whenReady().then(() => {
  win = new BrowserWindow({
    webPreferences: { preload: `${__dirname}/preload.js`, webSecurity: false },  // expect: CWE-693
  });
});

ipcMain.handle('run-script', (_e, script: string) => {
  return execSync(script).toString();  // expect: CWE-78
});

ipcMain.handle('read-file', async (_e, p: string) => {
  return fsp.readFile(p, 'utf8');  // expect: CWE-22
});

ipcMain.on('open-url', (_e, url: string) => {
  if (url.startsWith('https://')) {
    shell.openExternal(url);
  }
});
