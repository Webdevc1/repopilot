import Koa from 'koa';
import { WebSocketServer } from 'ws';
import { execSync } from 'node:child_process';
import * as fs from 'fs';

const app = new Koa();

app.use(async (ctx) => {
  const file: string = ctx.request.body.path as string;
  ctx.body = fs.readFileSync(file);  // expect: CWE-22
});

const wss = new WebSocketServer({ port: 8081 });
wss.on('connection', (socket) => {
  socket.on('message', (data: Buffer) => {
    const msg = JSON.parse(data.toString());
    execSync('notify-send ' + msg.text);  // expect: CWE-78
  });
});

function isSafeName(s: string): boolean {
  return /^[a-z0-9_-]+$/.test(s);
}

export function runTool(name: string) {
  if (!isSafeName(name)) {
    throw new Error('bad name');
  }
  execSync(`tools/${name}`);
}

export function regexOnly(input: string) {
  if (/^[a-z]+$/.test(input)) {
    execSync('say ' + input);
  }
}
