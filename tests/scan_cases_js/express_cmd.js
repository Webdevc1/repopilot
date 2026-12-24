const express = require('express');
const { exec, execFile, spawn } = require('child_process');
const cp = require('node:child_process');
const util = require('util');
const execAsync = util.promisify(exec);

const app = express();
const ALLOWED = ['status', 'uptime'];

app.get('/ping', (req, res) => {
  const host = req.query.host;
  exec('ping -c 1 ' + host, (err, out) => res.send('done'));  // expect: CWE-78
});

app.post('/convert', async (req, res) => {
  const { name } = req.body;
  await execAsync(`convert uploads/${name} out.png`);  // expect: CWE-78
  res.json({ ok: true });
});

app.get('/git', (req, res) => {
  // safe: no shell, the value is one argument
  execFile('git', ['log', '--author', req.query.author], () => res.end());
  spawn('ls', ['-la', req.query.dir]);
});

app.get('/shell', (req, res) => {
  spawn('sh', ['-c', req.query.cmd]);  // expect: CWE-78
  cp.spawn(req.query.prog, []);  // expect: CWE-78
  cp.execSync('echo ' + req.query.msg, { stdio: 'inherit' });  // expect: CWE-78
});

app.get('/allowed', (req, res) => {
  const action = req.query.action;
  if (!ALLOWED.includes(action)) {
    return res.status(400).send('no');
  }
  exec('systemctl ' + action);
});

app.get('/number', (req, res) => {
  const n = parseInt(req.query.n, 10);
  exec('seq ' + n);
});

app.listen(3000);
