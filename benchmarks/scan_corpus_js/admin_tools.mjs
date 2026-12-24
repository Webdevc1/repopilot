import express from 'express';
import { exec, execFile } from 'node:child_process';

const app = express();
app.use(express.json());

app.post('/admin/restart', (req, res) => {
  const service = req.body.service;
  exec(`sudo systemctl restart ${service}`, (err) => {  // expect: CWE-78
    res.json({ ok: !err });
  });
});

app.post('/admin/logs', (req, res) => {
  execFile('journalctl', ['-u', req.body.service, '-n', '100'], (err, out) => {
    res.type('text').send(out);
  });
});

app.listen(9000);
