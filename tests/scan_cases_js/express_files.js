const express = require('express');
const fs = require('fs');
const path = require('path');
const { readFile } = require('fs/promises');

const app = express();
const ROOT = path.join(__dirname, 'public');

app.get('/download', (req, res) => {
  const file = path.join(__dirname, 'uploads', req.query.file);
  res.sendFile(file);  // expect: CWE-22
});

app.get('/read', async (req, res) => {
  const data = await readFile('data/' + req.params.name, 'utf8');  // expect: CWE-22
  res.type('text').send(data);
});

app.get('/delete/:name', (req, res) => {
  fs.unlinkSync(path.resolve('tmp', req.params.name));  // expect: CWE-22
  res.sendStatus(204);
});

app.get('/static', (req, res) => {
  res.sendFile(req.query.name, { root: ROOT });
  fs.readFileSync(path.join(ROOT, path.basename(req.query.name)));
});

app.get('/contained', (req, res) => {
  const full = path.resolve(ROOT, req.query.p);
  if (!full.startsWith(ROOT)) {
    return res.sendStatus(403);
  }
  fs.createReadStream(full).pipe(res);
});

app.listen(8080);
