const express = require('express');
const { backup, quoteless, readUserFile, getNext } = require('./helpers_lib');

const app = express();

app.post('/backup', (req, res) => {
  backup(quoteless(req.body.folder));
  res.send('ok');
});

app.get('/file', (req, res) => {
  res.type('text').send(readUserFile(req.query.name));
});

app.get('/login', (req, res) => {
  res.redirect(getNext(req));  // expect: CWE-601
});

app.post('/fixed', (req, res) => {
  backup('/home/app/data');
  res.send('ok');
});
