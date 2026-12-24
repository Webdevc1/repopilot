const express = require('express');
const multer = require('multer');
const fs = require('fs');
const path = require('path');

const upload = multer({ dest: 'tmp/' });
const app = express();
const STORE = path.join(__dirname, 'store');

app.post('/upload', upload.single('photo'), (req, res) => {
  const dest = path.join(STORE, req.file.originalname);
  fs.renameSync(req.file.path, dest);  // expect: CWE-22
  res.sendStatus(201);
});

app.post('/upload-safe', upload.single('photo'), (req, res) => {
  const dest = path.join(STORE, path.basename(req.file.originalname));
  fs.renameSync(req.file.path, dest);
  res.sendStatus(201);
});

module.exports = app;
