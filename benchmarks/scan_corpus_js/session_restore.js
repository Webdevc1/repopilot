const express = require('express');
const serialize = require('node-serialize');
const cookieParser = require('cookie-parser');

const app = express();
app.use(cookieParser());

app.get('/restore', (req, res) => {
  const prefs = serialize.unserialize(Buffer.from(req.cookies.prefs, 'base64').toString());  // expect: CWE-502
  res.json(prefs);
});

app.get('/theme', (req, res) => {
  const theme = JSON.parse(req.cookies.theme || '{}');
  res.json({ dark: theme.dark === true });
});

module.exports = app;
