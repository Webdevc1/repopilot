const express = require('express');
const escapeStringRegexp = require('escape-string-regexp');

const app = express();
const names = ['alice', 'bob', 'carol'];

app.get('/filter', (req, res) => {
  const re = new RegExp(req.query.pattern, 'i');  // expect: CWE-1333
  res.json(names.filter((n) => re.test(n)));
});

app.get('/find', (req, res) => {
  const re = new RegExp(escapeStringRegexp(req.query.text), 'i');
  res.json(names.filter((n) => re.test(n)));
});

module.exports = app;
