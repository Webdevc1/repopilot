const express = require('express');
const axios = require('axios');
const escapeHtml = require('escape-html');

const app = express();

app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');  // expect: CWE-79
});

app.get('/hello-safe', (req, res) => {
  res.send('<h1>Hello ' + escapeHtml(req.query.name) + '</h1>');
  res.json({ name: req.query.name });
});

app.get('/go', (req, res) => {
  res.redirect(req.query.next);  // expect: CWE-601
});

app.get('/profile', (req, res) => {
  res.redirect('/users/' + req.query.id);
});

app.get('/proxy', async (req, res) => {
  const r = await axios.get(req.query.url);  // expect: CWE-918
  const s = await fetch(`https://api.weather.example/v1?city=${req.query.city}`);
  res.json([r.data, await s.json()]);
});

app.post('/calc', (req, res) => {
  const result = eval(req.body.expression);  // expect: CWE-95
  res.json({ result });
});

app.get('/search', (req, res) => {
  const re = new RegExp(req.query.q);  // expect: CWE-1333
  res.json(['a', 'b'].filter(x => re.test(x)));
});

app.listen(80);
