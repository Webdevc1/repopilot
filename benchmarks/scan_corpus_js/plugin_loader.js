const express = require('express');
const vm = require('vm');

const app = express();

app.get('/plugins/load', (req, res) => {
  const plugin = require(`./plugins/${req.query.name}`);  // expect: CWE-95
  res.json(plugin.describe());
});

app.post('/sandbox', express.text(), (req, res) => {
  const out = vm.runInNewContext(req.body, { Math });  // expect: CWE-95
  res.json({ out });
});

app.post('/formula', express.json(), (req, res) => {
  const fn = new Function('x', 'return ' + req.body.formula);  // expect: CWE-95
  res.json({ y: fn(2) });
});

app.listen(3001);
