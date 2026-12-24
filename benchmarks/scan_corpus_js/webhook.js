const express = require('express');
const got = require('got');

const app = express();
app.use(express.json());

app.post('/hooks/register', async (req, res) => {
  const { callbackUrl } = req.body;
  await got.post(callbackUrl, { json: { hello: true } });  // expect: CWE-918
  res.sendStatus(201);
});

app.get('/status/:service', async (req, res) => {
  const r = await got(`https://status.internal.example/api/${req.params.service}`);
  res.json(JSON.parse(r.body));
});

app.listen(4000);
