const express = require('express');
const app = express();
const comments = [];

app.post('/comments', express.urlencoded({ extended: false }), (req, res) => {
  comments.push(req.body.text);
  res.write('<p>Thanks, ' + req.body.author + '!</p>');  // expect: CWE-79
  res.end();
});

app.get('/comments', (req, res) => {
  res.render('comments', { comments, filter: req.query.filter });
});

module.exports = app;
