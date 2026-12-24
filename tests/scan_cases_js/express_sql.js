const express = require('express');
const mysql = require('mysql');
const sqlite3 = require('sqlite3');
const db = new sqlite3.Database('app.db');
const pool = mysql.createPool({ host: 'localhost' });
const router = express.Router();

router.get('/user', (req, res) => {
  pool.query("SELECT * FROM users WHERE name = '" + req.query.name + "'", (err, rows) => res.json(rows));  // expect: CWE-89
});

router.get('/item/:id', (req, res) => {
  const sql = `SELECT * FROM items WHERE id = ${req.params.id}`;
  db.all(sql, (err, rows) => res.json(rows));  // expect: CWE-89
});

router.get('/safe', (req, res) => {
  pool.query('SELECT * FROM users WHERE name = ?', [req.query.name], (err, rows) => res.json(rows));
  db.get('SELECT * FROM items WHERE id = ?', req.query.id, () => {});
});

router.get('/escaped', (req, res) => {
  pool.query('SELECT * FROM users WHERE name = ' + mysql.escape(req.query.name), () => {});
});

router.get('/cache', (req, res) => {
  const cache = new Map();
  res.json(cache.get(req.query.key));
});

module.exports = router;
