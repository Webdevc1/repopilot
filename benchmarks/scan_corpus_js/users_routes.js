const express = require('express');
const { findUserByEmail, findUserById } = require('./users_db');

const router = express.Router();

router.get('/users/by-email', async (req, res) => {
  res.json(await findUserByEmail(req.query.email));
});

router.get('/users/:id', async (req, res) => {
  res.json(await findUserById(req.params.id));
});

module.exports = router;
