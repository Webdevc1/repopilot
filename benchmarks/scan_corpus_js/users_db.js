const { Pool } = require('pg');
const pool = new Pool();

async function findUserByEmail(email) {
  const q = "SELECT id, name FROM users WHERE email = '" + email + "'";
  return (await pool.query(q)).rows[0];  // expect: CWE-89
}

async function findUserById(id) {
  return (await pool.query('SELECT id, name FROM users WHERE id = $1', [id])).rows[0];
}

module.exports = { findUserByEmail, findUserById };
