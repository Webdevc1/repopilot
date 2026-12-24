const express = require('express');
const router = express.Router();
const SAFE_RETURN = new Set(['/', '/dashboard', '/settings']);

router.post('/login', (req, res) => {
  const returnTo = req.query.returnTo;
  res.redirect(returnTo || '/');  // expect: CWE-601
});

router.post('/login2', (req, res) => {
  const returnTo = req.query.returnTo;
  if (SAFE_RETURN.has(returnTo)) {
    return res.redirect(returnTo);
  }
  res.redirect('/');
});

router.get('/logout', (req, res) => {
  res.redirect(302, `/goodbye?user=${encodeURIComponent(req.query.user)}`);
});

module.exports = router;
