const express = require('express');
const crypto = require('crypto');
const pool = require('../db/pool');
const { audit } = require('../lib/audit');
const { verifyCredentials } = require('../lib/credentials');
const { requireAuth, hashToken, SESSION_COOKIE } = require('../middleware/auth');

const router = express.Router();

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12h absolute lifetime
// POST /api/auth/login  { email, password }
router.post('/login', async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!email || !password) {
      return res.status(400).json({ error: 'email and password required' });
    }

    const result = await verifyCredentials(email, password, { ip: req.ip });
    if (!result.user) return res.status(401).json({ error: 'invalid credentials' });
    const user = result.user;

    // Success: mint session.
    const token = crypto.randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
    await pool.query(
      `insert into sessions (token_hash, user_id, expires_at, ip, user_agent)
       values ($1, $2, $3, $4, $5)`,
      [hashToken(token), user.id, expiresAt, req.ip, req.get('user-agent') || null]
    );
    await audit(email, 'auth.login', null, { ip: req.ip });

    res.cookie(SESSION_COOKIE, token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production',
      maxAge: SESSION_TTL_MS,
      path: '/',
    });

    const rolesRes = await pool.query(
      `select r.name from user_roles ur join roles r on r.id = ur.role_id
        where ur.user_id = $1 order by r.name`,
      [user.id]
    );
    res.json({
      email: user.email,
      roles: rolesRes.rows.map((r) => r.name),
      expiresAt: expiresAt.toISOString(),
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/auth/logout
router.post('/logout', requireAuth, async (req, res, next) => {
  try {
    await pool.query('delete from sessions where token_hash = $1', [
      req.user.sessionTokenHash,
    ]);
    await audit(req.user.email, 'auth.logout');
    res.clearCookie(SESSION_COOKIE);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

// GET /api/auth/me
router.get('/me', requireAuth, (req, res) => {
  res.json({
    id: req.user.id,
    email: req.user.email,
    displayName: req.user.displayName,
    roles: req.user.roles,
    permissions: req.user.permissions,
  });
});

module.exports = router;
