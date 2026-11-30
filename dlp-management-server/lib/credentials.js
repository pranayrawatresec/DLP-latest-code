'use strict';
// Shared username+password check for every place a human proves who they are:
// the console login (routes/auth.js) and the endpoint "mark as sensitive" flow
// (agent/agentApp.js). One implementation so lockout, timing and audit behave
// identically on both paths.
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const pool = require('../db/pool');
const { audit } = require('./audit');

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MINUTES = 15;

// Compared against when the email is unknown, so response timing does not
// reveal whether an account exists.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), 12);

// Returns { user } for a valid, usable account, or { reason } (already audited).
// One generic failure to the caller for every rejection reason — callers must
// not reveal whether the account exists, is disabled, or is locked.
// `context` is extra audit detail (e.g. { ip } or { source, agentId }).
async function verifyCredentials(emailInput, password, context = {}) {
  const email = String(emailInput || '').trim().toLowerCase();
  const reject = async (reason) => {
    await audit(email, 'auth.login_failed', null, { reason, ...context });
    return { reason };
  };

  const { rows } = await pool.query(
    `select id, email, pw_hash, disabled, failed_attempts, locked_until
       from admin_users where email = $1`,
    [email]
  );
  const user = rows[0];

  if (!user) {
    await bcrypt.compare(String(password || ''), DUMMY_HASH); // equalize timing
    return reject('unknown_email');
  }
  if (user.disabled) return reject('account_disabled');
  if (user.locked_until && new Date(user.locked_until) > new Date()) {
    return reject('account_locked');
  }

  const ok = await bcrypt.compare(String(password || ''), user.pw_hash);
  if (!ok) {
    const attempts = user.failed_attempts + 1;
    if (attempts >= MAX_FAILED_ATTEMPTS) {
      await pool.query(
        `update admin_users set failed_attempts = 0,
                locked_until = now() + make_interval(mins => $2)
          where id = $1`,
        [user.id, LOCKOUT_MINUTES]
      );
      await audit(email, 'auth.lockout', null, {
        after_attempts: attempts,
        minutes: LOCKOUT_MINUTES,
        ...context,
      });
    } else {
      await pool.query('update admin_users set failed_attempts = $2 where id = $1', [
        user.id,
        attempts,
      ]);
    }
    return reject('wrong_password');
  }

  await pool.query(
    'update admin_users set failed_attempts = 0, locked_until = null where id = $1',
    [user.id]
  );
  return { user: { id: user.id, email: user.email } };
}

module.exports = { verifyCredentials, MAX_FAILED_ATTEMPTS, LOCKOUT_MINUTES };
