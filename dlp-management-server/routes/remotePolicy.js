'use strict';
const express = require('express');
const pool = require('../db/pool');
const { writeChainEntry, AUDIT_CHAIN_LOCK } = require('../lib/audit');
const { requireAuth } = require('../middleware/auth');
const { requirePermission } = require('../lib/rbac');
const { validatePolicy, policyJson, parseIfMatch, readPolicyRow, RemotePolicyUnavailableError } = require('../lib/remotePolicy');

const router = express.Router();
router.use(requireAuth);
router.get('/', requirePermission('remote_policy:read'), async (req, res, next) => {
  try {
    const result = policyJson(await readPolicyRow(pool));
    res.set('ETag', `"${result.version}"`).set('Cache-Control', 'no-store').json(result);
  } catch (error) {
    if (error instanceof RemotePolicyUnavailableError) return res.set('Cache-Control', 'no-store').status(503).json({ error: error.message });
    next(error);
  }
});

router.put('/', requirePermission('remote_policy:write'), async (req, res, next) => {
  const checked = validatePolicy(req.body);
  if (!checked.ok) return res.status(400).json({ error: checked.error });
  if (req.get('If-Match') === undefined) return res.status(428).json({ error: 'If-Match policy version is required; reload the policy first' });
  const expected = parseIfMatch(req.get('If-Match'));
  if (expected === null) return res.status(400).json({ error: 'If-Match must contain the quoted policy version' });
  let client;
  try {
    client = await pool.connect();
    await client.query('begin');
    await client.query('select pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK]);
    const current = await readPolicyRow(client, true);
    if (String(current.version) !== expected) {
      await client.query('rollback');
      return res.status(412).json({ error: 'remote policy changed; reload before saving' });
    }
    const { rows } = await client.query(
      `update remote_policy set policy=$1::jsonb, version=version+1, updated_by=$2, updated_at=now()
       where id=1 returning *`, [JSON.stringify(checked.policy), req.user.email]);
    const result = policyJson(rows[0]);
    await writeChainEntry(client, req.user.email, 'remote_policy.update', 'global', {
      previousVersion: expected, version: result.version, policy: result.policy,
    });
    await client.query('commit');
    res.set('ETag', `"${result.version}"`).set('Cache-Control', 'no-store').json(result);
  } catch (error) {
    if (client) { try { await client.query('rollback'); } catch (_) { /* preserve original error */ } }
    if (error instanceof RemotePolicyUnavailableError) return res.set('Cache-Control', 'no-store').status(503).json({ error: error.message });
    next(error);
  } finally { if (client) client.release(); }
});
module.exports = router;
