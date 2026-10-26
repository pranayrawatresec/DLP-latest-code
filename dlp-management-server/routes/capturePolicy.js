'use strict';
const express = require('express');
const pool = require('../db/pool');
const { writeChainEntry, AUDIT_CHAIN_LOCK } = require('../lib/audit');
const { requireAuth } = require('../middleware/auth');
const { requirePermission } = require('../lib/rbac');
const { validatePolicy, policyJson, parseIfMatch, readPolicyRow, CapturePolicyUnavailableError } = require('../lib/capturePolicy');
const router = express.Router();
router.use(requireAuth);

router.get('/', requirePermission('capture_policy:read'), async (req, res, next) => {
  try {
    const result = policyJson(await readPolicyRow(pool));
    res.set('ETag', `"${result.version}"`).set('Cache-Control', 'no-store').json(result);
  } catch (error) {
    if (error instanceof CapturePolicyUnavailableError) return res.status(503).json({ error: error.message });
    next(error);
  }
});

router.get('/endpoints', requirePermission('capture_policy:read'), async (req, res, next) => {
  try {
    const { rows } = await pool.query(`select a.id, a.hostname, a.status, a.agent_version,
      s.report, s.received_at, coalesce(s.received_at >= now() - interval '45 seconds', false) as recent
      from agents a left join agent_capture_status s on s.agent_id=a.id
      where a.status <> 'retired' order by a.hostname, a.id`);
    res.set('Cache-Control', 'no-store').json(rows);
  } catch (error) {
    if (error.code === '42P01') return res.status(503).json({ error: 'Capture status is not initialized. Apply the server database migrations.' });
    next(error);
  }
});

router.put('/', requirePermission('capture_policy:write'), async (req, res, next) => {
  const checked = validatePolicy(req.body);
  if (!checked.ok) return res.status(400).json({ error: checked.error });
  if (req.get('If-Match') === undefined) return res.status(428).json({ error: 'Reload the policy before saving; If-Match is required' });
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
      return res.status(412).json({ error: 'Capture policy changed. Reload before saving.' });
    }
    const { rows } = await client.query(`update capture_policy set policy=$1::jsonb,
      version=version+1, updated_by=$2, updated_at=now() where id=1 returning *`, [JSON.stringify(checked.policy), req.user.email]);
    const result = policyJson(rows[0]);
    await writeChainEntry(client, req.user.email, 'capture_policy.update', 'global', { previousVersion: expected, version: result.version, policy: result.policy });
    await client.query('commit');
    res.set('ETag', `"${result.version}"`).set('Cache-Control', 'no-store').json(result);
  } catch (error) {
    if (client) { try { await client.query('rollback'); } catch (_) { /* preserve original error */ } }
    if (error instanceof CapturePolicyUnavailableError) return res.status(503).json({ error: error.message });
    // validatePolicy has already accepted this body, so a CHECK violation here can
    // only mean the table's constraints are older than the server (migration 030
    // not applied). Say that instead of an opaque 500.
    if (error.code === '23514') return res.status(503).json({ error: 'The capture policy database schema is out of date. Apply the server database migrations (npm run migrate).' });
    next(error);
  } finally { if (client) client.release(); }
});
module.exports = router;
