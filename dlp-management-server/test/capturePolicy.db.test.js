'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DEFAULT_POLICY, policyJson, readPolicyRow } = require('../lib/capturePolicy');

test('capture migration, versioned authority and reports work in isolated PostgreSQL transaction', { skip: process.env.DLP_CAPTURE_POLICY_DB_TEST !== '1' }, async () => {
  require('dotenv').config({ quiet: true });
  const { Client } = require('pg');
  const client = new Client({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 5000 });
  await client.connect();
  try {
    await client.query('begin');
    const schema = `test_capture_${crypto.randomBytes(8).toString('hex')}`;
    await client.query(`create schema ${schema}`);
    await client.query(`set local search_path to ${schema}`);
    await client.query('create table agents(id uuid primary key)');
    await client.query(fs.readFileSync(path.join(__dirname, '../migrations/029_capture_policy.sql'), 'utf8'));
    assert.equal(policyJson(await readPolicyRow(client)).managed, false);

    // The 029 constraints reject what the console saves now. This is the failure
    // 030 exists to remove, asserted against the real engine, not a mock.
    const wide = { ...DEFAULT_POLICY, mode: 'enforce', scope: 'sensitivity', protected_paths: [], unknown_action: 'allow' };
    await client.query('savepoint before030');
    await assert.rejects(client.query('update capture_policy set policy=$1::jsonb where id=1', [JSON.stringify(wide)]), /capture_policy_policy_check/);
    await client.query('rollback to savepoint before030'); await client.query('release savepoint before030');

    // A row written under 029 (four keys, one folder, enforce) -- what a live deployment holds.
    const legacy = { mode: 'enforce', protected_paths: ['c:\\dlp-capture-test'], poll_interval_ms: 1000, max_processes: 512 };
    await client.query('update capture_policy set policy=$1::jsonb, version=8 where id=1', [JSON.stringify(legacy)]);

    await client.query(fs.readFileSync(path.join(__dirname, '../migrations/030_capture_policy_scope.sql'), 'utf8'));

    // Expand only: the stored row is untouched and still valid, and reads as the
    // folder scope with the safe default, at the SAME version.
    assert.deepEqual((await client.query('select policy, version::text from capture_policy where id=1')).rows[0], { policy: legacy, version: '8' });
    const upgraded = policyJson(await readPolicyRow(client));
    assert.equal(upgraded.version, '8');
    assert.deepEqual(upgraded.policy, { mode: 'enforce', scope: 'directories', protected_paths: ['c:\\dlp-capture-test'], unknown_action: 'allow', containment: 'session_deny', poll_interval_ms: 1000, max_processes: 512 });

    // 031 is expand-only as well: the row is untouched and reads as the strict default.
    await client.query(fs.readFileSync(path.join(__dirname, '../migrations/031_capture_containment.sql'), 'utf8'));
    assert.deepEqual((await client.query('select policy, version::text from capture_policy where id=1')).rows[0], { policy: legacy, version: '8' });
    assert.equal(policyJson(await readPolicyRow(client)).policy.containment, 'session_deny');

    // Everything the console can now save is accepted...
    const accepted = [
      wide,
      { ...wide, mode: 'audit' },
      { ...wide, mode: 'off' },
      { ...wide, unknown_action: 'block' },
      { ...wide, containment: 'window_exclusion' },
      { ...wide, containment: 'session_deny' },
      { ...DEFAULT_POLICY, mode: 'enforce', scope: 'directories', protected_paths: ['c:\\dlp-capture-test'] },
      { ...DEFAULT_POLICY, mode: 'off', scope: 'directories', protected_paths: [] },
      legacy,
    ];
    for (const policy of accepted) {
      await client.query('update capture_policy set policy=$1::jsonb, version=version+1 where id=1', [JSON.stringify(policy)]);
      assert.deepEqual((await client.query('select policy from capture_policy where id=1')).rows[0].policy, policy);
    }
    // ...and the combinations the agent or the console would reject are refused here too.
    const rejected = [
      { ...wide, protected_paths: ['c:\\data'] },                                  // sensitivity scope carries no folders
      { ...wide, scope: 'directories' },                                           // folder scope, enforce, no folders
      { ...wide, mode: 'audit', scope: 'directories' },
      { ...wide, scope: 'everything' }, { ...wide, scope: null }, { ...wide, scope: 1 },
      { ...wide, unknown_action: 'maybe' }, { ...wide, unknown_action: null },
      { ...wide, containment: 'none' }, { ...wide, containment: null }, { ...wide, containment: 1 },
      { ...wide, mode: 'monitor' },
      { ...wide, sensitive_only: true },                                           // unknown key
      { ...legacy, protected_paths: [] },                                          // a four-key row still needs a folder when active
      { ...legacy, protected_paths: Array(17).fill('c:\\data') },
    ];
    for (const policy of rejected) {
      await client.query('savepoint refused');
      await assert.rejects(client.query('update capture_policy set policy=$1::jsonb where id=1', [JSON.stringify(policy)]), undefined, JSON.stringify(policy));
      await client.query('rollback to savepoint refused'); await client.query('release savepoint refused');
    }
    // The audit/ETag version contract is unchanged: 8 -> 8 + the saves above.
    assert.equal(policyJson(await readPolicyRow(client)).version, String(8 + accepted.length));
    await client.query('update capture_policy set policy=$1::jsonb, version=1 where id=1', [JSON.stringify(DEFAULT_POLICY)]);
    await client.query('update capture_policy set updated_by=null where id=1');
    for (const mode of ['audit', 'enforce', 'off']) {
      const policy = { ...DEFAULT_POLICY, mode, scope: 'directories', protected_paths: ['c:\\dlp-capture-test'] };
      await client.query('update capture_policy set policy=$1::jsonb, version=version+1, updated_by=$2 where id=1', [JSON.stringify(policy), 'test-author']);
      assert.deepEqual(policyJson(await readPolicyRow(client)).policy, policy);
    }
    assert.equal(policyJson(await readPolicyRow(client)).version, '4');
    // A null in ANY of the seven keys is refused.
    for (const field of Object.keys(DEFAULT_POLICY)) {
      await client.query('savepoint bad');
      const policy = { ...DEFAULT_POLICY, [field]: null };
      await assert.rejects(client.query('update capture_policy set policy=$1::jsonb where id=1', [JSON.stringify(policy)]));
      await client.query('rollback to savepoint bad'); await client.query('release savepoint bad');
    }
    const id = crypto.randomUUID();
    await client.query('insert into agents(id) values($1)', [id]);
    await client.query('insert into agent_capture_status(agent_id,report) values($1,$2::jsonb)', [id, JSON.stringify({ mode: 'audit' })]);
    assert.equal((await client.query('select count(*)::int as n from agent_capture_status')).rows[0].n, 1);
    await client.query('delete from agents where id=$1', [id]);
    assert.equal((await client.query('select count(*)::int as n from agent_capture_status')).rows[0].n, 0);
  } finally { await client.query('rollback'); await client.end(); }
});
