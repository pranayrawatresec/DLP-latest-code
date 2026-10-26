'use strict';
// Opt-in real PostgreSQL verification. Every object and row lives in a unique
// schema inside one rolled-back transaction; public policy and schema_migrations
// are never changed. Run with DLP_REMOTE_POLICY_DB_TEST=1.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DEFAULT_POLICY, policyJson, readPolicyRow } = require('../lib/remotePolicy');

test('remote migration is independent, defaults Off and enforces database invariants', {
  skip: process.env.DLP_REMOTE_POLICY_DB_TEST !== '1',
}, async () => {
  const pool = require('../db/pool');
  let client;
  const schema = `remote_policy_test_${crypto.randomBytes(8).toString('hex')}`;
  try {
    client = await pool.connect();
    await client.query('begin');
    await client.query("set local lock_timeout = '3s'");
    await client.query("set local statement_timeout = '5s'");
    await client.query(`create schema "${schema}"`);
    await client.query(`set local search_path = "${schema}"`);
    const migration = fs.readFileSync(path.join(__dirname, '../migrations/025_remote_policy.sql'), 'utf8');
    await client.query(migration);
    const legacy = await readPolicyRow(client);
    assert.equal(policyJson(legacy).policy.scope, 'selected_directories');
    const scopeMigration = fs.readFileSync(path.join(__dirname, '../migrations/026_remote_file_scope.sql'), 'utf8');
    await client.query('savepoint authored_legacy');
    const authored = { ...legacy.policy, mode: 'enforce', protected_paths: ['d:\\existing'], tool_paths: ['c:\\tools\\remote.exe'] };
    await client.query("update remote_policy set policy=$1::jsonb, version=9, updated_by='existing-author' where id=1", [JSON.stringify(authored)]);
    await client.query(scopeMigration);
    const preserved = policyJson(await readPolicyRow(client));
    assert.equal(preserved.version, '10');
    assert.equal(preserved.policy.scope, 'selected_directories');
    assert.equal(preserved.policy.unknown_action, 'block');
    assert.deepEqual(preserved.policy.protected_paths, authored.protected_paths);
    assert.equal(preserved.policy.mode, 'enforce');
    await client.query('rollback to savepoint authored_legacy');
    await client.query(scopeMigration);
    const original = policyJson(await readPolicyRow(client));
    assert.deepEqual(original.policy, DEFAULT_POLICY);
    assert.equal(original.version, '2');
    assert.equal(original.scope, 'global');

    const admissionMigration = fs.readFileSync(path.join(__dirname, '../migrations/027_remote_allow_connections.sql'), 'utf8');
    const preTriggerDefault = { ...DEFAULT_POLICY }; delete preTriggerDefault.trigger;
    const allowConnections = { ...preTriggerDefault, mode: 'enforce', admission: 'allow_connections', tool_paths: ['c:\\tools\\remote.exe'] };
    await client.query('savepoint admission_unavailable');
    await assert.rejects(
      client.query('update remote_policy set policy=$1::jsonb where id=1', [JSON.stringify(allowConnections)]),
      error => error.code === '23514' && error.constraint === 'remote_policy_document_check',
    );
    await client.query('rollback to savepoint admission_unavailable');
    await client.query('release savepoint admission_unavailable');
    // Upgrade an authored, enforcing legacy admission policy: no record or
    // default should change merely because another admission value is accepted.
    await client.query('savepoint admission_preservation');
    const configured = { ...preTriggerDefault, mode: 'enforce', tool_paths: ['c:\\tools\\remote.exe'] };
    await client.query("update remote_policy set policy=$1::jsonb, version=42, updated_by='existing-author' where id=1", [JSON.stringify(configured)]);
    const beforeAdmission = await readPolicyRow(client);
    const defaultQuery = `select pg_get_expr(adbin,adrelid) as expression from pg_attrdef
      where adrelid='remote_policy'::regclass and adnum=(select attnum from pg_attribute
      where attrelid='remote_policy'::regclass and attname='policy')`;
    const beforeDefault = (await client.query(defaultQuery)).rows;
    await client.query(admissionMigration);
    assert.deepEqual(await readPolicyRow(client), beforeAdmission);
    assert.deepEqual((await client.query(defaultQuery)).rows, beforeDefault);
    for (const mode of ['off', 'audit', 'enforce']) {
      const policy = { ...allowConnections, mode };
      await client.query('update remote_policy set policy=$1::jsonb where id=1', [JSON.stringify(policy)]);
      assert.deepEqual(policyJson(await readPolicyRow(client)).policy, { ...policy, trigger: 'running_host' });
    }
    await client.query('rollback to savepoint admission_preservation');
    await client.query('release savepoint admission_preservation');
    await client.query(admissionMigration);
    assert.deepEqual(policyJson(await readPolicyRow(client)), original);

    const triggerMigration = fs.readFileSync(path.join(__dirname, '../migrations/028_remote_active_session.sql'), 'utf8');
    // The new schema must retain existing authored behavior and defaults exactly.
    await client.query('savepoint trigger_preservation');
    await client.query("update remote_policy set policy=$1::jsonb, version=42, updated_by='existing-author' where id=1", [JSON.stringify(configured)]);
    const beforeTrigger = await readPolicyRow(client);
    const beforeTriggerDefault = (await client.query(defaultQuery)).rows;
    await client.query(triggerMigration);
    assert.deepEqual(await readPolicyRow(client), beforeTrigger);
    assert.deepEqual((await client.query(defaultQuery)).rows, beforeTriggerDefault);
    assert.equal(policyJson(await readPolicyRow(client)).policy.trigger, 'running_host');
    for (const trigger of ['running_host', 'active_session']) {
      for (const mode of ['off', 'audit', 'enforce']) {
        const policy = { ...allowConnections, trigger, mode, tool_paths: [] };
        await client.query('update remote_policy set policy=$1::jsonb where id=1', [JSON.stringify(policy)]);
        assert.deepEqual(policyJson(await readPolicyRow(client)).policy, policy);
      }
    }
    await client.query('rollback to savepoint trigger_preservation');
    await client.query('release savepoint trigger_preservation');
    await client.query(triggerMigration);
    assert.deepEqual(policyJson(await readPolicyRow(client)), original);

    const enabled = { ...DEFAULT_POLICY, scope: 'selected_directories', protected_paths: ['d:\\sensitive'], tool_paths: ['c:\\tools\\remote.exe'] };
    const all = { ...DEFAULT_POLICY, mode: 'enforce', tool_paths: ['c:\\tools\\remote.exe'] };
    await client.query('update remote_policy set policy=$1::jsonb where id=1', [JSON.stringify(all)]);
    assert.equal((await readPolicyRow(client)).policy.protected_paths.length, 0);
    for (const mode of ['audit', 'enforce', 'off']) {
      const policy = { ...enabled, mode };
      await client.query('update remote_policy set policy=$1::jsonb, version=version+1 where id=1', [JSON.stringify(policy)]);
      assert.deepEqual(policyJson(await readPolicyRow(client, true)).policy, policy);
    }
    assert.equal((await readPolicyRow(client)).version, '5');

    const malformed = [
      { ...enabled, mode: 'block' },
      { ...enabled, admission: 'allow_session' },
      { ...enabled, mode: 'audit', tool_paths: [] },
      { ...enabled, mode: 'enforce', protected_paths: [] },
      { ...enabled, protected_paths: Array(17).fill('d:\\data') },
      { ...enabled, tool_paths: Array(129).fill('c:\\tool.exe') },
      { ...enabled, detect_known_tools: 'true' },
      { ...enabled, lease_ms: 4999 },
      { ...enabled, lease_ms: 60001 },
      { ...enabled, lease_ms: 5000.5 },
      { ...enabled, unsupported: true },
      { ...enabled, mode: null },
      { ...enabled, scope: null },
      { ...enabled, scope: 'unsupported' },
      { ...enabled, unknown_action: 'clean' },
      ...Object.keys(DEFAULT_POLICY).map(field => ({ ...enabled, [field]: null })),
      ...Object.keys(DEFAULT_POLICY).filter(field => field !== 'trigger').map(field => {
        const policy = { ...enabled }; delete policy[field]; return policy;
      }),
      { ...allowConnections, mode: 'enforce', tool_paths: [], detect_known_tools: false },
      { ...allowConnections, mode: 'enforce', scope: 'selected_directories', protected_paths: [] },
      { ...allowConnections, unknown_action: null },
      { ...allowConnections, lease_ms: '15000' },
      { ...allowConnections, protected_paths: {} },
      { ...allowConnections, tool_paths: 'c:\\tools\\remote.exe' },
      { ...enabled, trigger: 'active_session' },
      { ...enabled, trigger: 'connected' },
      { ...allowConnections, trigger: null },
    ];
    const missing = { ...enabled }; delete missing.mode; malformed.push(missing);
    const missingScope = { ...enabled }; delete missingScope.scope; malformed.push(missingScope);
    const missingUnknown = { ...enabled }; delete missingUnknown.unknown_action; malformed.push(missingUnknown);
    for (const policy of malformed) {
      await client.query('savepoint rejected_policy');
      await assert.rejects(
        client.query('update remote_policy set policy=$1::jsonb where id=1', [JSON.stringify(policy)]),
        error => error.code === '23514',
      );
      await client.query('rollback to savepoint rejected_policy');
      await client.query('release savepoint rejected_policy');
    }
    await client.query('savepoint rejected_singleton');
    await assert.rejects(client.query('insert into remote_policy(id) values(2)'), error => error.code === '23514');
    await client.query('rollback to savepoint rejected_singleton');
    assert.equal((await readPolicyRow(client)).version, '5');
    assert.equal((await readPolicyRow(client)).policy.mode, 'off');
  } finally {
    try { if (client) await client.query('rollback'); }
    finally { if (client) client.release(); await pool.end(); }
  }
});
