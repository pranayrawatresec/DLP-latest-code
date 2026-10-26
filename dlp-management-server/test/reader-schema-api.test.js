'use strict';
// Isolated HTTP/transaction regression: no live database or policy writes.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const express = require('express');

function loadWith(relative, substitutions) {
  const filename = path.resolve(__dirname, '..', relative);
  const localRequire = createRequire(filename);
  const module = { exports: {} };
  const run = new vm.Script(`(function(require,module,exports){${fs.readFileSync(filename, 'utf8')}\n})`, { filename }).runInThisContext();
  run(name => Object.hasOwn(substitutions, name) ? substitutions[name] : localRequire(name), module, module.exports);
  return module.exports;
}

const application = {
  matchType: 'application',
  value: JSON.stringify({ publisher: 'Microsoft Corporation', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe' }),
};
function legacyConstraint(overrides = {}) {
  return Object.assign(new Error('simulated constraint failure'), {
    code: '23514', constraint: 'trusted_readers_match_type_check', table: 'trusted_readers', ...overrides,
  });
}

function database() {
  const state = { insertError: null, auditError: null, duplicate: false, rows: [], audits: [],
    denials: [], queries: [], releases: 0, connections: 0, auditCalls: 0 };
  state.pool = {
    async connect() {
      state.connections++;
      let pendingRow;
      const client = {
        audit: null,
        async query(sql, values) {
          const command = sql.trim().toLowerCase(); state.queries.push(command);
          if (command === 'begin' || command.includes('pg_advisory_xact_lock')) return { rows: [] };
          if (command.startsWith('select 1 from trusted_readers')) return { rows: state.duplicate ? [{}] : [] };
          if (command.startsWith('insert into trusted_readers')) {
            if (state.insertError) throw state.insertError;
            pendingRow = { id: 1, kind: values[0], match_type: values[1], value: values[2], note: values[3],
              group_id: values[4], created_by: values[5], created_at: '2026-10-07' };
            return { rows: [pendingRow] };
          }
          if (command === 'rollback') { pendingRow = null; client.audit = null; return { rows: [] }; }
          if (command === 'commit') {
            if (pendingRow) state.rows.push(pendingRow);
            if (client.audit) state.audits.push(client.audit);
            return { rows: [] };
          }
          throw new Error(`unexpected SQL ${sql}`);
        },
        release() { state.releases++; },
      };
      return client;
    },
  };
  state.audit = {
    AUDIT_CHAIN_LOCK: 42,
    async audit(...args) { state.denials.push(args); },
    async writeChainEntry(client, ...args) {
      state.auditCalls++;
      if (state.auditError) throw state.auditError;
      client.audit = args;
    },
  };
  return state;
}

async function serve(db, fn) {
  const rbac = loadWith('lib/rbac.js', { './audit': db.audit });
  const auth = loadWith('middleware/auth.js', { '../db/pool': db.pool, '../lib/rbac': rbac });
  const router = loadWith('routes/trustedReaders.js', { '../db/pool': db.pool, '../lib/audit': db.audit,
    '../lib/rbac': rbac, '../middleware/auth': auth });
  const app = express(); app.use(express.json());
  // Only identity lookup is substituted; real authorization middleware executes.
  app.use((req, res, next) => { const role = req.get('X-Test-Role');
    if (role) req.user = { email: `${role}@test`, permissions: rbac.permissionsFor([role]) }; next(); });
  app.use('/api/trusted-readers', router);
  app.use((error, req, res, next) => { void error; void next; res.status(500).json({ error: 'internal error' }); });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const post = (body = application, role = 'policy_author') => fetch(`http://127.0.0.1:${server.address().port}/api/trusted-readers`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...(role ? { 'X-Test-Role': role } : {}) }, body: JSON.stringify(body),
  });
  try { await fn(post); }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

test('legacy application CHECK produces actionable 503 after rollback without policy or audit writes', async () => {
  for (const table of ['trusted_readers', undefined]) {
    const db = database(); db.insertError = legacyConstraint({ table });
    await serve(db, async post => {
      const response = await post(); assert.equal(response.status, 503);
      const body = await response.json(); assert.equal(body.code, 'trusted_readers_migration_required');
      assert.match(body.error, /database migrations/);
    });
    assert.equal(db.queries.at(-1), 'rollback'); assert.equal(db.releases, 1);
    assert.equal(db.rows.length, 0); assert.equal(db.audits.length, 0); assert.equal(db.auditCalls, 0);
  }
});

test('other constraint failures and non-application requests remain server errors', async () => {
  for (const [error, body] of [
    [legacyConstraint({ constraint: 'trusted_readers_kind_check' }), application],
    [legacyConstraint({ table: 'audit_entries' }), application],
    [legacyConstraint({ code: 'XX000' }), application],
    [legacyConstraint(), { matchType: 'publisher', value: 'Microsoft Corporation' }],
  ]) {
    const db = database(); db.insertError = error;
    await serve(db, async post => { assert.equal((await post(body)).status, 500); });
    assert.equal(db.queries.at(-1), 'rollback'); assert.equal(db.releases, 1); assert.equal(db.rows.length, 0);
  }
});

test('successful identities and audit failures preserve atomicity; duplicates remain 409', async () => {
  const db = database();
  await serve(db, async post => {
    assert.equal((await post()).status, 201); assert.equal(db.rows.length, 1); assert.equal(db.audits.length, 1);
    // Even the same error shape from auditing must never become a migration diagnosis.
    db.auditError = legacyConstraint();
    assert.equal((await post()).status, 500); assert.equal(db.rows.length, 1); assert.equal(db.audits.length, 1);
    assert.equal(db.queries.at(-1), 'rollback'); db.auditError = null;
    db.insertError = Object.assign(new Error('duplicate'), { code: '23505' });
    assert.equal((await post()).status, 409); db.insertError = null; db.duplicate = true;
    assert.equal((await post()).status, 409);
    assert.equal(db.rows.length, 1); assert.equal(db.audits.length, 1); assert.equal(db.releases, 4);
  });
});

test('schema diagnostics do not bypass authentication, authorization or input validation', async () => {
  const db = database(); db.insertError = legacyConstraint();
  await serve(db, async post => {
    assert.equal((await post(application, null)).status, 401);
    for (const role of ['sysadmin', 'auditor', 'incident_reviewer']) assert.equal((await post(application, role)).status, 403);
    assert.equal((await post({ matchType: 'application', value: '{}' })).status, 400);
    assert.equal(db.connections, 0); assert.equal(db.denials.length, 3);
  });
});
