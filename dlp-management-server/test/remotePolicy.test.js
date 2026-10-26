'use strict';
// Isolated HTTP tests with a transaction-aware in-memory SQL substitute. No
// database, migrations, enrollment, live policy writes, or external service calls.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const express = require('express');
const { DEFAULT_POLICY, validatePolicy, policyJson, agentPolicyJson, parseIfMatch } = require('../lib/remotePolicy');

function supported(overrides = {}) {
  return { ...DEFAULT_POLICY, scope: 'selected_directories', mode: 'enforce', protected_paths: ['D:\\Sensitive'],
    tool_paths: ['C:\\Program Files\\RustDesk\\rustdesk.exe'], ...overrides };
}

test('strict wire contract, canonical identities and inert defaults', () => {
  assert.equal(validatePolicy(DEFAULT_POLICY).ok, true);
  assert.equal(DEFAULT_POLICY.mode, 'off');
  assert.equal(DEFAULT_POLICY.trigger, 'running_host');
  const result = validatePolicy(supported());
  assert.equal(result.ok, true);
  assert.deepEqual(result.policy.protected_paths, ['d:\\sensitive']);
  for (const bad of [null, [], {}, supported({ mode: 'monitor' }), supported({ admission: 'shield_acrobat' }),
    supported({ universal_protection: true }), supported({ lease_ms: '15000' }), supported({ lease_ms: 5000.5 }),
    supported({ lease_ms: 4999 }), supported({ lease_ms: 60001 }), supported({ detect_known_tools: 1 }),
    supported({ protected_paths: [] }), supported({ tool_paths: [] }), supported({ protected_paths: Array(17).fill('D:\\Data') }),
    supported({ tool_paths: Array(129).fill('D:\\Tool.exe') }), supported({ protected_paths: ['D:\\Data', 'd:/DATA/'] })]) {
    assert.equal(validatePolicy(bad).ok, false, JSON.stringify(bad));
  }
  const missing = supported(); delete missing.admission; assert.equal(validatePolicy(missing).ok, false);
  for (const root of ['D:\\' + 'x'.repeat(32765), 'D:\\Data\ud800', 'D:\\Data\udc00', 'D:\\Data\u0085x']) {
    assert.equal(validatePolicy(supported({ protected_paths: [root] })).ok, false);
  }
  assert.equal(validatePolicy(supported({ tool_paths: Array.from({ length: 128 }, (_, i) => `C:\\Tools\\${'x'.repeat(480)}${i}\\remote.exe`) })).ok, false);
  for (const component of ['CON', 'nul.txt', 'COM1.exe', 'LPT9', 'COM¹.log', 'LPT²', 'AUX.backup', 'PRN .txt']) {
    assert.equal(validatePolicy(supported({ protected_paths: [`D:\\Data\\${component}`] })).ok, false, component);
  }
  assert.equal(validatePolicy(supported({ protected_paths: ['D:\\Data\\communications\\lpt10.txt'] })).ok, true);
  for (const root of ['C:\\', 'C:\\Windows\\Temp', 'C:\\Program Files\\Adobe', 'C:\\ProgramData\\DLPAgent',
    'C:relative', 'C:\\Data\\..\\Windows', '\\\\server\\share', 'C:\\Data:ads', 'C:\\Data.\\x', 'C:\\PROGRA~1\\x']) {
    assert.equal(validatePolicy(supported({ protected_paths: [root] })).ok, false, root);
  }
  for (const image of ['C:\\Windows\\System32\\svchost.exe', 'C:\\Tools\\*.exe', 'C:\\Tools', 'C:\\Tools\\rustdesk.exe:ads', 'C:\\Tools\\\\rustdesk.exe']) {
    assert.equal(validatePolicy(supported({ tool_paths: [image] })).ok, false, image);
  }
});

test('server metadata is outside strict policy; malformed persisted state fails', () => {
  const doc = policyJson({ policy: supported(), version: '3', updated_at: '2026-10-06', updated_by: 'author' });
  assert.equal(doc.version, '3'); assert.equal(doc.scope, 'global');
  assert.equal(validatePolicy(doc.policy).ok, true); assert.equal('updatedAt' in doc.policy, false);
  assert.throws(() => policyJson({ policy: {}, version: '3' }));
  assert.throws(() => policyJson({ policy: supported(), version: '0' }));
  assert.throws(() => policyJson({ policy: supported(), version: '1', updated_by: 'x'.repeat(64000) }));
  assert.equal(parseIfMatch('"17"'), '17');
  for (const bad of [undefined, '*', 'W/"17"', '17', '"0"', '"1", "2"', '"9223372036854775808"']) assert.equal(parseIfMatch(bad), null);
});

test('all-files scope needs no folders; legacy and partial contracts stay distinct', () => {
  const all = supported({ scope: 'all_supported_files', protected_paths: [] });
  assert.equal(validatePolicy(all).ok, true);
  assert.equal(validatePolicy({ ...all, unknown_action: 'audit' }).ok, true);
  assert.equal(validatePolicy({ ...all, scope: 'all_drives' }).ok, false);
  assert.equal(validatePolicy({ ...all, unknown_action: 'clean' }).ok, false);
  assert.equal(validatePolicy({ ...all, tool_paths: [] }).ok, false);
  const legacy = supported(); delete legacy.scope; delete legacy.unknown_action; delete legacy.trigger;
  const normalized = validatePolicy(legacy);
  assert.equal(normalized.policy.scope, 'selected_directories');
  assert.equal(normalized.policy.unknown_action, 'block');
  assert.equal(normalized.policy.trigger, 'running_host');
  const previous = supported(); delete previous.trigger;
  assert.equal(validatePolicy(previous).policy.trigger, 'running_host');
  const partial = { ...legacy, scope: 'all_supported_files' };
  assert.equal(validatePolicy(partial).ok, false);
  const withoutScope = supported(); delete withoutScope.scope;
  assert.equal(validatePolicy(withoutScope).ok, false);
  const row = { policy: all, version: '2' };
  assert.throws(() => agentPolicyJson(row), /updated agent and driver/);
  assert.deepEqual(agentPolicyJson(row, '2').policy.protected_paths, []);
  assert.deepEqual(agentPolicyJson(row, '3'), agentPolicyJson(row, '2'));
  assert.equal(agentPolicyJson(row, '4').policy.trigger, 'running_host');
  assert.throws(() => agentPolicyJson(row, '5'), /unsupported remote policy contract/);
});

test('allow-connections admission is explicit and never weakens its classification requirements', () => {
  for (const mode of ['off', 'audit', 'enforce']) {
    assert.equal(validatePolicy(supported({ mode, admission: 'allow_connections' })).ok, true);
  }
  for (const bad of [
    { tool_paths: [], detect_known_tools: false }, { protected_paths: [] }, { admission: null },
    { admission: 'allow_connection' }, { unknown_action: null },
  ]) assert.equal(validatePolicy(supported({ admission: 'allow_connections', ...bad })).ok, false);
  assert.equal(DEFAULT_POLICY.admission, 'deny_configured_tools');
});

test('active-session opt-in and automatic paths have strict compatible admission requirements', () => {
  for (const mode of ['off', 'audit', 'enforce']) {
    for (const trigger of ['running_host', 'active_session']) {
      const automatic = supported({ mode, trigger, admission: 'allow_connections', tool_paths: [] });
      assert.equal(validatePolicy(automatic).ok, true);
      assert.equal(validatePolicy({ ...automatic, detect_known_tools: false }).ok, mode === 'off');
      assert.equal(validatePolicy({ ...automatic, admission: 'deny_configured_tools' }).ok,
        trigger === 'running_host' && mode === 'off');
    }
    assert.equal(validatePolicy(supported({ mode, trigger: 'active_session' })).ok, false);
  }
  for (const trigger of [null, 'connected', true]) assert.equal(validatePolicy(supported({ trigger })).ok, false);
});

function loadWith(relative, substitutions) {
  const filename = path.resolve(__dirname, '..', relative);
  const localRequire = createRequire(filename);
  const module = { exports: {} };
  const run = new vm.Script(`(function(require,module,exports){${fs.readFileSync(filename, 'utf8')}\n})`, { filename }).runInThisContext();
  run(name => Object.hasOwn(substitutions, name) ? substitutions[name] : localRequire(name), module, module.exports);
  return module.exports;
}

function database() {
  let row = { policy: structuredClone(DEFAULT_POLICY), version: '1', updated_at: '2026-10-06', updated_by: null };
  let locked = Promise.resolve();
  const state = { audits: [], denials: [], failAudit: false, auditError: null, remoteReadError: null,
    knownAgent: true, retired: false, failConnect: false, queries: [], releases: 0 };
  const pool = {
    async query(sql) {
      state.queries.push(sql);
      if (sql.includes('from agents')) return { rows: state.knownAgent ? [{ id: 'test-agent', status: state.retired ? 'retired' : 'active', group_id: null }] : [] };
      if (sql.includes('from remote_policy')) {
        if (state.remoteReadError) throw state.remoteReadError;
        return { rows: row ? [structuredClone(row)] : [] };
      }
      throw new Error(`unexpected SQL ${sql}`);
    },
    async connect() {
      if (state.failConnect) throw new Error('simulated connection failure');
      let pending;
      let unlock;
      const client = {
        audit: null,
        async query(sql, values) {
          state.queries.push(sql);
          const command = sql.trim().toLowerCase();
          if (command === 'begin') return { rows: [] };
          if (command.includes('pg_advisory_xact_lock')) {
            const previous = locked;
            locked = new Promise(resolve => { unlock = resolve; });
            await previous;
            pending = row && structuredClone(row);
            return { rows: [] };
          }
          if (command.includes('select * from remote_policy')) {
            if (state.remoteReadError) throw state.remoteReadError;
            return { rows: pending ? [structuredClone(pending)] : [] };
          }
          if (command.startsWith('update remote_policy')) {
            pending = { ...pending, policy: JSON.parse(values[0]), version: String(BigInt(pending.version) + 1n), updated_by: values[1] };
            return { rows: [structuredClone(pending)] };
          }
          if (command === 'commit') { row = pending; if (client.audit) state.audits.push(client.audit); if (unlock) unlock(); unlock = null; return { rows: [] }; }
          if (command === 'rollback') { if (unlock) unlock(); unlock = null; return { rows: [] }; }
          throw new Error(`unexpected SQL ${sql}`);
        },
        release() { state.releases++; if (unlock) unlock(); },
      };
      return client;
    },
  };
  state.pool = pool;
  state.row = () => structuredClone(row);
  state.setRow = value => { row = value; };
  state.audit = async (...args) => { state.denials.push(args); };
  state.writeChainEntry = async (client, actor, action, target, detail) => {
    if (state.auditError) throw state.auditError;
    if (state.failAudit) throw new Error('simulated audit failure');
    client.audit = { actor, action, target, detail };
  };
  return state;
}

async function serve(app, fn) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  try { await fn(`http://127.0.0.1:${server.address().port}`); }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

function adminApp(db) {
  const audit = { audit: db.audit, writeChainEntry: db.writeChainEntry, AUDIT_CHAIN_LOCK: 42 };
  const rbac = loadWith('lib/rbac.js', { './audit': audit });
  const auth = loadWith('middleware/auth.js', { '../db/pool': db.pool, '../lib/rbac': rbac });
  const router = loadWith('routes/remotePolicy.js', { '../db/pool': db.pool, '../lib/audit': audit, '../lib/rbac': rbac, '../middleware/auth': auth });
  const app = express(); app.use(express.json());
  // Fixture-only substitute for session-cookie lookup; actual authorization and
  // requireAuth middleware execute unchanged against the injected identity.
  app.use((req, res, next) => { const role = req.get('X-Test-Role'); if (role) req.user = { email: `${role}@test`, permissions: rbac.permissionsFor([role]) }; next(); });
  app.use('/api/remote-policy', router);
  app.use((error, req, res, next) => { void error; void next; res.status(500).json({ error: 'internal error' }); });
  return app;
}

test('admin HTTP gates, exact response and versioned atomic updates', async () => {
  const db = database();
  await serve(adminApp(db), async base => {
    const request = (role, method = 'GET', policy, version) => fetch(`${base}/api/remote-policy`, {
      method, headers: { ...(role ? { 'X-Test-Role': role } : {}), ...(policy ? { 'Content-Type': 'application/json' } : {}),
        ...(version === undefined ? {} : { 'If-Match': version }) }, body: policy ? JSON.stringify(policy) : undefined });
    assert.equal((await request(null)).status, 401);
    for (const role of ['sysadmin', 'auditor', 'policy_author']) {
      const response = await request(role); assert.equal(response.status, 200); assert.equal(response.headers.get('etag'), '"1"');
    }
    assert.equal((await request('incident_reviewer')).status, 403);
    for (const role of ['sysadmin', 'auditor']) assert.equal((await request(role, 'PUT', supported(), '"1"')).status, 403);
    assert.equal(db.denials.length, 3);
    assert.equal((await request('policy_author', 'PUT', supported())).status, 428);
    assert.equal((await request('policy_author', 'PUT', supported(), '*')).status, 400);
    assert.equal((await request('policy_author', 'PUT', supported({ mode: 'unknown' }), '"1"')).status, 400);
    const updates = await Promise.all([request('policy_author', 'PUT', supported(), '"1"'), request('policy_author', 'PUT', supported({ mode: 'audit' }), '"1"')]);
    assert.deepEqual(updates.map(r => r.status).sort(), [200, 412]);
    assert.equal(db.row().version, '2'); assert.equal(db.audits.length, 1);
    assert.equal(db.audits[0].action, 'remote_policy.update'); assert.equal(db.audits[0].detail.previousVersion, '1');
    db.failAudit = true;
    assert.equal((await request('policy_author', 'PUT', DEFAULT_POLICY, '"2"')).status, 500);
    assert.equal(db.row().version, '2'); assert.equal(db.audits.length, 1);
    db.failAudit = false; db.failConnect = true;
    assert.equal((await request('policy_author', 'PUT', DEFAULT_POLICY, '"2"')).status, 500);
    db.failConnect = false; db.setRow(null);
    assert.equal((await request('policy_author')).status, 503);
    assert.equal((await request('policy_author', 'PUT', DEFAULT_POLICY, '"2"')).status, 503);
  });
});

function agentApp(db) {
  // All external dependencies that could touch a DB/CA are replaced. The real
  // mTLS middleware + requireKnownAgent functions in agentApp execute unchanged.
  const app = loadWith('agent/agentApp.js', {
    '../db/pool': db.pool, '../lib/audit': { audit: db.audit },
    '../lib/ca': { canonicalSerial: value => value, signCertificateRequest() {}, loadCaCertificatePem() {} },
    '../lib/enrollmentTokens': {}, '../lib/indexBundle': {}, '../lib/groupPolicy': {},
  });
  const wrapper = express();
  wrapper.use((req, res, next) => {
    req.socket.authorized = req.get('X-Test-Certificate') === 'valid';
    req.socket.getPeerCertificate = () => req.socket.authorized ? { serialNumber: 'known', subject: { CN: 'test' } } : {};
    next();
  });
  wrapper.use(app);
  return wrapper;
}

test('agent delivery uses existing certificate and enrollment gates; no implicit off fallback', async () => {
  const db = database();
  const wrapper = agentApp(db);
  await serve(wrapper, async base => {
    const request = valid => fetch(`${base}/agent/remote-policy`, { headers: valid ? { 'X-Test-Certificate': 'valid' } : {} });
    assert.equal((await request(false)).status, 401);
    db.knownAgent = false; assert.equal((await request(true)).status, 403);
    db.knownAgent = true; db.retired = true; assert.equal((await request(true)).status, 403);
    db.retired = false;
    const response = await request(true); assert.equal(response.status, 200);
    const doc = await response.json(); assert.equal(doc.policy.mode, 'off'); assert.equal(doc.version, '1');
    assert.equal(validatePolicy(doc.policy).ok, true);
    db.setRow(null); assert.equal((await request(true)).status, 503);
    db.setRow({ policy: { mode: 'off' }, version: '2' }); assert.equal((await request(true)).status, 500);
  });
});

test('console mode changes are delivered to enrolled agents with the exact saved version', async () => {
  const db = database();
  await serve(adminApp(db), async admin => serve(agentApp(db), async agent => {
    const endpointPolicy = () => fetch(`${agent}/agent/remote-policy?contract=4`, { headers: { 'X-Test-Certificate': 'valid' } });
    let version = '1';
    for (const mode of ['audit', 'enforce', 'off']) {
      const response = await fetch(`${admin}/api/remote-policy`, {
        method: 'PUT', headers: { 'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': `"${version}"` },
        body: JSON.stringify(supported({ mode })),
      });
      assert.equal(response.status, 200);
      const saved = await response.json();
      assert.equal(saved.version, String(BigInt(version) + 1n));
      assert.equal(saved.policy.mode, mode);
      assert.equal(saved.scope, 'global');
      const delivered = await endpointPolicy();
      assert.equal(delivered.status, 200);
      assert.equal(delivered.headers.get('cache-control'), 'no-store');
      assert.equal(delivered.headers.get('etag'), `"${saved.version}"`);
      assert.deepEqual(await delivered.json(), saved);
      const deliveryAudit = db.denials.filter(entry => entry[1] === 'agent.remote_policy_delivered').at(-1);
      assert.equal(deliveryAudit[2], 'test-agent');
      assert.deepEqual(deliveryAudit[3], { mode, version: saved.version, scope: 'global' });
      version = saved.version;
    }
    assert.equal(db.audits.length, 3);
    assert.deepEqual(db.audits.map(entry => entry.detail.policy.mode), ['audit', 'enforce', 'off']);
    assert.equal(db.releases, 3);
  }));
});

test('v1 agents receive selected policy unchanged and reject enabled v2 policy explicitly', async () => {
  const db = database();
  await serve(agentApp(db), async base => {
    const request = (contract = '') => fetch(`${base}/agent/remote-policy${contract ? `?contract=${contract}` : ''}`, { headers: { 'X-Test-Certificate': 'valid' } });
    db.setRow({ policy: supported(), version: '7' });
    const selected = await request();
    assert.equal(selected.status, 200);
    const selectedPolicy = (await selected.json()).policy;
    assert.equal(Object.keys(selectedPolicy).length, 6);
    assert.equal(selectedPolicy.mode, 'enforce');
    db.setRow({ policy: supported({ scope: 'all_supported_files', protected_paths: [] }), version: '8' });
    const unsupported = await request();
    assert.equal(unsupported.status, 426);
    assert.equal((await unsupported.json()).code, 'remote_policy_upgrade_required');
    const supportedV2 = await request('2');
    assert.equal(supportedV2.status, 200);
    assert.equal((await supportedV2.json()).policy.scope, 'all_supported_files');
    assert.equal((await request('unexpected')).status, 400);
    db.setRow({ policy: supported({ unknown_action: 'audit' }), version: '9' });
    assert.equal((await request()).status, 426);
    db.setRow({ policy: { ...DEFAULT_POLICY }, version: '10' });
    const cleanup = await request();
    assert.equal(cleanup.status, 200);
    const cleanupDoc = await cleanup.json();
    assert.equal(cleanupDoc.version, '10');
    assert.equal(cleanupDoc.policy.mode, 'off');
    assert.equal(Object.keys(cleanupDoc.policy).length, 6);
  });
});

test('allow-connections is delivered intact to contract 3 and explicitly refused to older enabled agents', async () => {
  const db = database();
  await serve(adminApp(db), async admin => serve(agentApp(db), async agent => {
    const request = contract => fetch(`${agent}/agent/remote-policy${contract ? `?contract=${contract}` : ''}`, {
      headers: { 'X-Test-Certificate': 'valid' },
    });
    let version = '1';
    for (const mode of ['audit', 'enforce', 'off']) {
      const response = await fetch(`${admin}/api/remote-policy`, {
        method: 'PUT', headers: { 'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': `"${version}"` },
        body: JSON.stringify(supported({ mode, admission: 'allow_connections', scope: 'all_supported_files', protected_paths: [] })),
      });
      assert.equal(response.status, 200);
      const saved = await response.json();
      version = saved.version;
      const capable = await request('3');
      assert.equal(capable.status, 200);
      assert.equal(capable.headers.get('etag'), `"${version}"`);
      const projected = structuredClone(saved); delete projected.policy.trigger;
      assert.deepEqual(await capable.json(), projected);
      for (const contract of [undefined, '1', '2']) {
        const legacy = await request(contract);
        assert.equal(legacy.headers.get('cache-control'), 'no-store');
        const doc = await legacy.json();
        if (mode !== 'off') {
          assert.equal(legacy.status, 426);
          assert.equal(doc.requiredContract, 3);
          assert.equal(doc.code, 'remote_policy_upgrade_required');
          assert.equal(Object.hasOwn(doc, 'policy'), false);
        } else {
          assert.equal(legacy.status, 200);
          assert.equal(doc.version, version);
          assert.equal(doc.policy.mode, 'off');
          assert.equal(doc.policy.admission, 'deny_configured_tools');
          assert.equal(Object.keys(doc.policy).length, contract === '2' ? 8 : 6);
          if (contract === '2') assert.equal(doc.policy.scope, 'all_supported_files');
        }
      }
      // Delivery projections must not mutate the saved policy or its version.
      assert.deepEqual(policyJson(db.row()), saved);
      assert.equal(db.audits.at(-1).detail.policy.admission, 'allow_connections');
    }
    assert.equal(db.audits.length, 3);
    // The admission update shares the existing transaction and audit boundary.
    db.failAudit = true;
    const before = db.row();
    const failed = await fetch(`${admin}/api/remote-policy`, {
      method: 'PUT', headers: { 'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': `"${version}"` },
      body: JSON.stringify(supported({ admission: 'allow_connections' })),
    });
    assert.equal(failed.status, 500);
    assert.deepEqual(db.row(), before);
    assert.equal(db.audits.length, 3);
    assert.equal(db.releases, 4);
  }));
});

test('contract 4 delivers active-session and automatic-only policies without reinterpreting older agents', async () => {
  const db = database();
  await serve(adminApp(db), async admin => serve(agentApp(db), async agent => {
    const request = contract => fetch(`${agent}/agent/remote-policy${contract ? `?contract=${contract}` : ''}`, {
      headers: { 'X-Test-Certificate': 'valid' },
    });
    let version = '1';
    for (const trigger of ['running_host', 'active_session']) {
      for (const tool_paths of [[], ['c:\\tools\\remote.exe']]) {
        for (const mode of ['audit', 'enforce', 'off']) {
          const response = await fetch(`${admin}/api/remote-policy`, {
            method: 'PUT', headers: { 'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': `"${version}"` },
            body: JSON.stringify(supported({ mode, trigger, tool_paths, admission: 'allow_connections' })),
          });
          assert.equal(response.status, 200);
          const saved = await response.json(); version = saved.version;
          const current = await request('4');
          assert.equal(current.status, 200);
          assert.deepEqual(await current.json(), saved);
          for (const contract of [undefined, '1', '2', '3']) {
            const legacy = await request(contract);
            const delivered = await legacy.json();
            if (mode !== 'off' && (trigger === 'active_session' || !tool_paths.length || contract !== '3')) {
              assert.equal(legacy.status, 426);
              assert.equal(delivered.requiredContract, trigger === 'active_session' || !tool_paths.length ? 4 : 3);
              assert.equal(Object.hasOwn(delivered, 'policy'), false);
            } else {
              assert.equal(legacy.status, 200);
              assert.equal(delivered.version, version);
              assert.equal(delivered.policy.mode, mode);
              assert.equal(Object.hasOwn(delivered.policy, 'trigger'), false);
              assert.equal(delivered.policy.admission, contract === '3' ? 'allow_connections' : 'deny_configured_tools');
            }
          }
          assert.deepEqual(policyJson(db.row()), saved);
          assert.equal(db.audits.at(-1).detail.policy.trigger, trigger);
        }
      }
    }
  }));
});

test('selected-directory allow-connections cannot bypass contract gating', () => {
  for (const mode of ['audit', 'enforce']) {
    const row = { policy: supported({ mode, admission: 'allow_connections' }), version: '23' };
    for (const contract of [undefined, '1', '2']) {
      assert.throws(() => agentPolicyJson(row, contract), error => error.requiredContract === 3);
    }
    assert.equal(agentPolicyJson(row, '3').policy.mode, mode);
  }
});

test('unapplied remote migration is an actionable 503 on both surfaces without a fallback policy', async () => {
  const db = database();
  const original = db.row();
  db.remoteReadError = Object.assign(new Error('private database and SQL details'), { code: '42P01' });
  await serve(adminApp(db), async admin => serve(agentApp(db), async agent => {
    const requests = [
      fetch(`${admin}/api/remote-policy`, { headers: { 'X-Test-Role': 'policy_author' } }),
      fetch(`${admin}/api/remote-policy`, { method: 'PUT', headers: {
        'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': '"1"',
      }, body: JSON.stringify(supported()) }),
      fetch(`${agent}/agent/remote-policy`, { headers: { 'X-Test-Certificate': 'valid' } }),
    ];
    for (const response of await Promise.all(requests)) {
      assert.equal(response.status, 503);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      const body = await response.json();
      assert.deepEqual(Object.keys(body), ['error']);
      assert.match(body.error, /database migrations \(npm run migrate\)/);
      assert.equal(body.error.includes('private'), false);
    }
    assert.deepEqual(db.row(), original);
    assert.equal(db.audits.length, 0);
    assert.equal(db.releases, 1);
    assert.ok(db.queries.includes('rollback'));
    assert.equal(db.queries.some(sql => /create\s+table|insert\s+into\s+remote_policy|update\s+remote_policy/i.test(sql)), false);

    // A normal save succeeds after the schema becomes available; the failed
    // transaction did not leak its connection or leave the audit lock held.
    db.remoteReadError = null;
    const response = await fetch(`${admin}/api/remote-policy`, { method: 'PUT', headers: {
      'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': '"1"',
    }, body: JSON.stringify(supported({ mode: 'audit' })) });
    assert.equal(response.status, 200);
    assert.equal(db.row().version, '2');
  }));
});

test('unrelated database and audit failures are not misreported as a missing remote migration', async () => {
  const db = database();
  await serve(adminApp(db), async base => {
    db.remoteReadError = Object.assign(new Error('private connection details'), { code: '08006' });
    const read = await fetch(`${base}/api/remote-policy`, { headers: { 'X-Test-Role': 'policy_author' } });
    assert.equal(read.status, 500);
    assert.deepEqual(await read.json(), { error: 'internal error' });
    db.remoteReadError = null;
    db.auditError = Object.assign(new Error('private audit table details'), { code: '42P01' });
    const save = await fetch(`${base}/api/remote-policy`, { method: 'PUT', headers: {
      'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': '"1"',
    }, body: JSON.stringify(supported()) });
    assert.equal(save.status, 500);
    assert.deepEqual(await save.json(), { error: 'internal error' });
    assert.equal(db.row().version, '1');
    assert.equal(db.audits.length, 0);
    assert.equal(db.releases, 1);
  });
});
