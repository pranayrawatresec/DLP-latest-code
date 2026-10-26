'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const express = require('express');
const { DEFAULT_POLICY, validatePolicy, policyJson, validateReport } = require('../lib/capturePolicy');
// The folder scope is where a folder list is what makes an active policy valid.
const enabled = mode => ({ ...DEFAULT_POLICY, mode, scope: 'directories', protected_paths: ['C:\\DLP-Capture-Test'] });
// Every sensitive file, any location: no folders at all.
const machineWide = (mode, unknown_action = 'allow') => ({ ...DEFAULT_POLICY, mode, scope: 'sensitivity', protected_paths: [], unknown_action });
const report = overrides => ({ contract: 1, source: 'local', policyVersion: null, mode: 'audit', fresh: true, observerReady: true, unresolvedReader: false, readerCount: 1, instrumented: 12, failed: 1, inaccessible: 2, lastError: null, ...overrides });
const containedReport = overrides => gatedReport({ contract: 3, containment: 'window_exclusion', heldReaders: 1, holdFailures: 0, deniedSessions: 0, ...overrides });
const gatedReport = overrides => report({ contract: 2, fileGate: 'sensitivity_and_containment', protectionReady: false, sensitiveReadDenials: 7, admissionError: 'capture containment unverified', ...overrides });

test('capture authority starts unmanaged, with strict bounded folder/mode settings', () => {
  assert.equal(policyJson({ policy: DEFAULT_POLICY, version: '1', updated_by: null }).managed, false);
  assert.equal(policyJson({ policy: DEFAULT_POLICY, version: '2', updated_by: 'author' }).managed, true);
  for (const mode of ['off', 'audit', 'enforce']) assert.equal(validatePolicy(enabled(mode)).ok, true);
  const invalid = [null, [], {}, { ...DEFAULT_POLICY, mode: 'monitor' }, { ...DEFAULT_POLICY, max_processes: 0 }, { ...DEFAULT_POLICY, max_processes: 513 }, { ...DEFAULT_POLICY, max_processes: '20' }, { ...DEFAULT_POLICY, poll_interval_ms: 1000.5 }, { ...DEFAULT_POLICY, poll_interval_ms: 249 }, { ...DEFAULT_POLICY, poll_interval_ms: 5001 }, { ...enabled('audit'), protected_paths: [] }, { ...DEFAULT_POLICY, sensitive_only: true }];
  for (const field of Object.keys(DEFAULT_POLICY)) { const body = { ...DEFAULT_POLICY }; delete body[field]; invalid.push(body); }
  for (const body of invalid) assert.equal(validatePolicy(body).ok, false, JSON.stringify(body));
  for (const folder of ['C:\\', 'C:relative', '\\\\host\\share', 'C:\\Windows\\Temp', 'C:\\Program Files\\App', 'C:\\Data\\..\\Other', 'C:\\Data:ads', 'C:\\Data\\CON', 'C:\\Data\ud800', 'C:\\Data\\' + 'x'.repeat(220)]) assert.equal(validatePolicy({ ...enabled('audit'), protected_paths: [folder] }).ok, false, folder);
  assert.equal(validatePolicy({ ...enabled('audit'), protected_paths: ['C:\\Data', 'c:/DATA/'] }).ok, false);
  assert.equal(validatePolicy({ ...enabled('audit'), protected_paths: Array(17).fill('C:\\Data') }).ok, false);
});
test('scope and the unclassified-read action: what each combination may carry', () => {
  assert.equal(DEFAULT_POLICY.scope, 'sensitivity');
  assert.equal(DEFAULT_POLICY.unknown_action, 'allow', 'a classification timeout must not become a file that will not open');
  // Every sensitive file needs no folders, in every mode and with either choice.
  for (const mode of ['off', 'audit', 'enforce']) for (const action of ['allow', 'block']) assert.equal(validatePolicy(machineWide(mode, action)).ok, true, `${mode}/${action}`);
  // The folder scope still needs a folder while active, but not while off.
  assert.equal(validatePolicy({ ...enabled('enforce'), protected_paths: [] }).ok, false);
  assert.equal(validatePolicy({ ...enabled('off'), protected_paths: [] }).ok, true);
  assert.equal(validatePolicy(enabled('enforce')).ok, true);
  // A folder list under the machine-wide scope would only mislead; the agent rejects the pair.
  assert.equal(validatePolicy({ ...machineWide('enforce'), protected_paths: ['C:\\Data'] }).ok, false);
  for (const bad of [{ scope: 'everything' }, { scope: null }, { scope: 1 }, { scope: 'Sensitivity' }, { unknown_action: 'maybe' }, { unknown_action: null }, { unknown_action: true }, { containment: 'none' }, { containment: null }, { containment: 1 }, { containment: 'Window_Exclusion' }])
    assert.equal(validatePolicy({ ...machineWide('enforce'), ...bad }).ok, false, JSON.stringify(bad));
  // Exactly seven keys: an old console body (four keys) and a padded one are both refused.
  const { scope, unknown_action, ...fourKeys } = machineWide('enforce');
  assert.equal(validatePolicy(fourKeys).ok, false);
  assert.equal(validatePolicy({ ...machineWide('enforce'), extra: 1 }).ok, false);
  // The validated copy carries all seven keys in a fixed order (the console compares it as text).
  assert.deepEqual(Object.keys(validatePolicy(machineWide('audit')).policy), ['mode', 'scope', 'protected_paths', 'unknown_action', 'containment', 'poll_interval_ms', 'max_processes']);
  assert.equal(validatePolicy({ ...machineWide('enforce'), containment: 'window_exclusion' }).policy.containment, 'window_exclusion');
});
test('a row stored before the scope existed is read as the scope it meant, at the same version', () => {
  const stored = policy => policyJson({ policy, version: '8', updated_by: 'author' });
  const base = { poll_interval_ms: 1000, max_processes: 512 };
  const folders = stored({ mode: 'enforce', protected_paths: ['c:\\dlp-capture-test'], ...base });
  assert.equal(folders.policy.scope, 'directories', 'folders mean the folder scope');
  assert.equal(folders.policy.unknown_action, 'allow');
  assert.equal(folders.version, '8', 'reading never changes the version');
  assert.equal(stored({ mode: 'off', protected_paths: [], ...base }).policy.scope, 'sensitivity', 'no folders means every sensitive file');
  // A stored row that already has the new keys is returned as saved.
  const saved = machineWide('enforce', 'block');
  assert.deepEqual(stored(saved).policy, saved);
  // The same rule the agent applies: with no folders a four-key row is machine-wide.
  assert.equal(stored({ mode: 'audit', protected_paths: [], ...base }).policy.scope, 'sensitivity');
  // A stored row that is invalid under either shape is an error, never a silent default.
  for (const broken of [{ mode: 'monitor', protected_paths: [], ...base }, { mode: 'enforce', protected_paths: ['C:\\'], ...base }, { mode: 'off', protected_paths: [], poll_interval_ms: 10, max_processes: 512 }])
    assert.throws(() => stored(broken), /invalid/i, JSON.stringify(broken));
});test('endpoint reports accept state/counters and reject identity or content fields', () => {
  assert.deepEqual(validateReport(report()), report());
  assert.equal(validateReport(report({ source: 'console', policyVersion: '2' })).policyVersion, '2');
  for (const body of [report({ agentId: 'someone-else' }), report({ fileContent: 'text' }), report({ contract: 2 }), report({ policyVersion: '2' }), report({ source: 'console' }), report({ source: 'console', policyVersion: '02' }), report({ fresh: 'true' }), report({ readerCount: -1 }), report({ failed: 0.5 }), report({ lastError: 'x'.repeat(2001) })]) assert.equal(validateReport(body), null);
});
test('containment reports have a strict independent contract and preserve legacy reports', () => {
  assert.deepEqual(validateReport(gatedReport()), gatedReport());
  assert.deepEqual(validateReport(report()), report());
  assert.equal(validateReport(gatedReport({ source: 'console', policyVersion: '9' })).policyVersion, '9');
  assert.equal(validateReport(gatedReport({ admissionError: null, sensitiveReadDenials: Number.MAX_SAFE_INTEGER })).sensitiveReadDenials, Number.MAX_SAFE_INTEGER);
  for (const field of Object.keys(gatedReport())) {
    const partial = gatedReport(); delete partial[field];
    assert.equal(validateReport(partial), null, `missing ${field}`);
  }
  for (const invalid of [
    gatedReport({ contract: 1 }), gatedReport({ contract: 4 }), gatedReport({ contract: 3 }),
    gatedReport({ fileGate: 'all_directories' }), gatedReport({ protectionReady: 'false' }),
    gatedReport({ sensitiveReadDenials: -1 }), gatedReport({ sensitiveReadDenials: 1.5 }),
    gatedReport({ sensitiveReadDenials: Number.MAX_SAFE_INTEGER + 1 }),
    gatedReport({ sensitiveReadDenials: '7' }), gatedReport({ sensitiveReadDenials: Infinity }),
    gatedReport({ admissionError: false }), gatedReport({ admissionError: 'x'.repeat(2001) }),
    gatedReport({ protectedPaths: ['C:\\Data'] }), gatedReport({ fileContent: 'secret' }),
    report({ fileGate: 'sensitivity_and_containment' }),
  ]) assert.equal(validateReport(invalid), null, JSON.stringify(invalid));
});

function loadWith(relative, substitutions) {
  const filename = path.resolve(__dirname, '..', relative), module = { exports: {} }, localRequire = createRequire(filename);
  const run = new vm.Script(`(function(require,module,exports){${fs.readFileSync(filename, 'utf8')}\n})`, { filename }).runInThisContext();
  run(name => Object.hasOwn(substitutions, name) ? substitutions[name] : localRequire(name), module, module.exports);
  return module.exports;
}
function database() {
  let row = { policy: structuredClone(DEFAULT_POLICY), version: '1', updated_by: null }, locked = Promise.resolve();
  const db = { audits: [], reports: [], known: true, retired: false, failAudit: false, missing: false, queries: [] };
  const read = () => { if (db.missing) { const error = new Error('missing table'); error.code = '42P01'; throw error; } return { rows: row ? [structuredClone(row)] : [] }; };
  db.pool = {
    async query(sql, values) {
      db.queries.push(sql);
      if (sql.includes('left join agent_capture_status')) return { rows: [{ id: 'endpoint', hostname: 'Test VM', recent: true, report: db.reports.at(-1)?.report || null }] };
      if (sql.includes('from capture_policy')) return read();
      if (sql.includes('from agents')) return { rows: db.known ? [{ id: 'endpoint', status: db.retired ? 'retired' : 'active' }] : [] };
      if (sql.startsWith('select report from agent_capture_status')) return { rows: db.reports.length ? [{ report: db.reports.at(-1).report }] : [] };
      if (sql.startsWith('insert into agent_capture_status')) { db.reports.push({ id: values[0], report: JSON.parse(values[1]) }); return { rows: [] }; }
      throw new Error(`Unexpected SQL: ${sql}`);
    },
    async connect() {
      let pending, unlock;
      const client = {
        audits: [], reports: [],
        async query(sql, values) {
          const command = sql.trim().toLowerCase(); db.queries.push(sql);
          if (command === 'begin') return { rows: [] };
          if (command.includes('pg_advisory_xact_lock')) { const before = locked; locked = new Promise(resolve => { unlock = resolve; }); await before; pending = row && structuredClone(row); return { rows: [] }; }
          if (command.includes('from capture_policy')) return read();
          if (command.startsWith('update capture_policy') && db.schemaBehind) { const error = new Error('violates check constraint'); error.code = '23514'; throw error; }
          if (command.startsWith('update capture_policy')) { pending = { ...pending, policy: JSON.parse(values[0]), version: String(BigInt(pending.version) + 1n), updated_by: values[1] }; return { rows: [structuredClone(pending)] }; }
          if (command.startsWith('insert into agent_capture_status')) { client.reports.push({ id: values[0], report: JSON.parse(values[1]) }); return { rows: [] }; }
          if (command === 'commit') { row = pending; db.audits.push(...client.audits); client.audits = []; db.reports.push(...client.reports); client.reports = []; unlock?.(); unlock = null; return { rows: [] }; }
          if (command === 'rollback') { unlock?.(); unlock = null; return { rows: [] }; }
          throw new Error(`Unexpected SQL: ${sql}`);
        },
        release() { unlock?.(); },
      };
      return client;
    },
  };
  db.audit = { audit: async () => {}, AUDIT_CHAIN_LOCK: 1, writeChainEntry: async (client, actor, action, target, detail) => { if (db.failAudit) throw new Error('Audit failure'); client.audits.push({ actor, action, target, detail }); } };
  db.row = () => structuredClone(row);
  db.seed = value => { row = structuredClone(value); };
  return db;
}
function consoleApp(db) {
  const { permissionsFor } = loadWith('lib/rbac.js', { './audit': db.audit });
  const router = loadWith('routes/capturePolicy.js', {
    '../db/pool': db.pool, '../lib/audit': db.audit,
    '../lib/rbac': loadWith('lib/rbac.js', { './audit': db.audit }),
    '../middleware/auth': { requireAuth: (req, res, next) => req.user ? next() : res.status(401).json({ error: 'authentication required' }) },
  });
  const app = express(); app.use(express.json());
  app.use((req, res, next) => { const role = req.get('X-Test-Role'); if (role) req.user = { email: 'author@example.test', permissions: permissionsFor([role]) }; next(); });
  app.use('/api/capture-policy', router); app.use((error, req, res, next) => res.status(500).json({ error: error.message }));
  return app;
}
function agentApp(db) {
  const app = loadWith('agent/agentApp.js', {
    '../db/pool': db.pool, '../lib/audit': db.audit,
    '../lib/ca': { canonicalSerial: value => value }, '../lib/enrollmentTokens': {}, '../lib/indexBundle': {}, '../lib/groupPolicy': {},
  });
  const wrapper = express(); wrapper.use((req, res, next) => {
    req.socket.authorized = req.get('X-Test-Certificate') === 'valid';
    req.socket.getPeerCertificate = () => req.socket.authorized ? { serialNumber: 'known', subject: { CN: 'test' } } : {};
    next();
  }); wrapper.use(app); return wrapper;
}
async function serve(app, action) {
  const server = app.listen(0, '127.0.0.1'); await new Promise(resolve => server.once('listening', resolve));
  try { await action(`http://127.0.0.1:${server.address().port}`); }
  finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}
test('console authorization, concurrent edits and audit rollback are enforced', async () => {
  const db = database();
  await serve(consoleApp(db), async base => {
    const request = (role, method = 'GET', policy, version) => fetch(`${base}/api/capture-policy`, { method, headers: { ...(role ? { 'X-Test-Role': role } : {}), 'Content-Type': 'application/json', ...(version ? { 'If-Match': `"${version}"` } : {}) }, ...(policy ? { body: JSON.stringify(policy) } : {}) });
    assert.equal((await request()).status, 401);
    for (const role of ['sysadmin', 'auditor', 'policy_author']) assert.equal((await request(role)).status, 200);
    assert.equal((await request('incident_reviewer')).status, 403);
    for (const role of ['sysadmin', 'auditor']) assert.equal((await request(role, 'PUT', enabled('audit'), '1')).status, 403);
    assert.equal((await request('policy_author', 'PUT', enabled('audit'))).status, 428);
    const updates = await Promise.all([request('policy_author', 'PUT', enabled('audit'), '1'), request('policy_author', 'PUT', enabled('enforce'), '1')]);
    assert.deepEqual(updates.map(result => result.status).sort(), [200, 412]);
    assert.equal(db.row().version, '2'); assert.equal(db.audits.length, 1); assert.equal(db.audits[0].action, 'capture_policy.update');
    db.failAudit = true;
    assert.equal((await request('policy_author', 'PUT', DEFAULT_POLICY, '2')).status, 500);
    assert.equal(db.row().version, '2'); assert.notEqual(db.row().policy.mode, 'off');
    db.missing = true;
    assert.equal((await request('policy_author')).status, 503);
    db.missing = false;
    // Migration 030 not applied: the database refuses the new shape. That is a clear 503, never a bare 500, and nothing is stored.
    db.schemaBehind = true;
    const behind = await request('policy_author', 'PUT', machineWide('enforce'), db.row().version);
    assert.equal(behind.status, 503); assert.match((await behind.json()).error, /migrat/i);
    assert.deepEqual(db.audits.length, 1, 'no audit entry for a save that did not happen');
  });
});
test('mTLS/enrollment gates protect delivery; all saved modes and report identity round-trip', async () => {
  const db = database();
  await serve(consoleApp(db), async console => serve(agentApp(db), async agent => {
    const poll = (body = report(), valid = true) => fetch(`${agent}/agent/capture-policy?contract=1`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(valid ? { 'X-Test-Certificate': 'valid' } : {}) }, body: JSON.stringify(body) });
    assert.equal((await poll(report(), false)).status, 401);
    db.known = false; assert.equal((await poll()).status, 403);
    db.known = true; db.retired = true; assert.equal((await poll()).status, 403);
    db.retired = false;
    assert.equal((await (await poll()).json()).managed, false);
    assert.equal((await poll(report({ agentId: 'forged' }))).status, 400);
    let version = '1';
    for (const mode of ['audit', 'enforce', 'off']) {
      const savedResponse = await fetch(`${console}/api/capture-policy`, { method: 'PUT', headers: { 'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': `"${version}"` }, body: JSON.stringify(enabled(mode)) });
      assert.equal(savedResponse.status, 200); const saved = await savedResponse.json(); version = saved.version;
      const delivered = await poll(containedReport()); assert.equal(delivered.status, 200); assert.equal(delivered.headers.get('etag'), `"${version}"`); assert.deepEqual(await delivered.json(), saved);
      assert.equal(db.reports.at(-1).id, 'endpoint');
    }
    // The machine-wide scope reaches a containment-aware agent as saved: seven keys, no folders.
    for (const body of [machineWide('enforce'), machineWide('audit', 'block'), machineWide('off')]) {
      const response = await fetch(`${console}/api/capture-policy`, { method: 'PUT', headers: { 'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': `"${version}"` }, body: JSON.stringify(body) });
      assert.equal(response.status, 200); const saved = await response.json(); version = saved.version;
      assert.deepEqual(saved.policy, body);
      const delivered = await poll(containedReport()); assert.equal(delivered.status, 200);
      assert.deepEqual(await delivered.json(), saved);
    }
    // A bad scope is refused before it can be stored or delivered.
    for (const bad of [{ ...machineWide('enforce'), scope: 'everything' }, { ...machineWide('enforce'), protected_paths: ['C:\\Data'] }, { ...enabled('enforce'), protected_paths: [] }]) {
      const response = await fetch(`${console}/api/capture-policy`, { method: 'PUT', headers: { 'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': `"${version}"` }, body: JSON.stringify(bad) });
      assert.equal(response.status, 400);
    }
    assert.equal(db.row().version, version, 'refused saves leave the stored policy and version alone');
    // A row written before the scope existed is delivered normalized, at its own version.
    db.seed({ policy: { mode: 'enforce', protected_paths: ['c:\\dlp-capture-test'], poll_interval_ms: 1000, max_processes: 512 }, version: '8', updated_by: 'author' });
    const legacy = await (await poll()).json();
    assert.equal(legacy.version, '8');
    assert.deepEqual(legacy.policy, { mode: 'enforce', scope: 'directories', protected_paths: ['c:\\dlp-capture-test'], unknown_action: 'allow', poll_interval_ms: 1000, max_processes: 512 });
    const rows = await fetch(`${console}/api/capture-policy/endpoints`, { headers: { 'X-Test-Role': 'policy_author' } });
    assert.equal(rows.status, 200); assert.equal((await rows.json())[0].report.mode, 'audit');
    // Report contract2 does not change the policy delivery contract/query.
    const upgraded = gatedReport({ source: 'console', policyVersion: version, mode: 'off' });
    assert.equal((await poll(upgraded)).status, 200);
    assert.deepEqual(db.reports.at(-1).report, upgraded);
    const upgradedRows = await fetch(`${console}/api/capture-policy/endpoints`, { headers: { 'X-Test-Role': 'policy_author' } });
    assert.deepEqual((await upgradedRows.json())[0].report, upgraded);
    assert.equal((await poll(gatedReport({ protectionReady: 'yes' }))).status, 400);
    assert.deepEqual(db.reports.at(-1).report, upgraded, 'invalid reports cannot overwrite the latest evidence');
    db.missing = true; assert.equal((await poll()).status, 503);
  }));
});

test('containment reaches only agents that understand it; hold failures and restrictions are audited atomically', async () => {
  const db = database();
  await serve(consoleApp(db), async console => serve(agentApp(db), async agent => {
    const poll = body => fetch(`${agent}/agent/capture-policy?contract=1`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Test-Certificate': 'valid' }, body: JSON.stringify(body) });
    const saved = await (await fetch(`${console}/api/capture-policy`, { method: 'PUT', headers: { 'X-Test-Role': 'policy_author', 'Content-Type': 'application/json', 'If-Match': '"1"' }, body: JSON.stringify({ ...machineWide('enforce'), containment: 'window_exclusion' }) })).json();
    assert.equal(saved.policy.containment, 'window_exclusion');
    // An agent without the key would reject the document and keep a stale policy; it gets the strict one it already runs.
    for (const body of [report(), gatedReport()]) {
      const old = await (await poll(body)).json();
      assert.equal(Object.hasOwn(old.policy, 'containment'), false);
      assert.equal(old.version, saved.version);
    }
    assert.equal((await (await poll(containedReport())).json()).policy.containment, 'window_exclusion');
    const policyEntries = db.audits.length;
    const actions = () => db.audits.slice(policyEntries).map(entry => entry.action);
    await poll(containedReport());
    assert.deepEqual(actions(), [], 'an unchanged report is not an audit event');
    await poll(containedReport({ holdFailures: 1 }));
    await poll(containedReport({ holdFailures: 1, deniedSessions: 1 }));
    await poll(containedReport({ holdFailures: 1, deniedSessions: 0 }));
    await poll(containedReport({ holdFailures: 0 }));
    await poll(containedReport({ containment: 'session_deny' }));
    assert.deepEqual(actions(), ['capture.hold_failed', 'capture.session_restricted', 'capture.session_released', 'capture.containment_applied']);
    const entry = db.audits.at(-1);
    assert.equal(entry.actor, 'agent-capture'); assert.equal(entry.target, 'endpoint');
    assert.deepEqual(Object.keys(entry.detail).sort(), ['containment', 'deniedSessions', 'heldReaders', 'holdFailures', 'policyVersion']);
    // The report and its audit entry commit together: a failed audit stores neither.
    const before = db.reports.at(-1).report;
    db.failAudit = true;
    assert.equal((await poll(containedReport({ containment: 'session_deny', holdFailures: 9 }))).status, 500);
    assert.deepEqual(db.reports.at(-1).report, before);
  }));
});
