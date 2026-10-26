'use strict';
// Database failures must become request errors, not unhandled Express 4 async
// rejections that terminate the mTLS listener. No real DB, CA, or policy writes.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const express = require('express');

function fixture() {
  const state = { failConnect: true, failBegin: false, acquisitions: 0, releases: 0, redeems: 0, queries: [], audits: [], errors: [] };
  const pool = {
    async connect() {
      state.acquisitions++;
      if (state.failConnect) throw Object.assign(new Error('private recovery detail'), { code: '57P03' });
      return {
        async query(sql) {
          state.queries.push(sql);
          if (sql === 'begin' && state.failBegin) throw new Error('transaction unavailable');
          if (sql.includes('select id, status from agents')) return { rows: [{ id: 'known-agent', status: 'active' }] };
          return { rows: [] };
        },
        release() { state.releases++; },
      };
    },
  };
  const substitutions = {
    '../db/pool': pool,
    '../lib/audit': { audit: async (...args) => { state.audits.push(args); } },
    '../lib/ca': { canonicalSerial: value => value },
    '../lib/enrollmentTokens': { redeemToken: async () => { state.redeems++; return { ok: false, reason: 'unknown_token' }; } },
    '../lib/indexBundle': { latestBundleVersion: async () => 0 },
    '../lib/groupPolicy': {},
  };
  const filename = path.resolve(__dirname, '../agent/agentApp.js');
  const localRequire = createRequire(filename);
  const module = { exports: {} };
  const run = new vm.Script(`(function(require,module,exports,console){${fs.readFileSync(filename, 'utf8')}\n})`, { filename }).runInThisContext();
  run(name => Object.hasOwn(substitutions, name) ? substitutions[name] : localRequire(name), module, module.exports,
    { error: error => state.errors.push(error) });
  const app = express();
  app.use((req, res, next) => {
    req.socket.authorized = req.get('X-Test-Certificate') === 'valid';
    req.socket.getPeerCertificate = () => ({ serialNumber: 'known' });
    next();
  });
  app.use(module.exports);
  state.app = app;
  return state;
}

async function serve(app, body) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    await body((route, payload, certificate = true) => fetch(`${base}/agent/${route}`, {
      method: 'POST', signal: AbortSignal.timeout(3000),
      headers: { 'Content-Type': 'application/json', ...(certificate ? { 'X-Test-Certificate': 'valid' } : {}) },
      body: JSON.stringify(payload),
    }));
  } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
}

test('checkin acquisition failure returns JSON500 and the same listener serves recovered requests', async () => {
  const state = fixture();
  await serve(state.app, async request => {
    assert.equal((await request('checkin', {}, false)).status, 401);
    assert.equal(state.acquisitions, 0, 'mTLS gate runs before any database acquisition');
    const unavailable = await request('checkin', {});
    assert.equal(unavailable.status, 500);
    assert.deepEqual(await unavailable.json(), { error: 'internal error' });
    assert.equal(state.errors[0].code, '57P03');
    assert.equal(state.releases, 0);
    assert.deepEqual(state.queries, []);
    assert.deepEqual(state.audits, []);
    state.failConnect = false;
    const recovered = await request('checkin', { agentVersion: 'test' });
    assert.equal(recovered.status, 200);
    assert.equal((await recovered.json()).agentId, 'known-agent');
    assert.equal(state.releases, 1);
    assert.deepEqual(state.audits, [], 'routine checkin auditing remains unchanged');
  });
});

test('enrollment acquisition failure cannot consume a token or attempt rollback on a missing client', async () => {
  const state = fixture();
  await serve(state.app, async request => {
    assert.equal((await request('enroll', {}, false)).status, 400);
    assert.equal(state.acquisitions, 0);
    const payload = { token: 'test-token', csrPem: 'test-csr', hostname: 'test-host' };
    const unavailable = await request('enroll', payload, false);
    assert.equal(unavailable.status, 500);
    assert.deepEqual(await unavailable.json(), { error: 'internal error' });
    assert.equal(state.redeems, 0);
    assert.equal(state.releases, 0);
    assert.deepEqual(state.queries, []);
    assert.deepEqual(state.audits, []);
    state.failConnect = false;
    assert.equal((await request('enroll', payload, false)).status, 403);
    assert.equal(state.redeems, 1);
    assert.equal(state.releases, 1);
    assert.deepEqual(state.queries, ['begin', 'rollback']);
    assert.deepEqual(state.audits, [], 'unknown-token refusals retain existing anti-flood behavior');
  });
});

test('enrollment transaction failure still rolls back and releases an acquired connection', async () => {
  const state = fixture();
  state.failConnect = false; state.failBegin = true;
  await serve(state.app, async request => {
    const response = await request('enroll', { token: 'test-token', csrPem: 'test-csr', hostname: 'test-host' }, false);
    assert.equal(response.status, 500);
    assert.deepEqual(await response.json(), { error: 'internal error' });
    assert.deepEqual(state.queries, ['begin', 'rollback']);
    assert.equal(state.releases, 1);
    assert.equal(state.redeems, 0);
  });
});
