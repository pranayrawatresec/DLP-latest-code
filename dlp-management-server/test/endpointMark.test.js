'use strict';
// Endpoint "mark as sensitive" routes, driven over real HTTP with injected fakes
// (no database): credentials, role gate, ticket rules, per-agent throttle.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const express = require('express');
const rawBody = require('../lib/rawBody');
const mark = require('../agent/endpointMark');

function harness(overrides = {}) {
  const calls = { audit: [], registered: [], verify: 0 };
  const deps = {
    audit: async (...a) => { calls.audit.push(a); },
    verifyCredentials: async (user, pw) => {
      calls.verify += 1;
      return user === 'author@x' && pw === 'right'
        ? { user: { id: 'u1', email: 'author@x' } }
        : { reason: 'wrong_password' };
    },
    mayMarkFiles: async () => true,
    ensureEndpointCollection: async () => 'coll-1',
    registerDocument: async (args) => {
      calls.registered.push(args);
      return { documentId: 'doc-1', versionId: 'ver-1', versionNo: 1 };
    },
    ...overrides,
  };
  const app = express();
  app.use(express.json({ limit: '64kb' }));
  let agent = { id: 'agent-1' };
  mark.register(app, {
    requireKnownAgent: async () => agent,
    rawBody,
    deps,
  });
  app.use((err, req, res, next) => res.status(500).json({ error: String(err.message) })); // eslint-disable-line
  return { app, calls, setAgent: (a) => { agent = a; } };
}

async function withServer(app, fn) {
  const server = http.createServer(app);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { await fn(base); } finally { await new Promise((r) => server.close(r)); }
}

const login = (base, username, password) =>
  fetch(`${base}/agent/protect-submit/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
const upload = (base, ticket, body = Buffer.from('secret plan'), name = 'plan.docx') =>
  fetch(`${base}/agent/protect-submit/${ticket}`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream', 'x-filename': name },
    body,
  });

test.beforeEach(() => { mark._state.tickets.clear(); mark._state.failures.clear(); });

test('valid credentials give a ticket, and the upload registers the file once', async () => {
  const h = harness();
  await withServer(h.app, async (base) => {
    const res = await login(base, 'author@x', 'right');
    assert.equal(res.status, 200);
    const { ticket } = await res.json();
    assert.match(ticket, /^[A-Za-z0-9_-]{40,}$/);

    const up = await upload(base, ticket, Buffer.from('hello'), 'C:\\Users\\a\\plan.docx');
    assert.equal(up.status, 202);
    assert.equal(h.calls.registered.length, 1);
    const r = h.calls.registered[0];
    assert.equal(r.title, 'plan.docx');
    assert.equal(r.source, 'endpoint');
    assert.equal(r.agentId, 'agent-1');
    assert.equal(r.collectionId, 'coll-1');
    assert.equal(r.bytes.toString(), 'hello');

    const again = await upload(base, ticket);
    assert.equal(again.status, 401, 'a ticket works once');
    assert.equal(h.calls.registered.length, 1);
  });
});

test('wrong password is refused with a generic 401 and no ticket', async () => {
  const h = harness();
  await withServer(h.app, async (base) => {
    const res = await login(base, 'author@x', 'nope');
    assert.equal(res.status, 401);
    assert.deepEqual(await res.json(), { error: 'invalid credentials' });
    assert.equal(mark._state.tickets.size, 0);
  });
});

test('an account without protect:write gets 403, an audit entry and no ticket', async () => {
  const h = harness({ mayMarkFiles: async () => false });
  await withServer(h.app, async (base) => {
    const res = await login(base, 'author@x', 'right');
    assert.equal(res.status, 403);
    assert.equal(mark._state.tickets.size, 0);
    assert.ok(h.calls.audit.some((a) => a[1] === 'endpoint_mark.denied'));
  });
});

test('a ticket is bound to the agent that obtained it', async () => {
  const h = harness();
  await withServer(h.app, async (base) => {
    const { ticket } = await (await login(base, 'author@x', 'right')).json();
    h.setAgent({ id: 'agent-2' });
    const res = await upload(base, ticket);
    assert.equal(res.status, 401);
    assert.equal(h.calls.registered.length, 0);
  });
});

test('an expired ticket is refused', async () => {
  const h = harness();
  await withServer(h.app, async (base) => {
    const { ticket } = await (await login(base, 'author@x', 'right')).json();
    mark._state.tickets.get(ticket).expires = Date.now() - 1;
    assert.equal((await upload(base, ticket)).status, 401);
  });
});

test('roles revoked inside the ticket window block the upload', async () => {
  let allowed = true;
  const h = harness({ mayMarkFiles: async () => allowed });
  await withServer(h.app, async (base) => {
    const { ticket } = await (await login(base, 'author@x', 'right')).json();
    allowed = false;
    assert.equal((await upload(base, ticket)).status, 403);
    assert.equal(h.calls.registered.length, 0);
  });
});

test('an empty body or missing filename is a 400 and burns the ticket', async () => {
  const h = harness();
  await withServer(h.app, async (base) => {
    let { ticket } = await (await login(base, 'author@x', 'right')).json();
    assert.equal((await upload(base, ticket, Buffer.alloc(0))).status, 400);
    assert.equal((await upload(base, ticket)).status, 401);
    ({ ticket } = await (await login(base, 'author@x', 'right')).json());
    assert.equal((await upload(base, ticket, Buffer.from('x'), '')).status, 400);
  });
});

test('one PC gets throttled after repeated failures, even for a correct password', async () => {
  const h = harness();
  await withServer(h.app, async (base) => {
    for (let i = 0; i < mark.AGENT_FAILURE_LIMIT; i += 1) {
      assert.equal((await login(base, 'author@x', 'bad')).status, 401);
    }
    const res = await login(base, 'author@x', 'right');
    assert.equal(res.status, 429);
    assert.equal(h.calls.verify, mark.AGENT_FAILURE_LIMIT, 'throttled requests are not checked against the account');
  });
});

test('missing or oversized credentials are rejected before any account lookup', async () => {
  const h = harness();
  await withServer(h.app, async (base) => {
    assert.equal((await login(base, '', 'x')).status, 400);
    assert.equal((await login(base, 'a'.repeat(300), 'x')).status, 400);
    assert.equal((await login(base, 'author@x', 'p'.repeat(2000))).status, 400);
    assert.equal(h.calls.verify, 0);
  });
});
