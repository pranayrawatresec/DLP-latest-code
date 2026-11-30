'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const source = fs.readFileSync(path.join(__dirname, '../inject.js'), 'utf8');

function environment(verdict = 'allow') {
  const messages = [], sends = [], listeners = [];
  let approveAutomatically = true;
  class XHR {
    open(method, url) { this.url = url; }
    send(body) { sends.push({ xhr: this, body, url: this.url }); }
    abort() { this.aborted = true; }
    dispatchEvent() {}
  }
  const window = {
    XMLHttpRequest: XHR,
    fetch: async (input, init) => { sends.push({ input, init }); return 'sent'; },
    addEventListener: (name, handler) => listeners.push(handler),
    postMessage(message) {
      messages.push(message);
      if (approveAutomatically) queueMicrotask(() => approve(message));
    },
  };
  function approve(message, answer = verdict) {
    for (const listener of listeners) listener({ source: window,
      data: { __dlp: 'res', id: message.id, verdict: answer } });
  }
  vm.runInNewContext(source, { window, Blob, File, FormData, URLSearchParams, Headers,
    ArrayBuffer, Uint8Array, TextEncoder, ReadableStream, Request, DOMException, Event,
    setTimeout, clearTimeout, btoa });
  return { window, messages, sends, approve,
    hold() { approveAutomatically = false; },
  };
}

test('fetch holds bytes and sends the captured ArrayBuffer after approval', async () => {
  const env = environment(); env.hold();
  const bytes = new Uint8Array([65, 66, 67]);
  const result = env.window.fetch('/upload', { method: 'POST', body: bytes });
  bytes.fill(90);
  await new Promise(setImmediate);
  assert.equal(env.sends.length, 0);
  assert.equal(env.messages[0].content_b64, 'QUJD');
  env.approve(env.messages[0]); await result;
  assert.equal(await env.sends[0].init.body.text(), 'ABC');
});

test('later FormData edits do not alter the approved body', async () => {
  const env = environment(); env.hold();
  const form = new FormData(); form.append('message', 'original');
  const promise = env.window.fetch('/upload', { method: 'POST', body: form });
  form.set('message', 'changed after scan started');
  for (let i = 0; i < 3; i++) {
    await new Promise(setImmediate);
    for (const message of env.messages) env.approve(message);
  }
  await promise;
  assert.equal(env.sends[0].init.body.get('message'), 'original');
});

test('URLSearchParams preserves form encoding and inspects decoded values', async () => {
  const env = environment();
  const form = new URLSearchParams({ message: 'sensitive words and spaces' });
  await env.window.fetch('/upload', { method: 'POST', body: form });
  assert.ok(env.sends[0].init.body instanceof URLSearchParams);
  assert.ok(env.messages.some(m => m.text === 'sensitive words and spaces'));
});

test('block, unsupported and oversize bodies never reach fetch', async () => {
  const blocked = environment('block');
  await assert.rejects(blocked.window.fetch('/upload', { body: 'secret' }), /blocked/);
  assert.equal(blocked.sends.length, 0);
  const env = environment();
  await assert.rejects(env.window.fetch('/upload', { body: { opaque: true } }), /blocked/);
  await assert.rejects(env.window.fetch('/upload', { body: new Blob([new Uint8Array(4 * 1024 * 1024 + 1)]) }), /limit/);
  assert.equal(env.sends.length, 0);
});

test('Request bodies receive a decision before real fetch', async () => {
  const env = environment('block');
  const req = new Request('https://example.test/upload', { method: 'POST', body: 'sensitive body' });
  await assert.rejects(env.window.fetch(req), /blocked/);
  assert.equal(env.sends.length, 0);
});

test('an XHR reopened during inspection cannot release an old body to its new URL', async () => {
  const env = environment(); env.hold();
  const xhr = new env.window.XMLHttpRequest();
  xhr.open('POST', '/first'); xhr.send('original');
  xhr.open('POST', '/second');
  env.approve(env.messages[0]); await new Promise(setImmediate);
  assert.equal(env.sends.length, 0);
});
