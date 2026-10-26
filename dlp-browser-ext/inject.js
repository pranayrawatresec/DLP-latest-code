// DLP Upload Guard — page hook (MAIN world).
//
// Runs in the page's own JS realm so it can wrap fetch()/XMLHttpRequest. When a
// request carries a File/Blob/FormData body (a programmatic upload — the common
// path for webmail and cloud web UIs), it extracts metadata + readable text and
// asks content.js (ISOLATED world) for a verdict via window.postMessage. On a
// "block" verdict it aborts the request so the payload never leaves the browser.
//
// It talks ONLY to content.js in this extension (same-window postMessage, tagged
// __dlp). It never reads network responses and never logs bodies.
//
// HONEST LIMIT: this covers fetch/XHR that this hook can see. A page that uses
// its own bundled copy captured before us, a worker/service-worker upload, or a
// WASM/native transport can bypass it. True coverage needs a real browser test
// (manual). MV3 webRequest cannot block request bodies, which is why we hook here.

(function () {
  'use strict';

  if (window.__dlpHooked) return;
  window.__dlpHooked = true;

  const MAX_TEXT_BYTES = 1024 * 1024;
  const MAX_SCAN_BYTES = 4 * 1024 * 1024; // binary content cap (host + kernel match)
  const VERDICT_TIMEOUT_MS = 8000;

  let seq = 1;
  const waiters = new Map(); // id -> resolve

  window.addEventListener('message', (ev) => {
    if (ev.source !== window) return;
    const d = ev.data;
    if (!d || d.__dlp !== 'res' || typeof d.id !== 'number') return;
    const resolve = waiters.get(d.id);
    if (resolve) {
      waiters.delete(d.id);
      resolve({ verdict: d.verdict, reason: d.reason });
    }
  });

  // Ask content.js for a verdict; fail-secure to "block" on timeout.
  function askVerdict(payload) {
    return new Promise((resolve) => {
      const id = seq++;
      waiters.set(id, resolve);
      const t = setTimeout(() => {
        if (waiters.has(id)) {
          waiters.delete(id);
          resolve({ verdict: 'block', reason: 'DLP scan timeout (fail-secure)' });
        }
      }, VERDICT_TIMEOUT_MS);
      const done = (v) => { clearTimeout(t); resolve(v); };
      waiters.set(id, done);
      window.postMessage(Object.assign({ __dlp: 'req', id }, payload), '*');
    });
  }

  // Returns the first blocking verdict, or null if all clear.
  // Capture the body and inspect exactly the immutable bytes released later.
  // Never authorize a prefix or a mutable FormData/ArrayBuffer and then send a
  // different version. Unknown streaming bodies wait for bounded inspection.
  function bytesBase64(bytes) {
    let text = '';
    for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
    return btoa(text);
  }
  async function inspectBlob(blob, name) {
    if (blob.size > MAX_SCAN_BYTES) throw new Error('Upload exceeds complete-inspection limit');
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const v = await askVerdict({ kind: 'scan_bytes', name, content_b64: bytesBase64(bytes) });
    if (!v || !['allow', 'warn'].includes(v.verdict)) throw new Error((v && v.reason) || 'Upload blocked by DLP');
    return new Blob([bytes], { type: blob.type });
  }
  async function inspectText(text) {
    if (new TextEncoder().encode(text).length > MAX_SCAN_BYTES) throw new Error('Text exceeds complete-inspection limit');
    const v = await askVerdict({ kind: 'scan_text', text });
    if (!v || !['allow', 'warn'].includes(v.verdict)) throw new Error((v && v.reason) || 'Upload blocked by DLP');
    return text;
  }
  function captureBody(body) {
    if (body == null) return body;
    if (typeof body === 'string') return body;
    if (body instanceof URLSearchParams) return new URLSearchParams(body);
    if (body instanceof FormData) return Array.from(body.entries());
    if (body instanceof Blob) return body;
    if (body instanceof ArrayBuffer) return body.slice(0);
    if (ArrayBuffer.isView(body)) return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
    if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) return body;
    throw new Error('Upload body cannot be inspected');
  }
  async function inspectCaptured(body) {
    if (body == null) return body;
    if (typeof body === 'string') return inspectText(body);
    if (body instanceof URLSearchParams) {
      await inspectText(body.toString());
      for (const [key, value] of body.entries()) { await inspectText(key); await inspectText(value); }
      return body;
    }
    if (Array.isArray(body)) {
      const result = new FormData();
      let size = 0;
      for (const [name, value] of body) {
        size += value instanceof Blob ? value.size : new TextEncoder().encode(String(value)).length;
        if (size > MAX_SCAN_BYTES) throw new Error('Form exceeds complete-inspection limit');
        if (value instanceof Blob) result.append(name, await inspectBlob(value, value.name || 'upload'), value.name || 'upload');
        else { await inspectText(name); result.append(name, await inspectText(String(value))); }
      }
      return result;
    }
    if (body instanceof Blob) return inspectBlob(body, body.name || 'upload');
    if (body instanceof ArrayBuffer) return inspectBlob(new Blob([body]), 'upload');
    if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) {
      const reader = body.getReader();
      const chunks = []; let size = 0;
      let timer;
      const deadline = new Promise((_, reject) => { timer = setTimeout(() => {
        reader.cancel().catch(() => {}); reject(new Error('Stream inspection timeout'));
      }, VERDICT_TIMEOUT_MS); });
      try {
        for (;;) {
          const { done, value } = await Promise.race([reader.read(), deadline]);
          if (done) break;
          size += value.byteLength;
          if (size > MAX_SCAN_BYTES) { await reader.cancel(); throw new Error('Stream exceeds complete-inspection limit'); }
          chunks.push(value.slice());
        }
      } finally { clearTimeout(timer); reader.releaseLock(); }
      return inspectBlob(new Blob(chunks), 'upload');
    }
    throw new Error('Upload body cannot be inspected');
  }

  // --- wrap fetch ---------------------------------------------------------
  const realFetch = window.fetch;
  if (typeof realFetch === 'function') {
    window.fetch = async function (input, init) {
      try {
        if (typeof Request !== 'undefined' && input instanceof Request) {
          const request = new Request(input, init);
          if (!request.body) return realFetch.call(this, request);
          const snapshot = await inspectCaptured(captureBody(request.clone().body));
          return realFetch.call(this, new Request(request, { body: snapshot }));
        }
        const snapshot = captureBody(init && init.body);
        const options = init ? { ...init } : init;
        if (options && options.headers) options.headers = new Headers(options.headers);
        if (snapshot != null) options.body = await inspectCaptured(snapshot);
        return realFetch.call(this, input, options);
      } catch (error) {
        throw new DOMException('Upload blocked by DLP: ' + error.message, 'AbortError');
      }
    };
  }

  // --- wrap XMLHttpRequest.send ------------------------------------------
  const XHR = window.XMLHttpRequest;
  if (XHR && XHR.prototype && typeof XHR.prototype.send === 'function') {
    const realSend = XHR.prototype.send;
    const realOpen = XHR.prototype.open;
    const realAbort = XHR.prototype.abort;
    const generations = new WeakMap();
    XHR.prototype.open = function (...args) { generations.set(this, {}); return realOpen.apply(this, args); };
    XHR.prototype.abort = function (...args) { generations.set(this, {}); return realAbort.apply(this, args); };
    XHR.prototype.send = function (body) {
      const xhr = this;
      const generation = generations.get(xhr);
      let snapshot;
      try { snapshot = captureBody(body); }
      catch (_e) { xhr.abort(); return; }
      if (snapshot == null) return realSend.call(xhr, body);
      inspectCaptured(snapshot).then((approved) => {
        if (generations.get(xhr) === generation) realSend.call(xhr, approved);
      }).catch(() => {
        if (generations.get(xhr) !== generation) return;
        try { xhr.abort(); xhr.dispatchEvent(new Event('error')); } catch (_e) {}
      });
    };
  }
})();
