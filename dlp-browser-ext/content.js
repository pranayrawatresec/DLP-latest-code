// DLP Upload Guard — content script (ISOLATED world).
//
// Runs on every page/frame. Detects the web-upload vectors the plan names
// (file <input>, drag-drop, paste) and — via the MAIN-world hook in inject.js —
// fetch()/XMLHttpRequest bodies. Extracts metadata + readable text, asks the
// background worker for a verdict over the PINNED native-messaging protocol,
// and on "block" cancels the upload / form submit and warns the user in-page.
//
// Complete file bytes are inspected through the local native host.
// Requests above the inspection bound are held. See
// README.md "Honest limits".

'use strict';

// --- config ---------------------------------------------------------------

const MAX_SCAN_BYTES = 4 * 1024 * 1024; // inspect complete files within this bound

// Ask the background worker (which owns the native host) for a verdict.
function requestVerdict(req) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ type: 'dlp-scan', req }, (resp) => {
        if (chrome.runtime.lastError || !resp) {
          // Extension context invalidated / worker gone -> fail-secure.
          resolve({ verdict: 'block', reason: 'DLP scanner unreachable (fail-secure)' });
          return;
        }
        resolve(resp);
      });
    } catch (_e) {
      resolve({ verdict: 'block', reason: 'DLP scanner unreachable (fail-secure)' });
    }
  });
}

// Read a size-checked Blob/File and return base64 (WITHOUT the
// "data:...;base64," prefix), or '' on failure. The browser gives us the file's
// CONTENT (it only hides the disk *path*), so readAsDataURL yields the bytes as
// base64 — the browser-native way to encode a Blob without stack-blowing on large
// arrays.
function readBytesBase64(file) {
  return new Promise((resolve) => {
    try {
      const slice = file.slice(0, MAX_SCAN_BYTES);
      const reader = new FileReader();
      reader.onload = () => {
        const s = String(reader.result || '');
        const i = s.indexOf(',');
        resolve(i >= 0 ? s.slice(i + 1) : '');
      };
      reader.onerror = () => resolve('');
      reader.readAsDataURL(slice);
    } catch (_e) {
      resolve('');
    }
  });
}

// Scan a single File object. Returns a verdict object.
async function scanFile(file, url, origin) {
  // A prefix cannot clear the whole upload, regardless of its extension.
  if (file.size > MAX_SCAN_BYTES) return { verdict: 'block', reason: 'File exceeds complete-inspection limit' };
  const contentB64 = await readBytesBase64(file);
  if (!contentB64 && file.size !== 0) return { verdict: 'block', reason: 'File bytes could not be inspected' };
  return requestVerdict({ kind: 'scan_bytes', path: file.name, content_b64: contentB64, url, origin });
}

// Scan raw text (paste / text form field). Returns a verdict object.
function scanText(text, url, origin) {
  return requestVerdict({ kind: 'scan_text', text, url, origin });
}

// --- user notification (in-page banner) -----------------------------------

let bannerEl = null;
let bannerTimer = null;

function showBanner(text, level) {
  try {
    if (!bannerEl) {
      bannerEl = document.createElement('div');
      bannerEl.setAttribute('data-dlp-banner', '1');
      bannerEl.style.cssText = [
        'position:fixed', 'top:0', 'left:0', 'right:0', 'z-index:2147483647',
        'font:14px/1.4 system-ui,Segoe UI,Arial,sans-serif',
        'padding:10px 16px', 'color:#fff', 'text-align:center',
        'box-shadow:0 2px 6px rgba(0,0,0,.3)', 'pointer-events:none',
      ].join(';');
    }
    bannerEl.style.background = level === 'block' ? '#b00020' : '#8a6d00';
    bannerEl.textContent = text;
    if (document.documentElement && !bannerEl.isConnected) {
      document.documentElement.appendChild(bannerEl);
    }
    clearTimeout(bannerTimer);
    bannerTimer = setTimeout(() => {
      if (bannerEl && bannerEl.isConnected) bannerEl.remove();
    }, 8000);
  } catch (_e) {
    // DOM not ready / restricted — best effort only.
  }
}

function verdictText(v) {
  const t = v && v.match && v.match.title ? ' — matched: ' + v.match.title : '';
  const r = v && v.reason ? ' (' + v.reason + ')' : '';
  return t + r;
}

// --- upload-vector hooks ---------------------------------------------------

// Track file inputs that most recently produced a BLOCK so a later form submit
// can be cancelled even if the change handler already returned.
const blockedInputs = new WeakSet();
// Inputs with a scan still in flight — block submit until they resolve.
const pendingInputs = new WeakSet();
const approvedEvents = new WeakSet();
const inputScans = new WeakMap();

function pageUrl() {
  try { return location.href; } catch (_e) { return ''; }
}
function pageOrigin() {
  try { return location.origin; } catch (_e) { return ''; }
}

// 1) file <input> change
document.addEventListener(
  'change',
  async (ev) => {
    const el = ev.target;
    if (!el || el.tagName !== 'INPUT' || el.type !== 'file') return;
    if (approvedEvents.has(ev)) return;
    if (!el.files || el.files.length === 0) {
      inputScans.delete(el); pendingInputs.delete(el); blockedInputs.delete(el); return;
    }
    ev.stopImmediatePropagation();
    const scanToken = {}; inputScans.set(el, scanToken);

    const files = Array.from(el.files);
    // Hold the actual FileList too: a native form submit or polling script
    // must not obtain the selected bytes while the decision is pending.
    try { el.value = ''; } catch (_e) { blockedInputs.add(el); return; }
    pendingInputs.add(el);
    blockedInputs.delete(el);

    let blocked = false;
    let worstReason = '';
    for (const f of files) {
      const v = await scanFile(f, pageUrl(), pageOrigin());
      if (v.verdict === 'block') {
        blocked = true;
        worstReason = verdictText(v);
        break;
      } else if (v.verdict === 'warn' && !worstReason) {
        worstReason = verdictText(v);
        showBanner('DLP warning: this upload contains flagged content' + worstReason, 'warn');
      }
    }
    if (inputScans.get(el) !== scanToken) return;
    pendingInputs.delete(el);

    if (blocked) {
      blockedInputs.add(el);
      try { el.value = ''; } catch (_e) { /* readonly some frameworks */ }
      showBanner('DLP blocked this upload: sensitive data detected' + worstReason, 'block');
    } else {
      try {
        const restored = new DataTransfer();
        for (const file of files) restored.items.add(file);
        el.files = restored.files;
        approvedReplay(el, new Event('change', { bubbles: true }));
      } catch (_e) { blockedInputs.add(el); showBanner('DLP could not release the approved selection', 'block'); }
    }
  },
  true // capture
);

// Hold the event before any await. Default browser actions and page handlers
// run synchronously; preventDefault after inspection is already too late.
function holdEvent(ev) { ev.preventDefault(); ev.stopImmediatePropagation(); }
function approvedReplay(target, event) {
  approvedEvents.add(event);
  target.dispatchEvent(event);
}

// 2) drag-drop onto the page.
document.addEventListener('drop', async (ev) => {
  if (approvedEvents.has(ev)) return;
  const dt = ev.dataTransfer;
  if (!dt) return;
  const files = Array.from(dt.files || []);
  const types = Array.from(dt.types || []);
  if (!files.length && !types.length) return;
  const target = ev.target;
  const replay = new DataTransfer();
  for (const f of files) replay.items.add(f);
  const texts = [];
  for (const type of types) {
    if (type === 'Files') continue;
    const text = dt.getData(type);
    replay.setData(type, text); texts.push(text);
  }
  holdEvent(ev);
  for (const f of files) {
    const v = await scanFile(f, pageUrl(), pageOrigin());
    if (v.verdict === 'block') { showBanner('DLP blocked a dropped file' + verdictText(v), 'block'); return; }
  }
  if (texts.length) {
    for (const text of texts) {
      const v = await scanText(text, pageUrl(), pageOrigin());
      if (v.verdict === 'block') { showBanner('DLP blocked dropped content' + verdictText(v), 'block'); return; }
    }
  }
  if (!target.isConnected) return;
  approvedReplay(target, new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: replay }));
}, true);

// 3) paste. Snapshot every exposed format so benign plain text cannot mask a
// sensitive HTML alternative. Preserve the original selection while waiting.
document.addEventListener('paste', async (ev) => {
  if (approvedEvents.has(ev)) return;
  const cd = ev.clipboardData;
  if (!cd) return;
  const target = ev.target;
  const text = cd.getData('text/plain') || '';
  const replay = new DataTransfer();
  const texts = [];
  for (const type of Array.from(cd.types || [])) {
    if (type === 'Files') continue;
    const value = cd.getData(type);
    replay.setData(type, value); texts.push(value);
  }
  const files = Array.from(cd.files || []);
  for (const f of files) replay.items.add(f);
  if (!texts.length && !files.length) return;
  const selection = document.getSelection();
  const range = selection && selection.rangeCount ? selection.getRangeAt(0).cloneRange() : null;
  const start = target.selectionStart, end = target.selectionEnd, original = target.value;
  holdEvent(ev);
  for (const f of files) {
    const v = await scanFile(f, pageUrl(), pageOrigin());
    if (v.verdict === 'block') { showBanner('DLP blocked pasted file' + verdictText(v), 'block'); return; }
  }
  for (const value of texts) {
    const v = await scanText(value, pageUrl(), pageOrigin());
    if (v.verdict === 'block') { showBanner('DLP blocked paste' + verdictText(v), 'block'); return; }
  }
  if (!target.isConnected || document.activeElement !== target) return;
  if (typeof original === 'string' && (target.value !== original || target.selectionStart !== start || target.selectionEnd !== end)) return;
  const event = new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: replay });
  approvedEvents.add(event);
  // Synthetic paste has no native default insertion. Honor application handlers
  // first, then reproduce the plain-text insertion if they did not cancel it.
  if (!target.dispatchEvent(event)) return;
  if (typeof target.setRangeText === 'function' && typeof start === 'number') {
    target.setRangeText(text, start, end, 'end');
    target.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertFromPaste', data: text }));
  } else if (target.isContentEditable && range && selection) {
    selection.removeAllRanges(); selection.addRange(range);
    document.execCommand('insertText', false, text);
  }
}, true);

// 4) form submit — cancel if any file input in the form was blocked or is still
//    being scanned.
document.addEventListener(
  'submit',
  (ev) => {
    const form = ev.target;
    if (!form || form.tagName !== 'FORM') return;
    let inputs;
    try {
      inputs = form.querySelectorAll('input[type=file]');
    } catch (_e) {
      return;
    }
    for (const el of inputs) {
      if (blockedInputs.has(el)) {
        ev.preventDefault();
        ev.stopPropagation();
        showBanner('DLP blocked form submission: it includes a blocked file', 'block');
        return;
      }
      if (pendingInputs.has(el)) {
        ev.preventDefault();
        ev.stopPropagation();
        showBanner('DLP is still scanning an attached file — submission held', 'warn');
        return;
      }
    }
  },
  true
);

// 5) fetch()/XHR bodies — the MAIN-world hook (inject.js) posts upload metadata
//    here and awaits our verdict via window.postMessage. We answer with the same
//    id so inject.js can allow/abort the request.
window.addEventListener('message', async (ev) => {
  if (ev.source !== window) return;
  const d = ev.data;
  if (!d || d.__dlp !== 'req' || typeof d.id !== 'number') return;

  let verdict;
  if (d.kind === 'scan_text') {
    verdict = await scanText(String(d.text || ''), pageUrl(), pageOrigin());
  } else if (d.kind === 'scan_bytes') {
    verdict = await requestVerdict({
      kind: 'scan_bytes',
      path: String(d.name || ''),
      content_b64: String(d.content_b64 || ''),
      url: pageUrl(),
      origin: pageOrigin(),
    });
  } else {
    verdict = await requestVerdict({
      kind: 'scan_file',
      path: String(d.name || ''),
      url: pageUrl(),
      origin: pageOrigin(),
    });
  }

  if (verdict.verdict === 'block') {
    showBanner('DLP blocked a network upload: sensitive data detected' + verdictText(verdict), 'block');
  } else if (verdict.verdict === 'warn') {
    showBanner('DLP warning on a network upload' + verdictText(verdict), 'warn');
  }

  window.postMessage({ __dlp: 'res', id: d.id, verdict: verdict.verdict, reason: verdict.reason }, '*');
});
