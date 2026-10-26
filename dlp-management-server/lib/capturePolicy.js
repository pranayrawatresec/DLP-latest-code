'use strict';
const { normalizePath, parseIfMatch } = require('./remotePolicy');

const FIELDS = ['mode', 'scope', 'protected_paths', 'unknown_action', 'containment', 'poll_interval_ms', 'max_processes'];
const SCOPES = ['sensitivity', 'directories'];
const UNKNOWN_ACTIONS = ['block', 'allow'];
// containment is what an Enforce endpoint does with screen capture while a
// sensitive file is open. 'session_deny' (the default and the pre-existing
// behaviour) refuses every capture call of every hooked process in the user's
// session. 'window_exclusion' relies on Windows hiding the reader's own windows
// and lets other applications (Meet, Teams, Zoom) capture; a session is still
// refused wholesale while a reader's exclusion is not confirmed.
const CONTAINMENTS = ['session_deny', 'window_exclusion'];
// unknown_action defaults to 'allow': the gate acts on positively sensitive
// files, so a document still awaiting classification is not held. 'block' is the
// strict option and makes every classification timeout a file that will not open.
const DEFAULT_POLICY = Object.freeze({ mode: 'off', scope: 'sensitivity', protected_paths: Object.freeze([]), unknown_action: 'allow', containment: 'session_deny', poll_interval_ms: 1000, max_processes: 512 });
const versionValid = value => typeof value === 'string' && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;

// A row stored before the scope existed has neither field. Infer what it meant
// from the folders it carried, exactly as the agent does, so an upgrade keeps
// the scope the admin configured instead of rejecting the stored policy.
function withStoredDefaults(policy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) return policy;
  const paths = Array.isArray(policy.protected_paths) ? policy.protected_paths : [];
  return {
    ...policy,
    scope: policy.scope ?? (paths.length ? 'directories' : 'sensitivity'),
    unknown_action: policy.unknown_action ?? DEFAULT_POLICY.unknown_action,
    containment: policy.containment ?? DEFAULT_POLICY.containment,
  };
}

function validatePolicy(body) {
  const fail = error => ({ ok: false, error });
  if (!body || typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length !== FIELDS.length || !FIELDS.every(key => Object.hasOwn(body, key))) return fail(`policy requires exactly: ${FIELDS.join(', ')}`);
  if (!['off', 'audit', 'enforce'].includes(body.mode)) return fail('mode must be off, audit or enforce');
  if (!SCOPES.includes(body.scope)) return fail(`scope must be ${SCOPES.join(' or ')}`);
  if (!UNKNOWN_ACTIONS.includes(body.unknown_action)) return fail(`unknown_action must be ${UNKNOWN_ACTIONS.join(' or ')}`);
  if (!CONTAINMENTS.includes(body.containment)) return fail(`containment must be ${CONTAINMENTS.join(' or ')}`);
  if (!Number.isInteger(body.poll_interval_ms) || body.poll_interval_ms < 250 || body.poll_interval_ms > 5000) return fail('poll_interval_ms must be a whole number from 250 to 5000');
  if (!Number.isInteger(body.max_processes) || body.max_processes < 1 || body.max_processes > 512) return fail('max_processes must be a whole number from 1 to 512');
  if (!Array.isArray(body.protected_paths) || body.protected_paths.length > 16) return fail('Use at most 16 protected data folders');
  const paths = [], seen = new Set();
  for (const value of body.protected_paths) {
    const path = normalizePath(value);
    if (!path || path.length > 220 || path.length <= 3 || /^(windows|program files|program files \(x86\)|programdata)(\\|$)/.test(path.slice(3))) return fail('Use full local data-folder paths (up to 220 characters), outside drive roots and Windows/application folders');
    if (seen.has(path)) return fail('Protected folders contain a duplicate path');
    seen.add(path); paths.push(path);
  }
  // Sensitivity covers every file, so a folder list there carries no meaning
  // and the agent rejects the pair outright.
  if (body.scope === 'sensitivity' && paths.length) return fail('Scope "every sensitive file" covers all locations; remove the protected folders or choose "only these folders"');
  if (body.scope === 'directories' && body.mode !== 'off' && !paths.length) return fail('Scope "only these folders" requires at least one protected folder in Audit and Enforce');
  return { ok: true, policy: { mode: body.mode, scope: body.scope, protected_paths: paths, unknown_action: body.unknown_action, containment: body.containment, poll_interval_ms: body.poll_interval_ms, max_processes: body.max_processes } };
}

function policyJson(row) {
  const checked = validatePolicy(withStoredDefaults(row.policy)), version = String(row.version);
  if (!checked.ok || !versionValid(version)) throw new Error('Stored capture policy is invalid');
  return { policy: checked.policy, version, managed: row.updated_by != null, updatedAt: row.updated_at, updatedBy: row.updated_by, scope: 'global' };
}

class CapturePolicyUnavailableError extends Error {
  constructor() { super('Capture policy is not initialized. Apply the server database migrations (npm run migrate).'); }
}
async function readPolicyRow(sql, forUpdate = false) {
  let result;
  try { result = await sql.query(`select * from capture_policy where id=1${forUpdate ? ' for update' : ''}`); }
  catch (error) { if (error.code === '42P01') throw new CapturePolicyUnavailableError(); throw error; }
  if (!result.rows.length) throw new CapturePolicyUnavailableError();
  return result.rows[0];
}

// Reports contain state/counters only. Identity is always the mTLS certificate.
function validateReport(body) {
  const fields = ['contract', 'source', 'policyVersion', 'mode', 'fresh', 'observerReady', 'unresolvedReader', 'readerCount', 'instrumented', 'failed', 'inaccessible', 'lastError'];
  if (body?.contract >= 2) fields.push('fileGate', 'protectionReady', 'sensitiveReadDenials', 'admissionError');
  // Contract 3 adds containment telemetry: which behaviour the agent applies and
  // the counters that explain a blocked or allowed screen share. State only.
  if (body?.contract === 3) fields.push('containment', 'heldReaders', 'holdFailures', 'deniedSessions');
  if (!body || Array.isArray(body) || typeof body !== 'object' || Object.keys(body).length !== fields.length || !fields.every(key => Object.hasOwn(body, key))) return null;
  if (![1, 2, 3].includes(body.contract) || !['local', 'console'].includes(body.source) || !['off', 'audit', 'enforce'].includes(body.mode)) return null;
  if (body.source === 'console' ? !versionValid(body.policyVersion) : body.policyVersion !== null) return null;
  if (typeof body.fresh !== 'boolean' || typeof body.observerReady !== 'boolean' || typeof body.unresolvedReader !== 'boolean') return null;
  if (!['readerCount', 'instrumented', 'failed', 'inaccessible'].every(key => Number.isSafeInteger(body[key]) && body[key] >= 0 && body[key] <= 4294967295)) return null;
  if (body.lastError !== null && (typeof body.lastError !== 'string' || body.lastError.length > 2000)) return null;
  if (body.contract >= 2) {
    if (body.fileGate !== 'sensitivity_and_containment' || typeof body.protectionReady !== 'boolean') return null;
    // JSON numbers must remain exact; the agent saturates this u64 telemetry
    // counter at Number.MAX_SAFE_INTEGER, independently of runtime accounting.
    if (!Number.isSafeInteger(body.sensitiveReadDenials) || body.sensitiveReadDenials < 0) return null;
    if (body.admissionError !== null && (typeof body.admissionError !== 'string' || body.admissionError.length > 2000)) return null;
  }
  if (body.contract === 3) {
    if (!CONTAINMENTS.includes(body.containment)) return null;
    if (!['heldReaders', 'holdFailures', 'deniedSessions'].every(key => Number.isSafeInteger(body[key]) && body[key] >= 0)) return null;
  }
  return Object.fromEntries(fields.map(key => [key, body[key]]));
}

// An agent that predates containment (report contract < 3) rejects a policy
// document with an unknown key (deny_unknown_fields) and would keep its cached
// policy forever. Such an agent is sent the document without the key: it then
// applies the strict behaviour it has always had, which is exactly what
// 'session_deny' means, so an upgrade of the console never strands an endpoint.
function policyForAgent(document, reportContract) {
  if (reportContract >= 3) return document;
  const { containment, ...policy } = document.policy;
  return { ...document, policy };
}

// Containment events inferred from two consecutive reports of one endpoint.
// Reports carry counters, so an event means "the counter moved since the last
// report" (at the 10 s poll resolution); nothing here contains file names,
// document text or window titles.
function containmentEvents(previous, next) {
  if (next?.contract !== 3) return [];
  const prior = previous?.contract === 3 ? previous : null;
  const detail = { containment: next.containment, policyVersion: next.policyVersion, heldReaders: next.heldReaders, holdFailures: next.holdFailures, deniedSessions: next.deniedSessions };
  const events = [];
  // A smaller counter means the agent service restarted; that is not a failure.
  if (prior && next.holdFailures > prior.holdFailures) events.push({ action: 'capture.hold_failed', detail });
  if (prior && prior.deniedSessions === 0 && next.deniedSessions > 0) events.push({ action: 'capture.session_restricted', detail });
  if (prior && prior.deniedSessions > 0 && next.deniedSessions === 0) events.push({ action: 'capture.session_released', detail });
  if (prior && prior.containment !== next.containment) events.push({ action: 'capture.containment_applied', detail });
  return events;
}

module.exports = { DEFAULT_POLICY, validatePolicy, policyJson, parseIfMatch, readPolicyRow, CapturePolicyUnavailableError, validateReport, withStoredDefaults, policyForAgent, containmentEvents, CONTAINMENTS };
