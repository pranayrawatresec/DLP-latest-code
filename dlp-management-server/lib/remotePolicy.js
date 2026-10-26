'use strict';
// Exact counterpart of the endpoint's RemotePolicy. No capability guesses or
// display-protection claims are accepted in this version of the contract.
const LEGACY_FIELDS = ['mode', 'admission', 'protected_paths', 'tool_paths', 'detect_known_tools', 'lease_ms'];
const PRE_TRIGGER_FIELDS = [...LEGACY_FIELDS, 'scope', 'unknown_action'];
const FIELDS = [...PRE_TRIGGER_FIELDS, 'trigger'];
const MAX_POLICY_BYTES = 60000;
const MAX_RESPONSE_BYTES = 64000;
const CRITICAL_IMAGES = new Set(['svchost.exe', 'services.exe', 'lsass.exe', 'winlogon.exe', 'csrss.exe',
  'smss.exe', 'wininit.exe', 'dwm.exe', 'explorer.exe', 'dlp-agent.exe', 'fontdrvhost.exe', 'sihost.exe', 'logonui.exe']);
const CRITICAL_TREES = new Set(['windows', 'program files', 'program files (x86)', 'programdata']);
const DEFAULT_POLICY = Object.freeze({ mode: 'off', admission: 'deny_configured_tools',
  protected_paths: Object.freeze([]), tool_paths: Object.freeze([]), detect_known_tools: true, lease_ms: 15000,
  scope: 'all_supported_files', unknown_action: 'block', trigger: 'running_host' });

function normalizePath(value) {
  if (typeof value !== 'string' || value.length > 32767) return null;
  // JSON can contain unpaired UTF-16 surrogates, while Rust String cannot.
  // Reject them here rather than delivering a policy the endpoint must reject.
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const low = value.charCodeAt(++i);
      if (!(low >= 0xdc00 && low <= 0xdfff)) return null;
    } else if (code >= 0xdc00 && code <= 0xdfff) return null;
  }
  const path = value.replaceAll('/', '\\');
  if (!/^[A-Za-z]:\\/.test(path) || /[\x00-\x1f\x7f-\x9f*?"<>|%]/.test(path) || path.slice(2).includes(':')) return null;
  const tail = path.slice(3).replace(/\\+$/, '');
  if (tail && tail.split('\\').some(p => !p || p === '.' || p === '..' || /[ .]$/.test(p) || p.includes('~') || reservedComponent(p))) return null;
  return path.slice(0, 3).toLowerCase() + tail.toLowerCase();
}

function reservedComponent(component) {
  const stem = component.split('.')[0].replace(/ +$/, '').toLowerCase();
  return /^(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])$/.test(stem);
}

function validatePolicy(body) {
  const fail = error => ({ ok: false, error });
  if (!body || typeof body !== 'object' || Array.isArray(body)) return fail('policy must be an object');
  // Accept complete historical documents only; omitted trigger retains their
  // host-presence behavior. Partial documents cannot silently become legacy.
  const matches = fields => Object.keys(body).length === fields.length && fields.every(k => Object.hasOwn(body, k));
  const legacy = matches(LEGACY_FIELDS);
  const preTrigger = matches(PRE_TRIGGER_FIELDS);
  if (!legacy && !preTrigger && !matches(FIELDS)) return fail(`policy requires exactly: ${FIELDS.join(', ')}`);
  const scope = legacy ? 'selected_directories' : body.scope;
  const unknownAction = legacy ? 'block' : body.unknown_action;
  const trigger = legacy || preTrigger ? 'running_host' : body.trigger;
  if (!['selected_directories', 'all_supported_files'].includes(scope)) return fail('scope must be selected_directories|all_supported_files');
  if (!['block', 'audit'].includes(unknownAction)) return fail('unknown_action must be block|audit');
  if (!['off', 'audit', 'enforce'].includes(body.mode)) return fail('mode must be off|audit|enforce');
  if (!['deny_configured_tools', 'allow_connections'].includes(body.admission)) return fail('admission must be deny_configured_tools|allow_connections');
  if (!['running_host', 'active_session'].includes(trigger)) return fail('trigger must be running_host|active_session');
  if (trigger === 'active_session' && body.admission !== 'allow_connections') return fail('active_session requires allow_connections admission');
  if (typeof body.detect_known_tools !== 'boolean') return fail('detect_known_tools must be boolean');
  if (!Number.isInteger(body.lease_ms) || body.lease_ms < 5000 || body.lease_ms > 60000) return fail('lease_ms must be an integer from 5000 to 60000');
  const policy = { mode: body.mode, admission: body.admission, protected_paths: [], tool_paths: [],
    detect_known_tools: body.detect_known_tools, lease_ms: body.lease_ms, scope, unknown_action: unknownAction, trigger };
  for (const [field, maximum] of [['protected_paths', 16], ['tool_paths', 128]]) {
    if (!Array.isArray(body[field]) || body[field].length > maximum) return fail(`${field} must be an array of at most ${maximum} paths`);
    const seen = new Set();
    for (const item of body[field]) {
      const path = normalizePath(item);
      if (path === null) return fail(`${field} requires absolute local drive paths without ADS, devices, wildcards, short names or relative components`);
      if (seen.has(path)) return fail(`duplicate path in ${field}`);
      seen.add(path);
      if (field === 'protected_paths') {
        if (!path.slice(3) || CRITICAL_TREES.has(path.slice(3).split('\\')[0])) return fail('protected_paths must name data directories outside drive roots and operating-system/application trees');
      } else {
        const base = path.split('\\').at(-1);
        if (!base.endsWith('.exe') || base.length <= 4) return fail('tool_paths must name exact .exe files');
        if (CRITICAL_IMAGES.has(base)) return fail('tool_paths cannot target Windows session services or the DLP agent');
      }
      policy[field].push(path);
    }
  }
  if (policy.mode !== 'off' && !policy.tool_paths.length &&
      (policy.admission === 'deny_configured_tools' || !policy.detect_known_tools)) {
    return fail('enabled protection requires exact tool_paths when blocking connections or automatic detection is disabled');
  }
  if (policy.mode !== 'off' && policy.scope === 'selected_directories' && !policy.protected_paths.length) return fail('selected-directory protection requires protected_paths');
  if (Buffer.byteLength(JSON.stringify(policy), 'utf8') > MAX_POLICY_BYTES) return fail('remote policy exceeds the 60000-byte endpoint delivery limit');
  return { ok: true, policy };
}

function policyJson(row) {
  const checked = validatePolicy(row.policy);
  if (!checked.ok) throw new Error('stored remote policy is invalid');
  const version = String(row.version);
  if (!/^[1-9][0-9]{0,18}$/.test(version) || BigInt(version) > 9223372036854775807n) throw new Error('stored remote policy version is invalid');
  // All server metadata stays outside policy: the endpoint rejects unknown fields.
  const result = { policy: checked.policy, version, updatedAt: row.updated_at, updatedBy: row.updated_by, scope: 'global' };
  if (Buffer.byteLength(JSON.stringify(result), 'utf8') > MAX_RESPONSE_BYTES) throw new Error('remote policy response exceeds endpoint delivery limit');
  return result;
}

function parseIfMatch(value) {
  const match = typeof value === 'string' && /^"([1-9][0-9]{0,18})"$/.exec(value);
  return match && BigInt(match[1]) <= 9223372036854775807n ? match[1] : null;
}

class RemotePolicyUpgradeRequiredError extends Error {
  constructor(requiredContract = 2) {
    super(requiredContract === 4
      ? 'This remote policy requires an updated agent supporting active-session triggers and automatic tool detection (contract 4). Existing cached controls have not been confirmed for this policy.'
      : requiredContract === 3
      ? 'This remote policy requires an updated agent supporting allow_connections admission (contract 3). Existing cached controls may still block connections and have not been confirmed for this policy.'
      : 'This remote policy requires an updated agent and driver supporting all-file scope and unknown-file decisions. Existing cached controls have not been confirmed for this policy.');
    this.name = 'RemotePolicyUpgradeRequiredError';
    this.requiredContract = requiredContract;
  }
}

function agentPolicyJson(row, contract) {
  const result = policyJson(row);
  if (contract === '4') return result;
  if (contract !== undefined && !['1', '2', '3'].includes(contract)) {
    const error = new Error('unsupported remote policy contract');
    error.status = 400;
    throw error;
  }
  // Older agents cannot validate either new activation semantics or enabled
  // automatic-only observation. Refuse instead of silently changing meaning.
  if (result.policy.mode !== 'off' &&
      (result.policy.trigger === 'active_session' || !result.policy.tool_paths.length)) {
    throw new RemotePolicyUpgradeRequiredError(4);
  }
  delete result.policy.trigger;
  if (contract === '3') return result;
  // An enabled read-only admission policy must never become network blocking or
  // Audit on older agents. Off is the sole translation: it clears old controls.
  if (result.policy.admission === 'allow_connections') {
    if (result.policy.mode !== 'off') throw new RemotePolicyUpgradeRequiredError(3);
    result.policy.admission = 'deny_configured_tools';
  }
  if (contract === '2') return result;
  // Off clears this feature on both generations; scope does not narrow cleanup.
  // Never pretend an older endpoint implements an enabled v2-only policy.
  if (result.policy.mode !== 'off' && (result.policy.scope !== 'selected_directories' || result.policy.unknown_action !== 'block')) {
    throw new RemotePolicyUpgradeRequiredError();
  }
  result.policy = Object.fromEntries(LEGACY_FIELDS.map(field => [field, result.policy[field]]));
  return result;
}

class RemotePolicyUnavailableError extends Error {
  constructor() {
    super('Remote policy is not initialized. Ask the server administrator to check database migrations (npm run migrate).');
    this.name = 'RemotePolicyUnavailableError';
  }
}

// Keep deployment failures distinct from an Off policy. Check only this SELECT
// for an absent table: a missing audit/enrollment table must remain an unrelated
// server error. Never create schema or substitute a policy during a request.
async function readPolicyRow(sql, forUpdate = false) {
  let rows;
  try {
    ({ rows } = await sql.query(`select * from remote_policy where id = 1${forUpdate ? ' for update' : ''}`));
  } catch (error) {
    if (error.code === '42P01') throw new RemotePolicyUnavailableError();
    throw error;
  }
  if (!rows.length) throw new RemotePolicyUnavailableError();
  return rows[0];
}

module.exports = { DEFAULT_POLICY, validatePolicy, normalizePath, policyJson, agentPolicyJson, parseIfMatch,
  readPolicyRow, RemotePolicyUnavailableError, RemotePolicyUpgradeRequiredError };
