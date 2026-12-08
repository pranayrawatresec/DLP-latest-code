'use strict';
// Endpoint READ-DENY policy — managed in the console, applied by the agent to the
// kernel driver (no command line). Two gates on every route: requireAuth (401)
// then requirePermission (403, denials audited). RBAC:
//   * read_deny_policy:read   - policy_author, sysadmin, auditor
//   * read_deny_policy:write  - policy_author
//
// The update and its audit entry commit in ONE transaction (atomic tamper-
// evidence). Parameterised SQL only. A single global row (id = 1).
const express = require('express');
const pool = require('../db/pool');
const { writeChainEntry, AUDIT_CHAIN_LOCK } = require('../lib/audit');
const { requireAuth } = require('../middleware/auth');
const { requirePermission } = require('../lib/rbac');

const { validateBluetoothMode } = require('../lib/bluetoothPolicy');

const router = express.Router();
router.use(requireAuth);

const MODES = new Set(['off', 'monitor', 'enforce']);
const POSTURES = new Set(['allowlist', 'blocklist']);
const READER_AUTHORITIES = new Set(['central', 'merge']);

function policyJson(row) {
  return {
    mode: row.mode,
    posture: row.posture,
    scanFixed: row.scan_fixed,
    watchPaths: row.watch_paths,
    failBlock: row.fail_block,
    // Whether the console list is the WHOLE reader allowlist ('central') or is
    // unioned with each endpoint's local rules ('merge', default). #9.
    readersAuthority: row.readers_authority,
    // Deny ALL sensitive reads by any process in an RDP (WTS remote) session
    // (strict / token model) — off by default. See migration 017.
    denyRemoteSessions: row.deny_remote_sessions ?? false,
    bluetoothMode: row.bluetooth_mode || 'off',
    updatedBy: row.updated_by,
    updatedAt: row.updated_at,
  };
}

// A watch path is a folder prefix on the fixed volume, e.g. "\Users". It must be
// backslash-anchored, printable, and bounded. "\" (the whole volume) IS allowed —
// unlike a bare drive root in a TRUST rule, watching everything is a deliberate
// (heavy) protection choice, not a bypass. One combination with it is refused:
// see unbootableCombination below.
function normalizeWatchPath(raw) {
  const s = raw.trim().replace(/\//g, '\\').replace(/\\+$/g, '');
  return s === '' ? '\\' : s;
}
function validWatchPath(p) {
  if (typeof p !== 'string') return false;
  const s = p.trim();
  if (!s || s.length > 260) return false;
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(s)) return false;
  return /^[\\/]/.test(s); // must start with a path separator
}

// Enforce + allowlist + fail-block over the WHOLE fixed drive: every process the
// agent has not granted (all of Windows, until its grant scan catches up) has
// every file read inspected, and any read that cannot be verified in time is
// denied. On 2026-12-07 this policy made a PC fail to boot and broke Windows
// services in the live session. The driver no longer enforces allowlist posture
// before the agent's first grant set, but the live-session risk remains, so the
// console refuses to save it.
function unbootableCombination(mode, posture, scanFixed, watchPaths, failBlock) {
  return (
    mode === 'enforce' &&
    posture === 'allowlist' &&
    failBlock === true &&
    scanFixed === true &&
    watchPaths.includes('\\')
  );
}

function validatePolicy(body) {
  const bt = validateBluetoothMode(body.bluetoothMode);
  if (!bt.ok) return bt;
  const mode = typeof body.mode === 'string' ? body.mode.trim() : '';
  if (!MODES.has(mode)) return { ok: false, error: 'mode must be off|monitor|enforce' };

  const posture = typeof body.posture === 'string' ? body.posture.trim() : '';
  if (!POSTURES.has(posture)) return { ok: false, error: 'posture must be allowlist|blocklist' };

  if (typeof body.scanFixed !== 'boolean') return { ok: false, error: 'scanFixed must be true or false' };
  if (typeof body.failBlock !== 'boolean') return { ok: false, error: 'failBlock must be true or false' };

  // Reader-allowlist authority (#9). Optional for back-compat: an older client
  // that omits it keeps the default 'merge' (today's union behaviour) — it can
  // never silently flip a site to 'central'.
  let readersAuthority = 'merge';
  if (body.readersAuthority !== undefined) {
    readersAuthority = typeof body.readersAuthority === 'string' ? body.readersAuthority.trim() : '';
    if (!READER_AUTHORITIES.has(readersAuthority)) {
      return { ok: false, error: 'readersAuthority must be central|merge' };
    }
  }

  // Deny sensitive access in remote (RDP) sessions (#RDP). Optional for
  // back-compat: an older client that omits it keeps the default (off). Only an
  // explicit `true` turns it on — it can never silently flip on.
  let denyRemoteSessions = false;
  if (body.denyRemoteSessions !== undefined) {
    if (typeof body.denyRemoteSessions !== 'boolean') {
      return { ok: false, error: 'denyRemoteSessions must be true or false' };
    }
    denyRemoteSessions = body.denyRemoteSessions;
  }

  const wp = body.watchPaths;
  if (!Array.isArray(wp) || wp.length > 16) {
    return { ok: false, error: 'watchPaths must be an array of at most 16 folder prefixes' };
  }
  const watchPaths = [];
  for (const p of wp) {
    if (!validWatchPath(p)) {
      return {
        ok: false,
        error: `invalid watch path ${JSON.stringify(p)} — use a folder prefix like \\Users`,
      };
    }
    watchPaths.push(normalizeWatchPath(p));
  }
  // Watching the fixed drive with no folders selected would attach C: but inspect
  // nothing — almost certainly a mistake. Guide the admin to pick folders.
  if (body.scanFixed && watchPaths.length === 0) {
    return {
      ok: false,
      error: 'pick at least one folder to watch (e.g. \\Users), or turn off fixed-drive scanning',
    };
  }
  if (unbootableCombination(mode, posture, body.scanFixed, watchPaths, body.failBlock)) {
    return {
      ok: false,
      error:
        'enforce + allowlist + fail-block on the whole drive (\\) makes every Windows process ' +
        'an untrusted reader of every file and can stop Windows from starting. Watch specific ' +
        'folders (e.g. \\Users), or turn fail-block off.',
    };
  }
  return {
    ok: true,
    mode,
    posture,
    scanFixed: body.scanFixed,
    watchPaths,
    failBlock: body.failBlock,
    readersAuthority,
    denyRemoteSessions,
    bluetoothMode: bt.value,
  };
}

// GET /api/read-deny-policy — the current policy.
router.get('/', requirePermission('read_deny_policy:read'), async (req, res, next) => {
  try {
    const { rows } = await pool.query('select * from read_deny_policy where id = 1');
    if (rows.length === 0) return res.status(404).json({ error: 'policy not initialised' });
    res.json({ policy: policyJson(rows[0]) });
  } catch (err) {
    next(err);
  }
});

// PUT /api/read-deny-policy — replace the policy (whole object).
router.put('/', requirePermission('read_deny_policy:write'), async (req, res, next) => {
  const v = validatePolicy(req.body || {});
  if (!v.ok) return res.status(400).json({ error: v.error });

  const client = await pool.connect();
  try {
    await client.query('begin');
    await client.query('select pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK]);
    const { rows } = await client.query(
      `update read_deny_policy
          set mode=$1, posture=$2, scan_fixed=$3, watch_paths=$4, fail_block=$5,
              readers_authority=$6, deny_remote_sessions=$7, updated_by=$8, bluetooth_mode=COALESCE($9, bluetooth_mode), updated_at=now()
        where id = 1
      returning *`,
      [
        v.mode,
        v.posture,
        v.scanFixed,
        JSON.stringify(v.watchPaths),
        v.failBlock,
        v.readersAuthority,
        v.denyRemoteSessions,
        req.user.email,
        v.bluetoothMode,
      ]
    );
    await writeChainEntry(client, req.user.email, 'read_deny_policy.update', 'read-deny', {
      mode: v.mode,
      posture: v.posture,
      scanFixed: v.scanFixed,
      watchPaths: v.watchPaths,
      failBlock: v.failBlock,
      readersAuthority: v.readersAuthority,
      denyRemoteSessions: v.denyRemoteSessions,
      bluetoothMode: v.bluetoothMode,
    });
    await client.query('commit');
    res.json({ policy: policyJson(rows[0]) });
  } catch (err) {
    try {
      await client.query('rollback');
    } catch (_) {
      /* already unwound */
    }
    next(err);
  } finally {
    client.release();
  }
});

// --- Per-group policy (per-machine/per-group targeting) ---------------------
// The Default group's policy IS the global read_deny_policy (id=1): editing the
// Default group here writes id=1, exactly like PUT /. A non-default group keeps its
// own OVERRIDE in group_read_deny_policy; with none it INHERITS the Default.

function parseGroupId(raw) {
  return /^\d+$/.test(raw) ? Number(raw) : NaN;
}

// GET /api/read-deny-policy/group/:groupId — the group's effective policy, plus
// whether it is the group's own override or inherited from Default.
router.get('/group/:groupId', requirePermission('read_deny_policy:read'), async (req, res, next) => {
  const groupId = parseGroupId(req.params.groupId);
  if (!Number.isInteger(groupId) || groupId <= 0) return res.status(404).json({ error: 'group not found' });
  try {
    const g = await pool.query('select id, name, is_default from groups where id = $1', [groupId]);
    if (g.rows.length === 0) return res.status(404).json({ error: 'group not found' });
    const group = { id: g.rows[0].id, name: g.rows[0].name, isDefault: g.rows[0].is_default };

    if (group.isDefault) {
      const { rows } = await pool.query('select * from read_deny_policy where id = 1');
      return res.json({ policy: policyJson(rows[0]), group, inheritsDefault: false, hasOverride: true });
    }
    const o = await pool.query('select * from group_read_deny_policy where group_id = $1', [groupId]);
    if (o.rows.length) {
      return res.json({ policy: policyJson(o.rows[0]), group, inheritsDefault: false, hasOverride: true });
    }
    // No override => show the inherited Default policy (read-only until customised).
    const d = await pool.query('select * from read_deny_policy where id = 1');
    return res.json({ policy: policyJson(d.rows[0]), group, inheritsDefault: true, hasOverride: false });
  } catch (err) {
    next(err);
  }
});

// PUT /api/read-deny-policy/group/:groupId — set the group's policy. Default group
// writes the global id=1; a non-default group upserts its own override.
router.put('/group/:groupId', requirePermission('read_deny_policy:write'), async (req, res, next) => {
  const groupId = parseGroupId(req.params.groupId);
  if (!Number.isInteger(groupId) || groupId <= 0) return res.status(404).json({ error: 'group not found' });
  const v = validatePolicy(req.body || {});
  if (!v.ok) return res.status(400).json({ error: v.error });

  const client = await pool.connect();
  try {
    await client.query('begin');
    await client.query('select pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK]);
    const g = await client.query('select id, is_default from groups where id = $1', [groupId]);
    if (g.rows.length === 0) {
      await client.query('rollback');
      return res.status(404).json({ error: 'group not found' });
    }
    let rows;
    if (g.rows[0].is_default) {
      ({ rows } = await client.query(
        `update read_deny_policy
            set mode=$1, posture=$2, scan_fixed=$3, watch_paths=$4, fail_block=$5,
                readers_authority=$6, deny_remote_sessions=$7, updated_by=$8, bluetooth_mode=COALESCE($9, bluetooth_mode), updated_at=now()
          where id = 1
        returning *`,
        [v.mode, v.posture, v.scanFixed, JSON.stringify(v.watchPaths), v.failBlock, v.readersAuthority, v.denyRemoteSessions, req.user.email, v.bluetoothMode]
      ));
      await writeChainEntry(client, req.user.email, 'read_deny_policy.update', 'read-deny', {
        group: 'default',
        mode: v.mode, posture: v.posture, scanFixed: v.scanFixed,
        watchPaths: v.watchPaths, failBlock: v.failBlock, readersAuthority: v.readersAuthority,
        denyRemoteSessions: v.denyRemoteSessions,
        bluetoothMode: v.bluetoothMode,
      });
    } else {
      ({ rows } = await client.query(
        `insert into group_read_deny_policy
           (group_id, mode, posture, scan_fixed, watch_paths, fail_block, readers_authority, deny_remote_sessions, updated_by, bluetooth_mode, updated_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, now())
         on conflict (group_id) do update set
           mode=excluded.mode, posture=excluded.posture, scan_fixed=excluded.scan_fixed,
           watch_paths=excluded.watch_paths, fail_block=excluded.fail_block,
           readers_authority=excluded.readers_authority,
           deny_remote_sessions=excluded.deny_remote_sessions, updated_by=excluded.updated_by,
           bluetooth_mode=COALESCE(excluded.bluetooth_mode, group_read_deny_policy.bluetooth_mode),
           updated_at=now()
         returning *`,
        [groupId, v.mode, v.posture, v.scanFixed, JSON.stringify(v.watchPaths), v.failBlock, v.readersAuthority, v.denyRemoteSessions, req.user.email, v.bluetoothMode]
      ));
      await writeChainEntry(client, req.user.email, 'read_deny_policy.group_update', String(groupId), {
        mode: v.mode, posture: v.posture, scanFixed: v.scanFixed,
        watchPaths: v.watchPaths, failBlock: v.failBlock, readersAuthority: v.readersAuthority,
        denyRemoteSessions: v.denyRemoteSessions,
        bluetoothMode: v.bluetoothMode,
      });
    }
    await client.query('commit');
    res.json({ policy: policyJson(rows[0]) });
  } catch (err) {
    try {
      await client.query('rollback');
    } catch (_) {
      /* already unwound */
    }
    next(err);
  } finally {
    client.release();
  }
});

// DELETE /api/read-deny-policy/group/:groupId — drop a group's override so it
// INHERITS the Default again. The Default group has no override to drop.
router.delete('/group/:groupId', requirePermission('read_deny_policy:write'), async (req, res, next) => {
  const groupId = parseGroupId(req.params.groupId);
  if (!Number.isInteger(groupId) || groupId <= 0) return res.status(404).json({ error: 'group not found' });
  const client = await pool.connect();
  try {
    await client.query('begin');
    await client.query('select pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK]);
    const g = await client.query('select is_default from groups where id = $1', [groupId]);
    if (g.rows.length === 0) {
      await client.query('rollback');
      return res.status(404).json({ error: 'group not found' });
    }
    if (g.rows[0].is_default) {
      await client.query('rollback');
      return res.status(400).json({ error: 'the Default group has no override to reset' });
    }
    await client.query('delete from group_read_deny_policy where group_id = $1', [groupId]);
    await writeChainEntry(client, req.user.email, 'read_deny_policy.group_reset', String(groupId), {});
    await client.query('commit');
    res.status(204).end();
  } catch (err) {
    try {
      await client.query('rollback');
    } catch (_) {
      /* already unwound */
    }
    next(err);
  } finally {
    client.release();
  }
});

module.exports = router;

module.exports.validatePolicy = validatePolicy;
