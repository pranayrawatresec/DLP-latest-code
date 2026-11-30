'use strict';
// =====================================================================
// Agent-facing app (Plane 2, guide §2.2). Served ONLY on the mTLS listener
// (bin/agent-server.js) — a DIFFERENT trust surface from the admin console:
//   * the console port trusts session cookies from humans
//   * this port trusts client CERTIFICATES from machines
// They never mix. No sessions, no cookies here.
//
// Routes:
//   POST /agent/enroll    the ONLY route reachable without a client cert (a
//                         new PC has none yet). A one-time token is the proof
//                         the install was sanctioned. Token -> signed cert.
//   POST /agent/checkin   requires a valid client cert (mutual TLS). The
//                         heartbeat: prove identity, update last_seen,
//                         advertise the latest index bundle version. (Phase 3
//                         will issue the licensed entitlement token here.)
//   GET  /agent/index     mTLS. Streams the latest signed index bundle
//                         (docs/index-bundle-format.md).
//   POST /agent/incidents mTLS. An agent reports a detection verdict
//                         (hashes/ids only — never captured content).
//   GET  /agent/ml-policy mTLS. The ML document-classification policy (the
//                         second, independent detection signal next to
//                         IDM/EDM fingerprinting): which of the 29 business
//                         function classes an admin marked sensitive, and at
//                         what confidence. Metadata only — ids and numbers.
// =====================================================================
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const pool = require('../db/pool');
const { audit, writeChainEntry, AUDIT_CHAIN_LOCK } = require('../lib/audit');
const { signCertificateRequest, loadCaCertificatePem, canonicalSerial } = require('../lib/ca');
const { redeemToken } = require('../lib/enrollmentTokens');
const { latestBundle, latestBundleVersion, INDEX_DIR } = require('../lib/indexBundle');
const { effectivePolicyForGroup } = require('../lib/groupPolicy');
const { agentPolicyJson: remotePolicyJson, readPolicyRow: readRemotePolicyRow,
  RemotePolicyUnavailableError, RemotePolicyUpgradeRequiredError } = require('../lib/remotePolicy');
const { policyJson: capturePolicyJson, readPolicyRow: readCapturePolicyRow,
  CapturePolicyUnavailableError, validateReport: validateCaptureReport,
  policyForAgent: capturePolicyForAgent, containmentEvents: captureContainmentEvents } = require('../lib/capturePolicy');

const CHECKIN_INTERVAL_SECONDS = Number(process.env.CHECKIN_INTERVAL_SECONDS || 300);

const app = express();
// CSRs are ~1-2 KB; cap the body to blunt large-payload abuse on an
// unauthenticated endpoint.
app.use(express.json({ limit: '64kb' }));

function str(v, max = 255) {
  return v == null ? null : String(v).slice(0, max);
}

// pg returns NUMERIC as a STRING (it will not fit an IEEE double losslessly in
// the general case, so node-postgres refuses to guess). Our confidences are
// NUMERIC(4,3) — three decimals, always exactly representable — so converting
// is safe here, and it is REQUIRED: the agent parses these as JSON numbers, and
// "0.800" on the wire would break a `confidence >= threshold` comparison.
function num(v) {
  return v == null ? null : Number(v);
}

// --- Org Root Key + KEK unwrap (Node built-in crypto only) -------------
// Mirror of routes/encryption.js so the agent surface can UNWRAP the KEKs it
// wrapped there. Read the ORK at request time (not module load) so ops can fix
// .env + restart without a stale capture; never logged. Absent/malformed ORK
// => callers fail secure (503). Key material BYTES are never logged/returned in
// any log — only key ids.
function orgRootKey() {
  const hex = process.env.DLP_ORG_ROOT_KEY || '';
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}

// Inverse of routes/encryption.js wrapKek. Layout: nonce(12) || ct || tag(16).
// Returns the 32-byte plaintext KEK; throws on auth failure (wrong ORK/tamper).
function unwrapKek(wrapped, ork) {
  const nonce = wrapped.subarray(0, 12);
  const tag = wrapped.subarray(wrapped.length - 16);
  const ct = wrapped.subarray(12, wrapped.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', ork, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

// --- POST /agent/enroll ------------------------------------------------
// Reachable WITHOUT a client certificate (the agent has none yet).
// Everything happens in ONE transaction: consume the token, insert the
// agent, sign the CSR, bind the serial — so a failure never wastes a token
// use and never leaves a half-created agent.
app.post('/agent/enroll', async (req, res, next) => {
  const { token, csrPem, hostname } = req.body || {};
  const os = str(req.body?.os);
  const agentVersion = str(req.body?.agentVersion, 64);
  if (!token || !csrPem || !hostname) {
    return res.status(400).json({ error: 'token, csrPem and hostname are required' });
  }
  const host = str(hostname);

  let client;
  try {
    client = await pool.connect();
    await client.query('begin');

    // 1) Atomically consume one token use (row-locked within this txn).
    const redeem = await redeemToken(String(token), { db: client });
    if (!redeem.ok) {
      await client.query('rollback');
      // Recognized-but-unusable tokens are a security signal → audit them.
      // Unknown/missing tokens are the flood vector (random guessing) →
      // reject generically WITHOUT an audit row, so probing can't bloat the
      // append-only log.
      if (redeem.reason !== 'unknown_token' && redeem.reason !== 'missing_token') {
        await audit('agent-enroll', 'agent.enroll_rejected', host, { reason: redeem.reason });
      }
      return res.status(403).json({ error: 'enrollment rejected' });
    }

    // 2) Create the agent row to obtain the server-assigned identity.
    const ins = await client.query(
      `insert into agents (hostname, os, agent_version, status)
       values ($1, $2, $3, 'enrolled') returning id`,
      [host, os, agentVersion]
    );
    const agentId = ins.rows[0].id;

    // 3) Sign the CSR — identity is OURS to assign (never what the CSR asked).
    //    Throws on malformed / weak / unsupported keys; rollback releases the
    //    token use and the agent row.
    let signed;
    try {
      signed = signCertificateRequest(String(csrPem), { commonName: `dlp-agent-${agentId}` });
    } catch (csrErr) {
      await client.query('rollback');
      await audit('agent-enroll', 'agent.enroll_rejected', host, { reason: `csr:${csrErr.message}` });
      return res.status(400).json({ error: 'invalid certificate request' });
    }

    // 4) Bind the issued certificate's serial to the agent.
    await client.query('update agents set cert_serial = $2, cert_not_after = $3 where id = $1', [
      agentId,
      signed.serial,
      signed.notAfter,
    ]);
    await client.query('commit');

    await audit('agent-enroll', 'agent.enroll', agentId, {
      hostname: host,
      tokenId: redeem.tokenId,
      certSerial: signed.serial,
    });

    return res.status(201).json({
      agentId,
      certificate: signed.certPem,
      ca: loadCaCertificatePem(), // agent pins this to verify the server later
      checkinIntervalSeconds: CHECKIN_INTERVAL_SECONDS,
    });
  } catch (err) {
    if (client) await client.query('rollback').catch(() => {});
    next(err);
  } finally {
    if (client) client.release();
  }
});

// --- mTLS gate: everything below REQUIRES a valid client certificate ---
app.use((req, res, next) => {
  // rejectUnauthorized is false on the listener (so /agent/enroll works
  // without a cert), so we enforce it ourselves here.
  if (!req.socket.authorized) {
    return res.status(401).json({ error: 'client certificate required' });
  }
  next();
});

// --- POST /agent/checkin ----------------------------------------------
// The heartbeat. Identity comes from the mTLS client certificate, not the
// body. Routine check-ins are deliberately NOT audited (a thousand agents
// every few minutes would drown the log) — only status transitions and
// refusals are.
app.post('/agent/checkin', async (req, res, next) => {
  let client;
  try {
    client = await pool.connect();
    const peer = req.socket.getPeerCertificate();
    const serial = canonicalSerial(peer.serialNumber || '');

    const { rows } = await client.query(
      'select id, status from agents where cert_serial = $1',
      [serial]
    );
    const agent = rows[0];

    if (!agent) {
      // Cert chains to our CA but no agent owns this serial — an anomaly.
      await audit('agent-checkin', 'agent.checkin_unknown', serial);
      return res.status(403).json({ error: 'unknown agent' });
    }
    if (agent.status === 'retired') {
      // Server-side de-enrollment / revocation (fail secure): no renewal.
      await audit('agent-checkin', 'agent.checkin_refused', agent.id, { reason: 'retired' });
      return res.status(403).json({ error: 'agent retired' });
    }

    const wasFirst = agent.status === 'enrolled';
    await client.query(
      `update agents set last_seen = now(), status = 'active',
              agent_version = coalesce($2, agent_version)
        where id = $1`,
      [agent.id, str(req.body?.agentVersion, 64)]
    );
    if (wasFirst) {
      await audit('agent-checkin', 'agent.activated', agent.id);
    }

    return res.json({
      status: 'active',
      agentId: agent.id,
      checkinIntervalSeconds: CHECKIN_INTERVAL_SECONDS,
      policyBundle: null, // signed policy arrives with the policy phase
      // Latest compiled index bundle version (0 = none yet). The agent
      // compares against its cached bundle and fetches GET /agent/index
      // when behind.
      index: { latest: await latestBundleVersion() },
      // entitlement token is issued here in Phase 3 (licensing/seat metering)
    });
  } catch (err) {
    next(err);
  } finally {
    if (client) client.release();
  }
});

// Resolve the calling agent from its mTLS client certificate (the gate above
// already guaranteed the cert chains to our CA). Returns null after sending
// the refusal response itself — same semantics as check-in: unknown serials
// and retired agents are refused fail-secure and audited.
async function requireKnownAgent(req, res, actor) {
  const peer = req.socket.getPeerCertificate();
  const serial = canonicalSerial(peer.serialNumber || '');
  const { rows } = await pool.query(
    'select id, status, group_id from agents where cert_serial = $1',
    [serial]
  );
  const agent = rows[0];
  if (!agent) {
    await audit(actor, 'agent.refused_unknown', serial);
    res.status(403).json({ error: 'unknown agent' });
    return null;
  }
  if (agent.status === 'retired') {
    await audit(actor, 'agent.refused', agent.id, { reason: 'retired' });
    res.status(403).json({ error: 'agent retired' });
    return null;
  }
  return agent;
}

// --- "Mark as sensitive" from an endpoint (see agent/endpointMark.js) -------
require('./endpointMark').register(app, {
  requireKnownAgent,
  rawBody: require('../lib/rawBody'),
});

// --- GET /agent/index ---------------------------------------------------
// Streams the latest signed index bundle. The bundle is signed by the CA
// (the agent verifies with its pinned ca.pem before loading), so transport
// integrity is belt-and-braces on top of mTLS. Routine downloads are, like
// routine check-ins, deliberately NOT audited.
app.get('/agent/index', async (req, res, next) => {
  try {
    const agent = await requireKnownAgent(req, res, 'agent-index');
    if (!agent) return;

    const bundle = await latestBundle();
    if (!bundle) return res.status(404).json({ error: 'no index bundle available' });

    // file_ref is server-generated; basename() is defense in depth only.
    const file = path.join(INDEX_DIR, path.basename(bundle.file_ref));
    let stat;
    try {
      stat = await fs.promises.stat(file);
    } catch {
      // Row exists but the file is gone — an operator problem, not a 404
      // the agent should treat as "no bundle exists".
      return res.status(500).json({ error: 'bundle file unavailable' });
    }
    res.status(200);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Length', String(stat.size));
    res.setHeader('X-Bundle-Version', String(bundle.version));
    res.setHeader('X-Bundle-Sha256', String(bundle.sha256));
    const stream = fs.createReadStream(file);
    stream.on('error', () => res.destroy()); // headers already sent — abort, never half-succeed
    stream.pipe(res);
  } catch (err) {
    next(err);
  }
});

// --- GET /agent/trusted-config -----------------------------------------
// mTLS. Delivers the trusted-destination whitelist AND the UNWRAPPED KEK bytes
// the agent needs to seal/open .dlpenc files, so agents stop relying on local
// [crypto]/[usb] config (M6). The mTLS body is the protection — same trust
// level as the policy/index bundle the agent already receives.
//
// keys[] = the UNWRAPPED KEK bytes for every key referenced by a destination
// PLUS every key whose state='rotated' (so agents can still OPEN older files).
// Destroyed keys are NEVER included. If the ORK is missing/malformed => 503
// (fail secure). Key material BYTES never enter any log/audit — only key ids.
app.get('/agent/trusted-config', async (req, res, next) => {
  const keks = []; // plaintext buffers to zero in finally
  try {
    const agent = await requireKnownAgent(req, res, 'agent-keys');
    if (!agent) return;

    const ork = orgRootKey();
    if (!ork) {
      // Fail secure: no ORK => cannot unwrap anything, deliver nothing.
      return res.status(503).json({ error: 'encryption not configured' });
    }

    const destRes = await pool.query(
      `select channel, matcher, mode, key_id, on_block_band
         from trusted_destinations
        order by created_at desc, id desc`
    );
    const destinations = destRes.rows.map((row) => ({
      channel: row.channel,
      matcher: row.matcher,
      mode: row.mode,
      keyId: row.key_id,
      onBlockBand: row.on_block_band,
    }));

    // Every key a destination references (active or rotated) PLUS every rotated
    // key, minus anything destroyed. octet-length guard is defense in depth.
    const keyRes = await pool.query(
      `select id, wrapped_kek from encryption_keys
        where state <> 'destroyed'
          and (state = 'rotated' or id in (select key_id from trusted_destinations))
        order by id`
    );

    let keys;
    try {
      keys = keyRes.rows.map((row) => {
        const kek = unwrapKek(row.wrapped_kek, ork);
        keks.push(kek);
        const keyB64 = kek.toString('base64');
        return { id: row.id, keyB64 };
      });
    } catch (_) {
      // Unwrap failed (wrong ORK / tampered wrapped_kek). Fail secure: deliver
      // nothing rather than a partial keyring. Never surface the byte error.
      return res.status(503).json({ error: 'encryption not configured' });
    }

    // Audit ONE entry per successful delivery — IDS ONLY, never bytes.
    await audit('agent-keys', 'agent.keys_delivered', agent.id, {
      keyIds: keys.map((k) => k.id),
      destinationCount: destinations.length,
    });

    return res.status(200).json({ destinations, keys });
  } catch (err) {
    next(err);
  } finally {
    // Zero the plaintext KEK buffers right after base64-encoding.
    for (const k of keks) k.fill(0);
  }
});

// --- GET /agent/trusted-readers ----------------------------------------
// mTLS. Delivers the sanctioned-reader allowlist for the read-deny "allowlist
// posture" — the applications endpoints may let read sensitive content locally.
// Metadata only ({matchType, value}); NO secrets, so this is independent of the
// Org Root Key (a site can run read-deny without configuring encryption). The
// agent treats every process NOT matching one of these as an untrusted reader.
app.get('/agent/trusted-readers', async (req, res, next) => {
  try {
    const agent = await requireKnownAgent(req, res, 'agent-readers');
    if (!agent) return;

    // Per-group scoping: deliver GLOBAL readers (group_id NULL) + the agent's own
    // group's readers. An agent with no explicit group (group_id NULL) is in the
    // Default group, so its effective group resolves to the Default group's id —
    // keeping the NULL-means-Default convention consistent with policy delivery.
    const { rows } = await pool.query(
      `select kind, match_type, value from trusted_readers
        where group_id is null
           or group_id = coalesce($1, (select id from groups where is_default limit 1))
        order by created_at desc, id desc`,
      [agent.group_id ?? null]
    );
    // Deliver kind so the agent can apply deny-overrides. Older agents ignore the
    // extra field (default 'allow'); a missing kind on an older server likewise
    // defaults to 'allow' agent-side — back-compatible in both directions.
    const readers = rows.map((row) => ({ kind: row.kind || 'allow', matchType: row.match_type, value: row.value }));

    // One audit row per delivery — the allowlist is policy; who received it and
    // how large it was is worth the trail (values are metadata, never secrets).
    await audit('agent-readers', 'agent.readers_delivered', agent.id, {
      readerCount: readers.length,
      groupId: agent.group_id ?? null,
    });

    return res.status(200).json({ readers });
  } catch (err) {
    next(err);
  }
});

// --- GET /agent/read-deny-policy ---------------------------------------
// The endpoint read-deny policy (mode / posture / scope / fail behaviour). The
// agent applies this to the kernel driver programmatically — mode knob, watch
// config, volume attach — so the operator never touches a command line. Metadata
// only, no secrets (independent of the Org Root Key).
app.get('/agent/read-deny-policy', async (req, res, next) => {
  try {
    const agent = await requireKnownAgent(req, res, 'agent-policy');
    if (!agent) return;

    // Per-group targeting: resolve the effective policy for this agent's group
    // (group_id NULL => Default). A group with no override inherits the Default
    // (read_deny_policy id=1) — so unassigned agents get exactly today's policy.
    const p = await effectivePolicyForGroup(agent.group_id);
    const policy = {
      mode: p.mode,
      posture: p.posture,
      scanFixed: p.scan_fixed,
      watchPaths: p.watch_paths,
      failBlock: p.fail_block,
      // 'central' => local [[trusted_readers]] are ignored on the endpoint (#9);
      // 'merge' (default) => union with local, as before.
      readersAuthority: p.readers_authority || 'merge',
      // Deny ALL sensitive reads by any process in an RDP (WTS remote) session
      // (strict / token model). Off by default; see migration 017.
      denyRemoteSessions: p.deny_remote_sessions ?? false,
      bluetoothMode: p.bluetooth_mode || 'off',
    };

    await audit('agent-policy', 'agent.policy_delivered', agent.id, {
      mode: policy.mode,
      posture: policy.posture,
      scanFixed: policy.scanFixed,
      groupId: agent.group_id ?? null,
    });

    return res.status(200).json({ policy });
  } catch (err) {
    next(err);
  }
});

// Global remote policy. Uses the existing mTLS and enrolled-agent gates. A
// missing/malformed policy is a delivery failure, never an implicit off update.
app.get('/agent/remote-policy', async (req, res, next) => {
  try {
    const agent = await requireKnownAgent(req, res, 'agent-remote');
    if (!agent) return;
    if (req.query.contract !== undefined && !['1', '2', '3', '4'].includes(req.query.contract)) {
      return res.status(400).json({ error: 'unsupported remote policy contract' });
    }
    const result = remotePolicyJson(await readRemotePolicyRow(pool), req.query.contract);
    await audit('agent-remote', 'agent.remote_policy_delivered', agent.id, {
      mode: result.policy.mode, version: result.version, scope: 'global',
    });
    return res.set('ETag', `"${result.version}"`).set('Cache-Control', 'no-store').status(200).json(result);
  } catch (err) {
    if (err instanceof RemotePolicyUnavailableError) return res.set('Cache-Control', 'no-store').status(503).json({ error: err.message });
    if (err instanceof RemotePolicyUpgradeRequiredError) return res.set('Cache-Control', 'no-store').status(426).json({ error: err.message, code: 'remote_policy_upgrade_required', requiredContract: err.requiredContract });
    next(err);
  }
});

// Polling and metadata reports share one mTLS/enrollment-gated operation.
// Routine reports are not audit events; the console save is atomically audited.
app.post('/agent/capture-policy', async (req, res, next) => {
  try {
    const agent = await requireKnownAgent(req, res, 'agent-capture');
    if (!agent) return;
    if (req.query.contract !== '1') return res.status(400).json({ error: 'Unsupported capture policy contract' });
    const report = validateCaptureReport(req.body);
    if (!report) return res.status(400).json({ error: 'Invalid capture status report' });
    const result = capturePolicyForAgent(capturePolicyJson(await readCapturePolicyRow(pool)), report.contract);
    const upsert = client => client.query(`insert into agent_capture_status(agent_id,report) values($1,$2::jsonb)
      on conflict(agent_id) do update set report=excluded.report, received_at=now()`, [agent.id, JSON.stringify(report)]);
    // Routine reports are not audit events, but a hold failure or a session
    // restriction is: the transition and its audit entry commit together, so a
    // change is never recorded without its row nor a row without the change.
    const previous = (await pool.query('select report from agent_capture_status where agent_id=$1', [agent.id])).rows[0]?.report;
    const events = captureContainmentEvents(previous, report);
    if (!events.length) await upsert(pool);
    else {
      const client = await pool.connect();
      try {
        await client.query('begin');
        await client.query('select pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK]);
        await upsert(client);
        for (const event of events) await writeChainEntry(client, 'agent-capture', event.action, agent.id, event.detail);
        await client.query('commit');
      } catch (failure) {
        try { await client.query('rollback'); } catch (_) { /* preserve original error */ }
        throw failure;
      } finally { client.release(); }
    }
    return res.set('ETag', `"${result.version}"`).set('Cache-Control', 'no-store').json(result);
  } catch (error) {
    if (error instanceof CapturePolicyUnavailableError) return res.status(503).json({ error: error.message });
    next(error);
  }
});

// --- GET /agent/clipboard-policy ---------------------------------------
// The endpoint clipboard policy (mode / block-images / fail behaviour). The
// per-session clipboard helper the DLPAgent service spawns applies this: monitor
// = classify + audit a sensitive copy, enforce = clear the clipboard so the paste
// yields nothing. Metadata only, no secrets, and NEVER any clipboard content.
app.get('/agent/clipboard-policy', async (req, res, next) => {
  try {
    const agent = await requireKnownAgent(req, res, 'agent-clip');
    if (!agent) return;

    // A single global policy (id=1) today; group targeting can mirror read-deny later.
    const { rows } = await pool.query('select * from clipboard_policy where id = 1');
    const row = rows[0] || { mode: 'off', block_images: false, fail_block: true };
    const policy = {
      mode: row.mode,
      blockImages: row.block_images ?? false,
      failBlock: row.fail_block ?? true,
    };

    await audit('agent-clip', 'agent.clipboard_policy_delivered', agent.id, {
      mode: policy.mode,
      blockImages: policy.blockImages,
    });

    return res.status(200).json({ policy });
  } catch (err) {
    next(err);
  }
});

// --- GET /agent/ml-policy ----------------------------------------------
// The ML document-classification policy. The agent carries an ONNX classifier
// that predicts ONE of 29 business-function classes for a document; this route
// tells it WHICH of those classes the site treats as sensitive and at what
// confidence. That signal is ORed with IDM/EDM fingerprinting on the endpoint —
// it can only ADD sensitivity, never downgrade a fingerprint hit.
//
// Metadata only: label ids, numbers and booleans. No secrets, no model file, no
// document text ever crosses this surface (independent of the Org Root Key).
//
// Fail-secure shape: with enabled=false, or with an EMPTY labels array, the ML
// signal is INERT on the endpoint — so a missing singleton row (or an admin who
// enabled the feature before choosing classes) can never start blocking. The
// agent persists this response and keeps applying it when we are unreachable.
// denyUnclassified rides the same envelope and is inert under those same
// conditions; it defaults FALSE everywhere it can be absent (see below).
app.get('/agent/ml-policy', async (req, res, next) => {
  try {
    const agent = await requireKnownAgent(req, res, 'agent-ml');
    if (!agent) return;

    // A single global policy (id=1) today; group targeting can mirror read-deny
    // later. The fallback mirrors the migration defaults but with the safest
    // possible reading: disabled => the agent runs no ML at all.
    const { rows } = await pool.query('select * from ml_policy where id = 1');
    const row = rows[0] || {
      enabled: false, min_confidence: 0.700, action: 'audit',
      fail_block: true, deny_unclassified: false, model_version: 'V6.2.01',
    };

    // The classes an admin marked sensitive, in the model's FROZEN logits order
    // (ml_labels.idx) so the agent's list is stable and diffable across syncs.
    // min_confidence is NULL when the label inherits the policy-wide floor —
    // delivered as null, resolved agent-side, never silently substituted here.
    const labRes = await pool.query(
      `select s.label_id, s.min_confidence
         from ml_sensitive_labels s
         join ml_labels l on l.id = s.label_id
        order by l.idx`
    );

    const policy = {
      enabled: row.enabled ?? false,
      // NUMERIC arrives as a string from pg — convert (see num() above).
      minConfidence: num(row.min_confidence) ?? 0.7,
      action: row.action || 'audit',
      failBlock: row.fail_block ?? true,
      // The posture switch for the kernel READ path. That path has a 500 ms reply
      // budget on a single-threaded loop, so it never runs inference — it looks the
      // file's content hash up in the agent's classification cache. This says what
      // a MISS means: false (default) = decide on fingerprints alone exactly as
      // before and queue the file for background classification; true = reply NO
      // VERDICT so the driver denies the read and the queued classification makes
      // the retry authoritative. Delivered explicitly rather than defaulted
      // agent-side: an old row, or a row we could not read, must read as FALSE
      // here — the failure mode of this switch is a denial storm, not a leak.
      denyUnclassified: row.deny_unclassified ?? false,
      // The label space + graph this policy was authored against. An agent
      // carrying a DIFFERENT model must not silently reuse these thresholds:
      // index 6 only means FIN under this version.
      modelVersion: row.model_version || 'V6.2.01',
      labels: labRes.rows.map((r) => ({
        id: r.label_id,
        minConfidence: num(r.min_confidence),
      })),
    };
    // updatedBy/updatedAt are console provenance — deliberately NOT on this
    // surface: an endpoint has no business learning admin identities.

    await audit('agent-ml', 'agent.ml_policy_delivered', agent.id, {
      enabled: policy.enabled,
      labelCount: policy.labels.length,
      // Which endpoints actually RECEIVED the deny posture, and when. The console
      // save is audited separately; this is the delivery half, and it is what an
      // auditor reads when an estate starts denying first reads.
      denyUnclassified: policy.denyUnclassified,
    });

    return res.status(200).json({ policy });
  } catch (err) {
    next(err);
  }
});

// --- POST /agent/incidents ---------------------------------------------
// An agent reports a detection. The verdict carries hashes and ids ONLY —
// never captured file content (evidence blobs are a later phase). Identity
// comes from the certificate; the body cannot claim another agent.
app.post('/agent/incidents', async (req, res, next) => {
  try {
    const agent = await requireKnownAgent(req, res, 'agent-incident');
    if (!agent) return;

    const body = req.body || {};
    const channel = typeof body.channel === 'string' ? body.channel.trim().slice(0, 64) : '';
    if (!channel) return res.status(400).json({ error: 'channel is required' });
    const verdict = body.verdict;
    if (verdict === null || typeof verdict !== 'object' || Array.isArray(verdict)) {
      return res.status(400).json({ error: 'verdict must be an object' });
    }
    const fileName = str(body.fileName);
    const fileSha256 = str(body.fileSha256, 64);

    // Enrichment (all optional, all metadata — never content): what the agent
    // did, the endpoint user, and the detection type derived from the verdict.
    const ACTIONS = new Set(['blocked', 'audited', 'read_only', 'encrypted']);
    const actionRaw = str(body.actionTaken, 16);
    const actionTaken = ACTIONS.has(actionRaw) ? actionRaw : null;
    const osUser = str(body.osUser, 128) || null;
    // Seal metadata (additive, optional): the KEK id that sealed the file and
    // the hash of the resulting envelope. IDs/hashes only, never key material.
    const keyId = str(body.keyId, 128);
    const sealedSha256 = str(body.sealedSha256, 64);
    const idmN = Array.isArray(verdict.idm) ? verdict.idm.length : 0;
    const edmN = Array.isArray(verdict.edm) ? verdict.edm.length : 0;
    const fingerprintType =
      idmN && edmN ? 'idm+edm' : edmN ? 'edm' : idmN ? 'idm' : null;
    // The ML classifier is the SECOND, independent signal. It contributes only
    // when the agent actually ran it (status 'ok') AND its own fusion said the
    // predicted class is one the admin marked sensitive at or above threshold —
    // we badge what the endpoint decided, we do not re-derive it here (the agent
    // holds the policy that was in force at detection time). Anything else
    // ('unavailable' / 'skipped' / 'empty', or sensitive=false) is not a hit.
    const mlHit = !!(verdict.ml && verdict.ml.status === 'ok' && verdict.ml.sensitive === true);
    // OR, never AND: fingerprinting cannot see an unregistered document and the
    // model cannot name which document leaked. A verdict with NO ml key — every
    // agent shipped before this feature — yields exactly today's three values,
    // which is the point: 'idm' | 'edm' | 'idm+edm' | null are unchanged.
    const detectionType = mlHit
      ? (fingerprintType ? `${fingerprintType}+ml` : 'ml')
      : fingerprintType;
    // detection_incidents.detection_type is plain `text` with no length or CHECK
    // constraint (migration 005), so the longer 'idm+edm+ml' stores as-is — no
    // truncation, no migration needed. verdict_json is JSONB, so the additive
    // `ml` block persists verbatim with no schema change either.

    const { rows } = await pool.query(
      `insert into detection_incidents
         (agent_id, channel, verdict_json, file_name, file_sha256,
          action_taken, os_user, detection_type, key_id, sealed_sha256)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) returning id`,
      [agent.id, channel, JSON.stringify(verdict), fileName, fileSha256,
       actionTaken, osUser, detectionType, keyId, sealedSha256]
    );
    const incidentId = rows[0].id;
    // Audited (a detection is a security event) — channel + ids only,
    // never the verdict payload or file name.
    await audit('agent-incident', 'agent.incident_reported', incidentId, {
      agentId: agent.id,
      channel,
    });
    return res.status(201).json({ id: incidentId });
  } catch (err) {
    next(err);
  }
});

// JSON errors only on this surface — never an HTML page.
app.use((req, res) => res.status(404).json({ error: 'not found' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'internal error' });
});

module.exports = app;
