'use strict';
// "Mark as sensitive" from an endpoint (mTLS plane). A person with policy-changing
// access (permission protect:write) proves who they are with their console
// username and password, then the file goes into the same registration pipeline
// as a console upload.
//
//   POST /agent/protect-submit/login   {username,password} -> {ticket}
//   POST /agent/protect-submit/:ticket  raw file bytes      -> 202
//
// The password travels only in the small login request; the upload carries a
// 60 s, single-use ticket bound to the calling agent and the verified user.
// Nothing here logs a password, a ticket or file content.
const crypto = require('crypto');
const pool = require('../db/pool');
const { audit } = require('../lib/audit');
const { verifyCredentials } = require('../lib/credentials');
const { permissionsFor } = require('../lib/rbac');
const { registerDocument, ensureEndpointCollection } = require('../lib/protectedDocuments');

const PERMISSION = 'protect:write';
const TICKET_TTL_MS = 60 * 1000;
const MAX_TICKETS = 1000;
const MAX_UPLOAD_BYTES = 100 * 1024 * 1024;
// One endpoint cannot hammer passwords or lock a policy author out for everyone:
// per-agent failure budget on top of the per-account lockout.
const AGENT_FAILURE_LIMIT = 5;
const AGENT_FAILURE_WINDOW_MS = 15 * 60 * 1000;

const tickets = new Map(); // ticket -> { agentId, user, expires }
const failures = new Map(); // agentId -> { count, since }

function pruneTickets(now) {
  for (const [ticket, entry] of tickets) if (entry.expires <= now) tickets.delete(ticket);
}

function agentThrottled(agentId, now) {
  const f = failures.get(agentId);
  if (!f) return false;
  if (now - f.since > AGENT_FAILURE_WINDOW_MS) {
    failures.delete(agentId);
    return false;
  }
  return f.count >= AGENT_FAILURE_LIMIT;
}

function noteFailure(agentId, now) {
  const f = failures.get(agentId);
  if (!f || now - f.since > AGENT_FAILURE_WINDOW_MS) failures.set(agentId, { count: 1, since: now });
  else f.count += 1;
}

async function mayMarkFiles(userId) {
  const { rows } = await pool.query(
    `select r.name from user_roles ur join roles r on r.id = ur.role_id where ur.user_id = $1`,
    [userId]
  );
  return permissionsFor(rows.map((r) => r.name)).includes(PERMISSION);
}

function register(app, { requireKnownAgent, rawBody, deps = {} }) {
  const d = {
    audit, verifyCredentials, mayMarkFiles, registerDocument, ensureEndpointCollection, ...deps,
  };
  app.post('/agent/protect-submit/login', async (req, res, next) => {
    try {
      const agent = await requireKnownAgent(req, res, 'agent-protect-submit');
      if (!agent) return;
      const now = Date.now();
      const username = req.body && typeof req.body.username === 'string' ? req.body.username : '';
      const password = req.body && typeof req.body.password === 'string' ? req.body.password : '';
      if (!username || !password || username.length > 254 || password.length > 1024) {
        return res.status(400).json({ error: 'username and password required' });
      }
      if (agentThrottled(agent.id, now)) {
        await d.audit('agent-protect-submit', 'endpoint_mark.throttled', agent.id, {});
        return res.status(429).json({ error: 'too many failed attempts from this PC; try later' });
      }

      const result = await d.verifyCredentials(username, password, {
        source: 'endpoint', agentId: agent.id,
      });
      if (!result.user) {
        noteFailure(agent.id, now);
        return res.status(401).json({ error: 'invalid credentials' });
      }
      if (!(await d.mayMarkFiles(result.user.id))) {
        noteFailure(agent.id, now);
        await d.audit(result.user.email, 'endpoint_mark.denied', agent.id, { reason: 'no_permission' });
        return res.status(403).json({ error: 'this account may not mark files' });
      }

      pruneTickets(now);
      if (tickets.size >= MAX_TICKETS) return res.status(503).json({ error: 'busy; try again' });
      const ticket = crypto.randomBytes(32).toString('base64url');
      tickets.set(ticket, { agentId: agent.id, user: result.user, expires: now + TICKET_TTL_MS });
      res.json({ ticket, expiresInSeconds: TICKET_TTL_MS / 1000 });
    } catch (err) {
      next(err);
    }
  });

  app.post('/agent/protect-submit/:ticket', rawBody(MAX_UPLOAD_BYTES), async (req, res, next) => {
    try {
      const agent = await requireKnownAgent(req, res, 'agent-protect-submit');
      if (!agent) return;
      const now = Date.now();
      const entry = tickets.get(req.params.ticket);
      tickets.delete(req.params.ticket); // single use, even if rejected below
      if (!entry || entry.expires <= now || entry.agentId !== agent.id) {
        return res.status(401).json({ error: 'ticket invalid or expired' });
      }
      if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
        return res.status(400).json({ error: 'request body must be the file bytes' });
      }
      let filename = '';
      try {
        filename = decodeURIComponent(String(req.get('x-filename') || '')).trim();
      } catch (e) {
        return res.status(400).json({ error: 'X-Filename is not valid' });
      }
      const title = filename.split(/[\\/]/).pop();
      if (!title || title.length > 255) {
        return res.status(400).json({ error: 'X-Filename header is required' });
      }
      // Roles can change inside the ticket's 60 seconds.
      if (!(await d.mayMarkFiles(entry.user.id))) {
        await d.audit(entry.user.email, 'endpoint_mark.denied', agent.id, { reason: 'no_permission' });
        return res.status(403).json({ error: 'this account may not mark files' });
      }

      const collectionId = await d.ensureEndpointCollection(entry.user);
      const registered = await d.registerDocument({
        collectionId,
        title,
        bytes: req.body,
        filename,
        mime: req.get('content-type') || null,
        user: entry.user,
        source: 'endpoint',
        agentId: agent.id,
      });
      res.status(202).json({
        documentId: registered.documentId,
        version: registered.versionNo,
        status: 'pending',
      });
    } catch (err) {
      next(err);
    }
  });
}

module.exports = {
  register,
  // exported for tests
  _state: { tickets, failures },
  TICKET_TTL_MS,
  AGENT_FAILURE_LIMIT,
};
