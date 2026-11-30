'use strict';
// Registers a classified document for fingerprinting. Shared by the console
// upload route (routes/protected.js) and the endpoint "mark as sensitive" flow
// (agent/agentApp.js). Document CONTENT goes straight into the encrypted blob
// store; it is never logged and never audited (metadata only).
const path = require('path');
const pool = require('../db/pool');
const { audit } = require('./audit');
const { putBlob } = require('./blobStore');

// The collection endpoint users register into (one fixed, auto-created).
const ENDPOINT_COLLECTION = 'Endpoint-marked';
const ENDPOINT_CLASSIFICATION = 'Sensitive';

// Re-registering an existing title in the same collection creates a NEW
// version of that document and re-queues fingerprinting.
// Returns { documentId, versionId, versionNo }, or null when the collection does not exist.
// `source` / `agentId` are recorded in the audit entry only.
async function registerDocument({
  collectionId, title, bytes, filename, mime, user, source = 'console', agentId = null,
}) {
  const collection = await pool.query('select id from protected_collections where id = $1', [
    collectionId,
  ]);
  if (collection.rows.length === 0) return null;

  // Keep only the basename — never trust client-supplied paths.
  const originalFilename = filename ? path.win32.basename(String(filename).trim()) : null;

  // Encrypt-and-store first (blobStore has no transaction hook); a rollback
  // below at worst orphans one blob file, never leaks plaintext.
  const blob = await putBlob(bytes);

  const client = await pool.connect();
  let documentId;
  let versionId;
  let versionNo;
  try {
    await client.query('begin');
    // Same title in the same collection = a new version of that document.
    // Lock the document row so concurrent uploads cannot race version_no.
    const existing = await client.query(
      `select id from protected_documents
        where collection_id = $1 and title = $2
        for update`,
      [collectionId, title]
    );
    if (existing.rows.length > 0) {
      documentId = existing.rows[0].id;
      const next = await client.query(
        `select coalesce(max(version_no), 0) + 1 as version_no
           from document_versions where document_id = $1`,
        [documentId]
      );
      versionNo = next.rows[0].version_no;
      await client.query(
        `update protected_documents
            set status = 'pending', failure_reason = null
          where id = $1`,
        [documentId]
      );
    } else {
      const created = await client.query(
        `insert into protected_documents (collection_id, title, status, created_by)
         values ($1, $2, 'pending', $3)
         returning id`,
        [collectionId, title, user.id]
      );
      documentId = created.rows[0].id;
      versionNo = 1;
    }
    const version = await client.query(
      `insert into document_versions
         (document_id, version_no, blob_ref, sha256, size_bytes, mime,
          original_filename, registered_by)
       values ($1, $2, $3, $4, $5, $6, $7, $8)
       returning id`,
      [documentId, versionNo, blob.ref, blob.sha256, blob.sizeBytes, mime || null,
        originalFilename, user.id]
    );
    versionId = version.rows[0].id;
    await client.query(
      `insert into processing_jobs (kind, ref_id) values ('fingerprint_document', $1)`,
      [versionId]
    );
    await client.query('commit');
  } catch (err) {
    await client.query('rollback').catch(() => {});
    throw err;
  } finally {
    client.release();
  }

  // Audit records metadata only — never the document content.
  const detail = { title, version: versionNo, collectionId, sizeBytes: blob.sizeBytes };
  if (source !== 'console') {
    detail.source = source;
    detail.agentId = agentId;
  }
  await audit(user.email, 'protected_document.register', documentId, detail);
  return { documentId, versionId, versionNo };
}

// The fixed endpoint collection, created on first use.
async function ensureEndpointCollection(user) {
  const found = await pool.query('select id from protected_collections where name = $1', [
    ENDPOINT_COLLECTION,
  ]);
  if (found.rows.length > 0) return found.rows[0].id;
  try {
    const { rows } = await pool.query(
      `insert into protected_collections (name, classification, description, created_by)
       values ($1, $2, $3, $4)
       returning id`,
      [ENDPOINT_COLLECTION, ENDPOINT_CLASSIFICATION,
        'Files marked sensitive from an endpoint right-click', user.id]
    );
    await audit(user.email, 'protected_collection.create', rows[0].id, {
      name: ENDPOINT_COLLECTION, classification: ENDPOINT_CLASSIFICATION, source: 'endpoint',
    });
    return rows[0].id;
  } catch (err) {
    if (err.code !== '23505') throw err; // lost a creation race: use the winner
    const again = await pool.query('select id from protected_collections where name = $1', [
      ENDPOINT_COLLECTION,
    ]);
    return again.rows[0].id;
  }
}

module.exports = { registerDocument, ensureEndpointCollection, ENDPOINT_COLLECTION };
