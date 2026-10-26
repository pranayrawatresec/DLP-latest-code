'use strict';
// Opt-in PostgreSQL regression; a unique schema and outer rollback keep public
// policies, sequences and schema_migrations untouched. Run from the server root:
// node -e "process.env.DLP_READER_IDENTITY_DB_TEST='1'; require('./test/reader-identity.db.test.js')"
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

test('application migration accepts identities without changing existing approvals or constraints', {
  skip: process.env.DLP_READER_IDENTITY_DB_TEST !== '1',
}, async () => {
  const pool = require('../db/pool');
  const schema = `reader_identity_test_${crypto.randomBytes(8).toString('hex')}`;
  const migration = name => fs.readFileSync(path.join(__dirname, '../migrations', name), 'utf8');
  let client;
  try {
    client = await pool.connect();
    await client.query('begin');
    await client.query("set local lock_timeout = '3s'");
    await client.query("set local statement_timeout = '5s'");
    await client.query(`create schema "${schema}"`);
    await client.query(`set local search_path = "${schema}"`);
    await client.query('create table groups (id integer primary key)');
    for (const name of ['008_trusted_readers.sql', '013_trusted_readers_group.sql', '018_trusted_readers_deny.sql']) {
      await client.query(migration(name));
    }
    await client.query('insert into groups(id) values(1)');
    const insert = (type, value, kind = 'allow', group = null, author = 'policy-author') => client.query(
      'insert into trusted_readers(match_type,value,kind,group_id,created_by,note) values($1,$2,$3,$4,$5,$6) returning *',
      [type, value, kind, group, author, 'Preserve this rule'],
    );
    for (const publisher of ['Microsoft Windows', 'Microsoft Corporation', 'Microsoft Windows Publisher']) {
      await insert('publisher', publisher, 'allow', null, 'system-seed');
    }
    await insert('path', 'C:\\Program Files\\DLP Agent', 'allow', null, 'system-seed');
    await insert('path', 'C:\\Approved\\viewer.exe');
    await insert('name', 'msedge.exe', 'deny');
    await insert('publisher', 'Custom Publisher', 'allow', 1);
    await insert('name', 'cmd.exe', 'deny', 1);
    const existing = (await client.query('select * from trusted_readers order by id')).rows;
    const reject = async (operation, code, constraint) => {
      await client.query('savepoint rejected_row');
      await assert.rejects(operation, error => error.code === code && (!constraint || error.constraint === constraint));
      await client.query('rollback to savepoint rejected_row');
      await client.query('release savepoint rejected_row');
    };
    const identity = JSON.stringify({ publisher: 'Microsoft Corporation', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application', name: 'msedge.exe' });
    await reject(() => insert('application', identity), '23514', 'trusted_readers_match_type_check');

    await client.query(migration('024_application_reader_identity.sql'));
    assert.deepEqual((await client.query('select * from trusted_readers order by id')).rows, existing,
      'Schema upgrades must neither remove rules nor silently grant new permissions');
    const created = (await insert('application', identity)).rows[0];
    assert.equal(created.match_type, 'application');
    assert.deepEqual(JSON.parse(created.value), JSON.parse(identity));
    await reject(() => insert('application', identity.toUpperCase()), '23505');
    await insert('application', identity, 'deny');
    await insert('application', identity, 'allow', 1);
    await reject(() => insert('unsupported', 'value'), '23514', 'trusted_readers_match_type_check');
    await reject(() => insert('application', identity, 'invalid'), '23514', 'trusted_readers_kind_check');
    await reject(() => insert('application', identity, 'allow', 999), '23503');
    await reject(() => insert('name', 'MSEDGE.EXE', 'deny'), '23505');
    assert.equal((await client.query('select count(*)::int as count from trusted_readers')).rows[0].count, existing.length + 3);
  } finally {
    try { if (client) await client.query('rollback'); }
    finally { if (client) client.release(); await pool.end(); }
  }
});
