'use strict';
// Validate the policy parser without opening a database or applying migrations.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const source = fs.readFileSync(path.join(__dirname, '../routes/trustedReaders.js'), 'utf8');
const begin = source.indexOf('const MATCH_TYPES');
const end = source.indexOf('function readerJson');
const context = vm.createContext({});
vm.runInContext(source.slice(begin, end), context);
const validate = context.validateReader;

test('an application rule selects a specific image signed by the publisher', () => {
  const result = validate({ matchType: 'application', value: JSON.stringify({
    publisher: 'Microsoft Corporation', path: 'C:/Program Files/Microsoft Office', name: 'WINWORD.EXE',
  }) });
  assert.equal(result.ok, true);
  assert.equal(JSON.parse(result.value).path, 'C:\\Program Files\\Microsoft Office');
});

test('a directory-wide publisher exemption is rejected', () => {
  for (const identity of [
    { publisher: 'Microsoft Corporation', path: 'C:\\Windows' },
    { publisher: 'Microsoft Corporation', path: 'C:\\', name: 'curl.exe' },
    { publisher: 'Microsoft Corporation', path: 'C:\\Windows', name: '..\\curl.exe' },
    { path: 'C:\\Windows', name: 'curl.exe' },
    { publisher: 'Microsoft Corporation', path: 'C:\\Windows', name: 'x.exe', unknown: true },
  ]) assert.equal(validate({ matchType: 'application', value: JSON.stringify(identity) }).ok, false);
});

test('exact executable paths do not require a redundant name', () => {
  assert.equal(validate({ matchType: 'application', value: JSON.stringify({
    publisher: 'Microsoft Windows', path: 'C:\\Windows\\explorer.exe',
  }) }).ok, true);
});
