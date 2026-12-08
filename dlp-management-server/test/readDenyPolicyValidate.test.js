'use strict';
// Pure unit test of the read-deny policy validator (no DB, no HTTP).
// Guards the 2026-12-07 incident: enforce + allowlist + fail-block over the whole
// fixed drive ("\") stopped a PC from booting, so the console refuses to save it.
const assert = require('assert');
const { validatePolicy } = require('../routes/readDenyPolicy');

function body(over) {
  return {
    mode: 'enforce',
    posture: 'allowlist',
    scanFixed: true,
    watchPaths: ['\\'],
    failBlock: true,
    readersAuthority: 'merge',
    ...over,
  };
}

let n = 0;
function check(cond, msg) {
  n++;
  assert(cond, msg);
}

// The incident policy, in every spelling of "whole drive", is refused.
for (const whole of ['\\', '/', '\\\\', ' \\ ']) {
  const v = validatePolicy(body({ watchPaths: [whole] }));
  check(!v.ok && /stop Windows from starting/.test(v.error), `whole drive ${JSON.stringify(whole)} refused`);
}
// Whole drive mixed with other folders is still the whole drive.
check(!validatePolicy(body({ watchPaths: ['\\Users', '\\'] })).ok, 'whole drive among folders refused');

// Changing any one ingredient makes it acceptable.
check(validatePolicy(body({ watchPaths: ['\\Users'] })).ok, 'specific folder accepted');
check(validatePolicy(body({ failBlock: false })).ok, 'fail-block off accepted');
check(validatePolicy(body({ posture: 'blocklist' })).ok, 'blocklist accepted');
check(validatePolicy(body({ mode: 'monitor' })).ok, 'monitor accepted');
check(validatePolicy(body({ mode: 'off' })).ok, 'off accepted');

// Existing rules still apply.
check(!validatePolicy(body({ watchPaths: [] })).ok, 'scanFixed with no folders still refused');
check(!validatePolicy(body({ mode: 'block' })).ok, 'bad mode still refused');

console.log(`readDenyPolicyValidate: ${n} checks passed`);
process.exit(0);
