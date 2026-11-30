// Run after npm run build. Uses an installed Playwright via
// DLP_PLAYWRIGHT_MODULE; all API traffic is intercepted, never a live policy.
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { pathToFileURL, fileURLToPath } from 'node:url'

const modulePath = process.env.DLP_PLAYWRIGHT_MODULE
if (!modulePath) throw new Error('Set DLP_PLAYWRIGHT_MODULE to an installed playwright package entry point')
const { chromium } = await import(pathToFileURL(modulePath).href)
const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../dist')
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost')
  const relative = url.pathname.startsWith('/assets/') ? url.pathname.slice(1) : 'index.html'
  const file = path.resolve(dist, relative)
  if (!file.startsWith(dist + path.sep) || !fs.existsSync(file)) { res.writeHead(404); res.end(); return }
  res.setHeader('Content-Type', file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html')
  fs.createReadStream(file).pipe(res)
})
server.listen(0, '127.0.0.1')
await new Promise(resolve => server.once('listening', resolve))
const base = `http://127.0.0.1:${server.address().port}`
// DLP_BROWSER_CHANNEL (e.g. msedge) selects an installed browser when Playwright's own is not downloaded.
const browser = await chromium.launch({ headless: true, channel: process.env.DLP_BROWSER_CHANNEL || undefined })
// The mode/folder/draft/conflict scenarios exercise the folder scope, where a
// folder list is what makes a policy valid. The scope and unclassified-file
// behaviour has its own scenarios further down.
const emptyPolicy = { mode: 'off', scope: 'directories', protected_paths: [], unknown_action: 'allow', containment: 'session_deny', poll_interval_ms: 1000, max_processes: 512 }
const wideOff = { mode: 'off', scope: 'sensitivity', protected_paths: [], unknown_action: 'allow', containment: 'session_deny', poll_interval_ms: 1000, max_processes: 512 }
let checks = 0
async function scenario({ write = true, missing = false, policy = emptyPolicy, managed = false, version = '1' } = {}) {
  const context = await browser.newContext({ viewport: { width: 1365, height: 950 } })
  const page = await context.newPage()
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  const state = { document: { policy: structuredClone(policy), version, managed, scope: 'global' }, saves: [], reject: false, report: null }
  await page.route('**/api/**', async route => {
    const request = route.request(), url = new URL(request.url())
    const fulfill = (json, status = 200) => route.fulfill({ status, json })
    if (url.pathname === '/api/auth/me') return fulfill({ email: 'test-author@example.test', roles: [write ? 'policy_author' : 'auditor'], permissions: ['capture_policy:read', ...(write ? ['capture_policy:write'] : [])] })
    if (url.pathname === '/api/capture-policy/endpoints') return fulfill([{ id: 'fixture', hostname: 'Test VM', recent: true, received_at: '2026-10-13T06:00:00Z', report: state.report }])
    if (url.pathname === '/api/capture-policy') {
      if (missing) return fulfill({ error: 'Capture policy is not initialized. Apply migrations.' }, 503)
      if (request.method() === 'PUT') {
        state.saves.push({ policy: request.postDataJSON(), match: request.headers()['if-match'] })
        if (state.reject) {
          state.document = { ...state.document, version: String(BigInt(state.document.version) + 1n), managed: true }
          return fulfill({ error: 'Capture policy changed. Reload before saving.' }, 412)
        }
        state.document = { ...state.document, policy: request.postDataJSON(), version: String(BigInt(state.document.version) + 1n), managed: true }
      }
      return fulfill(state.document)
    }
    return fulfill({ error: 'Unexpected fixture request' }, 404)
  })
  await page.goto(`${base}/capture-policy`)
  await page.getByRole('heading', { name: 'Screen capture policy', exact: true }).waitFor()
  return { page, context, state, errors }
}
try {
  const normal = await scenario()
  const { page, state } = normal
  await page.getByRole('textbox', { name: /Protected folders/ }).waitFor()
  assert.equal(await page.getByRole('link', { name: 'Screen capture', exact: true }).count(), 1)
  await page.getByRole('radio', { name: /^Audit/ }).check()
  assert.equal(await page.getByRole('button', { name: 'Save policy', exact: true }).isDisabled(), true)
  await page.getByRole('textbox', { name: /Protected folders/ }).fill('C:\\DLP-Capture-Test')
  for (const mode of ['Audit', 'Enforce', 'Off']) {
    await page.getByRole('radio', { name: new RegExp(`^${mode}`) }).check()
    await page.getByRole('button', { name: 'Save policy', exact: true }).click()
    await page.getByRole('status').filter({ hasText: 'Saved version' }).waitFor()
    assert.equal(state.saves.at(-1).policy.mode, mode.toLowerCase())
    assert.equal(state.saves.at(-1).match, `"${BigInt(state.document.version) - 1n}"`)
    assert.deepEqual(state.saves.at(-1).policy.protected_paths, ['C:\\DLP-Capture-Test'])
    checks++
    if (mode === 'Audit') {
      state.report = { contract: 1, source: 'console', policyVersion: state.document.version, mode: 'audit', fresh: true, observerReady: true, unresolvedReader: false, readerCount: 1, instrumented: 12, failed: 0, inaccessible: 2, lastError: null }
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await page.getByText('Received v2', { exact: true }).waitFor()
      await page.getByText('1 observed readers', { exact: true }).waitFor()
      await page.getByText('Legacy directory-wide prototype', { exact: true }).waitFor()
      await page.getByText('Unverified legacy coverage', { exact: true }).waitFor()
      assert.equal(await page.getByText('Reported contained', { exact: true }).count(), 0)
      if (process.env.DLP_CAPTURE_SCREENSHOT) await page.screenshot({ path: process.env.DLP_CAPTURE_SCREENSHOT, fullPage: true })
      state.report.fresh = false
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await page.getByText('Stale report', { exact: true }).waitFor()
      checks += 2
    }
    if (mode === 'Enforce') {
      state.report = { contract: 2, source: 'console', policyVersion: state.document.version, mode: 'enforce', fresh: true,
        observerReady: true, unresolvedReader: false, readerCount: 0, instrumented: 512, failed: 0, inaccessible: 0, lastError: null,
        fileGate: 'sensitivity_and_containment', protectionReady: false, sensitiveReadDenials: 3, admissionError: 'Capture startup coverage is unverified' }
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await page.getByText(`Received v${state.document.version}`, { exact: true }).waitFor()
      await page.getByText('Fingerprint / ML file gate', { exact: true }).waitFor()
      await page.getByText('Containment unverified', { exact: true }).waitFor()
      await page.getByText('Capture startup coverage is unverified', { exact: true }).waitFor()
      assert.equal(await page.getByRole('row').filter({ hasText: 'Test VM' }).getByRole('cell').nth(6).innerText(), '3')
      assert.equal(await page.getByText('Reported contained', { exact: true }).count(), 0, 'receipt + all processes instrumented is not containment')
      checks++
      state.report = { ...state.report, protectionReady: true, admissionError: null }
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await page.getByText('Reported contained', { exact: true }).waitFor()
      state.report.fresh = false
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await page.getByText('Stale report', { exact: true }).waitFor()
      assert.equal(await page.getByText('Reported contained', { exact: true }).count(), 0, 'stale protection claims are not current readiness')
      checks++
      state.report = { ...state.report, fresh: true, observerReady: false }
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await page.getByRole('cell', { name: /^Observer unavailable/ }).waitFor()
      await page.getByText('Containment unverified', { exact: true }).waitFor()
      checks++
      state.report = { ...state.report, mode: 'audit', observerReady: true }
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await page.getByText('Audit: screenshots allowed', { exact: true }).waitFor()
      assert.equal(await page.getByText('Reported contained', { exact: true }).count(), 0, 'Audit does not claim enforcement')
      checks++
    }
  }
  // A background refresh must retain an operator's unsaved mode/folder draft.
  await page.getByRole('radio', { name: /^Audit/ }).check()
  await page.getByRole('textbox', { name: /Protected folders/ }).fill('C:\\DraftFolder')
  state.document = { ...state.document, version: '5' }
  await page.getByText('A newer policy has been saved.', { exact: false }).waitFor({ timeout: 15000 })
  assert.equal(await page.getByRole('textbox', { name: /Protected folders/ }).inputValue(), 'C:\\DraftFolder')
  assert.equal(await page.getByRole('radio', { name: /^Audit/ }).isChecked(), true)
  assert.equal(await page.getByRole('button', { name: 'Save policy', exact: true }).isDisabled(), true)
  checks++
  await page.getByRole('button', { name: 'Discard draft and reload' }).click()
  await page.getByRole('radio', { name: /^Enforce/ }).check()
  state.reject = true
  await page.getByRole('button', { name: 'Save policy', exact: true }).click()
  await page.getByRole('alert').filter({ hasText: 'Capture policy changed.' }).waitFor()
  assert.equal(await page.getByRole('radio', { name: /^Enforce/ }).isChecked(), true)
  assert.equal(await page.getByRole('button', { name: 'Save policy', exact: true }).isDisabled(), true)
  checks++
  assert.deepEqual(normal.errors, [])
  await normal.context.close()

  const readonly = await scenario({ write: false })
  await readonly.page.getByRole('textbox', { name: /Protected folders/ }).waitFor()
  assert.equal(await readonly.page.getByRole('button', { name: 'Save policy', exact: true }).isDisabled(), true)
  assert.equal(await readonly.page.getByRole('textbox', { name: /Protected folders/ }).isDisabled(), true)
  assert.equal(readonly.state.saves.length, 0)
  assert.deepEqual(readonly.errors, [])
  await readonly.context.close(); checks++

  const unavailable = await scenario({ missing: true })
  await unavailable.page.getByText('Capture policy is not initialized. Apply migrations.').waitFor()
  assert.equal(await unavailable.page.getByRole('button', { name: 'Save policy', exact: true }).count(), 0)
  assert.deepEqual(unavailable.errors, [])
  await unavailable.context.close(); checks++
  // ---- the scope: the situation an operator is actually in ----
  // Saved as "Enforce, only these folders" (what version 8 looked like): it
  // reads as fully on, but current agents keep it off. The page has to say so,
  // and moving to "every sensitive file" has to be one choice and one save.
  const folderEnforce = await scenario({ managed: true, version: '8',
    policy: { mode: 'enforce', scope: 'directories', protected_paths: ['c:\\dlp-capture-test'], unknown_action: 'allow', containment: 'session_deny', poll_interval_ms: 1000, max_processes: 512 } })
  await folderEnforce.page.getByText('The saved scope is "Only these folders"', { exact: false }).waitFor()
  await folderEnforce.page.getByText('Current agents cannot arm the folder scope', { exact: false }).waitFor()
  assert.equal(await folderEnforce.page.getByRole('radio', { name: /^Only these folders/ }).isChecked(), true)
  assert.equal(await folderEnforce.page.getByRole('button', { name: 'Save policy', exact: true }).isDisabled(), true, 'nothing changed yet')
  await folderEnforce.page.getByRole('radio', { name: /^Every sensitive file/ }).check()
  assert.equal(await folderEnforce.page.getByRole('textbox', { name: /Protected folders/ }).count(), 0, 'no folder list under the machine-wide scope')
  assert.equal(await folderEnforce.page.getByText('Current agents cannot arm the folder scope', { exact: false }).count(), 0)
  assert.equal(await folderEnforce.page.getByRole('radio', { name: /^Allow the read/ }).isChecked(), true, 'the safe default is selected')
  await folderEnforce.page.getByRole('button', { name: 'Save policy', exact: true }).click()
  await folderEnforce.page.getByRole('status').filter({ hasText: 'Saved version' }).waitFor()
  assert.deepEqual(folderEnforce.state.saves.at(-1).policy,
    { mode: 'enforce', scope: 'sensitivity', protected_paths: [], unknown_action: 'allow', containment: 'session_deny', poll_interval_ms: 1000, max_processes: 512 })
  assert.equal(folderEnforce.state.saves.at(-1).match, '"8"')
  await folderEnforce.page.getByText('Enforce, every sensitive file', { exact: false }).first().waitFor()
  assert.equal(await folderEnforce.page.getByText('The saved scope is "Only these folders"', { exact: false }).count(), 0)
  assert.deepEqual(folderEnforce.errors, [])
  await folderEnforce.context.close(); checks++

  // Machine-wide scope: no folders, and the strict choice is a deliberate, warned one.
  const wide = await scenario({ policy: wideOff, managed: true, version: '3' })
  assert.equal(await wide.page.getByRole('textbox', { name: /Protected folders/ }).count(), 0)
  assert.equal(await wide.page.getByRole('radio', { name: /^Every sensitive file/ }).isChecked(), true)
  await wide.page.getByRole('radio', { name: /^Enforce/ }).check()
  assert.equal(await wide.page.getByText('Denying unclassified documents applies to every file', { exact: false }).count(), 0, 'no warning for the default')
  await wide.page.getByRole('radio', { name: /^Deny the read/ }).check()
  await wide.page.getByText('Denying unclassified documents applies to every file', { exact: false }).waitFor()
  await wide.page.getByRole('button', { name: 'Save policy', exact: true }).click()
  await wide.page.getByRole('status').filter({ hasText: 'Saved version' }).waitFor()
  assert.equal(wide.state.saves.at(-1).policy.unknown_action, 'block')
  assert.deepEqual(wide.state.saves.at(-1).policy.protected_paths, [])
  await wide.page.getByText('Documents with no classification yet are refused', { exact: false }).waitFor()
  assert.deepEqual(wide.errors, [])
  await wide.context.close(); checks++

  // A switch back to folders must carry no hidden state: an empty folder list is invalid there.
  const back = await scenario({ policy: wideOff, managed: true, version: '3' })
  await back.page.getByRole('radio', { name: /^Enforce/ }).check()
  await back.page.getByRole('radio', { name: /^Only these folders/ }).check()
  await back.page.getByText('requires at least one protected folder', { exact: false }).waitFor()
  assert.equal(await back.page.getByRole('button', { name: 'Save policy', exact: true }).isDisabled(), true)
  await back.context.close(); checks++

  // A policy from a server that predates the scope still opens with a scope selected.
  const legacyFolders = await scenario({ managed: true, version: '4',
    policy: { mode: 'audit', protected_paths: ['C:\\Data'], poll_interval_ms: 1000, max_processes: 512 } })
  assert.equal(await legacyFolders.page.getByRole('radio', { name: /^Only these folders/ }).isChecked(), true)
  assert.equal(await legacyFolders.page.getByRole('textbox', { name: /Protected folders/ }).inputValue(), 'C:\\Data')
  assert.equal(await legacyFolders.page.getByRole('button', { name: 'Save policy', exact: true }).isDisabled(), true, 'inferring a scope is not an unsaved change')
  await legacyFolders.context.close()
  const legacyNone = await scenario({ managed: true, version: '2', policy: { mode: 'off', protected_paths: [], poll_interval_ms: 1000, max_processes: 512 } })
  assert.equal(await legacyNone.page.getByRole('radio', { name: /^Every sensitive file/ }).isChecked(), true)
  assert.equal(await legacyNone.page.getByRole('button', { name: 'Save policy', exact: true }).isDisabled(), true)
  assert.deepEqual(legacyNone.errors, [])
  await legacyNone.context.close(); checks++

  // An agent that keeps capture off under an Enforce policy is reported as exactly that.
  const held = await scenario({ policy: { ...wideOff, mode: 'enforce' }, managed: true, version: '9' })
  held.state.report = { contract: 2, source: 'console', policyVersion: '9', mode: 'off', fresh: true, observerReady: false, unresolvedReader: false,
    readerCount: 0, instrumented: 5, failed: 0, inaccessible: 0, lastError: null, fileGate: 'sensitivity_and_containment', protectionReady: false,
    sensitiveReadDenials: 0, admissionError: 'capture scope "directories" is unavailable' }
  await held.page.getByRole('button', { name: 'Refresh', exact: true }).click()
  await held.page.getByText('Received; held off', { exact: true }).waitFor()
  await held.page.getByText('Held off by the agent (see reason)', { exact: true }).waitFor()
  await held.page.getByText('capture scope "directories" is unavailable', { exact: true }).waitFor()
  assert.equal(await held.page.getByText('Pending saved version', { exact: true }).count(), 0, 'the version arrived; it is not pending')
  assert.equal(await held.page.getByText('Reported contained', { exact: true }).count(), 0)
  held.state.report = { ...held.state.report, policyVersion: '9', mode: 'off' }
  await held.context.close(); checks++
  console.log(`PASS: ${checks} browser scenarios; mode saves, scope selection and switching, unclassified-file choice, legacy policies, legacy/upgraded gates, containment evidence, held-off agents, stale reports, validation, drafts, conflicts, read-only access and unavailable migration`)
} finally {
  await browser.close()
  server.closeAllConnections()
  await new Promise(resolve => server.close(resolve))
}
