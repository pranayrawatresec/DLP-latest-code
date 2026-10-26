import { useState } from 'react'
import { useSelector } from 'react-redux'
import { useGetCapturePolicyQuery, useUpdateCapturePolicyMutation, useGetCaptureEndpointsQuery } from '../store/apiSlice'
import { selectHasPermission } from '../store/authSlice'
import { PageHeader, Card, Button, Spinner, InlineAlert, Badge } from '../components/ui/kit'

const MODES = [
  { value: 'off', label: 'Off', description: 'Disable these capture controls.' },
  { value: 'audit', label: 'Audit', description: 'Agents classify files and observe which applications read sensitive ones. Nothing is excluded from screenshots and no file access is changed.' },
  { value: 'enforce', label: 'Enforce', description: 'When an application opens a sensitive file, its windows are excluded from screenshots and screen sharing before the content is released, and stay excluded until the application exits. If that cannot be established, the file does not open.' },
]
const SCOPES = [
  { value: 'sensitivity', label: 'Every sensitive file, any location', description: 'Protection follows the fingerprint or ML classification wherever the file is stored, exactly as the USB, clipboard and network channels work. No folder list to maintain.' },
  { value: 'directories', label: 'Only these folders', description: 'The original narrower scope. Retained for deployments that configured it; its create-time containment is currently unavailable, so agents report it and keep capture off.' },
]
const UNKNOWN_ACTIONS = [
  { value: 'allow', label: 'Allow the read (recommended)', description: 'Files confirmed sensitive are held until the reading application\'s windows are excluded from capture, and stay excluded while it runs. A document that has not been classified yet is released without that protection.' },
  { value: 'block', label: 'Deny the read', description: 'Strictest. A document with no verdict is never opened, so a classification the agent cannot complete in time is a file that will not open, anywhere on the endpoint. Files no extractor can read (programs, libraries) are never affected.' },
]
const CONTAINMENTS = [
  { value: 'session_deny', label: 'Block all screen capture while a sensitive file is open (strictest, default)', description: "Every screenshot, recording and screen share attempt in the user's session is refused while the application that opened the file has a window open. Meeting apps cannot share the screen at all during that time. If that application keeps running with no window (a browser left in the background), capture is allowed; a window it opens is hidden at once and the block returns within about 5 seconds. Also covers content that is not in the reading application's windows." },
  { value: 'window_exclusion', label: "Hide the sensitive application's windows from capture (recommended for meeting-heavy sites)", description: "Windows leaves the reading application's own windows out of screenshots, recordings and screen shares. Teams, Meet and Zoom keep working and the other side sees a gap where those windows are. If hiding a window cannot be confirmed for an application, capture in that session is blocked as above." },
]
// A policy saved before the scope existed carries neither `scope` nor
// `unknown_action`. Read it the way the agent does -- folders mean the folder
// scope, none means every sensitive file -- so an older server can never leave
// the page with no scope selected. Key order matches toPolicy, which is what
// the unsaved-changes check compares.
const canonical = policy => {
  const paths = policy.protected_paths ?? []
  return {
    mode: policy.mode,
    scope: policy.scope ?? (paths.length ? 'directories' : 'sensitivity'),
    protected_paths: paths,
    unknown_action: policy.unknown_action ?? 'allow',
    containment: policy.containment ?? 'session_deny',
    poll_interval_ms: policy.poll_interval_ms,
    max_processes: policy.max_processes,
  }
}
const toForm = policy => { const p = canonical(policy); return { ...p, protected_paths: p.protected_paths.join('\n') } }
// What the SAVED policy means for endpoints, in plain words. Derived from the
// saved document, not the draft, so an operator can see why endpoints report
// what they report.
function describeSaved(policy) {
  const saved = canonical(policy)
  if (saved.mode === 'off') return { tone: 'blue', text: 'Capture protection is off. Endpoints do not exclude anything from screenshots.' }
  if (saved.scope === 'directories') return { tone: 'amber', text: 'The saved scope is "Only these folders". Current agents cannot arm that scope (it would seal the folders without protecting them), so endpoints keep capture OFF and say why in the reports below. Choose "Every sensitive file, any location" and save to turn protection on.' }
  if (saved.mode === 'audit') return { tone: 'blue', text: 'Audit, every sensitive file: applications that read sensitive files are observed and counted. Nothing is excluded from screenshots.' }
  const during = saved.containment === 'window_exclusion'
    ? "only that application's windows are hidden from screen capture, so meeting apps can still share the screen"
    : "all screen capture in the user's session is blocked, including meeting screen shares"
  return { tone: 'blue', text: `Enforce, every sensitive file: when an application opens a sensitive file its windows are excluded from screenshots until it exits, and ${during}.${saved.unknown_action === 'block' ? ' Documents with no classification yet are refused.' : ''}` }
}
const toPolicy = form => ({ mode: form.mode, scope: form.scope, protected_paths: form.scope === 'sensitivity' ? [] : form.protected_paths.split(/\r?\n/).map(line => line.trim()).filter(Boolean), unknown_action: form.unknown_action, containment: form.containment, poll_interval_ms: Number(form.poll_interval_ms), max_processes: Number(form.max_processes) })

function PolicyForm({ document, canWrite, reload }) {
  const [baseline, setBaseline] = useState(document)
  const [form, setForm] = useState(() => toForm(document.policy))
  const [savePolicy, { isLoading: saving }] = useUpdateCapturePolicyMutation()
  const [reloading, setReloading] = useState(false)
  const [error, setError] = useState('')
  const [conflict, setConflict] = useState(false)
  const [saved, setSaved] = useState(false)
  const body = toPolicy(form)
  const dirty = JSON.stringify(body) !== JSON.stringify(canonical(baseline.policy))
  const newerPolicy = BigInt(document.version) > BigInt(baseline.version)
  const busy = saving || reloading
  const invalidPath = body.protected_paths.some(path => !/^[A-Za-z]:\\[^\\]/.test(path) || path.length > 220 || /[*?"<>|]/.test(path) || [...path].some(character => character.charCodeAt(0) < 32))
  const validation = body.protected_paths.length > 16 ? 'Use at most 16 protected folders.'
    : form.scope === 'directories' && form.mode !== 'off' && !body.protected_paths.length ? 'Scope "only these folders" requires at least one protected folder in Audit and Enforce.'
    : invalidPath ? 'Enter full local data-folder paths, such as C:\\DLP-Capture-Test. Network paths and drive roots are unsupported.'
    : !Number.isInteger(body.poll_interval_ms) || body.poll_interval_ms < 250 || body.poll_interval_ms > 5000 ? 'Process discovery interval must be 250 to 5,000 milliseconds.'
    : !Number.isInteger(body.max_processes) || body.max_processes < 1 || body.max_processes > 512 ? 'Process limit must be 1 to 512.'
    : ''
  const change = (key, value) => { setForm(previous => ({ ...previous, [key]: value })); setError(''); setSaved(false) }
  async function save(event) {
    event.preventDefault()
    if (!canWrite || busy || validation || conflict || newerPolicy || (!dirty && baseline.managed)) return
    setError(''); setSaved(false)
    try {
      const result = await savePolicy({ policy: body, version: baseline.version }).unwrap()
      setBaseline(result); setForm(toForm(result.policy)); setSaved(true)
    } catch (failure) {
      if (failure?.status === 412) setConflict(true)
      setError(failure?.data?.error || 'Could not confirm the save. Your draft is retained; reload the saved policy before retrying.')
    }
  }
  async function reloadSaved() {
    setReloading(true); setError('')
    try {
      const result = await reload().unwrap()
      setBaseline(result); setForm(toForm(result.policy)); setConflict(false); setSaved(false)
    } catch (failure) {
      setError(failure?.data?.error || 'Could not reload the policy. Your draft is retained.')
    } finally { setReloading(false) }
  }
  const fieldClass = 'mt-2 w-full rounded-lg border border-gray-300 p-3 text-sm disabled:bg-gray-50'
  return (
    <Card>
      <form onSubmit={save}>
        <div className="flex flex-wrap items-center gap-3 border-b border-gray-100 px-6 py-4 text-sm">
          <Badge tone="blue">Global policy</Badge>
          <span>Saved mode: {baseline.policy.mode}</span>
          <span className="text-gray-500">Version {baseline.version}</span>
          {!baseline.managed && <Badge tone="amber">Local settings still active</Badge>}
        </div>
        {(() => { const saved = describeSaved(baseline.policy); return <div className="border-b border-gray-100 px-6 py-4"><InlineAlert tone={saved.tone}>{saved.text}</InlineAlert></div> })()}
        <fieldset disabled={!canWrite || busy} className="space-y-6 p-6">
          <legend className="sr-only">Screen capture policy</legend>
          <div className="space-y-3">
            {MODES.map(mode => (
              <label key={mode.value} className={`flex gap-3 rounded-lg border p-3 ${form.mode === mode.value ? 'border-indigo-500 bg-indigo-50' : 'border-gray-200'}`}>
                <input type="radio" name="capture-mode" className="mt-1" checked={form.mode === mode.value} onChange={() => change('mode', mode.value)} />
                <span className="text-sm"><span className="font-medium">{mode.label}</span><span className="block text-gray-600">{mode.description}</span></span>
              </label>
            ))}
          </div>
          <div className="space-y-3">
            <p className="text-sm font-medium">Which files this covers</p>
            {SCOPES.map(scope => (
              <label key={scope.value} className={`flex gap-3 rounded-lg border p-3 ${form.scope === scope.value ? 'border-indigo-500 bg-indigo-50' : 'border-gray-200'}`}>
                <input type="radio" name="capture-scope" className="mt-1" checked={form.scope === scope.value} onChange={() => change('scope', scope.value)} />
                <span className="text-sm"><span className="font-medium">{scope.label}</span><span className="block text-gray-600">{scope.description}</span></span>
              </label>
            ))}
          </div>
          {form.scope === 'directories' && form.mode !== 'off' && <InlineAlert tone="amber">Current agents cannot arm the folder scope, so endpoints will keep capture off. Use "Every sensitive file, any location" to protect documents.</InlineAlert>}
          {form.scope === 'directories' && (
            <label className="block text-sm font-medium">
              Protected folders
              <span className="mt-1 block font-normal text-gray-600">One full local data-folder path per line, up to 16. Each folder must exist on the receiving endpoint.</span>
              <textarea rows={4} className={fieldClass} value={form.protected_paths} onChange={event => change('protected_paths', event.target.value)} placeholder={'C:\\DLP-Capture-Test'} spellCheck={false} required={form.mode !== 'off'} />
            </label>
          )}
          {form.scope === 'sensitivity' && (
            <div className="space-y-3">
              <p className="text-sm font-medium">A file with no classification yet</p>
              {UNKNOWN_ACTIONS.map(action => (
                <label key={action.value} className={`flex gap-3 rounded-lg border p-3 ${form.unknown_action === action.value ? 'border-indigo-500 bg-indigo-50' : 'border-gray-200'}`}>
                  <input type="radio" name="capture-unknown" className="mt-1" checked={form.unknown_action === action.value} onChange={() => change('unknown_action', action.value)} />
                  <span className="text-sm"><span className="font-medium">{action.label}</span><span className="block text-gray-600">{action.description}</span></span>
                </label>
              ))}
            </div>
          )}
          {form.mode === 'enforce' && form.scope === 'sensitivity' && (
            <div className="space-y-3">
              <p className="text-sm font-medium">Screen capture while a sensitive file is open</p>
              {CONTAINMENTS.map(option => (
                <label key={option.value} className={`flex gap-3 rounded-lg border p-3 ${form.containment === option.value ? 'border-indigo-500 bg-indigo-50' : 'border-gray-200'}`}>
                  <input type="radio" name="capture-containment" className="mt-1" checked={form.containment === option.value} onChange={() => change('containment', option.value)} />
                  <span className="text-sm"><span className="font-medium">{option.label}</span><span className="block text-gray-600">{option.description}</span></span>
                </label>
              ))}
            </div>
          )}
          {form.mode === 'enforce' && form.scope === 'sensitivity' && form.containment === 'window_exclusion' && <InlineAlert tone="amber">Only the windows of the application that read the file are hidden. If that application is a browser, every window of that browser is hidden from the share, including the meeting tab. Text copied from the document into another application is not hidden. Windows documents this flag as a privacy aid, not a security guarantee, and some graphics drivers may behave differently: test your meeting apps on representative hardware first. Endpoints running an older agent keep the strictest behaviour; the table below shows which setting each endpoint applies.</InlineAlert>}
          {form.scope === 'sensitivity' && form.mode === 'enforce' && form.unknown_action === 'block' && <InlineAlert tone="amber">Denying unclassified documents applies to every file on the endpoint: any document the agent cannot classify in time will not open.</InlineAlert>}
          <InlineAlert tone="amber">Upgraded agents identify sensitive files by fingerprinting or selected ML categories. In Enforce, a sensitive file is released only once the reading application's windows are excluded from screen capture, and every window that application opens afterwards is excluded too. That covers the whole application, not just the document window: one sensitive PDF in a browser blanks every window of that browser in screenshots. Not covered: a file already open when the policy is applied (reopen it), console windows, Explorer's preview pane, cameras, and a virtual machine captured from its host.</InlineAlert>
          <p className="text-sm text-gray-600">Agents older than this release ignore the scope and use the folder-only prototype, which restricts the whole session. Check each endpoint's file gate before testing.</p>
          {form.mode === 'enforce' && <p className="text-sm text-gray-600">Enforce can make sensitive documents unavailable. Test on a VM first. Turning capture off does not release an application that is already protected; it stays excluded until it restarts.</p>}
          <details className="text-sm">
            <summary className="cursor-pointer font-medium">Advanced settings</summary>
            <label className="mt-3 block font-medium">Process discovery interval (milliseconds)
              <input className={`${fieldClass} max-w-xs`} type="number" min={250} max={5000} step={1} required value={form.poll_interval_ms} onChange={event => change('poll_interval_ms', event.target.value)} />
            </label>
            <label className="mt-3 block font-medium">Process limit
              <input className={`${fieldClass} max-w-xs`} type="number" min={1} max={512} step={1} required value={form.max_processes} onChange={event => change('max_processes', event.target.value)} />
            </label>
            <p className="mt-2 text-gray-600">The process limit bounds instrumentation attempts. It does not guarantee coverage of every screenshot application.</p>
          </details>
        </fieldset>
        <div className="space-y-3 border-t border-gray-100 px-6 py-4">
          {!baseline.managed && <InlineAlert tone="blue">Local endpoint settings remain active until you save here. Your first save makes this policy authoritative for supporting enrolled endpoints.</InlineAlert>}
          {(conflict || newerPolicy) && <InlineAlert tone="amber">A newer policy has been saved. Your draft is retained; copy changes you need before reloading.</InlineAlert>}
          {validation && <InlineAlert tone="amber">{validation}</InlineAlert>}
          {error && <div role="alert"><InlineAlert>{error}</InlineAlert></div>}
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" disabled={!canWrite || busy || (!dirty && baseline.managed) || !!validation || conflict || newerPolicy}>{saving ? 'Saving...' : 'Save policy'}</Button>
            <Button type="button" variant="secondary" onClick={reloadSaved} disabled={busy}>{reloading ? 'Reloading...' : dirty ? 'Discard draft and reload' : 'Reload saved policy'}</Button>
            {!canWrite && <span className="text-xs text-gray-500">Read-only. A policy author can save changes.</span>}
            {saved && <span role="status" className="text-xs text-green-700">Saved version {baseline.version}. Check endpoint reports below for receipt.</span>}
          </div>
        </div>
      </form>
    </Card>
  )
}

// What a user trying to share the screen on this endpoint should expect, from
// the endpoint's own report rather than the saved policy.
function shareState(report, fresh) {
  if (!report || !fresh) return 'Unknown'
  if (report.mode !== 'enforce') return 'Not restricted'
  if (report.contract !== 3) return 'Blocked while a sensitive file is open (agent predates window exclusion)'
  if (report.deniedSessions > 0) return 'Blocked now: a reader is not confirmed hidden'
  return report.containment === 'window_exclusion' ? 'Allowed; sensitive windows hidden' : 'Blocked while a sensitive file is open'
}

function EndpointReports({ document }) {
  const { data, isLoading, isError, error, refetch } = useGetCaptureEndpointsQuery(undefined, { pollingInterval: 10000 })
  return (
    <Card className="mt-6 overflow-hidden">
      <div className="flex items-center justify-between border-b border-gray-100 px-6 py-4">
        <div><h2 className="font-medium">Endpoint reports</h2><p className="mt-1 text-xs text-gray-500">Updated agents poll every 10 seconds. Policy receipt, observer acknowledgement and instrumentation counts do not prove capture protection.</p></div>
        <Button variant="secondary" size="sm" onClick={refetch}>Refresh</Button>
      </div>
      {isError && <div className="p-4"><InlineAlert>{error?.data?.error || 'Could not refresh endpoint reports. Previously displayed reports may be stale.'}</InlineAlert></div>}
      {isLoading ? <div className="flex justify-center py-10"><Spinner /></div> : !data?.length ? <p className="p-6 text-sm text-gray-500">No endpoint reports available.</p> : (
        <div className="overflow-x-auto"><table className="w-full text-left text-sm">
          <thead className="bg-gray-50 text-xs text-gray-500"><tr>{['Endpoint', 'Reported mode', 'Policy receipt', 'File gate', 'File observation', 'Capture protection', 'Sensitive access requests refused', 'Screen share', 'Instrumented / failed', 'Last report'].map(label => <th key={label} className="px-4 py-3 font-medium">{label}</th>)}</tr></thead>
          <tbody className="divide-y divide-gray-100">{data.map(endpoint => {
            const report = endpoint.report
            const fresh = !isError && endpoint.recent && report?.fresh
            const versionSeen = document.managed && fresh && report?.source === 'console' && report?.policyVersion === document.version
            const heldOff = versionSeen && report.mode === 'off' && document.policy.mode !== 'off'
            const received = versionSeen && report.mode === document.policy.mode
            const receipt = !report ? 'No report: check upgrade / connection' : !fresh ? 'Stale report' : !document.managed ? 'Local settings' : received ? `Received v${report.policyVersion}` : heldOff ? 'Received; held off' : 'Pending saved version'
            const gated = report?.contract >= 2 && report?.fileGate === 'sensitivity_and_containment'
            const protection = !report || !fresh ? 'Unknown'
              : report.mode === 'off' ? (heldOff ? 'Held off by the agent (see reason)' : 'Disabled')
              : report.contract === 1 ? 'Unverified legacy coverage'
              : !gated ? 'Unknown agent contract'
              : report.mode === 'audit' ? 'Audit: screenshots allowed'
              : report.protectionReady === true && report.observerReady && !report.unresolvedReader && !report.admissionError ? 'Reported contained'
              : 'Containment unverified'
            return <tr key={endpoint.id}>
              <td className="px-4 py-3"><span className="font-medium">{endpoint.hostname}</span>{report?.lastError && <span className="mt-1 block max-w-md break-words text-xs text-red-700">{report.lastError}</span>}{gated && report.admissionError && <span className="mt-1 block max-w-md break-words text-xs text-amber-700">{report.admissionError}</span>}</td>
              <td className="px-4 py-3">{report?.mode || 'Unknown'}</td>
              <td className="px-4 py-3" title={heldOff ? 'The endpoint received this version but keeps capture off. The reason is shown under its name.' : undefined}><Badge tone={received ? 'blue' : heldOff ? 'amber' : 'gray'}>{receipt}</Badge></td>
              <td className="px-4 py-3">{gated ? 'Fingerprint / ML file gate' : report?.contract === 1 ? 'Legacy directory-wide prototype' : 'Unknown'}</td>
              <td className="px-4 py-3">{!report || !fresh ? 'Unknown' : report.mode === 'off' ? 'Disabled' : report.unresolvedReader ? 'Reader state unresolved' : report.observerReady ? 'Observer acknowledged' : 'Observer unavailable'}{report && fresh && <span className="block text-xs text-gray-500">{report.readerCount} observed readers</span>}</td>
              <td className="px-4 py-3">{protection}</td>
              <td className="px-4 py-3" title="Requests refused by the agent. This does not count screenshots or confirm individual file-read failures.">{gated && Number.isSafeInteger(report.sensitiveReadDenials) ? report.sensitiveReadDenials.toLocaleString() : 'Unknown'}</td>
              <td className="px-4 py-3" title="Counters come from the endpoint's last report. A hold failure means a reader's window exclusion stopped being verified; the audit log records it.">{shareState(report, fresh)}{report?.contract === 3 && fresh && <span className="block text-xs text-gray-500">{report.heldReaders} held, {report.holdFailures} hold failures</span>}</td>
              <td className="px-4 py-3">{report ? `${report.instrumented} / ${report.failed}` : '—'}{report?.inaccessible > 0 && <span className="block text-xs text-amber-700">{report.inaccessible} inaccessible</span>}</td>
              <td className="whitespace-nowrap px-4 py-3 text-xs text-gray-500">{endpoint.received_at ? new Date(endpoint.received_at).toLocaleString() : 'Never'}</td>
            </tr>
          })}</tbody>
        </table></div>
      )}
    </Card>
  )
}

export default function CapturePolicy() {
  const canWrite = useSelector(selectHasPermission('capture_policy:write'))
  const { data, isLoading, isError, error, refetch } = useGetCapturePolicyQuery(undefined, { pollingInterval: 10000 })
  return (
    <>
      <PageHeader title="Screen capture policy" description="Manage capture controls from the console. Updated endpoints receive and apply changes without a service restart." />
      <div className="mb-4 space-y-3"><InlineAlert tone="blue">Applies globally to enrolled endpoints that support console capture policies. Older agents keep their local settings and require an upgrade. Some screenshot tools and capture paths remain uncovered.</InlineAlert></div>
      {data?.policy ? <>
        {isError && <div className="mb-4"><InlineAlert>{error?.data?.error || 'Could not refresh the saved policy. Your draft is retained.'}</InlineAlert></div>}
        <PolicyForm document={data} canWrite={canWrite} reload={refetch} />
        <EndpointReports document={data} />
      </> : isLoading ? <div className="flex justify-center py-16"><Spinner /></div> : <div className="space-y-3"><InlineAlert>{error?.data?.error || 'Could not load capture policy. No default policy has been substituted.'}</InlineAlert><Button onClick={refetch}>Retry</Button></div>}
    </>
  )
}
