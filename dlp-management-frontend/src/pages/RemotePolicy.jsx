import { useState } from 'react'
import { useSelector } from 'react-redux'
import { useGetRemotePolicyQuery, useUpdateRemotePolicyMutation } from '../store/apiSlice'
import { selectHasPermission } from '../store/authSlice'
import { PageHeader, Card, Button, Spinner, InlineAlert, Badge } from '../components/ui/kit'

const MODES = [
  { value: 'off', label: 'Off', description: 'Remote-access controls are disabled.' },
  { value: 'audit', label: 'Audit', description: 'Record remote activity and file-access decisions. Existing DLP rules still apply.' },
  { value: 'enforce', label: 'Enforce', description: 'Restrict sensitive reads when the selected remote-activity trigger applies. Choose below whether to also block remote connections.' },
]
const ADMISSIONS = [
  { value: 'allow_connections', label: 'Allow connections; protect file reads' },
  { value: 'deny_configured_tools', label: 'Block configured tool connections' },
]
const TRIGGERS = [
  { value: 'running_host', label: 'Running remote host (existing behavior)' },
  { value: 'active_session', label: 'Authorized incoming remote session' },
]
const lines = value => value.split(/\r?\n/).filter(line => line.trim().length > 0)
const normalizeTrigger = policy => ({ ...policy, trigger: policy.trigger ?? 'running_host' })
const toForm = policy => ({ ...normalizeTrigger(policy), protected_paths: policy.protected_paths.join('\n'), tool_paths: policy.tool_paths.join('\n') })

function PolicyForm({ document, canWrite, reload }) {
  // Background refetches must never replace an operator's unsaved draft. Only
  // a successful save or explicit reload advances its versioned baseline.
  const [baseline, setBaseline] = useState(document)
  const [form, setForm] = useState(() => toForm(document.policy))
  const [savePolicy, { isLoading: saving }] = useUpdateRemotePolicyMutation()
  const [reloading, setReloading] = useState(false)
  const [error, setError] = useState('')
  const [conflict, setConflict] = useState(false)
  const [saved, setSaved] = useState(false)
  const body = { ...form, protected_paths: lines(form.protected_paths), tool_paths: lines(form.tool_paths), lease_ms: Number(form.lease_ms) }
  const dirty = JSON.stringify(body) !== JSON.stringify(normalizeTrigger(baseline.policy))
  const allFiles = form.scope === 'all_supported_files'
  const allowConnections = form.admission === 'allow_connections'
  const activeSession = form.trigger === 'active_session'
  const toolPathsRequired = form.mode !== 'off' && (!allowConnections || !form.detect_known_tools)
  const newerPolicy = BigInt(document.version) > BigInt(baseline.version)
  const busy = saving || reloading
  const validation = body.protected_paths.length > 16 ? 'Use at most 16 protected directories.'
    : body.tool_paths.length > 128 ? 'Use at most 128 remote tool paths.'
    : activeSession && !allowConnections ? 'The active-session trigger requires Allow connections; protect file reads.'
    : toolPathsRequired && !body.tool_paths.length ? 'Provide at least one executable path when blocking connections or automatic detection is disabled.'
    : form.mode !== 'off' && !allFiles && !body.protected_paths.length ? 'Selected-folder protection requires at least one protected directory.'
    : !Number.isInteger(body.lease_ms) || body.lease_ms < 5000 || body.lease_ms > 60000 ? 'Status freshness must be a whole number from 5,000 to 60,000 milliseconds.'
    : ''
  const change = (key, value) => { setForm(previous => ({ ...previous, [key]: value })); setSaved(false); setError('') }
  function applySensitiveReadPreset() {
    if (!canWrite || busy) return
    // This is an explicit draft edit, never a default or an automatic save.
    // Preserve operator-authored identities, discovery roots and freshness.
    setForm(previous => ({ ...previous, mode: 'enforce', admission: 'allow_connections', scope: 'all_supported_files', unknown_action: 'audit' }))
    setSaved(false)
    setError('')
  }
  async function save(event) {
    event.preventDefault()
    if (!canWrite || !dirty || busy || validation || conflict || newerPolicy) return
    setError(''); setSaved(false)
    try {
      const result = await savePolicy({ policy: body, version: baseline.version }).unwrap()
      setBaseline(result)
      setForm(toForm(result.policy))
      setSaved(true)
    } catch (failure) {
      if (failure?.status === 412) setConflict(true)
      setError(failure?.data?.error || 'Could not confirm the save. Your draft is retained; reload to check the saved policy before retrying.')
    }
  }
  async function reloadSaved() {
    setReloading(true); setError('')
    try {
      const result = await reload().unwrap()
      setBaseline(result)
      setForm(toForm(result.policy))
      setConflict(false)
      setSaved(false)
    } catch (failure) {
      setError(failure?.data?.error || 'Could not reload the policy. Your draft has been retained.')
    } finally {
      setReloading(false)
    }
  }
  const fieldClass = 'mt-2 w-full rounded-lg border border-gray-300 p-3 text-sm disabled:bg-gray-50'
  return (
    <Card>
      <form onSubmit={save}>
      <div className="flex flex-wrap items-center gap-3 border-b border-gray-100 px-6 py-4 text-sm">
        <Badge tone="blue">Global policy</Badge>
        <span className="text-gray-600">Saved mode: {MODES.find(mode => mode.value === baseline.policy.mode)?.label}</span>
        <span className="text-gray-600">Enforce connection setting: {ADMISSIONS.find(admission => admission.value === baseline.policy.admission)?.label}</span>
        <span className="text-gray-600">Trigger: {TRIGGERS.find(trigger => trigger.value === (baseline.policy.trigger ?? 'running_host'))?.label}</span>
        <span className="text-gray-500">Version {baseline.version}</span>
      </div>
      <fieldset disabled={!canWrite || busy} className="space-y-6 p-6">
        <legend className="sr-only">Remote access policy</legend>
        <div className="space-y-3 rounded-lg border border-indigo-200 bg-indigo-50 p-4">
          <p className="text-sm font-medium text-gray-900">Protect sensitive files during remote support</p>
          <p className="text-sm text-gray-700">Apply Enforce with connections allowed and file protection across all supported locations. Confirmed sensitive reads are denied. Unresolved reads are allowed and reported, so a file awaiting classification may still expose sensitive data. Existing local DLP restrictions continue to apply.</p>
          <Button type="button" variant="secondary" onClick={applySensitiveReadPreset}>Protect sensitive files; allow connections</Button>
          <p className="text-xs text-gray-600">Changes the draft only. Review the settings and executable paths, then Save policy to apply them globally.</p>
        </div>
        <div className="space-y-2">
          {MODES.map(mode => (
            <label key={mode.value} className={`flex gap-3 rounded-lg border p-3 ${form.mode === mode.value ? 'border-indigo-500 bg-indigo-50' : 'border-gray-200'}`}>
              <input type="radio" name="remote-mode" className="mt-1" checked={form.mode === mode.value} onChange={() => change('mode', mode.value)} />
              <span className="text-sm"><span className="font-medium">{mode.label}</span><span className="block text-gray-600">{mode.description}</span></span>
            </label>
          ))}
        </div>
        <label className="block text-sm font-medium">
          Activate file protection for
          <select className={fieldClass} value={form.trigger} onChange={event => change('trigger', event.target.value)}>
            {TRIGGERS.map(trigger => <option key={trigger.value} value={trigger.value}>{trigger.label}</option>)}
          </select>
          <span className="mt-2 block font-normal text-gray-600">{activeSession
            ? 'Use supported provider telemetry to activate protection for authorized incoming sessions. Coverage depends on the product and connection type. This option requires connections to be allowed; a listening host or an outgoing viewer alone does not establish an incoming session.'
            : 'Apply protection while a configured or recognized host is running, including idle hosts. Existing policies retain this behavior until you explicitly choose another trigger and save.'}</span>
          {activeSession && <span className="mt-2 block font-normal text-gray-600">Missing, stale or unreadable session telemetry is Unknown, never proof of an idle host. Previously active restrictions remain while state is unresolved. An initially unknown or unsupported host may have no active-session restriction.</span>}
        </label>
        <label className="block text-sm font-medium">
          Remote connections in Enforce
          <select className={fieldClass} value={form.admission} onChange={event => change('admission', event.target.value)}>
            {ADMISSIONS.map(admission => <option key={admission.value} value={admission.value}>{admission.label}</option>)}
          </select>
          <span className="mt-2 block font-normal text-gray-600">{allowConnections ? 'Allow remote-tool network connections while denying new sensitive-file reads in affected sessions. Other DLP policies still apply.' : 'Block network access for the configured tool executables, even when no sensitive file is open. Sensitive-file read protection also applies.'} Audit records decisions without enforcing either remote control.</span>
          {allowConnections && <span className="mt-2 block font-normal text-gray-600">This choice requires an updated agent that supports allowing connections. Older agents may retain their previous policy and keep connections blocked. Confirm the endpoint has applied this choice before testing.</span>}
        </label>
        <label className="block text-sm font-medium">
          File protection scope
          <select className={fieldClass} value={form.scope} onChange={event => change('scope', event.target.value)}>
            <option value="all_supported_files">All supported file locations</option>
            <option value="selected_directories">Selected folders only</option>
          </select>
          <span className="mt-2 block font-normal text-gray-600">All locations applies file-read decisions across supported attached filesystems, including files outside your scan folders. It requires the updated agent and driver. Automatic discovery covers local volumes; coverage of every network share is not verified.</span>
        </label>
        <label className="block text-sm font-medium">
          {allFiles ? 'Priority scan folders (optional)' : 'Protected data directories'}
          <span className="block font-normal text-gray-600">{allFiles ? 'You may leave this empty. These folders prioritize background discovery; they do not limit where file protection applies.' : 'Only these folders and their contents receive the additional remote file-read protection.'} One full local data-folder path per line, up to 16.</span>
          <textarea className={fieldClass} rows={4} value={form.protected_paths} onChange={event => change('protected_paths', event.target.value)} spellCheck={false} placeholder={'D:\\SensitiveData'} required={form.mode !== 'off' && !allFiles} />
          <span className="mt-2 block font-normal text-gray-600">The existing EDM, IDM and ML detectors identify sensitive content. Within affected sessions, Enforce blocks selected ML-sensitive content even if the ordinary ML policy is Audit. Unresolved reads follow the decision below.</span>
          <span className="mt-2 block font-normal text-gray-600">Background discovery is rate-limited and does not finish immediately. Files absent from the classifier cache remain unclassified; the decision below controls how those reads are handled.</span>
        </label>
        <label className="block text-sm font-medium">
          Unclassified files in Enforce
          <select className={fieldClass} value={form.unknown_action} onChange={event => change('unknown_action', event.target.value)}>
            <option value="block">Block reads until classification permits access</option>
            <option value="audit">Allow unresolved reads and report them</option>
          </select>
          <span className="mt-2 block font-normal text-gray-600">Confirmed sensitive files are blocked with either choice. This setting applies when inspection is pending, unsupported, or unavailable.</span>
        </label>
        {form.unknown_action === 'audit' ? <InlineAlert tone="amber">Unclassified files can be read with this choice, including files that may contain sensitive data. An allowed unresolved read is not a clean classification.</InlineAlert>
          : allFiles && <InlineAlert tone="amber">Blocking unclassified files across all locations can also deny application resources and Windows image loads in affected sessions. Validate Audit first; this setting does not promise uninterrupted application startup.</InlineAlert>}
        <label className="block text-sm font-medium">
          Remote tool executable paths {allowConnections && form.detect_known_tools ? '(optional)' : ''}
          <span className="block font-normal text-gray-600">One exact .exe path per line, up to 128. {allowConnections && form.detect_known_tools ? 'Known hosts are discovered automatically; add paths for custom hosts or additional installed instances.' : 'Paths are required when blocking tool connections or automatic detection is disabled.'} {activeSession ? 'An executable path identifies a candidate host; it does not provide authenticated session telemetry.' : 'A running configured executable activates file-read controls even when nobody is connected, including a configured viewer.'} {allowConnections ? 'These paths identify remote activity; this policy permits their network connections.' : 'Enforce also blocks network access for these executables, including ordinary support connections.'}</span>
          <textarea className={fieldClass} rows={4} value={form.tool_paths} onChange={event => change('tool_paths', event.target.value)} spellCheck={false} placeholder={'C:\\Program Files\\RustDesk\\rustdesk.exe\nC:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe'} required={toolPathsRequired} />
        </label>
        <label className="flex items-start gap-3 text-sm">
          <input type="checkbox" className="mt-1" checked={form.detect_known_tools} onChange={event => change('detect_known_tools', event.target.checked)} />
          <span><span className="font-medium">Automatically discover known remote hosts</span><span className="block text-gray-600">Observe recognized host families without requiring executable paths when connections are allowed. Host detection covers the built-in known-tool families; it does not guarantee detection of every custom product or prove an authorized connection.</span></span>
        </label>
        <div className="space-y-2 rounded-lg border border-gray-200 bg-gray-50 p-4 text-sm text-gray-600">
          <p className="font-medium text-gray-900">{activeSession ? 'Active-session coverage' : 'What a running remote host changes'}</p>
          <p>The additional sensitive-read restriction applies to approved viewers such as Edge and Acrobat, command-line tools and other applications in the affected Windows session. It affects the local user too. {activeSession ? 'An authorized incoming session activates the restriction; Unknown telemetry may conservatively keep it active.' : 'Protection applies even without a connected remote peer. A host running as a system service can affect all interactive sessions.'}</p>
          {activeSession && <p>Native Windows RDP and the TightVNC adapter provide session observations when endpoint telemetry is available. TightVNC has passed isolated protocol tests; live vendor testing is still required. RustDesk, AnyDesk, TeamViewer, RealVNC, UltraVNC and other hosts have no validated session integration in this agent and are not covered by connected-only protection. Stock RustDesk 1.4.9 rejects external session queries. Confirm provider capability and telemetry health on each endpoint.</p>}
          <p>Direct file reads by a detected remote host or transfer service also require the updated agent and driver (remote protocol 3). Verify endpoint application status after upgrading; this page does not confirm that a service has received protection.</p>
          <p>{activeSession ? 'Active-session policies require an agent supporting policy contract 4. Older agents refuse this policy and can retain their previous controls.' : 'Running-host detection is not proof of an authenticated connection.'} Restrictions do not hide content already displayed or remove data already read into memory.</p>
        </div>
        <details className="text-sm">
          <summary className="cursor-pointer font-medium">Advanced settings</summary>
          <label className="mt-3 block font-medium">
            Status freshness (milliseconds)
            <span className="block font-normal text-gray-600">5,000 to 60,000. Expired status does not mean a remote session has ended.</span>
            <input className={`${fieldClass} max-w-xs`} type="number" min={5000} max={60000} step={1} required value={form.lease_ms} onChange={event => change('lease_ms', event.target.value)} />
          </label>
        </details>
      </fieldset>
      <div className="space-y-3 border-t border-gray-100 px-6 py-4">
        {(conflict || newerPolicy) && <InlineAlert tone="amber">A newer policy has been saved. Your draft is retained. Copy any changes you need, then reload the saved policy before editing again.</InlineAlert>}
        {validation && <InlineAlert tone="amber">{validation}</InlineAlert>}
        {error && <div role="alert"><InlineAlert>{error}</InlineAlert></div>}
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" disabled={!canWrite || !dirty || busy || !!validation || conflict || newerPolicy}>{saving ? 'Saving...' : 'Save policy'}</Button>
          <Button type="button" variant="secondary" onClick={reloadSaved} disabled={busy}>{reloading ? 'Reloading...' : dirty ? 'Discard draft and reload' : 'Reload saved policy'}</Button>
          {!canWrite && <span className="text-xs text-gray-500">Read-only. A policy author can save changes.</span>}
          {saved && <span role="status" className="text-xs text-green-700">Saved version {baseline.version}. Endpoints fetch it on their next policy sync.</span>}
        </div>
        <p className="text-xs text-gray-500">Saving confirms the central policy only. Endpoint enforcement is not reported on this page.</p>
      </div>
      </form>
    </Card>
  )
}

export default function RemotePolicy() {
  const canWrite = useSelector(selectHasPermission('remote_policy:write'))
  const { data, isLoading, isError, error, refetch } = useGetRemotePolicyQuery()
  return (
    <>
      <PageHeader title="Remote access policy" description="Control remote tools and sensitive-file reads across supported file locations. Supporting endpoints fetch this policy automatically." />
      <div className="mb-4 space-y-3">
        <InlineAlert tone="blue">This policy applies globally to supporting enrolled endpoints. All-location protection requires a compatible agent and driver; saving here does not upgrade endpoints. Active-session triggers and automatic detection without configured paths require an updated agent. Validate Audit before Enforce.</InlineAlert>
        <p className="text-sm text-gray-600">File-read controls apply to new reads. Already-open documents may remain visible; this policy does not blank screens or revoke displayed content. Detection of every custom remote tool is not guaranteed.</p>
      </div>
      {data?.policy ? <>
        {isError && <div className="mb-4"><InlineAlert>{error?.data?.error || 'Could not refresh the saved policy. Your draft is retained.'}</InlineAlert></div>}
        <PolicyForm document={data} canWrite={canWrite} reload={refetch} />
      </> : isLoading ? <div className="flex justify-center py-16"><Spinner /></div> : (
        <div className="space-y-3"><InlineAlert>{error?.data?.error || 'Could not load the remote policy. No default policy has been substituted.'}</InlineAlert><Button onClick={refetch}>Retry</Button></div>
      )}
    </>
  )
}
