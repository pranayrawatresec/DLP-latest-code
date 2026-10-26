# Step 5: confirm the new agent + driver are running and show the capture settings the agent applies.
. "$PSScriptRoot\common.ps1"
$exe = 'C:\Program Files\DLP Agent\dlp-agent.exe'
sc.exe query DLPAgent | findstr STATE
fltmc filters | findstr dlp
& $exe status
$j = & $exe capture-status --json | ConvertFrom-Json
$j | Select-Object mode, policy_source, policy_version, containment, protection_ready, observer_ready, reader_count, held_readers, hold_failures, restricted_sessions, reader_sessions, denied_session_count | Format-List
Info 'containment must be present (new agent). Before the console policy is set it may read session_deny.'
