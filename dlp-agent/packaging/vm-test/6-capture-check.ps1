# Step 6: run after opening a sensitive file in Notepad (policy: Enforce + window_exclusion).
# Expected: containment = window_exclusion, held_readers >= 1, restricted_sessions empty.
. "$PSScriptRoot\common.ps1"
$exe = 'C:\Program Files\DLP Agent\dlp-agent.exe'
$j = & $exe capture-status --json | ConvertFrom-Json
$j | Select-Object mode, policy_version, containment, protection_ready, reader_count, held_readers, windowless_readers, hold_failures, restricted_sessions, reader_sessions, denied_session_count | Format-List
# Which program each reader is (only present with an agent that reports it).
if ($j.readers) { $j.readers | Format-Table pid, session, image, held, windowless -AutoSize | Out-String | Write-Host }
if ($j.mode -ne 'enforce') { Bad "mode is $($j.mode), not enforce" }
elseif ($j.containment -ne 'window_exclusion') { Bad "containment is $($j.containment): save window_exclusion in the console and wait ~10 s" }
elseif ($j.denied_session_count -eq 0 -and $j.held_readers -ge 1) { Ok 'window_exclusion active: reader held, no session denied. Try the Meet share now.' }
elseif ($j.held_readers -lt 1) { Info 'No held reader yet: open a sensitive file in Notepad, then run this again.' }
else { Bad 'A session is denied: a reader is not confirmed hidden. Screen sharing will be blocked.' }
