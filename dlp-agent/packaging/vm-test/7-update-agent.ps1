# Step 7: replace the installed agent with the 20261026 diagnostic build, keeping the enrollment.
# Only the agent changes (the driver hash is identical), so no re-install and no new token.
# Run from an ELEVATED PowerShell. Needs C:\Users\Public\dlp-agent-new.exe.
. "$PSScriptRoot\common.ps1"
Require-Admin
$new = 'C:\Users\Public\dlp-agent-new.exe'
$want = 'D6E7A782413F38A0E65955B0DCA1B5DD1396977A70A8682318B55233EAFB042B'
$dir = 'C:\Program Files\DLP Agent'
$exe = Join-Path $dir 'dlp-agent.exe'
$bak = "C:\Users\Public\dlp-agent-previous-$(Get-Date -Format yyyyMMdd-HHmmss).exe"
if (-not (Test-Path $new)) { throw "Missing $new" }
Info 'Checking the new agent hash (a few seconds)...'
$got = (Get-FileHash $new -Algorithm SHA256).Hash
if ($got -ne $want) { throw "Hash mismatch: expected $want, got $got. Do not install this file." }
Ok 'Hash matches the 20261026 diagnostic build.'

Info 'Stopping the DLPAgent service...'
Stop-Service DLPAgent -Force -ErrorAction Stop
$svc = Get-Service DLPAgent
$svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
Copy-Item $exe $bak -Force
Ok "Previous agent saved to $bak"
try {
    Copy-Item $new $exe -Force -ErrorAction Stop
    Start-Service DLPAgent -ErrorAction Stop
    (Get-Service DLPAgent).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
} catch {
    Bad "Update failed: $($_.Exception.Message). Restoring the previous agent."
    Copy-Item $bak $exe -Force
    Start-Service DLPAgent
    throw
}
Ok 'Agent updated and running. Waiting 15 s for it to settle...'
Start-Sleep 15
$j = & $exe capture-status --json | ConvertFrom-Json
$j | Select-Object mode, policy_version, containment, protection_ready, reader_count, held_readers, windowless_readers, denied_session_count | Format-List
if ($null -eq $j.windowless_readers) { Bad 'windowless_readers is missing: the old agent is still running.' } else { Ok 'New agent confirmed (windowless_readers is reported). Next: .\6-capture-check.ps1' }
