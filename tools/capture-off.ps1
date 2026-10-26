[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'

# Puts the capture channel back to OFF and restarts the agent. Run elevated.
#
# Use this to restore read-deny to the behaviour it had before capture was armed
# machine-wide. With capture off, DlpCaptureObserve returns immediately and no
# capture-reason classification runs ahead of the read-deny gate on each read.
#
# Nothing else is touched: the driver, the agent and the payload stay installed.

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated 64-bit Windows PowerShell.'
}

$policyPath = 'C:\ProgramData\DLPAgent\capture-policy.json'
$backup = "$policyPath.before-off-$(Get-Date -Format 'yyyyMMdd-HHmmss')"

if (Test-Path -LiteralPath $policyPath) {
    Copy-Item -LiteralPath $policyPath -Destination $backup -Force
    $current = Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
    Write-Host "was: version $($current.version), mode $($current.policy.mode), scope $($current.policy.scope)"
    Write-Host "backup: $backup"
    $next = [string]([int]$current.version + 1)
} else {
    $next = '10'
}

# A higher version than the console's, so its stored document is refused as a
# rollback and this stays in force. Save Off in the console to make it
# authoritative and clear policy_sync_error.
$policy = [ordered]@{
    schema  = 1
    version = $next
    policy  = [ordered]@{
        mode             = 'off'
        scope            = 'sensitivity'
        protected_paths  = @()
        unknown_action   = 'block'
        poll_interval_ms = 1000
        max_processes    = 512
    }
}
[IO.File]::WriteAllText($policyPath, ($policy | ConvertTo-Json -Depth 5 -Compress), [Text.UTF8Encoding]::new($false))
Write-Host "now: version $next, mode off"

& sc.exe stop DLPAgent | Out-Null
Start-Sleep -Seconds 3
Get-Process -Name 'dlp-agent' -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill(); $_.WaitForExit(5000) } catch {} }
& sc.exe start DLPAgent | Out-Null
Start-Sleep -Seconds 8
# Get-Service and sc.exe only, never Get-CimInstance: this is the rollback path,
# and while capture is armed with unclassified reads blocked, PowerShell cannot
# load a module it has not already loaded (CimCmdlets lives in files with no
# classification verdict, so the read is denied). A rescue script must not need
# to load anything.
$service = Get-Service DLPAgent -ErrorAction SilentlyContinue
Write-Host "DLPAgent is now $($service.Status)"

Write-Host ''
Write-Host 'Confirm read-deny is back:'
Write-Host '    powershell -ExecutionPolicy Bypass -File C:\Users\Public\verify-capture-scope-build.ps1'
Write-Host 'Expect: sensitive read DENIED, mode off.'
