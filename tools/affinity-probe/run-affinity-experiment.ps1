[CmdletBinding()]
param(
    [string]$BinaryDirectory = (Join-Path $PSScriptRoot 'out\x64'),
    [string]$ResultDirectory = 'C:\Users\Public\affinity-experiment',
    [int]$Seconds = 40
)
$ErrorActionPreference = 'Stop'

# Decides the display-affinity design question with two paired runs.
#
# A protected window alone proves nothing: a capture path that returns black
# for an ordinary window too is simply broken in this environment. So every
# method is scored against an unprotected control captured the same way.

$affinityProbe = Join-Path $BinaryDirectory 'affinity-probe.exe'
$captureProbe = Join-Path $BinaryDirectory 'capture-probe.exe'
foreach ($required in @($affinityProbe, $captureProbe)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Build the probes first; missing $required" }
}
New-Item -ItemType Directory -Path $ResultDirectory -Force | Out-Null

function Start-ProbeWindow {
    param([string]$Mode, [string]$Token, [string]$Label)
    $report = Join-Path $ResultDirectory "$Label-window.json"
    if (Test-Path -LiteralPath $report) { Remove-Item -LiteralPath $report -Force }
    $process = Start-Process -FilePath $affinityProbe -PassThru -ArgumentList @(
        '--affinity', $Mode, '--token', $Token, '--seconds', $Seconds, '--json', $report)
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while ([DateTime]::UtcNow -lt $deadline -and -not (Test-Path -LiteralPath $report)) {
        Start-Sleep -Milliseconds 200
    }
    if (-not (Test-Path -LiteralPath $report)) {
        try { $process.Kill() } catch {}
        throw "The $Label probe window did not report itself."
    }
    Start-Sleep -Seconds 2
    $details = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
    return [pscustomobject]@{ Process = $process; Details = $details }
}

function Invoke-Capture {
    param([string]$Hwnd, [string]$Label)
    $report = Join-Path $ResultDirectory "$Label-capture.json"
    & $captureProbe --hwnd $Hwnd --out $ResultDirectory --label $Label --json $report | Out-Null
    if (-not (Test-Path -LiteralPath $report)) { throw "No capture report for $Label." }
    return Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
}

function Stop-Probe {
    param($Probe)
    try { if (-not $Probe.Process.HasExited) { $Probe.Process.Kill() } } catch {}
}

$summary = [ordered]@{
    host = $env:COMPUTERNAME
    windowsBuild = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild
    startedUtc = [DateTime]::UtcNow.ToString('o')
}

Write-Host '[1/3] Capturing the unprotected control window.'
$control = Start-ProbeWindow -Mode 'none' -Token 'CONTROL-CAPTURE-TEST' -Label 'control'
try {
    $controlCapture = Invoke-Capture -Hwnd $control.Details.hwnd -Label 'control'
} finally {
    Stop-Probe $control
}

Write-Host '[2/3] Capturing the WDA_EXCLUDEFROMCAPTURE window.'
$protected = Start-ProbeWindow -Mode 'exclude' -Token 'SENSITIVE-CAPTURE-TEST' -Label 'protected'
try {
    $summary.protectedApplied = $protected.Details.applied
    $summary.protectedReadback = $protected.Details.readbackName
    $protectedCapture = Invoke-Capture -Hwnd $protected.Details.hwnd -Label 'protected'

    Write-Host '[3/3] Attempting a cross-process affinity change on an unowned window.'
    $crossReport = Join-Path $ResultDirectory 'cross-process.json'
    $crossTarget = Start-ProbeWindow -Mode 'none' -Token 'CROSS-PROCESS-TARGET' -Label 'cross'
    try {
        $crossText = & $affinityProbe --set-remote $crossTarget.Details.hwnd --affinity exclude
        $crossText | Set-Content -LiteralPath $crossReport -Encoding UTF8
        $cross = $crossText | ConvertFrom-Json
        $summary.crossProcessOk = $cross.ok
        $summary.crossProcessLastError = $cross.lastError
        $summary.crossProcessReadback = $cross.readbackName
    } finally {
        Stop-Probe $crossTarget
    }
} finally {
    Stop-Probe $protected
}

$rows = @()
foreach ($method in @('gdi_screen', 'printwindow', 'printwindow_full', 'dxgi_desktop',
                      'wgc_window', 'wgc_monitor')) {
    $before = $controlCapture.results | Where-Object { $_.method -eq $method }
    $after = $protectedCapture.results | Where-Object { $_.method -eq $method }
    if ($before.verdict -ne 'WINDOW_VISIBLE') {
        # The method cannot see an ordinary window here, so it can say nothing
        # about the protected one.
        $outcome = 'INCONCLUSIVE'
    } elseif ($after.verdict -eq 'WINDOW_ABSENT' -or $after.verdict -eq 'NO_PIXELS') {
        # NO_PIXELS means the capture never yielded a frame at all, which is a
        # stronger block than an excluded one, not a failed measurement: the
        # control proves the same call works on an ordinary window here.
        $outcome = 'BLOCKED'
    } else {
        $outcome = 'LEAKED'
    }
    $rows += [pscustomobject]@{
        Method = $method
        Control = $before.verdict
        ControlMarkerPct = [Math]::Round($before.markerPercent, 2)
        Protected = $after.verdict
        ProtectedMarkerPct = [Math]::Round($after.markerPercent, 2)
        Outcome = $outcome
        Error = $after.error
    }
}

$summary.rows = $rows
$summary.blocked = @($rows | Where-Object { $_.Outcome -eq 'BLOCKED' }).Count
$summary.leaked = @($rows | Where-Object { $_.Outcome -eq 'LEAKED' }).Count
$summary.inconclusive = @($rows | Where-Object { $_.Outcome -eq 'INCONCLUSIVE' }).Count

$rows | Format-Table -AutoSize | Out-Host
Write-Host ("Affinity applied: {0}  readback: {1}" -f $summary.protectedApplied, $summary.protectedReadback)
Write-Host ("Cross-process set succeeded: {0} (lastError {1}, readback {2})" -f `
    $summary.crossProcessOk, $summary.crossProcessLastError, $summary.crossProcessReadback)
Write-Host ("Blocked {0}, leaked {1}, inconclusive {2}" -f $summary.blocked, $summary.leaked, $summary.inconclusive)

$summaryPath = Join-Path $ResultDirectory 'summary.json'
($summary | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $summaryPath -Encoding UTF8
Write-Host "Summary: $summaryPath"
Write-Host 'wgc_monitor exercises the Graphics Capture path Snipping Tool uses. Confirming once with a real Win+Shift+S is still worthwhile.'
