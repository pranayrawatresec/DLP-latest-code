param([ValidateSet('x64','x86')][string]$Architecture = 'x64')
$ErrorActionPreference = 'Stop'
$captureOutput = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\out\$Architecture"))
$captureLauncher = Join-Path $captureOutput 'capture-launch.exe'
$captureDll = Join-Path $captureOutput 'dlp-capture-startup-test.dll'
$captureFixture = Join-Path $captureOutput 'capture-startup-tests.exe'
function Assert-Exit([int]$Expected, [string]$Label) {
    if ($script:LASTEXITCODE -ne $Expected) { throw "$Label`: expected $Expected, got $script:LASTEXITCODE" }
    Write-Output "PASS: $Label"
}
& $captureFixture baseline
Assert-Exit 0 'Uncontrolled baseline'
& $captureLauncher $captureDll enforce 15 $captureFixture enforce
Assert-Exit 0 'Enforce before imported initializer, TLS, and entry'
& $captureLauncher $captureDll off 15 $captureFixture off
Assert-Exit 0 'Off preserves native calls'
& $captureLauncher $captureDll off 15 $captureFixture exit37
Assert-Exit 37 'Child failure status propagated'
& $captureLauncher $captureDll shared 15 $captureFixture off
Assert-Exit 127 'Test bootstrap rejected as production evidence before process creation'
& $captureLauncher $captureDll enforce 15 (Join-Path $captureOutput 'missing-startup-fixture.exe')
Assert-Exit 2 'Missing executable error propagated'
& $captureLauncher (Join-Path $captureOutput 'missing-startup.dll') enforce 15 $captureFixture enforce
Assert-Exit 2 'Missing bootstrap error propagated'
& $captureLauncher $captureDll enforce 16 $captureFixture enforce
Assert-Exit 160 'Unsupported path mask rejected'
& $captureLauncher (Join-Path $captureOutput 'dlp-capture-test.dll') enforce 15 $captureFixture enforce
Assert-Exit 127 'Wrong bootstrap contract rejected before process creation'
& $captureLauncher --session 0 (Join-Path $captureOutput 'dlp-capture.dll') shared 15 $captureFixture enforce
Assert-Exit 160 'Session0 UI launch rejected'
& $captureLauncher --session 1 $captureDll enforce 15 $captureFixture enforce
Assert-Exit 160 'Service route rejects private test policy'
if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
    & $captureLauncher --session 1 (Join-Path $captureOutput 'dlp-capture.dll') shared 15 $captureFixture enforce
    Assert-Exit 5 'Interactive administrator cannot use the privileged service launch route'
}
$captureInjector = Join-Path $captureOutput 'dlp-capture-inject.exe'
foreach ($captureTestMode in @('enforce', 'off')) {
    $captureLog = Join-Path ([IO.Path]::GetTempPath()) ("dlp-startup-query-{0}.txt" -f [Guid]::NewGuid().ToString('N'))
    $captureErrorLog = "$captureLog.err"
    $captureArguments = @($captureDll, $captureTestMode, '15', $captureFixture, "$captureTestMode-hold") | ForEach-Object { '"' + $_ + '"' }
    $captureProcess = Start-Process -FilePath $captureLauncher -ArgumentList $captureArguments -WindowStyle Hidden -PassThru -RedirectStandardOutput $captureLog -RedirectStandardError $captureErrorLog
    try {
        $captureReady = $null
        for ($captureAttempt = 0; $captureAttempt -lt 100; $captureAttempt++) {
            if (Test-Path -LiteralPath $captureLog) {
                $captureLine = Get-Content -LiteralPath $captureLog | Where-Object { $_ -like '{"fixture_ready":true*' } | Select-Object -First 1
                if ($captureLine) { $captureReady = $captureLine | ConvertFrom-Json; break }
            }
            if ($captureProcess.HasExited) { break }
            Start-Sleep -Milliseconds 50
        }
        if (-not $captureReady) { throw "Remote query fixture did not initialize: $(Get-Content -LiteralPath $captureErrorLog -Raw)" }
        $captureOtherArchitecture = if ($Architecture -eq 'x64') { 'x86' } else { 'x64' }
        $captureOtherInjector = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\out\$captureOtherArchitecture\dlp-capture-inject.exe"))
        & $captureOtherInjector $captureReady.pid $captureReady.creation_time $captureDll
        Assert-Exit 14 'Wrong-architecture late initialization rejected before a remote thread'
        & $captureInjector $captureReady.pid $captureReady.creation_time $captureDll
        Assert-Exit 0 'Matching loaded-image late initialization remains idempotent'
        $captureReply = & $captureInjector --drain $captureReady.pid $captureReady.creation_time $captureDll 11
        Assert-Exit 0 'Remote drain query completed'
        $captureState = $captureReply | ConvertFrom-Json
        if ($captureState.schema -ne 2 -or -not $captureState.query_ok -or $captureState.policy_revision -ne 1 -or $captureState.local_calls_drained -ne ($captureTestMode -eq 'enforce') -or $captureState.domain_ready -or $captureState.module_admission_closed) { throw "Unexpected remote drain: $captureReply" }
        $captureWrongCreation = ([UInt64]$captureReady.creation_time + [UInt64]1).ToString()
        $captureWrongReply = & $captureInjector --drain $captureReady.pid $captureWrongCreation $captureDll 11
        Assert-Exit 20 'Reused or mismatched process identity rejected'
        if (($captureWrongReply | ConvertFrom-Json).query_ok) { throw 'Wrong identity unexpectedly accepted' }
        $captureMissingReply = & $captureInjector --drain $captureReady.pid $captureReady.creation_time (Join-Path $captureOutput 'dlp-capture.dll') 11
        Assert-Exit 20 'Absent target module rejected'
        if (($captureMissingReply | ConvertFrom-Json).stage -ne 'module-not-loaded') { throw "Wrong module unexpectedly accepted: $captureMissingReply" }
        $captureProcess.WaitForExit()
        $captureExitLine = Get-Content -LiteralPath $captureLog | Where-Object { $_ -like '{"diagnostic_child_exit":*' } | Select-Object -Last 1
        if (-not $captureExitLine -or ($captureExitLine | ConvertFrom-Json).diagnostic_child_exit -ne 0) { throw "Fixture failed: $(Get-Content -LiteralPath $captureLog -Raw) $(Get-Content -LiteralPath $captureErrorLog -Raw)" }
    } finally {
        if (-not $captureProcess.HasExited) { $captureProcess.WaitForExit(10000) | Out-Null }
        $captureProcess.Dispose()
        Remove-Item -LiteralPath $captureLog, $captureErrorLog -Force -ErrorAction SilentlyContinue
    }
}
Write-Output "PASS: $Architecture controlled-start diagnostic suite; domain admission remains unavailable."
