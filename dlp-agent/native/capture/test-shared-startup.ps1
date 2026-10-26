param([ValidateSet('x64','x86')][string]$Architecture = 'x64', [string]$BinaryDirectory = '', [string]$EvidenceDirectory = '')
$ErrorActionPreference = 'Stop'
if (-not $BinaryDirectory) { $BinaryDirectory = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\out\$Architecture")) }
$captureLauncher = Join-Path $BinaryDirectory 'capture-shared-launch-test.exe'
$captureDll = Join-Path $BinaryDirectory 'dlp-capture-shared-fixture.dll'
$captureFixture = Join-Path $BinaryDirectory 'capture-shared-tests.exe'
# Run this script as the explicit interactive user while the isolated publisher
# runs as SYSTEM. It never starts a SYSTEM UI or changes the installed DLP map.
foreach ($captureAction in @('release', 'wrong-nonce', 'kill-helper')) {
    $capturePrepared = $null
    $captureOwnedFixture = $null
    $captureTestSucceeded = $false
    $captureLogDirectory = if ($EvidenceDirectory) { $EvidenceDirectory } else { [IO.Path]::GetTempPath() }
    $captureLog = Join-Path $captureLogDirectory ("dlp-shared-capture-{0}.txt" -f [Guid]::NewGuid().ToString('N'))
    $captureStart = [Diagnostics.ProcessStartInfo]::new()
    $captureStart.FileName = $captureLauncher
    $captureStart.UseShellExecute = $false
    $captureStart.CreateNoWindow = $true
    $captureStart.RedirectStandardInput = $true
    $captureStart.RedirectStandardOutput = $true
    $captureStart.RedirectStandardError = $true
    $captureStart.Arguments = (@($captureDll, 'shared', '15', $captureFixture, 'enforce', $captureLog) | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $captureChild = [Diagnostics.Process]::new()
    $captureChild.StartInfo = $captureStart
    if (-not $captureChild.Start()) { throw 'Could not start controlled-launch fixture' }
    $captureErrorRead = $captureChild.StandardError.ReadToEndAsync()
    try {
        $captureRead = $captureChild.StandardOutput.ReadLineAsync()
        if (-not $captureRead.Wait(15000)) { throw 'Startup preparation timed out' }
        $captureLine = $captureRead.Result
        if (-not $captureLine) { throw "No authenticated startup report: $(if ($captureErrorRead.IsCompleted) { $captureErrorRead.Result })" }
        $capturePrepared = $captureLine | ConvertFrom-Json
        if ($capturePrepared.event -ne 'startup_prepared' -or $capturePrepared.evidence_flavor -ne 3 -or
            -not $capturePrepared.authenticated_policy -or -not $capturePrepared.session_restricted -or
            -not $capturePrepared.observer_ready -or $capturePrepared.policy_revision -ne 42 -or
            $capturePrepared.application_entry_released -or $capturePrepared.domain_ready) { throw "Invalid preparation: $captureLine" }
        $captureOwnedFixture = Get-Process -Id $capturePrepared.pid -ErrorAction Stop
        # Retain the actual process handle before any cancellation experiment.
        $null = $captureOwnedFixture.Handle
        if ([UInt64]$captureOwnedFixture.StartTime.ToFileTimeUtc() -ne [UInt64]$capturePrepared.creation_time) { throw 'Prepared process identity changed' }
        # Inspect only the exact child we already own while its entry is held.
        # This complements the native entry/failure observations: a private
        # fixture mapping does not isolate exports from the installed injector.
        $captureModuleObservation = [ordered]@{ phase = 'prepared'; pid = $capturePrepared.pid; creation_time = $capturePrepared.creation_time; observation_available = $false; installed_modules = @(); error = $null }
        try {
            $captureModuleObservation.installed_modules = @($captureOwnedFixture.Modules | Where-Object { $_.ModuleName -ieq 'dlp-capture.dll' } | ForEach-Object {
                [ordered]@{ path = $_.FileName; module_size = $_.ModuleMemorySize }
            })
            $captureModuleObservation.observation_available = $true
        } catch {
            $captureModuleObservation.error = $_.Exception.Message
        }
        Write-Output ('prepared module observation: ' + ($captureModuleObservation | ConvertTo-Json -Compress -Depth 4))
        if (Test-Path -LiteralPath $captureLog) { throw 'Application entry ran before coordinator release' }
        if ($captureAction -eq 'release') {
            # Make a stale re-publication of the prepared timestamp observable.
            Start-Sleep -Milliseconds 50
            $captureChild.StandardInput.WriteLine("release $($capturePrepared.nonce)")
            $captureChild.StandardInput.Flush()
            $captureRead = $captureChild.StandardOutput.ReadLineAsync()
            if (-not $captureRead.Wait(10000)) { throw 'Startup release timed out' }
            $captureReleased = $captureRead.Result | ConvertFrom-Json
            if ($captureReleased.event -ne 'startup_released' -or -not $captureReleased.application_entry_released -or
                $captureReleased.pid -ne $capturePrepared.pid -or $captureReleased.creation_time -ne $capturePrepared.creation_time -or
                $captureReleased.policy_revision -ne 42 -or $captureReleased.nonce -ne $capturePrepared.nonce -or
                $captureReleased.observed_at_ms -le $capturePrepared.observed_at_ms -or
                $captureReleased.policy_heartbeat -lt $capturePrepared.policy_heartbeat) { throw 'Startup release identity/revision/timestamp mismatch' }
            if (-not $captureChild.WaitForExit(5000) -or $captureChild.ExitCode -ne 0) { throw "Launcher failed: $(if ($captureErrorRead.IsCompleted) { $captureErrorRead.Result })" }
            # The native CRT keeps this log exclusively open until its process
            # exits. Wait on the already retained exact fixture handle, then
            # inspect the completed result rather than racing the live writer.
            if (-not $captureOwnedFixture.WaitForExit(10000)) { throw 'Owned capture API fixture timed out after release' }
            $captureText = if (Test-Path -LiteralPath $captureLog) { Get-Content -LiteralPath $captureLog -Raw } else { '' }
            if ($captureOwnedFixture.ExitCode -ne 0 -or $captureText -notmatch 'PASS controlled startup Enforce:') {
                throw "Real capture API fixture failed (exit $($captureOwnedFixture.ExitCode)): $captureText"
            }
            Write-Output $captureText
            Write-Output "PASS: $Architecture authenticated policy and exact child startup handshake; fixture flavor cannot authorize production reads."
        } elseif ($captureAction -eq 'wrong-nonce') {
            $captureChild.StandardInput.WriteLine('release 0')
            $captureChild.StandardInput.Flush()
            if (-not $captureChild.WaitForExit(5000) -or $captureChild.ExitCode -eq 0) { throw 'Wrong coordinator nonce was not rejected' }
            if (Test-Path -LiteralPath $captureLog) { throw 'Wrong nonce released application entry' }
            Write-Output "PASS: $Architecture wrong nonce denied before application entry."
        } else {
            $captureChild.Kill()
            if (-not $captureChild.WaitForExit(5000) -or -not $captureOwnedFixture.WaitForExit(5000)) { throw 'Abrupt helper death orphaned its unreleased child' }
            if (Test-Path -LiteralPath $captureLog) { throw 'Helper death released application entry' }
            Write-Output "PASS: $Architecture abrupt helper death terminates its owned unreleased child."
        }
        $captureTestSucceeded = $true
    } catch {
        throw "Fixture action $captureAction failed; owned log $captureLog. $($_.Exception.Message)"
    } finally {
        $captureChild.StandardInput.Close()
        if (-not $captureChild.HasExited -and -not $captureChild.WaitForExit(15000)) {
            $captureChild.Kill()
            if (-not $captureChild.WaitForExit(5000)) { throw 'Owned launcher did not terminate after its bounded timeout' }
        }
        $captureChild.Dispose()
        if ($captureOwnedFixture) {
            if ([UInt64]$captureOwnedFixture.StartTime.ToFileTimeUtc() -eq [UInt64]$capturePrepared.creation_time) {
                if (-not $captureOwnedFixture.WaitForExit(5000)) {
                    $captureOwnedFixture.Kill()
                    if (-not $captureOwnedFixture.WaitForExit(5000)) { throw 'Owned capture fixture did not terminate after its bounded timeout' }
                }
            }
            $captureOwnedFixture.Dispose()
        }
        if ($captureTestSucceeded -and (Test-Path -LiteralPath $captureLog)) { Remove-Item -LiteralPath $captureLog -Force }
    }
}
