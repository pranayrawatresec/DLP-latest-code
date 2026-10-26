[CmdletBinding()]
param([string]$StageDir = 'C:\Users\Public\hold-window-build')
$ErrorActionPreference = 'Stop'

# Installs the driver + agent that wait up to 20 s (was 2 s) for a sensitive
# reader to be held. Run elevated, in 64-bit Windows PowerShell, ON THE VM, then
# reboot.
#
# Why this exists: holding a process for the first time starts a helper, loads
# the capture module into the process and verifies it, which takes longer than
# the old 2 s the driver waited, so the first open of a sensitive file in every
# new application failed closed ("You do not have permission to open this file").
#
# Only the agent and the driver change. The capture payload (DLL, injector, host,
# launchers) is byte-identical to what this VM already runs, and the agent's
# compile-time pins still match it -- that is verified below, not assumed.
#
# The cached console policy (capture-policy.json) is left alone: rewriting it
# would put a local version above the console's and block console changes.

$agentHash  = '1088B3361A83986E35627F00EE132C61D2E60E4E4C132436551A07CD6FA80DA5'
$driverHash = '481C7FEEDBDE1B8BCD4AA9F9B4FC7297943E58D4E09CFB04967C0EA62E9A3D5D'
$payload = @{
    'capture\x64\dlp-capture.dll'        = 'E1DD758FF77D80C238386A57ABFC78DF1C2FE617B11684AD07058A3BE1324ADF'
    'capture\x64\dlp-capture-inject.exe' = 'FA9856F3A7C3929534024DFA09CA746651873BB3829BF7792D95576A86B2FE8F'
    'capture\x64\dlp-capture-host.exe'   = '2CC857FF314367ED161A99621BC478FA0AE5D234D2E109F3FDC8C5E875F095A1'
    'capture\x64\capture-launch.exe'     = 'A5E6663E1592050BBA9BAB92DCACBA2614A9E1020479DDC06D3BBBAB2872E7A6'
    'capture\x86\dlp-capture.dll'        = 'EAD516F7924A620C0AC501F4760EBE33AE6B35FEA6684DFD38C0380ED29F283E'
    'capture\x86\dlp-capture-inject.exe' = 'C6462B9A4504219AA6334D6BFA0CB53494D1BDE8AF362E8CD89B7C96B2E7C25E'
    'capture\x86\capture-launch.exe'     = '28DEC0912C3504EAD10AFAAB2F8939619398E81081492621FA6304F67FAC10C4'
}
$installDir = 'C:\Program Files\DLP Agent'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\dlpflt'

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated 64-bit Windows PowerShell.'
}
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }

Write-Host '[1/6] Verifying the staged agent and driver.'
foreach ($item in @(@('dlp-agent.exe', $agentHash), @('dlpflt.sys', $driverHash))) {
    $path = Join-Path $StageDir $item[0]
    if (-not (Test-Path -LiteralPath $path)) { throw "Staged file is missing: $path" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
    if ($actual -ne $item[1]) { throw "Staged $($item[0]) does not match the build:`n  expected $($item[1])`n  actual   $actual" }
    $signature = Get-AuthenticodeSignature $path
    if ($signature.Status -ne 'Valid') { throw "$($item[0]) is not validly signed ($($signature.Status))." }
    Write-Host "      $($item[0]) ok, signed by $($signature.SignerCertificate.Subject)"
}

Write-Host '[2/6] Checking the installed capture payload still matches the agent pins.'
foreach ($relative in $payload.Keys) {
    $path = Join-Path $installDir $relative
    if (-not (Test-Path -LiteralPath $path)) { throw "Installed payload file is missing: $path" }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash -ne $payload[$relative]) {
        throw "Installed payload no longer matches this agent's pins: $relative"
    }
}
Write-Host '      all seven payload files match.'

$imagePath = (Get-ItemProperty $serviceKey -Name ImagePath).ImagePath
$loadedPath = $imagePath -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^\\\?\?\\', '' -replace '^system32\\', "$env:SystemRoot\System32\"
if (-not [IO.Path]::IsPathRooted($loadedPath)) { $loadedPath = Join-Path $env:SystemRoot $loadedPath }

$backup = Join-Path 'C:\ProgramData' ('DLP-HoldWindow-Backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
Write-Host "[3/6] Backing up the installed agent and driver to $backup"
New-Item -ItemType Directory -Path $backup -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $installDir 'dlp-agent.exe') -Destination $backup -Force
if (Test-Path -LiteralPath $loadedPath) { Copy-Item -LiteralPath $loadedPath -Destination $backup -Force }
& reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\dlpflt' (Join-Path $backup 'dlpflt-service-key.reg') /y | Out-Null

Write-Host '[4/6] Stopping DLPAgent and replacing the agent.'
if ((Get-Service DLPAgent -ErrorAction SilentlyContinue).Status -ne 'Stopped') {
    & sc.exe stop DLPAgent | Out-Null; Start-Sleep -Seconds 3
}
Get-Process -Name 'dlp-agent' -ErrorAction SilentlyContinue | ForEach-Object {
    try { $_.Kill(); $_.WaitForExit(5000) } catch {}
}
Start-Sleep -Seconds 1
$target = Join-Path $installDir 'dlp-agent.exe'
try { [IO.File]::Open($target, 'Open', 'Write', 'None').Close() }
catch { throw "$target is still in use; nothing was changed. Reboot and run this again." }
Copy-Item -LiteralPath (Join-Path $StageDir 'dlp-agent.exe') -Destination $target -Force
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash -ne $agentHash) { throw 'Installed agent does not match after copy.' }
Write-Host '      agent replaced.'

Write-Host '[5/6] Installing the driver under a new name and repointing the service at it.'
# The loaded image cannot be overwritten, so the new build goes in beside it and
# ImagePath moves; the old file stays on disk for rollback (one registry value).
$driverName = "dlpflt-hold20s-$($driverHash.Substring(0,8).ToLower()).sys"
$newDriverPath = Join-Path "$env:SystemRoot\System32\drivers" $driverName
Write-Host "      ImagePath was: $imagePath"
if (-not ((Test-Path -LiteralPath $newDriverPath) -and
          (Get-FileHash -Algorithm SHA256 -LiteralPath $newDriverPath).Hash -eq $driverHash)) {
    Copy-Item -LiteralPath (Join-Path $StageDir 'dlpflt.sys') -Destination $newDriverPath -Force
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $newDriverPath).Hash -ne $driverHash) { throw 'Installed driver does not match.' }
if ((Get-AuthenticodeSignature $newDriverPath).Status -ne 'Valid') { throw 'Installed driver is not validly signed.' }
Set-ItemProperty -Path $serviceKey -Name ImagePath -Value "\SystemRoot\System32\drivers\$driverName" -Type ExpandString
Write-Host "      ImagePath now: \SystemRoot\System32\drivers\$driverName"

Write-Host '[6/6] Discarding the persisted kernel capture policy so the machine boots with capture OFF.'
# The driver restores it in DriverEntry, before any service starts. The agent
# republishes the console policy as soon as it reconnects; until then nothing is
# gated, which is the safe state for a boot.
if ($null -ne (Get-Item $serviceKey).GetValue('CapturePolicyV2', $null)) {
    Remove-ItemProperty -Path $serviceKey -Name 'CapturePolicyV2'
    Write-Host '      removed CapturePolicyV2.'
} else { Write-Host '      none persisted.' }
& sc.exe config DLPAgent start= auto | Out-Null

Write-Host ''
Write-Host "Backup: $backup"
Write-Host 'Rollback: set ImagePath back to the "was" value above, then reboot.'
Write-Host ''
Write-Host 'REBOOT NOW so the new driver loads:   Restart-Computer -Force'
Write-Host 'After the reboot, wait ~30 s, then:   powershell -ExecutionPolicy Bypass -File C:\Users\Public\verify-capture-scope-build.ps1'
