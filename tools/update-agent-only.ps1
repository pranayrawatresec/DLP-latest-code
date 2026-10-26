[CmdletBinding()]
param([string]$StageDir = 'C:\Users\Public\capture-scope-build')
$ErrorActionPreference = 'Stop'

# Replaces dlp-agent.exe only, and restarts the service. Run elevated on the VM.
#
# No reboot: the driver and the capture payload are byte-identical to what is
# installed, so only the executable moves. The payload hashes the agent was
# compiled with are re-checked here, because a payload that had drifted would
# fail every sensitive open closed.

$agentHash  = '837BCD5BC22ABC639F518E79B08AAFD8C70945E2D6D72BED44E4931C7133D43A'
$driverHash = '7130E91D0EC3ECB789A31D6C7DEAD57A54280D2436B78E1F43BBA5F3B5DEAAA2'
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

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated 64-bit Windows PowerShell.'
}

Write-Host '[1/5] Verifying the staged agent, and that the installed set it pairs with is unchanged.'
$staged = Join-Path $StageDir 'dlp-agent.exe'
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $staged).Hash
if ($actual -ne $agentHash) { throw "Staged agent does not match the built one:`n  expected $agentHash`n  actual   $actual" }
$signature = Get-AuthenticodeSignature $staged
if ($signature.Status -ne 'Valid') { throw "Staged agent is not validly signed ($($signature.Status))." }
Write-Host "      signed by $($signature.SignerCertificate.Subject)"

# Check the image the SERVICE LOADS, not dlpflt.sys: this VM's ImagePath points
# at a versioned filename, and hashing dlpflt.sys reported a match for three
# rounds while the kernel ran a different build entirely.
$imagePath = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\dlpflt' -Name ImagePath).ImagePath
$loadedPath = $imagePath -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^\\\?\?\\', ''
if (-not [IO.Path]::IsPathRooted($loadedPath)) { $loadedPath = Join-Path $env:SystemRoot $loadedPath }
if (-not (Test-Path -LiteralPath $loadedPath)) { throw "The dlpflt service ImagePath names a file that does not exist: $imagePath" }
$installedDriver = (Get-FileHash -Algorithm SHA256 -LiteralPath $loadedPath).Hash
if ($installedDriver -ne $driverHash) {
    throw "The driver the service loads is not the one this agent pairs with.`n  ImagePath $imagePath`n  expected  $driverHash`n  actual    $installedDriver`nRun deploy-capture-scope-build.ps1 and reboot instead."
}
Write-Host "      service loads $(Split-Path $loadedPath -Leaf), which matches."
foreach ($relative in $payload.Keys) {
    $path = Join-Path $installDir $relative
    if (-not (Test-Path -LiteralPath $path)) { throw "Installed payload file is missing: $path" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
    if ($actual -ne $payload[$relative]) { throw "Installed payload no longer matches this agent's pins: $relative" }
}
Write-Host '      driver and all seven payload files match.'

Write-Host '[2/5] Stopping DLPAgent.'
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

$backup = Join-Path 'C:\ProgramData' ('DLP-Agent-Backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
Write-Host "[3/5] Backing up the installed agent to $backup"
New-Item -ItemType Directory -Path $backup -Force | Out-Null
Copy-Item -LiteralPath $target -Destination $backup -Force

Write-Host '[4/5] Installing the agent.'
Copy-Item -LiteralPath $staged -Destination $target -Force
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash
if ($actual -ne $agentHash) { throw 'Installed agent does not match after copy.' }

Write-Host '[5/5] Starting DLPAgent.'
& sc.exe config DLPAgent start= auto | Out-Null
& sc.exe start DLPAgent | Out-Null
Start-Sleep -Seconds 8
$service = Get-Service DLPAgent -ErrorAction SilentlyContinue
Write-Host "      DLPAgent is now $($service.Status)"
if ($service.Status -ne 'Running') { throw 'DLPAgent did not start; check the agent log before testing.' }

Write-Host ''
Write-Host "Backup: $backup"
Write-Host 'Now run:  powershell -ExecutionPolicy Bypass -File C:\Users\Public\verify-capture-scope-build.ps1'



