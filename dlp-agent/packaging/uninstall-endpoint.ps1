<#
.SYNOPSIS
    Cleanly remove the DLP endpoint agent and its kernel minifilter. Run ELEVATED.
    Shipped in the package as uninstall.ps1. Safe to run twice.

.DESCRIPTION
    Removes, in this order:
      1. the DLPAgent service and every agent helper process still running
      2. the persistent network filters remote protection leaves in Windows
         Filtering Platform (they survive a plain file delete)
      3. the dlpflt minifilter (unload, delete service, delete driver file)
      4. the install folder, the toast registration, the DLP_AGENT_CONFIG setting
      5. the state folder (config, enrollment identity, cached policy, logs)
      6. the test certificate that the package trusted
    Test signing is left as it is (other test drivers may need it); use
    -DisableTestSigning to turn it off. USB policy values in the registry are
    only reported, not changed, unless you pass -ClearUsbPolicy.

    A driver that is still in use cannot be unloaded; the script then schedules
    its removal for the next restart and says so.

.PARAMETER KeepState
    Keep C:\ProgramData\DLPAgent (identity, config, logs). The new-PC installer
    refuses to run while that folder exists, so only use this to reinstall by hand.
.PARAMETER PurgeState
    Accepted for older scripts. State is removed by default.
.PARAMETER KeepTestCertificate
    Leave the package's test certificate in the Root and TrustedPublisher stores.
.PARAMETER DisableTestSigning
    Also run bcdedit /set testsigning off (takes effect after a restart).
.PARAMETER ClearUsbPolicy
    Also reset USB WriteProtect, Windows Portable Devices and USB-tethering policy
    values to "not set". Do this only if the DLP agent was the one that set them.
#>
[CmdletBinding()]
param(
    [switch]$KeepState,
    [switch]$PurgeState,
    [switch]$KeepTestCertificate,
    [switch]$DisableTestSigning,
    [switch]$ClearUsbPolicy,
    [string]$InstallDir    = 'C:\Program Files\DLP Agent',
    [string]$StateDir      = 'C:\ProgramData\DLPAgent',
    [string]$DriverService = 'dlpflt',
    [string]$AgentService  = 'DLPAgent',
    [string]$Aumid         = 'Resec.DLP.Agent',
    [string]$TestCertificateThumbprint = 'DB5E34366A13A53E541D04D475A093B159ED4EDE'
)

$ErrorActionPreference = 'Continue'   # best-effort teardown: keep going, report at the end
function Info($m) { Write-Host $m -ForegroundColor Cyan }
function Ok($m)   { Write-Host $m -ForegroundColor Green }
function Warn($m) { Write-Host $m -ForegroundColor Yellow }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
    throw 'Run this uninstaller elevated (Run as administrator).'
}
$problems = New-Object System.Collections.Generic.List[string]
$rebootNeeded = $false

# Schedule a file for deletion at the next restart (used for a driver still in use).
if (-not ('DlpUninstall.Native' -as [type])) {
    Add-Type -Namespace DlpUninstall -Name Native -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError=true, CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern bool MoveFileEx(string existing, string target, int flags);'
}
function Remove-AtReboot([string]$Path) {
    if ([DlpUninstall.Native]::MoveFileEx($Path, $null, 4)) { $script:rebootNeeded = $true } else { $script:problems.Add("could not schedule removal of $Path") }
}
function Wait-ServiceGone([string]$Name, [int]$Seconds = 20) {
    foreach ($i in 1..($Seconds * 2)) {
        if (-not (Get-Service -Name $Name -ErrorAction SilentlyContinue)) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

Info '=== DLP endpoint uninstall ==='
$exe = Join-Path $InstallDir 'dlp-agent.exe'
$configPath = Join-Path $StateDir 'agent.toml'

# 1. Stop the service and any helper the service left running.
if (Get-Service -Name $AgentService -ErrorAction SilentlyContinue) {
    Info "Stopping service '$AgentService' ..."
    & sc.exe stop $AgentService | Out-Null
    foreach ($i in 1..40) {
        if ((Get-Service -Name $AgentService -ErrorAction SilentlyContinue).Status -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 500
    }
}
# Helpers (clipboard, toast, capture) run from the install folder in user sessions.
Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessName -in 'dlp-agent', 'dlp-capture-host', 'dlp-capture-inject', 'capture-launch'
} | ForEach-Object { if ($_.Id -ne $PID) { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } }

# 2. Persistent network filters (needs the agent exe and its config, so do it first).
# Prefer the agent in this package: an agent installed from an older package
# has no cleanup command.
$cleanupExe = Join-Path $PSScriptRoot 'out\dlp-agent.exe'
if (-not (Test-Path -LiteralPath $cleanupExe)) { $cleanupExe = $exe }
if ((Test-Path -LiteralPath $cleanupExe) -and (Test-Path -LiteralPath $configPath)) {
    $env:DLP_AGENT_CONFIG = $configPath
    $result = (& $cleanupExe cleanup 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -eq 0) { Ok "Network filters: $result" } else { $problems.Add("network filter cleanup failed: $result") }
} elseif (Test-Path -LiteralPath $InstallDir) {
    Warn 'Agent exe or config not found; skipping network filter cleanup.'
}

# 3. Remove the agent service registration.
if (Get-Service -Name $AgentService -ErrorAction SilentlyContinue) {
    if (Test-Path -LiteralPath $exe) { & $exe uninstall-service 2>$null | Out-Null }
    if (Get-Service -Name $AgentService -ErrorAction SilentlyContinue) { & sc.exe delete $AgentService | Out-Null }
    if (Wait-ServiceGone $AgentService) { Ok "Service '$AgentService' removed." } else { $rebootNeeded = $true; Warn "Service '$AgentService' is marked for deletion and goes away after a restart." }
}
[Environment]::SetEnvironmentVariable('DLP_AGENT_CONFIG', $null, 'Machine')
Remove-Item Env:\DLP_AGENT_CONFIG -ErrorAction SilentlyContinue

# 4. Minifilter.
$driverFile = Join-Path $env:SystemRoot 'System32\drivers\dlpflt.sys'
$driverLoaded = [bool]((& fltmc.exe filters 2>$null) -match "^\s*$DriverService\s")
if ($driverLoaded) {
    Info "Unloading minifilter '$DriverService' ..."
    & fltmc.exe unload $DriverService 2>$null | Out-Null
    $driverLoaded = [bool]((& fltmc.exe filters 2>$null) -match "^\s*$DriverService\s")
    if ($driverLoaded) { Warn 'The filter is still in use and cannot be unloaded now; it will be removed at the next restart.'; $rebootNeeded = $true }
    else { Ok 'Minifilter unloaded.' }
}
if (Get-Service -Name $DriverService -ErrorAction SilentlyContinue) {
    & sc.exe delete $DriverService | Out-Null
    if (Wait-ServiceGone $DriverService 6) { Ok "Service '$DriverService' removed." } else { $rebootNeeded = $true }
}
if (Test-Path -LiteralPath $driverFile) {
    Remove-Item -LiteralPath $driverFile -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $driverFile) { Remove-AtReboot $driverFile } else { Ok 'Driver file removed.' }
}

# Explorer right-click entry.
[Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\Classes\*\shell\DLPMarkSensitive', $false)

# 5. Toast registration, install folder.
$key = "HKLM:\SOFTWARE\Classes\AppUserModelId\$Aumid"
if (Test-Path $key) { Remove-Item -Path $key -Recurse -Force -ErrorAction SilentlyContinue }
if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $InstallDir) { $problems.Add("could not fully remove $InstallDir (a file is in use; restart and delete it)") } else { Ok "Removed $InstallDir" }
}

# 6. State: identity, config, cached policy, logs.
if (Test-Path -LiteralPath $StateDir) {
    if ($KeepState -and -not $PurgeState) {
        Info "Kept $StateDir (-KeepState). A new-PC install will refuse to run until it is removed."
    } else {
        Remove-Item -LiteralPath $StateDir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $StateDir) { $problems.Add("could not fully remove $StateDir") } else { Ok "Removed $StateDir (this PC must enroll again with a new token)." }
    }
}

# 7. Test certificate trusted by the package.
if (-not $KeepTestCertificate) {
    foreach ($store in 'Root', 'TrustedPublisher') {
        $path = "Cert:\LocalMachine\$store\$TestCertificateThumbprint"
        if (Test-Path $path) { Remove-Item -Path $path -Force -ErrorAction SilentlyContinue }
    }
    Ok 'Test certificate untrusted.'
}

# 8. USB policy values: report, change only when asked.
$usbValues = @(
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies'; Name = 'WriteProtect' },
    @{ Path = 'HKLM:\Software\Policies\Microsoft\Windows\RemovableStorageDevices\{6AC27878-A6FA-4155-BA85-F98F491D4F33}'; Name = 'Deny_Read' },
    @{ Path = 'HKLM:\Software\Policies\Microsoft\Windows\RemovableStorageDevices\{6AC27878-A6FA-4155-BA85-F98F491D4F33}'; Name = 'Deny_Write' }
)
foreach ($v in $usbValues) {
    $current = (Get-ItemProperty -Path $v.Path -Name $v.Name -ErrorAction SilentlyContinue).($v.Name)
    if ($null -ne $current -and $current -ne 0) {
        if ($ClearUsbPolicy) { Remove-ItemProperty -Path $v.Path -Name $v.Name -ErrorAction SilentlyContinue; Ok "Cleared $($v.Name)." }
        else { Warn "USB policy value $($v.Name) = $current is still set. If the agent set it, run again with -ClearUsbPolicy." }
    }
}

if ($DisableTestSigning) {
    & bcdedit.exe /set testsigning off | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok 'Test signing turned off (after a restart).'; $rebootNeeded = $true } else { $problems.Add('could not turn test signing off') }
}

Write-Host ''
if ($problems.Count) { $problems | ForEach-Object { Warn "Not fully done: $_" } }
if ($rebootNeeded) { Warn 'Restart this PC to finish removing the driver.' }
if (-not $problems.Count -and -not $rebootNeeded) { Ok '=== Uninstall complete: nothing left behind. ===' }
elseif (-not $problems.Count) { Ok '=== Uninstall complete, pending a restart. ===' }
else { Warn '=== Uninstall finished with the items above. ===' }
if ($problems.Count) { exit 1 }
