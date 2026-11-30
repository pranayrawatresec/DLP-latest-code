# Replace the installed dlp-agent.exe with the one beside this script.
# Same driver, same enrollment, same state. Run ELEVATED in 64-bit Windows PowerShell:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\update-agent.ps1
#
# - Every step prints a time-stamped line, and every wait has a limit, so the
#   window can never sit silent.
# - The previous exe is kept as dlp-agent.exe.previous. Running this again with
#   the same exe never overwrites that rollback copy.
# - If the new exe does not start, the previous one is restored and started.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$ServiceName  = 'DLPAgent'
$Dst          = 'C:\Program Files\DLP Agent\dlp-agent.exe'
$New          = Join-Path $PSScriptRoot 'dlp-agent.exe'
$Previous     = $Dst + '.previous'
$StopWaitSec  = 40    # polite stop request
$KillWaitSec  = 20    # after ending the service process
$StartWaitSec = 40
$SettleSec    = 6     # service must still be running after this long

function Step([string]$Message) { Write-Host ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Message) }
function FileHash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
function ServiceState { (Get-Service -Name $ServiceName).Status.ToString() }
function ServicePid {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    [int]$svc.ProcessId
}
function WaitState([string]$Want, [int]$Seconds) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        if ((ServiceState) -eq $Want) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return ((ServiceState) -eq $Want)
}

function Stop-Agent {
    if ((ServiceState) -ne 'Stopped') {
        $servicePid = ServicePid
        Step "Stopping $ServiceName (waiting up to $StopWaitSec s) ..."
        & sc.exe stop $ServiceName | Out-Null
        if (-not (WaitState 'Stopped' $StopWaitSec)) {
            Step "Service did not stop in $StopWaitSec s; ending its process (pid $servicePid) ..."
            if ($servicePid -gt 0) { & taskkill.exe /F /PID $servicePid | Out-Null }
            if (-not (WaitState 'Stopped' $KillWaitSec)) {
                throw "The service is still not stopped. Nothing was changed. Restart the PC if it stays stuck."
            }
        }
        Step 'Service stopped.'
    }
    # Helper processes (clipboard, toast) run from the same exe and lock it.
    $helpers = @(Get-Process -Name 'dlp-agent' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -ieq $Dst })
    foreach ($helper in $helpers) {
        Step "Ending helper process $($helper.Id) ..."
        try { $helper.Kill(); [void]$helper.WaitForExit(10000) } catch { Write-Warning $_.Exception.Message }
    }
}

function Start-Agent {
    Step "Starting $ServiceName (waiting up to $StartWaitSec s) ..."
    try { Start-Service -Name $ServiceName -ErrorAction Stop } catch { Write-Warning $_.Exception.Message }
    if (-not (WaitState 'Running' $StartWaitSec)) { return $false }
    Start-Sleep -Seconds $SettleSec
    return ((ServiceState) -eq 'Running')
}

function Install-Exe([string]$Source) {
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try { Copy-Item -LiteralPath $Source -Destination $Dst -Force; return }
        catch {
            if ($attempt -eq 5) { throw }
            Step "Copy failed ($($_.Exception.Message)); retrying ..."
            Start-Sleep -Seconds 2
        }
    }
}

# ---- Checks ---------------------------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
    throw 'Run this script elevated (Run as administrator).'
}
if (-not (Test-Path -LiteralPath $New)) { throw "Missing $New" }
if (-not (Test-Path -LiteralPath $Dst)) { throw 'DLP Agent is not installed here.' }

$newHash = FileHash $New
$oldHash = FileHash $Dst
Step "New exe        : $newHash"
Step "Installed exe  : $oldHash"
Step "Service state  : $(ServiceState)"

# ---- Already installed ------------------------------------------------------
if ($oldHash -eq $newHash) {
    Step 'This exe is already installed; the rollback copy is left untouched.'
    if ((ServiceState) -ne 'Running') {
        if (-not (Start-Agent)) { throw 'The service did not start. See Event Viewer > System > Service Control Manager.' }
    }
    Step 'Done. Service is running.'
    return
}

# ---- Replace ----------------------------------------------------------------
Stop-Agent
Step 'Saving the current exe as dlp-agent.exe.previous ...'
Copy-Item -LiteralPath $Dst -Destination $Previous -Force
Step 'Installing the new exe ...'
Install-Exe $New
if ((FileHash $Dst) -ne $newHash) { throw 'The installed file does not match the new exe.' }

if (Start-Agent) {
    $running = ServicePid
    Step "Service running (pid $running)."
    if (-not ((& fltmc.exe filters) -match '^\s*dlpflt\s')) { Write-Warning 'dlpflt is not listed by fltmc.' }
    Step 'Done. Previous agent kept as dlp-agent.exe.previous.'
    return
}

# ---- New exe would not start: roll back ------------------------------------
Write-Warning 'The new exe did not start (or stopped again). Restoring the previous exe ...'
Stop-Agent
Install-Exe $Previous
if (-not (Start-Agent)) {
    throw 'Rollback installed the previous exe but the service still does not run. See Event Viewer > System > Service Control Manager.'
}
throw 'The new exe failed to start; the previous exe is installed and running again.'
