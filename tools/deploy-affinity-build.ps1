[CmdletBinding()]
param([string]$StageDir = 'C:\Users\Public\affinity-build')
$ErrorActionPreference = 'Stop'

# Installs the window-exclusion agent build on the test VM. Run elevated, in
# 64-bit Windows PowerShell, ON THE VM.
#
# The agent embeds the payload hashes at compile time, so the agent and all
# seven payload files must be installed as one set. A mismatch makes every
# sensitive open fail closed, which looks like a bug but is the pins refusing.

$expected = @{
    'dlp-agent.exe'                  = '70F98503F49A37FEB2C45A64CE712A31C5B1CCA75B1B042D94DEBFBD9FD0DB48'
    'capture\x64\dlp-capture.dll'        = '14FB5079A3BA765DD9511A9AA34A34C87EA8C2DC16EC0BCDE799A5E308465FF4'
    'capture\x64\dlp-capture-inject.exe' = '1F8A479DD837D109E2F6F51103963DE121B8034F396FBFDF34BE02B8DCFB59D4'
    'capture\x64\dlp-capture-host.exe'   = '087CF2D893DBB032AAB007F85D6EB848B631113E71BD66AA8AC9CE5D2B15CBC2'
    'capture\x64\capture-launch.exe'     = '180A6335935F8E3FC997F24BED432A357F7EF44E5EE2F2541240528710364C5B'
    'capture\x86\dlp-capture.dll'        = '04D9A5178BA8BF6263C43D47D5A52D8FBD497DEE1AE63B241BB5855247DDD15F'
    'capture\x86\dlp-capture-inject.exe' = '6321A9F93B4E48AAB9C17519EEC6EAAC78FDB44B203934D9D80EB1940F31A181'
    'capture\x86\capture-launch.exe'     = '5E9B5D2F75AE2CCE47BAB54BCDEE7A58191072CC2CD038C16B9D37B0EFECCB3A'
}

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated 64-bit Windows PowerShell.'
}
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }

Write-Host '[1/7] Verifying every staged file against the hashes this agent was built with.'
foreach ($relative in $expected.Keys) {
    $path = Join-Path $StageDir $relative
    if (-not (Test-Path -LiteralPath $path)) { throw "Staged file is missing: $path" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
    if ($actual -ne $expected[$relative]) {
        throw "Staged file does not match the built set: $relative`n  expected $($expected[$relative])`n  actual   $actual"
    }
}

$installDir = 'C:\Program Files\DLP Agent'
$backup = Join-Path 'C:\ProgramData' ('DLP-Affinity-Backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))

Write-Host '[2/7] Stopping DLPAgent and releasing any handle on the executable.'
$service = Get-CimInstance Win32_Service -Filter "Name='DLPAgent'"
if ($service.State -ne 'Stopped') { & sc.exe stop DLPAgent | Out-Null; Start-Sleep -Seconds 3 }
# The clipboard helper runs from the same image and keeps it locked.
Get-Process -Name 'dlp-agent' -ErrorAction SilentlyContinue | ForEach-Object {
    try { $_.Kill(); $_.WaitForExit(5000) } catch {}
}
Start-Sleep -Seconds 1

# The capture DLL stays mapped in every process the previous agent injected it
# into, and stopping the service does not unload it from them. Copying the set
# one file at a time would stop halfway and leave the agent paired with a mix of
# old and new payload, so prove every destination is writable first.
Write-Host '      Checking every destination is writable before changing anything.'
$locked = @()
foreach ($relative in $expected.Keys) {
    $destination = Join-Path $installDir $relative
    if (-not (Test-Path -LiteralPath $destination)) { continue }
    try {
        $handle = [IO.File]::Open($destination, 'Open', 'Write', 'None')
        $handle.Close()
    } catch {
        $locked += $destination
    }
}
if ($locked.Count -gt 0) {
    Write-Host ''
    Write-Host 'Still in use, so nothing was changed:'
    foreach ($file in $locked) {
        Write-Host "    $file"
        $holders = @()
        foreach ($process in Get-Process) {
            try {
                if ($process.Modules.FileName -contains $file) {
                    $holders += "$($process.ProcessName)($($process.Id))"
                }
            } catch {}
        }
        if ($holders.Count -gt 0) { Write-Host "      loaded in: $($holders -join ', ')" }
    }
    Write-Host ''
    throw 'Reboot the VM and run this script again. Only a reboot clears the capture DLL out of every process the previous agent injected.'
}

Write-Host "[3/7] Backing up the installed agent and capture payload to $backup"
New-Item -ItemType Directory -Path $backup -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $installDir 'dlp-agent.exe') -Destination $backup -Force
if (Test-Path -LiteralPath (Join-Path $installDir 'capture')) {
    Copy-Item -LiteralPath (Join-Path $installDir 'capture') -Destination (Join-Path $backup 'capture') -Recurse -Force
}

Write-Host '[4/7] Installing the new agent and payload as one set.'
foreach ($relative in $expected.Keys) {
    $destination = Join-Path $installDir $relative
    $parent = Split-Path $destination -Parent
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    Copy-Item -LiteralPath (Join-Path $StageDir $relative) -Destination $destination -Force
}
foreach ($relative in $expected.Keys) {
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $installDir $relative)).Hash
    if ($actual -ne $expected[$relative]) { throw "Installed file does not match after copy: $relative" }
}

Write-Host '[5/7] Clearing boot replacements left by the abandoned capture-domain install.'
# These entries would swap the old staged payload over the new one at the next
# reboot, after which the agent's embedded pins would no longer match.
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$pending = @()
try { $pending = @((Get-ItemProperty $key -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations) } catch {}
if ($pending.Count -gt 0) {
    Write-Host "  $($pending.Count) pending entries before:"
    $pending | ForEach-Object { Write-Host "    $_" }
    # Entries alternate source then destination, so drop whole pairs only.
    $keep = @()
    for ($i = 0; $i -lt $pending.Count; $i += 2) {
        $source = $pending[$i]
        $target = if ($i + 1 -lt $pending.Count) { $pending[$i + 1] } else { '' }
        $isCapture = ($source -like '*capture-domain-stage-20261014*') -or ($target -like '*capture-domain-stage-20261014*') -or
                     ($source -like '*DLP Agent\capture\*') -or ($target -like '*DLP Agent\capture\*')
        if (-not $isCapture) { $keep += $source; if ($target) { $keep += $target } }
    }
    if ($keep.Count -eq 0) {
        Remove-ItemProperty -Path $key -Name PendingFileRenameOperations
        Write-Host '  Removed every pending entry; all of them belonged to that install.'
    } else {
        Set-ItemProperty -Path $key -Name PendingFileRenameOperations -Value $keep -Type MultiString
        Write-Host "  Kept $($keep.Count) unrelated entries."
    }
} else {
    Write-Host '  None pending.'
}

Write-Host '[6/7] Enabling and starting DLPAgent.'
& sc.exe config DLPAgent start= auto | Out-Null
& sc.exe start DLPAgent | Out-Null
Start-Sleep -Seconds 5
$service = Get-CimInstance Win32_Service -Filter "Name='DLPAgent'"
Write-Host "  DLPAgent is now $($service.State)/$($service.StartMode)"
if ($service.State -ne 'Running') { throw 'DLPAgent did not start; check the agent log before testing.' }

Write-Host '[7/7] Capture status:'
& (Join-Path $installDir 'dlp-agent.exe') capture-status --json
Write-Host ''
Write-Host "Backup: $backup"
Write-Host 'Installed. The driver was not changed.'
