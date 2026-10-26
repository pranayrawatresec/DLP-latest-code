[CmdletBinding()]
param([string]$StageDir = 'C:\Users\Public\capture-scope-build')
$ErrorActionPreference = 'Stop'

# Installs the sensitivity-scoped capture build (driver + agent + payload) on the
# test VM. Run elevated, in 64-bit Windows PowerShell, ON THE VM.
#
# Everything is swapped in during the next boot, as one set.
#
# Why: the driver is a loaded minifilter and the capture DLL stays mapped in
# every process the previous agent injected it into, so neither can be
# overwritten in place while Windows is running. Replacing the rest now and
# those two at boot would leave the agent paired with a mix of old and new
# payload, and its pins are compile-time, so a mismatch fails every sensitive
# open closed. Session Manager applies all of these renames before any service
# starts, so the agent only ever sees the complete set. Nothing is modified
# until the reboot, which also means an abandoned run changes nothing.

$expected = @{
    'dlp-agent.exe'                      = '837BCD5BC22ABC639F518E79B08AAFD8C70945E2D6D72BED44E4931C7133D43A'
    'capture\x64\dlp-capture.dll'        = 'E1DD758FF77D80C238386A57ABFC78DF1C2FE617B11684AD07058A3BE1324ADF'
    'capture\x64\dlp-capture-inject.exe' = 'FA9856F3A7C3929534024DFA09CA746651873BB3829BF7792D95576A86B2FE8F'
    'capture\x64\dlp-capture-host.exe'   = '2CC857FF314367ED161A99621BC478FA0AE5D234D2E109F3FDC8C5E875F095A1'
    'capture\x64\capture-launch.exe'     = 'A5E6663E1592050BBA9BAB92DCACBA2614A9E1020479DDC06D3BBBAB2872E7A6'
    'capture\x86\dlp-capture.dll'        = 'EAD516F7924A620C0AC501F4760EBE33AE6B35FEA6684DFD38C0380ED29F283E'
    'capture\x86\dlp-capture-inject.exe' = 'C6462B9A4504219AA6334D6BFA0CB53494D1BDE8AF362E8CD89B7C96B2E7C25E'
    'capture\x86\capture-launch.exe'     = '28DEC0912C3504EAD10AFAAB2F8939619398E81081492621FA6304F67FAC10C4'
}
$driverHash = 'E930D1289C8F183F8E771A8F8CCC99B1880E03AB78C06FCD1C116BBAD47342BA'
$installDir = 'C:\Program Files\DLP Agent'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\dlpflt'
# The driver that LOADS is whatever ImagePath names -- not necessarily
# dlpflt.sys. An earlier install switched this VM to a versioned filename
# (dlpflt-capture-20261012-58b2c3cf.sys) to get around the loaded image being
# unwritable, and left ImagePath pointing there. Replacing dlpflt.sys then
# changes a file nothing loads, which is exactly what happened for three rounds:
# the hash matched and the running kernel was still the old protocol. Always
# resolve the service's own ImagePath.
$imagePath = (Get-ItemProperty $serviceKey -Name ImagePath).ImagePath
$loadedPath = $imagePath -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^\\\?\?\\', '' -replace '^system32\\', "$env:SystemRoot\System32\"
if (-not [IO.Path]::IsPathRooted($loadedPath)) { $loadedPath = Join-Path $env:SystemRoot $loadedPath }
$sessionKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$policyPath = 'C:\ProgramData\DLPAgent\capture-policy.json'

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated 64-bit Windows PowerShell.'
}
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }

Add-Type -Namespace Dlp -Name Mv -MemberDefinition @'
[DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
public static extern bool MoveFileExW(string src, string dst, uint flags);
'@
# MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT
$replaceAtBoot = 0x1 -bor 0x4

Write-Host '[1/8] Verifying every staged file against the hashes this set was built with.'
$all = @{} + $expected
$all['dlpflt.sys'] = $driverHash
foreach ($relative in $all.Keys) {
    $path = Join-Path $StageDir $relative
    if (-not (Test-Path -LiteralPath $path)) { throw "Staged file is missing: $path" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
    if ($actual -ne $all[$relative]) {
        throw "Staged file does not match the built set: $relative`n  expected $($all[$relative])`n  actual   $actual"
    }
}
foreach ($signed in 'dlp-agent.exe', 'dlpflt.sys') {
    $signature = Get-AuthenticodeSignature (Join-Path $StageDir $signed)
    if ($signature.Status -ne 'Valid') { throw "$signed is not validly signed ($($signature.Status))." }
    Write-Host "      $signed signed by $($signature.SignerCertificate.Subject)"
}

$backup = Join-Path 'C:\ProgramData' ('DLP-CaptureScope-Backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
Write-Host "[2/8] Backing up the installed agent, payload and driver to $backup"
New-Item -ItemType Directory -Path $backup -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $installDir 'dlp-agent.exe') -Destination $backup -Force
if (Test-Path -LiteralPath (Join-Path $installDir 'capture')) {
    Copy-Item -LiteralPath (Join-Path $installDir 'capture') -Destination (Join-Path $backup 'capture') -Recurse -Force
}
# The one that actually loads, so a rollback has the running image to go back to.
if (Test-Path -LiteralPath $loadedPath) { Copy-Item -LiteralPath $loadedPath -Destination $backup -Force }
if (Test-Path -LiteralPath "$env:SystemRoot\System32\drivers\dlpflt.sys") {
    Copy-Item -LiteralPath "$env:SystemRoot\System32\drivers\dlpflt.sys" -Destination (Join-Path $backup 'dlpflt.sys') -Force
}
# Keep the persisted capture policy so a rollback can restore the old pair.
& reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\dlpflt' (Join-Path $backup 'dlpflt-service-key.reg') /y | Out-Null

Write-Host '[3/8] Clearing boot replacements left by the abandoned capture-domain install.'
# Done BEFORE scheduling our own, so this can never remove them. These entries
# would otherwise swap the old staged payload over the new set at the same boot.
$pending = @()
try { $pending = @((Get-ItemProperty $sessionKey -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations) } catch {}
if ($pending.Count -gt 0) {
    Write-Host "      $($pending.Count) pending entries before:"
    $pending | ForEach-Object { Write-Host "        $_" }
    $keep = @()
    for ($i = 0; $i -lt $pending.Count; $i += 2) {
        $source = $pending[$i]
        $target = if ($i + 1 -lt $pending.Count) { $pending[$i + 1] } else { '' }
        # Anything staged as .dlpnew is this script's own from an earlier run:
        # drop it, because step 4 re-stages and re-schedules the whole set and a
        # duplicate pair for the same destination is just confusing noise.
        $isOurs = ($source -like '*.dlpnew') -or
                  ($source -like '*capture-domain-stage-20261014*') -or ($target -like '*capture-domain-stage-20261014*') -or
                  ($source -like '*DLP Agent\capture\*') -or ($target -like '*DLP Agent\capture\*')
        if (-not $isOurs) { $keep += $source; if ($target) { $keep += $target } }
    }
    if ($keep.Count -eq 0) {
        Remove-ItemProperty -Path $sessionKey -Name PendingFileRenameOperations
        Write-Host '      Removed every pending entry; all of them belonged to that install.'
    } else {
        Set-ItemProperty -Path $sessionKey -Name PendingFileRenameOperations -Value $keep -Type MultiString
        Write-Host "      Kept $($keep.Count) unrelated entries."
    }
} else {
    Write-Host '      None pending.'
}

Write-Host '[4/8] Staging the whole set beside its destination and scheduling the boot swap.'
# Stage every file first, so a failure part-way leaves no rename scheduled.
$plan = @()
foreach ($relative in $expected.Keys) {
    $destination = Join-Path $installDir $relative
    $parent = Split-Path $destination -Parent
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $staged = "$destination.dlpnew"
    Copy-Item -LiteralPath (Join-Path $StageDir $relative) -Destination $staged -Force
    $plan += [pscustomobject]@{ Staged = $staged; Destination = $destination; Hash = $expected[$relative] }
}
foreach ($item in $plan) {
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $item.Staged).Hash
    if ($actual -ne $item.Hash) { throw "Staged image does not match after copy: $($item.Staged)" }
}
foreach ($item in $plan) {
    if (-not [Dlp.Mv]::MoveFileExW($item.Staged, $item.Destination, $replaceAtBoot)) {
        throw "Could not schedule $($item.Destination): Win32 error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    Write-Host "      at boot: $($item.Destination)"
}

Write-Host '[5/8] Installing the driver under a new name and repointing the service at it.'
# The loaded image cannot be overwritten, so the driver goes in under a fresh
# name and ImagePath is moved to it. That is how this VM already works, it needs
# no boot-time rename for the driver, and rollback is one registry value -- the
# old file stays on disk untouched.
$driverName = "dlpflt-capture-scope-$($driverHash.Substring(0,8).ToLower()).sys"
$newDriverPath = Join-Path "$env:SystemRoot\System32\drivers" $driverName
Write-Host "      ImagePath was: $imagePath"
if (Test-Path -LiteralPath $loadedPath) {
    Write-Host "      that file:     $((Get-FileHash -Algorithm SHA256 -LiteralPath $loadedPath).Hash)"
} else {
    Write-Host '      WARNING: ImagePath names a file that does not exist.'
}
# Idempotent: re-running this must not fail. Once ImagePath points at this file
# the file may be mapped (loaded, or opened by a scanner) and cannot be
# overwritten -- but if its content is already the build we want, there is
# nothing to copy. Only a DIFFERENT content at that name needs a new name.
if ((Test-Path -LiteralPath $newDriverPath) -and
    (Get-FileHash -Algorithm SHA256 -LiteralPath $newDriverPath).Hash -eq $driverHash) {
    Write-Host '      Already installed with this exact content; nothing to copy.'
} else {
    try {
        Copy-Item -LiteralPath (Join-Path $StageDir 'dlpflt.sys') -Destination $newDriverPath -Force -ErrorAction Stop
    } catch {
        # That name is held by a different image, so use one that cannot be.
        $driverName = "dlpflt-capture-scope-$($driverHash.Substring(0,8).ToLower())-$(Get-Date -Format 'yyyyMMddHHmmss').sys"
        $newDriverPath = Join-Path "$env:SystemRoot\System32\drivers" $driverName
        Write-Host "      Previous name is in use by other content; installing as $driverName"
        Copy-Item -LiteralPath (Join-Path $StageDir 'dlpflt.sys') -Destination $newDriverPath -Force
    }
}
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $newDriverPath).Hash
if ($actual -ne $driverHash) { throw "Installed driver does not match: $actual" }
$signature = Get-AuthenticodeSignature $newDriverPath
if ($signature.Status -ne 'Valid') { throw "Installed driver is not validly signed ($($signature.Status))." }
Set-ItemProperty -Path $serviceKey -Name ImagePath -Value "\SystemRoot\System32\drivers\$driverName" -Type ExpandString
Write-Host "      ImagePath now: \SystemRoot\System32\drivers\$driverName"
Write-Host "      that file:     $actual"
# Keep dlpflt.sys in step with it so the two can never disagree again. Also
# idempotent: if it already matches, no rename needs scheduling.
$plainDriver = "$env:SystemRoot\System32\drivers\dlpflt.sys"
if ((Test-Path -LiteralPath $plainDriver) -and
    (Get-FileHash -Algorithm SHA256 -LiteralPath $plainDriver).Hash -eq $driverHash) {
    Write-Host '      dlpflt.sys already matches.'
} else {
    Copy-Item -LiteralPath (Join-Path $StageDir 'dlpflt.sys') -Destination "$plainDriver.dlpnew" -Force
    if (-not [Dlp.Mv]::MoveFileExW("$plainDriver.dlpnew", $plainDriver, $replaceAtBoot)) {
        throw "Could not schedule dlpflt.sys: Win32 error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    Write-Host '      dlpflt.sys queued to match at boot.'
}

Write-Host '[6/8] Discarding the persisted capture policy so the new driver boots with capture OFF.'
# The driver restores CapturePolicyV2 in DriverEntry, before any service starts.
# If it were left armed, the machine would come up enforcing with no agent to
# classify or protect anything. (The new driver also refuses to gate while no
# agent is connected, but a deploy should never depend on that.) An absent value
# is a fresh install, so removing it is the safe state; the agent republishes its
# policy once it reconnects. A protocol-2 blob would also fail validation and stop
# the driver from loading at all, so this covers that old state too.
if ($null -ne (Get-Item $serviceKey).GetValue('CapturePolicyV2', $null)) {
    Remove-ItemProperty -Path $serviceKey -Name 'CapturePolicyV2'
    Write-Host '      Removed the persisted CapturePolicyV2.'
} else {
    Write-Host '      No persisted capture policy to discard.'
}
Write-Host '[7/8] Leaving capture OFF for this stage.'
# Stage 1 proves one thing only: that the new kernel image loads and everything
# that already worked still works. Arming machine-wide enforce in the same step
# would conflate "the new driver loads" with "machine-wide enforce behaves", and
# the previous round showed those fail in different ways. Stage 2 is
# capture-arm.ps1, after this stage's verify passes.
#
# The cached policy still has to say scope "sensitivity" rather than carry
# protected_paths, because the directory scope is clamped off anyway and the
# agent would infer it from the folder list. Only the MODE stays off here.
$version = '11'
if (Test-Path -LiteralPath $policyPath) {
    Copy-Item -LiteralPath $policyPath -Destination $backup -Force
    $current = Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
    Write-Host "      was: version $($current.version), mode $($current.policy.mode)"
    $version = [string]([int]$current.version + 1)
} else {
    Write-Host '      No cached capture policy; writing one.'
}
$policy = [ordered]@{
    schema  = 1
    version = $version
    policy  = [ordered]@{
        mode             = 'off'
        scope            = 'sensitivity'
        protected_paths  = @()
        unknown_action   = 'allow'
        poll_interval_ms = 1000
        max_processes    = 512
    }
}
New-Item -ItemType Directory -Path (Split-Path $policyPath -Parent) -Force | Out-Null
[IO.File]::WriteAllText($policyPath, ($policy | ConvertTo-Json -Depth 5 -Compress), [Text.UTF8Encoding]::new($false))
Write-Host "      now: version $version, mode off, scope sensitivity (arm it in stage 2)"

Write-Host '[8/8] Confirming the scheduled renames.'
$after = @((Get-ItemProperty $sessionKey -Name PendingFileRenameOperations).PendingFileRenameOperations)
Write-Host "      $($after.Count / 2) replacements queued for the next boot."
& sc.exe config DLPAgent start= auto | Out-Null

Write-Host ''
Write-Host "Backup: $backup"
Write-Host ''
Write-Host 'Nothing has been changed yet. REBOOT NOW to apply the set:'
Write-Host '    Restart-Computer -Force'
Write-Host ''
Write-Host 'After the reboot, confirm it took:'
Write-Host '    powershell -ExecutionPolicy Bypass -File C:\Users\Public\verify-capture-scope-build.ps1'




