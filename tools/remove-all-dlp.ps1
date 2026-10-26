[CmdletBinding()]
param(
    # Without -Apply this only REPORTS what it would remove. Nothing is changed.
    [switch]$Apply,
    # Also remove earlier test records: the dlp-test-* scripts and dlp-*.json
    # results in C:\Users\Public, and the diagnostic folders under ProgramData.
    # They are evidence of earlier work, not part of an install, so they are kept
    # unless you ask.
    [switch]$IncludeTestRecords
)
$ErrorActionPreference = 'Continue'

# Removes every DLP agent and driver artifact from a TEST VM so a clean install
# can follow. Run ELEVATED, in 64-bit Windows PowerShell, ON THE VM.
#
# It is safe to run more than once, and it has to be: the capture DLL is mapped
# into dozens of running processes and the driver may stay loaded, so some files
# cannot be deleted until after a reboot. Run it, reboot, run it again; the
# second run finishes the job and prints CLEAN.
#
# Removed:   DLPAgent + dlpflt services, the driver in every filename it was ever
#            installed under, its driver-store package, the install folder, the
#            agent state (machine identity -- a NEW enrollment token is needed),
#            old backup/staging folders, DLP scheduled tasks and the temporary
#            capture-domain test account, pending boot-time renames for DLP files.
# Kept:      the test signing certificate (Root + TrustedPublisher), test signing,
#            the Visual C++ runtime, Defender settings, C:\dlp-capture-test, and
#            anything on a user's Desktop.
# Reported only, never changed: an active App Control (WDAC) policy.

# ---- pure helpers (unit-tested without a VM) --------------------------------

# pnputil /enum-drivers prints blocks of "Label:   value" lines. Returns the
# published names (oemNN.inf) whose original INF is one of $OriginalNames.
function Get-DriverPackageNames([string[]]$EnumOutput, [string[]]$OriginalNames) {
    $published = $null
    $found = New-Object System.Collections.Generic.List[string]
    foreach ($line in $EnumOutput) {
        if ($line -match '^\s*Published Name\s*:\s*(\S+)\s*$') { $published = $Matches[1]; continue }
        if ($line -match '^\s*Original Name\s*:\s*(\S+)\s*$' -and $published) {
            if ($OriginalNames -contains $Matches[1].ToLowerInvariant()) { $found.Add($published) }
            $published = $null
        }
    }
    $found.ToArray()
}

# PendingFileRenameOperations is a flat list of (source, destination) pairs.
# Returns the pairs that do NOT touch DLP files, preserving their order.
function Get-RenamesWithoutDlp([string[]]$Pending, [string]$Pattern) {
    $keep = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $Pending.Count; $i += 2) {
        $source = $Pending[$i]
        $target = if ($i + 1 -lt $Pending.Count) { $Pending[$i + 1] } else { '' }
        if ($source -notmatch $Pattern -and $target -notmatch $Pattern) {
            $keep.Add($source)
            if ($i + 1 -lt $Pending.Count) { $keep.Add($target) }
        }
    }
    $keep.ToArray()
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced by the tests

# ---- the real run -----------------------------------------------------------

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an elevated 64-bit Windows PowerShell.' }
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }

$script:Locked = New-Object System.Collections.Generic.List[string]
$script:Reboot = $false
$dlpPattern = 'DLP Agent|dlpflt|DLPAgent|DLP-Capture|capture-domain'
function Say($m)  { Write-Host $m }
function Act($m)  { Write-Host ("  {0} {1}" -f $(if ($Apply) { 'removing' } else { 'would remove' }), $m) -ForegroundColor Yellow }
function Note($m) { Write-Host "  $m" -ForegroundColor DarkGray }

function Remove-Tree([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Act $Path
    if (-not $Apply) { return }
    Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Path) { $script:Locked.Add($Path); $script:Reboot = $true; Note "still present (in use) -> removed after a reboot: $Path" }
}

Say ''
Say $(if ($Apply) { '=== REMOVING all DLP artifacts ===' } else { '=== PREVIEW: nothing will be changed (re-run with -Apply to remove) ===' })

# 1. Services. The agent first, so it cannot re-arm or re-publish anything.
Say '[1] Services'
$serviceRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
$dlpServices = @(Get-ChildItem $serviceRoot -ErrorAction SilentlyContinue | Where-Object {
    $image = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ImagePath
    $_.PSChildName -in 'DLPAgent', 'dlpflt' -or ($image -and $image -match 'DLP Agent|dlpflt')
} | ForEach-Object PSChildName | Sort-Object { if ($_ -eq 'DLPAgent') { 0 } else { 1 } })
if (-not $dlpServices) { Note 'no DLP services registered' }
foreach ($name in $dlpServices) {
    Act "service $name"
    if (-not $Apply) { continue }
    if ($name -eq 'dlpflt') { & fltmc.exe unload dlpflt 2>&1 | Out-Null; if ($LASTEXITCODE -ne 0) { $script:Reboot = $true; Note 'dlpflt did not unload; it leaves at the next reboot' } }
    else { & sc.exe stop $name 2>&1 | Out-Null; Start-Sleep -Seconds 3; Get-Process -Name 'dlp-agent' -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill(); $_.WaitForExit(5000) } catch {} } }
    & sc.exe delete $name 2>&1 | Out-Null
}

# 2. Scheduled tasks, local account and shell from the capture-domain experiment.
Say '[2] Capture-domain experiment leftovers'
$tasks = @(Get-ScheduledTask -TaskName 'DLP-*' -ErrorAction SilentlyContinue)
if (-not $tasks) { Note 'no DLP scheduled tasks' }
foreach ($task in $tasks) { Act "scheduled task $($task.TaskName)"; if ($Apply) { Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false -ErrorAction SilentlyContinue } }
if (Get-LocalUser -Name 'DlpCaptureTest' -ErrorAction SilentlyContinue) { Act 'local user DlpCaptureTest'; if ($Apply) { Remove-LocalUser -Name 'DlpCaptureTest' -ErrorAction SilentlyContinue } } else { Note 'no DlpCaptureTest account' }
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$shell = [string](Get-ItemProperty $winlogon -Name Shell -ErrorAction SilentlyContinue).Shell
if ($shell -and $shell -ne 'explorer.exe') {
    if ($shell -eq 'notepad.exe') { Act "Winlogon Shell 'notepad.exe' -> 'explorer.exe' (left by the experiment)"; if ($Apply) { Set-ItemProperty $winlogon -Name Shell -Value 'explorer.exe' } }
    else { Write-Host "  ATTENTION: Winlogon Shell is '$shell'. Not changed -- check it by hand." -ForegroundColor Red }
} else { Note 'Winlogon shell is normal' }
if (Test-Path 'C:\Windows\System32\CodeIntegrity\SiPolicy.p7b') {
    Write-Host '  ATTENTION: an App Control (WDAC) policy file is present. It is NOT touched by this script.' -ForegroundColor Red
    Write-Host '             If it came from the capture-domain experiment, restore it with that experiment''s own restore script before installing.' -ForegroundColor Red
} else { Note 'no App Control policy file' }

# 3. Driver-store package(s) for dlpflt.inf.
Say '[3] Driver store'
$packages = @(Get-DriverPackageNames (& pnputil.exe /enum-drivers 2>&1) @('dlpflt.inf'))
if (-not $packages) { Note 'no dlpflt package in the driver store' }
foreach ($package in $packages) {
    Act "driver package $package (dlpflt.inf)"
    if ($Apply) { & pnputil.exe /delete-driver $package /uninstall /force 2>&1 | Out-Null }
}

# 4. Driver binaries under every name they were installed as.
Say '[4] Driver binaries'
$drivers = @(Get-ChildItem "$env:SystemRoot\System32\drivers" -Filter 'dlpflt*' -ErrorAction SilentlyContinue)
if (-not $drivers) { Note 'no dlpflt* files in System32\drivers' }
foreach ($file in $drivers) { Remove-Tree $file.FullName }

# 5. Folders.
Say '[5] Folders'
foreach ($path in @('C:\Program Files\DLP Agent', 'C:\ProgramData\DLPAgent', 'C:\dlp-deploy', 'C:\dlp-driver')) { Remove-Tree $path }
# Old agent/driver backups made by earlier deploys. The diagnostic folders
# (Debug, Fix, Recovery) are records, not backups, and need -IncludeTestRecords.
$programData = @('C:\ProgramData\DLP-*Backup*', 'C:\DLP-Upgrade-*')
if ($IncludeTestRecords) { $programData += 'C:\ProgramData\DLP-*' }
foreach ($pattern in $programData) {
    foreach ($item in @(Get-Item $pattern -ErrorAction SilentlyContinue)) { Remove-Tree $item.FullName }
}
# The shared folder holds old drivers, agents, packages and install staging --
# the things a fresh install could be confused by. Scripts and result files stay.
# 'dlp-fresh' (the new package) and the helper scripts are never touched.
$publicBinaries = @('dlpflt*.sys', 'dlp-agent*.exe', 'DLP-Capture-*.zip', 'DLP-Upgrade-*.zip', 'DLP-Endpoint-*.zip', 'DLP-ML-Addon-*.zip', 'dlp-ml-addon-*.dll',
    'capture-domain-update-*', 'capture-scope-build', 'DLP_DEPLOY_*', 'DLP_UPGRADE_*',
    'DLP_VERIFY_FIXES', 'DLP_EDGE_RECOVERY_*', 'DLP_ML_INSTALL_TEST_*')
$publicRecords = @('DLP_*', 'DLP-*', 'capture-domain-*')
$publicPatterns = if ($IncludeTestRecords) { $publicBinaries + $publicRecords } else { $publicBinaries }
foreach ($pattern in $publicPatterns) {
    foreach ($item in @(Get-Item (Join-Path 'C:\Users\Public' $pattern) -ErrorAction SilentlyContinue)) {
        if ($item.Name -ne 'dlp-fresh') { Remove-Tree $item.FullName }
    }
}
if (-not $IncludeTestRecords) { Note 'kept: earlier test scripts/results in C:\Users\Public and the DLP-Capture-Debug/Fix/Recovery folders (use -IncludeTestRecords to remove them)' }
# 6. Registry odds and ends, machine overrides, boot-time renames.
Say '[6] Registry and boot-time renames'
$aumid = 'HKLM:\SOFTWARE\Classes\AppUserModelId\Resec.DLP.Agent'
if (Test-Path $aumid) { Act 'toast registration Resec.DLP.Agent'; if ($Apply) { Remove-Item $aumid -Recurse -Force -ErrorAction SilentlyContinue } }
foreach ($variable in 'DLP_AGENT_CONFIG', 'DLP_AGENT_SERVER_URL', 'DLP_AGENT_TOKEN', 'DLP_AGENT_CA_CERT', 'DLP_AGENT_STATE_DIR') {
    if ([Environment]::GetEnvironmentVariable($variable, 'Machine')) { Act "machine variable $variable (the installer refuses a fresh install while it is set)"; if ($Apply) { [Environment]::SetEnvironmentVariable($variable, $null, 'Machine') } }
}
$sessionKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$pending = @(); try { $pending = @((Get-ItemProperty $sessionKey -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations) } catch {}
$dlpPending = @($pending | Where-Object { $_ -match $dlpPattern })
if ($dlpPending.Count) {
    Act "$($dlpPending.Count) pending boot-time rename entr$(if ($dlpPending.Count -eq 1) { 'y' } else { 'ies' }) for DLP files"
    if ($Apply) {
        $keep = @(Get-RenamesWithoutDlp $pending $dlpPattern)
        if ($keep.Count) { Set-ItemProperty $sessionKey -Name PendingFileRenameOperations -Value $keep -Type MultiString }
        else { Remove-ItemProperty $sessionKey -Name PendingFileRenameOperations -ErrorAction SilentlyContinue }
    }
} else { Note 'no pending DLP renames' }

# ---- result -----------------------------------------------------------------
Say ''
Say '=== What remains ==='
$remaining = New-Object System.Collections.Generic.List[string]
foreach ($name in 'DLPAgent', 'dlpflt') { if (Get-Service $name -ErrorAction SilentlyContinue) { $remaining.Add("service $name") } }
foreach ($path in @('C:\Program Files\DLP Agent', 'C:\ProgramData\DLPAgent')) { if (Test-Path $path) { $remaining.Add($path) } }
foreach ($file in @(Get-ChildItem "$env:SystemRoot\System32\drivers" -Filter 'dlpflt*' -ErrorAction SilentlyContinue)) { $remaining.Add($file.FullName) }
if ((& fltmc.exe filters 2>&1) -match '^\s*dlpflt\s') { $remaining.Add('dlpflt is still LOADED in the kernel') }
if (-not $remaining.Count) { Write-Host 'CLEAN: nothing DLP remains.' -ForegroundColor Green }
else { $remaining | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow } }
Say ''
if (-not $Apply) { Say 'This was a preview. To remove:  powershell -ExecutionPolicy Bypass -File C:\Users\Public\remove-all-dlp.ps1 -Apply' }
elseif ($remaining.Count) { Write-Host 'REBOOT, then run this same command again. The second run removes what was in use.' -ForegroundColor Cyan }
else { Write-Host 'Done. You can install the fresh package now.' -ForegroundColor Green }
