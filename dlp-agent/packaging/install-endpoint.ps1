<#
.SYNOPSIS
    Fresh endpoint installer -- installs the DLP kernel minifilter + the agent
    as a LocalSystem service, provisions config, and enrolls. No manual steps.

.DESCRIPTION
    This is the "no hand-typed commands" installer the product ships (the payload a
    real MSI/WiX carries). Run ELEVATED on the target endpoint. This script is
    intended for a NEW endpoint. Use the reviewed upgrade workflow for an
    existing endpoint; this script refuses to overwrite an existing install.

    Steps:
      1. Install the kernel minifilter from dlpflt.inf  -> creates the 'dlpflt'
         service (FailMode default from the INF), keeps SYSTEM_START so it
         re-loads every boot, and loads it now with fltmc.
      2. Copy the agent exe to $InstallDir and the pinned CA to the state dir.
      3. Write agent.toml to the agent's default config path with the server URL,
         one-time enrollment token, CA path and state dir.
      4. Enroll: the agent generates its key locally (never leaves the machine),
         sends only a CSR, and stores the DPAPI-sealed cert.
      5. install-service (LocalSystem, depends on FltMgr) + start it. The running
         SYSTEM agent then writes the driver's read-deny knobs and attaches the
         watched fixed volume FROM CONSOLE POLICY -- no manual reg/fltmc needed.
      6. Best-effort: register the toast AppUserModelID so notifications render.

    The driver's read-deny mode / scan-scope / fail-secure posture are CENTRAL
    (console policy), delivered over mTLS on first check-in; the installer never
    sets them by hand.

.PARAMETER Token
    One-time enrollment token minted in the console (Enrollment page).

.PARAMETER Server
    Server base URL, e.g. https://dlp.corp.local:8443. Host MUST be in the server
    certificate SAN. Defaults to https://localhost:8443 for a local test.

.PARAMETER PackageDir
    Folder holding the payload: dlp-agent.exe, ca-cert.pem, agent.toml (template),
    dlpflt.sys, dlpflt.inf [, dlpflt.cat]. Defaults to this script's folder + \out.

.PARAMETER InstallDir
    Where the agent exe is installed. Default 'C:\Program Files\DLP Agent'.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File packaging\install-endpoint.ps1 `
        -Token "dlpenr_ab12..." -Server "https://dlp.corp.local:8443"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Token,
    [string]$Server        = 'https://localhost:8443',
    [string]$PackageDir    = '',
    [string]$InstallDir    = 'C:\Program Files\DLP Agent',
    [string]$StateDir      = 'C:\ProgramData\DLPAgent',
    [string]$DriverService = 'dlpflt',
    [string]$AgentService  = 'DLPAgent',
    [string]$Aumid         = 'Resec.DLP.Agent'
)

$ErrorActionPreference = 'Stop'
function Info($m)  { Write-Host $m -ForegroundColor Cyan }
function Ok($m)    { Write-Host $m -ForegroundColor Green }
function Warn($m)  { Write-Warning $m }
function Assert-NativeExit([string]$Operation) {
    if ($LASTEXITCODE -ne 0) { throw "$Operation failed (exit $LASTEXITCODE). Installation is incomplete." }
}
function Write-Utf8([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

# --- 0. Preconditions ------------------------------------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltinRole]::Administrator)) {
    throw "Run this installer elevated (Administrator)."
}
if ([string]::IsNullOrEmpty($PackageDir)) { $PackageDir = Join-Path $PSScriptRoot 'out' }
if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Use 64-bit Windows PowerShell on a Windows x64 endpoint.'
}
if ($AgentService -ne 'DLPAgent' -or $DriverService -ne 'dlpflt') {
    throw 'The compiled agent and driver require the DLPAgent and dlpflt service names.'
}
$serverUri = $null
if (-not [Uri]::TryCreate($Server, [UriKind]::Absolute, [ref]$serverUri) -or
    $serverUri.Scheme -ne 'https' -or $serverUri.UserInfo -or
    $Server.Contains('"') -or $Server.Contains('`') -or $Server.Contains("`n")) {
    throw 'Server must be an absolute HTTPS URL without credentials or configuration delimiters.'
}
if ($Token -notmatch '^dlpenr_[A-Za-z0-9_-]+$') { throw 'Use a one-time dlpenr_ enrollment token from the console.' }
foreach ($name in @('DLP_AGENT_SERVER_URL','DLP_AGENT_TOKEN','DLP_AGENT_CA_CERT','DLP_AGENT_STATE_DIR')) {
    if ([Environment]::GetEnvironmentVariable($name, 'Process') -or
        [Environment]::GetEnvironmentVariable($name, 'Machine')) {
        throw "$name overrides agent.toml. Remove the old override before installing a new endpoint."
    }
}
if ((Get-Service -Name $DriverService -ErrorAction SilentlyContinue) -or
    (Get-Service -Name $AgentService -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath (Join-Path $InstallDir 'dlp-agent.exe')) -or
    (Test-Path -LiteralPath (Join-Path $StateDir 'agent.toml')) -or
    (Test-Path -LiteralPath (Join-Path $StateDir 'identity.sealed'))) {
    throw 'An existing or partial DLP installation was found. This installer is for a NEW endpoint; use the upgrade/recovery workflow.'
}
$exeSrc = Join-Path $PackageDir 'dlp-agent.exe'
$caSrc  = Join-Path $PackageDir 'ca-cert.pem'
$sysSrc = Join-Path $PackageDir 'dlpflt.sys'
$infSrc = Join-Path $PackageDir 'dlpflt.inf'
$tmlSrc = Join-Path $PackageDir 'agent.toml'
foreach ($f in @($exeSrc, $caSrc, $tmlSrc)) {
    if (-not (Test-Path $f)) { throw "Package incomplete -- missing $f. Run build-package.ps1." }
}
$haveDriver = (Test-Path $sysSrc) -and (Test-Path $infSrc)
if (-not $haveDriver) {
    throw 'The paired driver payload is required. Missing dlpflt.sys or dlpflt.inf.'
}
if (Test-Path -LiteralPath (Join-Path $PackageDir 'model\model.onnx')) {
    foreach ($dll in @('VCRUNTIME140.dll','VCRUNTIME140_1.dll','MSVCP140.dll','MSVCP140_1.dll')) {
        if (-not (Test-Path -LiteralPath (Join-Path $env:SystemRoot ('System32\' + $dll)))) {
            throw "The ML runtime requires $dll. Install the packaged Microsoft x64 Visual C++ Redistributable first."
        }
    }
}
$driverSignature = Get-AuthenticodeSignature -LiteralPath $sysSrc
if ($driverSignature.Status -ne 'Valid') {
    throw "Driver signature is $($driverSignature.Status). For the TEST package, trust its public certificate and enable test signing before installation."
}
if (Test-Path -LiteralPath (Join-Path $PackageDir 'manifest.json')) {
    & (Join-Path $PSScriptRoot 'verify-package.ps1') -PackageDir $PackageDir
    Ok 'Package payload hashes verified.'
}

Info "=== DLP endpoint install ==="
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir   | Out-Null

# --- 1. Kernel minifilter -------------------------------------------------
if ($haveDriver) {
    $svc = Get-Service -Name $DriverService -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Info "Installing minifilter from $infSrc ..."
        # The INF's [SourceDisksFiles] expects dlpflt.sys beside the INF.
        $stagedSys = Join-Path (Split-Path $infSrc -Parent) 'dlpflt.sys'
        if ((Resolve-Path $sysSrc).Path -ne $stagedSys) { Copy-Item $sysSrc $stagedSys -Force }
        # rundll32 is a GUI-subsystem program: PowerShell neither waits for it nor
        # sets $LASTEXITCODE, and InstallHinfSection reports no failure code in any
        # case. So: run it from the INF's own folder with the relative-path form that
        # is known to work (a quoted absolute path was silently ignored -- Windows
        # logged no install attempt at all), wait for it, and judge the result by
        # what it installed. The service and driver file are verified just below.
        $infPath = (Resolve-Path $infSrc).Path
        $setupLog = Join-Path $env:SystemRoot 'INF\setupapi.dev.log'
        $logBefore = if (Test-Path -LiteralPath $setupLog) { (Get-Item -LiteralPath $setupLog).Length } else { 0 }
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\rundll32.exe') `
            -ArgumentList ('setupapi.dll,InstallHinfSection DefaultInstall 132 .\' + (Split-Path $infPath -Leaf)) `
            -WorkingDirectory (Split-Path $infPath -Parent) -Wait | Out-Null
        foreach ($attempt in 1..20) {
            if (Get-Service -Name $DriverService -ErrorAction SilentlyContinue) { break }
            Start-Sleep -Milliseconds 500
        }
        if (-not (Get-Service -Name $DriverService -ErrorAction SilentlyContinue)) {
            # Say what Windows actually reported, from the part of the setup log
            # this attempt wrote -- not a pointer to a file that may not exist.
            $detail = 'Windows logged no driver-install attempt at all, so rundll32 did not process the INF.'
            if ((Test-Path -LiteralPath $setupLog) -and (Get-Item -LiteralPath $setupLog).Length -gt $logBefore) {
                $stream = [IO.File]::Open($setupLog, 'Open', 'Read', 'ReadWrite')
                try {
                    [void]$stream.Seek($logBefore, 'Begin')
                    $written = (New-Object IO.StreamReader($stream)).ReadToEnd() -split "`r?`n"
                } finally { $stream.Dispose() }
                $errors = @($written | Where-Object { $_ -match '^\s*!!!' } | ForEach-Object { $_.Trim() } | Select-Object -First 8)
                $detail = if ($errors.Count) { "Windows reported:`n  " + ($errors -join "`n  ") } else { 'Windows logged an install attempt but no error; see C:\Windows\INF\setupapi.dev.log.' }
            }
            throw "INF installation did not register dlpflt. $detail"
        }
        $installedDriver = Join-Path $env:SystemRoot 'System32\drivers\dlpflt.sys'
        if (-not (Test-Path -LiteralPath $installedDriver) -or
            (Get-FileHash -LiteralPath $installedDriver).Hash -ne (Get-FileHash -LiteralPath $sysSrc).Hash) {
            throw 'The installed driver does not match this paired package.'
        }
    } else {
        Info "Driver service '$DriverService' already present -- leaving its install."
    }
    # Preserve SYSTEM_START from the INF so the filter loads before the agent.
    & sc.exe config $DriverService start= system | Out-Null
    Assert-NativeExit 'Driver startup configuration'
    # Load now if not already attached.
    $loaded = (& fltmc.exe filters) -match "^\s*$DriverService\s"
    if (-not $loaded) {
        Info "Loading filter ..."
        & fltmc.exe load $DriverService
        if ($LASTEXITCODE -ne 0) {
            throw "fltmc load failed ($LASTEXITCODE). Installation is incomplete; check driver signing and reboot requirements."
        } else { Ok "Filter loaded." }
    } else { Info "Filter already loaded." }
    if (-not ((& fltmc.exe filters) -match "^\s*$DriverService\s")) { throw 'The driver is not loaded.' }
}

# --- 2. Files: agent exe + pinned CA --------------------------------------
$exeDst = Join-Path $InstallDir 'dlp-agent.exe'
Copy-Item $exeSrc $exeDst -Force
if ((Get-FileHash -LiteralPath $exeDst).Hash -ne (Get-FileHash -LiteralPath $exeSrc).Hash) { throw 'Installed agent hash mismatch.' }
foreach ($folder in @('model','runtime','capture')) {
    $source = Join-Path $PackageDir $folder
    if (Test-Path -LiteralPath $source) {
        Copy-Item -LiteralPath $source -Destination $InstallDir -Recurse -Force
        if ($folder -eq 'capture') {
            foreach ($file in @(Get-ChildItem -LiteralPath $source -Recurse -File)) {
                $installed = Join-Path (Join-Path $InstallDir 'capture') $file.FullName.Substring($source.Length+1)
                if ((Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath $installed).Hash) { throw 'Installed capture payload hash mismatch.' }
            }
        }
    }
}
$caDst = Join-Path $StateDir 'ca-cert.pem'
Copy-Item $caSrc $caDst -Force
Ok "Installed agent -> $exeDst"

# --- 3. Config at the agent's DEFAULT path (so the SYSTEM service finds it) -
$configPath = Join-Path $StateDir 'agent.toml'
$configText = (Get-Content $tmlSrc -Raw).
    Replace('__SERVER__', $Server).
    Replace('__TOKEN__',  $Token).
    Replace('__CA__',     ($caDst    -replace '\\','\\')).
    Replace('__STATE__',  ($StateDir -replace '\\','\\'))
Write-Utf8 $configPath $configText
Ok "Wrote config -> $configPath"

# --- 4. Enroll (local keygen -> CSR -> DPAPI-sealed cert; idempotent) ------
Info "Enrolling (generating machine key locally; only a CSR leaves the box) ..."
$env:DLP_AGENT_CONFIG = $configPath
& $exeDst enroll
if ($LASTEXITCODE -ne 0) { throw "Enrollment failed ($LASTEXITCODE). Check the token and that $Server is reachable and its SAN matches." }
& $exeDst status
Assert-NativeExit 'Identity status'
# The enrollment token is consumed. Keep it out of the persistent configuration.
$configText = $configText -replace '(?m)^enrollment_token\s*=.*\r?\n?', ''
Write-Utf8 $configPath $configText
if (Test-Path -LiteralPath (Join-Path $PackageDir 'model\model.onnx')) {
    $modelStatus = & $exeDst ml-status --json
    Assert-NativeExit 'ML model validation'
    $model = ($modelStatus -join "`n") | ConvertFrom-Json
    if (-not $model.model.loaded -or $model.model.version -ne 'V6.2.01' -or $model.model.loadError) {
        throw 'The packaged ML model did not load. Installation is incomplete.'
    }
    Ok 'ML model V6.2.01 loaded.'
}

# --- 5. Agent as LocalSystem service --------------------------------------
$asvc = Get-Service -Name $AgentService -ErrorAction SilentlyContinue
if ($null -eq $asvc) {
    Info "Registering service '$AgentService' (LocalSystem, depends on FltMgr) ..."
    & $exeDst install-service
    if ($LASTEXITCODE -ne 0) { throw "install-service failed ($LASTEXITCODE)." }
} else {
    Info "Service '$AgentService' already registered."
}
# The service reads the default config path; make sure DLP_AGENT_CONFIG is also
# set machine-wide so a SYSTEM-launched process resolves the same file.
[Environment]::SetEnvironmentVariable('DLP_AGENT_CONFIG', $configPath, 'Machine')
& sc.exe config $AgentService start= auto | Out-Null
Assert-NativeExit 'Agent startup configuration'
& sc.exe config $AgentService depend= FltMgr/dlpflt/BFE | Out-Null
Assert-NativeExit 'Agent dependencies'
& sc.exe sidtype $AgentService unrestricted | Out-Null
Assert-NativeExit 'Agent service SID'
Info "Starting '$AgentService' ..."
& sc.exe start $AgentService | Out-Null
Assert-NativeExit 'Agent start'
$startedService = Get-Service -Name $AgentService
$startedService.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(30))
Start-Sleep -Seconds 2
$startedService.Refresh()
if ($startedService.Status -ne 'Running') { throw 'DLPAgent stopped during startup. Inspect the agent service log.' }

# --- 6. Toast AppUserModelID (best-effort; notifications only) -------------
try {
    $key = "HKLM:\SOFTWARE\Classes\AppUserModelId\$Aumid"
    New-Item -Path $key -Force | Out-Null
    New-ItemProperty -Path $key -Name 'DisplayName' -Value 'DLP Endpoint Agent' -PropertyType String -Force | Out-Null
    Ok "Registered toast AppUserModelID '$Aumid'."
} catch { Warn "Toast AUMID registration skipped: $($_.Exception.Message)" }

# --- 7. Explorer right-click: Mark as sensitive (needs the credentials of a policy author) ---
try {
    $verbKey = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Classes\*\shell\DLPMarkSensitive')
    $verbKey.SetValue('', 'Mark as sensitive (DLP)')
    $verbKey.SetValue('Icon', ('"' + $exeDst + '"'))
    $cmdKey = $verbKey.CreateSubKey('command')
    $cmdKey.SetValue('', ('"' + $exeDst + '" mark-sensitive "%1"'))
    $cmdKey.Close(); $verbKey.Close()
    Ok "Added the 'Mark as sensitive (DLP)' right-click entry."
} catch { Warn "Right-click entry skipped: $($_.Exception.Message)" }

Ok "`n=== Install complete ==="
Info "Verify:"
Info "    fltmc filters                 # expect '$DriverService'"
Info "    sc query $AgentService         # expect RUNNING"
Info "    & '$exeDst' status             # expect an enrolled certificate"
Info "The driver's read-deny mode + scan scope arrive from console policy on first check-in."
