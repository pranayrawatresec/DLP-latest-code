<#
.SYNOPSIS
    One command to prepare a NEW Windows x64 PC and install + enroll the DLP agent
    from this TEST package (test-signed kernel driver).

.DESCRIPTION
    Run ELEVATED in 64-bit Windows PowerShell, from the folder you extracted:

        powershell -ExecutionPolicy Bypass -File .\install-dlp.ps1 -Server https://<server>:8443

    You are then asked for the one-time enrollment token at a HIDDEN prompt, so it
    never appears in the command line, the shell history or this window.

    What it does, in order (each step is skipped when already done):
      1. Trusts the package's test certificate (LocalMachine Root + TrustedPublisher).
      2. Checks test signing. A test-signed driver only loads with it on. If it is
         off the script turns it on and STOPS: reboot, then run the same command
         again. (Secure Boot must be off, or Windows will not allow test signing.)
      3. Installs the Microsoft Visual C++ x64 runtime from this package if missing
         (the ML model needs it).
      4. Runs install-endpoint.ps1: installs the minifilter driver, copies the
         agent, enrolls with the token, starts the DLPAgent service.
    The kernel read-deny / capture / clipboard settings arrive from the console
    policy on first check-in; nothing is set by hand.

.PARAMETER Server
    Management server URL, e.g. https://dlp.corp.local:8443. Its host name must
    resolve from this PC and be in the server certificate.

.PARAMETER Token
    Optional. One-time dlpenr_ token. Leave it out to be asked at a hidden prompt
    (recommended).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [string]$Token = ''
)
$ErrorActionPreference = 'Stop'
function Info($m) { Write-Host $m -ForegroundColor Cyan }
function Ok($m)   { Write-Host $m -ForegroundColor Green }
function Warn($m) { Write-Host $m -ForegroundColor Yellow }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
    throw 'Run this script elevated (Run as administrator).'
}
if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Use 64-bit Windows PowerShell on a Windows x64 PC.'
}
$serverUri = $null
if (-not [Uri]::TryCreate($Server, [UriKind]::Absolute, [ref]$serverUri) -or $serverUri.Scheme -ne 'https') {
    throw 'Server must be an absolute https:// URL, for example https://dlp.corp.local:8443'
}
$out = Join-Path $PSScriptRoot 'out'
foreach ($f in 'install-endpoint.ps1', 'verify-package.ps1', 'out\dlp-agent.exe', 'out\dlpflt.sys', 'out\dlpflt.inf', 'out\dlpflt.cat', 'out\manifest.json') {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $f))) { throw "Package incomplete: missing $f. Extract the whole zip and run this script from its folder." }
}

Info '=== DLP endpoint: prepare + install ==='

# A package whose driver is Microsoft-signed carries no test certificate and
# needs neither of the next two steps (no trust change, no boot-setting change).
$cer = Join-Path $out 'dlpflt-test.cer'
if (Test-Path -LiteralPath $cer) {
# 1. Trust the test certificate that signed the driver.
$thumb = (New-Object Security.Cryptography.X509Certificates.X509Certificate2($cer)).Thumbprint
foreach ($store in 'Root', 'TrustedPublisher') {
    if (-not (Test-Path "Cert:\LocalMachine\$store\$thumb")) { Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null }
}
Ok "Test certificate trusted ($thumb)."

# 2. Test signing.
$testSigning = [bool]((& bcdedit.exe /enum '{current}') -match 'testsigning\s+Yes')
if (-not $testSigning) {
    $secureBoot = $false
    try { $secureBoot = [bool](Confirm-SecureBootUEFI) } catch { $secureBoot = $false }
    if ($secureBoot) {
        throw 'Secure Boot is ON, so Windows will not allow test signing. Turn Secure Boot off in the firmware settings (or use a VM/PC without it), then run this again.'
    }
    & bcdedit.exe /set testsigning on | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not enable test signing (bcdedit failed).' }
    Warn 'Test signing is now ON, but it only takes effect after a restart.'
    Warn 'Restart this PC, then run the SAME command again to finish the install.'
    exit 3010
}
Ok 'Test signing is on.'
} else { Ok 'Driver is Microsoft-signed: no test certificate or test signing needed.' }

# 3. Visual C++ runtime (needed by the ML model).
$needRuntime = $false
foreach ($dll in 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll', 'MSVCP140.dll', 'MSVCP140_1.dll') {
    if (-not (Test-Path -LiteralPath (Join-Path $env:SystemRoot ('System32\' + $dll)))) { $needRuntime = $true }
}
if ($needRuntime) {
    $redist = Join-Path $out 'prerequisites\vc_redist.x64.exe'
    if (-not (Test-Path -LiteralPath $redist)) { throw 'The Visual C++ runtime is missing and the package has no installer for it.' }
    $sig = Get-AuthenticodeSignature -LiteralPath $redist
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'The packaged Visual C++ installer is not validly signed by Microsoft.' }
    Info 'Installing the Visual C++ runtime ...'
    $p = Start-Process -FilePath $redist -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
    if ($p.ExitCode -notin 0, 1638, 3010) { throw "Visual C++ runtime install failed (exit $($p.ExitCode))." }
    Ok 'Visual C++ runtime installed.'
} else { Ok 'Visual C++ runtime present.' }

# 4. Token at a hidden prompt, then the real installer.
if ([string]::IsNullOrEmpty($Token)) {
    $secure = Read-Host -AsSecureString 'Paste the one-time enrollment token (input hidden)'
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
$Token = $Token.Trim()
if ($Token -notmatch '^dlpenr_[A-Za-z0-9_-]+$') { throw 'That is not a dlpenr_ enrollment token.' }
& (Join-Path $PSScriptRoot 'install-endpoint.ps1') -Token $Token -Server $Server
$Token = $null

Ok ''
Ok 'Installed and enrolled. Check:  sc query DLPAgent   |   fltmc filters   |   & "C:\Program Files\DLP Agent\dlp-agent.exe" status'
Info 'Policy (read-deny, clipboard, capture) is delivered from the console within a few minutes of the first check-in.'
Info 'To remove everything later:  .\uninstall.ps1'
