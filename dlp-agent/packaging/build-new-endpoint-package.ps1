<# Assemble a fresh Windows x64 TEST package after tests and paired builds pass.
   Uses an existing CurrentUser code-signing key. Ships only its public cert.
   Does not install services, enroll, change policy, or change boot settings.
   The production build requires a new Microsoft signature and assigned altitude. #>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OutputDir,
    [string]$Release = '2026-10-08-test-x64',
    [Parameter(Mandatory=$true)][string]$VCRedistPath,
    [string]$TestCertificateThumbprint = 'DB5E34366A13A53E541D04D475A093B159ED4EDE',
    [switch]$IncludeCapture,
    # Folder holding the Microsoft-signed dlpflt.sys/.inf/.cat returned by Partner
    # Center. Shipped byte-for-byte: no test certificate, no re-signing, no new catalog.
    [string]$SignedDriverDir
)
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
if (Test-Path -LiteralPath $OutputDir) { throw 'Use a new, empty output directory to avoid stale deployment files.' }
$agent = Join-Path $repo 'dlp-agent\target\release\dlp-agent.exe'
$driver = Join-Path $repo 'dlp-minifilter\build\out\dlpflt.sys'
$ca = Join-Path $repo 'dlp-management-server\ca\ca-cert.pem'
if (-not $SignedDriverDir) {
    $certificate = Get-Item -LiteralPath ("Cert:\CurrentUser\My\" + $TestCertificateThumbprint)
    if (-not $certificate.HasPrivateKey -or $certificate.NotAfter -le (Get-Date)) { throw 'Test signing certificate is unavailable or expired.' }
}
$signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
foreach ($path in @($agent,$driver,$ca,$signtool,$VCRedistPath)) { if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required build input missing: $path" } }
$redistSignature = Get-AuthenticodeSignature -LiteralPath $VCRedistPath
if ($redistSignature.Status -ne 'Valid' -or $redistSignature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'VC Redistributable is not signed by Microsoft.' }
# Verify the eight pinned ML/runtime artifacts before staging them.
$mlRoot = Join-Path $PSScriptRoot 'ml-addon-20261005'
$mlManifest = Get-Content -LiteralPath (Join-Path $mlRoot 'manifest.json') -Raw | ConvertFrom-Json
$mlFiles = @($mlManifest.contents | Where-Object { $_.name.StartsWith('payload/') })
if ($mlFiles.Count -ne 8 -or $mlManifest.modelVersion -ne 'V6.2.01') { throw 'The pinned ML release is incomplete.' }
foreach ($entry in $mlFiles) {
    $source = Join-Path $mlRoot $entry.name
    if ((Get-Item -LiteralPath $source).Length -ne $entry.length -or
        (Get-FileHash -LiteralPath $source).Hash -ne $entry.sha256) { throw "ML release hash mismatch: $($entry.name)" }
}
$out = Join-Path $OutputDir 'out'
if ($IncludeCapture) {
    $capturePins = Get-Content -LiteralPath (Join-Path $repo 'dlp-agent\src\capture\native-pins.json') -Raw | ConvertFrom-Json
    $captureFiles = @($capturePins.PSObject.Properties)
    $requiredCaptureFiles = @('x64/dlp-capture.dll','x64/dlp-capture-inject.exe','x64/dlp-capture-host.exe','x64/capture-launch.exe','x86/dlp-capture.dll','x86/dlp-capture-inject.exe','x86/capture-launch.exe')
    if ($captureFiles.Count -ne $requiredCaptureFiles.Count -or @(Compare-Object $requiredCaptureFiles @($captureFiles.Name) -CaseSensitive).Count) { throw 'Build and pin both capture architectures, including controlled launchers, before building the agent.' }
    $agentBytes = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($agent))
    foreach ($entry in $captureFiles) {
        $nativeFile = Join-Path $repo ('dlp-agent\native\out\' + $entry.Name.Replace('/','\'))
        if ((Get-FileHash -LiteralPath $nativeFile).Hash -ne $entry.Value -or -not $agentBytes.Contains($entry.Value)) {
            throw "Capture native input or compiled agent pin mismatch: $($entry.Name). Pin native files, then rebuild the agent."
        }
    }
}
New-Item -ItemType Directory -Path $out -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $out 'prerequisites') | Out-Null
Copy-Item -LiteralPath $VCRedistPath -Destination (Join-Path $out 'prerequisites\vc_redist.x64.exe')
Copy-Item -LiteralPath $agent -Destination (Join-Path $out 'dlp-agent.exe')
if (-not $SignedDriverDir) { Copy-Item -LiteralPath $driver -Destination (Join-Path $out 'dlpflt.sys') }
Copy-Item -LiteralPath $ca -Destination (Join-Path $out 'ca-cert.pem')
if ($IncludeCapture) {
    foreach ($entry in $captureFiles) {
        $target = Join-Path $out ('capture\' + $entry.Name.Replace('/','\'))
        New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $repo ('dlp-agent\native\out\' + $entry.Name.Replace('/','\'))) -Destination $target
    }
    Copy-Item -LiteralPath (Join-Path $repo 'dlp-agent\native\vendor\detours\LICENSE.md') -Destination (Join-Path $out 'capture\DETOURS-LICENSE.txt')
}
if ($SignedDriverDir) {
    # Production path: the returned package is the unit Microsoft signed. Prove
    # that, then copy it unchanged.
    $SignedDriverDir = [IO.Path]::GetFullPath($SignedDriverDir)
    foreach ($name in 'dlpflt.sys','dlpflt.inf','dlpflt.cat') {
        if (-not (Test-Path -LiteralPath (Join-Path $SignedDriverDir $name) -PathType Leaf)) { throw "Signed driver folder is missing $name." }
    }
    $sysSigned = Join-Path $SignedDriverDir 'dlpflt.sys'
    $catSigned = Join-Path $SignedDriverDir 'dlpflt.cat'
    $infSigned = Join-Path $SignedDriverDir 'dlpflt.inf'
    if ((Get-AuthenticodeSignature -LiteralPath $catSigned).SignerCertificate.Subject -notmatch 'CN=Microsoft Windows Hardware Compatibility Publisher') { throw 'dlpflt.cat is not signed by Microsoft Windows Hardware Compatibility Publisher.' }
    foreach ($shipped in $sysSigned, $infSigned) {
        & $signtool verify /kp /c $catSigned $shipped | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "The Microsoft catalog does not validate $(Split-Path $shipped -Leaf) under the kernel policy." }
    }
    $sysSignature = Get-AuthenticodeSignature -LiteralPath $sysSigned
    if ($sysSignature.Status -ne 'Valid') { throw "Signed dlpflt.sys is $($sysSignature.Status)." }
    # The INF must be the same driver the compiled agent was built against.
    if ((Get-Item -LiteralPath $sysSigned).VersionInfo.FileVersion -ne ([regex]::Match((Get-Content -LiteralPath $infSigned -Raw), '(?m)^DriverVer\s*=\s*[^,]+,\s*([\d.]+)').Groups[1].Value)) { throw 'Signed dlpflt.sys version does not match its INF DriverVer.' }
    foreach ($name in 'dlpflt.sys','dlpflt.inf','dlpflt.cat') { Copy-Item -LiteralPath (Join-Path $SignedDriverDir $name) -Destination (Join-Path $out $name) }
    Write-Output 'Microsoft-signed driver package verified and copied unchanged.'
} else {
# Windows will not import a driver package through its INF without a signed
# CATALOG, even in test-signing mode (setupapi: 0xE000022F, "does not contain a
# catalog file"); a signature embedded in the .sys alone only lets an
# already-registered service load. So the INF keeps its CatalogFile directive and
# a catalog is generated for exactly these bytes below. Never reuse an old one.
$inf = Get-Content -LiteralPath (Join-Path $repo 'dlp-minifilter\dlpflt.inf') -Raw
if ($inf -notmatch '(?m)^CatalogFile\s*=\s*dlpflt\.cat') { throw 'dlpflt.inf must name its catalog (CatalogFile = dlpflt.cat).' }
[IO.File]::WriteAllText((Join-Path $out 'dlpflt.inf'), $inf, [Text.Encoding]::ASCII)
& $signtool sign /fd SHA256 /s My /sha1 $TestCertificateThumbprint (Join-Path $out 'dlpflt.sys')
if ($LASTEXITCODE -ne 0) { throw 'Driver test signing failed.' }
$signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $out 'dlpflt.sys')
if ($signature.SignerCertificate.Thumbprint -ne $TestCertificateThumbprint) { throw 'Unexpected driver signer.' }
# A test certificate need not be trusted on the BUILD host. Accept only the
# explicit untrusted-root result, never a hash/signature mismatch or unsigned
# binary. The target installer requires Valid after its public cert is trusted.
$untrustedRoot = $signature.Status -eq 'UnknownError' -and
    $signature.StatusMessage -eq 'A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider'
if ($signature.Status -ne 'Valid' -and -not $untrustedRoot) { throw "Driver signature check failed: $($signature.Status): $($signature.StatusMessage)" }
Write-Output "Embedded driver signature checked: $($signature.Status); signer $TestCertificateThumbprint. Target certificate trust is required."
# Catalog for THIS driver and THIS inf. Inf2Cat hashes the code, not the
# signature block, so it is independent of the signature applied above.
$inf2cat = Join-Path (Split-Path (Split-Path $signtool -Parent) -Parent) 'x86\Inf2Cat.exe'
if (-not (Test-Path -LiteralPath $inf2cat)) { throw "Inf2Cat.exe not found beside signtool: $inf2cat" }
$catStage = Join-Path ([IO.Path]::GetTempPath()) ('dlp-cat-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $catStage | Out-Null
try {
    Copy-Item -LiteralPath (Join-Path $out 'dlpflt.sys') -Destination $catStage
    Copy-Item -LiteralPath (Join-Path $out 'dlpflt.inf') -Destination $catStage
    & $inf2cat "/driver:$catStage" /os:10_X64 | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $catStage 'dlpflt.cat'))) { throw 'Inf2Cat did not produce dlpflt.cat.' }
    & $signtool sign /fd SHA256 /s My /sha1 $TestCertificateThumbprint (Join-Path $catStage 'dlpflt.cat')
    if ($LASTEXITCODE -ne 0) { throw 'Catalog signing failed.' }
    # The catalog must vouch for the exact INF and SYS that ship, or the install
    # fails on the target with 0xE000022F / 0xE0000242.
    foreach ($shipped in 'dlpflt.sys', 'dlpflt.inf') {
        & $signtool verify /pa /c (Join-Path $catStage 'dlpflt.cat') (Join-Path $out $shipped) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "The catalog does not validate $shipped." }
    }
    Copy-Item -LiteralPath (Join-Path $catStage 'dlpflt.cat') -Destination (Join-Path $out 'dlpflt.cat')
} finally { Remove-Item -LiteralPath $catStage -Recurse -Force -ErrorAction SilentlyContinue }
Write-Output 'Signed driver catalog generated and validated against the shipped INF and SYS.'
[void](Export-Certificate -Cert $certificate -FilePath (Join-Path $out 'dlpflt-test.cer'))
}
foreach ($entry in $mlFiles) {
    $target = Join-Path $out $entry.name.Substring('payload/'.Length)
    New-Item -ItemType Directory -Path (Split-Path $target -Parent) -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $mlRoot $entry.name) -Destination $target
}
$template = @'
server_url = "__SERVER__"
enrollment_token = "__TOKEN__"
ca_cert_path = "__CA__"
state_dir = "__STATE__"
checkin_interval_seconds = 300

[capture]
mode = "off"
protected_paths = []
'@
[IO.File]::WriteAllText((Join-Path $out 'agent.toml'), $template, (New-Object Text.UTF8Encoding($false)))
foreach ($script in @('install-dlp.ps1','install-endpoint.ps1','verify-package.ps1')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $script) -Destination (Join-Path $OutputDir $script)
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'uninstall-endpoint.ps1') -Destination (Join-Path $OutputDir 'uninstall.ps1')
if ($IncludeCapture) {
    Copy-Item -LiteralPath (Join-Path $repo 'CAPTURE_SIDE_IMPLEMENTATION.txt') -Destination $OutputDir
}
$manifest = [ordered]@{
    release=$Release; architecture='Windows x64'; readiness='test-only; target runtime acceptance required'
    driverSigning=$(if ($SignedDriverDir) {'Microsoft attestation-signed catalog and SYS (EV secondary signature); no test certificate'} else {'self-signed test certificate; embedded SYS signature; no catalog'})
    driverCertificateThumbprint=$(if ($SignedDriverDir) {'microsoft-attestation'} else {$TestCertificateThumbprint}); modelVersion='V6.2.01'
    scanProtocol=4; remoteProtocol=3; contents=@()
}
if ($IncludeCapture) {
    $manifest.captureObserverProtocol=4
    $manifest.captureSharedPolicyProtocol=2
    $manifest.captureProcessRosterProtocol=2
    $manifest.captureReadiness='experimental; a sensitive reader is held (windows excluded from capture for the life of its process) before bytes are released; native binaries test-signed'
    $manifest.captureDefault='off'
}
foreach ($file in @(Get-ChildItem -LiteralPath $out -Recurse -File | Sort-Object FullName)) {
    $manifest.contents += [ordered]@{name=$file.FullName.Substring($out.Length+1).Replace('\','/');length=$file.Length;sha256=(Get-FileHash -LiteralPath $file.FullName).Hash}
}
[IO.File]::WriteAllText((Join-Path $out 'manifest.json'), ($manifest | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
& (Join-Path $OutputDir 'verify-package.ps1') -PackageDir $out
Write-Output "$(if ($SignedDriverDir) {'PRODUCTION-signed-driver'} else {'TEST'}) package assembled: $OutputDir"
