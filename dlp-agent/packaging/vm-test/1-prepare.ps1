# Step 1: check the package you extracted, and make this VM trust the test driver.
# Extract DLP-Fresh-20261022.zip so that C:\DLP-Install\install-endpoint.ps1 and C:\DLP-Install\out exist.
. "$PSScriptRoot\common.ps1"
Require-Admin
foreach ($f in 'install-endpoint.ps1', 'verify-package.ps1', 'out\dlp-agent.exe', 'out\dlpflt.sys', 'out\dlpflt.inf', 'out\dlpflt-test.cer', 'out\manifest.json') {
    if (-not (Test-Path (Join-Path $Root $f))) { throw "Missing $Root\$f. Extract the zip into $Root so that install-endpoint.ps1 sits directly in it." }
}
Info 'Files present. Payload hashing is skipped here (slow under Defender); install-endpoint.ps1 runs verify-package.ps1 itself at step 4.'
$cer = "$Root\out\dlpflt-test.cer"
Import-Certificate $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
Ok 'Test certificate trusted (Root + TrustedPublisher).'
$ts = (bcdedit /enum '{current}') -match 'testsigning\s+Yes'
if ($ts) { Ok 'Test signing is on.' } else { Bad 'Test signing is OFF. Run: bcdedit /set testsigning on   then reboot, and re-run this script.' }
$sig = Get-AuthenticodeSignature "$Root\out\dlpflt.sys"
Info "Driver signature status: $($sig.Status) (a test-root signer is fine once the cert is trusted)"
Copy-Item "$PSScriptRoot\uninstall-endpoint.ps1" "$Root\uninstall-endpoint.ps1" -Force
Ok 'Step 1 done. Next: 2-uninstall-old.ps1'
