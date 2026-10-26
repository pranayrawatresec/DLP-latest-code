# Step 4: install and enroll. Needs a NEW one-time enrollment token from the console.
# The token is typed at the prompt only; it is never written to a file or echoed.
. "$PSScriptRoot\common.ps1"
Require-Admin
$server = Read-Host 'Server URL (e.g. https://my-host:8443; hostname must match the server certificate)'
$secure = Read-Host 'Enrollment token (dlpenr_...)' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $tok = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    & powershell -NoProfile -ExecutionPolicy Bypass -File "$Root\install-endpoint.ps1" -Server $server -Token $tok
    $code = $LASTEXITCODE
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr); $tok = $null
}
if ($code -ne 0) { Bad "Installer exit code $code. If it asked for a restart, reboot and run this again with a FRESH token." }
else { Ok 'Installed. Next: 5-verify.ps1' }
