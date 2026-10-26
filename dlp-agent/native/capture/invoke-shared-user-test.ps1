param(
    [Parameter(Mandatory)][ValidateSet('x64','x86')][string]$Architecture,
    [Parameter(Mandatory)][string]$BinaryDirectory,
    [Parameter(Mandatory)][string]$ResultDirectory,
    [Parameter(Mandatory)][int]$ExpectedSession
)
$ErrorActionPreference = 'Stop'
$captureTestResult = [ordered]@{ schema = 1; fixture_only = $true; architecture = $Architecture; session = [Diagnostics.Process]::GetCurrentProcess().SessionId; success = $false; error = $null; domain_ready = $false }
$captureOutput = [Collections.Generic.List[string]]::new()
try {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or $captureTestResult.session -ne $ExpectedSession -or $ExpectedSession -le 0) {
        throw 'Fixture must execute as the explicit interactive user, never as SYSTEM'
    }
    & (Join-Path $PSScriptRoot 'test-shared-startup.ps1') -Architecture $Architecture -BinaryDirectory $BinaryDirectory -EvidenceDirectory $ResultDirectory |
        ForEach-Object { $captureOutput.Add([string]$_) }
    $captureTestResult.success = $true
} catch {
    $captureTestResult.error = $_.Exception.Message
} finally {
    $captureOutput | Set-Content -LiteralPath (Join-Path $ResultDirectory 'user-test-output.txt') -Encoding UTF8
    $captureTestResult | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ResultDirectory 'user-test-result.json') -Encoding UTF8
}
if (-not $captureTestResult.success) { exit 1 }
exit 0
