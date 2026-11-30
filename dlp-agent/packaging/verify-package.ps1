[CmdletBinding()]
param([string]$PackageDir = '')
$ErrorActionPreference = 'Stop'
if (-not $PackageDir) { $PackageDir = Join-Path $PSScriptRoot 'out' }
$root = [IO.Path]::GetFullPath($PackageDir).TrimEnd('\') + '\'
$manifest = Get-Content -LiteralPath (Join-Path $root 'manifest.json') -Raw | ConvertFrom-Json
if ($manifest.architecture -ne 'Windows x64' -or -not $manifest.contents) { throw 'Invalid package manifest.' }
foreach ($required in @('dlp-agent.exe','dlpflt.sys','dlpflt.inf','ca-cert.pem','agent.toml')) {
    if (@($manifest.contents | Where-Object { $_.name -eq $required }).Count -ne 1) {
        throw "Manifest is missing a unique required file: $required"
    }
}
if ($manifest.captureObserverProtocol) {
    if ($manifest.captureObserverProtocol -notin @(1,2,4) -or $manifest.captureDefault -ne 'off') { throw 'Unsupported capture package policy/protocol.' }
    $requiredCaptureFiles = @('capture/x64/dlp-capture.dll','capture/x64/dlp-capture-inject.exe','capture/x64/dlp-capture-host.exe','capture/x86/dlp-capture.dll','capture/x86/dlp-capture-inject.exe')
    if ($manifest.captureObserverProtocol -ge 2) {
        if ($manifest.captureSharedPolicyProtocol -ne 2 -or $manifest.captureProcessRosterProtocol -ne 2) { throw 'Capture components have mismatched protocol versions.' }
        $requiredCaptureFiles += @('capture/x64/capture-launch.exe','capture/x86/capture-launch.exe')
    }
    foreach ($required in $requiredCaptureFiles) {
        if (@($manifest.contents | Where-Object { $_.name -eq $required }).Count -ne 1) { throw "Capture package is missing a unique native component: $required" }
    }
}
$seen = @{}
foreach ($entry in $manifest.contents) {
    $path = [IO.Path]::GetFullPath((Join-Path $root $entry.name))
    if ([IO.Path]::IsPathRooted($entry.name) -or $entry.name.Contains(':') -or
        -not $path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or
        $seen.ContainsKey($path) -or
        -not (Test-Path -LiteralPath $path -PathType Leaf) -or
        (Get-Item -LiteralPath $path).Length -ne $entry.length -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.sha256) {
        throw "Package integrity check failed: $($entry.name)"
    }
    $seen[$path] = $true
}
Write-Output "Verified $($manifest.contents.Count) package payload files ($($manifest.release))."
