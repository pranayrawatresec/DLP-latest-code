# ml-newfile-test.ps1 - how long until a NEW (and then an EDITED) file is classified?
# Run in an ELEVATED PowerShell:
#   powershell -ExecutionPolicy Bypass -File C:\Users\Public\ml-newfile-test.ps1 -Sample C:\mltest\unregistered_reactor.txt
# It copies the sample into your Documents folder (inside the watched C:\Users scope),
# then polls `dlp-agent ml-lookup` every 0.5 s until the model's verdict is in the cache.
param(
    [Parameter(Mandatory = $true)][string]$Sample,
    [string]$DestDir = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'ml-latency-test'),
    [int]$TimeoutSec = 180,
    [switch]$SkipEdit
)
$exe = 'C:\Program Files\DLP Agent\dlp-agent.exe'
if (-not (Test-Path $Sample)) { throw "sample not found: $Sample" }
$DestDir = [IO.Path]::GetFullPath($DestDir)
New-Item -ItemType Directory -Force $DestDir | Out-Null

function Wait-Verdict([string]$path, [datetime]$start) {
    $deadline = $start.AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $j = $null
        try { $j = (& $exe ml-lookup --file $path --json 2>$null) -join "`n" | ConvertFrom-Json } catch {}
        if ($j -and $j.cached) {
            $secs = [math]::Round(((Get-Date) - $start).TotalSeconds, 1)
            Write-Host ("  CLASSIFIED after {0} s  ->  {1}  {2:P1}  sensitive={3}  (classified at {4})" -f `
                $secs, $j.labelName, [double]$j.confidence, $j.sensitive, $j.classifiedAtUtc)
            return $secs
        }
        Start-Sleep -Milliseconds 500
    }
    Write-Host "  NOT classified within $TimeoutSec s" -ForegroundColor Yellow
    return $null
}

$name = [IO.Path]::GetFileNameWithoutExtension($Sample) + '-' + (Get-Date -Format 'HHmmss') + [IO.Path]::GetExtension($Sample)
$dst = Join-Path $DestDir $name

Write-Host "1) NEW file: $dst"
$t0 = Get-Date
if ([IO.Path]::GetExtension($Sample) -in '.txt', '.md', '.csv') {
    # Unique content, so the verdict cannot come from an earlier identical file
    # (the cache is keyed by content hash, not by name).
    $body = [IO.File]::ReadAllText($Sample) + "`r`nTest copy $([guid]::NewGuid())`r`n"
    [IO.File]::WriteAllText($dst, $body)
} else {
    Copy-Item $Sample $dst
    Write-Host '  (binary sample copied as-is: if this exact file was seen before, expect an instant cache hit)'
}
$newSecs = Wait-Verdict $dst $t0

if (-not $SkipEdit -and [IO.Path]::GetExtension($dst) -in '.txt', '.md', '.csv') {
    Write-Host "2) EDIT the same file (append a line -> new content hash)"
    Start-Sleep -Seconds 3
    $t1 = Get-Date
    Add-Content $dst "`r`nEdited at $(Get-Date -Format s) for the ML latency test."
    $editSecs = Wait-Verdict $dst $t1
}
Write-Host ''
Write-Host "Summary: new=$newSecs s  edit=$editSecs s   (test file left at $dst)"
