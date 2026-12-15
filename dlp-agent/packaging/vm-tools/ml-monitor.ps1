# ml-monitor.ps1 - watch the ML at-rest sweep and its cost on this PC.
# Run in an ELEVATED PowerShell:
#   powershell -ExecutionPolicy Bypass -File C:\Users\Public\ml-monitor.ps1
# Optional: -IntervalSec 30  -Scope C:\Users  -Csv C:\dlp-monitor\ml-monitor.csv
# The CSV lives OUTSIDE C:\Users on purpose: a .csv inside the scanned scope is
# re-classified by the agent every time this script appends to it.
# Stop with Ctrl+C. Every sample is also appended to the CSV.
param(
    [int]$IntervalSec = 30,
    [string]$Scope = 'C:\Users',
    [string]$Csv = 'C:\dlp-monitor\ml-monitor.csv'
)
$ErrorActionPreference = 'Continue'
$exe = 'C:\Program Files\DLP Agent\dlp-agent.exe'

# --- 1. how many files SHOULD the walker cover? (same rules as src/ml/filter.rs)
$docExt = 'docx','xlsx','pptx','pdf','zip','cab','b64','hex','txt','md','markdown','csv','tsv'
$skipDirs = '$recycle.bin','system volume information','.git','.svn','.hg','node_modules','target',
    'build','dist','obj','__pycache__','.venv','venv','env','.cache','cache','caches','temp','tmp',
    '.gradle','.cargo','.npm','.nuget','.vs','.idea','site-packages','vendor','bower_components',
    'packages','.tox','.pytest_cache','.mypy_cache','.next','.nuxt','wheels','pkgs','.conda','.pyenv','appdata'
Write-Host "Counting eligible documents under $Scope (one-off, may take a minute)..."
$eligible = 0
Get-ChildItem $Scope -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
    $ext = $_.Extension.TrimStart('.').ToLower()
    if ($docExt -notcontains $ext) { return }
    if ($_.Length -gt 64MB -or $_.Length -eq 0) { return }
    $parts = $_.DirectoryName.ToLower().Split('\')
    foreach ($p in $parts) { if ($skipDirs -contains $p) { return } }
    $eligible++
}
Write-Host "Eligible documents (approx.): $eligible"

# --- 2. find the SERVICE process (session 0), not the clipboard helper
function Get-SvcProc {
    $svcPid = (Get-CimInstance Win32_Service -Filter "Name='DLPAgent'").ProcessId
    if ($svcPid) { Get-Process -Id $svcPid -ErrorAction SilentlyContinue }
}
$cores = [Environment]::ProcessorCount
$p = Get-SvcProc
$prevCpu = if ($p) { $p.TotalProcessorTime.TotalSeconds } else { 0 }
$prevT = Get-Date

New-Item -ItemType Directory -Force (Split-Path $Csv) | Out-Null
if (-not (Test-Path $Csv)) {
    'time,sweepState,lookedAt,eligible,coveragePct,cacheEntries,pendingDirs,agentCpuPct,agentRamMB,agentPeakRamMB,systemCpuPct,freeRamMB' | Set-Content $Csv
}
Write-Host ''
Write-Host ('{0,-8} {1,-11} {2,9} {3,7} {4,7} {5,7} {6,8} {7,8} {8,7} {9,8}' -f 'time','sweep','lookedAt','cover%','cached','dirsLeft','agtCPU%','agtRAM','sysCPU%','freeRAM')

while ($true) {
    Start-Sleep -Seconds $IntervalSec
    $now = Get-Date
    $j = $null
    try { $j = (& $exe ml-status --no-load --json 2>$null) -join "`n" | ConvertFrom-Json } catch {}

    $state = 'unknown'; $looked = 0; $pend = 0; $entries = 0
    if ($j) {
        $entries = [int]($j.cache.entries)
        if ($j.policy.inert) { $state = 'POLICY-OFF' }
        elseif ($j.discovery.inProgress) { $state = 'sweeping'; $looked = [int]$j.discovery.inProgressCandidates; $pend = [int]$j.discovery.pendingDirs }
        elseif ($j.discovery.sweepCompleted) { $state = 'done'; $looked = [int]$j.discovery.filesCovered }
        else { $state = 'not-started' }
    }
    $pct = if ($eligible -gt 0) { [math]::Min(100, [math]::Round(100.0 * $looked / $eligible, 1)) } else { 0 }

    $p = Get-SvcProc
    $agtCpu = 0; $ram = 0; $peak = 0
    if ($p) {
        $cpuNow = $p.TotalProcessorTime.TotalSeconds
        $agtCpu = [math]::Round(100.0 * ($cpuNow - $prevCpu) / (($now - $prevT).TotalSeconds * $cores), 1)
        $prevCpu = $cpuNow
        $ram = [math]::Round($p.WorkingSet64 / 1MB)
        $peak = [math]::Round($p.PeakWorkingSet64 / 1MB)
    }
    $prevT = $now
    $sysCpu = [math]::Round((Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average)
    $free = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1KB)

    $t = $now.ToString('HH:mm:ss')
    Write-Host ('{0,-8} {1,-11} {2,9} {3,7} {4,7} {5,7} {6,8} {7,8} {8,7} {9,8}' -f $t,$state,$looked,$pct,$entries,$pend,$agtCpu,"$ram MB",$sysCpu,"$free MB")
    "$($now.ToString('s')),$state,$looked,$eligible,$pct,$entries,$pend,$agtCpu,$ram,$peak,$sysCpu,$free" | Add-Content $Csv
}
