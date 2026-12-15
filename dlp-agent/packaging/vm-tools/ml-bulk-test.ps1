# ml-bulk-test.ps1 - drop N new sensitive files at once and measure what it costs.
# Run in an ELEVATED PowerShell (close ml-monitor first - it adds its own load):
#   powershell -ExecutionPolicy Bypass -File C:\Users\Public\ml-bulk-test.ps1
# Optional: -Count 30  -Sample C:\mltest\unregistered_reactor.txt  -TimeoutSec 600
#
# It writes N files with UNIQUE content (so none can be a cache hit) into
# Documents\ml-bulk-test\, then every 3 s:
#   - reads the verdict-cache entry count ONCE (dlp-agent ml-status) - cheap.
#     (Calling ml-lookup per file per poll made the read guard scan ~800
#     extra reads a minute and distorted the CPU numbers it was measuring.)
#   - samples the agent service's CPU and RAM.
# At the end ONE ml-lookup pass confirms each file is cached and sensitive.
# At the end it prints the total time, the time per file and the CPU/RAM peaks.
param(
    [int]$Count = 30,
    [string]$Sample = 'C:\mltest\unregistered_reactor.txt',
    [int]$TimeoutSec = 600,
    [int]$PollSec = 3
)
$exe = 'C:\Program Files\DLP Agent\dlp-agent.exe'
if (-not (Test-Path $Sample)) { throw "sample not found: $Sample" }
$cores = [Environment]::ProcessorCount

# Every probe has a timeout. On 2026-12-15 one WMI call right after a service
# restart blocked the loop for 559 s while the agent itself had finished in 49 s.
$script:svcPid = $null
function Get-SvcProc {
    if ($script:svcPid) {
        $p = Get-Process -Id $script:svcPid -ErrorAction SilentlyContinue
        if ($p) { return $p }
    }
    try {
        $script:svcPid = (Get-CimInstance Win32_Service -Filter "Name='DLPAgent'" -OperationTimeoutSec 10).ProcessId
    } catch { return $null }
    if ($script:svcPid) { Get-Process -Id $script:svcPid -ErrorAction SilentlyContinue }
}
function Invoke-Agent([string[]]$AgentArgs, [int]$TimeoutMs = 15000) {
    $psi = New-Object Diagnostics.ProcessStartInfo $exe, (($AgentArgs | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $proc = [Diagnostics.Process]::Start($psi)
    $out = $proc.StandardOutput.ReadToEndAsync(); $err = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch {}
        return [pscustomobject]@{ Ok = $false; Out = ''; Err = "timed out after $TimeoutMs ms" }
    }
    [pscustomobject]@{ Ok = ($proc.ExitCode -eq 0); Out = $out.Result; Err = $err.Result }
}
function Get-Entries {
    $r = Invoke-Agent @('ml-status', '--no-load', '--json')
    try { return [int]($r.Out | ConvertFrom-Json).cache.entries } catch { return -1 }
}
function Get-SysCpu {
    try {
        [math]::Round((Get-CimInstance Win32_Processor -OperationTimeoutSec 5 |
            Measure-Object LoadPercentage -Average).Average)
    } catch { '?' }
}
# 'cached' | 'missing' | 'denied'. The read guard DENIES ml-lookup (an untrusted
# reader) on files it judges sensitive, e.g. ones matching a registered document
# fingerprint: that is the protection working, not a missing verdict.
function Get-CacheState([string]$path) {
    $r = Invoke-Agent @('ml-lookup', '--file', $path, '--json')
    if ($r.Err -match 'Access is denied|os error 5') { return 'denied' }
    try { if (($r.Out | ConvertFrom-Json).cached) { return 'cached' } } catch {}
    'missing'
}

# --- 1. create the files (unique content each)
$dir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'ml-bulk-test'
New-Item -ItemType Directory -Force $dir | Out-Null
$body = [IO.File]::ReadAllText($Sample)
$run = Get-Date -Format 'HHmmss'
$files = @()
$entries0 = Get-Entries
if ($entries0 -lt 0) { throw 'could not read dlp-agent ml-status (run this ELEVATED)' }
$p = Get-SvcProc
$cpu0 = $p.TotalProcessorTime.TotalSeconds
$t0 = Get-Date
foreach ($i in 1..$Count) {
    $f = Join-Path $dir ("bulk-{0}-{1:D3}.txt" -f $run, $i)
    [IO.File]::WriteAllText($f, $body + "`r`nBulk copy $i $([guid]::NewGuid())`r`n")
    $files += $f
}
Write-Host ("Created {0} unique files in {1} at {2:HH:mm:ss}" -f $Count, $dir, $t0)
Write-Host ''
Write-Host ('{0,-9} {1,9} {2,10} {3,12} {4,9} {5,8}' -f 'elapsed', 'done', 'agentCPU', '(1 core %)', 'agentRAM', 'sysCPU%')

# --- 2. poll until every file is classified
$classified = 0
$prevCpu = $cpu0; $prevT = $t0
$cpuSamples = @(); $peakRam = 0; $peakCpu = 0
while ($classified -lt $Count -and ((Get-Date) - $t0).TotalSeconds -lt $TimeoutSec) {
    Start-Sleep -Seconds $PollSec
    $e = Get-Entries; if ($e -ge 0) { $classified = [math]::Min($Count, $e - $entries0) }

    $now = Get-Date
    $p = Get-SvcProc
    if (-not $p) { Write-Host 'agent service process not found - is it running?' -ForegroundColor Yellow; continue }
    $cpuNow = $p.TotalProcessorTime.TotalSeconds
    $oneCore = 100.0 * ($cpuNow - $prevCpu) / ($now - $prevT).TotalSeconds
    $machine = $oneCore / $cores
    $prevCpu = $cpuNow; $prevT = $now
    $ram = [math]::Round($p.WorkingSet64 / 1MB)
    $sys = Get-SysCpu
    $cpuSamples += $oneCore
    if ($oneCore -gt $peakCpu) { $peakCpu = $oneCore }
    if ($ram -gt $peakRam) { $peakRam = $ram }
    Write-Host ('{0,-9} {1,9} {2,9}% {3,11}% {4,6} MB {5,8}' -f `
        ("{0:N0} s" -f ($now - $t0).TotalSeconds), ("{0}/{1}" -f $classified, $Count),
        [math]::Round($machine, 1), [math]::Round($oneCore, 1), $ram, $sys)
}

# --- 3. summary
$total = ((Get-Date) - $t0).TotalSeconds
$p = Get-SvcProc
$cpuUsed = $p.TotalProcessorTime.TotalSeconds - $cpu0
# One confirmation pass, after the timing and CPU readings, so it does not count.
Write-Host 'Confirming each file with ml-lookup ...'
$states = @($files | ForEach-Object { Get-CacheState $_ })
$cachedN = @($states | Where-Object { $_ -eq 'cached' }).Count
$deniedN = @($states | Where-Object { $_ -eq 'denied' }).Count
$missingN = @($states | Where-Object { $_ -eq 'missing' }).Count
Write-Host ''
Write-Host '================ SUMMARY ================'
Write-Host ("Files classified      : {0} of {1} by cache count" -f $classified, $Count)
Write-Host ("  confirmed cached    : {0}" -f $cachedN)
if ($deniedN -gt 0) {
    Write-Host ("  read BLOCKED        : {0}  (the read guard denied ml-lookup: file judged sensitive - protection working)" -f $deniedN) -ForegroundColor Cyan
}
Write-Host ("Total time            : {0:N1} s   (~{1:N1} s per file)" -f $total, ($total / [math]::Max(1, $classified)))
Write-Host ("Agent CPU, average    : {0:N1}% of one core  = {1:N1}% of this {2}-core PC" -f `
    (100.0 * $cpuUsed / $total), (100.0 * $cpuUsed / $total / $cores), $cores)
Write-Host ("Agent CPU, peak       : {0:N1}% of one core  (limit is 50% of one core, averaged)" -f $peakCpu)
Write-Host ("Agent RAM, peak       : {0} MB" -f $peakRam)
if ($missingN -gt 0) { Write-Host ("NOT classified: {0}" -f $missingN) -ForegroundColor Yellow }
Write-Host ("Test files left in {0} (delete them when done)" -f $dir)
