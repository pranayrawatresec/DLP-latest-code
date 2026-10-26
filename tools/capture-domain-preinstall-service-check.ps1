$ErrorActionPreference = 'Continue'
$lines = @()
$lines += 'SERVICES'
$lines += (Get-CimInstance Win32_Service | Where-Object { $_.Name -in @('DLPAgent','dlpflt') } |
    Select-Object Name,State,StartMode,ExitCode,ProcessId,PathName | Format-List | Out-String)
$lines += 'FILTERS'
$lines += (fltmc.exe filters 2>&1 | Out-String)
$lines += 'SERVICE EVENTS'
$lines += (Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';StartTime=(Get-Date).AddDays(-2)} -MaxEvents 100 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'DLPAgent|dlpflt' } |
    Select-Object TimeCreated,Id,LevelDisplayName,Message | Format-List | Out-String)
$lines += 'LOG FILES'
$logFiles = @(Get-ChildItem 'C:\ProgramData\DLPAgent' -File -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in @('.log','.txt','.jsonl') } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 8)
foreach($file in $logFiles){
    $lines += ('--- '+$file.FullName+' ---')
    $lines += (Get-Content -LiteralPath $file.FullName -Tail 80 -ErrorAction SilentlyContinue | Out-String)
}
$lines | Set-Content 'C:\Users\Public\capture-domain-preinstall-service-check.txt' -Encoding UTF8
