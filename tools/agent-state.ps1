# Run in the VM's own PowerShell (elevated if you also want -Start). Read-only
# unless -Start is given.
param([switch]$Start)
$svc = Get-Service DLPAgent -ErrorAction SilentlyContinue
'service      : ' + $(if ($svc) { "$($svc.Status) (start type $((Get-CimInstance Win32_Service -Filter "Name='DLPAgent'").StartMode))" } else { 'NOT INSTALLED' })
'process      : ' + $(if (Get-Process dlp-agent -ErrorAction SilentlyContinue) { 'running' } else { 'none' })
'driver       : ' + ((& fltmc filters 2>$null | Select-String 'dlpflt') -join ' ')
'boot time    : ' + (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
'now          : ' + (Get-Date)
'--- last agent log lines (flood filtered out)'
Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 400 | Where-Object { $_ -notmatch 'FilterReplyMessage|pushed untrusted-reader|scan decide' } |
    Select-Object -Last 12 | ForEach-Object { $_.Substring(0,[Math]::Min(240,$_.Length)) }
'--- service control / crash events (last 6)'
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; StartTime=(Get-Date).AddHours(-6)} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'DLP' } | Select-Object -First 6 | ForEach-Object { '{0:HH:mm:ss} {1}' -f $_.TimeCreated,($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(200,$_.Message.Length)) }
Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddHours(-6)} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'dlp-agent' } | Select-Object -First 4 | ForEach-Object { '{0:HH:mm:ss} {1}' -f $_.TimeCreated,($_.Message -replace '\s+',' ').Substring(0,[Math]::Min(200,$_.Message.Length)) }
if ($Start) { Start-Service DLPAgent; Start-Sleep 8; 'after start  : ' + (Get-Service DLPAgent).Status }
