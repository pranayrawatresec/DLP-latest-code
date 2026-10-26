# Run in an ELEVATED PowerShell on the VM (right-click PowerShell > Run as
# administrator). Starts DLPAgent and shows the real reason if it will not run.
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Not elevated. Close this window, right-click PowerShell, choose Run as administrator, and run it again.' }
function Cut($s,$n) { $s = ($s -replace '\s+',' '); if ($s.Length -gt $n) { $s.Substring(0,$n) } else { $s } }
'driver loaded : ' + ((& fltmc filters | Select-String 'dlpflt') -join ' ')
$cfg = & sc.exe qc DLPAgent
$cfg | Select-String 'START_TYPE|BINARY_PATH_NAME|DEPENDENCIES|SERVICE_START_NAME' | ForEach-Object { '  ' + $_.Line.Trim() }
'--- starting'
& sc.exe start DLPAgent
Start-Sleep -Seconds 10
& sc.exe query DLPAgent | Select-String 'STATE|WIN32_EXIT_CODE|SERVICE_EXIT_CODE'
'process       : ' + $(if (Get-Process dlp-agent -ErrorAction SilentlyContinue) { 'running' } else { 'none' })
'--- Service Control Manager events, last 3 h (DLP only)'
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; StartTime=(Get-Date).AddHours(-3)} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'DLP' } | Select-Object -First 8 | ForEach-Object { '{0:HH:mm:ss} id {1} {2}' -f $_.TimeCreated,$_.Id,(Cut $_.Message 230) }
'--- agent log tail (flood filtered)'
Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 400 | Where-Object { $_ -notmatch 'FilterReplyMessage|pushed untrusted-reader|scan decide' } |
    Select-Object -Last 10 | ForEach-Object { Cut $_ 240 }
