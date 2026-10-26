# Run in the VM's own PowerShell AFTER opening a sensitive file in Notepad. Read-only.
$log = 'C:\ProgramData\DLPAgent\logs\dlp-agent.log'
"now: $(Get-Date)"
'--- notepad processes'
Get-Process notepad -ErrorAction SilentlyContinue | ForEach-Object { "notepad pid $($_.Id)  title: $($_.MainWindowTitle)" }
'--- window affinity (0x11 = held / excluded from capture, 0x0 = visible to screenshots)'
& 'C:\Users\Public\window-affinity.ps1'
'--- capture / refusal lines in the agent log (last 25)'
Get-Content $log -Tail 8000 | Where-Object { $_ -match 'sensitive reader held|read refused|capture|hold' -and $_ -notmatch 'filename=dlp-agent\.log|could not identify' } | Select-Object -Last 25
