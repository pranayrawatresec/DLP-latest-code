# Is the background ML sweep finished? Run in any PowerShell on the VM.
$d = 'C:\ProgramData\DLPAgent'
$c = Get-Item "$d\ml-walk.completed.json"
$cp = Get-Item "$d\ml-walk.checkpoint.json" -ErrorAction SilentlyContinue
$j = Get-Content "$d\ml-walk.completed.json" -Raw | ConvertFrom-Json
'now                  : ' + (Get-Date)
'last sweep completed : ' + [DateTimeOffset]::FromUnixTimeSeconds($j.completed_at).ToLocalTime().ToString('g') + '  scopes: ' + ($j.scopes -join ',')
'checkpoint (running) : ' + $(if ($cp) { "yes, updated " + $cp.LastWriteTime.ToString('T') } else { 'none - idle' })
$late = @(Get-Content "$d\logs\dlp-agent.log" -Tail 1500 | Where-Object { $_ -match 'FilterReplyMessage' }).Count
'late replies in last 1500 log lines: ' + $late
if (-not $cp) { 'READY: no sweep is running.' } else { 'NOT READY: sweep still running (wait, then re-run this).' }
