$d='C:\ProgramData\DLPAgent'; $o=@()
$o += 'now local: ' + (Get-Date)
foreach($f in 'ml-walk.checkpoint.json','ml-walk.completed.json','ml-verdicts.log'){ $i=Get-Item "$d\$f" -ErrorAction SilentlyContinue; $o += '{0,-26} {1,10:N0} bytes  modified {2}' -f $f,$i.Length,$i.LastWriteTime }
$o += 'completed.json: ' + (Get-Content "$d\ml-walk.completed.json" -Raw)
$cp = Get-Content "$d\ml-walk.checkpoint.json" -Raw
$o += 'checkpoint head: ' + $cp.Substring(0,[Math]::Min(300,$cp.Length))
$t = Get-Content "$d\logs\dlp-agent.log" -Tail 6000
$o += $t | ? { $_ -match 'ml walk|walk (started|finished|complete|resum)|queue (depth|started)|ml classify queue' } | Select-Object -Last 8 | % { $_.Substring(0,[Math]::Min(260,$_.Length)) }
$o | Out-File C:\Users\Public\walk-probe.txt -Encoding ascii
