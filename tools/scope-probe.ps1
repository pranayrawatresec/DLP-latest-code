$o=@()
$o += 'read-deny-policy.json: ' + (Get-Content C:\ProgramData\DLPAgent\read-deny-policy.json -Raw)
$o += 'file written: ' + (Get-Item C:\ProgramData\DLPAgent\read-deny-policy.json).LastWriteTime
$p1 = Get-Process dlp-agent -ErrorAction SilentlyContinue
$c1 = $p1.TotalProcessorTime.TotalSeconds; Start-Sleep 5; $p2 = Get-Process dlp-agent
$o += 'agent CPU {0:N1}% of machine over 5 s, ws {1:N0} MB' -f ((($p2.TotalProcessorTime.TotalSeconds-$c1)/5)*100/[Environment]::ProcessorCount),($p2.WorkingSet64/1MB)
$t = Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 1500
$o += 'in last 1500 log lines: scan decide x{0}, late replies x{1}' -f @($t | ? { $_ -match 'scan decide' }).Count,@($t | ? { $_ -match 'FilterReplyMessage' }).Count
$o += $t | ? { $_ -match 're-applied read-deny scan scope' } | Select-Object -Last 2 | % { $_.Substring(0,[Math]::Min(200,$_.Length)) }
$o | Out-File C:\Users\Public\scope-probe.txt -Encoding ascii
