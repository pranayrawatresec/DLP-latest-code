$o=@()
$p1 = Get-Process dlp-agent -ErrorAction SilentlyContinue
if (-not $p1) { $o += 'AGENT PROCESS: none'; $o | Out-File C:\Users\Public\live-probe.txt -Encoding ascii; return }
$c1 = $p1.TotalProcessorTime.TotalSeconds; Start-Sleep 4; $p2 = Get-Process dlp-agent
$o += 'agent pid {0}, threads {1}, ws {2:N0} MB, CPU {3:N1}% of machine over 4 s' -f $p2.Id,$p2.Threads.Count,($p2.WorkingSet64/1MB),((($p2.TotalProcessorTime.TotalSeconds-$c1)/4)*100/[Environment]::ProcessorCount)
$o += 'service: ' + (Get-Service DLPAgent).Status + ' ; now UTC ' + (Get-Date).ToUniversalTime().ToString('HH:mm:ss')
$t = Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 1500
$o += 'last log line: ' + $t[-1].Substring(0,[Math]::Min(120,$t[-1].Length))
$sd = @($t | Where-Object { $_ -match 'kguard scan decide' })
$o += 'last scan decide: ' + $(if ($sd) { $sd[-1].Substring(0,30) } else { 'none in last 1500 lines' })
$by = $t | ForEach-Object { if ($_ -match '^\S+\s+(INFO|WARN|ERROR)\s+(\S+ \S+ \S+)') { $Matches[1] + ' ' + $Matches[2] } } | Group-Object | Sort-Object Count -Descending | Select-Object -First 6
$o += 'top log messages: ' + (($by | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ' | ')
$o | Out-File C:\Users\Public\live-probe.txt -Encoding ascii
