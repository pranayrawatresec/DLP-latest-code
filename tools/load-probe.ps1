# Run in the VM's own PowerShell. Read-only: measures how busy the agent's scan
# loop is and how many driver questions are going unanswered in time.
$p1 = Get-Process dlp-agent -ErrorAction SilentlyContinue
$c1 = $p1.TotalProcessorTime.TotalSeconds; Start-Sleep -Seconds 5
$p2 = Get-Process dlp-agent -ErrorAction SilentlyContinue
$cpu = (($p2.TotalProcessorTime.TotalSeconds - $c1) / 5) * 100 / [Environment]::ProcessorCount
'agent CPU over 5 s : {0:N0} % of the machine (threads {1}, working set {2:N0} MB)' -f $cpu,$p2.Threads.Count,($p2.WorkingSet64/1MB)
'now (UTC)          : ' + (Get-Date).ToUniversalTime().ToString('HH:mm:ss')
$t = Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 20000
$first = [datetime]::Parse($t[0].Substring(0,19)); $last = [datetime]::Parse($t[-1].Substring(0,19))
$secs = [Math]::Max(1, ($last - $first).TotalSeconds)
$scan = @($t | Where-Object { $_ -match 'kguard scan decide' }).Count
$miss = @($t | Where-Object { $_ -match 'FilterReplyMessage' }).Count
'log window         : {0:N0} s ({1} .. {2})' -f $secs,$t[0].Substring(11,8),$t[-1].Substring(11,8)
'scans answered     : {0}  ({1:N1} per second)' -f $scan,($scan/$secs)
'late replies       : {0}  (driver had already given up)' -f $miss
$reasons = $t | Where-Object { $_ -match 'kguard scan decide' } | ForEach-Object { if ($_ -match 'reason=(\d+)') { $Matches[1] } } | Group-Object | Sort-Object Count -Descending
'scan reasons       : ' + (($reasons | ForEach-Object { "reason $($_.Name) x$($_.Count)" }) -join ', ')
$top = $t | Where-Object { $_ -match 'kguard scan decide' } | ForEach-Object { if ($_ -match 'path_len=\d+ content_len=(\d+)') { [int]$Matches[1] } }
if ($top) { 'content bytes/scan  : median {0:N0}, max {1:N0}' -f ($top | Sort-Object)[[int]($top.Count/2)],($top | Measure-Object -Maximum).Maximum }
