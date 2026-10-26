$o=@()
$t = Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 8000
$o += 'log lines scanned: ' + $t.Count + '  first: ' + ($t | Select-Object -First 1).Substring(0,30)
$o += $t | Where-Object { $_ -match 'bundle|fingerprint|untrusted-reader|read.deny|trusted readers|live bundle|ml engine|policy (fetch|sync)|pushed' -and $_ -notmatch 'FilterReplyMessage' } | Select-Object -Last 25 | ForEach-Object { $_.Substring(0,[Math]::Min(260,$_.Length)) }
$o += '--- files'
$o += Get-ChildItem C:\ProgramData\DLPAgent -File | ForEach-Object { "{0} {1} {2:s}" -f $_.Name,$_.Length,$_.LastWriteTime }
$o | Out-File C:\Users\Public\bundle-probe.txt -Encoding ascii
