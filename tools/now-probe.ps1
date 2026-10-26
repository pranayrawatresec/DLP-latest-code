$o=@()
$s = Get-Content C:\ProgramData\DLPAgent\capture-status.json -Raw | ConvertFrom-Json
foreach($k in 'mode','policy_version','protection_ready','observer_ready','admission_error','reader_count','held_readers','hold_failures','sensitive_read_denials','unresolved_reader','last_error'){ $o += "$k = $($s.$k)" }
$t = Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 3000
$o += '--- notepad / sensitive / hold / write decisions in the last 3000 lines'
$o += $t | Where-Object { $_ -match 'filename=(sensitive|notes|dlp-notes)|sensitive reader|capture protection|reader held|no longer verified' } | Select-Object -Last 14 | ForEach-Object { $_.Substring(0,[Math]::Min(300,$_.Length)) }
$o | Out-File C:\Users\Public\now-probe.txt -Encoding ascii
