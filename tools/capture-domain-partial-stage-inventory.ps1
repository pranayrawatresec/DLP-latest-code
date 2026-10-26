$ErrorActionPreference='Continue'
$lines=@()
$lines+='BACKUPS'
$lines+=Get-ChildItem 'C:\ProgramData' -Directory -Filter 'DLP-Capture-Domain-Backup-*' -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | ForEach-Object { $_.FullName+'|'+$_.LastWriteTime.ToString('o') }
$lines+='POLICY_ROOT'
$lines+=Get-ChildItem 'C:\ProgramData\DLPAgent\capture-domain-policy' -Recurse -File -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName+'|'+$_.Length+'|'+$_.LastWriteTime.ToString('o') }
$lines+='STAGE'
$lines+=Get-ChildItem 'C:\Program Files\DLP Agent\.capture-domain-stage-20261014' -Recurse -File -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName+'|'+$_.Length+'|'+(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
$lines+='SERVICE_IMAGE'
$lines+=(Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Services\dlpflt' -Name ImagePath)
$lines | Set-Content 'C:\Users\Public\capture-domain-partial-stage-inventory.txt' -Encoding UTF8
