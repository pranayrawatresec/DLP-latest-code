$o=@()
$o += '=== removable volumes'
$o += @(Get-Volume | Where-Object { $_.DriveType -eq 'Removable' } | ForEach-Object { "{0}: {1} {2} {3:N0} MB" -f $_.DriveLetter,$_.FileSystemLabel,$_.FileSystem,($_.Size/1MB) })
$o += '=== usb devices (present)'
$o += @(Get-PnpDevice -Class USB,DiskDrive -Status OK -ErrorAction SilentlyContinue | ForEach-Object { "{0} | {1}" -f $_.Class,$_.FriendlyName })
$o += '=== usb-related state files'
$o += @(Get-ChildItem C:\ProgramData\DLPAgent -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'usb' } | ForEach-Object { "{0} {1} {2:s}" -f $_.FullName,$_.Length,$_.LastWriteTime })
$o += '=== usb log lines (last 15)'
$o += Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 8000 | Where-Object { $_ -match 'usb|removable|scan decide' -and $_ -notmatch 'FilterReplyMessage' } | Select-Object -Last 15 | ForEach-Object { $_.Substring(0,[Math]::Min(280,$_.Length)) }
$o
