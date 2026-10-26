# Run in an ELEVATED 64-bit PowerShell on the VM. Read-only except that it tries
# `fltmc load dlpflt` once, to get the real error instead of guessing.
function Cut($s,$n) { $s = ($s -replace '\s+',' '); if ($s.Length -gt $n) { $s.Substring(0,$n) } else { $s } }
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\dlpflt'
$k = Get-ItemProperty $key -ErrorAction SilentlyContinue
'service key   : ' + $(if ($k) { "Start=$($k.Start) Type=$($k.Type) ImagePath=$($k.ImagePath)" } else { 'MISSING' })
$img = $k.ImagePath -replace '^\SystemRoot\', "$env:SystemRoot\"
'image file    : ' + $(if (Test-Path $img) { "$img  " + (Get-FileHash $img).Hash + '  ' + (Get-AuthenticodeSignature $img).Status } else { "MISSING: $img" })
'CapturePolicyV2 : ' + $(if ($null -ne $k.CapturePolicyV2) { "present ($($k.CapturePolicyV2.Length) bytes)" } else { 'absent' })
'ExfilReadBlockEnabled : ' + $k.ExfilReadBlockEnabled
'--- sc query'
& sc.exe query dlpflt | Select-Object -First 8
'--- fltmc load (this is the attempt that shows the error)'
& fltmc load dlpflt 2>&1
'--- fltmc filters after the attempt'
& fltmc filters 2>&1 | Select-String 'dlpflt|Filter Name'
'--- System log, last 3 h: driver / service failures'
Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddHours(-3)} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'dlpflt|DLP Agent|DLPAgent' -or $_.ProviderName -match 'FilterManager' } |
    Select-Object -First 10 | ForEach-Object { '{0:HH:mm:ss} id {1} {2}' -f $_.TimeCreated,$_.Id,(Cut $_.Message 220) }
'--- Code Integrity (driver signature) events, last 3 h'
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational'; StartTime=(Get-Date).AddHours(-3)} -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'dlpflt' } | Select-Object -First 4 | ForEach-Object { '{0:HH:mm:ss} id {1} {2}' -f $_.TimeCreated,$_.Id,(Cut $_.Message 220) }
'--- test signing: ' + ((& bcdedit /enum '{current}' 2>$null | Select-String 'testsigning') -join ' ')
