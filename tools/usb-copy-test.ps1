param([string]$Drive = 'E:')
# Run in the VM's own PowerShell. Copies the CLEAN file to the stick and shows
# what the agent decided. Safe: only notes.txt (87 bytes) is copied; the test
# files are removed again.
$src = 'C:\Users\pranay\Desktop\samples\notes.txt'
$t0 = Get-Date
"drive: $Drive  free before: {0:N0} KB" -f ((Get-PSDrive $Drive.TrimEnd(':')).Free/1KB)
try { Copy-Item $src "$Drive\dlp-notes-test.txt" -Force -ErrorAction Stop; 'copy call: returned without error' }
catch { 'copy call: THREW -> ' + $_.Exception.Message }
Start-Sleep -Seconds 3
'file present after 3 s : ' + (Test-Path "$Drive\dlp-notes-test.txt")
try { New-Item -ItemType Directory "$Drive\dlp-dir-test" -ErrorAction Stop | Out-Null; 'mkdir on stick       : OK (' + (Test-Path "$Drive\dlp-dir-test") + ')' } catch { 'mkdir on stick       : FAILED -> ' + $_.Exception.Message }
'--- agent log since the copy (write-scan decisions and reply failures)'
Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 4000 | Where-Object {
    $_ -match 'dlp-notes-test|notes\.txt|usb|removable|quarantin|blocked' -or
    ($_ -match 'FilterReplyMessage' -and $_.Substring(0,19) -ge $t0.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss')) } |
    Select-Object -Last 12 | ForEach-Object { $_.Substring(0,[Math]::Min(300,$_.Length)) }
Remove-Item "$Drive\dlp-notes-test.txt","$Drive\dlp-dir-test" -Recurse -Force -ErrorAction SilentlyContinue
