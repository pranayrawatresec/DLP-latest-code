# Run in the VM's own PowerShell. Read-only.
# 1. Run it.  2. When it says GO, do the Explorer copy.  3. Wait for it to finish.
param([int]$Seconds = 45)
$log = 'C:\ProgramData\DLPAgent\logs\dlp-agent.log'
$noise = 'FilterReplyMessage|pushed untrusted-reader|could not identify this cycle|filename=dlp-agent\.log|filename=store\.db'
function Last-Stamp { $l = Get-Content $log -Tail 5 | Select-Object -Last 1; ($l -split ' ')[0] }
$t0 = Last-Stamp
"log clock at start: $t0   (using the agent log's own clock)"
">>> GO: do the Explorer copy of sensitive_document.txt now. Waiting $Seconds s..."
Start-Sleep -Seconds $Seconds
"--- agent log lines after the start (noise and its own log filtered out)"
Get-Content $log -Tail 8000 | Where-Object {
    $_ -notmatch $noise -and (($_ -split ' ')[0]) -gt $t0
} | Select-Object -Last 60
"--- count of lines that mention sensitive_document: " +
    @(Get-Content $log -Tail 8000 | Where-Object { $_ -match 'sensitive_document' -and (($_ -split ' ')[0]) -gt $t0 }).Count
"--- policy modes"
foreach ($f in 'capture-policy.json','read-deny-policy.json') {
    $p = Join-Path 'C:\ProgramData\DLPAgent' $f
    if (Test-Path $p) { $t = (Get-Content $p -Raw) -replace '\s+',' '; "$f : " + $t.Substring(0,[Math]::Min(400,$t.Length)) }
}
