[CmdletBinding()]
param([string]$Staged = 'C:\Users\Public\dlp-agent.exe')
$ErrorActionPreference = 'Stop'
# Replaces ONLY dlp-agent.exe (adds the "deny-drain: read refused" log line that
# names the denied process). Driver and capture payload are untouched.
# Run elevated, in 64-bit Windows PowerShell, ON THE VM. No reboot needed.
$hash = 'FDA88F934983D4FB78AD29A381316C7D1A99ED2C59485E86E700A91ADF96DC77'
$target = 'C:\Program Files\DLP Agent\dlp-agent.exe'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
if ((Get-FileHash -Algorithm SHA256 $Staged).Hash -ne $hash) { throw 'Staged agent does not match the build.' }
if ((Get-AuthenticodeSignature $Staged).Status -ne 'Valid') { throw 'Staged agent is not validly signed.' }
$backup = "C:\ProgramData\DLP-Agent-Backup-$(Get-Date -Format yyyyMMdd-HHmmss).exe"
Copy-Item $target $backup -Force
& sc.exe stop DLPAgent | Out-Null; Start-Sleep 3
Get-Process dlp-agent -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill(); $_.WaitForExit(5000) } catch {} }
Start-Sleep 1
Copy-Item $Staged $target -Force
if ((Get-FileHash -Algorithm SHA256 $target).Hash -ne $hash) { throw 'Installed agent does not match after copy.' }
Start-Service DLPAgent; Start-Sleep 8
"agent: $((Get-Service DLPAgent).Status)   backup: $backup"

