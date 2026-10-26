# Step 3 (after the reboot): confirm nothing of the old install is left.
. "$PSScriptRoot\common.ps1"
$bad = $false
foreach ($s in 'DLPAgent', 'dlpflt') { if (Get-Service $s -ErrorAction SilentlyContinue) { Bad "Service $s still exists"; $bad = $true } }
if ((fltmc filters) -match '^\s*dlpflt\s') { Bad 'dlpflt is still loaded'; $bad = $true }
foreach ($p in 'C:\Program Files\DLP Agent', 'C:\ProgramData\DLPAgent') { if (Test-Path $p) { Bad "$p still exists"; $bad = $true } }
if ($bad) { Bad 'Not clean. Re-run 2-uninstall-old.ps1, reboot, and check again.' } else { Ok 'Clean. Next: 4-install.ps1' }
