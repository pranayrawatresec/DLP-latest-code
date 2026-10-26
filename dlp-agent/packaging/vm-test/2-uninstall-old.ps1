# Step 2: remove the old agent + driver AND its identity (the installer refuses a machine that still has them).
# The machine must be enrolled again in step 4, so mint a new one-time token first.
. "$PSScriptRoot\common.ps1"
Require-Admin
& powershell -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\uninstall-endpoint.ps1" -PurgeState
Write-Host ''
Ok 'Uninstall finished. Reboot now so the old driver image is released.'
$a = Read-Host 'Reboot now? (y/n)'
if ($a -eq 'y') { Restart-Computer -Force }
