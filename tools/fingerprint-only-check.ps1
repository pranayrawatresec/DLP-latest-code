# Run in the VM's own PowerShell. Read-only.
# Shows whether the agent is running fingerprint-only (ML policy inert, no model loaded).
$state = 'C:\ProgramData\DLPAgent'
$policyFile = Join-Path $state 'ml-policy.json'
'--- persisted ML policy'
if (Test-Path $policyFile) {
    $p = Get-Content $policyFile -Raw | ConvertFrom-Json
    $labels = @($p.labels).Count
    "enabled=$($p.enabled)  labels=$labels  failBlock=$($p.failBlock)  denyUnclassified=$($p.denyUnclassified)"
    $inert = (-not $p.enabled) -or ($labels -eq 0)
    'ML policy is ' + $(if ($inert) { 'INERT (fingerprint-only) - good' } else { 'LIVE - model can still run' })
} else { 'no ml-policy.json (never published) - ML inert by default' }
'--- model loaded in the agent process?'
$agent = Get-Process dlp-agent -ErrorAction SilentlyContinue
if ($agent) {
    $mods = $agent.Modules | Where-Object { $_.ModuleName -match 'onnxruntime' }
    if ($mods) { 'onnxruntime LOADED - model is resident' } else { 'onnxruntime not loaded - good' }
} else { 'agent not running' }
'--- ML lines in the agent log (last 12)'
Get-Content (Join-Path $state 'logs\dlp-agent.log') -Tail 3000 |
    Where-Object { $_ -match 'ML |classifier|sweep|walker' } | Select-Object -Last 12
