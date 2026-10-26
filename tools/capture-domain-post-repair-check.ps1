$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\DLPAgent\capture-domain-policy'
$state = Get-Content -LiteralPath (Join-Path $root 'install-state.json') -Raw | ConvertFrom-Json
$since = [DateTime]::Parse(
    (Get-Content -LiteralPath (Join-Path $root 'audit-deployed-utc.txt') -Raw),
    $null,
    [Globalization.DateTimeStyles]::RoundtripKind
)
$device = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
$events = @(Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-CodeIntegrity/Operational'
    Id = 3076
    StartTime = $since.ToLocalTime()
} -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated.ToUniversalTime() -ge $since.ToUniversalTime() })
$active = 'C:\Windows\System32\CodeIntegrity\SiPolicy.p7b'
$result = [ordered]@{
    checkedUtc = [DateTime]::UtcNow.ToString('o')
    lastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')
    auditDeployedUtc = $since.ToUniversalTime().ToString('o')
    umciStatus = [int]$device.UsermodeCodeIntegrityPolicyEnforcementStatus
    activePolicySha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $active).Hash
    expectedAuditSha256 = [string]$state.auditPolicySha256
    activePolicyMatchesAudit = ((Get-FileHash -Algorithm SHA256 -LiteralPath $active).Hash -eq [string]$state.auditPolicySha256)
    denialCount = $events.Count
    denials = @($events | Select-Object TimeCreated, Id, Message)
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath 'C:\Users\Public\capture-domain-post-repair-check.json' -Encoding UTF8
