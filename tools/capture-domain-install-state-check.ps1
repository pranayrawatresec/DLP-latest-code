$ErrorActionPreference = 'Continue'
$policyRoot = 'C:\ProgramData\DLPAgent\capture-domain-policy'
$paths = @(
    'C:\Program Files\DLP Agent\dlp-agent.exe',
    'C:\Windows\System32\drivers\dlpflt.sys',
    'C:\Windows\System32\drivers\dlpflt-capture-20261012-58b2c3cf.sys',
    'C:\Windows\System32\CodeIntegrity\SiPolicy.p7b',
    (Join-Path $policyRoot 'capture-domain-audit.p7b'),
    (Join-Path $policyRoot 'capture-domain-enforced.p7b')
)
$lines = @()
foreach($path in $paths){
    if(Test-Path -LiteralPath $path){
        $item=Get-Item -LiteralPath $path
        $lines += ('FILE|{0}|{1}|{2}|{3}' -f $path,$item.Length,$item.LastWriteTime.ToString('o'),(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash)
    }else{$lines += ('MISSING|'+$path)}
}
$statePath=Join-Path $policyRoot 'install-state.json'
$lines += 'INSTALL_STATE'
if(Test-Path -LiteralPath $statePath){$lines += Get-Content -LiteralPath $statePath -Raw}else{$lines += 'MISSING'}
$lines += 'PENDING_RENAMES'
$lines += (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
$lines | Set-Content 'C:\Users\Public\capture-domain-install-state-check.txt' -Encoding UTF8
