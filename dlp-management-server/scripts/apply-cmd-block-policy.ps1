# Read-deny policy: no command-line tool may read a SENSITIVE file.
#
# Uses the console API (same checks and audit-log entries as the web console) to:
#   1. add global DENY reader rules for shells, script hosts, encoders, packers, and
#      copy / print / transfer commands that can be started from cmd or PowerShell;
#   2. set read-deny to Enforce + allowlist, and fail-secure (failBlock = true) so a
#      file whose check does not finish in time is BLOCKED, not allowed.
# A denied tool keeps working on every non-sensitive file; only sensitive reads fail.
#
# Run on the server PC in Windows PowerShell (no admin needed):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\apply-cmd-block-policy.ps1
# Options: -Email <policy author>   -Api http://127.0.0.1:3001   -NoFailBlock   -WhatIf
# The password is read at a hidden prompt, sent only to the console API, never stored or printed.
param(
    [string]$Api = 'http://127.0.0.1:3001',
    [string]$Email = 'policy@resecsystems.io',
    [switch]$NoFailBlock,
    [switch]$WhatIf
)
$ErrorActionPreference = 'Stop'

# name -> why (shown as the rule note in the console)
$tools = [ordered]@{
    # Shells and script hosts
    'cmd.exe' = 'shell'; 'powershell.exe' = 'shell'; 'powershell_ise.exe' = 'shell'; 'pwsh.exe' = 'shell'
    'wscript.exe' = 'script host'; 'cscript.exe' = 'script host'; 'mshta.exe' = 'script host'
    'wsl.exe' = 'shell'; 'bash.exe' = 'shell'; 'forfiles.exe' = 'runs commands per file'
    # Encoders and packers
    'certutil.exe' = 'encoder (-encode)'; 'certreq.exe' = 'encoder'; 'makecab.exe' = 'packer'
    'diantz.exe' = 'packer'; 'iexpress.exe' = 'packer'; 'tar.exe' = 'packer'
    'expand.exe' = 'cab tool'; 'extrac32.exe' = 'cab tool'
    '7z.exe' = 'archiver'; '7zG.exe' = 'archiver'; '7zFM.exe' = 'archiver'; 'winrar.exe' = 'archiver'
    'rar.exe' = 'archiver'; 'openssl.exe' = 'encoder'; 'base64.exe' = 'encoder'
    # Transfer
    'curl.exe' = 'transfer'; 'wget.exe' = 'transfer'; 'bitsadmin.exe' = 'transfer'; 'ftp.exe' = 'transfer'
    'tftp.exe' = 'transfer'; 'ssh.exe' = 'transfer'; 'scp.exe' = 'transfer'; 'sftp.exe' = 'transfer'
    'git.exe' = 'transfer (push)'
    # Copy / print / dump commands trusted through the Microsoft Windows publisher rule
    'robocopy.exe' = 'copy'; 'xcopy.exe' = 'copy'; 'esentutl.exe' = 'copy (/y)'; 'replace.exe' = 'copy'
    'findstr.exe' = 'prints content'; 'find.exe' = 'prints content'; 'more.com' = 'prints content'
    'sort.exe' = 'prints content'; 'fc.exe' = 'prints content'; 'comp.exe' = 'prints content'
    'print.exe' = 'prints content'
    # Run arbitrary code (LOLBins) and inline-code compilers / interpreters
    'rundll32.exe' = 'runs code'; 'regsvr32.exe' = 'runs code'; 'wmic.exe' = 'runs code'
    'hh.exe' = 'runs code'; 'msxsl.exe' = 'runs code'; 'cmstp.exe' = 'runs code'
    'installutil.exe' = 'runs code'; 'regasm.exe' = 'runs code'; 'regsvcs.exe' = 'runs code'
    'msbuild.exe' = 'compiles inline code'; 'csc.exe' = 'compiler'; 'vbc.exe' = 'compiler'; 'jsc.exe' = 'compiler'
    'csi.exe' = 'interpreter'; 'dotnet.exe' = 'interpreter'; 'python.exe' = 'interpreter'; 'pythonw.exe' = 'interpreter'
    'py.exe' = 'interpreter'; 'node.exe' = 'interpreter'; 'perl.exe' = 'interpreter'; 'ruby.exe' = 'interpreter'
    'php.exe' = 'interpreter'; 'java.exe' = 'interpreter'; 'javaw.exe' = 'interpreter'
}

$sec = Read-Host "Console password for $Email" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }

$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
function Call($method, $path, $body) {
    $req = @{ Method = $method; Uri = "$Api$path"; WebSession = $script:session; ContentType = 'application/json'; UseBasicParsing = $true }
    if ($null -ne $body) { $req.Body = ($body | ConvertTo-Json -Depth 5 -Compress) }
    try {
        $r = Invoke-WebRequest @req
        return @{ Status = [int]$r.StatusCode; Json = ($r.Content | ConvertFrom-Json) }
    } catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw }
        $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
        return @{ Status = [int]$resp.StatusCode; Text = $text }
    }
}

$login = Call 'POST' '/api/auth/login' @{ email = $Email; password = $plain }
$plain = $null
if ($login.Status -ne 200) { throw "Login failed ($($login.Status)): $($login.Text)" }
if ($login.Json.roles -notcontains 'policy_author') { throw "$Email does not have the policy_author role." }
Write-Host "Signed in as $Email" -ForegroundColor Green

# 1. Deny rules
$existing = (Call 'GET' '/api/trusted-readers' $null).Json.readers
$have = @{}
foreach ($r in $existing) { if ($r.kind -eq 'deny' -and $r.matchType -eq 'name' -and -not $r.groupId) { $have[$r.value.ToLower()] = $true } }
$added = 0; $skipped = 0; $failed = 0
foreach ($name in $tools.Keys) {
    if ($have.ContainsKey($name.ToLower())) { $skipped++; continue }
    if ($WhatIf) { Write-Host "would deny $name"; continue }
    $res = Call 'POST' '/api/trusted-readers' @{ matchType = 'name'; value = $name; kind = 'deny'; note = "Command-line tool blocked from sensitive files: $($tools[$name])" }
    if ($res.Status -in 200, 201) { $added++ }
    elseif ($res.Status -eq 409) { $skipped++ }
    else { $failed++; Write-Warning "deny $name failed ($($res.Status)): $($res.Text)" }
}
Write-Host "Deny rules: $added added, $skipped already present, $failed failed."

# 2. Read-deny policy: Enforce + allowlist (+ fail-secure)
$cur = (Call 'GET' '/api/read-deny-policy' $null).Json
if ($cur.policy) { $cur = $cur.policy }
$body = @{
    mode = 'enforce'; posture = 'allowlist'; scanFixed = $true
    watchPaths = @($cur.watchPaths); failBlock = (-not $NoFailBlock)
    readersAuthority = $cur.readersAuthority; denyRemoteSessions = [bool]$cur.denyRemoteSessions
    bluetoothMode = $cur.bluetoothMode
}
if (@($body.watchPaths).Count -eq 0) { $body.watchPaths = @('\') }
"Policy before: mode=$($cur.mode) posture=$($cur.posture) failBlock=$($cur.failBlock) watch=$(@($cur.watchPaths) -join ',')"
if ($WhatIf) { "would set: mode=enforce posture=allowlist failBlock=$($body.failBlock)" }
else {
    $put = Call 'PUT' '/api/read-deny-policy' $body
    if ($put.Status -ne 200) { throw "Policy update failed ($($put.Status)): $($put.Text)" }
    $p = $put.Json.policy
    "Policy after:  mode=$($p.mode) posture=$($p.posture) failBlock=$($p.failBlock) watch=$(@($p.watchPaths) -join ',')"
}
Call 'POST' '/api/auth/logout' $null | Out-Null
Write-Host 'DONE. Agents pick the change up at their next check-in (about a minute).' -ForegroundColor Green
