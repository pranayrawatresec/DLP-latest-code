[CmdletBinding()]
param(
    # audit observes sensitive readers without denying anything; enforce holds a
    # sensitive read until the reader's windows are verified excluded.
    [ValidateSet('audit', 'enforce')][string]$Mode = 'enforce',
    # What a document with no classification yet does. allow is the default: the
    # gate acts on positively sensitive files, so an unclassified document is not
    # held. block is the strict option and turns every classification timeout into
    # a file that will not open.
    [ValidateSet('allow', 'block')][string]$Unclassified = 'allow'
)
$ErrorActionPreference = 'Stop'

# Stage 2: arms the capture channel machine-wide. Run elevated, AFTER stage 1's
# verify shows "loaded protocol 4" and read-deny still denying.
#
# No reboot: the agent reconnects to the driver on a policy revision change, and
# this restarts the service anyway. Rollback is capture-off.ps1.

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated 64-bit Windows PowerShell.'
}

# Refuse to arm against a kernel that cannot speak this protocol -- that is the
# state that wasted three rounds, and arming into it protects nothing.
Add-Type -Namespace DlpA -Name Flt -MemberDefinition @'
[DllImport("fltlib.dll", CharSet=CharSet.Unicode)]
public static extern int FilterConnectCommunicationPort(string portName, uint options, byte[] context, ushort contextSize, IntPtr sa, out IntPtr port);
[DllImport("fltlib.dll")]
public static extern int FilterSendMessage(IntPtr port, byte[] input, uint inputSize, byte[] output, uint outputSize, out uint returned);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
'@
$port = [IntPtr]::Zero
$hr = [DlpA.Flt]::FilterConnectCommunicationPort('\DlpFltPort', 0, [BitConverter]::GetBytes([uint32]0x58706C44), 4, [IntPtr]::Zero, [ref]$port)
if ($hr -ne 0) { throw ("Could not open \DlpFltPort: 0x{0:X8} -- is dlpflt loaded?" -f $hr) }
$input = [byte[]]::new(8)
[BitConverter]::GetBytes([uint32]0x43706143).CopyTo($input, 0)
[BitConverter]::GetBytes([uint32]4).CopyTo($input, 4)
$output = [byte[]]::new(64)
$returned = 0
$hr = [DlpA.Flt]::FilterSendMessage($port, $input, 8, $output, 64, [ref]$returned)
[void][DlpA.Flt]::CloseHandle($port)
if ($hr -ne 0) {
    throw ("The loaded driver does not speak capture protocol 4 (0x{0:X8}). Run probe-capture-protocol.ps1: if it reports protocol 2, the service ImagePath still points at the old image and deploy-capture-scope-build.ps1 has not taken effect." -f $hr)
}
Write-Host "Loaded driver speaks protocol 4 (ack $returned bytes)."

$policyPath = 'C:\ProgramData\DLPAgent\capture-policy.json'
$backup = "$policyPath.before-arm-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$version = '12'
if (Test-Path -LiteralPath $policyPath) {
    Copy-Item -LiteralPath $policyPath -Destination $backup -Force
    $current = Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
    Write-Host "was: version $($current.version), mode $($current.policy.mode), scope $($current.policy.scope)"
    Write-Host "backup: $backup"
    $version = [string]([int]$current.version + 1)
}

$policy = [ordered]@{
    schema  = 1
    version = $version
    policy  = [ordered]@{
        mode             = $Mode
        scope            = 'sensitivity'
        protected_paths  = @()
        unknown_action   = $Unclassified
        poll_interval_ms = 1000
        max_processes    = 512
    }
}
[IO.File]::WriteAllText($policyPath, ($policy | ConvertTo-Json -Depth 5 -Compress), [Text.UTF8Encoding]::new($false))
Write-Host "now: version $version, mode $Mode, scope sensitivity, unclassified reads $Unclassified"

& sc.exe stop DLPAgent | Out-Null
Start-Sleep -Seconds 3
Get-Process -Name 'dlp-agent' -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill(); $_.WaitForExit(5000) } catch {} }
& sc.exe start DLPAgent | Out-Null
Start-Sleep -Seconds 10
# Get-Service, not Get-CimInstance: once this script has armed capture with
# unclassified reads blocked, PowerShell can no longer load a module it has not
# already loaded, so reporting the result must use what is already in memory.
$service = Get-Service DLPAgent -ErrorAction SilentlyContinue
Write-Host "DLPAgent is now $($service.Status)"

Write-Host ''
Write-Host 'Now confirm it armed:'
Write-Host '    powershell -ExecutionPolicy Bypass -File C:\Users\Public\verify-capture-scope-build.ps1'
Write-Host "Expect mode $Mode, observer_ready True, protection_ready True, and read-deny still DENIED."
Write-Host 'If anything looks wrong:  powershell -ExecutionPolicy Bypass -File C:\Users\Public\capture-off.ps1'

