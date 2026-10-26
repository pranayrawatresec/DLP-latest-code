[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'

# Run AFTER the reboot to confirm the driver/agent pair actually took.
# Read-only; safe to run as the ordinary user.

$expectedDriver = '481C7FEEDBDE1B8BCD4AA9F9B4FC7297943E58D4E09CFB04967C0EA62E9A3D5D'
$expectedAgent  = '1088B3361A83986E35627F00EE132C61D2E60E4E4C132436551A07CD6FA80DA5'
$agentPath  = 'C:\Program Files\DLP Agent\dlp-agent.exe'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\dlpflt'

function Show($label, $value) { "{0,-28} {1}" -f $label, $value }

# Hash the file the SERVICE LOADS, not dlpflt.sys. This VM's ImagePath points at
# a versioned filename, so hashing dlpflt.sys reported a match for three rounds
# while the kernel kept running the old protocol-2 image.
$imagePath = (Get-ItemProperty $serviceKey -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
$driverPath = if ($imagePath) {
    $p = $imagePath -replace '^\\SystemRoot\\', "$env:SystemRoot\" -replace '^\\\?\?\\', '' -replace '^system32\\', "$env:SystemRoot\System32\"
    if ([IO.Path]::IsPathRooted($p)) { $p } else { Join-Path $env:SystemRoot $p }
} else { "$env:SystemRoot\System32\drivers\dlpflt.sys" }

Show 'service ImagePath' $imagePath
Show 'driver file loaded' $driverPath
if (Test-Path -LiteralPath $driverPath) {
    Show 'driver hash' (Get-FileHash -Algorithm SHA256 -LiteralPath $driverPath).Hash
    Show 'driver expected' $expectedDriver
    Show 'driver MATCHES' ((Get-FileHash -Algorithm SHA256 -LiteralPath $driverPath).Hash -eq $expectedDriver)
} else {
    Show 'driver hash' 'ImagePath names a file that does not exist'
}
Show 'agent hash' (Get-FileHash -Algorithm SHA256 $agentPath).Hash
Show 'agent MATCHES' ((Get-FileHash -Algorithm SHA256 $agentPath).Hash -eq $expectedAgent)
''
Show 'dlpflt service' (Get-Service dlpflt -ErrorAction SilentlyContinue).Status
Show 'DLPAgent service' (Get-Service DLPAgent -ErrorAction SilentlyContinue).Status
Show 'leftover staged image' (Test-Path "$driverPath.dlpnew")
''
# A file hash proves nothing about the image in memory -- that was the whole
# three-round mistake. Ask the RUNNING driver which protocol it speaks.
'--- the protocol the LOADED kernel image actually speaks ---'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Show 'loaded protocol' 'needs an elevated prompt to ask; re-run elevated'
} else {
    try {
        Add-Type -Namespace DlpV -Name Flt -MemberDefinition @'
[DllImport("fltlib.dll", CharSet=CharSet.Unicode)]
public static extern int FilterConnectCommunicationPort(string portName, uint options, byte[] context, ushort contextSize, IntPtr sa, out IntPtr port);
[DllImport("fltlib.dll")]
public static extern int FilterSendMessage(IntPtr port, byte[] input, uint inputSize, byte[] output, uint outputSize, out uint returned);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
'@ -ErrorAction SilentlyContinue
        $port = [IntPtr]::Zero
        $hr = [DlpV.Flt]::FilterConnectCommunicationPort('\DlpFltPort', 0, [BitConverter]::GetBytes([uint32]0x58706C44), 4, [IntPtr]::Zero, [ref]$port)
        if ($hr -ne 0) { Show 'loaded protocol' ("could not open \DlpFltPort: 0x{0:X8}" -f $hr) }
        else {
            $found = $null
            foreach ($candidate in 1..6) {
                $inp = [byte[]]::new(8)
                [BitConverter]::GetBytes([uint32]0x43706143).CopyTo($inp, 0)
                [BitConverter]::GetBytes([uint32]$candidate).CopyTo($inp, 4)
                $out = [byte[]]::new(64); $ret = 0
                if ([DlpV.Flt]::FilterSendMessage($port, $inp, 8, $out, 64, [ref]$ret) -eq 0) {
                    $found = [pscustomobject]@{ Protocol = $candidate; Bytes = $ret }
                    break
                }
            }
            [void][DlpV.Flt]::CloseHandle($port)
            if ($found) {
                Show 'loaded protocol' "$($found.Protocol) (ack $($found.Bytes) bytes)"
                Show 'loaded protocol MATCHES' ($found.Protocol -eq 4)
            } else { Show 'loaded protocol' 'the driver accepted no protocol 1-6' }
        }
    } catch { Show 'loaded protocol' "could not ask: $($_.Exception.Message)" }
}
''
'--- the folder that was sealed: all three must now succeed ---'
$dir = 'C:\dlp-capture-test'
foreach ($file in (Get-ChildItem $dir -File -ErrorAction SilentlyContinue)) {
    try { $n = ([IO.File]::ReadAllBytes($file.FullName)).Length; Show "read $($file.Name)" "OK ($n bytes)" }
    catch { Show "read $($file.Name)" 'DENIED' }
}
try {
    [IO.File]::WriteAllText("$dir\verify-write.txt", 'ok')
    Remove-Item "$dir\verify-write.txt" -Force
    Show 'write into folder' 'OK'
} catch { Show 'write into folder' 'DENIED' }
''
'--- a sensitive file must still be denied to an untrusted reader (read-deny) ---'
$sensitive = 'C:\Users\pranay\Desktop\samples\sensitive_document.txt'
try { $n = ([IO.File]::ReadAllBytes($sensitive)).Length; Show 'sensitive read' "ALLOWED ($n bytes) - unexpected" }
catch { Show 'sensitive read' 'DENIED (correct: powershell is deny-listed)' }
''
'--- an ordinary unclassified file outside any protected folder must stay usable ---'
# The machine-wide scope covers every file, so this is the whole-machine
# regression check: writing and reading in a normal folder must not be gated.
$scratch = Join-Path $env:TEMP 'dlp-capture-scope-check'
try {
    New-Item -ItemType Directory -Path $scratch -Force | Out-Null
    $probe = Join-Path $scratch 'ordinary.txt'
    [IO.File]::WriteAllText($probe, 'ordinary unclassified content')
    $n = ([IO.File]::ReadAllBytes($probe)).Length
    Show 'write + read a plain file' "OK ($n bytes)"
    # A write-intent open is what the old create gate denied machine-wide.
    $handle = [IO.File]::Open($probe, 'Open', 'ReadWrite', 'None')
    $handle.Close()
    Show 'open for writing' 'OK'
    Remove-Item $scratch -Recurse -Force
} catch { Show 'plain file access' "DENIED - $($_.Exception.Message)" }
''
'--- capture status ---'
$status = & $agentPath capture-status --json 2>&1 | Out-String
try {
    $j = $status | ConvertFrom-Json
    foreach ($k in 'mode','scope','unclassified_action','observer_ready','protection_ready',
                   'reader_count','held_readers','hold_failures','sensitive_read_denials','policy_version','policy_sync_error',
                   'admission_error','last_error') {
        Show $k (($j.$k | Out-String).Trim())
    }
    ''
    if ($j.mode -ne 'enforce') { "EXPECTED mode 'enforce' - capture is not armed, so no screenshot test means anything yet." }
    elseif ($j.scope -notlike '*any location*') { "EXPECTED a machine-wide scope - got '$($j.scope)'." }
    elseif (-not $j.observer_ready) { 'EXPECTED observer_ready True - the driver did not acknowledge this agent.' }
    elseif (-not $j.protection_ready) { 'EXPECTED protection_ready True - check admission_error above.' }
    else { 'Capture is armed machine-wide. Now run the end-to-end test.' }
} catch { $status.Trim() }


