[CmdletBinding()]
param()
$ErrorActionPreference = 'Continue'

# Read-only. Asks the LOADED dlpflt which capture protocol it speaks, by sending
# the 8-byte observer query once per candidate protocol and reporting the status.
# Sends no configuration and changes nothing.
#
# Why: the agent and the driver source both say protocol 4, yet the driver
# answered the query with ERROR_REVISION_MISMATCH (0x8007051A) -- which that
# query returns only on a protocol mismatch. This settles which number the
# running image actually compares against.

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated 64-bit Windows PowerShell (the filter APIs need it).'
}

Add-Type -Namespace Dlp -Name Flt -MemberDefinition @'
[DllImport("fltlib.dll", CharSet=CharSet.Unicode)]
public static extern int FilterConnectCommunicationPort(
    string portName, uint options, byte[] context, ushort contextSize,
    IntPtr securityAttributes, out IntPtr port);

[DllImport("fltlib.dll")]
public static extern int FilterSendMessage(
    IntPtr port, byte[] input, uint inputSize,
    byte[] output, uint outputSize, out uint returned);

[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr h);
'@

$CONFIG_VERSION = [uint32]0x43706143   # 'CapC'
$EXFIL_VERSION  = [uint32]0x58706C44   # 'DlpX'

$role = [BitConverter]::GetBytes($EXFIL_VERSION)
$port = [IntPtr]::Zero
$hr = [Dlp.Flt]::FilterConnectCommunicationPort('\DlpFltPort', 0, $role, 4, [IntPtr]::Zero, [ref]$port)
if ($hr -ne 0) { throw ("Could not open \DlpFltPort: 0x{0:X8} -- is dlpflt loaded?" -f $hr) }

try {
    # Ask with a generous output buffer so a protocol whose ack is larger than
    # ours is still served; `returned` then reveals the ack size it wrote.
    foreach ($protocol in 1..5) {
        $input = [byte[]]::new(8)
        [BitConverter]::GetBytes($CONFIG_VERSION).CopyTo($input, 0)
        [BitConverter]::GetBytes([uint32]$protocol).CopyTo($input, 4)
        $output = [byte[]]::new(64)
        $returned = 0
        $hr = [Dlp.Flt]::FilterSendMessage($port, $input, 8, $output, 64, [ref]$returned)
        if ($hr -eq 0) {
            $f = 0..5 | ForEach-Object { [BitConverter]::ToUInt32($output, $_ * 4) }
            "protocol {0}: ACCEPTED, returned {1} bytes" -f $protocol, $returned
            "            version=0x{0:X8} protocol={1} mode={2} rootCount={3} scope={4} unknownAction={5}" -f $f[0], $f[1], $f[2], $f[3], $f[4], $f[5]
            if ($returned -eq 20) { '            ack is 20 bytes: this image has NO unknownAction field -- it is the protocol-3 driver.' }
            if ($returned -eq 24) { '            ack is 24 bytes: this image carries unknownAction -- protocol 4.' }
        } else {
            "protocol {0}: refused 0x{1:X8}{2}" -f $protocol, $hr, $(if ($hr -eq -2147023590 -or $hr -eq 0x8007051A) { ' (ERROR_REVISION_MISMATCH)' } else { '' })
        }
    }
} finally {
    [void][Dlp.Flt]::CloseHandle($port)
}

''
'--- what is on disk vs what the service points at ---'
$path = 'C:\Windows\System32\drivers\dlpflt.sys'
"file hash   $((Get-FileHash -Algorithm SHA256 $path).Hash)"
"file write  $((Get-Item $path).LastWriteTime)"
"last boot   $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)"
Get-ChildItem 'C:\Windows\System32\drivers' -Filter 'dlpflt.sys*' | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize | Out-String
