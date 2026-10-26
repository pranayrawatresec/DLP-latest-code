param([string]$Drive = 'E:')
# Run in the VM's own (desktop-session) PowerShell.
#
# PREPARATION (once, in Explorer -- PowerShell is deny-listed and cannot copy a
# sensitive file, which is the protection working):
#   open Desktop\samples, select sensitive_document.txt, Ctrl+C, Ctrl+V.
#   Windows creates "sensitive_document - Copy.txt". A new copy has never been
#   read, so no earlier verdict can be cached for it.
#
# The script then opens that copy in Notepad, writes a brand-new CLEAN file to
# the stick, and reports what the agent and Windows did.
$dir = 'C:\Users\pranay\Desktop\samples'
$sens = Get-ChildItem $dir -Filter 'sensitive_document - Copy*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $sens) { 'No "sensitive_document - Copy*.txt" in the samples folder. Make one in Explorer (Ctrl+C, Ctrl+V) and run again.'; return }
$id = Get-Date -Format 'HHmmss'
$clean = Join-Path $dir "fresh-clean-$id.txt"
"Quarterly planning note $id - lunch menu, parking, printer queue. $([guid]::NewGuid())" | Set-Content $clean

function Status { $s = Get-Content C:\ProgramData\DLPAgent\capture-status.json -Raw | ConvertFrom-Json
    "held_readers={0} reader_count={1} hold_failures={2} sensitive_read_denials={3} protection_ready={4}" -f $s.held_readers,$s.reader_count,$s.hold_failures,$s.sensitive_read_denials,$s.protection_ready }
Add-Type @'
using System; using System.Runtime.InteropServices; using System.Collections.Generic;
public class WA {
 public delegate bool EP(IntPtr h, IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumWindows(EP p, IntPtr l);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
 [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 public static List<string> For(uint want){ var r=new List<string>(); EnumWindows((h,x)=>{ uint pid; GetWindowThreadProcessId(h,out pid); if(pid==want && IsWindowVisible(h)){ uint a=99; GetWindowDisplayAffinity(h,out a); r.Add("0x"+a.ToString("X")); } return true;}, IntPtr.Zero); return r; }
}
'@
'before : ' + (Status)
'--- 1. sensitive copy "' + $sens.Name + '" in Notepad'
$sw = [Diagnostics.Stopwatch]::StartNew()
$np = Start-Process notepad.exe -ArgumentList "`"$($sens.FullName)`"" -PassThru
Start-Sleep -Seconds 12
'notepad pid {0}, window affinity: {1}   (0x11 = hidden from capture, 0x0 = capturable)' -f $np.Id,(([WA]::For([uint32]$np.Id)) -join ', ')
'after  : ' + (Status)

'--- 2. clean copy to the USB stick'
$t0 = Get-Date
try { Copy-Item $clean "$Drive\$(Split-Path $clean -Leaf)" -ErrorAction Stop; 'copy call returned without error' } catch { 'copy THREW: ' + $_.Exception.Message }
Start-Sleep -Seconds 4
'clean file on stick after 4 s: ' + (Test-Path "$Drive\$(Split-Path $clean -Leaf)")

'--- 3. agent log for these files, holds, and write decisions'
$names = [regex]::Escape($sens.BaseName) + "|fresh-clean-$id"
Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 6000 |
    Where-Object { $_ -match $names -or $_ -match 'sensitive reader held|reader held|no longer verified' } |
    Select-Object -Last 14 | ForEach-Object { $_.Substring(0,[Math]::Min(300,$_.Length)) }
Remove-Item "$Drive\$(Split-Path $clean -Leaf)" -Force -ErrorAction SilentlyContinue
"(Notepad is left open for a Win+Shift+S capture. Delete the Copy file and $(Split-Path $clean -Leaf) afterwards.)"
