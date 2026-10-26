[CmdletBinding()]
param(
    [string]$Sensitive = 'C:\Users\pranay\Desktop\samples\sensitive_document.txt',
    [string]$Clean     = 'C:\Users\pranay\Desktop\samples\notes.txt'
)
$ErrorActionPreference = 'Stop'

# End-to-end check of the thing the product is for: a sensitive file open in an
# editor must not appear in a screenshot. Run as the interactive user, in the
# guest, with capture armed (capture-arm.ps1) and nothing covering the area
# around (100,100)-(800,600).
#
# It does not trust the agent's own status. It takes real screenshots (GDI
# CopyFromScreen, the same path Win+Shift+S uses for a region) and asks Windows
# what flag each Notepad window carries.
#
#   control   a CLEAN file in Notepad MUST be captured. If it is not, the
#             capture or the comparison is broken and nothing below means anything.
#   sensitive the same Notepad with a SENSITIVE file must NOT be captured.
#   dialog    a window Notepad opens AFTER the file is loaded (File > Open) must
#             be excluded too -- the case a one-off scan cannot cover.

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -TypeDefinition @'
using System; using System.Drawing; using System.Drawing.Imaging; using System.Runtime.InteropServices;
using System.Security.Cryptography; using System.Collections.Generic;
public static class Probe {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);

    public static List<IntPtr> TopLevel(uint pid, bool visibleOnly) {
        var found = new List<IntPtr>();
        EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid && (!visibleOnly || IsWindowVisible(h))) found.Add(h); return true; }, IntPtr.Zero);
        return found;
    }
    public static uint Affinity(IntPtr h) { uint a; return GetWindowDisplayAffinity(h, out a) ? a : 0xFFFFFFFF; }
    public static string Title(IntPtr h) { var s = new System.Text.StringBuilder(256); GetWindowText(h, s, 256); return s.ToString(); }

    // Hash of what a screen capture contains inside a rectangle.
    public static string RegionHash(int x, int y, int w, int h) {
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb))
        using (var g = Graphics.FromImage(bmp)) {
            g.CopyFromScreen(x, y, 0, 0, new Size(w, h));
            var d = bmp.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            var buf = new byte[d.Stride * h]; Marshal.Copy(d.Scan0, buf, 0, buf.Length); bmp.UnlockBits(d);
            using (var md5 = MD5.Create()) return BitConverter.ToString(md5.ComputeHash(buf));
        }
    }
}
'@ -ReferencedAssemblies System.Drawing

$results = New-Object System.Collections.Generic.List[object]
function Check($ok, $what) { $results.Add([pscustomobject]@{ Ok = [bool]$ok; What = $what }); "{0} {1}" -f $(if ($ok) { 'ok  ' } else { 'FAIL' }), $what }

function Open-Notepad($path) {
    $before = @(Get-Process notepad -ErrorAction SilentlyContinue | ForEach-Object Id)
    Start-Process notepad.exe -ArgumentList "`"$path`"" | Out-Null
    $deadline = (Get-Date).AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 300
        $proc = Get-Process notepad -ErrorAction SilentlyContinue | Where-Object { $before -notcontains $_.Id -and $_.MainWindowHandle -ne 0 } | Select-Object -First 1
    } while (-not $proc -and (Get-Date) -lt $deadline)
    if (-not $proc) { throw "Notepad did not open a window for $path" }
    $proc
}

# Places the window at a fixed spot and returns that rectangle, topmost so
# nothing else can be mistaken for it in the capture.
function Place($proc) {
    $h = $proc.MainWindowHandle
    [void][Probe]::SetWindowPos($h, [IntPtr](-1), 100, 100, 700, 500, 0x0040)
    Start-Sleep -Milliseconds 600
    [pscustomobject]@{ X = 100; Y = 100; W = 700; H = 500; Handle = $h }
}

# What does a screen capture of the window's area contain, with the window up
# versus with it minimized? Equal means the window contributed nothing.
function Contributes($proc, $rect) {
    $up = [Probe]::RegionHash($rect.X, $rect.Y, $rect.W, $rect.H)
    [void][Probe]::ShowWindow($rect.Handle, 6)   # SW_MINIMIZE
    Start-Sleep -Milliseconds 900
    $gone = [Probe]::RegionHash($rect.X, $rect.Y, $rect.W, $rect.H)
    [void][Probe]::ShowWindow($rect.Handle, 9)   # SW_RESTORE
    $up -ne $gone
}

function Stop-Notepads { Get-Process notepad -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill() } catch {} }; Start-Sleep -Milliseconds 500 }

Stop-Notepads
try {
    # ---- control ----
    $clean = Open-Notepad $Clean
    $rect = Place $clean
    Check ($clean.MainWindowTitle -like '*notes*') "the clean file opened (title: $($clean.MainWindowTitle))"
    Check (Contributes $clean $rect) 'CONTROL: a clean file in Notepad IS present in a screen capture'
    $cleanAffinity = @([Probe]::TopLevel([uint32]$clean.Id, $true) | ForEach-Object { [Probe]::Affinity($_) })
    Check (($cleanAffinity | Where-Object { $_ -eq 0x11 }).Count -eq 0) 'CONTROL: a clean file is NOT excluded (the agent leaves ordinary documents alone)'
    Stop-Notepads

    # ---- sensitive ----
    $secret = Open-Notepad $Sensitive
    Start-Sleep -Milliseconds 1500
    $secret.Refresh()
    # Fail closed is not a pass: a refused read leaves Notepad empty or showing an error.
    Check ($secret.MainWindowTitle -like '*sensitive*') "the sensitive file actually opened, not refused (title: $($secret.MainWindowTitle))"
    $rect = Place $secret
    Check (-not (Contributes $secret $rect)) 'the sensitive file is ABSENT from a screen capture'

    $flags = @([Probe]::TopLevel([uint32]$secret.Id, $true) | ForEach-Object { [Probe]::Affinity($_) })
    Check ($flags.Count -ge 1 -and ($flags | Where-Object { $_ -ne 0x11 }).Count -eq 0) "every visible Notepad window carries the capture-exclusion flag ($($flags.Count) window(s))"

    # ---- a window opened AFTER the file was loaded ----
    [void][Probe]::SetForegroundWindow($secret.MainWindowHandle)
    Start-Sleep -Milliseconds 400
    [System.Windows.Forms.SendKeys]::SendWait('^o')            # File > Open
    Start-Sleep -Milliseconds 1500
    $all = @([Probe]::TopLevel([uint32]$secret.Id, $true))
    $unflagged = @($all | Where-Object { [Probe]::Affinity($_) -ne 0x11 })
    Check ($all.Count -ge 2) "Notepad opened a second window after the file loaded ($($all.Count) visible windows)"
    Check ($unflagged.Count -eq 0) 'the window opened afterwards is excluded as well'
    [System.Windows.Forms.SendKeys]::SendWait('{ESC}')
}
finally {
    Stop-Notepads
}

''
'--- agent view (informational) ---'
try {
    $status = & 'C:\Program Files\DLP Agent\dlp-agent.exe' capture-status --json 2>&1 | Out-String | ConvertFrom-Json
    foreach ($k in 'mode', 'observer_ready', 'protection_ready', 'reader_count', 'held_readers', 'hold_failures', 'sensitive_read_denials') {
        "{0,-24} {1}" -f $k, (($status.$k | Out-String).Trim())
    }
} catch { 'capture-status needs an elevated prompt; skipped.' }

$failed = @($results | Where-Object { -not $_.Ok }).Count
''
if ($failed) { "FAILED: $failed of $($results.Count) check(s)" } else { "all $($results.Count) end-to-end checks pass" }
exit $(if ($failed) { 1 } else { 0 })
