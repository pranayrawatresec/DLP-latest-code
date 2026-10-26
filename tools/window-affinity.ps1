Add-Type @'
using System; using System.Runtime.InteropServices; using System.Text; using System.Collections.Generic;
public class W {
 public delegate bool EP(IntPtr h, IntPtr l);
 [DllImport("user32.dll")] static extern bool EnumWindows(EP p, IntPtr l);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
 [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
 public static List<string> All(){ var r=new List<string>(); EnumWindows((h,x)=>{ uint pid; GetWindowThreadProcessId(h,out pid); uint a=99; GetWindowDisplayAffinity(h,out a); var sb=new StringBuilder(80); GetWindowText(h,sb,80); if(IsWindowVisible(h)&&sb.Length>0) r.Add(pid+"|0x"+a.ToString("X")+"|"+sb); return true;}, IntPtr.Zero); return r; }
}
'@
$n = @{}
Get-Process | ForEach-Object { $n[[string]$_.Id] = $_.ProcessName }
Write-Host '--- visible windows (affinity 0x11 = excluded from capture, 0x0 = capturable)'
[W]::All() | ForEach-Object { $p = $_.Split('|'); "{0,-14} pid {1,-6} affinity {2,-5} {3}" -f $n[$p[0]], $p[0], $p[1], $p[2] }
Write-Host '--- hold log'
Get-Content C:\ProgramData\DLPAgent\logs\dlp-agent.log -Tail 30000 |
  Select-String 'sensitive reader|no longer verified|protection is unverified' |
  Select-Object -Last 12 | ForEach-Object { $_.Line.Substring(0, [Math]::Min(300, $_.Line.Length)) }
