param([switch]$Auto)
# Window-exclusion test. Synthetic content only. Run with capture mode OFF so the
# DLP hooks do not interfere with what we measure.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Aff {
  [DllImport("user32.dll")] public static extern bool SetWindowDisplayAffinity(IntPtr h, uint a);
  [DllImport("user32.dll")] public static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);
}
'@
$EXCLUDE = 0x11
$f = New-Object Windows.Forms.Form
$f.FormBorderStyle = 'None'; $f.StartPosition = 'Manual'
$f.Location = New-Object Drawing.Point(200,200); $f.Size = New-Object Drawing.Size(500,300)
$f.BackColor = [Drawing.Color]::FromArgb(255,0,0); $f.TopMost = $true
$l = New-Object Windows.Forms.Label
$l.Text = "SYNTHETIC SECRET - TEST WINDOW`r`nSHOULD VANISH FROM CAPTURE"
$l.ForeColor = [Drawing.Color]::White; $l.Font = New-Object Drawing.Font('Segoe UI',18,[Drawing.FontStyle]::Bold)
$l.AutoSize = $false; $l.Dock = 'Fill'; $l.TextAlign = 'MiddleCenter'
$f.Controls.Add($l)

function Pump($ms){ $end=[DateTime]::Now.AddMilliseconds($ms); while([DateTime]::Now -lt $end){ [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 20 } }
function RedShare {
  # Fraction of the window's area that still captures as the window's red.
  $bmp = New-Object Drawing.Bitmap 500,300
  $g = [Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen(200,200,0,0,$bmp.Size); $g.Dispose()
  $hit=0; $n=0
  for($y=5;$y -lt 295;$y+=10){ for($x=5;$x -lt 495;$x+=10){ $n++; $c=$bmp.GetPixel($x,$y); if($c.R -gt 230 -and $c.G -lt 30 -and $c.B -lt 30){$hit++} } }
  $bmp.Dispose(); [math]::Round($hit/$n,2)
}

$f.Show(); Pump 800
if ($Auto) {
  $before = RedShare
  $ok = [Aff]::SetWindowDisplayAffinity($f.Handle,$EXCLUDE); $rb=0; [void][Aff]::GetWindowDisplayAffinity($f.Handle,[ref]$rb)
  Pump 800
  $after = RedShare
  "windows build        : $([Environment]::OSVersion.Version)"
  "set ok / readback    : $ok / 0x$('{0:X}' -f $rb)  (0x11 = excluded)"
  "red fraction before  : $before   (expect ~1.0, window visible to capture)"
  "red fraction after   : $after   (expect ~0.0 if the window is omitted from capture)"
  if ($ok -and $rb -eq $EXCLUDE -and $before -gt 0.8 -and $after -lt 0.2) { 'RESULT: PASS - GDI capture no longer sees the window' }
  elseif ($before -le 0.8) { 'RESULT: INCONCLUSIVE - window was not captured even before exclusion (no interactive desktop?)' }
  else { 'RESULT: FAIL - window still captured after exclusion' }
  $f.Close(); return
}
# Manual mode: click the window to toggle exclusion; close with Esc.
$state = $false
$toggle = { $script:state = -not $script:state
  [void][Aff]::SetWindowDisplayAffinity($f.Handle, $(if($script:state){$EXCLUDE}else{0}))
  $l.Text = "SYNTHETIC SECRET - TEST WINDOW`r`nEXCLUDED FROM CAPTURE: $($script:state)`r`n(click to toggle, Esc to quit)" }
$l.Add_Click($toggle); $f.Add_KeyDown({ if($_.KeyCode -eq 'Escape'){ $f.Close() } }); $f.KeyPreview=$true
$l.Text = "SYNTHETIC SECRET - TEST WINDOW`r`nEXCLUDED FROM CAPTURE: False`r`n(click to toggle, Esc to quit)"
[Windows.Forms.Application]::Run($f)
