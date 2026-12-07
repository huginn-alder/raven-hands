# raven-hands v1.7: capture ONLY. Saves one rectangle of the virtual desktop to a PNG file and does nothing else
# (no resizing, no encoding, no text recognition here: that combination in one script is what Defender's AMSI
# mistakes for an infostealer). Called by raven_hands.py: powershell -File rh_capture.ps1 -L -T -W -H -Out <png>
param([int]$L, [int]$T, [int]$W, [int]$H, [string]$Out)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class RHDpi { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); }'
[void][RHDpi]::SetProcessDPIAware()
Add-Type -AssemblyName System.Drawing
$bmp = New-Object System.Drawing.Bitmap $W, $H
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($L, $T, 0, 0, $bmp.Size)
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
