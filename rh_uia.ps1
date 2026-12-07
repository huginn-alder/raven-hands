# raven-hands v1.7: UI Automation walk of ONE window (read-only). Prints matching elements as ASCII-escaped JSON.
# Name and type arrive base64-encoded so no text from the caller is ever parsed as PowerShell.
# Called by raven_hands.py: powershell -File rh_uia.ps1 -Hwnd n -NameB64 s -TypeB64 s -Deadline 3 -Depth 30 -Cap 80
param([long]$Hwnd, [string]$NameB64 = '_', [string]$TypeB64 = '_', [double]$Deadline = 3, [int]$Depth = 30, [int]$Cap = 80)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class RHDpi { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); }'
[void][RHDpi]::SetProcessDPIAware()
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
function Out-Ascii($s) { [regex]::Replace($s, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value }) }
# '_' means empty (an empty command-line argument is easy to lose)
if ($NameB64 -eq '_') { $NameB64 = '' }; if ($TypeB64 -eq '_') { $TypeB64 = '' }
$needle = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($NameB64)).ToLowerInvariant()
$want = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($TypeB64)).ToLowerInvariant()
$maxDepth = $Depth; $cap = $Cap; $deadline = $Deadline
$sw = [Diagnostics.Stopwatch]::StartNew()
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$script:items = New-Object System.Collections.ArrayList
$script:truncated = $false; $script:depthLimited = $false; $script:walked = 0
function Visit($el, $depth) {
  if ($sw.Elapsed.TotalSeconds -gt $deadline -or $script:items.Count -ge $cap) { $script:truncated = $true; return }
  $script:walked++
  if ($depth -gt 0) {
    try {
      $c = $el.Current
      $nm = [string]$c.Name
      if ($needle -eq '' -or $nm.ToLowerInvariant().Contains($needle)) {
        $ct = ([string]$c.ControlType.ProgrammaticName) -replace '^ControlType\.', ''
        if ($want -eq '' -or $ct.ToLowerInvariant() -eq $want) {
          $r = $c.BoundingRectangle
          if ((-not $c.IsOffscreen) -and (-not $r.IsEmpty) -and $r.Width -gt 0 -and $r.Height -gt 0) {
            [void]$script:items.Add([pscustomobject]@{ name = $nm; type = $ct; id = [string]$c.AutomationId
              l = [int][math]::Round($r.Left); t = [int][math]::Round($r.Top); r = [int][math]::Round($r.Right); b = [int][math]::Round($r.Bottom) })
          }
        }
      }
    } catch {}
  }
  if ($depth -ge $maxDepth) { $script:depthLimited = $true; return }
  try { $ch = $walker.GetFirstChild($el) } catch { return }
  while ($null -ne $ch) {
    Visit $ch ($depth + 1)
    if ($script:truncated) { return }
    try { $ch = $walker.GetNextSibling($ch) } catch { break }
  }
}
$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$Hwnd)
Visit $root 0
$json = [pscustomobject]@{ ms = [int]$sw.Elapsed.TotalMilliseconds; walked = $script:walked; truncated = $script:truncated
  depth_limited = $script:depthLimited; items = @($script:items) } | ConvertTo-Json -Compress -Depth 4
Out-Ascii $json
