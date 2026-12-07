# raven-hands v1.7: OCR ONLY. Reads a PNG that rh_capture.ps1 already wrote and prints the recognised lines and
# word boxes (image pixels) as ASCII-escaped JSON. Windows.Media.Ocr via Windows PowerShell 5.1. No screen capture here.
# Called by raven_hands.py: powershell -File rh_ocr.ps1 -Path <png>
param([string]$Path)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
function Out-Ascii($s) { [regex]::Replace($s, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value }) }
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
$null = [Windows.Storage.FileAccessMode, Windows.Storage, ContentType = WindowsRuntime]
$null = [Windows.Storage.Streams.IRandomAccessStream, Windows.Storage.Streams, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics, ContentType = WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Media.Ocr.OcrResult, Windows.Foundation, ContentType = WindowsRuntime]
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($op, $type) { $task = $asTask.MakeGenericMethod($type).Invoke($null, @($op)); [void]$task.Wait(-1); $task.Result }
$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($Path)) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$dec = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$sb = Await ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (-not $eng) { throw 'no OCR language available (install a Windows language pack that includes OCR)' }
$res = Await ($eng.RecognizeAsync($sb)) ([Windows.Media.Ocr.OcrResult])
$lines = @(foreach ($ln in $res.Lines) { [pscustomobject]@{ text = $ln.Text; words = @(foreach ($wd in $ln.Words) { [pscustomobject]@{ t = $wd.Text; x = $wd.BoundingRect.X; y = $wd.BoundingRect.Y; w = $wd.BoundingRect.Width; h = $wd.BoundingRect.Height } }) } })
$json = [pscustomobject]@{ w = $sb.PixelWidth; h = $sb.PixelHeight; lang = $eng.RecognizerLanguage.LanguageTag; lines = $lines } | ConvertTo-Json -Compress -Depth 5
Out-Ascii $json
