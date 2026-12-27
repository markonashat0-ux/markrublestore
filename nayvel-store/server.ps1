# Zero-dependency PowerShell Local Static Server for NASJ Store
param(
  [int]$Port = 8787,
  [string]$Root = $PSScriptRoot,
  [switch]$NoOpen
)

$listener = New-Object System.Net.HttpListener
$prefix = "http://127.0.0.1:$Port/"
$listener.Prefixes.Add($prefix)
$listener.Start()

Write-Host "NASJ Store is running at $prefix" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop the server." -ForegroundColor Yellow

if (-not $NoOpen) {
  Start-Process $prefix
}

$mimeTypes = @{
  ".html" = "text/html; charset=utf-8"
  ".css"  = "text/css; charset=utf-8"
  ".js"   = "application/javascript; charset=utf-8"
  ".json" = "application/json; charset=utf-8"
  ".jpg"  = "image/jpeg"
  ".jpeg" = "image/jpeg"
  ".png"  = "image/png"
  ".svg"  = "image/svg+xml"
  ".webp" = "image/webp"
}

try {
  while ($listener.IsListening) {
    $context = $listener.GetContext()
    try {
      $request = $context.Request
      $response = $context.Response

      $relPath = $request.Url.LocalPath.TrimStart('/')
      if ([string]::IsNullOrWhiteSpace($relPath)) { $relPath = "index.html" }
      $relPath = $relPath -replace '/', '\'
      $fullRoot = [System.IO.Path]::GetFullPath($Root).TrimEnd('\') + '\'
      $filePath = [System.IO.Path]::GetFullPath((Join-Path $Root $relPath))

      if (-not $filePath.StartsWith($fullRoot, [System.StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        $response.StatusCode = 404
        $bytes = [System.Text.Encoding]::UTF8.GetBytes("404 Not Found")
        $response.OutputStream.Write($bytes, 0, $bytes.Length)
        $response.Close()
        continue
      }

      $ext = [System.IO.Path]::GetExtension($filePath).ToLowerInvariant()
      $response.ContentType = if ($mimeTypes.ContainsKey($ext)) { $mimeTypes[$ext] } else { "application/octet-stream" }
      $bytes = [System.IO.File]::ReadAllBytes($filePath)
      $response.ContentLength64 = $bytes.Length
      $response.OutputStream.Write($bytes, 0, $bytes.Length)
      $response.Close()
    } catch {
      try { $context.Response.Abort() } catch {}
    }
  }
} finally {
  $listener.Stop()
}
