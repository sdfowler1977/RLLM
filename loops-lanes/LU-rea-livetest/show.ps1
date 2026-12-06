param([string]$Glob = 'p-*')
$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
foreach ($f in (Get-ChildItem (Join-Path $lane "data\$Glob.body.txt") | Sort-Object Name)) {
  $code = (Get-Content ($f.FullName -replace '\.body\.txt$', '.code.txt') -Raw -ErrorAction SilentlyContinue)
  $txt = (Get-Content $f.FullName -Raw -ErrorAction SilentlyContinue)
  if ($txt -match '(?m)^data:\s*(\{.*)$') { $txt = $Matches[1] }
  $txt = ($txt -replace '\s+', ' ')
  if ($txt.Length -gt 700) { $txt = $txt.Substring(0, 700) + '...' }
  Write-Output "== $($f.Name) HTTP=$code"
  Write-Output "   $txt"
}