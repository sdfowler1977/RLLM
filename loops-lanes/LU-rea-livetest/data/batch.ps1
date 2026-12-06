param(
  [string]$Manifest,
  [string]$Session = '',
  [string]$Url = 'http://192.168.5.235:18757/mcp'
)
$ErrorActionPreference = 'Continue'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$tok = (Get-Content "$dir\token.txt" -Raw).Trim()
$m = Get-Content "$dir\data\$Manifest" -Raw | ConvertFrom-Json
$id = 1000
foreach ($e in $m) {
  $id++
  $u = if ($e.url) { $e.url } else { $Url }
  $sess = if ($e.session) { $e.session } elseif ($Session) { $Session } else { '' }
  $tk = if ($e.noauth) { '' } else { $tok }
  if ($e.reqfile) {
    $bodyJson = (Get-Content "$dir\data\$($e.reqfile)" -Raw)
  } elseif ($e.raw) {
    $bodyJson = $e.raw
  } else {
    $o = [ordered]@{ jsonrpc = '2.0'; id = $id; method = $e.method }
    if ($e.params) { $o.params = $e.params }
    $bodyJson = $o | ConvertTo-Json -Depth 12 -Compress
  }
  $rf = "$dir\data\.tmp-req.json"
  [System.IO.File]::WriteAllText($rf, $bodyJson, (New-Object System.Text.UTF8Encoding($false)))
  $hb = "$dir\data\p-$($e.name).body.txt"
  $hh = "$dir\data\p-$($e.name).hdr.txt"
  $hc = "$dir\data\p-$($e.name).code.txt"
  $ec = "$dir\data\p-$($e.name).err.txt"
  $args2 = "-sS -D `"$hh`" -o `"$hb`" -w `"%{http_code}`" --max-time 90 -X POST `"$u`" -H `"Accept: application/json, text/event-stream`""
  if ($sess) { $args2 += " -H `"Mcp-Session-Id: $sess`"" }
  if ($tk) { $args2 += " -H `"Authorization: Bearer $tk`"" }
  $args2 += " -H `"Content-Type: application/json`" --data-binary `"@$rf`""
  cmd /c "curl.exe $args2 > `"$hc`" 2> `"$ec`""
  $sc = (Get-Content $hc -Raw -ErrorAction SilentlyContinue)
  $sz = (Get-Item $hb -ErrorAction SilentlyContinue).Length
  $txt = ''
  if ($sz -gt 0) {
    $txt = (Get-Content $hb -Raw)
    if ($txt -match '(?m)^data:\s*(\{.*)$') { $txt = $Matches[1] }
    $txt = ($txt -replace '\s+', ' ')
    if ($txt.Length -gt 420) { $txt = $txt.Substring(0, 420) + '...' }
  }
  $err = (Get-Content $ec -Raw -ErrorAction SilentlyContinue)
  Write-Output "== $($e.name) [$($e.method)$($e.tag)] HTTP=$sc bytes=$sz"
  if ($txt) { Write-Output "   $txt" }
  if ($err) { Write-Output "   ERR: $err" }
  $sh = Get-Content $hh -ErrorAction SilentlyContinue | Where-Object { $_ -match '(?i)^(mcp-session-id|www-authenticate)' }
  if ($sh) { Write-Output "   HDR: $(($sh | ForEach-Object { $_.Trim() }) -join ' | ')" }
}