param(
  [Parameter(Mandatory=$true)][string]$Method,
  [string]$ParamsJson = '',
  [string]$Id = '1',
  [string]$SaveTo = '',
  [string]$SessionFile = '',
  [string]$Server = 'http://192.168.5.235:18757/mcp',
  [int]$Show = 1400,
  [string]$NoAuth = ''
)

$ErrorActionPreference = 'Stop'
$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
if (-not $SessionFile) { $SessionFile = Join-Path $lane 'data\session.txt' }
$token = (Get-Content -Raw (Join-Path $lane 'token.txt')).Trim()

function Send-Rpc {
  param($Body, $Headers, $Url)
  $h = @{}
  foreach ($k in $Headers.Keys) { $h[$k] = $Headers[$k] }
  try {
    $r = Invoke-WebRequest -Uri $Url -Method Post -Body $Body -Headers $h -TimeoutSec 180 -UseBasicParsing
    return @{ Status = [int]$r.StatusCode; Headers = $r.Headers; Body = $r.Content }
  } catch [System.Net.WebException] {
    $resp = $_.Exception.Response
    if ($resp -eq $null) { throw }
    $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
    $b = $sr.ReadToEnd(); $sr.Close()
    return @{ Status = [int]$resp.StatusCode; Headers = $resp.Headers; Body = $b }
  }
}

function Get-Hdr {
  param($H, [string]$Name)
  if ($H -eq $null) { return $null }
  try { $v = $H[$Name]; if ($v) { if ($v -is [array]) { return $v[0] } else { return $v } } } catch { }
  try { foreach ($k in $H.Keys) { if ($k -ieq $Name) { $v2 = $H[$k]; if ($v2 -is [array]) { return $v2[0] } else { return $v2 } } } } catch { }
  return $null
}

function Parse-Body {
  param($Body)
  $t = $Body.Trim()
  if ($t.StartsWith('{')) { return $t }
  $out = New-Object System.Text.StringBuilder
  foreach ($line in ($Body -split "`n")) {
    $l = $line.TrimEnd("`r")
    if ($l.StartsWith('data:')) { [void]$out.Append($l.Substring(5).Trim()) }
  }
  return $out.ToString()
}

$hdr = @{
  'Authorization' = "Bearer $token"
  'Content-Type'  = 'application/json'
  'Accept'        = 'application/json, text/event-stream'
}

$sid = $null
if (Test-Path $SessionFile) { $sid = (Get-Content -Raw $SessionFile).Trim() }

function New-Session {
  $p = '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"rea-livetest","version":"1.0.0"}}}'
  $r = Send-Rpc -Body $p -Headers $hdr -Url $Server
  $parsed = Parse-Body $r.Body
  $newsid = Get-Hdr $r.Headers 'Mcp-Session-Id'
  Write-Host "INIT status=$($r.Status) session=$newsid"
  if ($newsid) { Set-Content -Path $SessionFile -Value $newsid -NoNewline }
  return $newsid
}

if (-not $sid) { $sid = New-Session }

$h2 = @{}
foreach ($k in $hdr.Keys) { $h2[$k] = $hdr[$k] }
if ($NoAuth) { $h2.Remove('Authorization') }
if ($sid) { $h2['Mcp-Session-Id'] = $sid }

if ($ParamsJson -eq '') { $paramsObj = '{}' } else { $paramsObj = $ParamsJson }
$body = '{"jsonrpc":"2.0"'
if ($Id -ne '') { $body += ",`"id`":$Id" }
$body += ",`"method`":`"$Method`",`"params`":$paramsObj}"

$resp = Send-Rpc -Body $body -Headers $h2 -Url $Server
$parsed = Parse-Body $resp.Body
$stamp = (Get-Date).ToString('o')
Write-Host "== $Method status=$($resp.Status) at=$stamp session=$sid"
if ($SaveTo) {
  $full = "HTTP $($resp.Status)`r`n"
  $full += "Content-Type: $($resp.Headers['Content-Type'])`r`n"
  $full += "Mcp-Session-Id: $(Get-Hdr $resp.Headers 'Mcp-Session-Id')`r`n"
  $full += "`r`n$($resp.Body)"
  Set-Content -Path $SaveTo -Value $full -Encoding UTF8
  Write-Host "saved=$SaveTo len=$($resp.Body.Length)"
}
if ($parsed.Length -gt $Show) { Write-Host $parsed.Substring(0, $Show) } else { Write-Host $parsed }
Write-Host "== end"