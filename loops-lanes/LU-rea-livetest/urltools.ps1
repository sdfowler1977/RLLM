$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$o = Get-Content -Raw (Join-Path $lane 'data\tools.json') | ConvertFrom-Json
$names = @('url', 'endpoint', 'host', 'cdp_endpoint', 'address', 'uri', 'target_url', 'base_url', 'ws_url')
$out = New-Object System.Text.StringBuilder
foreach ($t in $o.result.tools) {
  $props = $t.inputSchema.properties
  if (-not $props) { continue }
  foreach ($n in $names) {
    $p = $props.PSObject.Properties[$n]
    if ($p) {
      $sch = $p.Value | ConvertTo-Json -Depth 10 -Compress
      if ($sch.Length -gt 200) { $sch = $sch.Substring(0, 200) }
      [void]$out.AppendLine("$($t.name)`t$n`t$sch")
    }
  }
}
Set-Content -Path (Join-Path $lane 'data\url-taking-tools.txt') -Value $out.ToString() -Encoding UTF8
Write-Host "count=$(@($out.ToString() -split "`n").Count)"