$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$o = Get-Content -Raw (Join-Path $lane 'data\tools.json') | ConvertFrom-Json
$bare = @()
$typed = @()
foreach ($t in $o.result.tools) {
  $p = $t.inputSchema.properties
  if (-not $p) { continue }
  foreach ($prop in $p.PSObject.Properties) {
    $v = $prop.Value
    if ($v.type -eq 'object' -and -not $v.properties) {
      $bare += "$($t.name).$($prop.Name)"
    }
  }
}
Write-Output "bare_object_props=$($bare.Count)"
Write-Output ($bare -join "`n")