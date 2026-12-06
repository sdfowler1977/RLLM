$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
function Load($name) {
  $raw = Get-Content -Raw (Join-Path $lane "data\p-$name.body.txt")
  if ($raw -match '(?m)^data:\s*(\{.*)$') { $raw = $Matches[1] }
  $o = $raw | ConvertFrom-Json
  if ($o.result.structuredContent) { return $o.result.structuredContent }
  return ($o.result.content[0].text | ConvertFrom-Json)
}
$bo = Load 'r3-binary-overview'
Write-Output ($bo.raw_result | ConvertTo-Json -Depth 8 -Compress)
Write-Output "---- procedures ----"
$lp = Load 'f1-list-procedures'
$lp.raw_result.symbols | ForEach-Object { "$($_.address) $($_.name) size=$($_.size) kind=$($_.kind)" }
Write-Output "---- limitations ----"
($lp.limitations | ConvertTo-Json -Depth 5 -Compress)