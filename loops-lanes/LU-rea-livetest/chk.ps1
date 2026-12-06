$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
function Load($name) {
  $raw = Get-Content -Raw (Join-Path $lane "data\p-$name.body.txt")
  if ($raw -match '(?m)^data:\s*(\{.*)$') { $raw = $Matches[1] }
  $o = $raw | ConvertFrom-Json
  if ($o.result.structuredContent) { return $o.result.structuredContent }
  return ($o.result.content[0].text | ConvertFrom-Json)
}
$lp = Load 'f1-list-procedures'
$syms = @($lp.raw_result.symbols)
Write-Output "procedures=$($syms.Count)"
Write-Output "has_main=$(@($syms | Where-Object { $_.name -eq 'main' }).Count)"
Write-Output "names_containing_main=$(@($syms | Where-Object { $_.name -match 'main' }).Name -join ',')"
$ss = Load 'f1-search-strings'
$big = $ss.PSObject.Properties | ForEach-Object { [pscustomobject]@{ n = $_.Name; l = (($_.Value | ConvertTo-Json -Depth 12 -Compress) + '').Length } } | Sort-Object l -Descending | Select-Object -First 4
Write-Output "search_strings biggest props: $(($big | ForEach-Object { "$($_.n)=$($_.l)" }) -join ' ')"