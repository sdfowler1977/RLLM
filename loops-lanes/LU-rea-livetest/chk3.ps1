$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
function Load($name) {
  $raw = Get-Content -Raw (Join-Path $lane "data\p-$name.body.txt")
  if ($raw -match '(?m)^data:\s*(\{.*)$') { $raw = $Matches[1] }
  $o = $raw | ConvertFrom-Json
  if ($o.result.structuredContent) { return $o.result.structuredContent }
  return ($o.result.content[0].text | ConvertFrom-Json)
}
$ln = Load 'f1-list-names'
$syms = @($ln.raw_result.symbols)
Write-Output "names_total=$($syms.Count)"
Write-Output "kinds=$((@($syms | Group-Object kind | ForEach-Object { "$($_.Name):$($_.Count)" }) -join ' '))"
Write-Output "has_main=$(@($syms | Where-Object { $_.name -eq 'main' }).Count)"
Write-Output "main_entry=$($syms | Where-Object { $_.name -match 'main' } | Select-Object -First 5 | ForEach-Object { "$($_.address) $($_.name) $($_.kind)" })"