param([string]$In = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest\data\tools.raw.json')
$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$txt = Get-Content -Raw $In
$i = $txt.IndexOf('{"jsonrpc"')
if ($i -lt 0) { $i = $txt.IndexOf('{') }
$json = $txt.Substring($i)
Set-Content -Path (Join-Path $lane 'data\tools.json') -Value $json -Encoding UTF8
$o = $json | ConvertFrom-Json
$tools = $o.result.tools
Write-Host "count=$($tools.Count)"
Write-Host "nextCursor=$($o.result.nextCursor)"
$lines = foreach ($t in ($tools | Sort-Object name)) { "$($t.name)" }
Set-Content -Path (Join-Path $lane 'data\tools.names.txt') -Value $lines -Encoding UTF8
$withDesc = foreach ($t in ($tools | Sort-Object name)) { "$($t.name)`t$($t.title)" }
Set-Content -Path (Join-Path $lane 'data\tools.titles.txt') -Value $withDesc -Encoding UTF8
$slim = foreach ($t in $tools) { [pscustomobject]@{ n=$t.name; d=$t.description } }
Set-Content -Path (Join-Path $lane 'data\tools.slim.json') -Value ($slim | ConvertTo-Json -Depth 4) -Encoding UTF8
Write-Host "wrote data\tools.json, tools.names.txt, tools.titles.txt, tools.slim.json"