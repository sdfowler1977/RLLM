param([Parameter(Mandatory=$true)][string]$Name, [string]$Expr)
$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$raw = Get-Content -Raw (Join-Path $lane "data\p-$Name.body.txt")
if ($raw -match '(?m)^data:\s*(\{.*)$') { $raw = $Matches[1] }
$o = $raw | ConvertFrom-Json
$inner = $null
if ($o.result.structuredContent) { $inner = $o.result.structuredContent }
elseif ($o.result.content) { $inner = ($o.result.content[0].text | ConvertFrom-Json) }
else { $inner = $o }
if ($Expr) { $v = Invoke-Expression $Expr } else { $v = $inner | ConvertTo-Json -Depth 12 }
$s = "$v"
if ($s.Length -gt 1200) { $s = $s.Substring(0, 1200) + ' ...[trunc]' }
Write-Output $s