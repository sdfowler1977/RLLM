$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$raw = Get-Content -Raw (Join-Path $lane 'data\p-f1-search-strings.body.txt')
if ($raw -match '(?m)^data:\s*(\{.*)$') { $raw = $Matches[1] }
$o = $raw | ConvertFrom-Json
$inner = $o.result.structuredContent
$nr = @($inner.normalized_result)
Write-Output "scanned=$($inner.scanned) min_length=$($inner.min_length) count=$($nr.Count)"
Write-Output "first=$($nr[0] | ConvertTo-Json -Compress)"
Write-Output "glibc_hits=$(@($nr | Where-Object { $_ -match 'GLIBC' }).Count)"
Write-Output "scan_coverage=$($inner.scan_coverage | ConvertTo-Json -Compress -Depth 5)"