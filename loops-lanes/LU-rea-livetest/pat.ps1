$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$o = Get-Content -Raw (Join-Path $lane 'data\tools.json') | ConvertFrom-Json
$out = New-Object System.Text.StringBuilder
foreach ($t in $o.result.tools) {
  $s = $t.inputSchema | ConvertTo-Json -Depth 20 -Compress
  foreach ($m in [regex]::Matches($s, '"pattern":"((?:[^"\\]|\\.)*)"')) {
    $p = $m.Groups[1].Value
    if ($p -match '/') { [void]$out.AppendLine("$($t.name)`t$p") }
  }
}
Set-Content -Path (Join-Path $lane 'data\patterns-with-slash.txt') -Value $out.ToString() -Encoding UTF8
Write-Host $out.ToString()