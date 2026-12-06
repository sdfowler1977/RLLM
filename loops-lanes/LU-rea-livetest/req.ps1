$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$o = Get-Content -Raw (Join-Path $lane 'data\tools.json') | ConvertFrom-Json
$lines = foreach ($t in ($o.result.tools | Sort-Object name)) {
  $req = @()
  if ($t.inputSchema.required) { $req = @($t.inputSchema.required) }
  $props = @()
  if ($t.inputSchema.properties) { $props = @($t.inputSchema.properties.PSObject.Properties | ForEach-Object { $_.Name }) }
  "$($t.name)`tREQ=[$($req -join ',')]`tPROP=[$($props -join ',')]"
}
Set-Content -Path (Join-Path $lane 'data\tool-args.txt') -Value $lines -Encoding UTF8
Write-Host "wrote $($lines.Count) lines"