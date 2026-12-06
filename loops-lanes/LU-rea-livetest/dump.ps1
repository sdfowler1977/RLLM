param([Parameter(Mandatory=$true)][string]$Names, [string]$Out = '')
$lane = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$o = Get-Content -Raw (Join-Path $lane 'data\tools.json') | ConvertFrom-Json
$want = $Names.Split(',') | ForEach-Object { $_.Trim() }
$sb = New-Object System.Text.StringBuilder
foreach ($w in $want) {
  $t = $o.result.tools | Where-Object { $_.name -eq $w }
  if (-not $t) { [void]$sb.AppendLine("### $w : NOT FOUND"); continue }
  [void]$sb.AppendLine("### $($t.name)")
  [void]$sb.AppendLine("title: $($t.title)")
  [void]$sb.AppendLine("desc: $($t.description)")
  $s = $t.inputSchema | ConvertTo-Json -Depth 12 -Compress
  [void]$sb.AppendLine("schema: $s")
  if ($t.annotations) { [void]$sb.AppendLine("annotations: $($t.annotations | ConvertTo-Json -Depth 6 -Compress)") }
  if ($t.outputSchema) { [void]$sb.AppendLine("outputSchema: yes") }
  if ($t._meta) { [void]$sb.AppendLine("meta: $($t._meta | ConvertTo-Json -Depth 6 -Compress)") }
  [void]$sb.AppendLine("")
}
if ($Out) { Set-Content -Path $Out -Value $sb.ToString() -Encoding UTF8; Write-Host "wrote $Out" } else { Write-Host $sb.ToString() }