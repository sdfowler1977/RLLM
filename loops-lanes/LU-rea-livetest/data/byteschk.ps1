$ErrorActionPreference = 'Continue'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$t = Get-Content "$dir\data\tools.json" -Raw | ConvertFrom-Json
$tools = $t.result.tools
Write-Output ("TOTAL TOOLS = " + $tools.Count)

Write-Output "`n### inspect_with_objdump schema ###"
$o = $tools | Where-Object { $_.name -eq 'inspect_with_objdump' }
Write-Output ($o.inputSchema | ConvertTo-Json -Depth 20 -Compress)

Write-Output "`n### Tools with a property that could carry inline bytes/content ###"
$hits = @()
foreach ($tool in $tools) {
  $props = $tool.inputSchema.properties
  if ($null -eq $props) { continue }
  foreach ($p in $props.PSObject.Properties) {
    $pn = $p.Name.ToLower()
    $pv = $p.Value
    $enc = $pv.contentEncoding
    if ($pn -match '^(content|bytes|data|base64|file_content|inline|payload_bytes|raw)$' -or $enc -eq 'base64') {
      $hits += ($tool.name + " -> " + $p.Name + " (type=" + $pv.type + " enc=" + $enc + ")")
    }
  }
}
if ($hits.Count -eq 0) { Write-Output "NONE FOUND" } else { $hits | ForEach-Object { Write-Output $_ } }

Write-Output "`n### Tool names suggesting upload/ingest/write/capture ###"
$tools | Where-Object { $_.name -match 'upload|ingest|paste|write|store|save|import|attach' } | ForEach-Object { Write-Output $_.name }