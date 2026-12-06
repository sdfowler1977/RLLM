$ErrorActionPreference = 'Continue'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$t = Get-Content "$dir\data\tools.json" -Raw | ConvertFrom-Json
$tools = $t.result.tools

Write-Output "### compare_web_screenshots full schema ###"
$c = $tools | Where-Object { $_.name -eq 'compare_web_screenshots' }
Write-Output ($c.inputSchema | ConvertTo-Json -Depth 30)

Write-Output "`n### Recursive scan: properties named *base64*/*bytes*/*content* at any depth ###"
function Walk($node, $path, $toolName) {
  if ($null -eq $node) { return }
  if ($node.PSObject.Properties['properties']) {
    foreach ($p in $node.properties.PSObject.Properties) {
      $pn = $p.Name.ToLower()
      if ($pn -match 'base64|bytes|content') {
        $ptype = $p.Value.type
        Write-Output ($toolName + " : " + $path + $p.Name + " (type=" + $ptype + ")")
      }
      Walk $p.Value ($path + $p.Name + ".") $toolName
    }
  }
  if ($node.PSObject.Properties['items']) { Walk $node.items $path $toolName }
}
foreach ($tool in $tools) {
  Walk $tool.inputSchema "" $tool.name
}