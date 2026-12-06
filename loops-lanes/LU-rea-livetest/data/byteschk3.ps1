$ErrorActionPreference = 'Continue'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$t = Get-Content "$dir\data\tools.json" -Raw | ConvertFrom-Json
$tools = $t.result.tools
foreach ($tool in $tools) {
  $json = ($tool | ConvertTo-Json -Depth 25 -Compress)
  if ($json -match 'base64') {
    Write-Output ("### " + $tool.name)
    # show each base64 context
    foreach ($m in [regex]::Matches($json,'.{60}base64.{60}')) {
      Write-Output ("   ..." + $m.Value + "...")
    }
  }
}