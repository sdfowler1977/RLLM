$ErrorActionPreference = 'Continue'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
foreach ($f in @('tools.json','tools.raw.json')) {
  $p = "$dir\data\$f"
  if (Test-Path $p) {
    $raw = Get-Content $p -Raw
    $b64 = ([regex]::Matches($raw,'base64')).Count
    $ce = ([regex]::Matches($raw,'contentEncoding')).Count
    Write-Output ($f + " len=" + $raw.Length + " base64=" + $b64 + " contentEncoding=" + $ce)
  } else {
    Write-Output ($f + " MISSING")
  }
}
$t = Get-Content "$dir\data\tools.json" -Raw | ConvertFrom-Json
$tools = $t.result.tools
foreach ($name in @('import_evidence_bundle','import_managed_reconstruction')) {
  $tool = $tools | Where-Object { $_.name -eq $name }
  Write-Output ("### " + $name)
  Write-Output ($tool.inputSchema | ConvertTo-Json -Depth 20 -Compress)
}