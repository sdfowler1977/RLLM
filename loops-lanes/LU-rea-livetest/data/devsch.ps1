$ErrorActionPreference = 'Continue'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$t = Get-Content "$dir\data\tools.json" -Raw | ConvertFrom-Json
$tools = $t.result.tools
foreach ($name in @('device_http_request','device_tcp_exchange','device_udp_exchange','discover_local_devices','inspect_elf_notes')) {
  $tool = $tools | Where-Object { $_.name -eq $name }
  if ($tool) {
    Write-Output ("### " + $name)
    Write-Output ($tool.inputSchema | ConvertTo-Json -Depth 20 -Compress)
    Write-Output ""
  } else {
    Write-Output ("### " + $name + " NOT FOUND")
  }
}