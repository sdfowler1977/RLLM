param([string]$Prefix = '192.168.5.', [int]$First = 1, [int]$Last = 254, [int[]]$Ports = @(8001), [int]$TimeoutMs = 250)
function Test-Port([string]$ip, [int]$port, [int]$ms) {
  $c = New-Object System.Net.Sockets.TcpClient
  try { if ($c.BeginConnect($ip, $port, $null, $null).AsyncWaitHandle.Wait($ms)) { return $true } } catch { }
  $c.Close()
  return $false
}
foreach ($p in $Ports) {
  for ($i = $First; $i -le $Last; $i++) {
    $ip = "$Prefix$i"
    if (Test-Port $ip $p $TimeoutMs) { Write-Output "$ip`t$p`tOPEN" }
  }
}