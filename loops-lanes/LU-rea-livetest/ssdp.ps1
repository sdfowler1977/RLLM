param([string]$IfAddress = '192.168.4.55', [int]$WaitMs = 5000, [string]$St = 'ssdp:all')
$local = [System.Net.IPAddress]::Parse($IfAddress)
$group = [System.Net.IPAddress]::Parse('239.255.255.250')
$s = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
$s.Bind((New-Object System.Net.IPEndPoint($local, 0)))
$s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
$s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::MulticastTimeToLive, 2)
$s.SetSocketOption([System.Net.Sockets.SocketOptionName]::DontFragment, $true)
$s.ExclusiveAddressUse = $false
$moin = [System.Net.Sockets.MulticastOption]::new($group, $local)
$s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::AddMembership, $moin)
$msg = "M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 2`r`nST: $St`r`n`r`n"
$bytes = [System.Text.Encoding]::ASCII.GetBytes($msg)
$null = $s.SendTo($bytes, (New-Object System.Net.IPEndPoint($group, 1900)))
$s.ReceiveTimeout = $WaitMs
$count = 0
$seen = @{}
$bytes2 = New-Object byte[] 4096
while ($true) {
  $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
  try { $n = $s.ReceiveFrom($bytes2, [ref]$ep) } catch { break }
  $count++
  $body = [System.Text.Encoding]::ASCII.GetString($bytes2, 0, $n)
  $loc = (@($body -split "`r`n" | Where-Object { $_ -match '^(LOCATION|SERVER):' }) -join ' | ')
  if ($seen.ContainsKey($loc)) { continue }
  $seen[$loc] = $true
  Write-Output "FROM $($ep.Address):$($ep.Port) :: $loc"
}
$s.Close()
Write-Output "responses=$count unique=$($seen.Count)"