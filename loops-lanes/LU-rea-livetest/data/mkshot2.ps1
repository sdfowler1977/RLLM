$ErrorActionPreference = 'Stop'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
Add-Type -AssemblyName System.Drawing

function Make-Png([int]$r,[int]$g,[int]$b) {
  $bmp = New-Object System.Drawing.Bitmap 4,4
  $rect = New-Object System.Drawing.Rectangle 0,0,4,4
  foreach ($y in 0..3) { foreach ($x in 0..3) { $bmp.SetPixel($x,$y,[System.Drawing.Color]::FromArgb($r,$g,$b)) } }
  $ms = New-Object System.IO.MemoryStream
  $bmp.Save($ms,[System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
  $bytes = $ms.ToArray(); $ms.Dispose()
  $sha = (([System.Security.Cryptography.SHA256]::Create()).ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join ''
  return @{ b64=[Convert]::ToBase64String($bytes); sha=$sha; len=$bytes.Length }
}

$red = Make-Png 255 0 0
$blu = Make-Png 0 0 255
Write-Output ("RED  len=" + $red.len + " sha=" + $red.sha)
Write-Output ("BLU  len=" + $blu.len + " sha=" + $blu.sha)

function Shot($o) { return (@{sha256=$o.sha; bytes=$o.len; media_type='image/png'; data_base64=$o.b64} | ConvertTo-Json -Compress) }
$req = '{"jsonrpc":"2.0","id":5002,"method":"tools/call","params":{"name":"compare_web_screenshots","arguments":{"before":' + (Shot $red) + ',"after":' + (Shot $blu) + '}}}'
[System.IO.File]::WriteAllText("$dir\data\req-screenshots2.json", $req, (New-Object System.Text.UTF8Encoding($false)))
Write-Output ("WROTE req-screenshots2.json len=" + $req.Length)