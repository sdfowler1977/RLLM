$ErrorActionPreference = 'Stop'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
# A known valid 1x1 PNG. Use it for both before and after (identical) to prove the
# server accepts, decodes and hashes uploaded inline bytes.
$b64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=='
$bytes = [Convert]::FromBase64String($b64)
$sha = ([System.Security.Cryptography.SHA256]::Create()).ComputeHash($bytes)
$shaHex = ($sha | ForEach-Object { $_.ToString('x2') }) -join ''
$len = $bytes.Length
Write-Output ("PNG decoded bytes=" + $len + " sha256=" + $shaHex)

function Shot($d, $l) {
  return (@{sha256=$d; bytes=$l; media_type='image/png'; data_base64=$b64} | ConvertTo-Json -Compress)
}
$req = '{"jsonrpc":"2.0","id":5001,"method":"tools/call","params":{"name":"compare_web_screenshots","arguments":{"before":' + (Shot $shaHex $len) + ',"after":' + (Shot $shaHex $len) + '}}}'
Set-Content -Path "$dir\data\req-screenshots.json" -Value $req -NoNewline -Encoding utf8
Write-Output ("WROTE req-screenshots.json len=" + $req.Length)