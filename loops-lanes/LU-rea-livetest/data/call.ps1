param(
  [string]$ReqFile,
  [string]$OutBase,
  [string]$Url = 'http://192.168.5.235:18757/mcp',
  [string]$Session = '',
  [int]$MaxTime = 60,
  [string]$Token = 'NONE',
  [string]$Method = 'POST',
  [string]$GetUrl = ''
)
$ErrorActionPreference = 'Continue'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
if ($Token -eq 'NONE') { $Token = (Get-Content "$dir\token.txt" -Raw).Trim() }
$hdrs = "$dir\data\$OutBase.hdr.txt"
$body = "$dir\data\$OutBase.body.txt"
$code = "$dir\data\$OutBase.code.txt"
$cerr = "$dir\data\$OutBase.curlerr.txt"
$a = @()
$a += '-sS'
$a += "-D `"$(if($OutBase){$hdrs}else{'NUL'})`""
$a += "-o `"$(if($OutBase){$body}else{'NUL'})`""
$a += '-w "%{http_code}"'
$a += "--max-time $MaxTime"
$a += "-X $Method"
if ($GetUrl -ne '') { $a += "`"$GetUrl`"" } else { $a += "`"$Url`"" }
$a += '-H "Accept: application/json, text/event-stream"'
if ($Session -ne '') { $a += '-H "Mcp-Session-Id: ' + $Session + '"' }
if ($Token -eq '__NOTOKEN__') { $a += '-H "Authorization;"' }
else { $a += '-H "Authorization: Bearer ' + $Token + '"' }
if ($ReqFile -ne '') { $a += '-H "Content-Type: application/json"'; $a += '--data-binary "@' + $ReqFile + '"' }
$cmd = "curl.exe $a > `"$(if($OutBase){$code}else{'NUL'})`" 2> `"$cerr`""
cmd /c $cmd
$sc = if ($OutBase) { (Get-Content $code -Raw -ErrorAction SilentlyContinue) } else { '?' }
$saved = if ($OutBase) { (Get-Item $body -ErrorAction SilentlyContinue).Length } else { 0 }
Write-Output "HTTP=$sc bytes=$saved"
if ($OutBase) {
  $hh = Get-Content $hdrs -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(HTTP/|mcp-session-id|Mcp-Session-Id|content-type|Content-Type|allow|www-authenticate|Www-Authenticate)' }
  if ($hh) { Write-Output (($hh | ForEach-Object { $_.Trim() }) -join ' | ') }
  $ce = Get-Content $cerr -ErrorAction SilentlyContinue
  if ($ce) { Write-Output "CURLERR: $ce" }
}