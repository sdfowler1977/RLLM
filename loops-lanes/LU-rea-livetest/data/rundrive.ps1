param(
  [string]$InFile = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest\data\rllm-stdin.jsonl',
  [string]$OutBase = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest\data\rllm-run',
  [string]$StateDir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest\data\rllm-state',
  [int]$TimeoutSec = 120
)
$ErrorActionPreference = 'Continue'
$dir = 'C:\Users\Public\RLLM\loops-lanes\LU-rea-livetest'
$exe = "$dir\data\RLLM-Desktop.exe"
$root = $dir
$state = "$StateDir\state.bin"
$key = "$StateDir\key"
$out = "$OutBase.out.txt"
$err = "$OutBase.err.txt"
if (Test-Path $out) { Remove-Item $out -Force }
if (Test-Path $err) { Remove-Item $err -Force }
$p = Start-Process -FilePath $exe -ArgumentList '--stdio','--root',$root,'--state',$state,'--key',$key `
  -RedirectStandardInput $InFile -RedirectStandardOutput $out -RedirectStandardError $err `
  -NoNewWindow -PassThru
if (-not $p.WaitForExit($TimeoutSec*1000)) {
  Write-Output 'TIMEOUT - killing'
  $p.Kill()
}
Write-Output ('EXIT=' + $p.ExitCode)
Write-Output ('OUTBYTES=' + (Get-Item $out -ErrorAction SilentlyContinue).Length)
Write-Output ('ERRBYTES=' + (Get-Item $err -ErrorAction SilentlyContinue).Length)