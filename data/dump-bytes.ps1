$ErrorActionPreference = 'Stop'
$raw = [System.IO.File]::ReadAllText('C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt\data\probe-edge.in.jsonl')
$lines = $raw -split "`n"
for ($i = 2; $i -le 5; $i++) {
    $l = $lines[$i]
    $b = [System.Text.Encoding]::UTF8.GetBytes($l)
    Write-Output ("IDX {0} len={1} first={2} last=0x{3:x}" -f $i, $l.Length, $l.Substring(0, [Math]::Min(40, $l.Length)), $b[$b.Length - 1])
}
$target = $lines[4]
$tb = [System.Text.Encoding]::UTF8.GetBytes($target)
Write-Output ("LINE idx4 hex (first 60 bytes):")
Write-Output ((($tb | Select-Object -First 60 | ForEach-Object { $_.ToString('x2') }) -join ' '))