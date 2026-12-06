param([string]$Log)
$lines = Get-Content $Log
$found = @{}
for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -notmatch '^warning') { continue }
    for ($j = $i + 1; $j -lt [Math]::Min($i + 4, $lines.Count); $j++) {
        if ($lines[$j] -match '-->\s*(\S+\.rs):') {
            $path = $Matches[1]
            if ($path -like '*RLLM\core*') {
                $key = ($lines[$i] -replace '^warning:\s*', '') + ' @ ' + ($path -replace '^.*\\RLLM\\', 'RLLM\')
                $found[$key] = $true
            }
            break
        }
    }
}
Write-Output ("unique RLLM-core warnings: " + $found.Count)
$found.Keys | Sort-Object