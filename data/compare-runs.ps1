$ErrorActionPreference = 'Stop'
$wt = 'C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt\data'
function Load-Run([string]$file) {
    $result = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($file)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $obj = $line | ConvertFrom-Json
        $result[[string]$obj.id] = $obj
    }
    return $result
}
$before = Load-Run (Join-Path $wt 'all-baseline.jsonl')
$after = Load-Run (Join-Path $wt 'all-postfix.jsonl')
Write-Output ('before keys: ' + ($before.Keys -join ','))
Write-Output ('after keys: ' + ($after.Keys -join ','))
foreach ($id in ($before.Keys | Sort-Object { [int]$_ })) {
    $b = $before.$id
    $a = $after.$id
    $bi = if ($null -ne $b.result.PSObject.Properties['isError']) { $b.result.isError } else { 'n/a' }
    $ai = if ($null -ne $a.result.PSObject.Properties['isError']) { $a.result.isError } else { 'n/a' }
    $bt = ''
    $at = ''
    if ($b.result.content) { $bt = [string]$b.result.content[0].text }
    if ($a.result.content) { $at = [string]$a.result.content[0].text }
    $same = if ($bt -ceq $at) { 'same-payload' } else { 'changed-payload' }
    $mark = if ([string]$bi -ceq [string]$ai) { 'unchanged' } else { 'CHANGED' }
    Write-Output ('id=' + $id + '  before isError=' + $bi + '  after isError=' + $ai + '  ' + $mark + '  ' + $same)
    Write-Output ('    before: ' + $bt.Substring(0, [Math]::Min(180, $bt.Length)).Replace("`r", ' ').Replace("`n", ' '))
    Write-Output ('    after : ' + $at.Substring(0, [Math]::Min(180, $at.Length)).Replace("`r", ' ').Replace("`n", ' '))
}