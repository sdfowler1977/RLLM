param(
    [Parameter(Mandatory = $true)][string]$BeforeFile,
    [Parameter(Mandatory = $true)][string]$AfterFile
)
$ErrorActionPreference = 'Stop'

function Load-Run([string]$file) {
    $result = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($file)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $obj = $line | ConvertFrom-Json
        $result[[string]$obj.id] = $obj
    }
    return $result
}

# Independent re-derivation of "is this payload an REA-level failure?" from the raw
# pre-fix bytes, so the verdict does not depend on the product's own detector.
function Envelope-Code([string]$text) {
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    try { $parsed = $text | ConvertFrom-Json } catch { return $null }
    if ($null -eq $parsed) { return $null }
    if ($parsed.PSObject.Properties['error']) {
        $e = $parsed.error
        if ($null -ne $e -and $e.PSObject.Properties['code']) { return [string]$e.code }
        if ($null -ne $e -and $e.PSObject.Properties['category']) { return [string]$e.category }
    }
    if ($parsed.PSObject.Properties['content']) {
        foreach ($item in $parsed.content) {
            if ($null -eq $item.text) { continue }
            $inner = Envelope-Code ([string]$item.text)
            if ($null -ne $inner) { return $inner }
        }
    }
    return $null
}

function Error-Key-Only([string]$text) {
    if ([string]::IsNullOrWhiteSpace($text)) { return $false }
    try { $parsed = $text | ConvertFrom-Json } catch { return $false }
    if ($null -eq $parsed) { return $false }
    if ($parsed.PSObject.Properties['error'] -and $null -eq (Envelope-Code $text)) { return $true }
    if ($parsed.PSObject.Properties['content']) {
        foreach ($item in $parsed.content) {
            if ($null -eq $item.text) { continue }
            if (Error-Key-Only ([string]$item.text)) { return $true }
        }
    }
    return $false
}

$before = Load-Run $BeforeFile
$after = Load-Run $AfterFile
$rows = 0
$fail = 0
$innerErrSeen = 0
$ambiguous = 0
$codes = @{}
foreach ($id in ($before.Keys | Sort-Object { [int]$_ })) {
    $b = $before.$id
    $a = $after.$id
    if ($null -eq $b.result -or $null -eq $a.result) { continue }
    $bt = ''
    if ($b.result.content) { $bt = [string]$b.result.content[0].text }
    $code = Envelope-Code $bt
    $innerErr = ($null -ne $b.result.PSObject.Properties['isError']) -and [bool]$b.result.isError
    if ($innerErr) { $innerErrSeen += 1 }
    $bi = if ($null -ne $b.result.PSObject.Properties['isError']) { [bool]$b.result.isError } else { $false }
    $ai = if ($null -ne $a.result.PSObject.Properties['isError']) { [bool]$a.result.isError } else { $false }
    $expected = if ($null -ne $code -or $innerErr) { $true } else { $false }
    if ($null -eq $code -and (Error-Key-Only $bt)) { $ambiguous += 1 }
    if ($null -ne $code) { $codes[$code] = 1 + $codes[$code] }
    $verdict = if ($ai -eq $expected) { 'ok' } else { 'MISMATCH' }
    if ($verdict -eq 'MISMATCH') { $fail += 1 }
    $rows += 1
    $at = ''
    if ($a.result.content) { $at = [string]$a.result.content[0].text }
    Write-Output ('id=' + $id + '  envelope=' + $(if ($null -ne $code) { $code } else { '-' }) + '  before isError=' + $bi + '  after isError=' + $ai + '  expected=' + $expected + '  ' + $verdict)
    Write-Output ('    after text: ' + $at.Substring(0, [Math]::Min(150, $at.Length)).Replace("`r", ' ').Replace("`n", ' '))
}
Write-Output ('cases=' + $rows + '  mismatches=' + $fail + '  inner-isError-true-observed=' + $innerErrSeen + '  error-key-without-code-or-category=' + $ambiguous)
Write-Output ('envelope codes: ' + (($codes.Keys | Sort-Object) | ForEach-Object { $_ + '=' + $codes[$_] }) -join ', ')