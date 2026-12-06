$ErrorActionPreference = 'Stop'
$lines = Get-Content 'C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt\data\probe-named.out.jsonl'
foreach ($line in $lines) {
    $obj = $line | ConvertFrom-Json
    if ($obj.id -eq 1) { continue }
    Write-Output ("===== id " + $obj.id + " =====")
    $outerIsError = $obj.result.isError
    $outerText = $obj.result.content[0].text
    # outerText is REA's own tools/call result JSON
    $rea = $outerText | ConvertFrom-Json
    Write-Output ("  outer isError = " + $outerIsError)
    Write-Output ("  REA inner isError = " + $rea.isError)
    Write-Output ("  REA inner top-level keys = " + (($rea.PSObject.Properties.Name) -join ','))
    Write-Output ("  REA inner has 'error' at top level = " + ($rea.PSObject.Properties.Name -contains 'error'))
    if ($rea.content) {
        $ct = $rea.content[0].text
        Write-Output ("  REA content[0].text (first 200) = " + $ct.Substring(0, [Math]::Min(200, $ct.Length)))
        try {
            $parsed = $ct | ConvertFrom-Json
            Write-Output ("  content[0].text parsed keys = " + (($parsed.PSObject.Properties.Name) -join ','))
            if ($parsed.PSObject.Properties.Name -contains 'error') {
                Write-Output ("  error.code = " + $parsed.error.code)
                Write-Output ("  error.category = " + $parsed.error.category)
                Write-Output ("  error.message = " + $parsed.error.message)
            }
        } catch {
            Write-Output ("  content[0].text not JSON: " + $_.Exception.Message)
        }
    }
}