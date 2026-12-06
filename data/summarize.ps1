param([Parameter(Mandatory = $true)][string]$File)
Get-Content $File | ForEach-Object {
    $line = $_
    if ([string]::IsNullOrWhiteSpace($line)) { return }
    $o = $line | ConvertFrom-Json
    $id = $o.id
    if ($o.PSObject.Properties.Name -contains 'error') {
        Write-Output ("id={0}  ERROR code={1}  message={2}" -f $id, $o.error.code, $o.error.message)
        return
    }
    $r = $o.result
    if ($null -ne $r.PSObject.Properties['isError']) { $isError = $r.isError } else { $isError = '(no isError field)' }
    $text = ''
    if ($r.content) {
        $t = $r.content[0].text
        if ($t) { $text = $t.Substring(0, [Math]::Min(72, $t.Length)).Replace("`r", ' ').Replace("`n", ' ') }
    }
    Write-Output ("id={0}  isError={1}  text={2}" -f $id, $isError, $text)
}