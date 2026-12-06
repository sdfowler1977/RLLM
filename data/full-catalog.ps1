param(
    [Parameter(Mandatory = $true)][string]$ExeFile,
    [Parameter(Mandatory = $true)][string]$OutFile
)
$ErrorActionPreference = 'Stop'
$wt = 'C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt'
$in = Join-Path $wt 'data\full-catalog.in.jsonl'
$key = Join-Path $wt 'data\mcp\key'
$state = Join-Path $wt 'data\mcp\state.bin'
$errFile = Join-Path (Split-Path $OutFile) ([System.IO.Path]::GetFileNameWithoutExtension($OutFile) + '.err.txt')
$env:REA_DATA_DIR = Join-Path $wt 'data\mcp\rea'

# Every tool the live REA catalog advertises, taken from a previous "rea" action catalog
# capture (data\all-postfix.jsonl id 6), called through the rea gateway with no arguments.
$seed = Join-Path $wt 'data\all-postfix.jsonl'
$seedLine = [System.IO.File]::ReadAllLines($seed) | Where-Object { $_ -match '"id":6,' } | Select-Object -First 1
$catalog = ($seedLine | ConvertFrom-Json).result.content[0].text | ConvertFrom-Json
$names = @($catalog.tools | ForEach-Object { $_.name }) | Sort-Object -Unique

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"reatool-fullcatalog","version":"1"}}}')
$lines.Add('{"jsonrpc":"2.0","method":"notifications/initialized"}')
$id = 999
foreach ($name in $names) {
    $id += 1
    $escaped = $name.Replace('\', '\\').Replace('"', '\"')
    $lines.Add('{"jsonrpc":"2.0","id":' + $id + ',"method":"tools/call","params":{"name":"rea","arguments":{"name":"' + $escaped + '","arguments":{}}}}')
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($in, $lines, $utf8NoBom)
Write-Output ('tools=' + $names.Count)

$proc = Start-Process -FilePath $ExeFile -ArgumentList @('--mcp', '--key', $key, '--state', $state) -RedirectStandardInput $in -RedirectStandardOutput $OutFile -RedirectStandardError $errFile -Wait -NoNewWindow -PassThru
Write-Output ("exit={0} out={1} err={2}" -f $proc.ExitCode, $OutFile, $errFile)