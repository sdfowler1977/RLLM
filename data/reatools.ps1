param(
    [string]$ExeFile = 'C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt\output\desktop\RLLM-Desktop.exe',
    [string]$OutFile = 'C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt\data\all-out.jsonl'
)
$ErrorActionPreference = 'Stop'
$wt = 'C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt'
$in = Join-Path $wt 'data\reatools.in.jsonl'
$key = Join-Path $wt 'data\mcp\key'
$state = Join-Path $wt 'data\mcp\state.bin'
$errFile = Join-Path (Split-Path $OutFile) ([System.IO.Path]::GetFileNameWithoutExtension($OutFile) + '.err.txt')

# The REA core (rea_native) keeps its scratch data under REA_DATA_DIR.
$env:REA_DATA_DIR = Join-Path $wt 'data\mcp\rea'

# Every request id, in order. Generic (non-rea) tools land on ids 4,9,10,11,13,14.
# rea failure cases: (a) id 8, (b) id 15, (c) id 12, (d) id 16, (e) id 17,
# (f1) id 18 decompile_all invalid_request, (f2) id 19 binary_overview target_unavailable,
# (g) id 21 schema unknown name, (h) id 22 call_arguments Err.
# rea genuine successes: action list/catalog/schema ids 5,6,7 and named id 20.
$lines = @(
'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"reatool-proof","version":"1"}}}'
'{"jsonrpc":"2.0","method":"notifications/initialized"}'
'{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"connections","arguments":{}}}'
'{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"agent_task","arguments":{}}}'
'{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rea","arguments":{"action":"list"}}}'
'{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"rea","arguments":{"action":"catalog"}}}'
'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"rea","arguments":{"action":"schema","name":"binary_overview"}}}'
'{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"rea","arguments":{}}}'
'{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"apk_unpack","arguments":{}}}'
'{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"apk_read_strings","arguments":{}}}'
'{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"apk_edit_string","arguments":{}}}'
'{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"rea","arguments":{"action":"schema"}}}'
'{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"apk_verify","arguments":{}}}'
'{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"apk_align","arguments":{}}}'
'{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"rea","arguments":"a bare string, not an object"}}'
'{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"rea","arguments":{"action":"frobnicate"}}}'
'{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"rea","arguments":{"name":"no_such_rea_tool","arguments":{}}}}'
'{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"rea","arguments":{"name":"decompile_all","arguments":{}}}}'
'{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"rea","arguments":{"name":"binary_overview","arguments":{}}}}'
'{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"rea","arguments":{"name":"inspect_analysis_settings","arguments":{}}}}'
'{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"rea","arguments":{"action":"schema","name":"no_such_tool"}}}'
'{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"rea","arguments":{"name":"decompile_all","arguments":"not json"}}}'
)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($in, $lines, $utf8NoBom)

$proc = Start-Process -FilePath $ExeFile -ArgumentList @('--mcp', '--key', $key, '--state', $state) -RedirectStandardInput $in -RedirectStandardOutput $OutFile -RedirectStandardError $errFile -Wait -NoNewWindow -PassThru
Write-Output ("exit={0} out={1} err={2}" -f $proc.ExitCode, $OutFile, $errFile)