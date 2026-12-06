param(
    [Parameter(Mandatory = $true)][string]$ExeFile,
    [Parameter(Mandatory = $true)][string]$OutFile
)
$ErrorActionPreference = 'Stop'
$wt = 'C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt'
$in = Join-Path $wt 'data\rea-batch.in.jsonl'
$key = Join-Path $wt 'data\mcp\key'
$state = Join-Path $wt 'data\mcp\state.bin'
$errFile = Join-Path (Split-Path $OutFile) ([System.IO.Path]::GetFileNameWithoutExtension($OutFile) + '.err.txt')
$env:REA_DATA_DIR = Join-Path $wt 'data\mcp\rea'

# A batch of real REA catalog tools, called through the rea gateway with no arguments.
# Read-only and device-free where possible, so the run mixes genuine successes with
# target_unavailable / invalid_request envelopes over transport-Ok.
$names = @(
    'inspect_analysis_settings', 'list_architectures', 'list_documents', 'list_bookmarks',
    'list_names', 'list_segments', 'list_strings', 'list_procedures', 'list_unknowns',
    'search_guidance', 'read_guidance_section', 'guided_workflows', 'current_document',
    'current_procedure', 'inspect_signal_decoders', 'export_build_environment',
    'discover_local_devices', 'list_adb_devices', 'inspect_apktool_client',
    'inspect_jeb_client', 'inspect_pcap_client', 'list_cutter_sessions',
    'demangle_swift', 'verify_reconstruction', 'get_navigation_context',
    'audit_release_exposure', 'search_strings', 'xrefs'
)
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"reatool-batch","version":"1"}}}')
$lines.Add('{"jsonrpc":"2.0","method":"notifications/initialized"}')
$id = 99
foreach ($name in $names) {
    $id += 1
    $lines.Add('{"jsonrpc":"2.0","id":' + $id + ',"method":"tools/call","params":{"name":"rea","arguments":{"name":"' + $name + '","arguments":{}}}}')
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($in, $lines, $utf8NoBom)

$proc = Start-Process -FilePath $ExeFile -ArgumentList @('--mcp', '--key', $key, '--state', $state) -RedirectStandardInput $in -RedirectStandardOutput $OutFile -RedirectStandardError $errFile -Wait -NoNewWindow -PassThru
Write-Output ("exit={0} out={1} err={2}" -f $proc.ExitCode, $OutFile, $errFile)