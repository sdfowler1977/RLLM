param(
  [Parameter(Mandatory = $true)][string]$Path
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $Path)) {
  Write-Error "Signature check could not find $Path"
  exit 1
}
$signature = Get-AuthenticodeSignature -FilePath $Path
if ($null -eq $signature.SignerCertificate) {
  Write-Output "unsigned"
  exit 0
}
Write-Output "signed"
exit 0