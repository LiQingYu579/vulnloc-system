param(
    [string]$OutputPath = (Join-Path $PSScriptRoot "..\examples\demo-vulnerable-project.zip")
)
$source = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\examples\demo-vulnerable-project"))
$target = [System.IO.Path]::GetFullPath($OutputPath)
if (-not (Test-Path -LiteralPath $source -PathType Container)) { throw "Demo source directory not found: $source" }
if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
Compress-Archive -Path (Join-Path $source "*") -DestinationPath $target -CompressionLevel Optimal
Write-Host "Demo ZIP created: $target"
