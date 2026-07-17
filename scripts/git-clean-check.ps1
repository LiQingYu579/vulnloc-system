$ErrorActionPreference = "Stop"
Set-Location (Resolve-Path (Join-Path $PSScriptRoot ".."))
$failed = $false

function Fail([string]$Message) { $script:failed = $true; Write-Host "[FAIL] $Message" -ForegroundColor Red }
function Pass([string]$Message) { Write-Host "[PASS] $Message" -ForegroundColor Green }

$forbiddenDirectories = @(".git", "local-test", ".venv", "node_modules", "dist")
$foundDirectories = Get-ChildItem -Force -Directory -Recurse | Where-Object { $_.Name -in $forbiddenDirectories } | Select-Object -ExpandProperty FullName
if ($foundDirectories) { Fail "Forbidden directories: $($foundDirectories -join ', ')" } else { Pass "No forbidden directories detected" }

$forbiddenFiles = Get-ChildItem -Force -File -Recurse | Where-Object {
    $_.Name -in @(".env", ".env.docker") -or $_.Extension -in @(".db", ".sqlite", ".sqlite3", ".zip", ".log", ".pkl", ".pickle", ".pt", ".pth")
}
if ($forbiddenFiles) { Fail "Forbidden files: $(($forbiddenFiles.FullName) -join ', ')" } else { Pass "No environment, database, archive, log, or model asset files detected" }

$largeFiles = Get-ChildItem -Force -File -Recurse | Where-Object { $_.Length -gt 10MB } | Select-Object -ExpandProperty FullName
if ($largeFiles) { Fail "Files over 10 MiB: $($largeFiles -join ', ')" } else { Pass "No files over 10 MiB" }

if ($failed) { exit 1 }
Write-Host "Git delivery check passed. This script made no changes." -ForegroundColor Green
