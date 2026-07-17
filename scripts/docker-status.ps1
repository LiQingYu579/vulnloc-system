$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
    docker compose ps
    Write-Host "`nReadiness:"
    try { Invoke-RestMethod http://localhost:8000/api/health/ready | ConvertTo-Json } catch { Write-Warning $_.Exception.Message }
} finally { Pop-Location }
