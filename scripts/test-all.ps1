$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root "backend"
$Python = Join-Path $Backend ".venv\Scripts\python.exe"
$MigrationDb = Join-Path ([System.IO.Path]::GetTempPath()) ("vulnloc-migration-" + [guid]::NewGuid().ToString("N") + ".db")
if (-not (Test-Path $Python)) { throw "缺少 backend/.venv" }
Push-Location $Backend
try {
    & $Python -m pip check
    & $Python -m pytest -q
    $env:DATABASE_URL = "sqlite:///" + ($MigrationDb -replace "\\", "/")
    & $Python -m alembic upgrade head
    & $Python -m alembic downgrade base
    & $Python -m alembic upgrade head
} finally {
    Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue
    if (Test-Path $MigrationDb) { Remove-Item -LiteralPath $MigrationDb -Force }
    Pop-Location
}
Push-Location (Join-Path $Root "frontend")
try {
    npm.cmd ci
    npm.cmd run build
} finally { Pop-Location }
