$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Backend = Join-Path $Root "backend"
$Python = Join-Path $Backend ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) { throw "缺少 backend/.venv，请先创建虚拟环境并安装 requirements.txt" }
Push-Location $Backend
try {
    & $Python -m alembic upgrade head
    & $Python -m uvicorn app.main:app --reload
} finally { Pop-Location }
