$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "未找到 Docker CLI" }
if (-not (Test-Path (Join-Path $Root ".env.docker"))) { throw "缺少 .env.docker，请从 .env.docker.example 复制并修改密码" }
Push-Location $Root
try { docker compose up -d --build } finally { Pop-Location }
