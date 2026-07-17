$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Write-Warning "此操作将永久删除 MySQL 数据与上传源码卷。"
$answer = Read-Host "输入 RESET 确认"
if ($answer -cne "RESET") { Write-Host "已取消"; exit 0 }
Push-Location $Root
try { docker compose down -v } finally { Pop-Location }
