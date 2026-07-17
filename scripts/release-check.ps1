param([switch]$PASRank)

$ErrorActionPreference = "Stop"
Set-Location (Resolve-Path (Join-Path $PSScriptRoot ".."))
$failed = $false

function Check([string]$Name, [scriptblock]$Action) {
    try {
        & $Action | Out-Null
        Write-Host "[PASS] $Name" -ForegroundColor Green
    } catch {
        $script:failed = $true
        Write-Host "[FAIL] $Name - $($_.Exception.Message)" -ForegroundColor Red
    }
}

Check "Docker Compose config" { docker compose --env-file .env.docker config --quiet; if ($LASTEXITCODE) { throw "compose config failed" } }
Check "Docker Compose PA-SRank profile config" { docker compose --env-file .env.docker --profile pa-srank config --quiet; if ($LASTEXITCODE) { throw "compose profile config failed" } }
Check "MySQL healthy" { if ((docker inspect --format '{{.State.Health.Status}}' vulnloc-system-mysql-1) -ne "healthy") { throw "mysql is not healthy" } }
Check "Backend healthy" { if ((docker inspect --format '{{.State.Health.Status}}' vulnloc-system-backend-1) -ne "healthy") { throw "backend is not healthy" } }
Check "Frontend running" { if ((docker inspect --format '{{.State.Running}}' vulnloc-system-frontend-1) -ne "true") { throw "frontend is not running" } }
Check "Backend live" { $r = Invoke-RestMethod http://localhost:8000/api/health/live; if ($r.status -ne "ok") { throw "unexpected live response" } }
Check "Backend ready" { $r = Invoke-RestMethod http://localhost:8000/api/health/ready; if ($r.status -ne "ready") { throw "unexpected ready response" } }
Check "System info" { $r = Invoke-RestMethod http://localhost:8000/api/system/info; if ($r.system_version -ne "1.0.0") { throw "unexpected system version" }; if (-not $PASRank -and $r.services.pa_srank.status -notin @("unavailable", "not_installed")) { throw "default mode must not claim PA-SRank is ready" } }
Check "Frontend HTTP 200" { $r = Invoke-WebRequest http://localhost:8080/system-info -UseBasicParsing; if ($r.StatusCode -ne 200) { throw "frontend returned $($r.StatusCode)" } }

if ($PASRank) {
    Check "PA-SRank runtime healthy" { if ((docker inspect --format '{{.State.Health.Status}}' vulnloc-system-pasrank-runtime-1) -ne "healthy") { throw "runtime is not healthy" } }
    Check "PA-SRank runtime ready" { docker compose --env-file .env.docker exec -T pasrank-runtime python -c "import urllib.request; urllib.request.urlopen('http://localhost:8090/health/ready')"; if ($LASTEXITCODE) { throw "runtime ready failed" } }
    Check "PA-SRank system metadata" { $r = Invoke-RestMethod http://localhost:8000/api/system/info; if ($r.services.pa_srank.status -ne "ready" -or -not $r.services.pa_srank.smoke_test_passed) { throw "PA-SRank is not genuinely ready" } }
}

if ($failed) { Write-Host "Release check failed." -ForegroundColor Red; exit 1 }
Write-Host "All release checks passed. No containers or volumes were removed." -ForegroundColor Green
