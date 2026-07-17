$ErrorActionPreference = "Stop"
Set-Location (Resolve-Path (Join-Path $PSScriptRoot ".."))

$summary = Invoke-RestMethod http://localhost:8000/api/dashboard/summary
$projects = Invoke-RestMethod http://localhost:8000/api/projects?limit=200
$rankings = @()
$scans = @()
foreach ($project in $projects) {
    $rankingResponse = Invoke-RestMethod "http://localhost:8000/api/projects/$($project.id)/rankings?limit=200"
    $scanResponse = Invoke-RestMethod "http://localhost:8000/api/projects/$($project.id)/scans?limit=200"
    $rankings += @($rankingResponse.items)
    $scans += @($scanResponse.items)
}

$latestScan = $scans | Sort-Object created_at -Descending | Select-Object -First 1
$latestSimple = $rankings | Where-Object ranker_type -eq "simple-risk" | Sort-Object created_at -Descending | Select-Object -First 1
$latestVuln = $rankings | Where-Object { $_.ranker_type -eq "pa-srank" -and $_.task_type -eq "vulnerability" } | Sort-Object created_at -Descending | Select-Object -First 1
$latestPatch = $rankings | Where-Object { $_.ranker_type -eq "pa-srank" -and $_.task_type -eq "patch" } | Sort-Object created_at -Descending | Select-Object -First 1

Write-Host "VulnLoc 1.0.0 Demo Status"
Write-Host "Projects: $($summary.project_count)"
Write-Host "Source files: $($summary.source_file_count)"
Write-Host "Functions: $($summary.function_count)"
Write-Host "Latest Semgrep: $(if ($latestScan) { "#$($latestScan.id) $($latestScan.status) findings=$($latestScan.finding_count)" } else { 'none' })"
Write-Host "Latest SimpleRiskRanker: $(if ($latestSimple) { "#$($latestSimple.id) $($latestSimple.status)" } else { 'none' })"
Write-Host "Latest PA-SRank vulnerability: $(if ($latestVuln) { "#$($latestVuln.id) $($latestVuln.status)" } else { 'none' })"
Write-Host "Latest PA-SRank patch: $(if ($latestPatch) { "#$($latestPatch.id) $($latestPatch.status)" } else { 'none' })"
docker compose --env-file .env.docker ps
if ($LASTEXITCODE) { exit 1 }
