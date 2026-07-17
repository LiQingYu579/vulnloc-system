param(
    [string]$ApiBase = "http://localhost:8000/api",
    [switch]$RunSemgrep,
    [switch]$RunRanking
)
$ErrorActionPreference = "Stop"
$zip = Join-Path $PSScriptRoot "..\examples\demo-vulnerable-project.zip"
& (Join-Path $PSScriptRoot "create-demo-zip.ps1") -OutputPath $zip
Invoke-RestMethod "$ApiBase/health/ready" | Out-Null
$projects = Invoke-RestMethod "$ApiBase/projects"
$project = $projects | Where-Object { $_.name -eq "Stage 9 Demo Project" } | Select-Object -First 1
if (-not $project) {
    $project = Invoke-RestMethod "$ApiBase/projects" -Method Post -ContentType "application/json" -Body (@{
        name = "Stage 9 Demo Project"; description = "Dashboard, audit event, and explainable report demo"
    } | ConvertTo-Json)
}
$upload = curl.exe -sS -f -X POST -F "file=@$zip;type=application/zip" "$ApiBase/projects/$($project.id)/upload"
if ($LASTEXITCODE -ne 0) { throw "Demo ZIP upload failed" }
Invoke-RestMethod "$ApiBase/projects/$($project.id)/functions/extract" -Method Post | Out-Null
$scan = $null
if ($RunSemgrep) { $scan = Invoke-RestMethod "$ApiBase/projects/$($project.id)/scans/semgrep" -Method Post }
if ($RunRanking) {
    $body = @{ top_k = 10; use_static_scan = [bool]$scan; scan_task_id = if ($scan) { $scan.id } else { $null } } | ConvertTo-Json
    Invoke-RestMethod "$ApiBase/projects/$($project.id)/rankings/simple" -Method Post -ContentType "application/json" -Body $body | Out-Null
}
Write-Host "Demo project ready: $ApiBase/projects/$($project.id)"
