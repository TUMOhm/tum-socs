# TUM-OpenSIEM Appliance Startup Script
# Architecture: All-in-One SIEM + ClickHouse Columnar Sink
$ErrorActionPreference = "Stop"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " TUM-OpenSIEM Enterprise Appliance Launcher" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
Set-Location $repoRoot

$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue

if ($null -ne $dockerCmd) {
    if (-not (Test-Path (Join-Path $repoRoot ".env"))) {
        if ([string]::IsNullOrWhiteSpace($env:CLICKHOUSE_PASSWORD) -or [string]::IsNullOrWhiteSpace($env:TUM_ADMIN_PASSWORD)) {
            Write-Error "CLICKHOUSE_PASSWORD and TUM_ADMIN_PASSWORD must be set when '$repoRoot\.env' does not exist. Copy .env.example to .env or set both environment variables before launching."
            exit 1
        }
    }

    Write-Host "[INFO] Docker detected. Starting services from $repoRoot\docker-compose.yml..." -ForegroundColor Cyan
    docker compose up -d

    if ($LASTEXITCODE -eq 0) {
        Write-Host "==========================================================" -ForegroundColor Green
        Write-Host " [SUCCESS] TUM-OpenSIEM Appliance Stack is Running!" -ForegroundColor Green
        Write-Host "==========================================================" -ForegroundColor Green
        Write-Host " - Web HUD / REST API   : http://localhost:5200 (login: admin)" -ForegroundColor Cyan
        Write-Host " - Syslog Ingestion     : udp://localhost:514 / tcp://localhost:514 (container :5514)" -ForegroundColor Cyan
        Write-Host " - ClickHouse HTTP Query: http://localhost:8123" -ForegroundColor Cyan
        Write-Host " - ClickHouse Native    : tcp://localhost:9000" -ForegroundColor Cyan
    } else {
        Write-Host "[ERROR] Failed to start docker compose stack." -ForegroundColor Red
        exit $LASTEXITCODE
    }
} else {
    Write-Host "[WARN] Docker engine is not detected on this host PATH." -ForegroundColor Yellow
    Write-Host "To view the standalone UI preview (offline prototype), launch:" -ForegroundColor Cyan
    Write-Host "       $(Join-Path $repoRoot 'hallmark-console\launch-console.cmd')" -ForegroundColor White
    exit 1
}
