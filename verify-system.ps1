# ==============================================================================
# TUM-OpenSIEM End-to-End System Verification Script
# Verifies live backend status, auth, ingestion, PII masking, Sigma detection,
# WORM ledger persistence, and forensic query counts (fails closed on errors).
# ==============================================================================

param(
    [string]$BaseUrl = $(if ($env:SIEM_URL) { $env:SIEM_URL.TrimEnd('/') } else { "http://localhost:5200" }),
    [string]$Username = $(if ($env:SIEM_USERNAME) { $env:SIEM_USERNAME } else { "admin" }),
    [string]$Password = $env:SIEM_PASSWORD
)

$ErrorActionPreference = 'Stop'

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host " TUM-OpenSIEM System Verification Suite" -ForegroundColor Cyan
Write-Host " Target Base URL: $BaseUrl" -ForegroundColor Cyan
Write-Host "==============================================================================`n" -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($Password)) {
    Write-Error "Credentials required: pass -Password or set `$env:SIEM_PASSWORD before running verify-system.ps1."
    exit 1
}

# Step 1: Health & Engine Check
Write-Host "[STEP 1] Checking Core Engine Status on $BaseUrl/api/status..." -ForegroundColor Yellow
try {
    $status = Invoke-RestMethod -Uri "$BaseUrl/api/status" -TimeoutSec 5
    Write-Host "  [OK] Engine Name:          $($status.engine)" -ForegroundColor Green
    Write-Host "  [OK] Engine Version:       $($status.version)" -ForegroundColor Green
    Write-Host "  [OK] Active Sigma Rules:   $($status.activeSigmaRules) Rules" -ForegroundColor Green
    Write-Host "  [OK] Cryptographic Chain:  Intact = $($status.chainIntact)" -ForegroundColor Green
    Write-Host "  [OK] Current Merkle Root:  $($status.globalMerkleRoot)" -ForegroundColor Green

    if (-not $status.chainIntact) {
        Write-Error "Cryptographic WORM chain integrity check returned false."
        exit 1
    }
    if ([int]$status.activeSigmaRules -lt 1) {
        Write-Error "Expected at least 1 active Sigma rule, got $($status.activeSigmaRules)."
        exit 1
    }
} catch {
    Write-Error "Failed to verify $BaseUrl/api/status: $_"
    exit 1
}

# Step 2: Role-Based Authentication & Token Issue
Write-Host "`n[STEP 2] Authenticating as '$Username'..." -ForegroundColor Yellow
$authBody = @{ username = $Username; password = $Password } | ConvertTo-Json
$auth = Invoke-RestMethod -Uri "$BaseUrl/api/auth/login" -Method Post -Body $authBody -ContentType "application/json" -TimeoutSec 5
if ([string]::IsNullOrWhiteSpace($auth.token)) {
    Write-Error "Authentication succeeded without returning a bearer token."
    exit 1
}
$token = $auth.token
Write-Host "  [OK] Authenticated User:   $($auth.user.fullName) ($($auth.user.role))" -ForegroundColor Green

# Step 3: Injecting Live Attack & Verifying PII Masking + Sigma Detection
Write-Host "`n[STEP 3] Ingesting SQLi test event with sensitive Thai National ID..." -ForegroundColor Yellow
# Must pass the Thai Modulo-11 checksum: the sanitizer (correctly) leaves invalid IDs alone.
$rawNationalId = "1100500123451"
# A caller can fix the marker (CI greps the container ledger for it afterwards).
$marker = if ($env:SIEM_VERIFY_MARKER) { $env:SIEM_VERIFY_MARKER } else { "verify-" + [Guid]::NewGuid().ToString("N").Substring(0, 8) }
$testEvent = @{
    eventName = "HTTP.EXPLOIT.SQLI"
    clientIp = "185.220.101.5"
    httpMethod = "POST"
    requestPath = "/api/v1/checkout"
    payloadSanitized = "POST /api/v1/checkout marker=$marker user=admin UNION SELECT * FROM accounts-- citizen_id=$rawNationalId"
} | ConvertTo-Json

$headers = @{ Authorization = "Bearer $token" }
$ingestRes = Invoke-RestMethod -Uri "$BaseUrl/api/logs/ingest" -Method Post -Body $testEvent -ContentType "application/json" -Headers $headers -TimeoutSec 5

if ([string]::IsNullOrWhiteSpace($ingestRes.logId) -or [string]::IsNullOrWhiteSpace($ingestRes.tamperProofHash)) {
    Write-Error "Ingestion response missing logId or tamperProofHash."
    exit 1
}
if ([int]$ingestRes.piiRedacted -lt 1) {
    Write-Error "PII masking assertion failed: expected piiRedacted >= 1, got $($ingestRes.piiRedacted)."
    exit 1
}
if ([int]$ingestRes.sigmaMatchesCount -lt 1) {
    Write-Error "Sigma detection assertion failed: expected sigmaMatchesCount >= 1 for SQLi payload, got $($ingestRes.sigmaMatchesCount)."
    exit 1
}

Write-Host "  [OK] Event Ingested ID:    $($ingestRes.logId)" -ForegroundColor Green
Write-Host "  [OK] PII Redacted Count:   $($ingestRes.piiRedacted)" -ForegroundColor Green
Write-Host "  [OK] Risk Score:           $($ingestRes.riskScore) / 100 ($($ingestRes.severityBand))" -ForegroundColor Green
Write-Host "  [OK] Sigma Matches:        $($ingestRes.sigmaMatchesCount)" -ForegroundColor Green
Write-Host "  [OK] Tamper Hash:          $($ingestRes.tamperProofHash)" -ForegroundColor Green

# Step 4: Physical Disk Ledger Inspection (if running locally)
Write-Host "`n[STEP 4] Checking local WORM Disk Ledger files (if present)..." -ForegroundColor Yellow
$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$candidateLogDirs = @(
    (Join-Path $repoRoot "Tum.Siem.Server\tum_logs"),
    (Join-Path $repoRoot "Tum.Siem.Server\bin\Release\net8.0\tum_logs"),
    (Join-Path $repoRoot "Tum.Siem.Server\bin\Debug\net8.0\tum_logs")
)
$inspectedDisk = $false
foreach ($logDir in $candidateLogDirs) {
    if (Test-Path $logDir) {
        $latestFile = Get-ChildItem -Path $logDir -Filter "*.jsonl" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latestFile) {
            $inspectedDisk = $true
            $lastLine = Get-Content -Path $latestFile.FullName -Tail 1
            if ($lastLine -match [regex]::Escape($rawNationalId)) {
                Write-Error "Unmasked Thai National ID found in local WORM ledger file '$($latestFile.FullName)'!"
                exit 1
            }
            Write-Host "  [OK] Verified masked disk record in $($latestFile.FullName) ($($latestFile.Length) bytes)" -ForegroundColor Green
            break
        }
    }
}
if (-not $inspectedDisk) {
    Write-Host "  [INFO] No local tum_logs/*.jsonl directory found (normal for remote or containerized targets)." -ForegroundColor Gray
}

# Step 5: Query Engine Verification & Redaction Check
Write-Host "`n[STEP 5] Verifying Forensic Event Query (query=$marker)..." -ForegroundColor Yellow
# The query store (e.g. ClickHouse) is fed asynchronously from the ledger: allow it a short catch-up window.
# Wait for this run's own event (its logId), not any older event that shares a fixed marker.
# QueryLogsRequest binds "query" (an unknown key such as "q" would be ignored and run "*"); the quoted marker is one
# free-text term matched against the payload.
$queryUri = "$BaseUrl/api/logs/query?query=$([Uri]::EscapeDataString('"' + $marker + '"'))"
$deadline = (Get-Date).AddSeconds(45)
do {
    $queryRes = Invoke-RestMethod -Uri $queryUri -Headers $headers -TimeoutSec 5
    $currentHits = @($queryRes.items | Where-Object { $_.logId -eq $ingestRes.logId })
    if ($currentHits.Count -ge 1) { break }
    Start-Sleep -Seconds 2
} while ((Get-Date) -lt $deadline)
if ($currentHits.Count -lt 1) {
    Write-Error "Query engine assertion failed: event $($ingestRes.logId) (marker '$marker') not returned; totalMatched=$($queryRes.totalMatched)."
    exit 1
}

$serializedResults = $queryRes | ConvertTo-Json -Depth 6
if ($serializedResults -match [regex]::Escape($rawNationalId)) {
    Write-Error "PII leakage detected: raw National ID '$rawNationalId' returned in query results!"
    exit 1
}

Write-Host "  [OK] Scanned Items:        $($queryRes.totalScanned)" -ForegroundColor Green
Write-Host "  [OK] Matched Items:        $($queryRes.totalMatched) (raw PII absent)" -ForegroundColor Green
Write-Host "  [OK] Scan Latency:         $($queryRes.executionDurationMs) ms" -ForegroundColor Green

Write-Host "`n==============================================================================" -ForegroundColor Green
Write-Host " VERIFICATION PASSED: Status, Auth, PII Masking, Sigma, and Query checks OK." -ForegroundColor Green
Write-Host "==============================================================================`n" -ForegroundColor Green
