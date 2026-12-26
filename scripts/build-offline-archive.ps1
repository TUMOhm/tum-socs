# TUM-OpenSIEM Offline Container Archive Builder
$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$stagingDir = Join-Path $scriptDir ".appliance_staging"
$linuxDistDir = Join-Path $repoRoot "dist\linux-x64"

if (-not (Test-Path (Join-Path $linuxDistDir "Tum.Siem.Server"))) {
    Write-Error "Compiled Linux x64 server binary not found at '$linuxDistDir\Tum.Siem.Server'. Publish first with: dotnet publish Tum.Siem.Server/Tum.Siem.Server.csproj -c Release -r linux-x64 -o dist/linux-x64"
    exit 1
}

Write-Host "Creating staging directory: $stagingDir" -ForegroundColor Cyan
if (Test-Path $stagingDir) {
    Remove-Item -Recurse -Force $stagingDir
}
New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stagingDir "clickhouse") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stagingDir "rules") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stagingDir "server") | Out-Null

# Copy Docker manifests from repository root
Copy-Item (Join-Path $repoRoot "Dockerfile") $stagingDir
Copy-Item (Join-Path $repoRoot "docker-compose.yml") $stagingDir

# Copy baseline Sigma detection rules
$rulesDir = Join-Path $repoRoot "rules"
Copy-Item -Recurse (Join-Path $rulesDir "*") (Join-Path $stagingDir "rules")
$sigmaRulesCount = (Get-ChildItem -File -Recurse $rulesDir).Count

# Copy compiled Linux x64 server runtime (full published framework-dependent or self-contained payload, including wwwroot SPA)
Copy-Item -Recurse -Force (Join-Path $linuxDistDir "*") (Join-Path $stagingDir "server")

# ClickHouse schema initialization script (aligned with ClickHouseSinkAdapter.BuildSchemaDefinitionSql)
$initSchemaSql = @"
CREATE DATABASE IF NOT EXISTS tum_siem;

CREATE TABLE IF NOT EXISTS tum_siem.tum_security_logs (
    log_id String,
    timestamp DateTime64(3, 'UTC'),
    event_name LowCardinality(String),
    category LowCardinality(String),
    severity LowCardinality(String),
    application_name LowCardinality(String),
    environment LowCardinality(String),
    user_id Nullable(String),
    client_ip String,
    request_path Nullable(String),
    http_method LowCardinality(Nullable(String)),
    status_code Nullable(Int32),
    execution_duration_ms Float64,
    payload_sanitized String,
    pii_redacted_count UInt32,
    tamper_proof_hash FixedString(64),
    previous_entry_hash FixedString(64),
    merkle_root FixedString(64),
    correlation_id String,
    standard_action LowCardinality(String),
    defense_mode LowCardinality(String),
    compliance_flags UInt32,
    attributes Map(String, String),
    INDEX payload_ngram lowerUTF8(payload_sanitized) TYPE ngrambf_v1(3, 65536, 3, 0) GRANULARITY 4,
    INDEX idx_client_ip lowerUTF8(client_ip) TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4,
    INDEX idx_user_id lowerUTF8(ifNull(user_id, '')) TYPE tokenbf_v1(16384, 3, 0) GRANULARITY 4,
    INDEX idx_correlation_id correlation_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_event_name_ngram lowerUTF8(event_name) TYPE ngrambf_v1(3, 8192, 2, 0) GRANULARITY 4,
    INDEX idx_request_path_ngram lowerUTF8(ifNull(request_path, '')) TYPE ngrambf_v1(3, 16384, 2, 0) GRANULARITY 4
) ENGINE = ReplacingMergeTree()
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (timestamp, log_id)
TTL toDateTime(timestamp) + INTERVAL 90 DAY DELETE;
"@
$initSchemaSql | Out-File -FilePath (Join-Path $stagingDir "clickhouse\init-schema.sql") -Encoding utf8

# ClickHouse sink config template (supply password via Siem__Storage__ClickHouse__Password env var at runtime)
$clickhouseConfig = @"
{
  "Siem": {
    "Storage": {
      "ClickHouse": {
        "Endpoint": "http://clickhouse:8123",
        "Database": "tum_siem",
        "Table": "tum_security_logs",
        "Username": "tum_admin",
        "AllowInsecureTransport": true,
        "BatchSize": 5000
      }
    }
  }
}
"@
$clickhouseConfig | Out-File -FilePath (Join-Path $stagingDir "clickhouse\clickhouse-sink-config.json") -Encoding utf8

# Package manifest
$releaseTimestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$manifestJson = @"
{
  "name": "tum-opensiem-appliance-offline",
  "version": "2.0.1",
  "releaseDate": "$releaseTimestamp",
  "description": "TUM-OpenSIEM Enterprise Appliance Offline Bundle",
  "components": {
    "tum-siem-appliance": {
      "image": "ghcr.io/tumohm/tum-opensiem:2.0.1",
      "runtime": "dotnet-8.0-aspnet-bookworm-slim",
      "ports": ["5200:5200", "514:5514/udp", "514:5514/tcp"],
      "binary": "server/Tum.Siem.Server"
    },
    "clickhouse-sink": {
      "image": "clickhouse/clickhouse-server:24.3-alpine",
      "ports": ["8123:8123", "9000:9000"],
      "database": "tum_siem",
      "table": "tum_security_logs"
    }
  },
  "sigmaRulesCount": $sigmaRulesCount,
  "webConsole": "bundled in server/wwwroot (authenticated React SPA)"
}
"@
$manifestJson | Out-File -FilePath (Join-Path $stagingDir "manifest.json") -Encoding utf8

$targetArchive = Join-Path $scriptDir "tum-opensiem-appliance-offline.tar.gz"
Write-Host "Compressing offline appliance archive with tar -> $targetArchive" -ForegroundColor Cyan

Set-Location $scriptDir
& tar -czvf $targetArchive -C $stagingDir .

if (Test-Path $targetArchive) {
    $archiveSizeMb = [math]::Round((Get-Item $targetArchive).Length / 1MB, 2)
    Write-Host "[SUCCESS] Created offline archive: $targetArchive ($archiveSizeMb MB)" -ForegroundColor Green
    Remove-Item -Recurse -Force $stagingDir
} else {
    Write-Host "[ERROR] Failed to generate $targetArchive" -ForegroundColor Red
    exit 1
}
