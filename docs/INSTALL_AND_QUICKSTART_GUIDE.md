> [!WARNING]
> **Status: `DEPRECATED` (Unverified Target Paths & Performance Claims — [`RFC-DOCS-001`](RFC-DOCS-001.md))**  
> This historical document references non-existent packaging paths (`setup-product/tum-socs/`, `stress-test-report.json`) and uncertified `50,000 - 100,000 EPS` claims lacking multi-hour disk-flushed soak verification under `EI-VS v2.0.0 Rule 5`.  
> Please use [`README.md`](../README.md), [`DEVELOPMENT_SETUP.md`](development/DEVELOPMENT_SETUP.md), [`TESTING.md`](development/TESTING.md), and [`README-PLATFORMS.md`](../README-PLATFORMS.md) instead.

# TUM OpenSIEM — Turnkey SIEM & SOC Appliance Quickstart Guide (Historical)
**Product**: TUM OpenSIEM Enterprise Suite v2.0.0  
**Target Environment**: Windows 10/11 (Desktop App), Ubuntu 22.04 LTS / RHEL 9 (Docker Appliance), Kubernetes 1.28+ (Helm)  
**Performance Tier**: 50,000 – 100,000 EPS High-Throughput Ingestion (ClickHouse columnar storage)

---

## 1. Package Contents
```
setup-product/tum-socs/
├── desktop-app/                          # Standalone Windows Electron Desktop Application
│   ├── TUM-OpenSIEM.exe                  # Pre-packaged 238MB desktop executable
│   ├── resources/
│   └── locales/
├── docker-appliance/                     # Turnkey Containerized SOC Appliance
│   ├── docker-compose.yml                # ClickHouse + Vector + TUM-SIEM all-in-one stack
│   ├── Dockerfile                        # Multi-stage security-hardened container spec
│   └── compose-test.ps1                  # Appliance validation test script
├── helm/                                 # Production Kubernetes Deployment
│   └── tum-opensiem/                     # Helm v3 chart (ClickHouse statefulset, SIEM deployments)
├── stress-test/                          # Ingestion & Soak Stress Test Suite
│   ├── stress-test-50k-eps.mjs           # 50,000 EPS sustained load generator
│   ├── run-24h-stress-test.ps1           # 24-hour soak runner with memory leak checks
│   └── stress-test-report.json           # Validated benchmark results
├── smoke-test.ps1                        # Standalone smoke test & verification script
└── INSTALL_AND_QUICKSTART_GUIDE.md       # This document
```

---

## 2. Installation & Quickstart

### Method A: Standalone Windows Operator Desktop App
1. Navigate to `desktop-app/`:
   ```powershell
   cd D:\TUM\setup-product\tum-socs\desktop-app
   ```
2. Double-click or execute `TUM-OpenSIEM.exe`.
3. The SIEM Operator Dashboard will open immediately without requiring local Node.js or .NET runtimes.

### Method B: All-in-One Docker Appliance
1. Navigate to `docker-appliance/`:
   ```bash
   cd D:/TUM/setup-product/tum-socs/docker-appliance
   ```
2. Start the cluster:
   ```bash
   docker compose up -d
   ```
3. Verify cluster health:
   - Web HUD: `http://localhost:5000`
   - Syslog Ingestion: `udp://0.0.0.0:514`
   - ClickHouse Native: `tcp://localhost:9000`

### Method C: Offline Container Image Export & Loading
To deploy on an air-gapped / sovereign government network without internet:
1. Export image from build host:
   ```bash
   docker save tum-opensiem:latest | gzip > tum-opensiem-offline.tar.gz
   ```
2. Import image on target machine:
   ```bash
   docker load < tum-opensiem-offline.tar.gz
   docker compose up -d
   ```

### Method D: Enterprise Kubernetes (Helm)
```bash
helm upgrade --install tum-siem ./helm/tum-opensiem --namespace tum-security --create-namespace
```

### Verification Smoke Test
Run the turnkey package smoke test:
```powershell
cd D:\TUM\setup-product\tum-socs
powershell -ExecutionPolicy Bypass -File .\smoke-test.ps1
```

---

## 3. One-Command Appliance Self-Diagnostics (`--diagnose`)

Operators can verify appliance readiness and troubleshoot storage, clock, TLS, WORM ledger, control-plane, and listener health with a single command—without inspecting raw container logs.

### Local / In-Container Self-Check
Run directly against the server binary using the container or host configuration:
```bash
dotnet Tum.Siem.Server.dll --diagnose
```

Emit machine-readable JSON (for CI, Ansible, or monitoring scripts):
```bash
dotnet Tum.Siem.Server.dll --diagnose --json
```

### Remote Running Appliance Check
Query a live appliance's administrator endpoint (`GET /api/diagnostics`, gated by the `settings:read` RBAC permission):
```bash
export TUM_SIEM_TOKEN="<admin-bearer-token>"
dotnet Tum.Siem.Server.dll --diagnose --url https://<siem-host>:5200
```
For a self-signed or private-CA HTTPS endpoint add `--ca-cert <pem>` or `--cert-sha256 <hex>` (`--insecure` is not supported), and `--json` for raw JSON output. Either option without an `https://` URL (from `--url` or `TUM_SIEM_DIAGNOSE_URL`) is a usage error (exit code 2), never a local run.

### Checks Performed & Exit Codes
- **ClickHouse** (`clickhouse.connectivity`, `clickhouse.disk`, `clickhouse.ttl`): verifies HTTP connectivity, disk used/free space from `system.disks`, and table TTL parity against `Siem:Storage:ClickHouse:RetentionDays` and `OtTelemetryRetentionDays` from `system.tables` (only deletion rules on the appliance's `timestamp` column count; a conditional, non-day, or other-column deletion rule fails as unverifiable). Disk thresholds compare the exact usage, not the one-decimal display value.
- **NTP Clock** (`clock.ntp`): runs a bounded SNTP v4 query against `Siem:NtpServerHost` (default thresholds: warn > 1000 ms, fail > 5000 ms; configurable via `Siem:Diagnostics:ClockWarnSkewMs` / `ClockFailSkewMs`). Reports `warn` when unconfigured.
- **TLS Certificates & CRLs** (`tls.https`, `tls.syslog`, `tls.crl`): checks configured HTTPS, Syslog mTLS (port 6514), and additional certificate files (`Siem:Diagnostics:AdditionalCertificates`) for expiry (`< 30d` warn, `< 7d` / expired fail), SAN hostname coverage, and offline X.509 chain building against `Siem:Diagnostics:CustomCaBundlePath` or the system trust store (`Siem:Syslog:TlsClientCaPath` is used only for sender CRLs). The HTTPS certificate must permit server authentication and have its private key in a PKCS#12 file or at `KeyPath`. Verifies CRLs only when a CRL path or URL is configured; otherwise reports `skipped`, except that Syslog mutual TLS with `Siem:Syslog:TlsClientCaPath` but no `TlsClientCrlPath` is reported as `warn` (sender revocation is never checked), even when other CRLs pass. A trusted Syslog sender CA with no CRL in the Syslog CRL file is reported as `warn`. When the Syslog settings cannot be read, `tls.syslog` is reported as an unverified `warn`, not as disabled. `Siem:Diagnostics:ExpectedHostName` overrides each endpoint's own host for SAN checks.
- **WORM Ledger** (`worm.ledger`): checks that the ledger directory exists, is writable by the process, and passes the cached SHA-256 Merkle chain integrity verifier within a bounded wait.
- **PostgreSQL Control Plane** (`control_plane.postgres`): probes database connectivity when `ConnectionStrings:AppDatabase` is configured; otherwise reports `skipped`.
- **Listener Ports** (`listeners.ports`): verifies configured Syslog UDP/TCP/TLS, SNMP Trap, and HTTP/HTTPS + OTLP (`/v1/logs`) bindings. Listener settings that cannot be read (for example a non-numeric port) fail this check in local mode. `Siem:Diagnostics:OtlpEnabled=false` only skips the OTLP check, so OTLP is then reported as unverified, not disabled.
- **Diagnostics Configuration** (`diagnostics.config`): appears only when a `Siem:Diagnostics` value cannot be read; it fails, and the other checks run with default thresholds and timeouts.

**CLI Exit Codes:**
- `0`: all checks passed (warnings and skipped optional checks are allowed).
- `1`: one or more checks failed, or the remote endpoint returned an error.
- `2`: invalid command-line arguments.

### Web Console Diagnostics & Day-0 Quick-Start Checklist
Administrators with `settings:read` can also open **Settings -> Diagnostics** (`?section=diagnostics`) in the Web Console to run on-demand diagnostics with status colors and remediation hints, and track the 5-step **Day-0 Quick-Start Checklist** (*Stack healthy* -> *First test log received* -> *Agent enrolled* -> *Sigma detection fired* -> *Dashboard shows data*), derived live from real backend endpoints.
