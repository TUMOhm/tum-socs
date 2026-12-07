# Security Architecture (`IMPLEMENTED` Core Controls)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [EI-VS v2.0.0 Rule 2 & Rule 3](../../GEMINI.md)

---

## 1. Defense-in-Depth Layers

| Layer | Control | Implementation Reference | Status |
| :--- | :--- | :--- | :--- |
| **Transport (Edge / Kestrel)** | TLS 1.2 / TLS 1.3 minimum enforced; `TUM_REQUIRE_TLS=true` fails start-up unless every listening URL (`ASPNETCORE_URLS`/`--urls` and each `Kestrel:Endpoints:*:Url`) is `https://` (a mixed `http://;https://` list is rejected) and the cert/key files exist. | `Tum.Siem.Server/Extensions/TlsBoundary.cs`, `TlsBoundaryTests.cs` | `IMPLEMENTED` |
| **ClickHouse Network Isolation** | Helm renders a NetworkPolicy allowing ingress to the embedded ClickHouse (8123, 9000) only from this release's SIEM pods (`networkPolicy.enabled`, needs an enforcing CNI); Docker Compose publishes 8123/9000 on `127.0.0.1` only. | `deploy/helm/tum-opensiem/templates/clickhouse-networkpolicy.yaml`, `docker-compose.yml` | `IMPLEMENTED` |
| **Downstream Columnar Transport** | Rejects cleartext `http://` ClickHouse credentials to external hosts (even with `AllowInsecureTransport=true`) and requires explicit private opt-in for non-loopback cluster `http://`. | `ClickHouseStorageOptions`, `ClickHouseSinkAdapter` (CWE-319) | `IMPLEMENTED` |
| **CORS & Rate Limiting** | Wildcard `*` CORS explicitly stripped; `FixedWindow` rate limiter (`auth-endpoint-limit`, default `60/min`) protects anonymous auth/OIDC endpoints (`429 ProblemDetails`). | `Tum.Siem.Server/Extensions/ServiceCollectionExtensions.cs` | `IMPLEMENTED` |
| **Exception Hygiene** | RFC 7807 Problem Details without internal stack-trace exposure in Production; upstream store outages return explicit `503 Service Unavailable`. | `GlobalExceptionMiddleware.cs` | `IMPLEMENTED` |
| **Outward SSRF Protection** | Metadata IPs (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `fd00:ec2::254`) & unverified outbound endpoints blocked in Alert Channels, AI Analyzer, and Cloud Connectors. | `AiThreatAnalyzerService`, `AlertChannelManagerService`, `CloudConnectorsService` | `IMPLEMENTED` |
| **Container Hardening** | Non-root user `tumsiem`, `bookworm-slim`, `DOTNET_EnableDiagnostics=0`, unprivileged Syslog port `5514`, automated `Trivy` & `CodeQL` scans in CI. | `Dockerfile`, `.github/workflows/security.yml` | `IMPLEMENTED` |
| **Syslog Plaintext Transport** | Syslog UDP/TCP listens unauthenticated by protocol (`RFC 5426`/`6587`); must be isolated on trusted internal network segments or fronted by TLS stunnel/VPN. | `SyslogListenerOptions` | `IMPLEMENTED` *(network isolation required)* |
| **Hardware Biometrics / FIPS HSM** | No HSM/FIPS 140-3 hardware cryptographic validation exists in this codebase. | — | `PLANNED` |
