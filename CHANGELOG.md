# Changelog

All notable changes to `TUM-OpenSIEM` (`TUMOhm/tum-socs`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.1.0] - 2026-12-26

### Added
- **Detection, Decoders & Threat Intelligence:**
  - Added 33 built-in declarative YAML/JSON decoder packs (`decoder-packs/`), **Decoder Studio** (`DecoderStudioController` / `DecoderStudioView`), and Suricata EVE JSON decoder support (verified on synthetic fixtures unless live-validated in production environments).
  - Expanded Sigma engine to 38 built-in rules (`rules/`), adaptive logsource routing (`Hybrid` / logsource index / Aho-Corasick prefilter), Sigma rule group toggles, `1 of` / `all of` / `N of` quantifiers, dynamic `Attributes` fallback, external Sigma rule loader, and Sigma Test & Explain dry-run tracing.
  - Added MISP / abuse.ch IOC feed matcher (`IocFeedService`), Falco eBPF alert adapter, YARA FIM agent scanner, and opt-in allowlist-only OS posture & socket collectors in `Tum.Siem.Agent` (with synthetic/test-double verification).
- **Telemetry, Receivers & Storage:**
  - Added OTLP HTTP/gRPC log receiver, SNMP trap receiver, and NetFlow v5/v9/IPFIX collector.
  - Added scoped read-only telemetry query API, JSON export, Global Threat Map with offline GeoIP, and Grafana Infinity dashboard presets.
  - Added ClickHouse TTL modification (`MODIFY TTL`), query pushdown optimizations, S3-compatible WORM archive export & DR drill tooling, and opt-in OT Hygiene visibility toggle.
- **Operations, Reporting & Identity:**
  - Redesigned Reports Center with Tiptap JSON AST rendering, Thai preset fonts, and scheduled Email/S3 delivery.
  - Added external notification channels, alert deduplication/suppression, one-liner agent installer with signed release manifest, and unified `2.1.0` release versioning across `.NET`, `Tum.Siem.Web`, Helm, Docker, and offline bundle manifests.
  - Added `CODE_OF_CONDUCT.md` enforcement contact referencing `SECURITY.md`, plus OSSF Scorecard and Dependabot CI workflows.

### Changed
- **Security Hardening & Isolation:**
  - Hardened RBAC, Sigma group DoA enforcement, tenant isolation across Compliance/SOAR/OIDC/Auth, OIDC signing key ACLs, and PII/secret redaction at ingestion and AI egress boundaries.
  - Hardened outbound HTTP SSRF/token protections (`CloudConnectors` and AI/OIDC clients), ZIP/syslog/query DoS bounds, and parameterized ClickHouse queries.
  - Resolved first-run admin bootstrap lockout, Helm upgrade secret/PVC handling, and Web Console CSP (`style-src 'self'`) compatibility.
- **SDK & Build Baseline:**
  - Standardized `.NET 8.0 LTS` SDK baseline on `8.0.428` (`global.json`) and updated `Dockerfile` metadata to accurately reflect OSS AGPLv3 licensing.

---

## [2.0.0] - 2026-11-29

### Added
- **Centralized Release Versioning (`Directory.Build.props`):** Added `<SiemReleaseVersion>` (`2.0.0` default) across `Tum.Siem.*` assemblies while preserving independent NuGet packaging (`1.0.0`) for `Tum.Log`, with dynamic version reporting in `StatusController` and `FileTracingController`.
- **Automated Release Pipeline (`.github/workflows/release.yml`):** Added tag-triggered (`v*`) and `workflow_dispatch` GitHub Actions release pipeline validating SemVer/prerelease semantics, building cross-platform binaries, packing `Tum.Log`, packaging Helm/Docker/offline release assets, pushing GHCR multi-platform container images, and publishing draft/prerelease GitHub Releases.
- **Persistent OIDC Token & Issuer State (`OidcProviderService`):** Persisted issued token identifiers and trusted issuers (`oidc_revoked_jtis.json`, `oidc_issued_issuers.json`) and enforced live local account activation checks in `BearerTokenAuthenticationHandler`.
- **Shared Outbound HTTP Security Guard (`OutboundHttpSecurity`):** Added DNS-pinning `ConnectCallback`, `AllowAutoRedirect = false`, `UseProxy = false`, and SSRF CIDR blocks (`169.254.0.0/16`, `0.0.0.0/8`, `100.100.100.200`, IPv6 ULA/link-local) shared by `AiThreatAnalyzerService` and `OidcFederationService`.
- **Attribution & Legal Documentation:** Added root [`NOTICE`](NOTICE), [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md), SPDX headers across eBPF source files, and AGPLv3 Section 13 network source availability notices in `Tum.Siem.Web`.

### Changed
- **Security Hardening & Auth/RBAC Controls:**
  - Enforced single-lock actor lookup and blocked delegated non-admin operators (`users:manage`) from modifying or resetting Administrator accounts, Admin group memberships, or high-privilege role assignments in `AuthService` and `UsersController`.
  - Disabled automatic cross-authority redirects in `SiemServerClient` and required TLS (`https://`) for non-loopback agent endpoints and remote AI API key requests (`AgentOptions`, `AiThreatAnalyzerService`).
  - Rate-limited anonymous `/api/status` calls with monotonic `Stopwatch`-cached integrity snapshots in `StatusController`.
  - Mapped `ControlPlanePersistenceException` to HTTP `503 Service Unavailable` in `GlobalExceptionMiddleware`.
  - Restricted `DatasetIngestionService.PurgeAllDataAsync` deletion scope exclusively to ledger files (`tumlog_*.jsonl`, `*.tumlog*`) to prevent deleting control-plane JSON state.
  - Replaced constructor file I/O in `ComplianceController` with startup `CompliancePolicyPersistence` loading and injected `ILedgerEntryCountProvider`.
  - Flagged startup ledger parse corruption in `TamperProofLogChain` and preserved ClickHouse URI path casing in `ClickHouseStorageOptions`.
- **Packaging, Sandbox, Helm & Desktop Builds:**
  - Updated `setup-sandbox.ps1` / `setup-sandbox.sh` to enable `CLICKHOUSE_ALLOW_INSECURE_TRANSPORT=true` when launching the local HTTP ClickHouse sandbox container.
  - Updated `Dockerfile` (deterministic UID/GID `1000` user `tumsiem` and `--build-arg SIEM_RELEASE_VERSION`), `generate-certs.sh` (`chmod 600` private keys), and `scripts/build-offline-archive.ps1` (`tum_siem.tum_security_logs` schema & config alignment).
  - Fixed Helm `clickhouse-deployment.yaml` read-only root mount (`/var/run/clickhouse-server` without shadowing `/etc/clickhouse-server/config.d`) and `deployment.yaml` RWO `Recreate` rollout strategy plus optional `existingSecret` references.
  - Fixed Electron desktop asset bundling (`Tum.Siem.Web/public/icon.png`, `icon.ico`, relative `--base=./` `dist-desktop` build output).
- **Web Console Internationalization & Documentation Accuracy:**
  - Set `<html lang="en">` default with dynamic language attribute sync (`App.tsx`) and translated remaining unguarded Thai UI text across `ComplianceView`, `SigmaRulesView`, `LogExplorerView`, `DatasetManagerModal`, `DeploymentView`, and `AttackSimulatorModal`.
  - Calibrated technical documentation, OpenAPI descriptions, and UI strings to distinguish technical WORM/Merkle ledger controls and configured NTP reference hosts from third-party statutory certification (`EI-VS v2.0.0`, `RFC-DOCS-001`).

### Test Suite Baseline
- **454 / 454 automated tests passing** in `tests/Tum.Log.Tests` (`dotnet test Tum.Socs.sln --configuration Release`).
