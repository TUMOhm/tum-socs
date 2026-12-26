<h1 align="center">
  <img src="docs/assets/logo.svg" alt="TUM-OpenSIEM" width="48" valign="middle" /> TUM-OpenSIEM
</h1>

<p align="center">
  <a href="https://dotnet.microsoft.com/"><img src="https://img.shields.io/badge/.NET-8.0%20LTS-512BD4?style=flat-square" alt=".NET 8.0 LTS" /></a>
  <a href="Tum.Siem.Web/package.json"><img src="https://img.shields.io/badge/Frontend-React%2019%20%2B%20TS-087EA4?style=flat-square" alt="React 19 + TypeScript" /></a>
  <a href="docs/architecture/SYSTEM_ARCHITECTURE.md"><img src="https://img.shields.io/badge/Architecture-Clean%204--Layer-0F766E?style=flat-square" alt="Clean Architecture" /></a>
  <a href="docs/development/TESTING.md"><img src="https://img.shields.io/badge/Tests-3202%20Passing-16A34A?style=flat-square" alt="3202 Passing Tests" /></a>
  <br />
  <a href="LICENSE"><img src="https://img.shields.io/badge/Core_License-AGPLv3-DC2626?style=flat-square" alt="Core GNU AGPLv3 License" /></a>
  <a href="Tum.Log/LICENSE"><img src="https://img.shields.io/badge/Tum.Log_SDK-Apache%202.0-2563EB?style=flat-square" alt="Tum.Log Apache 2.0 License" /></a>
  <a href="https://sonarcloud.io/summary/new_code?id=TUMOhm_tum-socs"><img src="https://img.shields.io/sonar/quality_gate/TUMOhm_tum-socs?server=https%3A%2F%2Fsonarcloud.io&style=flat-square&logo=sonarcloud&label=SonarQube%20Cloud" alt="SonarQube Cloud Quality Gate" /></a>
  <a href="https://discord.gg/btPSWtQnX"><img src="https://img.shields.io/badge/Discord-Community-5865F2?style=flat-square&logo=discord&logoColor=white" alt="Discord Community" /></a>
</p>

<h2 align="center">Sovereign SIEM telemetry, cryptographic integrity, and detection in one architecture.</h2>

<p align="center">
  Open source under <strong>GNU AGPLv3</strong> (Core SIEM) and <strong>Apache 2.0</strong> (<code>Tum.Log</code> SDK). Built on <strong>.NET 8 Clean Architecture</strong>, <strong>ClickHouse</strong>, <strong>PostgreSQL</strong>, and an append-only <strong>SHA-256 Merkle WORM ledger</strong>—engineered to give teams full ownership of security telemetry without per-GB ingest limits, while providing the modular headroom to grow from single-node Docker appliances into distributed SOC pipelines.
</p>

<h3 align="center">
  <a href="#quick-start"><ins>Quick Start</ins></a>
  &nbsp;&middot;&nbsp;
  <a href="docs/architecture/SYSTEM_ARCHITECTURE.md"><ins>Architecture</ins></a>
  &nbsp;&middot;&nbsp;
  <a href="docs/FEATURES.md"><ins>Capability Matrix</ins></a>
  &nbsp;&middot;&nbsp;
  <a href="https://discord.gg/btPSWtQnX"><ins>Discord</ins></a>
</h3>

<p align="center">
  <img src="docs/assets/screenshot-threat-map.jpg" alt="TUM-OpenSIEM Global Threat Map showing live attack origins, geo-telemetry, and threat severity distribution" width="960" />
</p>

---

## Core Capabilities

<table>
<tr>
<td width="50%" valign="middle">

### Immutable WORM Ledger & Boundary PII Shield

Every accepted log stream passes through deterministic boundary redaction before persistence into an append-only JSONL ledger (`TamperProofLogChain`). Versioned SHA-256 chaining (`HashVersion` v1/v2) and binary Merkle root proofs allow independent offline tamper verification (`ledger scrub-raw-pii`), while `TumPiiSanitizer` redacts Thai National IDs (Modulo-11), Credit Cards (Luhn), phones, emails, Bearer JWTs, and JSON secrets before disk writes.

[Audit & Merkle Spec](docs/security/AUDIT_LOGGING.md) &middot; [Data Retention](docs/features/DATA_RETENTION.md) &middot; [Log Parsing](docs/features/LOG_PARSING.md)

</td>
<td width="50%">
  <a href="docs/security/AUDIT_LOGGING.md">
    <img src="docs/assets/screenshot-worm-audit.jpg" alt="TUM-OpenSIEM SHA-256 hash chain verification and WORM-mirrored OWASP audit trail console" width="100%" />
  </a>
</td>
</tr>
<tr>
<td width="50%" valign="middle">

### Multi-Source Ingestion & Columnar Pushdown

Bounded `Channel<T>` ring-buffer ingestion pairs with a non-blocking UDP/TCP Syslog receiver (`RFC 5426` / `RFC 6587`) and five built-in parsers (`Syslog`, `Nginx`, `OpenSSH`, `Firewall`, `WindowsEventXml`). Repetitive benign surges are throttled safely by `SmartSamplingGovernor` *after* WORM ledger persistence, while `ColumnarLedgerReplicator` and parameterized `ClickHouseQueryTranslator` project queryable records into ClickHouse (`ReplacingMergeTree FINAL`).

[Log Ingestion](docs/features/LOG_INGESTION.md) &middot; [Data Flow](docs/architecture/DATA_FLOW.md) &middot; [Platform Guide](README-PLATFORMS.md)

</td>
<td width="50%">
  <a href="docs/features/LOG_INGESTION.md">
    <img src="docs/assets/screenshot-decoders.jpg" alt="TUM-OpenSIEM Raw Log Decoders and live normalized telemetry preview console" width="100%" />
  </a>
</td>
</tr>
<tr>
<td width="50%" valign="middle">

### Sigma Rules, Risk Scoring & MITRE Hunting

Run real-time rule matching across 38 built-in Sigma YAML signatures—including Sigma v2 temporal correlation (`event_count` / `value_count`), custom rule persistence, and an ephemeral dry-run sandbox (`POST /api/sigma/rules/test`)—combined with a 0–100 `DynamicRiskEngine`. External SigmaHQ compatibility is verified at **97.3% (3,077 / 3,163 rules)** in external SigmaHQ parser compatibility testing (rules are not bundled) via dynamic `Attributes` fallback, `1 of` / `all of` / `N of` quantifiers, and keyword-only selectors; the remaining 2.7% (86 rules) are intentionally blocked to prevent ReDoS/invalid regexes and empty-filter ambiguity. Analysts gain a 15-tactic MITRE ATT&CK threat-hunting workspace, passive host FIM and OSV CVE posture inspection (`Tum.Siem.Agent`), multi-framework compliance posture evaluators, and integrated incident case workflows.

[Detection Engine](docs/features/DETECTION_ENGINE.md) &middot; [Sigma Integration](docs/features/SIGMA_INTEGRATION.md) &middot; [Incidents](docs/features/INCIDENT_MANAGEMENT.md)

</td>
<td width="50%">
  <a href="docs/features/DETECTION_ENGINE.md">
    <img src="docs/assets/screenshot-mitre-hunting.jpg" alt="TUM-OpenSIEM 15-tactic MITRE ATT&CK Enterprise coverage matrix with observed live Sigma hits" width="100%" />
  </a>
</td>
</tr>
<tr>
<td width="50%" valign="middle">

### Zero-Trust Identity, 35-Permission RBAC & Sovereign AI

Protect console and API boundaries with PBKDF2-SHA256 credentials, OAuth 2.0 PKCE (`S256`) + RS256 OIDC issuance, external SSO federation, 35 granular CRUD+Action permissions with permission groups, and an OWASP ASVS V7 web audit trail. Built-in BYOM threat analysis (`AiThreatAnalyzerService`) connects to local air-gapped **Ollama** or external **OpenAI-compatible / Gemini / Anthropic** endpoints behind PII re-redaction, delimiter isolation, and SSRF metadata guards.

[Auth & OIDC](docs/security/AUTHENTICATION_AUTHORIZATION.md) &middot; [RBAC Matrix](docs/security/RBAC.md) &middot; [AI Architecture](docs/ai/AI_ARCHITECTURE.md)

</td>
<td width="50%">
  <a href="docs/ai/AI_ARCHITECTURE.md">
    <img src="docs/assets/screenshot-rbac-sso.jpg" alt="TUM-OpenSIEM Users, 35-permission RBAC directory, and OAuth 2.0 OIDC SSO administration view" width="100%" />
  </a>
</td>
</tr>
</table>

### SOC-First Web Console (`Tum.Siem.Web`)

Bilingual Thai/English operations console built for 24/7 triage: 5-domain grouped navigation, `Ctrl+K` / `Cmd+K` Command Palette, consecutive-event clustering (`×N` burst grouping) with a slide-over Event Investigation Drawer, and WCAG-verified `Dark`, `Light`, `High Contrast` (AAA), and `System` modes with customizable accent presets and `Compact` triage density.

---

## Verified Baseline (`develop`)

TUM-OpenSIEM strictly distinguishes verified runtime behavior from opt-in or in-progress components under [`EI-VS v2.0.0`](GEMINI.md) and [`RFC-DOCS-001`](docs/RFC-DOCS-001.md):

| Component / Area | Status | Verified Reality & Engineering Scope |
| :--- | :--- | :--- |
| **4-Layer Clean Architecture & SDK** | `IMPLEMENTED` | Strict `Server -> Infrastructure -> Application -> Domain` layering verified by `CleanArchitectureTests`, standalone `Tum.Log` SDK, `Tum.Siem.Agent`, and `Tum.Siem.Web` (React 19, grouped 5-domain console, `Ctrl+K` palette, clustered feed, investigation drawer, and WCAG-checked custom accent/density themes). |
| **WORM Ledger, Syslog & Decoders** | `IMPLEMENTED` | Append-only SHA-256 Merkle chain, PII boundary redaction, UDP/TCP/TLS Syslog listener, 14 structured log decoders (incl. CEF, LEEF, Generic JSON, Kubernetes Audit, Windows Event XML), 33 built-in declarative vendor decoder packs, native EventLog/journald agent readers, one-liner agent installer with signed manifest, and offline `ledger scrub-raw-pii` CLI. *(Note: built-in vendor decoder packs, Suricata EVE, Falco adapter, YARA FIM, and IOC feed matcher are verified on synthetic fixtures / test doubles unless live-validated in production environments; third-party legal certification not yet performed.)* |
| **Sigma, Hunting, RBAC & OIDC** | `IMPLEMENTED` | 38 built-in Sigma rules (with correlation) + sandbox, 15-tactic MITRE hunting, Global Threat Map + Grafana Infinity dashboard, scoped read-only telemetry API & view presets, global warn-only WORM retention safeguards, OAuth 2.0 PKCE/RS256 OIDC + IdP SSO, and 40 granular RBAC permissions in single-instance scope. |
| **ClickHouse Storage & Pushdown** | `PARTIAL` | Parameterized `ReplacingMergeTree FINAL` query pushdown & background replicator; `v2.0.1` completed a 24 h `300 EPS` `udp-syslog` soak (`docs/audits/2026-12-08-v201-24h-soak.md`), while peak multi-format saturation (>300 EPS) and a fresh `develop` 24 h soak remain uncertified. |
| **DuckDB, Native AOT & BYOM AI** | `PARTIAL` | the DuckDB analytical projection is opt-in (`Siem:Storage:DuckDb:DatabasePath`, replicated from the WORM ledger like ClickHouse; not yet a query store); `PublishAot` is not enabled on `Tum.Siem.Server`; BYOM AI triage works locally or via cloud APIs without automated fine-tuning loops. |
| **Kernel eBPF Monitors** | `IN_PROGRESS` | `EbpfPacketSniffer` and `EbpfFileHookMonitor` operate as user-space prototype monitors rather than attached OS kernel probes. |
| **Multi-Tenant `TenantId` Isolation** | `PARTIAL` | Store per tenant behind `Siem:Tenancy:Enabled` (off by default): accounts, WORM ledger, agents and their inventory/FIM data, incidents, alert channels, detection state, AI provider settings, OT drift baselines and ClickHouse tables (logs and OT samples) are kept per tenant. Known limits and the Level 2 review required before untrusted tenants are in [`RBAC.md`](docs/security/RBAC.md). |

> **Benchmark Calibration (`EI-VS Rule 5`):** Any micro-benchmark reference to `"8.8M EPS"` / `"737k EPS/core"` originates solely from isolated in-memory `Channel<T>` ring-buffer burst tests (~11ms RAM burst, **no disk write-flush**). Multi-hour disk-flushed soak performance is documented transparently under [`TESTING.md`](docs/development/TESTING.md).

Full capability matrix: **[`docs/FEATURES.md`](docs/FEATURES.md)**

---

## Quick Start

### Option 1 — Docker Compose Appliance

```bash
git clone https://github.com/TUMOhm/tum-socs.git
cd tum-socs
cp .env.example .env
# Edit .env (or export CLICKHOUSE_PASSWORD and TUM_ADMIN_PASSWORD) with strong passwords
export CLICKHOUSE_PASSWORD="your-strong-clickhouse-password"
export TUM_ADMIN_PASSWORD="your-strong-admin-password"
docker compose up -d
```

- **Web Console & API:** `http://localhost:5200` (initial bootstrap username: `admin`, password from `TUM_ADMIN_PASSWORD`)
- **Syslog Receiver:** Host port `514` (UDP/TCP) forwarded to container port `5514`
- **Offline Ledger Maintenance** *(stop the server first and mount a persistent backup volume)*:
  ```bash
  mkdir -p ./tum_logs_backup && chmod 700 ./tum_logs_backup && \
    docker compose stop tum-siem-appliance && \
    docker compose run --rm -v "$(pwd)/tum_logs_backup:/backup" --entrypoint dotnet tum-siem-appliance \
      Tum.Siem.Server.dll ledger scrub-raw-pii --storage /app/tum_logs --backup /backup && \
    docker compose start tum-siem-appliance
  ```

### Option 2 — Local Build & Verification (.NET 8 SDK)

`global.json` pins `.NET SDK 8.0.428` (`rollForward: latestPatch`, runtime `8.0.34`), the final .NET 8 baseline following `.NET 8.0` EOL on `2026-11-10` while a future `.NET 10 LTS` migration is planned.

```bash
dotnet build Tum.Socs.sln
dotnet test Tum.Socs.sln --configuration Release
```

For full Windows/Linux/macOS build options, frontend dev server setup (`Tum.Siem.Web/`), and PostgreSQL/ClickHouse configuration, see [`DEVELOPMENT_SETUP.md`](docs/development/DEVELOPMENT_SETUP.md), [`TESTING.md`](docs/development/TESTING.md), and [`README-PLATFORMS.md`](README-PLATFORMS.md).

---

## Documentation Index

| Domain | Key Documents |
| :--- | :--- |
| **Overview** | [`PROJECT_VISION.md`](docs/PROJECT_VISION.md) &middot; [`FEATURES.md`](docs/FEATURES.md) &middot; [`README-PLATFORMS.md`](README-PLATFORMS.md) &middot; [`RFC-DOCS-001.md`](docs/RFC-DOCS-001.md) |
| **Architecture** | [`docs/architecture/`](docs/architecture/README.md) &middot; [`SYSTEM_ARCHITECTURE.md`](docs/architecture/SYSTEM_ARCHITECTURE.md) &middot; [`DATA_FLOW.md`](docs/architecture/DATA_FLOW.md) &middot; [`TECH_STACK.md`](docs/architecture/TECH_STACK.md) |
| **Engineering** | [`CONTRIBUTING.md`](CONTRIBUTING.md) &middot; [`GIT_FLOW.md`](GIT_FLOW.md) &middot; [`DEVELOPMENT_SETUP.md`](docs/development/DEVELOPMENT_SETUP.md) &middot; [`CODING_STANDARDS.md`](docs/development/CODING_STANDARDS.md) &middot; [`TESTING.md`](docs/development/TESTING.md) |
| **Security** | [`SECURITY.md`](SECURITY.md) &middot; [`SECURITY_ARCHITECTURE.md`](docs/security/SECURITY_ARCHITECTURE.md) &middot; [`AUTHENTICATION_AUTHORIZATION.md`](docs/security/AUTHENTICATION_AUTHORIZATION.md) &middot; [`RBAC.md`](docs/security/RBAC.md) &middot; [`THREAT_MODEL.md`](docs/security/THREAT_MODEL.md) &middot; [`AUDIT_LOGGING.md`](docs/security/AUDIT_LOGGING.md) |
| **SIEM Capabilities** | [`LOG_INGESTION.md`](docs/features/LOG_INGESTION.md) &middot; [`LOG_PARSING.md`](docs/features/LOG_PARSING.md) &middot; [`DETECTION_ENGINE.md`](docs/features/DETECTION_ENGINE.md) &middot; [`SIGMA_INTEGRATION.md`](docs/features/SIGMA_INTEGRATION.md) &middot; [`INCIDENT_MANAGEMENT.md`](docs/features/INCIDENT_MANAGEMENT.md) &middot; [`DATA_RETENTION.md`](docs/features/DATA_RETENTION.md) |
| **AI & Governance** | [`AGENTS.md`](AGENTS.md) &middot; [`GEMINI.md`](GEMINI.md) &middot; [`.github/copilot-instructions.md`](.github/copilot-instructions.md) &middot; [`AI_ARCHITECTURE.md`](docs/ai/AI_ARCHITECTURE.md) &middot; [`AI_SECURITY.md`](docs/ai/AI_SECURITY.md) &middot; [`AI_DEVELOPMENT_WORKFLOW.md`](docs/ai/AI_DEVELOPMENT_WORKFLOW.md) &middot; [`AI_APPROVAL_POLICY.md`](docs/ai/AI_APPROVAL_POLICY.md) |

---

## Community

- **Discord:** Join the [TUM-OpenSIEM Discord Server](https://discord.gg/btPSWtQnX) for setup help, release updates, and architecture discussions.
- **GitHub Issues:** Report bugs or propose public OSS enhancements in [Issues](https://github.com/TUMOhm/tum-socs/issues).

---

## License

TUM-OpenSIEM uses a clear module-level open-source licensing boundary:
- **TUM-OpenSIEM Core (`Tum.Siem.*`, `Tum.Siem.Agent`, `Tum.Siem.Web`, `rules/`, `tests/`):** Licensed under the **[GNU Affero General Public License v3.0 (AGPL-3.0-or-later)](LICENSE)**.
- **`Tum.Log` Application SDK (`Tum.Log/`):** Licensed permissively under the **[Apache License 2.0](Tum.Log/LICENSE)** so applications can embed logging & PII boundary guards without copyleft propagation.

### Free core and commercial licensing

All project-authored code in this repository is free open-source software under the licenses listed above (`AGPL-3.0-or-later` for the core platform, `Apache-2.0` for `Tum.Log`), and no project-authored feature is paywalled. Bundled third-party code (e.g. the React runtime in the web bundle) stays under its own licenses, listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

Organizations that cannot accept AGPL-3.0 obligations can ask the maintainers for a separate commercial license; the [Contributor License Agreement](CLA.md) is what enables the maintainers to offer that option. For commercial licensing inquiries, use the maintainer contact addresses in [`SECURITY.md`](SECURITY.md); for general licensing questions, open a [GitHub issue](https://github.com/TUMOhm/tum-socs/issues).

Contributions to this repository are accepted under the CLA; see [`CONTRIBUTING.md`](CONTRIBUTING.md#contributor-license-agreement-cla) for signing details.

Copyright &copy; 2026 **Pasit Boonpanase** and **Patchanon Wongtangton**.
