# RFC-DOCS-001 — TUM-SOCS Documentation Architecture & Governance

- **Document ID:** `RFC-DOCS-001`
- **Repository:** `TUMOhm/tum-socs` (transferred from `PasitTum/tum-socs`)
- **Baseline Standard:** [GEMINI.md (EI-VS v2.0.0 / TUM-STD-ENG-001)](../GEMINI.md) & [AGENTS.md](../AGENTS.md)
- **Baseline Code Ref:** `develop` @ `4d6ab87` (43 commits ahead of `main` @ `90afaf7`)
- **Status:** Accepted Blueprint — Executing Phased Rollout on `develop`
- **Date:** 2026-11-29

---

## 1. Purpose & Non-Negotiable Principles

This RFC establishes the single source-of-truth documentation architecture for **TUM-SOCS / TUM-OpenSIEM** across both `develop` and `main`. Every document in this repository MUST obey three binding rules derived from `EI-VS v2.0.0` and `AGENTS.md`:

1. **Evidence Over Aspiration:** Never present roadmap targets, prototypes, or simulated components as verified production features.
2. **Code-Synchronized Precision:** File paths, endpoints, project layers, port numbers, permissions, test counts, and license terms in documentation must match the actual source tree and CI workflows.
3. **Clear Separation of Licensing & Governance:** Explicitly distinguish Open-Core engineering reality from business/commercial licensing roadmaps.

---

## 2. Permitted Feature & Capability Status Taxonomy

Every feature, module, or architecture claim across all documentation MUST declare exactly one of these five statuses:

| Status Tag | Definition (Mutually Exclusive) | Required Evidence |
| :--- | :--- | :--- |
| **`IMPLEMENTED`** | Default runtime-wired (or explicit enabled core feature) **with** unit, integration/API, and automated CI verification on `develop` and no known functional or wiring gap blocking production API behavior (statutory third-party legal audits are tracked separately from functional readiness). | Exact C#/TS file paths + passing unit & integration/E2E tests in CI. |
| **`PARTIAL`** | Compiles and passes unit/component tests, **but** is opt-in only, lacks default Server DI wiring, lacks live E2E integration against real dependencies, or lacks multi-hour soak certification. Precedence: if any `PARTIAL` gap exists, classify as `PARTIAL` rather than `IMPLEMENTED`. | Concrete boundary explaining what works vs. what is unverified/opt-in. |
| **`IN_PROGRESS`** | User-space prototypes, stubs, or simulated hooks exist in code, but the real OS/kernel/external integration is not active. | Explicit `[SIMULATED / IN-PROGRESS]` disclosure and failing/stubbed surface. |
| **`PLANNED`** | Target architecture or business roadmap item; no executable production implementation exists in C#/TS source yet. | Marked clearly as Roadmap / Target Design; never linked as active code. |
| **`DEPRECATED`** | Legacy documentation, prototype UI, or superseded spec retained temporarily for historical traceability. | Banner pointing to the canonical replacement document. |

---

## 3. Target 6-Category Documentation Architecture

All repository documentation is organized into six cohesive domains (retaining mandatory root entrypoints where GitHub, .NET tools, and AI agents discover them automatically):

### 01 — Project Overview
- `README.md` — Product showcase landing page, calibrated baseline capabilities, Quick Start (`:5200` / `:5514`), and documentation index.
- `docs/PROJECT_VISION.md` — Problem statement ("Zero Ingestion Tax"), target operator personas, and core architectural pillars.
- `docs/FEATURES.md` — Authoritative capability matrix mapped directly to source projects and test verification.

### 02 — Architecture & Design
- `docs/architecture/README.md` — Architecture index & Clean Architecture layer contract overview.
- `docs/architecture/SYSTEM_ARCHITECTURE.md` — 4-layer Clean Architecture (`IMPLEMENTED`: `Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`) alongside standalone `Tum.Log` (`IMPLEMENTED`), `Tum.Siem.Agent` (`IMPLEMENTED`), and `Tum.Siem.Web` (`IMPLEMENTED`).
- `docs/architecture/DATA_FLOW.md` — Verified event lifecycle (`IMPLEMENTED` core pipeline: HTTP/Agent/Syslog ingestion → PII sanitization → Sigma evaluation & Risk scoring → SHA-256 WORM JSONL chain → `ColumnarLedgerReplicator` → ClickHouse + Parameterized Query Pushdown (`PARTIAL` uncertified multi-hour disk soak); DuckDB `PARTIAL` opt-in; eBPF `IN_PROGRESS` simulated).
- `docs/architecture/TECH_STACK.md` — Verified runtime, SDK, NuGet, npm, and infrastructure dependency baseline (`.NET 8.0`, React 19, Vite 8, PostgreSQL, ClickHouse, Docker, Helm).
- `docs/architecture/ADRs/` — Architecture Decision Records (`ADR-001` Clean Architecture Split, `ADR-002` WORM Ledger vs Columnar Projection, `ADR-003` Fail-Closed Security & Multi-Model AI Governance).

### 03 — Engineering
- `CONTRIBUTING.md` — Contributor workflow for `TUMOhm/tum-socs`, local setup, PR checklist, and Sigma rule contributions.
- `GIT_FLOW.md` — Clean UTF-8 Git Flow specification matching actual GitHub rulesets (`develop-pr-and-ci` and `main` branch protection).
- `docs/development/DEVELOPMENT_SETUP.md` — Step-by-step Windows/Linux/Docker dev setup, `global.json` (.NET 8 SDK pinning), Node 22, and optional PostgreSQL/ClickHouse env vars.
- `docs/development/CODING_STANDARDS.md` — Clean Architecture dependency rules (`CleanArchitectureTests`), C# 12 compatibility (`LangVersion=12` / Docker SDK 8), TypeScript/oxlint rules, and Zero-Mock-in-Production enforcement.
- `docs/development/TESTING.md` — Verification commands (`dotnet build`, `dotnet test --configuration Release`, `npm run lint`, `npx tsc -b --noEmit`, `npm run build`), security scans (`CodeQL`, `Trivy`), and EI-VS Rule 5 benchmark standards.

### 04 — Security & Governance
- `SECURITY.md` — Supported versions, private vulnerability reporting (`security@tum.trust`, `daywakler01@gmail.com`), and response SLAs.
- `docs/security/SECURITY_ARCHITECTURE.md` — Defense-in-depth overview, TLS 1.2/1.3 enforcement (`TUM_REQUIRE_TLS`), SSRF/CWE-319 transport guards, and CORS/rate-limiting defaults.
- `docs/security/AUTHENTICATION_AUTHORIZATION.md` — Bearer HMAC tokens, PBKDF2-SHA256 user registry, OAuth 2.0 PKCE S256 / RS256 OIDC (`OAuth2OidcController`), External IdP Federation, and Agent `X-Agent-Token` hashing.
- `docs/security/RBAC.md` — Canonical 39 granular permissions (`SiemPermissions`), Permission Groups, UI permission gates, **and explicit Tenant Isolation specification (`PLANNED` in C# source; target `TenantId` isolation architecture)**.
- `docs/security/THREAT_MODEL.md` — Tier-1 assets, external trust boundaries, key CWE mitigations, and fail-closed invariants.
- `docs/security/AUDIT_LOGGING.md` — `TamperProofLogChain` (HashVersion v1/v2), Binary Merkle Root, `LedgerPiiScrubber`, OWASP ASVS `WebAuditService`, and regulatory audit gaps.

### 05 — SIEM Product Documentation
- `docs/features/LOG_INGESTION.md` — `TumRingBufferIngestor`, HTTP ingestion, `AgentIngestController`, `SyslogListenerService` (UDP RFC 5426 / TCP RFC 6587), and `SmartSamplingGovernor`.
- `docs/features/DETECTION_ENGINE.md` — `SigmaRuleEngine`, `DynamicRiskEngine`, Wave B `ThreatHuntingService` (15-tactic MITRE ATT&CK), and Wave A/C posture/cloud/FIM monitors.
- `docs/features/INCIDENT_MANAGEMENT.md` — `IncidentManagementService` lifecycle (`open` → `investigating` → `contained` → `resolved` / `false_positive`) and persistence (`PostgreSQL` / atomic JSON).
- `docs/features/LOG_PARSING.md` — `LogDecoderPipeline` (Syslog RFC, Nginx, OpenSSH, Firewall, Windows Event XML) and `TumPiiSanitizer` / `OutboundLeakDetector`.
- `docs/features/SIGMA_INTEGRATION.md` — Baseline 22 rules (`rules/`, including Sigma v2 correlation), custom rule upload/toggle persistence, and dry-run sandbox (`POST /api/sigma/rules/test`).
- `docs/features/DATA_RETENTION.md` — WORM `.jsonl` ledger retention (`>= 90` days), `ColumnarLedgerReplicator` checkpoints, ClickHouse `ReplacingMergeTree` + `FINAL` pushdown, DuckDB `PARTIAL` status, and offline PII scrubbing.

### 06 — AI Development Platform & Governance
- `GEMINI.md` — Constitutional baseline (`EI-VS v2.0.0`, immutable by autonomous agents per Rule 8).
- `AGENTS.md` — Mandatory agent contract harmonized with Clean Architecture (`Tum.Siem.*`) and the 6 documentation categories.
- `.github/copilot-instructions.md` — Concise workspace rules for GitHub Copilot / IDE coding assistants.
- `.coderabbit.yaml` — Automated PR review ruleset (Primary AI Reviewer) aligned with `Server -> Infrastructure -> Application -> Domain`.
- `docs/ai/AI_ARCHITECTURE.md` — Hybrid Cloud + On-Premises / Local LLM provider design & current `AiThreatAnalyzerService` scope (`PARTIAL`).
- `docs/ai/AI_MODEL_LIFECYCLE.md` — Model routing, evaluation benchmarks, fallback semantics, and versioning.
- `docs/ai/AI_SECURITY.md` — PII stripping before LLM egress (`ITumPiiSanitizer`), prompt-injection defenses, secret non-exposure, and fail-closed posture.
- `docs/ai/AI_TRAINING.md` — Data hygiene, redaction verification, Sigma/dataset curation boundaries, and local fine-tuning governance.
- `docs/ai/AI_DEVELOPMENT_WORKFLOW.md` — Semi-autonomous multi-model SDLC (`git-flow`, `.agents/workflows/`, PR review + CI gates).
- `docs/ai/AI_APPROVAL_POLICY.md` — Explicit Risk Classes (`R0`–`R3`), DoA Levels (`Level 1–3`), and human approval matrix mirrored from `.agents/policies/approval-matrix.md`.

---

## 4. Phase 1 Audit Findings (Verified Against `develop` @ `4d6ab87` & `main` @ `90afaf7`)

| Finding ID | Verified Observation | Action Required |
| :--- | :--- | :--- |
| **`AUD-DOC-01`** | `main` (`90afaf7`) is **43 commits behind** `develop` (`4d6ab87`); public GitHub visitors reading `main` miss Clean Architecture, ClickHouse query pushdown, Syslog, OIDC, PostgreSQL, and security workflows. | Complete docs rollout on `develop`, then raise a `develop -> main` Release PR for human approval. |
| **`AUD-DOC-02`** | `GIT_FLOW.md` contains corrupted byte sequences (`\f`, `\r`, `\b`, mojibake Thai characters, broken code fences) and predates `TUMOhm` GitHub Rulesets. | Rewrite `GIT_FLOW.md` cleanly in UTF-8 matching `develop-pr-and-ci` and `main` rules. |
| **`AUD-DOC-03`** | `README-PLATFORMS.md` line 33 previously cited an uncalibrated `8.8M EPS` ingestion figure without RAM-only qualification and legacy ports `5000/5001`. | Recalibrate per `EI-VS` Rule 5, translate to English, and align ports (`:5200` container / `docker compose`). |
| **`AUD-DOC-04`** | `CONTRIBUTING.md`, `Tum.Log/Tum.Log.csproj`, `docs/AI_CODE_REVIEW_STRATEGY.md`, `docs/audits/2026-11-28-baseline-audit.md` still reference `PasitTum/tum-socs`; `CONTRIBUTING.md` mentions `"50+ automated unit tests"` (actual count on `develop`: **412** tests) and port `5000`. | Update org references to `TUMOhm/tum-socs` (except immutable historical audit/tracking notes clearly contextualized) and match actual build/test/lint gates. |
| **`AUD-DOC-05`** | Multi-tenancy (`TenantId` / tenant isolation) has **0 implementations in C# source** (`Tum.Siem.*` / `Tum.Log/`), while `PublishAot=true` is **not active** in any `.csproj`, eBPF monitors are **simulated user-space prototypes**, and `DuckDbSinkAdapter` is **opt-in / soak-uncertified**. | Document each honestly (`PLANNED` for Multi-tenant isolation, `PARTIAL` for Native AOT readiness & DuckDB, `IN_PROGRESS` for eBPF). |
| **`AUD-DOC-06`** | `docs/INSTALL_AND_QUICKSTART_GUIDE.md` references unverified packaging paths (`setup-product/tum-socs/`, `stress-test-report.json`, `"50,000 - 100,000 EPS"`). | Mark unverified installer claims as `DEPRECATED` / `PLANNED` and point operators to verified `Dockerfile`, `docker-compose.yml`, and `deploy/helm/tum-opensiem/`. |
| **`AUD-DOC-07`** | `.github/copilot-instructions.md` does not exist yet; `Tum.Siem.Web/README.md` is still the stock Vite React template. | Create `.github/copilot-instructions.md` and link `Tum.Siem.Web` setup into `docs/development/DEVELOPMENT_SETUP.md`. |

---

## 5. Source-to-Doc Consistency & Licensing Governance

### 5.1 Licensing Boundaries & Contributors Audit (Verified from `git shortlog -sn --all`)
Commit history across all branches contains **4 author identities belonging to 2 core contributors**:
- `daywakler01 <daywakler01@gmail.com>` (133 commits)
- `Pasit Boonpanase (Tum) <97074212+PasitTum@users.noreply.github.com>` (19 commits)
- `Patchanon Wongtangton <patchanon.ohm@gmail.com>` (12 commits)
- `Patchanon04 <60419702+Patchanon04@users.noreply.github.com>` (8 commits)

No external third-party commits exist in the repository history, enabling clean joint licensing under **Pasit Boonpanase** and **Patchanon Wongtangton** (`Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton`):
- **Core SIEM Modules (`Tum.Siem.*`, `Tum.Siem.Agent`, `Tum.Siem.Web`, `rules/`, `tests/`):** Licensed under **[GNU Affero General Public License v3.0 (AGPL-3.0-or-later)](../LICENSE)**.
- **`Tum.Log` Standalone SDK (`Tum.Log/`):** Retained under **[Apache License 2.0](../Tum.Log/LICENSE)** so external .NET applications can integrate `Tum.Log` without copyleft propagation.
- **Historical Commit & Attribution Note:** Historical commits published prior to the `AGPL-3.0-or-later` Core switch retain their perpetual and irrevocable Apache 2.0 Section 2 copyright grants. Separately, Apache 2.0 Section 3 patent licenses granted for those commits terminate solely upon the specified patent litigation triggers in Section 3. Existing `TUM Trust Security` (unincorporated project label used by the two joint authors) copyright notices are preserved verbatim alongside `Pasit Boonpanase and Patchanon Wongtangton` attribution in source headers to satisfy Apache 2.0 Section 4(c), while no corporate legal entity has been incorporated.
- Public documentation remains strictly scoped to current open-source engineering capabilities and technical potential rather than undisclosed future business or commercial plans.

---

## 6. Migration Map for Existing Repository Documents

| Existing Path | Disposition | Target Destination / Action |
| :--- | :--- | :--- |
| `README.md` | **Refactor in-place** | Lean overview + calibrated status table + index linking to categories `01`–`06`. |
| `README-PLATFORMS.md` | **Refactor in-place** | Remove uncalibrated `8.8M EPS` claim; mark binary publish targets honestly (`PARTIAL`). |
| `GIT_FLOW.md` | **Fix & Refactor in-place** | Repair UTF-8 / control characters; align with `TUMOhm/tum-socs` rulesets. |
| `CONTRIBUTING.md` | **Refactor in-place** | Update URL to `TUMOhm/tum-socs`, test suite (`412+`), Clean Architecture checks, CodeRabbit flow. |
| `SECURITY.md` | **Verify & Keep in-place** | Keep `1.x`, `2.x`, `security@tum.trust`, `daywakler01@gmail.com` per owner confirmation; add links to `docs/security/`. |
| `GEMINI.md` | **Keep untouched** | Constitutional standard (`EI-VS v2.0.0`); AI agents must never weaken or alter. |
| `AGENTS.md` | **Update (preserve mandates)** | Retain CTA/RTA-03 & Clean Architecture mandates; align doc references to `RFC-DOCS-001`. |
| `PRODUCT.md`, `DESIGN.md` | **Keep (cross-link)** | Retain as UI/Product design references; ensure claims match calibrated status. |
| `docs/RFC_TUM_OPEN_SIEM.md` | **Update status header** | English translation; separate historical concept targets from verified implementation (`FEATURES.md`). |
| `docs/INSTALL.md`, `docs/INSTALL_AND_QUICKSTART_GUIDE.md` | **Deprecate / Redirect** | Add `DEPRECATED` / `PARTIAL` English calibration headers pointing to verified Docker/Helm/Dev Setup docs. |
| `docs/SDLC_V2_SIEM_PLATFORM_SPEC.md`, `docs/CENTRAL_DIRECTOR_CONSOLE_HANDOVER.md` | **Keep as Historical / V2 Spec** | English baseline context; avoid leaking unverified future product plans. |
| `Tum.Log/docs/01..08_*.md` | **Keep (SDK Archive)** | Standalone early `Tum.Log` SDK design archive (strategic investor/commercial roadmap files excluded from public docs). |
| `.agents/` | **Keep (Workflow Engine)** | Retain `.agents/policies/approval-matrix.md`, workflows, and skills; synchronize `docs/ai/AI_APPROVAL_POLICY.md` with it. |

---

## 7. Documentation Review & CI Automation Standard (Phase 5)

To prevent documentation drift after migration:
1. **PR Scope:** Every PR touching architecture, controllers, RBAC permissions, options, or CI must update the corresponding doc category in the same PR.
2. **CI Documentation Gate (`.github/workflows/ci.yml`):** Automated check on `pull_request` and `push` validating:
   - **English-Only Governed Docs:** Valid UTF-8 with zero replacement (`U+FFFD`), zero stray control characters (`\f`, `\b`, `\r`), and zero untranslated Thai prose in governed Markdown files.
   - Relative Markdown file links and HTML `<img src>` paths resolve to existing files in the repository.
   - Balanced `mermaid` and fenced code blocks across Markdown documents.
   - YAML 1.2 validity (with duplicate mapping key rejection) for `.coderabbit.yaml` and `.github/workflows/*.yml`.

---

## 8. Phased Execution Plan (PR Sequence on `develop` -> `main`)

| PR | Branch | Scope |
| :--- | :--- | :--- |
| **PR #1** | `docs/rfc-docs-001` | This `RFC-DOCS-001` governance & audit specification. |
| **PR #2** | `docs/01-overview` | `README.md`, `README-PLATFORMS.md`, `Tum.Log.csproj` URL, `docs/PROJECT_VISION.md`, `docs/FEATURES.md`, `docs/RFC_TUM_OPEN_SIEM.md`. |
| **PR #3** | `docs/02-architecture` | `docs/architecture/{README,SYSTEM_ARCHITECTURE,DATA_FLOW,TECH_STACK}.md` + `docs/architecture/ADRs/ADR-001..003.md`. |
| **PR #4** | `docs/03-engineering` | `GIT_FLOW.md`, `CONTRIBUTING.md`, `docs/development/{DEVELOPMENT_SETUP,CODING_STANDARDS,TESTING}.md`. |
| **PR #5** | `docs/04-security` | `SECURITY.md`, `docs/security/{SECURITY_ARCHITECTURE,AUTHENTICATION_AUTHORIZATION,RBAC,THREAT_MODEL,AUDIT_LOGGING}.md`. |
| **PR #6** | `docs/05-siem-features` | `docs/features/{LOG_INGESTION,DETECTION_ENGINE,INCIDENT_MANAGEMENT,LOG_PARSING,SIGMA_INTEGRATION,DATA_RETENTION}.md` + `docs/INSTALL*.md` deprecation headers. |
| **PR #7** | `docs/06-ai-and-ci` | `AGENTS.md`, `.github/copilot-instructions.md`, `docs/ai/*`, `docs/AI_CODE_REVIEW_STRATEGY.md`, and CI Docs validation gate. |
| **PR #8** | `develop -> main` | Release PR syncing verified Clean Architecture, SIEM features, security hardening, and documentation baseline into `main` (requires human approval). |
