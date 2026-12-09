# AGENTS.md — TUM-OpenSIEM Agent Operating Mandate & AI Engineering Contract

**Authority:** Office of the CTA & Resident Technical Auditor for Log Mesh & WORM Storage (RTA-03)  
**Baseline Standard:** [EI-VS v2.0.0 (TUM-STD-ENG-001)](GEMINI.md)  
**Status:** STRICT ENFORCEMENT  

> This file harmonizes the repository's existing CTA/RTA-03 mandate (`GEMINI.md`) with the TUM AI Development Workflow (`.agents/`). Markdown alone does not enforce permissions; technical enforcement requires CI, branch protection, least-privilege credentials, and human approval gates.

---

## 1. Agent Attitude & Operational Calibration (CTA / RTA-03 Mandate)

Every AI coding agent operating within `tum-socs` must strictly adhere to the following principles:

1. **Benchmark Integrity:**
   - Do NOT quote in-memory burst micro-benchmarks (such as 8.8M EPS over 11ms) as verified continuous production throughput.
   - Any throughput or latency assertion must specify whether persistent disk storage write-flush was enabled or bypassed.
   - Numerical performance claims must specify the hardware testbed, sample size, and variance calculation (p50/p90/p99, 95% CI) per EI-VS Rule 5.

2. **Compliance & Storage Semantics:**
   - Thai CCA Sec 26 compliance requires durable, append-only WORM ledger storage with SHA-256 Merkle chaining.
   - Do NOT store statutory audit logs solely in volatile RAM collections.
   - Never claim statutory or ISO compliance from feature presence alone without third-party/legal audit evidence.

3. **Zero-Persona & Direct Communication:**
   - Do not use performative filler or sycophancy. Output direct technical data, metrics, and actionable architectural trade-offs.

4. **Strict Segregation of Test & Mock Artifacts (Zero-Mock in Production Folders):**
   - Absolutely NO mock classes, fake data generators, simulated harnesses, or test functions are permitted inside production project directories (`Tum.Log`, `Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`, `Tum.Siem.Web`, `Tum.Siem.Agent`).
   - If testing, mocking, or simulation is required, it MUST be created in a completely separate test project or directory (e.g., `tests/`). Never mix test/mock code into the same folder as production code.
   - Any telemetry metrics that cannot be read from authentic OS/kernel interfaces must return `null` or an explicit unsupported state, never fabricated or calculated from unrelated metrics.

5. **Verification Gate:**
   - Before completing tasks, run the relevant checks and report actual commands and outputs:
     ```powershell
     dotnet build Tum.Socs.sln
     dotnet test Tum.Socs.sln --configuration Release
     ```
   - For frontend changes (`Tum.Siem.Web/`), run from `Tum.Siem.Web`:
     ```powershell
     Push-Location Tum.Siem.Web
     npm run lint
     npx tsc -b --noEmit
     npm run build
     Pop-Location
     ```

---

## 2. AI Engineering Workflow Contract

1. Read `GEMINI.md` (EI-VS v2.0.0), this `AGENTS.md`, `GIT_FLOW.md`, and the task-specific `.agents/workflows/` file before acting.
2. Inspect the actual repository, target ref/SHA, source, tests, configuration, and recent commits. Never assume an API, class, package, schema, command, or behavior exists.
3. Label repository claims **Verified**, **Inferred**, or **Unknown** with exact file paths, symbols, or command output. Never fabricate test, benchmark, scan, or runtime results; unrun checks must be marked **NOT RUN**.
4. Before non-trivial implementation, produce a task brief, impact analysis, implementation plan, affected-file list, risks, and test plan. Obtain human approval for design or scope changes per `.agents/policies/approval-matrix.md` and `GEMINI.md` DoA rules.
5. Follow `GIT_FLOW.md`: branch from `develop` (`feature/*`, `bugfix/*`), or `main` (`hotfix/*`). Never commit directly to `main` or `develop`.
6. Make the smallest coherent change within approved scope. Do not silently refactor, modify `GEMINI.md`, alter public contracts, or change migrations.
7. If evidence conflicts, requirements are ambiguous, tests fail, or security concerns arise, stop and report factually.
8. Never expose or commit secrets, tokens, private data, or customer telemetry. Treat committed credentials as compromised and recommend rotation.
9. Never weaken/skip tests or security controls merely to obtain a green result.
10. Implementers cannot approve their own work. Independent review (plus CodeRabbit/Sourcery per `docs/AI_CODE_REVIEW_STRATEGY.md`) and human merge approval are mandatory. Open WIP PRs as **Draft** first (`drafts: false` skips CodeRabbit until ready); once marked Ready for review, `auto_incremental_review: true` automatically re-reviews new fix commits so no defect slips through.
11. **Pre-Push Self-Review Checklist (Run Before Pushing Any Code PR):**
    - *AOT / Zero-Reflection JSON:* Never call reflection-based `JsonSerializer.Serialize/Deserialize` in production code (`SourceGeneratedJsonContractTests`); use `Utf8JsonWriter` or source-generated `JsonSerializerContext`.
    - *Multi-Tenancy Parity:* Runtime config/retention/policy updates must propagate to tenant-scoped instances (`TenantClickHouse`, `TenantRoutedLedger`, etc.), not just the default instance.
    - *Restart Persistence:* Runtime state changes affecting storage/compliance must be persisted and restored before startup schema/adapter initialization.
    - *DoS / Input Bounds:* Enforce payload size, record count, decompression (`gzip`), and metadata expansion budgets before allocations.
    - *Concurrency & Lock Ordering:* Keep state synchronization inside the governing lock/gate (`RetentionPolicyGate.Gate`) and fail closed (never swallow backend errors as `200 OK`).
12. Escalate changes touching authentication, authorization/RBAC, cryptography/keys, ingestion integrity, retention/WORM, detection semantics, tenant isolation, CI permissions, or deployment to **DoA Level 2 Authority** (`GEMINI.md` Rule 7).
13. No agent may merge, publish, deploy to production, or access production credentials.

## 3. SIEM Correctness Invariants

- Document event loss, duplication, ordering, timestamp, backpressure, retry, and persistence semantics.
- Detection rules (`rules/`) require positive, negative, boundary, and false-positive tests.
- WORM/compliance claims require durability, tamper, clock, retention, and recovery evidence.
- Enforce authorization server-side for every sensitive API (`SiemPermissions` policies) and fail closed on security boundaries.

## 4. Clean Architecture & Layer Boundary Mandate (`Tum.Siem.*`)

`Tum.Siem.*` strictly enforces 4-layer Clean Architecture alongside the standalone `Tum.Log` SDK, guarded automatically by `CleanArchitectureTests` (`dotnet test`):

1. **`Tum.Siem.Domain`** (`Entities/<Context>/`, `Authorization/`, `Configuration/`):
   - Pure domain entities, permissions, policies, and options ONLY.
   - Forbidden: `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`, `Microsoft.AspNetCore.*`, `Npgsql`, `HttpClient`, or direct file/network I/O.
2. **`Tum.Siem.Application`** (`Contracts/<Context>/`, `Ports/<Context>/`, `Ports/Persistence/`):
   - Pure application commands/results and `I*` port interfaces grouped by bounded context.
   - Depends ONLY on `Tum.Siem.Domain` and `Tum.Log`. Never reference `DTOs`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`, `Microsoft.AspNetCore.*`, or `Npgsql`.
3. **`Tum.Siem.Infrastructure`** (`<Context>/`, `Persistence/`, `DependencyInjection.cs`):
   - Concrete port implementations, PostgreSQL/JSON persistence, external HTTP/OIDC/CVE clients, and OS telemetry adapters.
   - Depends on `Tum.Siem.Application`, `Tum.Siem.Domain`, and `Tum.Log`. Never reference `Tum.Siem.Server` or `Microsoft.AspNetCore.*`.
4. **`Tum.Siem.Server`** (`Controllers/`, `Middleware/`, `Authentication/`, `DTOs/`, `Extensions/`):
   - Thin Presentation / Composition Root ONLY. Controllers and Middleware inject `Tum.Siem.Application` ports, never concrete `Tum.Siem.Infrastructure` types.
   - Strictly prohibited: adding `.cs` files under `Tum.Siem.Server/Services/`, `Persistence/`, `Models/`, `Authorization/`, or `Configuration/`.

## 5. Documentation & AI Governance (`RFC-DOCS-001`)

All developers and autonomous AI agents operating on `TUMOhm/tum-socs` MUST enforce:
1. Read `docs/architecture/SYSTEM_ARCHITECTURE.md` and target `Tum.Siem.*` ports before modifying code.
2. Never silently alter REST API contracts or DTO schemas without updating tests and corresponding documentation.
3. Never bypass Authentication, `SiemPermissions` authorization policies, or Tenant Isolation invariants.
4. Always add or update automated tests (`tests/Tum.Log.Tests`) whenever modifying features or fixing bugs.
5. Never commit directly to `main` or `develop`; open Pull Requests targeting `develop`, or targeting `main` for `hotfix/*` branches as defined in `GIT_FLOW.md`, and wait for CI (`Build & Test`, `CodeQL`, `Trivy`, `CodeRabbit`) + human approval.
6. Never claim a capability is `IMPLEMENTED` without verified source files and executed passing tests; classify capabilities strictly using `IMPLEMENTED`, `PARTIAL`, `IN_PROGRESS`, `PLANNED`, or `DEPRECATED` per [`docs/RFC-DOCS-001.md`](docs/RFC-DOCS-001.md).
7. Validate documentation edits with `python scripts/validate-docs.py` (see [`docs/ai/AI_DEVELOPMENT_WORKFLOW.md`](docs/ai/AI_DEVELOPMENT_WORKFLOW.md) and [`docs/ai/AI_APPROVAL_POLICY.md`](docs/ai/AI_APPROVAL_POLICY.md)).

## 6. Open-Source GitHub vs. Internal Jira (`TS`) Dual-Tracking Standard

All maintainers and autonomous AI agents operating on `TUMOhm/tum-socs` MUST enforce the dual-tracking boundary defined alongside [`GIT_FLOW.md`](GIT_FLOW.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md):

1. **Public vs. Internal Separation (No Jira Required for OSS Contributors):**
   - External/open-source contributors operate strictly in **GitHub** (`Issues` + `Pull Requests` targeting `develop`). They **never** require Jira access or a Jira account, and MUST NOT be required to include Jira keys in branch names, commits, or PR descriptions.
   - Maintainers and agents SHOULD open sanitized public GitHub Issues for public bugs, stability fixes, and community-ready features, and close them via `Fixes #<issue>` in PRs targeting `develop`.
   - Accepted branch naming for contributors and maintainers: `feature/gh-<issue>-<desc>`, `feature/<short-desc>`, `bugfix/gh-<issue>-<desc>`, `bugfix/<short-desc>`, `fix/gh-<issue>-<desc>`, `fix/<short-desc>`, or `docs/<short-desc>`. Internal maintainers/bots may optionally use `feature/TS-<id>-<desc>`, `bugfix/TS-<id>-<desc>`, or `fix/TS-<id>-<desc>` (`TS` replaces legacy `SCRUM` for SOC tracking).
2. **Issue Granularity:**
   - Public GitHub Issues cover public bugs, roadmap epics, and community-ready tasks (`help wanted` / `good first issue`). Granular internal subtasks and internal operational records stay in internal Jira (`TS`).
3. **One-Way Dual-Tracking (`Jira PM` / Maintainers):**
   - Internal Jira (`TS-*`) tracks internal epics, subtasks, and EI-VS DoA Level 2 gates (`doa:level-2`).
   - Maintainers and `Jira PM` link **public GitHub Issue/PR URLs inside `TS-*` Jira tickets**. Never insert private Jira URLs into public GitHub Issues, PRs, or commits.
4. **Confidentiality & Automated Leakage Gate (`scripts/check-leakage.py`):**
   - Public GitHub Issues, PR descriptions, review replies, commit messages, and public documentation MUST NEVER leak private tracker URLs, internal security findings, credentials, PII, confidential headers, or internal-only governance chatter. Enforced in CI by `scripts/check-leakage.py`.
