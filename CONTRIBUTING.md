# Contributing to TUM-OpenSIEM (`TUMOhm/tum-socs`)

Thank you for contributing to **TUM-OpenSIEM**. Please read this guide together with [GIT_FLOW.md](GIT_FLOW.md), [CODING_STANDARDS.md](docs/development/CODING_STANDARDS.md), and [TESTING.md](docs/development/TESTING.md) before opening a Pull Request.

---

## Code of Conduct

All participants are expected to follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report unacceptable behavior privately to `security@tum.trust` or the repository maintainers.

---

## Contribution Areas

1. **Sigma Detection Rules (`rules/`):** Add or refine YAML detection rules with MITRE ATT&CK tags and false-positive documentation.
2. **Core Engine & Adapters (`Tum.Log/`):** Improve log decoders, PII sanitization rules, WORM verification, or columnar storage adapters (`ClickHouse` / `DuckDB`).
3. **SIEM Application Layers (`Tum.Siem.*`):** Follow the strict 4-layer Clean Architecture (`Domain` -> `Application` -> `Infrastructure` -> `Server`).
4. **Web Console (`Tum.Siem.Web/`):** Enhance React 19 / TypeScript HUD components using honest telemetry states (no synthetic fallbacks).
5. **Documentation (`docs/`):** Follow [`RFC-DOCS-001`](docs/RFC-DOCS-001.md) and always tag feature status accurately (`IMPLEMENTED`, `PARTIAL`, `IN_PROGRESS`, `PLANNED`, `DEPRECATED`).

---

## Contributing Sigma Detection Rules

Community Sigma rules reside under `rules/` categorized by attack tactic/stage:
- `rules/web/` — SQLi, XSS, Path Traversal, SSRF
- `rules/execution/` — Command execution, PowerShell cradles, reverse shells
- `rules/credential_access/` — Credential dumping, LSASS, Kerberoasting
- `rules/identity/` — Brute-force, privilege abuse
- `rules/ransomware/` — Shadow copy tampering, security log clearing
- `rules/exfiltration/` — Outbound leaks, DNS tunneling

Include `title`, unique `id`, `status`, `level`, `tags` (`attack.*`), `detection`, and `falsepositives`, plus positive and negative unit tests when modifying detection logic.

---

## Issue Tracking & Branch Naming (OSS Contributors vs. Maintainers)

### Open-Source Contributor Flow (GitHub-Only — No Jira Required)

- **No Jira Account Needed:** External contributors work strictly in **GitHub** (`Issues` + `Pull Requests` targeting `develop`). You **never** need Jira access or a Jira account, and you will **never** be asked to put Jira keys in branch names, commit messages, or PR descriptions.
- **Branch Naming:** Branch from `develop` using `feature/gh-<issue>-<desc>`, `feature/<short-desc>`, `fix/gh-<issue>-<desc>`, `fix/<short-desc>`, or `docs/<short-desc>` (for example, `feature/gh-42-syslog-parser` or `fix/worm-checkpoint-flush`).
- **GitHub Issue Scope:** GitHub Issues track **epic-level or community-ready work** (`Bug Report`, `Feature Request`, `Sigma Rule Submission`). Look for `good first issue` or `help wanted` labels for self-contained tasks ready for external contribution.
- **Public Confidentiality:** Never post private Jira URLs, internal security findings, credentials, tokens, PII, or internal-only governance chatter in public GitHub issues, PRs, or commits. Report security vulnerabilities privately per [SECURITY.md](SECURITY.md).

### Maintainer & Bot Dual-Tracking Flow (`TS` Jira <-> GitHub)

- **Public Issue Tracking:** Public bugs, core fixes, and community-ready tasks (`help wanted` / `good first issue`) are tracked via sanitized GitHub Issues and closed through PRs (`Fixes #<issue>`).
- **Internal Jira (`TS` Project):** Internal epics, granular implementation subtasks, and EI-VS `DoA Level 2` review gates (`doa:level-2`) are tracked internally in the `TS` Jira project.
- **One-Way Linking & Hygiene Gate:** Maintainers and `Jira PM` link **public GitHub Issue/PR URLs inside internal `TS-*` Jira tickets** — never paste private tracker URLs or confidential headers into public GitHub Issues, PRs, docs, or commits (checked by `scripts/check-leakage.py`).
- **Optional Internal Branch Naming:** Internal maintainers and automation bots may use `feature/gh-<issue>-<desc>` / `feature/<short-desc>` or optionally `feature/TS-<id>-<desc>` (and `fix/TS-<id>-<desc>`).

---

## Quick Development Workflow

```bash
# 1. Clone from the Organization repository
git clone https://github.com/TUMOhm/tum-socs.git
cd tum-socs

# 2. Checkout and branch from develop (use gh-<issue> or <short-description>; no Jira key required)
git checkout develop
git pull origin develop
git checkout -b feature/gh-<issue>-<short-description>
# or: git checkout -b feature/<short-description>
# (internal maintainers/bots may optionally use: git checkout -b feature/TS-<id>-<short-description>)

# 3. Build and run full .NET verification suite (454 tests)
dotnet build Tum.Socs.sln -c Release
dotnet test Tum.Socs.sln --configuration Release --no-build

# 4. If modifying frontend files (Tum.Siem.Web/)
pushd Tum.Siem.Web
npm ci
npm run lint
npx tsc -b --noEmit
npm run build
popd
```

For environment variables, Docker Compose / ClickHouse / PostgreSQL setup, see [DEVELOPMENT_SETUP.md](docs/development/DEVELOPMENT_SETUP.md).

---

## Pull Request & Review Gates

- **Base Branch:** Target `develop` (never push directly to `main` or `develop`).
- **Automated Checks:** PRs trigger `.NET 8.0 LTS` build & tests (`CleanArchitectureTests` included), Web lint/typecheck/build, Helm/script validation, `CodeQL`, `Trivy`, and `CodeRabbit` AI review.
- **No Unapproved Security Bypasses:** Changes affecting auth, RBAC, cryptography, WORM ledger, or CI permissions must follow human approval requirements in [AI_APPROVAL_POLICY.md](docs/ai/AI_APPROVAL_POLICY.md).
- **Zero-Mock Rule:** Never add fake telemetry generators or test stubs inside production projects (`Tum.Log`, `Tum.Siem.*`, `Tum.Siem.Agent`). All test doubles belong under `tests/`.
- **Licensing Boundary:** Core SIEM components (`Tum.Siem.*`, `Tum.Siem.Agent`, `Tum.Siem.Web`, `rules/`, `tests/`) are licensed under **[GNU AGPLv3](LICENSE)**, while the standalone `Tum.Log` SDK (`Tum.Log/`) is licensed under **[Apache License 2.0](Tum.Log/LICENSE)**. All new files must use the matching repository header and joint copyright attribution (`Pasit Boonpanase and Patchanon Wongtangton`).

---

## Contributor License Agreement (CLA)

Before your Pull Request can be merged into `TUMOhm/tum-socs`, external contributors must sign our [Contributor License Agreement](CLA.md).

- **Why:** `TUM-OpenSIEM` uses `AGPL-3.0-or-later` (and `Apache-2.0` for `Tum.Log`) alongside commercial licensing for enterprise deployments. The CLA grants the TUM-OpenSIEM Maintainers (and their successors and assigns) permission to distribute contributions under both models.
- **How to sign:** Once you open a PR, the CLA check will prompt you to comment:
  ```text
  I have read the CLA Document and I hereby sign the CLA
  ```
- You only need to sign once per GitHub account.
