# TUM-SOCS — Git Flow Branching & Release Strategy

- **Repository:** `TUMOhm/tum-socs`
- **Governance Baseline:** [RFC-DOCS-001](docs/RFC-DOCS-001.md) · [AGENTS.md](AGENTS.md)

This repository follows the **Git Flow** branching model enforced by GitHub branch governance and CI gates.

---

## 1. Core Branch Architecture

| Branch | Lifecycle | Source | Merges Into | Purpose | Direct Push / Commit? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `main` | Permanent | — | — | Production-ready releases (`vX.Y.Z`). Receives merges from `develop`, `release/*`, or `hotfix/*` only. | **Strictly Prohibited** |
| `develop` | Permanent | `main` | `main` | Primary integration branch. Protected by Ruleset `develop-pr-and-ci`. | **PR Only (No Direct Push)** |
| `feature/*` | Ephemeral | `develop` | `develop` | New capabilities, connectors, parsers, or UI views (`feature/gh-<issue>-<desc>` or `feature/<short-desc>`; internal maintainers/bots may optionally use `feature/TS-<id>-<desc>`). | Allowed in branch |
| `docs/*` | Ephemeral | `develop` | `develop` | Documentation updates (`docs/<category>`). | Allowed in branch |
| `bugfix/*` / `fix/*` | Ephemeral | `develop` | `develop` | Defect and security fixes during active development (`fix/gh-<issue>-<desc>`, `fix/<short-desc>`, or optional internal `fix/TS-<id>-<desc>`). | Allowed in branch |
| `release/*` | Ephemeral | `develop` | `main` & `develop` | Release stabilization, version bumps, release notes (`release/v<version>`). | Stabilization fixes only |
| `hotfix/*` | Ephemeral | `main` | `main` & `develop` | Urgent production security or operational patches. | Hotfix owner only |

---

## 2. Active Branch Governance Rules (`TUMOhm/tum-socs`)

| Branch | Protection Mechanism | Required Checks | Human Approval Gate | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`main`** | Classic Branch Protection | `Build & Test (.NET 8.0 LTS)` | **1 Approval Required** (`dismiss_stale_reviews: true`) | Mandatory human sign-off before production promotion. |
| **`develop`** | Ruleset `develop-pr-and-ci` | `Build & Test (.NET 8.0 LTS)` | Requires Pull Request (`deletion` & force-push blocked) | `0` approvals currently configured for the two-maintainer org bootstrap; restore `1` approval + `Admin`/`Maintain` bypass when onboarding external `write` collaborators. |

Additional automated scans (`CodeQL`, `Trivy`, `Lint, Typecheck & Build (Tum.Siem.Web)`, `Helm, Scripts & Stress Harness Validation`, and `CodeRabbit`) execute on Pull Requests targeting `main` and `develop`.

---

## 3. Standard Developer Workflow

### Starting a Feature, Fix, or Docs Branch

```bash
# Always branch from up-to-date develop
git checkout develop
git pull origin develop

# OSS contributors & maintainers (no Jira key required):
git checkout -b feature/gh-<issue>-<short-description>
# or:
git checkout -b feature/<short-description>

# Internal maintainers / bots (optional TS Jira key; replaces legacy SCRUM):
git checkout -b feature/TS-<id>-<short-description>
```

### Public GitHub vs. Internal Jira (`TS`) Dual-Tracking

This repository enforces clean separation between public open-source collaboration on GitHub and internal engineering tracking in Jira (`TS` project, replacing legacy `SCRUM` for SOC):

- **External / Open-Source Contributors (GitHub-Only):** Work strictly in **GitHub** (`Issues` + `Pull Requests` targeting `develop`). External contributors **never** need Jira access or a Jira account, and must **not** be required to put Jira keys in branch names, commit messages, or PR descriptions. Accepted branch names include `feature/gh-<issue>-<desc>`, `feature/<short-desc>`, `fix/gh-<issue>-<desc>`, `fix/<short-desc>`, and `docs/<short-desc>`.
- **Issue Granularity:** GitHub Issues track public bugs, epic-level features, and community-ready work (`bug_report`, `feature_request`, `sigma_rule_submission`, `help wanted`, `good first issue`), linked via `Fixes #<issue>` in PRs targeting `develop`. Internal implementation subtasks remain in Jira.
- **Internal Maintainer / `Jira PM` Dual-Tracking:** Internal Jira (`TS-*`) tracks internal epics, subtasks, and EI-VS `DoA Level 2` review gates (`doa:level-2`). Maintainers and `Jira PM` link **public GitHub Issue/PR URLs inside `TS-*` Jira tickets** (one-way reference from internal Jira to public GitHub).
- **Confidentiality & Sanitization:** Public GitHub Issues, PR descriptions, comments, docs, and commits MUST NEVER leak private tracker URLs, confidential headers, internal security findings, credentials, PII, or internal-only governance chatter (checked in CI by `scripts/check-leakage.py`). Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) for the full contributor and maintainer/agent tracking contract.

### Commit Message Convention (Conventional Commits)

Use clear Conventional Commits prefixes:
- `feat(<scope>):` new capability or integration
- `fix(<scope>):` bug or security fix
- `refactor(<scope>):` behavior-preserving architectural refactor
- `docs(<scope>):` documentation changes
- `test(<scope>):` test coverage or regression tests
- `ci(<scope>):` CI/CD or security scan workflow updates
- `chore(<scope>):` build/tooling maintenance

### Pull Request Checklist

1. Run local backend and/or frontend verification gates (see [TESTING.md](docs/development/TESTING.md)).
2. Keep Clean Architecture boundaries intact (`CleanArchitectureTests` must pass).
3. Address or explicitly triage CodeRabbit / CodeQL / Trivy findings before merging.
4. Use **Squash and Merge** on feature/fix/docs PRs into `develop` and delete merged branches.

---

## 4. Production Release & Hotfix Promotion

### Promoting `develop` -> `main`
1. Ensure all open PRs for the target release milestone have landed on `develop` and CI is green.
2. Open a Release PR (`develop` -> `main`, or `release/vX.Y.Z` -> `main`).
3. Verify CI (`Build & Test (.NET 8.0 LTS)`), `CodeQL`, `Trivy`, and independent human approval (`1 approval`).
4. Merge into `main` and tag the release cleanly (`vX.Y.Z`).

### Urgent Production Hotfix
1. Branch `hotfix/<issue>` from `main`.
2. Fix, add regression test, verify locally, and open PR into `main` (requires human review + Level 2 DoA if touching security boundaries per [AGENTS.md](AGENTS.md)).
3. After merging into `main`, backport cleanly into `develop` via PR.
