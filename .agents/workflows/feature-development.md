# Feature Development Workflow

1. **Intake:** Assign task ID, pain point, user story, acceptance criteria, scope, exclusions, risk class (`R0`–`R3`), and target EI-VS DoA level (`GEMINI.md` Rule 7).
2. **Discovery:** Inspect actual source/tests at target SHA on `develop` (per `GIT_FLOW.md`); produce evidence-backed impact analysis with `Verified`/`Inferred`/`Unknown` labels.
3. **Design:** Document data/API changes, threat model, fail-closed security handling, migration/rollback, and exact file scope (confirming zero mocks in production folders).
4. **Human design gate:** Required before code changes for `R1`–`R3`; mandatory DoA Level 2 escalation for security boundaries, crypto, identity, or WORM ledger.
5. **Implementation:** Isolated `feature/*` or `bugfix/*` branch from `develop` (never `main` or `develop` directly), small diffs, tests in `tests/`, no unapproved scope expansion.
6. **Verification (Pre-PR Local Gate):** Run `scripts/pre-pr-check.ps1` (with `-WithCoverage` for non-trivial code changes) and capture real outputs:
   - `dotnet build Tum.Socs.sln` / Docker `.NET 8.0` `dotnet test Tum.Socs.sln --configuration Release`
   - `Tum.Siem.Web`: `npm run lint`, `npx tsc -b --noEmit`, `npm run test:unit`, `npm run build` (regenerate `package-lock.json` inside `node:22-alpine` whenever dependencies change; keep unit tests under `tests/` and free of external npm imports so `sonarcloud.yml` LCOV passes without `npm ci`)
   - Security/dependency/secret/container scans and benchmark scripts as relevant; mark unexecuted checks `NOT RUN`.
7. **Independent review:** PR review via CodeRabbit + Sourcery (`docs/AI_CODE_REVIEW_STRATEGY.md`) and independent agent/specialist review; implementer cannot self-approve.
8. **Human merge gate:** Authorized human verifies required CI statuses, review approvals, and DoA compliance; agent cannot merge.
9. **Post-merge:** Release (`release/*`) and deploy are separately approved and executed by a human per `GIT_FLOW.md`; verify health and rollback.

## Risk classes
- **R0:** docs-only, no runtime behavior.
- **R1:** isolated non-security behavior with tests.
- **R2:** API/schema/storage/performance/operations.
- **R3:** authn/authz, crypto, ingestion integrity, detection semantics, retention/WORM, tenant isolation, CI permissions, release/deploy (triggers EI-VS Tier 1 / DoA Level 2 controls).

R2/R3 require explicit design review. R3 requires specialist review. No class bypasses CI or human merge approval.
