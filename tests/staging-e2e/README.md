# TUM-OpenSIEM End-to-End Staging QA Harness (`Env-A`)

Portable, zero-cost local staging environment for **Independent End-to-End QA** covering functional verification (`UC-01`–`UC-30`), Red/Purple attack campaigns (`ATK-01`–`ATK-09`), Chaos/DR (`DR-01`–`DR-06`), Precision (`FP-01`–`FP-03`), Web/Security (`UI-01`–`SEC-02`), and Disk-Flushed Load (`LOAD-01`–`LOAD-02`).

> **Zero-Mock Production Boundary:** Everything in this directory lives strictly under `tests/` and never modifies production assemblies (`Tum.Log`, `Tum.Siem.*`).

---

## 1. Independent QA Rules (Mandatory)

1. **Zero Result Tampering:** Record actual results truthfully (`PASS`, `FAIL`, `BLOCKED`, `NOT RUN`). Never lower thresholds, skip failing assertions, or suppress logs.
2. **Zero Self-Fix (Segregation of Duties):** QA testers **do not** modify production code to make a test pass. Confirmed defects must be filed as Bug tickets for Engineering, then re-tested on the fixed commit after PR merge.
3. **4-Step Pre-Bug Verification Gate (before opening any defect):**
   - **Step 1:** Verify `.env.qa`, container health, ports, and schema state match this guide.
   - **Step 2:** Re-run at least **2 times** to confirm reproducibility.
   - **Step 3:** Inspect server logs, WORM ledger, and DB state to prove the test script itself is not at fault.
   - **Step 4:** Package immutable evidence (`scripts/package-evidence.py`) with Git Commit SHA, ISO-8601 UTC timestamp, exact repro steps, and `manifest.sha256`.
4. **Public Repository Hygiene:** Never commit `.env.qa`, private keys, raw evidence dumps, or internal tracker keys/URLs.

---

## 2. Quickstart for Multi-Tester Teams (Windows / Linux / macOS)

> **Working Directory:** Run all commands below from the **repository root** (`tum-socs/`) so `--env-file` and script paths resolve identically on every machine.

### Step 1: Check Prerequisites
```powershell
pwsh tests/staging-e2e/scripts/check-prereqs.ps1
```
Install missing Phase 1 QA tools (free):
```powershell
npm install -g allure-commandline
winget install GrafanaLabs.k6 --source winget
winget install ShiningLight.OpenSSL.Light
winget install FiloSottile.mkcert
```

### Step 2: Configure Local Throwaway Credentials (Gitignored)
```powershell
Copy-Item tests/staging-e2e/.env.qa.example tests/staging-e2e/.env.qa
# Edit tests/staging-e2e/.env.qa and replace all placeholder passwords/keys.
```

### Step 3: Start Full Staging Stack (`Env-A`, Loopback-Only)
```powershell
docker compose --env-file tests/staging-e2e/.env.qa -f tests/staging-e2e/docker-compose.staging-e2e.yml up -d --build
```
Verify services:
- **TUM-OpenSIEM Console & API:** `http://127.0.0.1:5200/health`
- **ClickHouse:** `http://127.0.0.1:8123/ping`
- **PostgreSQL:** `127.0.0.1:5432` (`tum_siem_qa_cp`)
- **Ollama Local LLM:** `http://127.0.0.1:11434/api/tags`
- **Keycloak OIDC IdP:** `http://127.0.0.1:8080`
- **Mosquitto MQTT (OT):** `127.0.0.1:1883`
- **Toxiproxy (Chaos API):** `http://127.0.0.1:8474`
- **Local Webhook Receiver:** `http://127.0.0.1:8099/health` (`GET /_captured`, `DELETE /_captured`)
- **ClickHouse roles:** the one-shot `clickhouse-roles` service applies `tum_hunter_ro` and `tum_ingestor` on every start (also on an existing volume, and after a password change in `.env.qa`). Benchmarks against this stack pass `--clickhouse http://127.0.0.1:8123 --database tum_siem_qa --hunter-user tum_hunter_ro` with `BENCH_HUNTER_PASSWORD` set to `QA_CLICKHOUSE_HUNTER_PASSWORD`.

### Step 4: Pull Lightweight Local LLM Model (for `UC-16` / `UC-17`)
```powershell
docker exec -it tum-qa-ollama ollama pull qwen2.5:1.5b
```

---

## 3. Parallel 2-Tester Execution Split

Both testers must check out the **exact same `develop` Commit SHA**:
- **Tester A:** `UC-01..04`, `UC-09..12`, `UC-27`, `UC-28`, `UC-30`, `ATK-01..06`, `ATK-08`, `DR-01..06`, `OPS-01..03`, `FP-01`, `FP-03`, `SEC-02`, `LOAD-01`, `LOAD-02`
- **Tester B:** `UC-06`, `UC-07`, `UC-14..25`, `UC-29`, `ATK-07`, `FP-02`, `UI-01..03`, `SEC-01`

Track status in [RTM.md](RTM.md).

---

## 4. Packaging & Merging Evidence (Allure Report + SHA-256 Manifest)

After Tester A and Tester B finish, merge both `allure-results` folders and extra artifacts (k6 JSON, TRX, ZAP HTML) into **one immutable off-Git evidence bundle**:

```powershell
python tests/staging-e2e/scripts/package-evidence.py `
  --out-dir "$HOME/tum-qa-evidence/run-2026-12-02" `
  --tester "tester-a,tester-b" `
  --allure-dir "$HOME/tester-a/allure-results" `
  --allure-dir "$HOME/tester-b/allure-results" `
  --artifact "$HOME/tester-a/k6-summary.json"
```

This generates:
- `run-metadata.json` (Git Commit SHA, branch, UTC timestamp, host hardware disclosure)
- `allure-report.html` (the same report as one self-contained file: open it straight from disk in any browser; needs Allure CLI 2.24+)
- `allure-report/` (Unified interactive HTML report when `allure` CLI is installed; it loads its data over HTTP, so open it with `allure open <dir>/allure-report`, not from `file://`)
- `manifest.sha256` (SHA-256 checksum of every evidence file)

---

## 5. Teardown
```powershell
docker compose --env-file tests/staging-e2e/.env.qa -f tests/staging-e2e/docker-compose.staging-e2e.yml down --volumes
```
