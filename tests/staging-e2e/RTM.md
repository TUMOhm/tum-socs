# TUM-OpenSIEM End-to-End Requirements Traceability Matrix (RTM)

- **Standard:** ISO/IEC/IEEE 29119 · ISTQB · OWASP ASVS/WSTG · MITRE ATT&CK v20 · EI-VS v2.0.0 (`GEMINI.md`)
- **Governance:** Independent QA — **Zero Result Tampering** & **Zero Self-Fix**. Every `FAIL` must pass the 4-Step Pre-Bug Verification Gate before opening a defect ticket for Engineering.
- **Status Vocabulary:** `NOT RUN` | `PASS` | `FAIL` | `BLOCKED`

---

## 1. Functional End-to-End Use-Cases (`UC-01` – `UC-30`)

| ID | Domain / Feature | Environment | Assigned Track | Status | Evidence SHA-256 / Defect Ref |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `UC-01` | WORM SHA-256 Merkle Ledger, ECDSA Checkpoint Signing, `ledger scrub-raw-pii`, 1-Byte Tamper Fail-Closed | Env-A | Tester A | `NOT RUN` | — |
| `UC-02` | ClickHouse `ReplacingMergeTree FINAL` Replication, Query Pushdown, Restart Catch-Up, Smart Sampling | Env-A | Tester A | `NOT RUN` | — |
| `UC-03` | PostgreSQL Control Plane Persistence & Encrypted AI Key (`v1:` AES-256-GCM) Across Restarts | Env-A | Tester A | `NOT RUN` | — |
| `UC-04` | Multi-Format Decoders (WinXML, Nginx/Apache, OpenSSH, Firewall, Auditd, Spring, PHP-FPM, OCSF AI) & 32KB ReDoS Guard | Env-A | Tester A | `NOT RUN` | — |
| `UC-05` | Syslog over Mutual TLS (RFC 5425 `:6514`), Plaintext `:514` Disabled, Live `ca.crl` Revocation & Expired CRL Fail-Closed | Env-B | Phase 2 | `NOT RUN` | — |
| `UC-06` | `Tum.Siem.Agent` Lifecycle: `X-Agent-Token` Auth, Inventory, FIM (`WebUploadFimPolicy`), Log Rotation, `SensorSilenceMonitor` | Env-A | Tester B | `NOT RUN` | — |
| `UC-07` | AI Shadow IT & Local LLM/MCP Server Discovery (`AiShadowItDetector`) | Env-A | Tester B | `NOT RUN` | — |
| `UC-08` | Privileged Linux Kernel eBPF File & Network Probes (`tests/ebpf/run-live.sh`) | Env-D | Phase 2 | `NOT RUN` | — |
| `UC-09` | Sigma Engine (36 Rules), Temporal Correlation (`event_count`/`value_count`), Sandbox Dry-Run, `cyber-range` | Env-A/C | Tester A | `NOT RUN` | — |
| `UC-10` | Behavioral Cadence/Entropy, LotL Process Lineage, Identity Risk-Based Alerting (RBA) & Cooldown | Env-A | Tester A | `NOT RUN` | — |
| `UC-11` | Deception Canary Tokens, Decoy Routes (Critical Alert) & Alert Storm Shield (1,000+ Alert Flood) | Env-A | Tester A | `NOT RUN` | — |
| `UC-12` | Autonomous Hunt Worker (H1/H2 over ClickHouse 50k Rows) & Human Containment Approval Gate | Env-A | Tester A | `NOT RUN` | — |
| `UC-13` | Air-Gapped Purple Team Lab (`tests/purple-lab/run-lab.sh`, `[SYNTHETIC]` Isolation, OT Honeypot) & Clean-Room Rule Synthesis | Env-C | Phase 2 | `NOT RUN` | — |
| `UC-14` | OT Protocol Decoding (Modbus/BACnet/MQTT via Mosquitto RO ACL) & ClickHouse vs WORM Telemetry Split | Env-A | Tester B | `NOT RUN` | — |
| `UC-15` | OT Statistical Drift Engine (EWMA `N>=30`, `\|z\|>3.5`, Door-then-Drift, Unauth Write, Off-Shift) & `ot-safety-locked` | Env-A | Tester B | `NOT RUN` | — |
| `UC-16` | BYOM AI Threat Analyzer (Ollama + Cloud), Egress Redaction, Pseudonymization, Injection Quarantine, Grounding, Rate/Concurrency/Byte Caps | Env-A | Tester B | `NOT RUN` | — |
| `UC-17` | Prompt-to-Query Bounded DSL Translator, AI Eval Drift Gate & `TumAiGuard` SDK Telemetry | Env-A | Tester B | `NOT RUN` | — |
| `UC-18` | External OIDC SSO (Keycloak PKCE `S256`, RS256 JWKS, Role Mapping), 39 RBAC Permissions & Logout Revocation | Env-A | Tester B | `NOT RUN` | — |
| `UC-19` | Vulnerability Posture (OSV.dev Public API), CISA KEV Urgent Queue & Offline Fail-Closed Fallback | Env-A | Tester B | `NOT RUN` | — |
| `UC-20` | Alert Channels (Local Webhook Receiver / Discord / Slack) & SOAR Playbook End-to-End + WORM Audit | Env-A | Tester B | `NOT RUN` | — |
| `UC-21` | Cloud Connectors (`docker-socket-proxy`, AWS Emulator / LocalStack, GitHub PAT, Unconfigured Fail-Closed) & EC2 Scaling | Env-A | Tester B | `NOT RUN` | — |
| `UC-22` | Live NTP Time Sync (Chrony / `pool.ntp.org`, Drift > 1s & Stratum Failure Detection) | Env-A | Tester B | `NOT RUN` | — |
| `UC-23` | Multi-Tenant Isolation (`Siem:Tenancy:Enabled=true`, Per-Tenant Ledger, ClickHouse, Postgres Schema, Syslog CIDR) | Env-A | Tester B | `NOT RUN` | — |
| `UC-24` | 15 Compliance Frameworks (ISO 27001, NIST CSF 2.0, AI Pack, Thai CCA/PDPA/CSA), Persona Reports & Web Audit Trail | Env-A | Tester B | `NOT RUN` | — |
| `UC-25` | Full Web Console Playwright E2E (18 Views, TH/EN i18n, 0 Console Errors) & Electron Desktop Console | Env-A | Tester B | `NOT RUN` | — |
| `UC-26` | EI-VS Rule 5 Reproducible Benchmark & 24-Hour Disk-Flushed Soak (`ei_vs_rule5_bench.py`, `soak-verify.sh`) | Env-A / Linux | Tester A / Phase 2 | `NOT RUN` | — |
| `UC-27` | Dataset Catalog/Load with `Siem:EnableDemoTools=true`, 404 by default, no purge endpoint (`DatasetController`) & Smart Sampling Governor API (`GovernorController`) | Env-A | Tester A | `NOT RUN` | — |
| `UC-28` | Alerts, Incident Case Lifecycle (`open`->`resolved`/`false_positive`), Dashboard & Interactive Threat Hunting | Env-A | Tester A | `NOT RUN` | — |
| `UC-29` | PDPA Policy & Live Masking Tester (`ComplianceController`) + Cross-Border Anonymized Rollup & Runtime Monitor (`ResidencyController`) | Env-A | Tester B | `NOT RUN` | — |
| `UC-30` | Deployment Bundle Generator (`DeploymentController` ZIP + `docker compose config` / `helm lint`) & Opt-In DuckDB | Env-A | Tester A | `NOT RUN` | — |

---

## 2. Load, Throughput & Soak Profiles (`LOAD-01` – `LOAD-05`)

| ID | Target Profile | Pass Criteria | Assigned Track | Status | Evidence SHA-256 / Defect Ref |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `LOAD-01` | Disk-Flushed WORM Baseline + Concurrent Hunter Contention | WORM p99 degradation < 20%, 0 extra failures | Tester A | `NOT RUN` | — |
| `LOAD-02` | Tier 1 Single-Node Lab (< 5,000 EPS, HTTP-Batch & UDP-Syslog) | Error rate < 1%, 100% WORM sealed, CH catch-up < 60s | Tester A | `NOT RUN` | — |
| `LOAD-03` | Tier 2 Enterprise Cluster (5k – 50k EPS + Surge Sampling > 10k) | 0% loss on Security/Auth/4xx, benign sampling active > 10k | Phase 3 (Cloud) | `NOT RUN` | — |
| `LOAD-04` | Tier 3 National Flash Crowd (> 150k EPS, KEDA 4 -> 24 Pods) | KEDA scale-out within SLA, zero OOMKill/corruption | Phase 3 (Cloud) | `NOT RUN` | — |
| `LOAD-05` | 24-Hour Sustained Disk-Flushed Soak Test | Zero memory/FD leak, 100% Merkle verify, CH count match | Phase 2 (Linux) | `NOT RUN` | — |

---

## 3. Red/Purple Attack Campaigns (`ATK-01` – `ATK-09`, All 36 Sigma Rules)

| ID | Campaign Scope | Assigned Track | Status | Evidence SHA-256 / Defect Ref |
| :--- | :--- | :---: | :---: | :--- |
| `ATK-01` | Web & Post-Exploitation Kill Chain (9 Rules incl. `php_error_in_upload_dir.yml` + Lineage + H1 Hunt) | Tester A | `NOT RUN` | — |
| `ATK-02` | Identity Takeover, AiTM Phishing, OAuth Abuse & Session Token Replay (7 Rules + RBA + H2 Hunt) | Tester A | `NOT RUN` | — |
| `ATK-03` | Active Directory, Kerberoasting, LSASS Dump, Persistence & Lateral Movement (8 Rules) | Tester A | `NOT RUN` | — |
| `ATK-04` | Defense Evasion, Ransomware Shadow Copy Delete, Canary Tamper & DNS C2 (4 Rules + Silence Monitor) | Tester A | `NOT RUN` | — |
| `ATK-05` | AI & LLM Security — MITRE ATT&CK v20 AI & OWASP LLM (8 Rules + `TumAiGuard` + Injection Quarantine) | Tester A | `NOT RUN` | — |
| `ATK-06` | Behavioral AI-Speed Cadence, Low-and-Slow Beacon & 1,000+ Alert Storm DoS | Tester A | `NOT RUN` | — |
| `ATK-07` | OT/ICS Cyber-Physical Sabotage (Unauth Modbus Write, Off-Shift Setpoint, Drift, `ot-safety-locked`) | Tester B | `NOT RUN` | — |
| `ATK-08` | Adversarial Evasion & Anti-SIEM Attacks (Base64/Unicode Evasion, SSRF, Prompt-SQLi, OCSF Forgery, ReDoS, WORM Tamper) | Tester A | `NOT RUN` | — |
| `ATK-09` | Linux Kernel Stealth SYN Scan & Sensitive File Tracepoints (`tests/ebpf/run-live.sh`) | Phase 2 | `NOT RUN` | — |

---

## 4. Chaos, DR, Operations, Precision & Web Security (`DR-*`, `OPS-*`, `FP-*`, `UI-*`, `SEC-*`)

| ID | Scenario | Assigned Track | Status | Evidence SHA-256 / Defect Ref |
| :--- | :--- | :---: | :---: | :--- |
| `DR-01` | ClickHouse Outage Mid-Ingest -> 100% WORM Durability + Zero-Loss Replication Catch-Up | Tester A | `NOT RUN` | — |
| `DR-02` | PostgreSQL Down -> Auth/RBAC Fail-Closed (`HTTP 503`) | Tester A | `NOT RUN` | — |
| `DR-03` | Disk Full (`ENOSPC` on 10MB `tmpfs` WORM Volume) -> Explicit Error, No Chain Corruption | Tester A | `NOT RUN` | — |
| `DR-04` | Legacy `v1` Ledger & Plaintext API Key Migration + Lost Encryption Key Fail-Closed | Tester A | `NOT RUN` | — |
| `DR-05` | `th-TH` Buddhist Era Locale -> Gregorian Ledger Filenames & Entry IDs | Tester A | `NOT RUN` | — |
| `DR-06` | Graceful `SIGTERM` 5-Second Bounded Drain (Syslog & OT Queue) | Tester A | `NOT RUN` | — |
| `OPS-01` | Bare-Metal Backup & Cold Restore Drill (WORM + Keys + Postgres -> Merkle/ECDSA/AES Verify) | Tester A | `NOT RUN` | — |
| `OPS-02` | Container SBOM & Build-Provenance Attestation (`gh attestation verify`, `cosign`, `syft`, `trivy`) | Tester A | `NOT RUN` | — |
| `OPS-03` | Container Hardening Audit (Non-Root UID `1000`, `:ro` Rules Mount, Zero Leaked Secrets) | Tester A | `NOT RUN` | — |
| `OPS-04` | Local `kind` + Calico/Cilium OT Egress NetworkPolicy Kernel Block | Phase 2 | `NOT RUN` | — |
| `FP-01` | Benign Enterprise IT Noise Replay (1–4h) -> 0% Critical FP, < 1% High FP | Tester A | `NOT RUN` | — |
| `FP-02` | Normal OT Polling Baseline -> 0% False Drift Alerts | Tester B | `NOT RUN` | — |
| `FP-03` | Thai/English PII Precision (Invalid Modulo-11 & Normal Prose Not Over-Masked) | Tester A | `NOT RUN` | — |
| `UI-01` | Cross-Browser Playwright Matrix (Chromium, Firefox, WebKit) | Tester B | `NOT RUN` | — |
| `UI-02` | Stored XSS Payload Escape & OWASP ZAP DAST Security Headers (CSP, HSTS, X-Frame-Options, CORS) | Tester B | `NOT RUN` | — |
| `UI-03` | WCAG 2.1 AA Accessibility Scan (`@axe-core/playwright`, 0 Critical/Serious Violations) | Tester B | `NOT RUN` | — |
| `SEC-01` | JWT Tamper (`alg:none`, Modified Role Claim, Expired Token) & Login Brute-Force Rate-Limit | Tester B | `NOT RUN` | — |
| `SEC-02` | `Toxiproxy` / `tc netem` 500ms Latency & 5% Packet Loss Resilience | Tester A | `NOT RUN` | — |
