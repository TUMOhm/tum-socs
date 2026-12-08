# Threat Detection, Risk Scoring & Hunting Engine (`IMPLEMENTED` / `IN_PROGRESS` eBPF)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** `SigmaRuleEngine.cs`, `DynamicRiskEngine.cs`, `ThreatHuntingService.cs`, `PostureAndCveService.cs`, `EbpfFileTracingService.cs`

---

## 1. Multi-Stage Detection Pipeline (`IMPLEMENTED`)

1. **Inline Bidirectional Threat & Leak Shield (`Tum.Log`):**
   - `TumThreatDetector` inspects inbound request paths/queries/payloads.
   - `OutboundLeakDetector` scans outbound payloads for exposed secrets, DB exceptions, and stack traces without storing raw snippets.
2. **Sigma Evaluation (`SigmaRuleEngine` & `SigmaCorrelationEngine`):**
   - Compiles YAML rules from `rules/` and `{StorageDirectory}/custom_rules/` (`24` baseline rules including CEF/LEEF firewall block, Kubernetes Audit pod exec/RBAC escalation, Sigma v2 `event_count` / `value_count` temporal correlation rules + user-defined custom rules).
3. **Dynamic Contextual Risk Scoring (`DynamicRiskEngine`):**
   - Produces a continuous `0–100` risk score combining Sigma match levels + high-impact MITRE bonus (`T1059`, `T1068`, `T1003`, `T1041`), inbound threat detections, outbound data leaks, PII redaction density (`PiiRedactedCount`), and configured `EnvironmentMultipliers` (e.g. `Production`); dispatches webhooks/Slack/Discord via `IAlertDispatcher` when breaching configured `AlertRiskThreshold`.

---

## 2. Threat Hunting & MITRE ATT&CK Coverage (`IMPLEMENTED`)

`ThreatHuntingService` (Wave B) correlates authentic WORM entries, compiled Sigma rules, and endpoint telemetry across **14 Enterprise MITRE ATT&CK Tactics** (`TA0043` Reconnaissance through `TA0040` Impact), producing hunting timelines and technique heatmaps via `ThreatHuntingController` (`radar:read` / `logs:read`).

---

## 3. Endpoint Posture, CVE & eBPF Posture

| Capability | Status | Details |
| :--- | :--- | :--- |
| **SCA Posture & OSV.dev CVE Scan** | `IMPLEMENTED` | `PostureAndCveService` evaluates runtime posture checks and queries `https://api.osv.dev/v1/querybatch` (max `100` packages/batch) fail-closed. |
| **Passive FIM (SHA-256)** | `IMPLEMENTED` | `Tum.Siem.Agent` computes authentic file SHA-256 hashes; `EndpointDepthService` detects hash/baseline drift. |
| **Compliance Frameworks Evaluator** | `IMPLEMENTED` | `ComplianceFrameworksService` evaluates 15 frameworks honestly from live config, WORM integrity, audit trail, FIM, NTP and incident state, including ISO/IEC 27001:2022 Annex A, NIST CSF 2.0 and a Thai statutory pack (Computer Crime Act s.26, PDPA s.37(4), Cybersecurity Act CII) built on the same checks. Readiness evidence only, never a certification. |
| **Kernel eBPF Probes** | `IN_PROGRESS` | `EbpfPacketSniffer`, `EbpfFileHookMonitor`, and `EbpfFileTracingService` are user-space simulated prototypes; live kernel eBPF hooks are not active. |

---

## Process Lineage & LotL Intent Chains (`ProcessLineageTracker`) — `IMPLEMENTED` (in-memory, per instance; ClickHouse lineage `PLANNED`)

Process, file and network events are linked per endpoint (the agent id the ingest controller appends, else `ApplicationName`) through `pid`/`ppid` and reported as one `lotl-intent-chain` behavioral finding (score 90, alerted as `BEHAVIORAL_LOTL_INTENT_CHAIN`) when, within 30 minutes, one process subtree shows:

1. a network-facing service or AI agent ancestor (nginx, httpd, php-fpm, node, java, gunicorn/uvicorn, w3wp, langflow, ...),
2. a shell, interpreter or LotL tool below it (sh/bash, powershell, python, curl/wget, nc, openssl, kubectl, cloud CLIs, certutil, ...),
3. a credential or secret read (`/etc/shadow`, `.aws/credentials`, `.kube/config`, `.ssh/id_*`, `/proc/*/environ`, `.env`, `ntds.dit`, ...), as a file event or on a command line,
4. an outbound connection to a public address.

Steps are classified by binary name and path category, never by flags, so polymorphic variants of the same intent produce the same chain; an admin shell (sshd → bash) doing the same steps is not a service chain. Every process below the service must have started within the window before the connection; the credential read must fall in that window (and not after the connection); a confirmed process start replaces the record, so evidence never survives PID reuse; only read-capable file access counts; failed, refused or inbound connections never complete a chain; and the peer must be a public IP (a hostname alone is unknown scope). A service instance reports once per episode. Event payload contract (key=value tokens):

| Event | Keys |
| :--- | :--- |
| `PROCESS.*` | `pid`, `ppid` (or `parent_pid`), `exe` (or `image`/`process`), optional `cmd` |
| `FILE.READ` / `FILE.OPEN` / `FILE.ACCESS` (or any `FILE.*` with `access`/`op` containing read) | `pid`, `path` |
| `NET.*` / `NETWORK.*` | `pid`, `dst` and/or `dst_ip` (`dest_ip`/`remote_ip`/`daddr`), optional `result`, `direction` |

State is in memory per instance (20k processes per host, 5k hosts); ClickHouse lineage queries are the upgrade path for multi-replica or multi-day chains.
## Adversarial Evasion Harness (CI gate)

`AdversarialEvasionHarnessTests` runs deterministic evasion mutations against four boundaries on every test run:

| Target | Seeds | Mutations | Gate |
| :--- | :--- | :--- | :--- |
| Sigma detection | every golden-corpus attack | case, whitespace/tab, `%20`, `+`, SQL `/**/`, zero-width, Cyrillic homoglyphs, fullwidth, HTML entities, base64 | no new bypass vs. `Fixtures/adversarial-baseline.json` |
| `TumPiiSanitizer` | Thai ID, card, email, phone | dash/space/dot groups, fullwidth digits, zero-width, adjacent letters | zero escapes |
| `LogText` (log forging) | CR/LF, NEL, U+2028/2029, VT, FF, ANSI, NUL | — | zero escapes |
| SSRF guard | metadata / link-local hosts | decimal, hex, octal, IPv4-mapped, trailing dot, case | zero escapes |

The baseline lists tolerated bypasses (currently only base64-wrapped payloads, left to the Sigma `base64` modifiers). A new bypass fails the build; a listed one that stops bypassing also fails, so the list only shrinks. Re-record deliberately with `TUM_ADVERSARIAL_RECORD=1`. Rates are printed per target.

Hardening this harness drove: each Sigma rule matches as written OR on evasion-normalized text, decided per whole rule (so a normalized `not` filter can never suppress a raw match), with `contains` comparing canonical text (`SigmaEvasionNormalizer`: HTML/URL decode, NFKC, format characters removed, SQL comments and whitespace runs collapsed, common Cyrillic/Greek confusables folded). The raw match still applies, so normalization can only add detections. `TumPiiSanitizer` strips format characters and maps fullwidth ASCII before matching, accepts any `[ .-]` grouping and adjacent letters for Thai IDs and cards (checksum/Luhn validation still decides) and for phones after the `0`/`+66` prefix digit (e.g. `08-1234-5678`, `081-234-5678`, `+66 81 234 5678`). Raw secrets are masked before canonicalization, so canonicalizing punctuation can't shift a secret's boundary.
