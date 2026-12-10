# Sigma Rule Integration & Rule Lifecycle (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`SigmaController.cs`](../../Tum.Siem.Server/Controllers/SigmaController.cs), `SigmaRuleLoaderService.cs`, `SigmaRuleEngine.cs`, `rules/`

---

## 1. Built-In Rule Corpus (`22` Baseline Rules)

The repository ships **22 baseline YAML rules** under `rules/` (including 2 Sigma v2 temporal `event_count` and `value_count` correlation rules handled by `SigmaCorrelationEngine`):
- `rules/web/` — Web exploitation, SQLi, XSS, SSRF, Path Traversal
- `rules/execution/` — Suspicious PowerShell remote download cradles, reverse shells, Office spawning cmd
- `rules/credential_access/` — LSASS dumping / Mimikatz, Kerberoasting
- `rules/identity/` — High-frequency brute-force authentication failures, AD trust enumeration
- `rules/ransomware/` — Windows Security Event Log tampering/clearing (`wevtutil` / `vssadmin`)
- `rules/exfiltration/` — DNS tunneling, AI prompt injection / credential exfiltration probes
- `rules/web_post_exploit/` — shell spawned by a web server, PHP-FPM or Java process (high; needs `ParentImage`: Windows 4688 or a Linux process-lineage source, since auditd gives only the parent pid), shell run as a web service account without a known parent (medium lead; PHP `mail()`, CMS cron and plugins are documented false positives), JVM exploit primitives in Java logs (JNDI, Spring4Shell binding, SpEL/OGNL runtime calls, TemplatesImpl, ysoserial), Java exception bursts (≥ 10 per process — application, host and pid — within 2 minutes), PHP scripts written to upload/media/cache/temp directories (FIM, double extensions included)

### Field names

Besides the `TumLogEntry` columns (`EventName`, `CommandLine`/`payload`, `ClientIp`, `RequestPath`, `HttpMethod`, `StatusCode`, `UserId`, ...), `SigmaFieldMap` resolves five fields from `TumLogEntry.Attributes`: `ParentImage` (`parent_image`, `ParentProcessName`), `Image` (`process_name`, `NewProcessName`), `DestinationIp` (`dst_ip`), `DestinationPort` (`dst_port`), `BytesReceived` (`bytes_received`), `Hostname` (`host`, `computer`) and `ProcessId` (`pid`). They compare as text and are null when the entry lacks them. The event query language accepts the same fields as `parent:`, `image:`, `dstip:`, `dstport:` and `bytesreceived:`.

---

## 2. Dynamic Custom Rules & Sandbox Testing (`SigmaController`)

| Action | Route | Permission Policy | Persistence |
| :--- | :--- | :--- | :--- |
| **List Rules + MITRE Mapping** | `GET /api/sigma/rules` | `rules:read` | Returns built-in (`standard`) and custom rules with `enabled` state |
| **Sandbox Dry-Run Test** | `POST /api/sigma/rules/test` | `rules:read` | Evaluates raw log or fields against compiled rules & computes risk **without persisting to WORM** |
| **Create / Upload Custom Rule** | `POST` endpoints on `SigmaController` | `rules:write` | Persists validated YAML into `{StorageDirectory}/custom_rules/{id}.yml` and reloads engine |
| **Enable / Disable Rule** | Toggle endpoints on `SigmaController` | `rules:write` | Persists toggle state in `{StorageDirectory}/rule_states.json` across restarts |
| **Delete Custom Rule** | `DELETE` endpoint on `SigmaController` | `rules:delete` | Removes rule from engine immediately; if deleting the `.yml` file fails, `DeleteRule` logs a warning and returns `true` (check warnings so leftover artifacts do not reload on restart). |
| **External Rule Report / Reload / Import** | `GET /api/sigma/external/report`, `POST /api/sigma/external/reload`, `POST /api/sigma/external/import` | `rules:write` | Loads external `.yml`/`.yaml`/`.zip` rules at runtime with compatibility validation, ReDoS guard, logsource bucketing, deterministic built-in ID precedence, DRL-1.1 attribution warnings, and atomic engine rebuilds. See [SIGMA_EXTERNAL_LOADER.md](SIGMA_EXTERNAL_LOADER.md). |
