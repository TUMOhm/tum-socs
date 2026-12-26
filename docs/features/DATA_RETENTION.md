# Data Retention, Replication & Query Pushdown (`IMPLEMENTED` / `PARTIAL` DuckDB & Live Soak)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [ADR-002](../architecture/ADRs/ADR-002-worm-and-columnar-projection.md)
- **Code References:** `TamperProofLogChain.cs`, `LedgerFileReader.cs`, `ColumnarLedgerReplicator.cs`, `ClickHouseSinkAdapter.cs`, `DuckDbSinkAdapter.cs`, `LedgerPiiScrubber.cs`

---

## 1. Storage Tiers & Retention Guarantees

| Tier | Format & Path | Durability & Bounds | Status |
| :--- | :--- | :--- | :--- |
| **Tier 1: WORM Ledger (Source of Truth)** | Daily `tumlog_YYYYMMDD.jsonl` in `Siem:StorageDirectory` | Synchronous disk append with `HashVersion = 2` SHA-256 chain & Merkle root. Configured retention policy `WormRetentionDays >= 90`. Recent RAM read limit `RecentEntryCacheSize = 10,000` (batch trimming with 25% slack retains up to `12,500` entries in memory between trims). | `IMPLEMENTED` |
| **Tier 2: ClickHouse Analytical Store** | `ReplacingMergeTree()` keyed on `(timestamp, log_id)` partitioned by `toYYYYMM(timestamp)` | Async file-tailing via `ColumnarLedgerReplicator`; per-destination checkpoint `clickhouse-{hash12}.checkpoint.json`; `LedgerFileReader` tracks SHA-256 first-line fingerprint to detect purges/recreation safely. | `IMPLEMENTED` *(multi-hour live disk soak: `PARTIAL`)* |
| **Tier 3: DuckDB Embedded Adapter** | Local DuckDB file via `DuckDB.NET.Data.Full` `1.5.6.1` | Compiles and unit-tests in `Tum.Log`; opt-in adapter only (not default Server storage). | `PARTIAL` |
| **Tier 4: WORM Cold Archive & DR Drill** | Copied sealed `tumlog_YYYYMMDD.jsonl` + atomic `archive-manifest.json` in `Siem:WormArchive:ArchiveDirectory` | Copy-only archiving (never moves/deletes live files), configurable `RequireArchiveBeforePurge` retention guard, isolated DR restore-and-verify drill (`ledger dr-drill` & `/api/worm/archive/dr-drill`) emitting signed-off JSON reports. See [WORM_ARCHIVE_DR_RUNBOOK.md](WORM_ARCHIVE_DR_RUNBOOK.md). | `IMPLEMENTED` |

---

## 2. Historical Query Pushdown (`ILogQueryStore`)

- When `Siem:Storage:ClickHouse:Endpoint` is configured, `LogsController` routes queries (`Lucene`-style AST parsed by `EventQueryParser` and translated by `ClickHouseQueryTranslator`) directly to ClickHouse via `ClickHouseSinkAdapter`.
- Unmerged `ReplacingMergeTree` replay rows are deduplicated at read time: the count uses **`FINAL`** (`SELECT count() FROM db.table FINAL WHERE ...`), and the page uses **`LIMIT 1 BY timestamp, log_id`** (a replayed row is an identical ledger copy, so the page is the same, but ClickHouse reads in sort-key order instead of merging the whole window).
- Parses ClickHouse `simple`, `iso`, and `unix_timestamp` output formats fail-closed (`LogStoreUnavailableException` -> `HTTP 503`).
- When ClickHouse is not configured, `InMemoryRecentLogQueryStore` serves queries from the bounded recent ledger window (`RecentEntryCacheSize`).

---

## 3. Offline Raw-PII Scrubbing (`ledger scrub-raw-pii`)

Legacy ledgers created before `RawSnippet` removal can be migrated safely offline:

> [!IMPORTANT]
> **Stop `Tum.Siem.Server` before running this command.** `ledger scrub-raw-pii` executes in a separate process; concurrent appends between the file length check and atomic swap can be lost. Also protect or securely purge `--backup` after verification because the backup preserves pre-scrub raw PII files.

```bash
# Stop the running server/container first, e.g.: docker compose stop tum-siem-appliance
dotnet run --project Tum.Siem.Server -- ledger scrub-raw-pii --storage /path/to/tum_logs --backup /path/to/backup
```

- Verifies chain integrity **before** rewriting files and **after** rewriting files.
- Never removes `MaskedSnippet` / `RedactedSnippet` metadata; removes stale `.replication/*.checkpoint.json` files so ClickHouse replays cleanly; restores original files automatically if post-verification fails.

---

## Persona Reports (`IMPLEMENTED`; AI-written brief `PLANNED`)

`GET /api/reports/persona?days=30` (`compliance:read`) renders three layouts of the same telemetry, shown in the Compliance view with a Print / PDF button:

| Layout | Audience | Content |
| :--- | :--- | :--- |
| Board / Executive | executives, non-technical stakeholders | 7 plain-language KPIs with Green/Amber/Red risk-appetite lights and trend vs the previous period (serious alerts, overdue fixes for actively exploited flaws, exposed systems, personal-data leaks stopped, monitoring coverage, audit-trail integrity, detections in force), a one-page brief and a Decision / Ask list derived from red indicators. No SOC jargon (a test enforces it). |
| IT / Infra Ops | IT and infrastructure | each affected asset with its business area (from the agent group tag: revenue, factory, personal data, internal), the business impact and a dated patch checklist, overdue and business-critical first |
| SOC / Auditor appendix | analysts, auditors | serious events in the window with Sigma rule ids, MITRE techniques and WORM hashes, plus the chain-integrity result |

Thresholds are constants in `PersonaReportService`; periods are measured over the most recent 20,000 ledger entries (a ClickHouse aggregate is the upgrade path for exact month-over-month figures at high volume). Rule matches for the appendix come from a sandbox engine, so the live engine's correlation state is untouched. The brief is deterministic text from verified data; an AI-written brief (guarded by TS-42 redaction and TS-49 grounding) is planned.

## Reports Center (`IMPLEMENTED`)

Report templates, schedules and delivery history under `/api/reports/center`, kept separately for each tenant.

- **Schedules** run on their own: a worker checks every 30 seconds and sends each enabled schedule that is due. `daily`, `weekly` (`dayOfWeek` 0 = Sunday to 6, default Monday) and `monthly` (`dayOfMonth` 1 to 31, default 1; a shorter month uses its last day), at `hourUtc`:`minuteUtc`. After downtime, a missed schedule is sent once, not once per missed day. The due check is per server process, so run one replica.
- **Content:** the template's document as plain text, with each KPI chip replaced by its value for the template's period. Email and archive receive the same text.
- **Email** goes through the enabled SMTP alert channel, to at most 20 recipients. Creating, changing or running an email schedule, or changing a template that one uses, needs `alerts:manage` as well as `compliance:write` (otherwise `403`). The mail server must be allowed by `Notification:AllowedHosts` when that list is set.
- **Archive** goes to `Siem:WormArchive:S3` when configured, otherwise to `Siem:WormArchive:ArchiveDirectory`; other tenants' files are below `tenants/{id}/`. Every run writes its own file. `s3Prefix` accepts only folder names of letters, digits, `.`, `_` and `-`, separated by `/`; a link below the archive directory is refused.
- **Templates:** built-in templates cannot be changed or deleted (save a copy), and a template used by a schedule cannot be deleted (`400`).
- **Storage failures:** an unreadable store is never overwritten; requests fail until it can be read. A run is recorded before its schedule moves on and before it is sent: if either cannot be saved, nothing is sent and the schedule stays due. A server that stops while sending leaves the run as `queued`; it is not sent again. An audit entry that cannot be written is logged as an error and retried from memory, so a restart before the retry loses it.
