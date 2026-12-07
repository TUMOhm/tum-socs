# ADR-002: WORM Ledger Source-of-Truth & Async ClickHouse Projection (`IMPLEMENTED` / `PARTIAL`)

- **Status:** `IMPLEMENTED` core ledger & replicator; `PARTIAL` multi-hour ClickHouse soak validation
- **Governance:** [RFC-DOCS-001](../../RFC-DOCS-001.md) · [EI-VS v2.0.0 Rule 4](../../../GEMINI.md)

## Context

Statutory audit requirements (Thai CCA Sec 26 alignment pattern) forbid buffering audit logs exclusively in RAM or letting an external analytical store outage block or lose telemetry ingestion. Conversely, querying multi-month audit history directly from JSONL files does not scale for interactive SecOps filtering. Meanwhile, ClickHouse `ReplacingMergeTree` background merges are asynchronous, meaning crash-replayed batches can temporarily leave duplicate `(timestamp, log_id)` rows visible.

## Decision

1. **WORM Ledger First (`TamperProofLogChain`):** Every ingested event is sanitized for PII and synchronously sealed into append-only daily JSONL files with HashVersion `v2` SHA-256 chaining and binary Merkle root **before** downstream sampling or replication.
2. **Async File-Tailing Projection (`ColumnarLedgerReplicator`):** ClickHouse ingestion tails WORM files using byte offsets + first-line SHA-256 fingerprints (`LedgerFileReader`) and destination-keyed checkpoints (`clickhouse-{hash12}.checkpoint.json`), isolating ingestion availability from ClickHouse downtime.
3. **Deduplicated Parameterized Query Pushdown (`ILogQueryStore`):** When ClickHouse is configured, `ClickHouseSinkAdapter` executes bound `param_*` queries on `ReplacingMergeTree`, deduplicated with `FINAL` (count) and `LIMIT 1 BY timestamp, log_id` (page), and parses `simple`, `iso`, and `unix_timestamp` formats fail-closed (`LogStoreUnavailableException` -> `HTTP 503`).

## Consequences

- **Positive:** Zero log loss if ClickHouse restarts; purge/rotation resets checkpoint cleanly; replayed batches never inflate query counts or produce duplicates; injection-proof parameterized queries.
- **Trade-off:** `FINAL` trades read-time merge overhead for strong deduplication, so it is kept for the count (sort key only) while the page deduplicates with `LIMIT 1 BY` (TS-124: a `FINAL` page merged the whole window on every query); live multi-hour high-EPS ClickHouse soak telemetry remains to be certified under EI-VS Rule 5.

## Keyed ledger hashing (hash v3)

- **Why:** a plain SHA-256 chain (v1/v2) detects accidental corruption, but anyone who can rewrite `tumlog_*.jsonl` can recompute every hash after an edit. With `Siem:Ledger:HmacKey` set (env `Siem__Ledger__HmacKey`, base64, at least 32 bytes), new entries are sealed as **v3 = HMAC-SHA256 over the v2 payload**, which cannot be recomputed without the key.
- **Compatibility:** existing v1/v2 entries keep verifying; a ledger may be v2 up to the point the key was enabled and v3 afterwards.
- **Fail-closed rules:** once a v3 entry appears, any later entry with a lower version fails verification (no downgrade to unkeyed hashes); v3 entries without the configured key, or with a different key, fail verification.
- **Key custody:** keep the key outside the ledger host's write path (secret store / KMS / HSM). A host compromise that also reads the key can still forge, so pair this with off-host anchoring of the chain head where that threat matters.
- **Rotation:** the key is not versioned per entry, so rotating means sealing a new segment: archive and verify the current ledger with the old key, start a new storage directory (there is no runtime purge API: the ledger is never erased in place), then start with the new key. Entries sealed under the old key only verify with the old key.
- **Residual gap:** an attacker without the key could replace the *entire* ledger with a fresh, consistent unkeyed v2 chain; detecting that needs an external anchor of the head (e.g. periodic export of the head hash/Merkle root).
