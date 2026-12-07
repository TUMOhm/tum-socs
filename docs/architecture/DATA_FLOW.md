# Data Flow & Event Lifecycle

- **Status:** Core ingestion, WORM chaining, Syslog, and query paths are `IMPLEMENTED`; live multi-hour ClickHouse soak is `PARTIAL`; eBPF probes are `IN_PROGRESS`.
- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [AGENTS.md](../../AGENTS.md)

---

## 1. End-to-End Telemetry Pipeline

```mermaid
sequenceDiagram
    participant Src as Source (HTTP / Agent / Syslog 5514)
    participant Dec as LogDecoderPipeline
    participant Pipe as EventIngestionPipeline
    participant Pii as TumPiiSanitizer
    participant Worm as TamperProofLogChain (WORM JSONL)
    participant Gov as SmartSamplingGovernor
    participant Sig as SigmaRuleEngine & Risk
    participant Rep as ColumnarLedgerReplicator
    participant CH as ClickHouse (ReplacingMergeTree)

    Src->>Dec: Raw telemetry / syslog frame (<= 32 KB)
    Dec->>Pipe: Normalized TumLogEntry
    Pipe->>Pii: Mask Thai ID, PAN, Phone, Email, JWT, Secrets
    Pii->>Worm: Append synchronously with SHA-256 v2 & Merkle Root
    Worm-->>Pipe: TamperProofReceipt (or fail closed)
    Pipe->>Gov: Evaluate surge rate (after WORM durability)
    alt Critical / Security OR non-surge
        Gov->>Sig: Match 20+ Sigma YAML rules & score risk (0-100)
        Sig->>Pipe: Dispatch alerts if risk >= threshold
    else Benign repetitive polling during surge
        Gov-->>Pipe: Sampled out from live analytics only
    end
    loop Background Polling / Exponential Backoff
        Rep->>Worm: LedgerFileReader reads committed bytes (first-line SHA-256 fingerprint)
        Rep->>CH: Batch INSERT JSONEachRow & save per-destination checkpoint
    end
```

---

## 2. Semantics: Durability, Loss, Ordering & Backpressure

| Stage | Ordering & Backpressure | Durability & Retry Semantics | Status |
| :--- | :--- | :--- | :--- |
| **Syslog UDP (RFC 5426)** | Bounded `Channel<SyslogMessage>` (`QueueCapacity` default `50,000`, byte-budgeted by `MaxQueueBytes` default `64 MiB`; consumer decodes in parallel and seals up to `1,024` per group commit). Drops datagrams & increments `_droppedMessages` counter if queue is full or oversized. | Decouples socket receive from disk WORM persistence; drains accepted queue for up to `5s` on shutdown. | `IMPLEMENTED` |
| **Syslog TCP (RFC 6587)** | Octet-counting & LF framing (`SyslogFrameReader`), bounded connection semaphore (`MaxTcpConnections = 256`), idle timeout (`300s`). Backpressures sender via `Channel` wait. | Drains accepted frames up to `5s` on shutdown. | `IMPLEMENTED` |
| **WORM Ledger (`TamperProofLogChain`)** | Single-writer `SemaphoreSlim` serializes `AppendEntryAsync` -> strict append order & sequential `PreviousEntryHash`. | Synchronous append to daily `tumlog_YYYYMMDD.jsonl` + HashVersion `v2` + Merkle root **before** updating in-memory head (`RecentEntryCacheSize = 10,000` default). | `IMPLEMENTED` |
| **Columnar Replication (`ColumnarLedgerReplicator`)** | `LedgerFileReader` tracks byte offset + SHA-256 first-line fingerprint. Handles ledger purge/recreation by resetting offset to `0` even if file grew past old offset. | Checkpoints keyed by destination (`clickhouse-{hash12}.checkpoint.json`). Retries on failure with exponential backoff up to `30s`; crashes between insert and checkpoint replay idempotently. | `IMPLEMENTED` |
| **Query Execution (`ILogQueryStore`)** | When ClickHouse is configured: parameterized SQL (`param_*`) on `ReplacingMergeTree` deduplicates replayed rows (`FINAL` for the count, `LIMIT 1 BY timestamp, log_id` for the page); otherwise queries bounded in-memory ledger (`InMemoryRecentLogQueryStore`). | Fails closed (`HTTP 503` via `LogStoreUnavailableException`) if ClickHouse is unreachable or returns malformed timestamps/JSON. | `PARTIAL` *(live soak pending)* |
| **PII Scrubber CLI (`ledger scrub-raw-pii`)** | Offline tool verifies chain integrity **before** and **after** atomic file rewrite, creates backup directory, and clears stale replication checkpoints. | Restores all modified ledger files automatically on post-verification failure. | `IMPLEMENTED` |
