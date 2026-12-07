# EI-VS Rule 5 benchmark: hunt

## Host disclosure

- time_utc: 2026-12-02T14:33:01+00:00
- os: Windows-10-10.0.26200-SP0
- cpu: Intel64 Family 6 Model 183 Stepping 1, GenuineIntel
- logical_cpus: 16
- memory_bytes: not available on this OS (state it)
- storage: Docker Desktop (WSL2) named volume: ext4 in a VHDX on NTFS, Kingston SNV3S NVMe SSD; ledger fsync on every acknowledged write
- disk_flush: WORM ledger: write-through + fsync per seal (acknowledged only after it); ClickHouse: server defaults
- python: 3.11.1

## ClickHouse hunt latency (tum_hunter_ro)

- **payload-substring**: cold 10.5 ms (HTTP 200); warm p50 3.6 ms (95% CI 3.4–3.9) | p90 4.5 ms (95% CI 4.2–17.0) | p99 23.7 ms (95% CI 4.5–26.9) | n=30
- **auth-failures-by-user**: cold 5.9 ms (HTTP 200); warm p50 5.0 ms (95% CI 4.9–5.1) | p90 5.3 ms (95% CI 5.2–5.4) | p99 5.4 ms (95% CI 5.3–5.4) | n=30
- **ip-24h**: cold 6.3 ms (HTTP 200); warm p50 6.4 ms (95% CI 6.1–8.1) | p90 25.5 ms (95% CI 8.9–29.2) | p99 32.1 ms (95% CI 20.7–33.5) | n=30

Cold is the first run in this session; server caches are not dropped (that needs an administrator), so treat it as an upper bound of a warm server, not a cold start.

## Raw evidence (kept outside Git)

| File | SHA-256 | Written (UTC) | Rows |
| :--- | :--- | :--- | ---: |
| `hunt-latency.jsonl` | `f43067fdd3178194f095acc506544f7bf797b173395bc9a8aa088ebb57346336` | 2026-12-02T14:33:01+00:00 | 93 |
