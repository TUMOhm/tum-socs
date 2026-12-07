# EI-VS Rule 5 benchmark: ingest with 4 hunter clients

Re-test of the 4-hunter case after limiting `tum_hunter_ro` to `max_threads = 2` and `os_thread_priority = 19`
(`10-tum-roles.sh`). The same run without those two limits, on the same host earlier the same day, measured a WORM
p99 degradation of 26.6 % (FAIL: baseline p99 78.1 ms, under load 98.9 ms). The QA run that reported 265.6 % used the
unrestricted admin user because the staging stack had no `tum_hunter_ro` (fixed separately). This is a shared
Windows/WSL2 workstation, so the baseline phase is itself noisy; the dedicated NVMe host re-test stays open.

## Host disclosure

- time_utc: 2026-12-02T17:59:28+00:00
- os: Windows-10-10.0.26200-SP0
- cpu: Intel64 Family 6 Model 183 Stepping 1, GenuineIntel
- logical_cpus: 16
- memory_bytes: not available on this OS (state it)
- storage: Docker Desktop (WSL2) named volume: ext4 in a VHDX on NTFS, Kingston SNV3S NVMe SSD; ledger fsync on every acknowledged write
- disk_flush: WORM ledger: write-through + fsync per seal (acknowledged only after it); ClickHouse: server defaults
- python: 3.11.1

## Sealed ingest (WORM, disk-flushed acknowledgement)

- **baseline**: p50 6.5 ms (95% CI 6.4–6.5) | p90 24.0 ms (95% CI 23.9–24.1) | p99 74.7 ms (95% CI 74.1–75.3) | n=28317 | achieved 94 acknowledged EPS (target 200) | 0 failed (0.00 %)
- **hunter-load**: p50 6.4 ms (95% CI 6.3–6.4) | p90 16.4 ms (95% CI 16.3–16.5) | p99 34.4 ms (95% CI 32.6–36.2) | n=34399 | achieved 115 acknowledged EPS (target 200) | 0 failed (0.00 %)

WORM p99 degradation under 4 concurrent hunter clients: -53.9 % (limit 20 %): **PASS**
Hunter queries run: 12015 (11295 refused or failed; refusals by the hunter limits are expected)

## Raw evidence (kept outside Git)

| File | SHA-256 | Written (UTC) | Rows |
| :--- | :--- | :--- | ---: |
| `ingest-baseline.jsonl` | `052fcdd683858886b0663effccbf6be22fdd9d5e8ff5686d599f80fbb66e25d2` | 2026-12-02T17:51:21+00:00 | 28317 |
| `ingest-hunter-load.jsonl` | `b9422fc42c99f02f2fdc4ace28fb4fa9b475eac5c114866d3515e3fc2d4b0d70` | 2026-12-02T17:56:21+00:00 | 34399 |
| `hunter-queries.jsonl` | `2b84edcfbb76dc018c0cf02362305091d41f22ab2158f923bb2f629ee809286a` | 2026-12-02T17:56:21+00:00 | 12015 |
