# EI-VS Rule 5 benchmark: ingest

## Host disclosure

- time_utc: 2026-12-02T14:33:00+00:00
- os: Windows-10-10.0.26200-SP0
- cpu: Intel64 Family 6 Model 183 Stepping 1, GenuineIntel
- logical_cpus: 16
- memory_bytes: not available on this OS (state it)
- storage: Docker Desktop (WSL2) named volume: ext4 in a VHDX on NTFS, Kingston SNV3S NVMe SSD; ledger fsync on every acknowledged write
- disk_flush: WORM ledger: write-through + fsync per seal (acknowledged only after it); ClickHouse: server defaults
- python: 3.11.1

## Sealed ingest (WORM, disk-flushed acknowledgement)

- **baseline**: p50 5.2 ms (95% CI 5.2–5.2) | p90 27.9 ms (95% CI 27.6–28.3) | p99 36.9 ms (95% CI 36.6–37.5) | n=28550 | achieved 95 acknowledged EPS (target 200) | 0 failed (0.00 %)
- **hunter-load**: p50 5.1 ms (95% CI 5.1–5.2) | p90 27.4 ms (95% CI 27.0–27.8) | p99 36.9 ms (95% CI 36.5–37.2) | n=29493 | achieved 98 acknowledged EPS (target 200) | 0 failed (0.00 %)

WORM p99 degradation under 2 concurrent hunter clients: 0.0 % (limit 20 %): **PASS**
Hunter queries run: 5991 (5271 refused or failed; refusals by the hunter limits are expected)

## Raw evidence (kept outside Git)

| File | SHA-256 | Written (UTC) | Rows |
| :--- | :--- | :--- | ---: |
| `ingest-baseline.jsonl` | `446816957695ffa750d9817968b5d0c9819b082ede82e938ed8dc9e159c42d15` | 2026-12-02T14:25:03+00:00 | 28550 |
| `ingest-hunter-load.jsonl` | `da9f97c33f13dd442df8973b07fc64291ccb3a7769b6084dfd7892e871b409a4` | 2026-12-02T14:30:03+00:00 | 29493 |
| `hunter-queries.jsonl` | `75e45db8d7acf73b6c30e7fe9ca04f9c955137475ac8ac9d3016384c7bb02950` | 2026-12-02T14:30:03+00:00 | 5991 |
