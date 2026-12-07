# EI-VS Rule 5 benchmark: detection

## Host disclosure

- time_utc: 2026-12-02T14:33:06+00:00
- os: Windows-10-10.0.26200-SP0
- cpu: Intel64 Family 6 Model 183 Stepping 1, GenuineIntel
- logical_cpus: 16
- memory_bytes: not available on this OS (state it)
- storage: Docker Desktop (WSL2) named volume: ext4 in a VHDX on NTFS, Kingston SNV3S NVMe SSD; ledger fsync on every acknowledged write
- disk_flush: WORM ledger: write-through + fsync per seal (acknowledged only after it); ClickHouse: server defaults
- python: 3.11.1

## Detection quality (golden corpus + adversarial mutations)

- GoldenCorpusReplayTests: 2 passed, 0 failed
- AdversarialEvasionHarnessTests: 16 passed, 0 failed
- Corpus: 31 attack and 27 benign entries. Replay passed: precision 1.00, recall 1.00 (TP 31, FP 0, FN 0, TN 27)
- Mutation coverage (sigma): 377/403 mutated cases detected (93.5 %), 26 known bypasses tracked in the baseline
- Mutation coverage (pii): 32/32 mutated cases detected (100.0 %), 0 known bypasses tracked in the baseline
- Mutation coverage (log-forging): 11/11 mutated cases detected (100.0 %), 0 known bypasses tracked in the baseline
- Mutation coverage (ssrf): 17/17 mutated cases detected (100.0 %), 0 known bypasses tracked in the baseline

## Raw evidence (kept outside Git)

| File | SHA-256 | Written (UTC) | Rows |
| :--- | :--- | :--- | ---: |
| `detection-test-log.jsonl` | `d70035e7770c4ef0b30b416fa9fa6b172cf03deb3f36e569bb1423fcaabace71` | 2026-12-02T14:33:06+00:00 | 249 |
