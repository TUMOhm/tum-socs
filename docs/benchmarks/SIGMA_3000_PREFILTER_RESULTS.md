# Sigma 3,000-Rule Aho-Corasick Pre-Filter Benchmark (Single-Machine Local Run)

> [!IMPORTANT]
> **Single-machine local evaluation micro-benchmark — NOT a certified production ingest claim** (per EI-VS Rule 5).
> Measures pure in-memory `SigmaRuleEngine.Evaluate()` throughput and latency with persistent disk WORM ledger write-flush bypassed.

## 1. Environment & Methodology Disclosure

| Parameter | Value |
| :--- | :--- |
| **Run Timestamp (UTC)** | `2026-12-10T16:49:28Z` |
| **CPU** | `Intel(R) Core(TM) i5-14400F` (`X64`, `16` logical CPUs) |
| **Memory** | `31.8 GiB` |
| **OS** | `Microsoft Windows 10.0.26200` |
| **.NET Runtime** | `.NET 8.0.28` (`Release` build) |
| **Storage / Write-Flush Semantics** | `N/A: Domain Independent (in-memory evaluation only; disk WORM write-flush bypassed)` |
| **Network** | `N/A: Domain Independent (in-process evaluation)` |
| **Rule Corpus** | `3,000` deterministic synthetic rules (seed `20261210`): `2,850` keyword-indexed, `150` keyword-less (`5,400` automaton patterns, `26,592` CSR states) |
| **Event Corpus** | `1,000` deterministic events per pass (seed `20261211`, 95% benign / 5% attack across 8 logsources) |
| **Warm-up & Repeats** | `2` warm-up passes + `N = 10` repeated timed runs per mode (`10,000` timed evaluations/mode) |
| **95% CI Formula** | `mean ± t_{0.975, df=9} * s / sqrt(N)` with `t_{0.975, 9} = 2.2622` |
| **Equivalence Proof** | Verified 0 missed detections and 0 extra detections across all 1,000 events before timing |

## 2. Results — Tagged Events (LogsourceIndex + Pre-Filter)

| Mode | Throughput (EPS, mean ± 95% CI) | p50 (µs, ± 95% CI) | p90 (µs, ± 95% CI) | p99 (µs, ± 95% CI) | Alloc / Event (B, ± 95% CI) | Snapshot Build (ms) | Retained Heap (MiB) | Matches / Pass |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Linear (tagged) | 979 ± 17 | 976.56 ± 8.06 | 1217.67 ± 46.87 | 1700.05 ± 211.12 | 197.4 ± 0.1 | 4344.6 | 14.63 | 50 |
| Hybrid — LogsourceIndex only (tagged) | 9,175 ± 628 | 105.23 ± 7.80 | 129.49 ± 8.42 | 207.11 ± 17.97 | 7861.8 ± 0.1 | 4175.6 | 14.32 | 50 |
| Hybrid + Aho-Corasick Pre-Filter (tagged) | 243,447 ± 36,588 | 3.11 ± 0.09 | 5.35 ± 0.14 | 7.61 ± 0.57 | 197.4 ± 0.0 | 4722.7 | 15.26 | 50 |

- **Observed local speedup (tagged):** `248.68x` vs Linear, `26.53x` vs Hybrid (LogsourceIndex only).

## 3. Results — Untagged Raw Events (Pre-Filter Without Logsource Tags)

| Mode | Throughput (EPS, mean ± 95% CI) | p50 (µs, ± 95% CI) | p90 (µs, ± 95% CI) | p99 (µs, ± 95% CI) | Alloc / Event (B, ± 95% CI) | Snapshot Build (ms) | Retained Heap (MiB) | Matches / Pass |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Linear (untagged raw) | 949 ± 25 | 1002.75 ± 18.36 | 1272.34 ± 71.55 | 1964.62 ± 341.88 | 197.4 ± 0.0 | 4344.6 | 14.63 | 50 |
| Hybrid + Aho-Corasick Pre-Filter (untagged raw) | 54,719 ± 1,446 | 16.52 ± 0.15 | 20.20 ± 0.23 | 29.14 ± 2.35 | 197.4 ± 0.0 | 4722.7 | 15.26 | 50 |

- **Observed local speedup (untagged raw logs):** `57.66x` vs Linear (with 0 missed detections).

## 4. Exact Command to Reproduce

PowerShell (Windows):

```powershell
$env:TUM_TEST_SIGMA_BENCH = "1"
$env:TUM_SIGMA_BENCH_OUT = "docs/benchmarks/SIGMA_3000_PREFILTER_RESULTS.md"
dotnet test tests/Tum.Log.Tests/Tum.Log.Tests.csproj -c Release --filter "Category=SigmaBenchmark" --logger "console;verbosity=detailed"
```

Bash (Linux / macOS):

```bash
TUM_TEST_SIGMA_BENCH=1 TUM_SIGMA_BENCH_OUT=docs/benchmarks/SIGMA_3000_PREFILTER_RESULTS.md \
  dotnet test tests/Tum.Log.Tests/Tum.Log.Tests.csproj -c Release --filter "Category=SigmaBenchmark" --logger "console;verbosity=detailed"
```
