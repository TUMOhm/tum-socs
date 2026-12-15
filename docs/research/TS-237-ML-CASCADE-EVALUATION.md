# TS-237: 4-Stage Cascade Inline ML Detection Evaluation

**Ticket:** TS-237  
**Status:** `EVALUATED` (Research & Isolated Benchmark Harness Complete)  
**Baseline Standard:** EI-VS v2.0.0 (`GEMINI.md`)  
**Benchmark Harness:** [`tests/ml-cascade-bench/`](../../tests/ml-cascade-bench/Tum.MlCascadeBench.csproj)  
**Raw Report Artifact:** [`latest-benchmark-report.json`](../../tests/ml-cascade-bench/results/latest-benchmark-report.json) (SHA-256: `06918731a7cb1bb576c67d971fbf0ce66f1ff81dd7b3b442277b6033bec6bd27`)

---

## 1. Executive Summary & Go/No-Go Recommendation

**Verdict: CONDITIONAL GO**

1. **Stage 3 (Zero-Alloc Pure-C# Flattened Tree Gate) — GO:**
   - **Verified** on host hardware: `307,044.8 EPS` standalone (`p50 = 3.000 us`, `p99 = 6.800 us`) and **`0.00 B/event` managed heap allocation** across 200,000 events.
   - Adding Stage 3 inline after `SigmaRuleEngine` (Stage 1+2) preserves inline throughput (`137,970.6 EPS` vs `136,271.2 EPS` baseline) while doubling obfuscated-attack recall from **`36.25%` to `72.50%`** (+36.25 percentage points) and raising overall F1 from **`75.21` to `87.14`**.
2. **Stage 4 (Selective Async Off-Hot-Path Deep Scorer) — CONDITIONAL GO (<= 1% Forwarding Cap):**
   - Stage 3's lexical-only features incur a `10.00%` overall FPR (`20.00%` on hard-negative benign developer/ORM logs) when used as a standalone binary classifier.
   - Forwarding gray-zone events to a bounded off-hot-path async queue (`Channel<T>`, capacity `1024`, 2 workers modeling `20 ms` INT8 ONNX CPU inference) is **sustainable at `1%` forwarding** (`149,229.8 EPS`, `p99 = 17.400 us`, `0.00%` drops), but **saturates severely at `5%` (`70.29%` drops, `-36.9%` EPS)** and **`10%` (`84.21%` drops, `-68.0%` EPS, `p99 = 52.500 us`)**.
   - **Condition for Production Integration:** Stage 3 must operate with a **two-threshold policy** (high-confidence block/alert vs. gray-zone forward) capped at `<= 1%` forwarding volume, and Stage 4 ONNX integration must remain behind an optional `Tum.Siem.Application` port so core `Tum.Log` / Native AOT deployments retain zero native dependency bloat.

---

## 2. Literature Review (Verified Works, 2015–2025)

### 2.1 Cascaded Multi-Stage Intrusion & WAF Classifiers
High-throughput WAF and NIDS architectures consistently avoid running deep neural models on every packet or log line. Instead, they pair a fast deterministic first-stage filter (regex, Aho-Corasick, or dimensionality reduction such as LSA) with heavier second-stage classifiers only for ambiguous traffic. For example, *Advancing SQL Injection Detection for High-Speed Data Centers: A Novel Approach Using Cascaded NLP* (arXiv) demonstrates cascading lightweight lexical/statistical filtering before deep NLP inspection to sustain data-center line rates without uniform transformer latency penalties.

### 2.2 Cache-Optimal & Zero-Allocation Decision Tree Inference
Naive object-oriented decision trees suffer from pointer-chasing cache misses, branch mispredictions, and GC pressure under high EPS:
- **QuickScorer** (Lucchese et al., SIGIR 2015) reformulates tree ensemble evaluation into contiguous bitvector operations aligned with CPU caches, achieving 2x–9x speedups over pointer-based traversals.
- **RapidScorer** (Ye et al., KDD 2018) extends QuickScorer with run-length encoded *epitome* bitvectors for data-level parallelism.
- **Treelite** (Cho & Li, SysML/MLSys 2018) compiles tree ensembles into flat native code/arrays to eliminate dynamic node-object indirection.

In .NET 8 Native AOT, storing a trained GBDT ensemble as contiguous primitive arrays (`int[] FeatureIndices`, `float[] Thresholds`, `float[] LeafValues`, `int[] LeftChildren`, `int[] RightChildren`) evaluated over `stackalloc float[16]` and `ReadOnlySpan<char>` achieves the same cache-locality and zero-allocation benefits without C++ interop.

### 2.3 INT8 Quantized Payload & Prompt-Injection Classifiers
Recent prompt-injection and guardrail research highlights both the capability and the latency/over-defense constraints of encoder-only transformers:
- **ProtectAI `deberta-v3-base-prompt-injection-v2` (INT8 ONNX):** Quantizing DeBERTa-v3-base (~200M params) to INT8 ONNX reduces footprint to ~83–270 MB while retaining ~99% of FP32 AUC-ROC, with median CPU inference latency around **~50–101 ms** depending on token length and CPU architecture (Apple Silicon / Xeon).
- **Meta Llama Prompt Guard 2 (22M / 86M):** Lightweight DeBERTa-based classifiers report **~19 ms** (22M) to **~92 ms** (86M) at 512 tokens on GPU, and tens of milliseconds on CPU.
- **Sentinel** (*Sentinel: SOTA model to protect against prompt injections*, arXiv:2506.05446, June 2025) builds on `ModernBERT-large` for sub-100 ms pre-execution gateway filtering.
- **InjecGuard** (*InjecGuard: Benchmarking and Mitigating Over-defense in Prompt Injection Guardrail Models*, arXiv:2410.22770, Oct 2024) and **DMPI-PMHFE** (arXiv, June 2025) document that pure transformer classifiers still suffer from trigger-word false positives (e.g., benign text containing `"ignore"` or `"system"`) and context dilution, motivating hybrid heuristic + semantic cascades.

> **Epistemic Boundary (EI-VS Rule 6):** Because this repository does not bundle a 200 MB ONNX Runtime model binary, Stage 4 in `tests/ml-cascade-bench/` **models** the `20 ms/event` INT8 CPU inference cost across 2 async workers while **empirically measuring** the real `Channel<T>` enqueue, contention, drop rate, and hot-path tail latency. Exact on-host INT8 ONNX inference latency on target SME hardware remains **Unknown** until a Phase 2 ONNX Runtime spike.

---

## 3. Methodology & Reproducible Testbed (EI-VS Rule 5)

| Parameter | Verified Value |
| :--- | :--- |
| **OS** | `Microsoft Windows 10.0.26300` (X64) |
| **CPU** | `Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz` (6 cores, 12 logical processors) |
| **RAM** | `16,205 MB` (15.83 GiB), `.NET 8.0.0` (`ServerGC`) |
| **Dataset** | [`samples.jsonl`](../../tests/ml-cascade-bench/Dataset/samples.jsonl) — 230 samples (70 standard attacks, 80 obfuscated attacks, 40 standard benign, 40 hard-negative benign) |
| **Dataset SHA-256** | `2a2cebfebcf53b4296e992e941419b1a7ea1c2e7e16fb159c30309c4256720ca` |
| **Warm-up / Sample Size** | `40,000` warm-up events; `10` batches x `20,000` events = `200,000` measured events per mode |
| **Statistics** | Mean EPS, sample StdDev, 95% CI ($\bar{x} \pm 1.96 \cdot s / \sqrt{10}$), `p50`/`p90`/`p99` latency (`Stopwatch.GetTimestamp()`), `GC.GetAllocatedBytesForCurrentThread()` |

---

## 4. Empirical Results (RQ1, RQ2, RQ3)

### 4.1 RQ1 & RQ2: Detection Quality (230-Sample Adversarial & Hard-Negative Suite)

| Mode | Recall (All) | Std Attack Recall | Obfuscated Recall | FPR (All) | Hard-Neg FPR | Precision | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline A: Stage 1+2 (`SigmaRuleEngine`, 8 rules)** | 60.67% | 88.57% | 36.25% | 1.25% | 2.50% | 98.91% | 75.21 |
| **Cascade: Stage 1+2 + Stage 3 (`FlattenedTreeGate`, 56 nodes)** | **81.33%** | **91.43%** | **72.50%** | 10.00% | 20.00% | 93.85% | **87.14** |

- **Key Finding (RQ2):** Stage 3 doubles obfuscated-attack recall (`36.25% -> 72.50%`) on comment-split SQLi (`/*!50000UNION*/`), double-URL/HTML-entity encoding, zero-width space splitting, and leetspeak prompt injection without regex or string allocations. However, lexical features alone misclassify `8/40` (`20.00%`) hard-negative developer/ORM/markdown logs, confirming that Stage 3 should **route gray-zone scores to Stage 4** rather than hard-blocking at low thresholds.

### 4.2 RQ1 & RQ3: Throughput, Tail Latency, Allocation & Queue Saturation

| Mode | Mean EPS | 95% CI (EPS) | p50 (us) | p90 (us) | p99 (us) | Heap Alloc (B/ev) | Queue Drop Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Stage 1+2 Only (`SigmaRuleEngine`)** | 136,271.2 | [113,365.7, 159,176.7] | 5.400 | 9.800 | 25.500 | 439.35 | N/A |
| **Stage 3 Only (`FlattenedTree` Zero-Alloc)** | **307,044.8** | [282,594.3, 331,495.4] | **3.000** | **4.700** | **6.800** | **0.00** | N/A |
| **Cascade Stage 1+2+3 (Inline)** | 137,970.6 | [127,421.4, 148,519.7] | 6.600 | 11.600 | 19.100 | 439.34 | N/A |
| **Cascade 4-Stage (1% Forward)** | **149,229.8** | [137,654.9, 160,804.8] | 6.200 | 10.400 | 17.400 | 439.59 | **0.00%** (783 enq / 0 drop) |
| **Cascade 4-Stage (5% Forward)** | 87,017.2 | [78,062.6, 95,971.7] | 8.500 | 14.400 | 30.000 | 439.59 | **70.29%** (1,162 enq / 2,749 drop) |
| **Cascade 4-Stage (10% Forward)** | 44,195.1 | [27,294.9, 61,095.3] | 10.100 | 16.000 | 52.500 | 439.59 | **84.21%** (1,235 enq / 6,587 drop) |

- **Key Finding (RQ1):** Stage 3 adds **0.00 B/event** of managed heap allocation (`439.35 B/ev` in Stage 1+2+3 comes entirely from `SigmaRuleEngine.Evaluate`).
- **Key Finding (RQ3):** Under a bounded `1024`-slot `Channel<T>` with 2 async workers (`20 ms` modeled INT8 inference), **`1%` forwarding is the safe operational ceiling** (`0.00%` drops, `149.2k EPS`). At `5%` and `10%`, queue saturation and channel/scheduler contention drop `70.29%`–`84.21%` of forwarded events and cut ingestion EPS by `36.9%`–`68.0%`.

---

## 5. Tradeoffs & Production Integration Path

| Dimension | Assessment |
| :--- | :--- |
| **Memory & Binary Footprint** | Stage 3 (`56` nodes, `16` features) occupies `< 2 KB` of static primitive arrays; zero NuGet/native dependencies; 100% `.NET 8 Native AOT` compatible. |
| **Hot-Path Allocation** | `0.00 B/ev` in Stage 3. Note: `SigmaRuleEngine.Evaluate` allocates `439.35 B/ev` (future optimization target). |
| **False-Positive Risk** | Mitigated by using Stage 3 as a two-tier gate (`>= 0.75` inline alert; `0.45–0.75` async Stage 4 verification, rate-limited to `<= 1%` of EPS). |
| **Next Implementation Step** | Define `IInlineMlGate` / `IOffHotPathDeepScorer` ports in `Tum.Siem.Application`, implement `FlattenedTreeGate` in `Tum.Log`, and benchmark real `Microsoft.ML.OnnxRuntime` INT8 DeBERTa-xsmall in a follow-up ticket. |
