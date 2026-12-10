// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;
using Xunit.Abstractions;

namespace Tum.Log.Tests;

/// <summary>
/// Opt-in gate for the reproducible 3,000-rule Sigma Aho-Corasick pre-filter benchmark.
/// Skipped in default test runs; set <c>TUM_TEST_SIGMA_BENCH=1</c> and run in Release mode.
/// </summary>
public sealed class SigmaBenchmarkFactAttribute : FactAttribute
{
    public SigmaBenchmarkFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("TUM_TEST_SIGMA_BENCH") != "1")
        {
            Skip = "Reproducible 3,000-rule Sigma benchmark: set TUM_TEST_SIGMA_BENCH=1 and run in Release mode.";
        }
    }
}

[Trait("Category", "SigmaBenchmark")]
public sealed class SigmaPrefilterBenchmarkTests
{
    private const int RuleCount = 3000;
    private const int EventCount = 1000;
    private const int WarmupPasses = 2;
    private const int MeasuredRuns = 10;
    private const int RuleSeed = 20261210;
    private const int EventSeed = 20261211;
    // Two-tailed Student-t critical value for 95% CI with df = MeasuredRuns - 1 = 9.
    private const double StudentT95Df9 = 2.262157;

    private readonly ITestOutputHelper _output;

    public SigmaPrefilterBenchmarkTests(ITestOutputHelper output)
    {
        _output = output;
    }

    private sealed record ModeResult(
        string Name,
        double BuildMs,
        long RetainedHeapBytes,
        double MeanEps,
        double EpsCiHalf,
        double MeanP50Us,
        double P50CiHalf,
        double MeanP90Us,
        double P90CiHalf,
        double MeanP99Us,
        double P99CiHalf,
        double MeanBytesPerEvent,
        double BytesCiHalf,
        long TotalMatchesPerPass);

    [SigmaBenchmarkFact]
    public void Benchmark_3000Rules_Linear_Vs_Hybrid_Vs_HybridPrefilter()
    {
        var rules = GenerateBenchmarkRules(RuleCount, RuleSeed);
        var taggedEvents = GenerateBenchmarkEvents(EventCount, EventSeed, includeLogSourceTags: true);
        var untaggedEvents = GenerateBenchmarkEvents(EventCount, EventSeed, includeLogSourceTags: false);

        // Build each engine cleanly and record build time + retained managed heap delta.
        var (linearEngine, linearBuildMs, linearHeap) = BuildEngine(
            rules,
            new SigmaEngineOptions { Mode = SigmaEvaluationMode.Linear, EnableKeywordPrefilter = false });

        var (hybridEngine, hybridBuildMs, hybridHeap) = BuildEngine(
            rules,
            new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid, HybridLinearThreshold = 0, EnableKeywordPrefilter = false });

        var (prefilterEngine, prefilterBuildMs, prefilterHeap) = BuildEngine(
            rules,
            new SigmaEngineOptions { Mode = SigmaEvaluationMode.Hybrid, HybridLinearThreshold = 0, EnableKeywordPrefilter = true });

        var prefilterStats = prefilterEngine.GetKeywordPrefilterStats();
        Assert.Equal(RuleCount, prefilterStats.TotalRules);
        Assert.True(prefilterStats.IndexedRules > 2500, $"Expected >2500 indexed rules, got {prefilterStats.IndexedRules}");
        Assert.True(prefilterStats.KeywordlessRules > 100, $"Expected >100 keywordless rules, got {prefilterStats.KeywordlessRules}");

        // Mandatory correctness proof before timing: 0 missed detections / 0 extra detections.
        VerifyEquivalence(hybridEngine, prefilterEngine, taggedEvents, "Tagged Hybrid vs Hybrid+Prefilter");
        VerifyEquivalence(linearEngine, prefilterEngine, untaggedEvents, "Untagged Linear vs Hybrid+Prefilter");

        // Run reproducible timed measurements (warm-up + N=10 repeated runs).
        var resTaggedLinear = MeasureMode("Linear (tagged)", linearEngine, taggedEvents, linearBuildMs, linearHeap);
        var resTaggedHybrid = MeasureMode("Hybrid — LogsourceIndex only (tagged)", hybridEngine, taggedEvents, hybridBuildMs, hybridHeap);
        var resTaggedPrefilter = MeasureMode("Hybrid + Aho-Corasick Pre-Filter (tagged)", prefilterEngine, taggedEvents, prefilterBuildMs, prefilterHeap);
        var resUntaggedLinear = MeasureMode("Linear (untagged raw)", linearEngine, untaggedEvents, linearBuildMs, linearHeap);
        var resUntaggedPrefilter = MeasureMode("Hybrid + Aho-Corasick Pre-Filter (untagged raw)", prefilterEngine, untaggedEvents, prefilterBuildMs, prefilterHeap);

        Assert.Equal(resTaggedHybrid.TotalMatchesPerPass, resTaggedPrefilter.TotalMatchesPerPass);
        Assert.Equal(resUntaggedLinear.TotalMatchesPerPass, resUntaggedPrefilter.TotalMatchesPerPass);

        string markdown = FormatMarkdownReport(
            prefilterStats,
            resTaggedLinear,
            resTaggedHybrid,
            resTaggedPrefilter,
            resUntaggedLinear,
            resUntaggedPrefilter);

        _output.WriteLine(markdown);

        string? outPath = Environment.GetEnvironmentVariable("TUM_SIGMA_BENCH_OUT");
        if (!string.IsNullOrWhiteSpace(outPath))
        {
            string fullPath = Path.GetFullPath(outPath);
            string? dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            File.WriteAllText(fullPath, markdown, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            _output.WriteLine($"Wrote benchmark report to {fullPath}");
        }
    }

    private static (SigmaRuleEngine Engine, double BuildMs, long RetainedHeapBytes) BuildEngine(
        List<SigmaRule> rules,
        SigmaEngineOptions options)
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        long memBefore = GC.GetTotalMemory(forceFullCollection: true);

        var sw = Stopwatch.StartNew();
        var engine = new SigmaRuleEngine(options);
        engine.RegisterRules(rules);
        sw.Stop();

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        long memAfter = GC.GetTotalMemory(forceFullCollection: true);

        return (engine, sw.Elapsed.TotalMilliseconds, Math.Max(0L, memAfter - memBefore));
    }

    private static void VerifyEquivalence(
        SigmaRuleEngine baseline,
        SigmaRuleEngine candidate,
        List<TumLogEntry> events,
        string label)
    {
        for (int i = 0; i < events.Count; i++)
        {
            var expected = baseline.Evaluate(events[i]).Select(m => m.RuleId).OrderBy(x => x, StringComparer.Ordinal).ToList();
            var actual = candidate.Evaluate(events[i]).Select(m => m.RuleId).OrderBy(x => x, StringComparer.Ordinal).ToList();
            Assert.True(
                expected.SequenceEqual(actual, StringComparer.Ordinal),
                $"{label} mismatch on event {i}: expected [{string.Join(", ", expected)}], actual [{string.Join(", ", actual)}]");
        }
    }

    private static ModeResult MeasureMode(
        string name,
        SigmaRuleEngine engine,
        List<TumLogEntry> events,
        double buildMs,
        long retainedHeapBytes)
    {
        // Warm-up passes to stabilize Tier-1 JIT and thread-static scratch buffers.
        for (int w = 0; w < WarmupPasses; w++)
        {
            for (int i = 0; i < events.Count; i++)
            {
                _ = engine.Evaluate(events[i]);
            }
        }

        var epsRuns = new double[MeasuredRuns];
        var p50Runs = new double[MeasuredRuns];
        var p90Runs = new double[MeasuredRuns];
        var p99Runs = new double[MeasuredRuns];
        var bytesPerEventRuns = new double[MeasuredRuns];
        var latenciesUs = new double[events.Count];
        double ticksToUs = 1_000_000.0 / Stopwatch.Frequency;
        long totalMatchesPerPass = 0;

        for (int run = 0; run < MeasuredRuns; run++)
        {
            long allocBefore = GC.GetAllocatedBytesForCurrentThread();
            long runStart = Stopwatch.GetTimestamp();
            long passMatches = 0;

            for (int i = 0; i < events.Count; i++)
            {
                long t0 = Stopwatch.GetTimestamp();
                var matches = engine.Evaluate(events[i]);
                long t1 = Stopwatch.GetTimestamp();

                latenciesUs[i] = (t1 - t0) * ticksToUs;
                passMatches += matches.Count;
            }

            long runEnd = Stopwatch.GetTimestamp();
            long allocAfter = GC.GetAllocatedBytesForCurrentThread();

            double runSec = (runEnd - runStart) / (double)Stopwatch.Frequency;
            epsRuns[run] = events.Count / runSec;
            bytesPerEventRuns[run] = (allocAfter - allocBefore) / (double)events.Count;
            totalMatchesPerPass = passMatches;

            Array.Sort(latenciesUs);
            p50Runs[run] = PercentileSorted(latenciesUs, 0.50);
            p90Runs[run] = PercentileSorted(latenciesUs, 0.90);
            p99Runs[run] = PercentileSorted(latenciesUs, 0.99);
        }

        var (epsMean, epsCi) = MeanAndCi95(epsRuns);
        var (p50Mean, p50Ci) = MeanAndCi95(p50Runs);
        var (p90Mean, p90Ci) = MeanAndCi95(p90Runs);
        var (p99Mean, p99Ci) = MeanAndCi95(p99Runs);
        var (bytesMean, bytesCi) = MeanAndCi95(bytesPerEventRuns);

        return new ModeResult(
            name,
            buildMs,
            retainedHeapBytes,
            epsMean,
            epsCi,
            p50Mean,
            p50Ci,
            p90Mean,
            p90Ci,
            p99Mean,
            p99Ci,
            bytesMean,
            bytesCi,
            totalMatchesPerPass);
    }

    private static double PercentileSorted(double[] sorted, double p)
    {
        if (sorted.Length == 0) return 0.0;
        double idx = p * (sorted.Length - 1);
        int lo = (int)Math.Floor(idx);
        int hi = (int)Math.Ceiling(idx);
        if (lo == hi) return sorted[lo];
        return sorted[lo] + (idx - lo) * (sorted[hi] - sorted[lo]);
    }

    private static (double Mean, double Ci95HalfWidth) MeanAndCi95(double[] samples)
    {
        double mean = samples.Average();
        if (samples.Length <= 1) return (mean, 0.0);

        double sumSq = 0.0;
        for (int i = 0; i < samples.Length; i++)
        {
            double d = samples[i] - mean;
            sumSq += d * d;
        }

        double sd = Math.Sqrt(sumSq / (samples.Length - 1));
        double ciHalf = StudentT95Df9 * sd / Math.Sqrt(samples.Length);
        return (mean, ciHalf);
    }

    private static string FormatMarkdownReport(
        SigmaKeywordPrefilterStats stats,
        ModeResult taggedLinear,
        ModeResult taggedHybrid,
        ModeResult taggedPrefilter,
        ModeResult untaggedLinear,
        ModeResult untaggedPrefilter)
    {
        string cpuName = DetectCpuModel();
        long ramBytes = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        double ramGb = ramBytes > 0 ? ramBytes / (1024.0 * 1024.0 * 1024.0) : 0.0;
        string buildConfig =
#if DEBUG
            "Debug";
#else
            "Release";
#endif

        double speedupVsLinearTagged = taggedPrefilter.MeanEps / Math.Max(1e-9, taggedLinear.MeanEps);
        double speedupVsHybridTagged = taggedPrefilter.MeanEps / Math.Max(1e-9, taggedHybrid.MeanEps);
        double speedupVsLinearUntagged = untaggedPrefilter.MeanEps / Math.Max(1e-9, untaggedLinear.MeanEps);

        var sb = new StringBuilder();
        sb.AppendLine("# Sigma 3,000-Rule Aho-Corasick Pre-Filter Benchmark (Single-Machine Local Run)");
        sb.AppendLine();
        sb.AppendLine("> [!IMPORTANT]");
        sb.AppendLine("> **Single-machine local evaluation micro-benchmark — NOT a certified production ingest claim** (per EI-VS Rule 5).");
        sb.AppendLine("> Measures pure in-memory `SigmaRuleEngine.Evaluate()` throughput and latency with persistent disk WORM ledger write-flush bypassed.");
        sb.AppendLine();
        sb.AppendLine("## 1. Environment & Methodology Disclosure");
        sb.AppendLine();
        sb.AppendLine("| Parameter | Value |");
        sb.AppendLine("| :--- | :--- |");
        sb.AppendLine($"| **Run Timestamp (UTC)** | `{DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)}` |");
        sb.AppendLine($"| **CPU** | `{cpuName}` (`{RuntimeInformation.ProcessArchitecture}`, `{Environment.ProcessorCount}` logical CPUs) |");
        sb.AppendLine($"| **Memory** | `{(ramGb > 0 ? ramGb.ToString("F1", CultureInfo.InvariantCulture) + " GiB" : "Unknown")}` |");
        sb.AppendLine($"| **OS** | `{RuntimeInformation.OSDescription}` |");
        sb.AppendLine($"| **.NET Runtime** | `{RuntimeInformation.FrameworkDescription}` (`{buildConfig}` build) |");
        sb.AppendLine("| **Storage / Write-Flush Semantics** | `N/A: Domain Independent (in-memory evaluation only; disk WORM write-flush bypassed)` |");
        sb.AppendLine("| **Network** | `N/A: Domain Independent (in-process evaluation)` |");
        sb.AppendLine($"| **Rule Corpus** | `{RuleCount:N0}` deterministic synthetic rules (seed `{RuleSeed}`): `{stats.IndexedRules:N0}` keyword-indexed, `{stats.KeywordlessRules:N0}` keyword-less (`{stats.PatternCount:N0}` automaton patterns, `{stats.StateCount:N0}` CSR states) |");
        sb.AppendLine($"| **Event Corpus** | `{EventCount:N0}` deterministic events per pass (seed `{EventSeed}`, 95% benign / 5% attack across 8 logsources) |");
        sb.AppendLine($"| **Warm-up & Repeats** | `{WarmupPasses}` warm-up passes + `N = {MeasuredRuns}` repeated timed runs per mode (`{MeasuredRuns * EventCount:N0}` timed evaluations/mode) |");
        sb.AppendLine("| **95% CI Formula** | `mean ± t_{0.975, df=9} * s / sqrt(N)` with `t_{0.975, 9} = 2.2622` |");
        sb.AppendLine("| **Equivalence Proof** | Verified 0 missed detections and 0 extra detections across all 1,000 events before timing |");
        sb.AppendLine();
        sb.AppendLine("## 2. Results — Tagged Events (LogsourceIndex + Pre-Filter)");
        sb.AppendLine();
        sb.AppendLine("| Mode | Throughput (EPS, mean ± 95% CI) | p50 (µs, ± 95% CI) | p90 (µs, ± 95% CI) | p99 (µs, ± 95% CI) | Alloc / Event (B, ± 95% CI) | Snapshot Build (ms) | Retained Heap (MiB) | Matches / Pass |");
        sb.AppendLine("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
        AppendRow(sb, taggedLinear);
        AppendRow(sb, taggedHybrid);
        AppendRow(sb, taggedPrefilter);
        sb.AppendLine();
        sb.AppendLine(string.Format(
            CultureInfo.InvariantCulture,
            "- **Observed local speedup (tagged):** `{0:F2}x` vs Linear, `{1:F2}x` vs Hybrid (LogsourceIndex only).",
            speedupVsLinearTagged,
            speedupVsHybridTagged));
        sb.AppendLine();
        sb.AppendLine("## 3. Results — Untagged Raw Events (Pre-Filter Without Logsource Tags)");
        sb.AppendLine();
        sb.AppendLine("| Mode | Throughput (EPS, mean ± 95% CI) | p50 (µs, ± 95% CI) | p90 (µs, ± 95% CI) | p99 (µs, ± 95% CI) | Alloc / Event (B, ± 95% CI) | Snapshot Build (ms) | Retained Heap (MiB) | Matches / Pass |");
        sb.AppendLine("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
        AppendRow(sb, untaggedLinear);
        AppendRow(sb, untaggedPrefilter);
        sb.AppendLine();
        sb.AppendLine(string.Format(
            CultureInfo.InvariantCulture,
            "- **Observed local speedup (untagged raw logs):** `{0:F2}x` vs Linear (with 0 missed detections).",
            speedupVsLinearUntagged));
        sb.AppendLine();
        sb.AppendLine("## 4. Exact Command to Reproduce");
        sb.AppendLine();
        sb.AppendLine("PowerShell (Windows):");
        sb.AppendLine();
        sb.AppendLine("```powershell");
        sb.AppendLine("$env:TUM_TEST_SIGMA_BENCH = \"1\"");
        sb.AppendLine("$env:TUM_SIGMA_BENCH_OUT = \"docs/benchmarks/SIGMA_3000_PREFILTER_RESULTS.md\"");
        sb.AppendLine("dotnet test tests/Tum.Log.Tests/Tum.Log.Tests.csproj -c Release --filter \"Category=SigmaBenchmark\" --logger \"console;verbosity=detailed\"");
        sb.AppendLine("```");
        sb.AppendLine();
        sb.AppendLine("Bash (Linux / macOS):");
        sb.AppendLine();
        sb.AppendLine("```bash");
        sb.AppendLine("TUM_TEST_SIGMA_BENCH=1 TUM_SIGMA_BENCH_OUT=docs/benchmarks/SIGMA_3000_PREFILTER_RESULTS.md \\");
        sb.AppendLine("  dotnet test tests/Tum.Log.Tests/Tum.Log.Tests.csproj -c Release --filter \"Category=SigmaBenchmark\" --logger \"console;verbosity=detailed\"");
        sb.AppendLine("```");

        return sb.ToString();
    }

    private static void AppendRow(StringBuilder sb, ModeResult r)
    {
        sb.AppendLine(string.Format(
            CultureInfo.InvariantCulture,
            "| {0} | {1:N0} ± {2:N0} | {3:F2} ± {4:F2} | {5:F2} ± {6:F2} | {7:F2} ± {8:F2} | {9:F1} ± {10:F1} | {11:F1} | {12:F2} | {13:N0} |",
            r.Name,
            r.MeanEps,
            r.EpsCiHalf,
            r.MeanP50Us,
            r.P50CiHalf,
            r.MeanP90Us,
            r.P90CiHalf,
            r.MeanP99Us,
            r.P99CiHalf,
            r.MeanBytesPerEvent,
            r.BytesCiHalf,
            r.BuildMs,
            r.RetainedHeapBytes / (1024.0 * 1024.0),
            r.TotalMatchesPerPass));
    }

    private static string DetectCpuModel()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
                if (key?.GetValue("ProcessorNameString") is string name && !string.IsNullOrWhiteSpace(name))
                {
                    return name.Trim();
                }
            }
            else if (OperatingSystem.IsLinux() && File.Exists("/proc/cpuinfo"))
            {
                foreach (string line in File.ReadLines("/proc/cpuinfo"))
                {
                    if (line.StartsWith("model name", StringComparison.OrdinalIgnoreCase))
                    {
                        int idx = line.IndexOf(':');
                        if (idx >= 0)
                        {
                            return line[(idx + 1)..].Trim();
                        }
                    }
                }
            }
        }
        catch
        {
            // Fall back cleanly to environment/architecture disclosure without fabricating hardware specs.
        }

        string? envId = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER");
        return !string.IsNullOrWhiteSpace(envId)
            ? envId.Trim()
            : $"Undisclosed ({RuntimeInformation.ProcessArchitecture})";
    }

    private static List<SigmaRule> GenerateBenchmarkRules(int count, int seed)
    {
        var rng = new Random(seed);
        string[] products = ["windows", "linux", "webserver", "network", "cloud", "database", "kubernetes", "tumlog"];
        string[] categories = ["process_creation", "webserver", "firewall", "authentication", "network_connection", "file_event"];
        string[] eventNames = ["PROC.EXEC", "HTTP.REQUEST", "AUTH.LOGIN", "NET.FLOW", "DB.QUERY", "K8S.AUDIT", "FILE.WRITE"];

        var rules = new List<SigmaRule>(count);
        for (int i = 0; i < count; i++)
        {
            bool isGlobal = i % 10 == 0;
            string? product = isGlobal
                ? (i % 20 == 0 ? null : "tumlog")
                : products[i % (products.Length - 1)];
            string? category = isGlobal ? null : categories[(i / 7) % categories.Length];

            int archetype = i % 20;
            var selections = new Dictionary<string, Dictionary<string, List<string>>>();
            string condition;

            // Distinctive rule-specific indicators (realistic SigmaHQ specificity)
            string tokA = $"sig_ind_{i:D4}_alpha";
            string tokB = $"sig_ind_{i:D4}_beta";
            string pathTok = $"/exploit/cve_{2020 + (i % 7)}_{1000 + i}";
            string imgTok = $"eviltool_{i:D4}.exe";

            if (archetype < 13)
            {
                // 65%: multi-predicate AND with contains/startswith/endswith/exact + optional AND NOT filter
                selections["sel"] = new Dictionary<string, List<string>>
                {
                    ["PayloadSanitized|contains"] = [tokA],
                    ["EventName"] = [eventNames[i % eventNames.Length]]
                };
                if (archetype % 3 == 0)
                {
                    selections["sel"]["RequestPath|startswith"] = [pathTok];
                }
                else if (archetype % 3 == 1)
                {
                    selections["sel"]["Image|endswith"] = [imgTok];
                }

                if (archetype % 2 == 0)
                {
                    selections["filter"] = new Dictionary<string, List<string>>
                    {
                        ["UserId"] = ["svc-healthcheck"]
                    };
                    condition = "sel and not filter";
                }
                else
                {
                    condition = "sel";
                }
            }
            else if (archetype < 17)
            {
                // 20%: OR-of-literals, contains|all, windash, or base64offset
                if (archetype == 13)
                {
                    selections["sel1"] = new Dictionary<string, List<string>> { ["PayloadSanitized|contains"] = [tokA] };
                    selections["sel2"] = new Dictionary<string, List<string>> { ["PayloadSanitized|contains"] = [tokB] };
                    condition = "sel1 or sel2";
                }
                else if (archetype == 14)
                {
                    selections["sel"] = new Dictionary<string, List<string>>
                    {
                        ["PayloadSanitized|contains|all"] = [tokA, $"flag_{i % 250}"]
                    };
                    condition = "sel";
                }
                else if (archetype == 15)
                {
                    selections["sel"] = new Dictionary<string, List<string>>
                    {
                        ["PayloadSanitized|windash|contains"] = [$"-x{i:D4}"]
                    };
                    condition = "sel";
                }
                else
                {
                    selections["sel"] = new Dictionary<string, List<string>>
                    {
                        ["PayloadSanitized|base64offset|contains"] = [$"b64sig{i:D4}"]
                    };
                    condition = "sel";
                }
            }
            else if (archetype < 19)
            {
                // 10%: literal AND regex/CIDR/StatusCode (keyword-indexed via literal)
                selections["sel"] = new Dictionary<string, List<string>>
                {
                    ["PayloadSanitized|contains"] = [tokA],
                    ["PayloadSanitized|re"] = [$@"{tokA}\s+--run=[0-9]+"]
                };
                condition = "sel";
            }
            else
            {
                // 5% (150 rules): keyword-less rules (pure regex, pure CIDR, or OR with NOT)
                int kwlessKind = (i / 20) % 3;
                if (kwlessKind == 0)
                {
                    selections["sel"] = new Dictionary<string, List<string>>
                    {
                        ["PayloadSanitized|re"] = [$@"anom_regex_{i:D4}_[0-9]{{3}}"]
                    };
                    condition = "sel";
                }
                else if (kwlessKind == 1)
                {
                    int octet2 = (i / 20) % 250;
                    selections["sel"] = new Dictionary<string, List<string>>
                    {
                        ["ClientIp|cidr"] = [$"198.18.{octet2}.0/24"],
                        ["StatusCode"] = ["503"]
                    };
                    condition = "sel";
                }
                else
                {
                    selections["sel"] = new Dictionary<string, List<string>>
                    {
                        ["PayloadSanitized|contains"] = [tokA]
                    };
                    selections["filter"] = new Dictionary<string, List<string>>
                    {
                        ["Environment"] = ["Production", "Staging"]
                    };
                    condition = "sel or not filter";
                }
            }

            // Use rng lightly so seed deterministically varies severity levels without breaking rule structure
            SigmaRuleLevel level = rng.Next(4) switch { 0 => SigmaRuleLevel.Low, 1 => SigmaRuleLevel.Medium, 2 => SigmaRuleLevel.High, _ => SigmaRuleLevel.Critical };
            rules.Add(new SigmaRule
            {
                Id = $"bench-rule-{i:D4}",
                Title = $"Benchmark Rule {i:D4}",
                Level = level,
                LogSource = new SigmaLogSource { Product = product, Category = category },
                Selections = selections,
                Condition = condition
            });
        }

        return rules;
    }

    private static List<TumLogEntry> GenerateBenchmarkEvents(int count, int seed, bool includeLogSourceTags)
    {
        var rng = new Random(seed);
        string[] products = ["windows", "linux", "webserver", "network", "cloud", "database", "kubernetes"];
        string[] categories = ["process_creation", "webserver", "firewall", "authentication", "network_connection", "file_event"];
        string[] eventNames = ["PROC.EXEC", "HTTP.REQUEST", "AUTH.LOGIN", "NET.FLOW", "DB.QUERY", "K8S.AUDIT", "FILE.WRITE"];
        string[] benignPayloads =
        [
            "GET /api/v1/orders?page=2&limit=50 HTTP/1.1 200 OK user=analyst_01 latency=14ms",
            "sshd[4821]: Accepted publickey for deploy from 10.24.8.12 port 51204 ssh2",
            "systemd[1]: Started Daily apt download activities on host prod-web-04",
            "SELECT id, status, updated_at FROM invoices WHERE tenant_id = $1 ORDER BY updated_at DESC LIMIT 25",
            "kube-apiserver audit: verb=get resource=pods namespace=payments status=200",
            "Firewall ALLOW TCP 10.10.4.22:54321 -> 10.10.8.10:443 bytes=4096",
            "C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s Schedule"
        ];

        var events = new List<TumLogEntry>(count);
        for (int i = 0; i < count; i++)
        {
            bool isAttack = i % 20 == 0; // 5% attack traffic, 95% benign traffic
            int targetRule = (i * 37) % RuleCount;
            string product = products[targetRule % products.Length];
            string category = categories[(targetRule / 7) % categories.Length];
            string eventName = eventNames[targetRule % eventNames.Length];

            string payload;
            string? reqPath = "/api/v1/health";
            string? image = @"C:\Windows\System32\svchost.exe";
            string clientIp = $"10.20.{rng.Next(1, 250)}.{rng.Next(1, 250)}";
            int statusCode = 200;

            if (isAttack)
            {
                int archetype = targetRule % 20;
                if (archetype == 19)
                {
                    int kwlessKind = (targetRule / 20) % 3;
                    if (kwlessKind == 0)
                    {
                        payload = $"observed anom_regex_{targetRule:D4}_789 in stream";
                    }
                    else if (kwlessKind == 1)
                    {
                        int octet2 = (targetRule / 20) % 250;
                        clientIp = $"198.18.{octet2}.42";
                        statusCode = 503;
                        payload = "upstream gateway timeout";
                    }
                    else
                    {
                        payload = $"triggered sig_ind_{targetRule:D4}_alpha in prod";
                    }
                }
                else if (archetype == 15)
                {
                    payload = $"cmd.exe /X{targetRule:D4} /c whoami";
                }
                else if (archetype == 16)
                {
                    string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes($"Xb64sig{targetRule:D4}"));
                    payload = $"powershell.exe -enc {b64}";
                }
                else if (archetype == 14)
                {
                    payload = $"exec sig_ind_{targetRule:D4}_alpha flag_{targetRule % 250}";
                }
                else
                {
                    payload = $"exec sig_ind_{targetRule:D4}_alpha --run=42";
                    reqPath = $"/exploit/cve_{2020 + (targetRule % 7)}_{1000 + targetRule}/payload";
                    image = $@"C:\Temp\eviltool_{targetRule:D4}.exe";
                }
            }
            else
            {
                payload = benignPayloads[rng.Next(benignPayloads.Length)] + $" req_id={i:D5}";
            }

            var attrs = new Dictionary<string, string>
            {
                [TumLogAttributes.Image] = image,
                [TumLogAttributes.Hostname] = $"node-{i % 32:D2}"
            };

            if (includeLogSourceTags)
            {
                attrs[TumLogAttributes.LogSourceProduct] = product;
                attrs[TumLogAttributes.LogSourceCategory] = category;
            }

            events.Add(new TumLogEntry
            {
                LogId = $"bench-evt-{i:D5}",
                EventName = eventName,
                PayloadSanitized = payload,
                ClientIp = clientIp,
                RequestPath = reqPath,
                HttpMethod = "GET",
                StatusCode = statusCode,
                UserId = "analyst_01",
                Severity = "Information",
                StandardAction = eventName,
                ApplicationName = "tum-siem-bench",
                Environment = "Production",
                Attributes = attrs
            });
        }

        return events;
    }
}
