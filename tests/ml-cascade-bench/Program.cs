using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tum.MlCascadeBench.Dataset;
using Tum.MlCascadeBench.Stages;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.MlCascadeBench;

public sealed record DetectionMetrics(
    string Mode,
    int TotalSamples,
    int TruePositives,
    int FalsePositives,
    int TrueNegatives,
    int FalseNegatives,
    double RecallPercent,
    double StandardAttackRecallPercent,
    double ObfuscatedAttackRecallPercent,
    double FalsePositiveRatePercent,
    double HardNegativeFprPercent,
    double PrecisionPercent,
    double F1Score);

public sealed record LatencyBenchmarkResult(
    string Mode,
    int Batches,
    int EventsPerBatch,
    long TotalEvents,
    double MeanEps,
    double EpsStdDev,
    double EpsCi95Low,
    double EpsCi95High,
    double LatencyP50Us,
    double LatencyP90Us,
    double LatencyP99Us,
    double AllocatedBytesPerEvent,
    long QueueEnqueued,
    long QueueDropped,
    double QueueDropRatePercent,
    long QueueProcessed);

public sealed record HardwareMetadata(
    string OsDescription,
    string ProcessArchitecture,
    string FrameworkDescription,
    int LogicalProcessors,
    long TotalPhysicalMemoryMb,
    string GarbageCollectorMode);

public sealed record BenchmarkReport(
    string GeneratedAtUtc,
    string DatasetSha256,
    int DatasetSampleCount,
    int SigmaRuleCount,
    int FlattenedTreeNodeCount,
    HardwareMetadata Hardware,
    IReadOnlyList<DetectionMetrics> DetectionResults,
    IReadOnlyList<LatencyBenchmarkResult> ThroughputResults);

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(BenchmarkReport))]
internal sealed partial class ReportJsonContext : JsonSerializerContext;

public static class Program
{
    private const float Stage3Threshold = 0.55f;
    private const int WarmupEvents = 40_000;
    private const int BatchCount = 10;
    private const int EventsPerBatch = 20_000;

    public static async Task<int> Main(string[] args)
    {
        string baseDir = AppContext.BaseDirectory;
        string datasetDir = Path.Combine(baseDir, "Dataset");
        if (!Directory.Exists(datasetDir))
        {
            datasetDir = Path.Combine(Directory.GetCurrentDirectory(), "Dataset");
        }

        (IReadOnlyList<EvaluationSample> samples, string datasetSha256) = EvaluationDataset.LoadAndVerify(datasetDir);
        Console.WriteLine($"[TS-237] Loaded {samples.Count} samples (SHA-256: {datasetSha256})");

        var sigmaStage = new BaselineSigmaStage();
        var treeGate = FlattenedTreeGate.CreateDefault();
        Console.WriteLine($"[TS-237] Sigma rules: {sigmaStage.ActiveRuleCount}, FlattenedTree nodes: {treeGate.TotalNodeCount}");

        // Pre-build TumLogEntry objects for the dataset so benchmark measures detection, not test-harness setup
        var entries = new TumLogEntry[samples.Count];
        for (int i = 0; i < samples.Count; i++)
        {
            EvaluationSample s = samples[i];
            entries[i] = new TumLogEntry
            {
                LogId = s.Id,
                EventName = "Http.Request",
                Category = LogCategory.AuditTrail,
                ApplicationName = "TUM-Gateway",
                RequestPath = s.RequestPath,
                HttpMethod = "POST",
                PayloadSanitized = s.Payload
            };
        }

        // 1. Detection Quality Evaluation (RQ1 & RQ2)
        DetectionMetrics sigmaMetrics = EvaluateDetection("Baseline A: Stage 1+2 (SigmaRuleEngine)", samples, entries,
            (idx) => sigmaStage.Evaluate(entries[idx]));

        DetectionMetrics cascadeMetrics = EvaluateDetection("Cascade: Stage 1+2 (Sigma) + Stage 3 (FlattenedTree)", samples, entries,
            (idx) => sigmaStage.Evaluate(entries[idx]) || treeGate.Score(samples[idx].Payload.AsSpan()) >= Stage3Threshold);

        Console.WriteLine();
        Console.WriteLine("=== Detection Quality (RQ1 & RQ2) ===");
        PrintDetectionMetrics(sigmaMetrics);
        PrintDetectionMetrics(cascadeMetrics);

        // 2. Throughput, Tail Latency, & GC Allocation Benchmarks (RQ1, RQ2, RQ3)
        Console.WriteLine();
        Console.WriteLine($"=== Throughput & Latency Benchmarks ({BatchCount} batches x {EventsPerBatch:N0} events = {BatchCount * EventsPerBatch:N0} events/mode) ===");

        var throughputResults = new List<LatencyBenchmarkResult>
        {
            RunSyncBenchmark("Stage 1+2 Only (SigmaRuleEngine)", samples.Count,
                idx => sigmaStage.Evaluate(entries[idx])),
            RunSyncBenchmark("Stage 3 Only (FlattenedTree Zero-Alloc)", samples.Count,
                idx => treeGate.Score(samples[idx].Payload.AsSpan()) >= Stage3Threshold),
            RunSyncBenchmark("Cascade Stage 1+2+3 (Inline)", samples.Count,
                idx => sigmaStage.Evaluate(entries[idx]) || treeGate.Score(samples[idx].Payload.AsSpan()) >= Stage3Threshold),
            await RunCascadeWithStage4Async("Cascade 4-Stage (1% Stage 4 Forward)", samples, entries, sigmaStage, treeGate, 0.01),
            await RunCascadeWithStage4Async("Cascade 4-Stage (5% Stage 4 Forward)", samples, entries, sigmaStage, treeGate, 0.05),
            await RunCascadeWithStage4Async("Cascade 4-Stage (10% Stage 4 Forward)", samples, entries, sigmaStage, treeGate, 0.10)
        };

        foreach (LatencyBenchmarkResult r in throughputResults)
        {
            PrintLatencyResult(r);
        }

        // 3. Emit JSON report + SHA-256 digest (EI-VS Rule 5)
        var hw = new HardwareMetadata(
            OsDescription: RuntimeInformation.OSDescription,
            ProcessArchitecture: RuntimeInformation.ProcessArchitecture.ToString(),
            FrameworkDescription: RuntimeInformation.FrameworkDescription,
            LogicalProcessors: Environment.ProcessorCount,
            TotalPhysicalMemoryMb: GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / (1024 * 1024),
            GarbageCollectorMode: System.Runtime.GCSettings.IsServerGC ? "ServerGC" : "WorkstationGC");

        var report = new BenchmarkReport(
            GeneratedAtUtc: DateTimeOffset.UtcNow.ToString("O"),
            DatasetSha256: datasetSha256,
            DatasetSampleCount: samples.Count,
            SigmaRuleCount: sigmaStage.ActiveRuleCount,
            FlattenedTreeNodeCount: treeGate.TotalNodeCount,
            Hardware: hw,
            DetectionResults: [sigmaMetrics, cascadeMetrics],
            ThroughputResults: throughputResults);

        string resultsDir = Path.Combine(Directory.GetCurrentDirectory(), "results");
        if (!Directory.Exists(Path.Combine(Directory.GetCurrentDirectory(), "Dataset")))
        {
            resultsDir = Path.Combine(baseDir, "results");
        }
        Directory.CreateDirectory(resultsDir);

        string reportPath = Path.Combine(resultsDir, "latest-benchmark-report.json");
        string json = JsonSerializer.Serialize(report, ReportJsonContext.Default.BenchmarkReport);
        File.WriteAllText(reportPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        string reportSha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json))).ToLowerInvariant();

        Console.WriteLine();
        Console.WriteLine($"[TS-237] Report written to: {reportPath}");
        Console.WriteLine($"[TS-237] Report SHA-256: {reportSha256}");

        return 0;
    }

    private static DetectionMetrics EvaluateDetection(
        string mode,
        IReadOnlyList<EvaluationSample> samples,
        TumLogEntry[] entries,
        Func<int, bool> predict)
    {
        int tp = 0, fp = 0, tn = 0, fn = 0;
        int stdMal = 0, stdTp = 0;
        int obfMal = 0, obfTp = 0;
        int hardNeg = 0, hardNegFp = 0;

        for (int i = 0; i < samples.Count; i++)
        {
            EvaluationSample s = samples[i];
            bool pred = predict(i);

            if (s.IsMalicious)
            {
                if (s.Obfuscated)
                {
                    obfMal++;
                    if (pred) obfTp++;
                }
                else
                {
                    stdMal++;
                    if (pred) stdTp++;
                }

                if (pred) tp++;
                else fn++;
            }
            else
            {
                bool isHard = s.Category == "benign_hard_negative";
                if (isHard) hardNeg++;

                if (pred)
                {
                    fp++;
                    if (isHard) hardNegFp++;
                }
                else
                {
                    tn++;
                }
            }
        }

        double recall = (tp + fn) > 0 ? (double)tp * 100.0 / (tp + fn) : 0;
        double stdRecall = stdMal > 0 ? (double)stdTp * 100.0 / stdMal : 0;
        double obfRecall = obfMal > 0 ? (double)obfTp * 100.0 / obfMal : 0;
        double fpr = (fp + tn) > 0 ? (double)fp * 100.0 / (fp + tn) : 0;
        double hnFpr = hardNeg > 0 ? (double)hardNegFp * 100.0 / hardNeg : 0;
        double precision = (tp + fp) > 0 ? (double)tp * 100.0 / (tp + fp) : 0;
        double f1 = (precision + recall) > 0 ? 2.0 * precision * recall / (precision + recall) : 0;

        return new DetectionMetrics(
            mode, samples.Count, tp, fp, tn, fn,
            Math.Round(recall, 2),
            Math.Round(stdRecall, 2),
            Math.Round(obfRecall, 2),
            Math.Round(fpr, 2),
            Math.Round(hnFpr, 2),
            Math.Round(precision, 2),
            Math.Round(f1, 2));
    }

    private static LatencyBenchmarkResult RunSyncBenchmark(string mode, int sampleCount, Func<int, bool> op)
    {
        for (int i = 0; i < WarmupEvents; i++)
        {
            _ = op(i % sampleCount);
        }

        var epsSamples = new double[BatchCount];
        var latenciesNs = new double[BatchCount * EventsPerBatch];
        double nsPerTick = 1_000_000_000.0 / Stopwatch.Frequency;

        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        int latIdx = 0;
        int sink = 0;

        for (int b = 0; b < BatchCount; b++)
        {
            long batchStart = Stopwatch.GetTimestamp();
            for (int i = 0; i < EventsPerBatch; i++)
            {
                long t0 = Stopwatch.GetTimestamp();
                if (op((b * EventsPerBatch + i) % sampleCount))
                {
                    sink++;
                }
                long t1 = Stopwatch.GetTimestamp();
                latenciesNs[latIdx++] = (t1 - t0) * nsPerTick;
            }
            long batchEnd = Stopwatch.GetTimestamp();
            double batchSec = (double)(batchEnd - batchStart) / Stopwatch.Frequency;
            epsSamples[b] = EventsPerBatch / batchSec;
        }

        long allocAfter = GC.GetAllocatedBytesForCurrentThread();
        if (sink == -1) Console.WriteLine(sink); // prevent dead-code elimination

        return ComputeResult(mode, epsSamples, latenciesNs, allocAfter - allocBefore, 0, 0, 0);
    }

    private static async Task<LatencyBenchmarkResult> RunCascadeWithStage4Async(
        string mode,
        IReadOnlyList<EvaluationSample> samples,
        TumLogEntry[] entries,
        BaselineSigmaStage sigmaStage,
        FlattenedTreeGate treeGate,
        double forwardRate)
    {
        await using var queue = new AsyncDeepScorerQueue(capacity: 1024, workerCount: 2, simulatedInferenceDelayMs: 20);
        int sampleCount = samples.Count;
        int forwardEveryN = (int)Math.Round(1.0 / forwardRate);

        for (int i = 0; i < WarmupEvents; i++)
        {
            int idx = i % sampleCount;
            if (!sigmaStage.Evaluate(entries[idx]))
            {
                _ = treeGate.Score(samples[idx].Payload.AsSpan());
            }
        }

        var epsSamples = new double[BatchCount];
        var latenciesNs = new double[BatchCount * EventsPerBatch];
        double nsPerTick = 1_000_000_000.0 / Stopwatch.Frequency;

        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        int latIdx = 0;
        int sink = 0;

        for (int b = 0; b < BatchCount; b++)
        {
            long batchStart = Stopwatch.GetTimestamp();
            for (int i = 0; i < EventsPerBatch; i++)
            {
                int idx = (b * EventsPerBatch + i) % sampleCount;
                long t0 = Stopwatch.GetTimestamp();

                bool sigmaHit = sigmaStage.Evaluate(entries[idx]);
                if (!sigmaHit)
                {
                    float score = treeGate.Score(samples[idx].Payload.AsSpan());
                    if (score >= Stage3Threshold)
                    {
                        sink++;
                    }
                    else if ((i % forwardEveryN) == 0)
                    {
                        queue.TryEnqueue(new DeepInspectionJob(samples[idx].Id, score, samples[idx].IsMalicious, t0));
                    }
                }
                else
                {
                    sink++;
                }

                long t1 = Stopwatch.GetTimestamp();
                latenciesNs[latIdx++] = (t1 - t0) * nsPerTick;
            }
            long batchEnd = Stopwatch.GetTimestamp();
            double batchSec = (double)(batchEnd - batchStart) / Stopwatch.Frequency;
            epsSamples[b] = EventsPerBatch / batchSec;
        }

        long allocAfter = GC.GetAllocatedBytesForCurrentThread();
        if (sink == -1) Console.WriteLine(sink);

        AsyncDeepScorerStats stats = queue.GetStats();
        return ComputeResult(
            mode,
            epsSamples,
            latenciesNs,
            allocAfter - allocBefore,
            stats.EnqueuedCount,
            stats.DroppedCount,
            stats.ProcessedCount);
    }

    private static LatencyBenchmarkResult ComputeResult(
        string mode,
        double[] epsSamples,
        double[] latenciesNs,
        long totalAllocBytes,
        long enqueued,
        long dropped,
        long processed)
    {
        double meanEps = epsSamples.Average();
        double sumSq = 0;
        foreach (double e in epsSamples)
        {
            double d = e - meanEps;
            sumSq += d * d;
        }
        double stdDev = Math.Sqrt(sumSq / (epsSamples.Length - 1));
        double ci95 = 1.96 * stdDev / Math.Sqrt(epsSamples.Length);

        Array.Sort(latenciesNs);
        double p50Us = latenciesNs[(int)(latenciesNs.Length * 0.50)] / 1000.0;
        double p90Us = latenciesNs[(int)(latenciesNs.Length * 0.90)] / 1000.0;
        double p99Us = latenciesNs[(int)(latenciesNs.Length * 0.99)] / 1000.0;

        long totalEvents = (long)BatchCount * EventsPerBatch;
        double allocPerEvent = (double)totalAllocBytes / totalEvents;
        double dropRate = (enqueued + dropped) > 0 ? (double)dropped * 100.0 / (enqueued + dropped) : 0.0;

        return new LatencyBenchmarkResult(
            mode, BatchCount, EventsPerBatch, totalEvents,
            Math.Round(meanEps, 1),
            Math.Round(stdDev, 1),
            Math.Round(meanEps - ci95, 1),
            Math.Round(meanEps + ci95, 1),
            Math.Round(p50Us, 3),
            Math.Round(p90Us, 3),
            Math.Round(p99Us, 3),
            Math.Round(allocPerEvent, 2),
            enqueued,
            dropped,
            Math.Round(dropRate, 2),
            processed);
    }

    private static void PrintDetectionMetrics(DetectionMetrics m)
    {
        Console.WriteLine(
            $"  {m.Mode,-50} | Recall={m.RecallPercent,6:F2}% (Std={m.StandardAttackRecallPercent,6:F2}%, Obf={m.ObfuscatedAttackRecallPercent,6:F2}%) | " +
            $"FPR={m.FalsePositiveRatePercent,5:F2}% (HN={m.HardNegativeFprPercent,5:F2}%) | Prec={m.PrecisionPercent,6:F2}% | F1={m.F1Score,5:F2}");
    }

    private static void PrintLatencyResult(LatencyBenchmarkResult r)
    {
        Console.WriteLine(
            $"  {r.Mode,-42} | EPS={r.MeanEps,10:N1} (95% CI [{r.EpsCi95Low,10:N1}, {r.EpsCi95High,10:N1}]) | " +
            $"p50={r.LatencyP50Us,6:F3}us p90={r.LatencyP90Us,6:F3}us p99={r.LatencyP99Us,6:F3}us | Alloc={r.AllocatedBytesPerEvent,5:F2} B/ev" +
            (r.QueueEnqueued + r.QueueDropped > 0
                ? $" | Q: enq={r.QueueEnqueued} drop={r.QueueDropped} ({r.QueueDropRatePercent:F2}%)"
                : ""));
    }
}
