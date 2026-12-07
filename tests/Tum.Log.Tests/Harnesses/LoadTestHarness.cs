// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Ingestion;

namespace Tum.Log.Tests.Harnesses;

public interface ILoadTestHarness
{
    /// <summary>
    /// [SYNTHETIC_HARNESS] Executes an in-memory RingBuffer throughput test (no persistent disk write-flush).
    /// </summary>
    Task<LoadTestRunResult> RunStressTestAsync(LoadTestScenario scenario, CancellationToken cancellationToken = default);

    /// <summary>
    /// [SYNTHETIC_HARNESS] Generates a synthetic harness summary record (not a production readiness certification).
    /// </summary>
    InfraReadinessCertificate GenerateReadinessCertificate(LoadTestRunResult result);
}

/// <summary>
/// [SYNTHETIC_HARNESS] In-memory RingBuffer load harness for unit/benchmark verification.
/// Does not exercise persistent disk write-flush, ClickHouse, or network sockets.
/// </summary>
public sealed class LoadTestHarness : ILoadTestHarness
{
    private readonly ITumRingBufferIngestor _ringBuffer;

    public LoadTestHarness(ITumRingBufferIngestor? ringBuffer = null)
    {
        _ringBuffer = ringBuffer ?? new TumRingBufferIngestor(new TumRingBufferOptions
        {
            Capacity = 200_000,
            BatchSize = 5_000,
            FlushIntervalMs = 25
        });
    }

    public async Task<LoadTestRunResult> RunStressTestAsync(LoadTestScenario scenario, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scenario);

        int durationSec = Math.Clamp(scenario.DurationSeconds, 2, 60);
        int targetEps = Math.Clamp(scenario.TargetEps, 1_000, 100_000);
        long targetTotalEvents = (long)targetEps * durationSec;

        var latencies = new List<double>((int)Math.Min(10_000, targetTotalEvents));
        var sw = Stopwatch.StartNew();
        var startTime = DateTimeOffset.UtcNow;

        long sent = 0;
        long ingested = 0;
        long dropped = 0;

        double? maxObservedWindowEps = null;
        long windowEvents = 0;
        var windowSw = Stopwatch.StartNew();

        int batchSize = 500;
        var batchSw = new Stopwatch();

        while (sw.Elapsed.TotalSeconds < durationSec && !cancellationToken.IsCancellationRequested)
        {
            batchSw.Restart();

            for (int i = 0; i < batchSize; i++)
            {
                var entry = new TumLogEntry
                {
                    EventName = (i % 20 == 0) ? "User.Authentication" : "HTTP.PageRequest",
                    Category = (i % 20 == 0) ? LogCategory.AuditTrail : LogCategory.SystemDiagnostic,
                    Severity = "Information",
                    ClientIp = $"10.244.{(i % 250)}.{(i % 200) + 1}",
                    RequestPath = (i % 20 == 0) ? "/api/v1/auth/login" : "/portal/register",
                    HttpMethod = (i % 20 == 0) ? "POST" : "GET",
                    StatusCode = 200
                };

                sent++;
                windowEvents++;

                if (_ringBuffer.TryEnqueue(entry))
                {
                    ingested++;
                }
                else
                {
                    dropped++;
                }
            }

            batchSw.Stop();
            double perEventMs = batchSw.Elapsed.TotalMilliseconds / batchSize;
            if (latencies.Count < 10_000)
            {
                latencies.Add(perEventMs);
            }

            if (windowSw.Elapsed.TotalSeconds >= 1.0)
            {
                double windowEps = Math.Round(windowEvents / windowSw.Elapsed.TotalSeconds, 1);
                maxObservedWindowEps = maxObservedWindowEps.HasValue
                    ? Math.Max(maxObservedWindowEps.Value, windowEps)
                    : windowEps;
                windowEvents = 0;
                windowSw.Restart();
            }

            if (sw.Elapsed.TotalMilliseconds > 0)
            {
                double currentEps = sent / sw.Elapsed.TotalSeconds;
                if (currentEps > targetEps)
                {
                    await Task.Delay(1, cancellationToken);
                }
            }
        }

        sw.Stop();
        var endTime = DateTimeOffset.UtcNow;

        double totalSec = Math.Max(0.1, sw.Elapsed.TotalSeconds);
        double avgEps = Math.Round(sent / totalSec, 1);

        latencies.Sort();
        double p50 = latencies.Count > 0 ? latencies[(int)(latencies.Count * 0.50)] : 0.0;
        double p90 = latencies.Count > 0 ? latencies[(int)(latencies.Count * 0.90)] : 0.0;
        double p99 = latencies.Count > 0 ? latencies[(int)(latencies.Count * 0.99)] : 0.0;

        var proc = Process.GetCurrentProcess();
        proc.Refresh();

        bool sustained = avgEps >= targetEps * 0.70 && dropped == 0;
        string verdict = sustained
            ? "[SYNTHETIC_HARNESS] IN_MEMORY_TARGET_MET_NO_DISK_FLUSH"
            : "[SYNTHETIC_HARNESS] BELOW_TARGET_OR_DROPPED";

        return new LoadTestRunResult
        {
            AttributionTag = "[SYNTHETIC_HARNESS]",
            TestId = Guid.NewGuid().ToString("N"),
            StartedAtUtc = startTime,
            CompletedAtUtc = endTime,
            PersistentDiskFlushEnabled = false,
            TargetEps = targetEps,
            AchievedMaxEps = maxObservedWindowEps,
            AverageEps = avgEps,
            TotalEventsSent = sent,
            TotalEventsIngested = ingested,
            TotalDropped = dropped,
            LatencyP50Ms = Math.Round(p50, 3),
            LatencyP90Ms = Math.Round(p90, 3),
            LatencyP99Ms = Math.Round(p99, 3),
            PeakCpuPercent = null, // Host CPU percentage not sampled in isolated RingBuffer harness
            PeakMemoryBytes = proc.WorkingSet64,
            IsTargetSustained = sustained,
            Verdict = verdict
        };
    }

    public InfraReadinessCertificate GenerateReadinessCertificate(LoadTestRunResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        string verdict = "[SYNTHETIC_HARNESS] UNCERTIFIED_IN_MEMORY_ONLY";

        var cert = new InfraReadinessCertificate
        {
            AttributionTag = "[SYNTHETIC_HARNESS]",
            CertificateId = $"TUM-SYNTH-IRC-{DateTime.UtcNow:yyyyMMdd}-{Guid.NewGuid().ToString("N")[..8].ToUpperInvariant()}",
            IssuedAtUtc = DateTimeOffset.UtcNow,
            TargetSystemName = "[SYNTHETIC_HARNESS] TUM-OpenSIEM In-Memory RingBuffer (No Disk Flush)",
            EvaluationVerdict = verdict,
            TestedThroughputEps = result.AverageEps,
            EstimatedConcurrentCapacity = null, // Concurrent user capacity requires end-to-end load testing, not EPS extrapolation
            LatencyP99Ms = result.LatencyP99Ms,
            StorageIopsCapacity = null, // Storage IOPS not measured in RAM-only RingBuffer harness
            VerifiedCapabilities = new[]
            {
                $"[SYNTHETIC_HARNESS] In-Memory Enqueue Rate: {result.AverageEps:N1} EPS (Sent: {result.TotalEventsSent:N0}, Ingested: {result.TotalEventsIngested:N0}, Dropped: {result.TotalDropped:N0})",
                $"[SYNTHETIC_HARNESS] Measured Batch-Amortized p99 Enqueue Latency: {result.LatencyP99Ms:F3} ms",
                "Storage Persistence: DISABLED (RAM-only RingBuffer; no disk write-flush or ClickHouse sink exercised)",
                "Production Readiness per EI-VS Rule 1: 0% (Synthetic Harness)"
            },
            Recommendations = new[]
            {
                "Run an end-to-end persistent soak test with disk write-flush and ClickHouse sink enabled before making production capacity claims."
            }
        };

        string json = JsonSerializer.Serialize(cert);
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(json));
        string hashHex = Convert.ToHexString(hash);

        return cert with { CryptographicAttestationHash = hashHex };
    }
}
