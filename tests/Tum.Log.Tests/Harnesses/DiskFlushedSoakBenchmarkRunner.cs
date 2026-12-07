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
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Log.Tests.Harnesses;

/// <summary>
/// Configuration for the EI-VS Section 5 reproducible disk-flushed WORM soak benchmark.
/// </summary>
public sealed record DiskFlushedSoakBenchmarkConfig
{
    public int WarmUpDurationMs { get; init; } = 1000;
    public int SampleCount { get; init; } = 10;
    public int SampleWindowMs { get; init; } = 200;
    public bool UseFullLogEnginePipeline { get; init; } = true;
    public bool VerifyChainAfterRun { get; init; } = true;
    public string? WorkingDirectory { get; init; }
}

/// <summary>
/// Authentic host hardware, runtime, and storage environment metadata captured during benchmark execution.
/// </summary>
public sealed record BenchmarkHardwareMetadata
{
    public string CpuModel { get; init; } = string.Empty;
    public int LogicalCoreCount { get; init; }
    public long? TotalPhysicalRamBytes { get; init; }
    public double? TotalPhysicalRamGiB { get; init; }
    public string OsDescription { get; init; } = string.Empty;
    public string OsArchitecture { get; init; } = string.Empty;
    public string DotNetRuntime { get; init; } = string.Empty;
    public string BuildConfiguration { get; init; } = string.Empty;
    public string FilesystemType { get; init; } = string.Empty;
    public string DriveType { get; init; } = string.Empty;
    public bool PersistentDiskFlushEnabled { get; init; } = true;
    public string DiskFlushSemantics { get; init; } = string.Empty;
    public string NetworkDomain { get; init; } = "N/A: Domain Independent (Local WORM Storage Benchmark)";
}

/// <summary>
/// Single measured sampling window within a soak benchmark run.
/// </summary>
public sealed record SoakSampleWindowResult
{
    public int SampleIndex { get; init; }
    public long EventsWritten { get; init; }
    public double ElapsedMs { get; init; }
    public double ObservedEps { get; init; }
}

/// <summary>
/// EI-VS Section 5 compliant benchmark report for real disk-flushed WORM Merkle ledger ingestion.
/// </summary>
public sealed record DiskFlushedSoakBenchmarkReport
{
    public string BenchmarkStandard { get; init; } = "EI-VS v2.0.0 Section 5 (TUM-STD-ENG-001)";
    public string BenchmarkName { get; init; } = "Disk-Flushed WORM Merkle Ledger Soak Benchmark";
    public string PipelineMode { get; init; } = string.Empty;
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset CompletedAtUtc { get; init; }
    public BenchmarkHardwareMetadata Hardware { get; init; } = new();
    public int WarmUpDurationMs { get; init; }
    public long WarmUpEventsWritten { get; init; }
    public int SampleCount { get; init; }
    public int SampleWindowMs { get; init; }
    public long TotalMeasuredEvents { get; init; }
    public double TotalMeasuredSeconds { get; init; }
    public long TotalLedgerBytesOnDisk { get; init; }
    public bool ChainIntegrityVerified { get; init; }
    public double SustainedEpsMean { get; init; }
    public double SampleVariance { get; init; }
    public double SampleStdDev { get; init; }
    public double StudentTCriticalValue { get; init; }
    public double Ci95MarginOfErrorEps { get; init; }
    public double Ci95LowerEps { get; init; }
    public double Ci95UpperEps { get; init; }
    public string ConfidenceIntervalFormula { get; init; } = "mean ± t_{0.975, n-1} * (s / sqrt(n))";
    public double LatencyMinMs { get; init; }
    public double LatencyMeanMs { get; init; }
    public double LatencyP50Ms { get; init; }
    public double LatencyP90Ms { get; init; }
    public double LatencyP99Ms { get; init; }
    public double LatencyMaxMs { get; init; }
    public IReadOnlyList<SoakSampleWindowResult> Samples { get; init; } = Array.Empty<SoakSampleWindowResult>();
    public string ReportSha256Digest { get; init; } = string.Empty;
}

/// <summary>
/// Reproducible EI-VS Section 5 soak benchmark engine measuring real persistent WORM disk writes
/// (<see cref="TamperProofLogChain"/> with <c>FileOptions.WriteThrough</c> and <c>FileStream.Flush(flushToDisk: true)</c>).
/// </summary>
public sealed class DiskFlushedSoakBenchmarkRunner
{
    private static readonly JsonSerializerOptions CanonicalJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    // Two-tailed 95% Student-t critical values (alpha = 0.05, t_{0.975, df}) for df = 1..30
    private static readonly double[] StudentT95Table =
    {
        0.0,       // unused index 0
        12.706205, // df=1
        4.302653,  // df=2
        3.182446,  // df=3
        2.776445,  // df=4
        2.570582,  // df=5
        2.446912,  // df=6
        2.364624,  // df=7
        2.306004,  // df=8
        2.262157,  // df=9
        2.228139,  // df=10
        2.200985,  // df=11
        2.178813,  // df=12
        2.160369,  // df=13
        2.144787,  // df=14
        2.131450,  // df=15
        2.119905,  // df=16
        2.109816,  // df=17
        2.100922,  // df=18
        2.093024,  // df=19
        2.085963,  // df=20
        2.079614,  // df=21
        2.073873,  // df=22
        2.068658,  // df=23
        2.063899,  // df=24
        2.059539,  // df=25
        2.055529,  // df=26
        2.051831,  // df=27
        2.048407,  // df=28
        2.045230,  // df=29
        2.042272   // df=30
    };

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Public instance API called by PostureCveAndDuckDbTests")]
    public async Task<DiskFlushedSoakBenchmarkReport> RunAsync(
        DiskFlushedSoakBenchmarkConfig? config = null,
        CancellationToken cancellationToken = default)
    {
        config ??= new DiskFlushedSoakBenchmarkConfig();

        if (config.WarmUpDurationMs < 50)
        {
            throw new ArgumentOutOfRangeException(nameof(config), "WarmUpDurationMs must be at least 50 ms.");
        }

        if (config.SampleCount < 10)
        {
            throw new ArgumentOutOfRangeException(nameof(config), "SampleCount must be at least 10 per EI-VS Section 5 statistical rigor.");
        }

        if (config.SampleWindowMs < 50)
        {
            throw new ArgumentOutOfRangeException(nameof(config), "SampleWindowMs must be at least 50 ms.");
        }

        bool ownsDirectory = string.IsNullOrWhiteSpace(config.WorkingDirectory);
        string storageDir = ownsDirectory
            ? Path.Combine(Path.GetTempPath(), $"tum_worm_soak_{Guid.NewGuid():N}")
            : config.WorkingDirectory!;

        Directory.CreateDirectory(storageDir);
        DateTimeOffset startedAtUtc = DateTimeOffset.UtcNow;

        try
        {
            var options = new TumLogOptions
            {
                ApplicationName = "TUM-OpenSIEM-SoakBenchmark",
                Environment = "Benchmark",
                EnableAutoPiiMasking = true,
                EnableThreatDetection = true,
                EnableMerkleChaining = true,
                WormRetentionDays = 90,
                StorageDirectory = storageDir
            };

            var storage = new TamperProofLogChain(options);
            var engine = config.UseFullLogEnginePipeline
                ? new TumLogEngine(storage: storage, options: options)
                : null;

            long sequence = 0;

            // 1. Warm-up phase (not counted in measured samples)
            long warmUpEvents = 0;
            var warmUpSw = Stopwatch.StartNew();
            while (warmUpSw.ElapsedMilliseconds < config.WarmUpDurationMs)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var entry = CreateBenchmarkEntry(++sequence, "WARMUP.WORM.FLUSH");
                if (engine != null)
                {
                    await engine.LogAsync(entry, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    await storage.AppendEntryAsync(entry, cancellationToken).ConfigureAwait(false);
                }

                warmUpEvents++;
            }

            warmUpSw.Stop();

            // 2. Measured sampling phase (N >= 10 windows)
            var samples = new List<SoakSampleWindowResult>(config.SampleCount);
            var latenciesMs = new List<double>(config.SampleCount * 64);
            long totalMeasuredEvents = 0;
            double totalMeasuredSeconds = 0.0;

            for (int sampleIdx = 1; sampleIdx <= config.SampleCount; sampleIdx++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                long windowEvents = 0;
                var windowSw = Stopwatch.StartNew();

                do
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var entry = CreateBenchmarkEntry(++sequence, "SOAK.WORM.FLUSH");

                    long opStart = Stopwatch.GetTimestamp();
                    if (engine != null)
                    {
                        await engine.LogAsync(entry, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await storage.AppendEntryAsync(entry, cancellationToken).ConfigureAwait(false);
                    }

                    double opMs = Stopwatch.GetElapsedTime(opStart).TotalMilliseconds;
                    latenciesMs.Add(opMs);
                    windowEvents++;
                }
                while (windowSw.ElapsedMilliseconds < config.SampleWindowMs);

                windowSw.Stop();

                double elapsedMs = Math.Max(0.001, windowSw.Elapsed.TotalMilliseconds);
                double elapsedSec = elapsedMs / 1000.0;
                double eps = windowEvents / elapsedSec;

                totalMeasuredEvents += windowEvents;
                totalMeasuredSeconds += elapsedSec;

                samples.Add(new SoakSampleWindowResult
                {
                    SampleIndex = sampleIdx,
                    EventsWritten = windowEvents,
                    ElapsedMs = Math.Round(elapsedMs, 3),
                    ObservedEps = Math.Round(eps, 3)
                });
            }

            // 3. Measure actual ledger size on disk and verify Merkle chain integrity
            long totalLedgerBytes = Directory.GetFiles(storageDir, "tumlog_*.jsonl")
                .Sum(path => new FileInfo(path).Length);

            bool chainIntact = !config.VerifyChainAfterRun ||
                               await storage.VerifyChainIntegrityAsync(cancellationToken).ConfigureAwait(false);

            // 4. Statistical aggregation (mean, sample variance s^2, 95% CI, latency percentiles)
            double[] epsValues = samples.Select(s => s.ObservedEps).ToArray();
            int n = epsValues.Length;
            double meanEps = epsValues.Average();
            double sumSqDiff = epsValues.Sum(v => (v - meanEps) * (v - meanEps));
            double sampleVariance = sumSqDiff / (n - 1);
            double sampleStdDev = Math.Sqrt(sampleVariance);
            double tCrit = GetStudentT95(n - 1);
            double margin = tCrit * sampleStdDev / Math.Sqrt(n);
            double ciLower = Math.Max(0.0, meanEps - margin);
            double ciUpper = meanEps + margin;

            latenciesMs.Sort();
            double p50 = ComputePercentile(latenciesMs, 0.50);
            double p90 = ComputePercentile(latenciesMs, 0.90);
            double p99 = ComputePercentile(latenciesMs, 0.99);
            double minLat = latenciesMs[0];
            double maxLat = latenciesMs[^1];
            double meanLat = latenciesMs.Average();

            DateTimeOffset completedAtUtc = DateTimeOffset.UtcNow;

            var unsignedReport = new DiskFlushedSoakBenchmarkReport
            {
                PipelineMode = config.UseFullLogEnginePipeline
                    ? "TumLogEngine (PII Sanitizer + Threat Detector + TamperProofLogChain WORM Flush)"
                    : "TamperProofLogChain Direct WORM Flush",
                StartedAtUtc = startedAtUtc,
                CompletedAtUtc = completedAtUtc,
                Hardware = CaptureHardwareMetadata(storageDir),
                WarmUpDurationMs = config.WarmUpDurationMs,
                WarmUpEventsWritten = warmUpEvents,
                SampleCount = n,
                SampleWindowMs = config.SampleWindowMs,
                TotalMeasuredEvents = totalMeasuredEvents,
                TotalMeasuredSeconds = Math.Round(totalMeasuredSeconds, 4),
                TotalLedgerBytesOnDisk = totalLedgerBytes,
                ChainIntegrityVerified = chainIntact,
                SustainedEpsMean = Math.Round(meanEps, 3),
                SampleVariance = Math.Round(sampleVariance, 4),
                SampleStdDev = Math.Round(sampleStdDev, 4),
                StudentTCriticalValue = Math.Round(tCrit, 6),
                Ci95MarginOfErrorEps = Math.Round(margin, 3),
                Ci95LowerEps = Math.Round(ciLower, 3),
                Ci95UpperEps = Math.Round(ciUpper, 3),
                LatencyMinMs = Math.Round(minLat, 4),
                LatencyMeanMs = Math.Round(meanLat, 4),
                LatencyP50Ms = Math.Round(p50, 4),
                LatencyP90Ms = Math.Round(p90, 4),
                LatencyP99Ms = Math.Round(p99, 4),
                LatencyMaxMs = Math.Round(maxLat, 4),
                Samples = samples,
                ReportSha256Digest = string.Empty
            };

            string canonicalJson = JsonSerializer.Serialize(unsignedReport, CanonicalJsonOptions);
            string digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJson))).ToLowerInvariant();

            return unsignedReport with { ReportSha256Digest = digest };
        }
        finally
        {
            if (ownsDirectory && Directory.Exists(storageDir))
            {
                try { Directory.Delete(storageDir, true); } catch { }
            }
        }
    }

    /// <summary>
    /// Writes the benchmark report JSON to disk and returns the SHA-256 hex digest of the written file.
    /// </summary>
    public static string WriteReportArtifact(DiskFlushedSoakBenchmarkReport report, string outputPath)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (string.IsNullOrWhiteSpace(outputPath))
        {
            throw new ArgumentException("Output path is required.", nameof(outputPath));
        }

        string? directory = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        string json = JsonSerializer.Serialize(report, CanonicalJsonOptions);
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        File.WriteAllBytes(outputPath, bytes);

        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    private static TumLogEntry CreateBenchmarkEntry(long sequence, string eventName)
    {
        return new TumLogEntry
        {
            LogId = $"soak-{sequence:D8}",
            TimestampUtc = DateTimeOffset.UtcNow,
            EventName = eventName,
            Category = LogCategory.AuditTrail,
            Severity = "Information",
            ApplicationName = "TUM-OpenSIEM-SoakBenchmark",
            Environment = "Benchmark",
            UserId = "bench-operator",
            ClientIp = "10.0.1.50",
            RequestPath = "/api/logs/ingest",
            HttpMethod = "POST",
            StatusCode = 200,
            ExecutionDurationMs = 0.25,
            PayloadSanitized = $"WORM disk-flushed soak benchmark audit event seq={sequence} email=audit@example.co.th"
        };
    }

    private static double GetStudentT95(int degreesOfFreedom)
    {
        if (degreesOfFreedom <= 0)
        {
            return 1.959964;
        }

        if (degreesOfFreedom < StudentT95Table.Length)
        {
            return StudentT95Table[degreesOfFreedom];
        }

        // Normal z_{0.975} approximation for large df > 30
        return 1.959964;
    }

    private static double ComputePercentile(IReadOnlyList<double> sortedValues, double percentile)
    {
        if (sortedValues.Count == 0)
        {
            return 0.0;
        }

        if (sortedValues.Count == 1)
        {
            return sortedValues[0];
        }

        double index = percentile * (sortedValues.Count - 1);
        int lower = (int)Math.Floor(index);
        int upper = (int)Math.Ceiling(index);
        if (lower == upper)
        {
            return sortedValues[lower];
        }

        double weight = index - lower;
        return sortedValues[lower] + (sortedValues[upper] - sortedValues[lower]) * weight;
    }

    private static BenchmarkHardwareMetadata CaptureHardwareMetadata(string storageDir)
    {
        long? totalRamBytes = ReadTotalPhysicalRamBytes();
        double? totalRamGiB = totalRamBytes.HasValue
            ? Math.Round(totalRamBytes.Value / (1024.0 * 1024.0 * 1024.0), 2)
            : null;

        string filesystemType = "Unknown";
        string driveType = "Unknown";
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(storageDir));
            if (!string.IsNullOrWhiteSpace(root))
            {
                var drive = new DriveInfo(root);
                if (drive.IsReady)
                {
                    filesystemType = drive.DriveFormat;
                    driveType = drive.DriveType.ToString();
                }
            }
        }
        catch
        {
            // Keep explicit Unknown if OS restricts drive metadata
        }

#if DEBUG
        const string buildConfig = "Debug";
#else
        const string buildConfig = "Release";
#endif

        return new BenchmarkHardwareMetadata
        {
            CpuModel = ReadAuthenticCpuModel(),
            LogicalCoreCount = Environment.ProcessorCount,
            TotalPhysicalRamBytes = totalRamBytes,
            TotalPhysicalRamGiB = totalRamGiB,
            OsDescription = RuntimeInformation.OSDescription.Trim(),
            OsArchitecture = RuntimeInformation.OSArchitecture.ToString(),
            DotNetRuntime = RuntimeInformation.FrameworkDescription.Trim(),
            BuildConfiguration = buildConfig,
            FilesystemType = filesystemType,
            DriveType = driveType,
            PersistentDiskFlushEnabled = true,
            DiskFlushSemantics = "FileOptions.WriteThrough + FileStream.Flush(flushToDisk: true) per SHA-256 Merkle WORM entry"
        };
    }

    private static string ReadAuthenticCpuModel()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                string? regName = ReadWindowsCpuNameFromRegistry();
                if (!string.IsNullOrWhiteSpace(regName))
                {
                    return regName.Trim();
                }

                string? envId = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER");
                if (!string.IsNullOrWhiteSpace(envId))
                {
                    return envId.Trim();
                }
            }
            else if (OperatingSystem.IsLinux() && File.Exists("/proc/cpuinfo"))
            {
                foreach (string line in File.ReadLines("/proc/cpuinfo"))
                {
                    if (line.StartsWith("model name", StringComparison.OrdinalIgnoreCase))
                    {
                        int colonIdx = line.IndexOf(':');
                        if (colonIdx >= 0 && colonIdx + 1 < line.Length)
                        {
                            return line[(colonIdx + 1)..].Trim();
                        }
                    }
                }
            }
        }
        catch
        {
            // Fallback below
        }

        return $"{RuntimeInformation.ProcessArchitecture} ({Environment.ProcessorCount} logical cores)";
    }

    private static string? ReadWindowsCpuNameFromRegistry()
    {
        const uint hkeyLocalMachine = 0x80000002;
        const int keyRead = 0x20019;

        if (RegOpenKeyExW(
                new UIntPtr(hkeyLocalMachine),
                @"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
                0,
                keyRead,
                out IntPtr hKey) != 0)
        {
            return null;
        }

        try
        {
            uint type = 0;
            uint size = 512;
            byte[] buffer = new byte[size];
            if (RegQueryValueExW(hKey, "ProcessorNameString", IntPtr.Zero, ref type, buffer, ref size) == 0 && size >= 2)
            {
                string value = Encoding.Unicode.GetString(buffer, 0, (int)size).TrimEnd('\0', ' ');
                return string.IsNullOrWhiteSpace(value) ? null : value;
            }
        }
        finally
        {
            _ = RegCloseKey(hKey);
        }

        return null;
    }

    private static long? ReadTotalPhysicalRamBytes()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var memStatus = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
                if (GlobalMemoryStatusEx(ref memStatus) && memStatus.ullTotalPhys > 0)
                {
                    return (long)Math.Min(memStatus.ullTotalPhys, long.MaxValue);
                }
            }
            else if (OperatingSystem.IsLinux() && File.Exists("/proc/meminfo"))
            {
                foreach (string line in File.ReadLines("/proc/meminfo"))
                {
                    if (line.StartsWith("MemTotal:", StringComparison.Ordinal))
                    {
                        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 2 && long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out long kb) && kb > 0)
                        {
                            return kb * 1024L;
                        }
                    }
                }
            }
        }
        catch
        {
            return null;
        }

        return null;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Interoperability", "SYSLIB1054:Use 'LibraryImportAttribute' instead of 'DllImportAttribute' to generate P/Invoke marshalling code at compile time", Justification = "Tum.Log.Tests does not enable AllowUnsafeBlocks")]
    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Interoperability", "SYSLIB1054:Use 'LibraryImportAttribute' instead of 'DllImportAttribute' to generate P/Invoke marshalling code at compile time", Justification = "Tum.Log.Tests does not enable AllowUnsafeBlocks")]
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegOpenKeyExW(
        UIntPtr hKey,
        string lpSubKey,
        uint ulOptions,
        int samDesired,
        out IntPtr phkResult);

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Interoperability", "SYSLIB1054:Use 'LibraryImportAttribute' instead of 'DllImportAttribute' to generate P/Invoke marshalling code at compile time", Justification = "Tum.Log.Tests does not enable AllowUnsafeBlocks")]
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegQueryValueExW(
        IntPtr hKey,
        string lpValueName,
        IntPtr lpReserved,
        ref uint lpType,
        byte[] lpData,
        ref uint lpcbData);

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Interoperability", "SYSLIB1054:Use 'LibraryImportAttribute' instead of 'DllImportAttribute' to generate P/Invoke marshalling code at compile time", Justification = "Tum.Log.Tests does not enable AllowUnsafeBlocks")]
    [DllImport("advapi32.dll")]
    private static extern int RegCloseKey(IntPtr hKey);
}
