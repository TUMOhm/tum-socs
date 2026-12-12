// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.Operations.NetFlow;
using Tum.Siem.Infrastructure.Operations.Snmp;
using Tum.Siem.Infrastructure.Operations.Syslog;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Reads real Linux kernel UDP drop counters (<c>InErrors</c> and <c>RcvbufErrors</c>) from <c>/proc/net/snmp</c>.
/// Reports unsupported on non-Linux operating systems or when <c>/proc/net/snmp</c> is unavailable; never fabricates metrics.
/// </summary>
public sealed class LinuxProcUdpKernelDropProbe : IUdpKernelDropProbe
{
    private const string DefaultProcNetSnmpPath = "/proc/net/snmp";
    private readonly string _snmpPath;
    private readonly Func<bool> _isLinux;

    public LinuxProcUdpKernelDropProbe(string? snmpPath = null, Func<bool>? isLinux = null)
    {
        _snmpPath = string.IsNullOrWhiteSpace(snmpPath) ? DefaultProcNetSnmpPath : snmpPath;
        _isLinux = isLinux ?? OperatingSystem.IsLinux;
    }

    public UdpKernelDropReading ReadCounters()
    {
        if (!_isLinux())
        {
            return new UdpKernelDropReading(
                Supported: false,
                InErrors: null,
                RcvbufErrors: null,
                UnsupportedReason: "UDP kernel drop counters (/proc/net/snmp) are only supported on Linux hosts.");
        }

        try
        {
            if (!File.Exists(_snmpPath))
            {
                return new UdpKernelDropReading(
                    Supported: false,
                    InErrors: null,
                    RcvbufErrors: null,
                    UnsupportedReason: $"Linux SNMP counter file '{_snmpPath}' is not available in this runtime.");
            }

            string content = File.ReadAllText(_snmpPath);
            return ParseProcNetSnmp(content);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new UdpKernelDropReading(
                Supported: false,
                InErrors: null,
                RcvbufErrors: null,
                UnsupportedReason: $"Unable to read '{_snmpPath}': {ex.Message}");
        }
    }

    /// <summary>
    /// Parses the paired <c>Udp:</c> header and value rows from Linux <c>/proc/net/snmp</c>.
    /// </summary>
    public static UdpKernelDropReading ParseProcNetSnmp(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return new UdpKernelDropReading(
                Supported: false,
                InErrors: null,
                RcvbufErrors: null,
                UnsupportedReason: "Linux /proc/net/snmp output was empty.");
        }

        string[]? udpHeaders = null;
        string[]? udpValues = null;

        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            if (!line.StartsWith("Udp:", StringComparison.Ordinal))
            {
                continue;
            }

            string[] tokens = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2)
            {
                continue;
            }

            if (udpHeaders == null)
            {
                udpHeaders = tokens;
            }
            else
            {
                udpValues = tokens;
                break;
            }
        }

        if (udpHeaders == null || udpValues == null)
        {
            return new UdpKernelDropReading(
                Supported: false,
                InErrors: null,
                RcvbufErrors: null,
                UnsupportedReason: "No Udp header/counter rows found in /proc/net/snmp.");
        }

        int inErrorsIdx = FindColumnIndex(udpHeaders, "InErrors");
        int rcvbufErrorsIdx = FindColumnIndex(udpHeaders, "RcvbufErrors");

        if (inErrorsIdx < 0 && rcvbufErrorsIdx < 0)
        {
            return new UdpKernelDropReading(
                Supported: false,
                InErrors: null,
                RcvbufErrors: null,
                UnsupportedReason: "Neither InErrors nor RcvbufErrors columns were present in /proc/net/snmp Udp row.");
        }

        long? inErrors = TryParseColumn(udpValues, inErrorsIdx);
        long? rcvbufErrors = TryParseColumn(udpValues, rcvbufErrorsIdx);

        if (!inErrors.HasValue && !rcvbufErrors.HasValue)
        {
            return new UdpKernelDropReading(
                Supported: false,
                InErrors: null,
                RcvbufErrors: null,
                UnsupportedReason: "Failed to parse numeric Udp error counters from /proc/net/snmp.");
        }

        return new UdpKernelDropReading(
            Supported: true,
            InErrors: inErrors,
            RcvbufErrors: rcvbufErrors,
            UnsupportedReason: null);
    }

    private static int FindColumnIndex(string[] headers, string columnName)
    {
        for (int i = 1; i < headers.Length; i++)
        {
            if (string.Equals(headers[i], columnName, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static long? TryParseColumn(string[] values, int index)
    {
        if (index < 1 || index >= values.Length)
        {
            return null;
        }

        return long.TryParse(values[index], NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed) && parsed >= 0
            ? parsed
            : null;
    }
}

/// <summary>
/// Collects authentic queue depth, capacity, and drop counters from active ingestion ring buffers and listeners.
/// </summary>
public sealed class PipelineIngestionQueueProbe : IIngestionQueueProbe
{
    private readonly ITumRingBufferIngestor? _ringBuffer;
    private readonly SyslogListenerService? _syslogListener;
    private readonly SnmpTrapListenerService? _snmpListener;
    private readonly ClickHouseOtTelemetryStore? _otTelemetryStore;
    private readonly NetFlowListenerService? _netFlowListener;

    public PipelineIngestionQueueProbe(
        ITumRingBufferIngestor? ringBuffer = null,
        SyslogListenerService? syslogListener = null,
        SnmpTrapListenerService? snmpListener = null,
        ClickHouseOtTelemetryStore? otTelemetryStore = null,
        NetFlowListenerService? netFlowListener = null)
    {
        _ringBuffer = ringBuffer;
        _syslogListener = syslogListener;
        _snmpListener = snmpListener;
        _otTelemetryStore = otTelemetryStore;
        _netFlowListener = netFlowListener;
    }

    public IReadOnlyList<IngestionQueueReading> ReadQueues()
    {
        var readings = new List<IngestionQueueReading>(5);

        if (_ringBuffer != null)
        {
            var stats = _ringBuffer.GetStats();
            readings.Add(new IngestionQueueReading(
                QueueName: "ring_buffer",
                Depth: Math.Max(0, stats.CurrentQueueDepth),
                Capacity: Math.Max(1, stats.BufferCapacity),
                TotalDropped: Math.Max(0L, stats.TotalDropped)));
        }

        if (_syslogListener != null)
        {
            readings.Add(new IngestionQueueReading(
                QueueName: "syslog",
                Depth: Math.Max(0, _syslogListener.QueueDepth),
                Capacity: Math.Max(1, _syslogListener.QueueCapacity),
                TotalDropped: Math.Max(0L, _syslogListener.DroppedMessages)));
        }

        if (_snmpListener != null)
        {
            readings.Add(new IngestionQueueReading(
                QueueName: "snmp_trap",
                Depth: Math.Max(0, _snmpListener.QueueDepth),
                Capacity: Math.Max(1, _snmpListener.QueueCapacity),
                TotalDropped: Math.Max(0L, _snmpListener.DroppedMessages)));
        }

        if (_otTelemetryStore is { IsEnabled: true })
        {
            readings.Add(new IngestionQueueReading(
                QueueName: "ot_telemetry",
                Depth: Math.Max(0, _otTelemetryStore.QueueDepth),
                Capacity: Math.Max(1, _otTelemetryStore.QueueCapacity),
                TotalDropped: Math.Max(0L, _otTelemetryStore.DroppedSamples)));
        }

        if (_netFlowListener != null)
        {
            readings.Add(new IngestionQueueReading(
                QueueName: "netflow",
                Depth: Math.Max(0, _netFlowListener.QueueDepth),
                Capacity: Math.Max(1, _netFlowListener.QueueCapacity),
                TotalDropped: Math.Max(0L, _netFlowListener.DroppedPackets)));
        }

        return readings;
    }
}

/// <summary>
/// Probes authentic WORM ledger volume capacity (longest mount-prefix DriveInfo resolution) and ClickHouse
/// <c>system.disks</c> capacity for retention watermark enforcement and self-monitoring alerts.
/// </summary>
public sealed class StorageDiskWatermarkProbe : IStorageDiskProbe
{
    private readonly string _wormStorageDirectory;
    private readonly ClickHouseStorageOptions? _clickHouseOptions;
    private readonly ClickHouseSinkAdapter? _clickHouseAdapter;
    private readonly ILogger<StorageDiskWatermarkProbe> _logger;

    public StorageDiskWatermarkProbe(
        TumLogOptions? tumLogOptions = null,
        IOptions<SiemServerOptions>? siemOptions = null,
        IOptions<ClickHouseStorageOptions>? clickHouseOptions = null,
        ClickHouseSinkAdapter? clickHouseAdapter = null,
        ILogger<StorageDiskWatermarkProbe>? logger = null)
    {
        string rawDir = !string.IsNullOrWhiteSpace(tumLogOptions?.StorageDirectory)
            ? tumLogOptions.StorageDirectory.Trim()
            : (!string.IsNullOrWhiteSpace(siemOptions?.Value?.StorageDirectory)
                ? siemOptions.Value.StorageDirectory.Trim()
                : "tum_logs");

        _wormStorageDirectory = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        _clickHouseOptions = clickHouseOptions?.Value;
        _clickHouseAdapter = clickHouseAdapter;
        _logger = logger ?? NullLogger<StorageDiskWatermarkProbe>.Instance;
    }

    public Task<DiskUsageReading> ReadWormDiskUsageAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(InspectLocalDirectory(_wormStorageDirectory));
    }

    public async Task<DiskUsageReading> ReadClickHouseDiskUsageAsync(CancellationToken cancellationToken = default)
    {
        if (_clickHouseOptions == null || !_clickHouseOptions.IsConfigured || _clickHouseAdapter == null || !_clickHouseAdapter.IsEnabled)
        {
            return new DiskUsageReading(
                Supported: true,
                Configured: false,
                UsedPercent: null,
                TotalBytes: null,
                FreeBytes: null,
                EstimatedDaysRemaining: null,
                MountOrDiskName: null,
                ErrorOrReason: "ClickHouse storage is not configured.");
        }

        try
        {
            var disks = await _clickHouseAdapter.GetDiskUsageAsync(cancellationToken).ConfigureAwait(false);
            if (disks.Count == 0)
            {
                return new DiskUsageReading(
                    Supported: false,
                    Configured: true,
                    UsedPercent: null,
                    TotalBytes: null,
                    FreeBytes: null,
                    EstimatedDaysRemaining: null,
                    MountOrDiskName: null,
                    ErrorOrReason: "ClickHouse system.disks returned no disks with valid capacity metrics.");
            }

            // Pick the disk closest to exhaustion so a full secondary ClickHouse disk is never hidden by a roomy disk.
            var highest = disks.OrderByDescending(d => d.UsedPercent).First();
            return new DiskUsageReading(
                Supported: true,
                Configured: true,
                UsedPercent: highest.UsedPercent,
                TotalBytes: highest.TotalBytes,
                FreeBytes: highest.FreeBytes,
                EstimatedDaysRemaining: null,
                MountOrDiskName: highest.DiskName,
                ErrorOrReason: null);
        }
        // HttpClient reports its own timeout as a cancellation; only the caller's cancellation may abort the pass.
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Failed to query ClickHouse system.disks for disk watermark monitoring.");
            return new DiskUsageReading(
                Supported: true,
                Configured: true,
                UsedPercent: null,
                TotalBytes: null,
                FreeBytes: null,
                EstimatedDaysRemaining: null,
                MountOrDiskName: null,
                ErrorOrReason: $"ClickHouse disk probe failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Computes authentic disk usage percent and estimated remaining days for a local WORM ledger directory.
    /// </summary>
    public static DiskUsageReading InspectLocalDirectory(string directoryPath)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(directoryPath))
            {
                return new DiskUsageReading(false, true, null, null, null, null, null, "Storage directory is not specified.");
            }

            string fullDir = Path.GetFullPath(directoryPath);
            // The ledger writer follows symbolic links, so capacity is read from the volume they lead to.
            DriveInfo? drive = ResolveDriveForPath(ResolveLinks(fullDir));
            if (drive == null || !drive.IsReady || drive.TotalSize <= 0)
            {
                return new DiskUsageReading(false, true, null, null, null, null, null,
                    $"Unable to resolve mounted filesystem capacity for '{fullDir}'.");
            }

            double usedPct = Math.Round((double)(drive.TotalSize - drive.AvailableFreeSpace) / drive.TotalSize * 100.0, 1);

            double? estDays = null;
            if (Directory.Exists(fullDir))
            {
                var ledgerFiles = Directory.GetFiles(fullDir, "tumlog_*.jsonl");
                if (ledgerFiles.Length > 0)
                {
                    long totalLedgerBytes = ledgerFiles.Sum(f => new FileInfo(f).Length);
                    double avgDailyBytes = (double)totalLedgerBytes / ledgerFiles.Length;
                    if (avgDailyBytes > 0)
                    {
                        estDays = Math.Round(drive.AvailableFreeSpace / avgDailyBytes, 1);
                    }
                }
            }

            return new DiskUsageReading(
                Supported: true,
                Configured: true,
                UsedPercent: usedPct,
                TotalBytes: drive.TotalSize,
                FreeBytes: drive.AvailableFreeSpace,
                EstimatedDaysRemaining: estDays,
                MountOrDiskName: drive.Name,
                ErrorOrReason: null);
        }
        catch (Exception ex)
        {
            return new DiskUsageReading(false, true, null, null, null, null, null, $"Disk capacity probe error: {ex.Message}");
        }
    }

    /// <summary>Resolves symbolic links (and junctions) in every component of a rooted path.</summary>
    internal static string ResolveLinks(string fullPath, int depth = 0)
    {
        string current = Path.GetPathRoot(fullPath) ?? string.Empty;
        foreach (string part in fullPath[current.Length..].Split(
            new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            var component = new DirectoryInfo(current);
            if (component.LinkTarget != null && component.ResolveLinkTarget(returnFinalTarget: true) is { } target)
            {
                // The target's own parents may be links too; the depth bound stops a link cycle. Past it the volume is not
                // known: stop rather than measure the volume of a path that is only partly resolved.
                if (depth >= 8)
                {
                    throw new IOException("Symbolic links nest too deeply to resolve the storage volume.");
                }

                current = ResolveLinks(target.FullName, depth + 1);
            }
        }

        return current;
    }

    internal static DriveInfo? ResolveDriveForPath(string fullPath)
    {
        DriveInfo? best = null;
        int bestLen = -1;
        StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string normalizedPath = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;

        foreach (var d in DriveInfo.GetDrives())
        {
            string mountRoot = d.RootDirectory.FullName;
            string normalizedMount = mountRoot.Length > 1
                ? mountRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar
                : mountRoot;
            if (normalizedPath.StartsWith(normalizedMount, cmp) && normalizedMount.Length > bestLen)
            {
                best = d;
                bestLen = normalizedMount.Length;
            }
        }

        if (best != null)
        {
            return best;
        }

        string? root = Path.GetPathRoot(fullPath);
        return string.IsNullOrWhiteSpace(root) ? null : new DriveInfo(root);
    }
}
