// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Log.Core.Models.Ebpf;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Ebpf;

/// <summary>
/// Host File Integrity Monitor (FIM) and Syscall Event Analyzer.
/// Evaluates file syscall trace structures (sys_enter_write, sys_enter_unlinkat, chmod, etc.),
/// detects unauthorized binary modifications against registered baselines, ransomware patterns, and anti-forensic log wipes,
/// streaming correlated threats into the OpenSIEM RingBuffer.
/// </summary>
public class EbpfFileHookMonitor : IEbpfFileHookMonitor
{
    private sealed class SlidingWindowTracker
    {
        private readonly Queue<DateTime> _timestamps = new();
        private readonly object _gate = new();
        private DateTime _newest;

        public bool IdleBefore(DateTime cutoff)
        {
            lock (_gate)
            {
                return _newest < cutoff;
            }
        }

        public int RecordAndCount(DateTime timestamp, TimeSpan window)
        {
            DateTime effectiveTs = timestamp == default ? DateTime.UtcNow : timestamp;
            DateTime cutoff = effectiveTs - window;
            lock (_gate)
            {
                while (_timestamps.Count > 0 && _timestamps.Peek() < cutoff)
                {
                    _timestamps.Dequeue();
                }

                _timestamps.Enqueue(effectiveTs);
                if (effectiveTs > _newest)
                {
                    _newest = effectiveTs;
                }

                return _timestamps.Count;
            }
        }
    }

    private static readonly TimeSpan RansomwareBurstWindow = TimeSpan.FromSeconds(10);

    private readonly EbpfFileHookOptions _options;
    private readonly ITumRingBufferIngestor? _ringBuffer;
    private readonly ConcurrentDictionary<string, string> _baselines = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<EbpfFileEvent> _recentAlerts = new();
    private readonly ConcurrentQueue<TumLogEntry> _deadLetterAlerts = new();
    private readonly object _deadLetterGate = new();
    private readonly ConcurrentDictionary<string, SlidingWindowTracker> _processRecentModifications = new(StringComparer.OrdinalIgnoreCase);

    private long _trackerSweepTicks;
    private long _untrackedWriteEvents;
    private long _truncatedPathEvents;
    private long _totalFileEventsCaptured;
    private long _binaryModificationsDetected;
    private long _tamperingAlertsGenerated;
    private long _deletionsIntercepted;
    private long _permissionEscalations;
    private long _ransomwarePatternsDetected;

    private bool _isRunning;
    private KernelProbeHost? _kernel;
    private const int MaxRecentAlerts = 200;
    private const int MaxDeadLetterAlerts = 1000;

    public bool IsRunning => _isRunning;
    public int DeadLetterAlertCount => _deadLetterAlerts.Count;

    public EbpfFileHookMonitor(EbpfFileHookOptions? options = null, ITumRingBufferIngestor? ringBuffer = null)
    {
        _options = options ?? new EbpfFileHookOptions();
        _ringBuffer = ringBuffer;
    }

    /// <inheritdoc />
    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        _isRunning = true;
        DrainDeadLetterAlerts();
        if (_options.EnableKernelProbes && _kernel == null)
        {
            var parser = new KernelProbeScripts.FileLineParser();
            var kernel = new KernelProbeHost(KernelProbeScripts.FileScript, line =>
            {
                if (parser.Parse(line) is { } raw)
                {
                    IngestFileSyscall(raw);
                }
            }, _options.BpftracePath);
            _kernel = kernel;
            await kernel.StartAsync(TimeSpan.FromSeconds(15), cancellationToken).ConfigureAwait(false);   // false: Status says why; analysis still works
        }
    }

    /// <inheritdoc />
    public async ValueTask StopAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _kernel, null) is { } kernel)
        {
            await kernel.StopAsync().ConfigureAwait(false);
        }

        DrainDeadLetterAlerts();
        _isRunning = false;
    }

    /// <inheritdoc />
    public EbpfFileMonitorStats GetStatistics()
    {
        return new EbpfFileMonitorStats
        {
            TotalFileEventsCaptured = Interlocked.Read(ref _totalFileEventsCaptured),
            BinaryModificationsDetected = Interlocked.Read(ref _binaryModificationsDetected),
            TamperingAlertsGenerated = Interlocked.Read(ref _tamperingAlertsGenerated),
            DeletionsIntercepted = Interlocked.Read(ref _deletionsIntercepted),
            PermissionEscalations = Interlocked.Read(ref _permissionEscalations),
            RansomwarePatternsDetected = Interlocked.Read(ref _ransomwarePatternsDetected),
            MonitoredBaselinesCount = _baselines.Count,
            UntrackedWriteEvents = Interlocked.Read(ref _untrackedWriteEvents),
            TruncatedPathEvents = Interlocked.Read(ref _truncatedPathEvents),
            KernelProbeStatus = _kernel?.Status ?? (_options.EnableKernelProbes ? "not started" : "disabled"),
            KernelEventsReceived = _kernel?.Received ?? 0,
            KernelEventsLost = _kernel?.Lost ?? 0,
            KernelEventsPerSecond = _kernel?.EventsPerSecond ?? 0
        };
    }

    /// <inheritdoc />
    public void RegisterBinaryBaseline(string filePath, string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(filePath) || string.IsNullOrWhiteSpace(expectedSha256)) return;
        _baselines[NormalizePath(filePath)] = expectedSha256.Trim().ToLowerInvariant();
    }

    /// <inheritdoc />
    public string? GetBinaryBaseline(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return null;
        _baselines.TryGetValue(NormalizePath(filePath), out var hash);
        return hash;
    }

    /// <inheritdoc />
    public bool VerifyBinaryIntegrity(string filePath, byte[] fileContent)
    {
        if (string.IsNullOrWhiteSpace(filePath) || fileContent == null) return false;
        string? expected = GetBinaryBaseline(filePath);
        if (expected == null) return true; // Unmonitored file

        string actual = ComputeSha256(fileContent);
        return string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase);
    }

    /// <inheritdoc />
    public EbpfFileEvent? IngestFileSyscall(EbpfFileTraceRaw rawTrace)
    {
        if (rawTrace == null || string.IsNullOrWhiteSpace(rawTrace.FilePath)) return null;

        Interlocked.Increment(ref _totalFileEventsCaptured);
        if (rawTrace.PathTruncated)
        {
            Interlocked.Increment(ref _truncatedPathEvents);
        }

        string normalizedPath = NormalizePath(rawTrace.FilePath);

        var fileEvent = new EbpfFileEvent
        {
            Timestamp = rawTrace.Timestamp,
            ProcessId = rawTrace.Pid,
            UserId = rawTrace.Uid,
            ProcessName = rawTrace.ProcessName,
            FilePath = rawTrace.FilePath,
            DestinationPath = rawTrace.NewFilePath,
            Syscall = rawTrace.Syscall,
            FilePermissions = rawTrace.ModeOrPermissions,
            FileSizeBytes = rawTrace.BufferContent?.Length ?? 0
        };

        // Determine operation
        fileEvent.Operation = MapSyscallToOperation(rawTrace.Syscall);

        // Check 1: Binary Modification / Overwrite (T1565.001)
        if (rawTrace.Syscall == EbpfFileSyscall.Write || rawTrace.Syscall == EbpfFileSyscall.Truncate)
        {
            Interlocked.Increment(ref _binaryModificationsDetected);
            if (rawTrace.BufferContent != null)
            {
                fileEvent.CurrentSha256 = ComputeSha256(rawTrace.BufferContent);
            }

            if (_baselines.TryGetValue(normalizedPath, out var baselineHash))
            {
                fileEvent.PreviousSha256 = baselineHash;
                if (!string.Equals(baselineHash, fileEvent.CurrentSha256, StringComparison.OrdinalIgnoreCase))
                {
                    string expectedPreview = baselineHash.Length >= 8 ? baselineHash[..8] : baselineHash;
                    string actualPreview = fileEvent.CurrentSha256 is { Length: >= 8 } actual ? actual[..8] : (fileEvent.CurrentSha256 ?? "null");
                    fileEvent.IsTampering = true;
                    fileEvent.Severity = "Critical";
                    fileEvent.MitreTechniqueId = "T1565.001";
                    fileEvent.ThreatDetails = $"Unauthorized modification of critical binary '{rawTrace.FilePath}' by PID {rawTrace.Pid} ({rawTrace.ProcessName}). Cryptographic hash mismatch (Expected: {expectedPreview}..., Actual: {actualPreview}...).";
                    Interlocked.Increment(ref _tamperingAlertsGenerated);
                }
            }
            else if (IsCriticalBinaryPath(normalizedPath))
            {
                fileEvent.IsTampering = true;
                fileEvent.Severity = "High";
                fileEvent.MitreTechniqueId = "T1565.001";
                fileEvent.ThreatDetails = $"Write/Truncate event detected on protected system binary path '{rawTrace.FilePath}' without pre-approved baseline.";
                Interlocked.Increment(ref _tamperingAlertsGenerated);
            }
        }

        // Check 2: Anti-Forensic Log Deletion / Wiping (T1070.004)
        if (rawTrace.Syscall == EbpfFileSyscall.UnlinkAt)
        {
            Interlocked.Increment(ref _deletionsIntercepted);
            if (_options.DetectAntiForensicLogWiping && IsLogLedgerPath(normalizedPath))
            {
                fileEvent.IsTampering = true;
                fileEvent.Severity = "Critical";
                fileEvent.MitreTechniqueId = "T1070.004";
                fileEvent.ThreatDetails = $"Anti-Forensics: Attempted deletion (unlink) of tamper-proof WORM ledger file '{rawTrace.FilePath}' by PID {rawTrace.Pid} ({rawTrace.ProcessName}).";
                Interlocked.Increment(ref _tamperingAlertsGenerated);
            }
            else if (_baselines.ContainsKey(normalizedPath))
            {
                fileEvent.IsTampering = true;
                fileEvent.Severity = "Critical";
                fileEvent.MitreTechniqueId = "T1070.004";
                fileEvent.ThreatDetails = $"Critical binary deleted: '{rawTrace.FilePath}' removed by PID {rawTrace.Pid} ({rawTrace.ProcessName}).";
                Interlocked.Increment(ref _tamperingAlertsGenerated);
            }
        }

        // Check 3: Permission Manipulation / SetUID Escalation (T1548.001)
        if (rawTrace.Syscall == EbpfFileSyscall.Chmod || rawTrace.Syscall == EbpfFileSyscall.Chown)
        {
            if (IsSetUidOrWorldWritable(rawTrace.ModeOrPermissions))
            {
                fileEvent.IsTampering = true;
                fileEvent.Severity = "High";
                fileEvent.MitreTechniqueId = "T1548.001";
                fileEvent.ThreatDetails = $"Privilege Escalation: SetUID or world-writable permission ({rawTrace.ModeOrPermissions}) applied to '{rawTrace.FilePath}' by PID {rawTrace.Pid}.";
                Interlocked.Increment(ref _permissionEscalations);
                Interlocked.Increment(ref _tamperingAlertsGenerated);
            }
        }

        // Check 4: Ransomware Renaming / Mass File Encrypt Pattern (T1486)
        if (_options.DetectRansomwarePatterns && rawTrace.Syscall == EbpfFileSyscall.RenameAt && !string.IsNullOrEmpty(rawTrace.NewFilePath))
        {
            string newExt = Path.GetExtension(rawTrace.NewFilePath).ToLowerInvariant();
            if (newExt is ".locked" or ".crypto" or ".enc" or ".ransom" or ".crypted")
            {
                fileEvent.IsTampering = true;
                fileEvent.Severity = "Critical";
                fileEvent.MitreTechniqueId = "T1486";
                fileEvent.ThreatDetails = $"Ransomware Activity: Target file '{rawTrace.FilePath}' renamed to known extortion extension '{rawTrace.NewFilePath}' by PID {rawTrace.Pid} ({rawTrace.ProcessName}).";
                Interlocked.Increment(ref _ransomwarePatternsDetected);
                Interlocked.Increment(ref _tamperingAlertsGenerated);
            }
        }

        // Check 5: Fast Multi-File Modification Tracking (Ransomware Burst in Sliding Window)
        if (_options.DetectRansomwarePatterns && rawTrace.Syscall == EbpfFileSyscall.Write)
        {
            string procKey = string.IsNullOrEmpty(rawTrace.ProcessName) ? $"pid:{rawTrace.Pid}" : rawTrace.ProcessName;
            DateTime idleCutoff = (rawTrace.Timestamp == default ? DateTime.UtcNow : rawTrace.Timestamp) - RansomwareBurstWindow;
            var tracker = BoundedTrackerMap.GetOrAdd(_processRecentModifications, procKey, static () => new SlidingWindowTracker(),
                t => t.IdleBefore(idleCutoff), ref _trackerSweepTicks);
            int modCount = 0;
            if (tracker == null)
            {
                Interlocked.Increment(ref _untrackedWriteEvents);
            }
            else
            {
                modCount = tracker.RecordAndCount(rawTrace.Timestamp, RansomwareBurstWindow);
            }

            if (modCount >= 50 && !fileEvent.IsTampering)
            {
                fileEvent.IsTampering = true;
                fileEvent.Severity = "High";
                fileEvent.MitreTechniqueId = "T1486";
                fileEvent.ThreatDetails = $"Ransomware Burst Pattern: Process '{rawTrace.ProcessName}' (PID {rawTrace.Pid}) modified {modCount} files within rapid window.";
                Interlocked.Increment(ref _ransomwarePatternsDetected);
                Interlocked.Increment(ref _tamperingAlertsGenerated);
            }
        }

        // Store in recent alerts if tampering
        if (fileEvent.IsTampering)
        {
            _recentAlerts.Enqueue(fileEvent);
            while (_recentAlerts.Count > MaxRecentAlerts && _recentAlerts.TryDequeue(out _)) { }

            // Stream to OpenSIEM RingBuffer — wrap in try/catch so a sink failure
            // does not silently discard already-detected tampering alerts (Sourcery CR-01).
            if (_options.AutoStreamToRingBuffer && _ringBuffer != null)
            {
                DrainDeadLetterAlerts();

                var logEntry = new TumLogEntry
                {
                    TimestampUtc = fileEvent.Timestamp,
                    EventName = fileEvent.MitreTechniqueId != null ? $"File.eBPF.{fileEvent.MitreTechniqueId}" : "File.eBPF.Tampering",
                    Category = LogCategory.SecurityThreat,
                    Severity = fileEvent.Severity,
                    ClientIp = "127.0.0.1",
                    RequestPath = fileEvent.FilePath,
                    PayloadSanitized = $"eBPF FIM [{fileEvent.Syscall}] PID:{fileEvent.ProcessId} Comm:{fileEvent.ProcessName} File:{fileEvent.FilePath} MITRE:{fileEvent.MitreTechniqueId} Details:{fileEvent.ThreatDetails}",
                    ApplicationName = "TUMSocs-eBPF-FIM"
                };

                try
                {
                    if (!_ringBuffer.TryEnqueue(logEntry))
                    {
                        // Buffer full — enqueue to bounded dead-letter for downstream recovery.
                        EnqueueDeadLetterAlert(logEntry);
                    }
                }
                catch (Exception)
                {
                    // Sink threw — preserve alert in bounded dead-letter; never swallow tampering evidence.
                    EnqueueDeadLetterAlert(logEntry);
                }
            }
        }

        return fileEvent;
    }

    /// <summary>
    /// Attempts to replay queued dead-letter alerts to the RingBuffer in FIFO order.
    /// </summary>
    public int DrainDeadLetterAlerts()
    {
        if (_ringBuffer == null || _deadLetterAlerts.IsEmpty)
        {
            return 0;
        }

        int drained = 0;
        lock (_deadLetterGate)
        {
            while (_deadLetterAlerts.TryPeek(out var pending))
            {
                try
                {
                    if (!_ringBuffer.TryEnqueue(pending))
                    {
                        break;
                    }

                    _deadLetterAlerts.TryDequeue(out _);
                    drained++;
                }
                catch (Exception)
                {
                    break;
                }
            }
        }

        return drained;
    }

    private void EnqueueDeadLetterAlert(TumLogEntry entry)
    {
        lock (_deadLetterGate)
        {
            _deadLetterAlerts.Enqueue(entry);
            while (_deadLetterAlerts.Count > MaxDeadLetterAlerts && _deadLetterAlerts.TryDequeue(out _)) { }
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<EbpfFileEvent> GetRecentTamperingAlerts(int limit = 50)
    {
        return _recentAlerts.Take(limit).ToList();
    }

    private static EbpfFileOperation MapSyscallToOperation(EbpfFileSyscall syscall) => syscall switch
    {
        EbpfFileSyscall.OpenAt => EbpfFileOperation.Read,
        EbpfFileSyscall.Write or EbpfFileSyscall.Truncate => EbpfFileOperation.Modify,
        EbpfFileSyscall.UnlinkAt => EbpfFileOperation.Delete,
        EbpfFileSyscall.RenameAt => EbpfFileOperation.Rename,
        EbpfFileSyscall.Chmod or EbpfFileSyscall.Chown => EbpfFileOperation.PermissionChange,
        EbpfFileSyscall.MmapExec => EbpfFileOperation.Execute,
        _ => EbpfFileOperation.Modify
    };

    private bool IsCriticalBinaryPath(string path)
    {
        foreach (var prefix in _options.CriticalBinaryPaths)
        {
            if (path.StartsWith(NormalizePath(prefix), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private bool IsLogLedgerPath(string path)
    {
        foreach (var ledgerMarker in _options.LogLedgerPaths)
        {
            if (path.Contains(ledgerMarker, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsSetUidOrWorldWritable(string? modeOrPermissions)
    {
        if (string.IsNullOrWhiteSpace(modeOrPermissions))
        {
            return false;
        }

        string perm = modeOrPermissions.Trim();
        if (perm.Contains("u+s", StringComparison.OrdinalIgnoreCase) ||
            perm.Contains("a+s", StringComparison.OrdinalIgnoreCase) ||
            perm.Contains("+s", StringComparison.OrdinalIgnoreCase) ||
            perm.Contains("o+w", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        for (int i = 0; i < perm.Length; i++)
        {
            if (perm[i] < '0' || perm[i] > '7')
            {
                return false;
            }
        }

        // S_ISUID bit is 04000 (4th octal digit from right has bit 4 set: 4, 5, 6, 7)
        if (perm.Length >= 4 && perm[^4] is '4' or '5' or '6' or '7')
        {
            return true;
        }

        // World-writable 777 / 0777
        if (perm.Length >= 3 && perm[^3..] == "777")
        {
            return true;
        }

        return false;
    }

    private static string NormalizePath(string path)
    {
        return path.Trim().Replace('\\', '/');
    }

    private static string ComputeSha256(byte[] data)
    {
        byte[] hash = SHA256.HashData(data);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _kernel, null)?.StopAsync().GetAwaiter().GetResult();
        _isRunning = false;
        _processRecentModifications.Clear();
        GC.SuppressFinalize(this);
    }
}
