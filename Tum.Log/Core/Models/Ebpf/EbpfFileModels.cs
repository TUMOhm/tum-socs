// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

namespace Tum.Log.Core.Models.Ebpf;

/// <summary>
/// Kernel filesystem syscall intercepted by eBPF tracepoints.
/// </summary>
public enum EbpfFileSyscall
{
    OpenAt,
    Write,
    UnlinkAt,
    RenameAt,
    Chmod,
    Chown,
    MmapExec,
    Truncate
}

/// <summary>
/// High-level filesystem operation category.
/// </summary>
public enum EbpfFileOperation
{
    Read,
    Modify,
    Delete,
    Rename,
    PermissionChange,
    Execute
}

/// <summary>
/// Raw eBPF filesystem trace event captured from kernel tracepoint / kprobe.
/// </summary>
public class EbpfFileTraceRaw
{
    public int Pid { get; set; }
    public int Uid { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public EbpfFileSyscall Syscall { get; set; }
    public byte[]? BufferContent { get; set; }
    public string? NewFilePath { get; set; }
    public string? ModeOrPermissions { get; set; }
    /// <summary>A kernel-probe path that reached the str() limit, so its end (e.g. an extension) may be missing.</summary>
    public bool PathTruncated { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Enriched eBPF filesystem telemetry and binary tampering event.
/// </summary>
public class EbpfFileEvent
{
    public Guid EventId { get; set; } = Guid.NewGuid();
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public int ProcessId { get; set; }
    public int UserId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string? DestinationPath { get; set; }
    public EbpfFileSyscall Syscall { get; set; }
    public EbpfFileOperation Operation { get; set; }
    public string? PreviousSha256 { get; set; }
    public string? CurrentSha256 { get; set; }
    public long FileSizeBytes { get; set; }
    public string? FilePermissions { get; set; }
    public bool IsTampering { get; set; }
    public string? ThreatDetails { get; set; }
    public string? MitreTechniqueId { get; set; }
    public string Severity { get; set; } = "Information";
}

/// <summary>
/// Configuration options for the kernel eBPF filesystem hook monitor.
/// </summary>
public class EbpfFileHookOptions
{
    public bool EnableBinaryIntegrityVerification { get; set; } = true;
    public bool AutoStreamToRingBuffer { get; set; } = true;
    public bool DetectRansomwarePatterns { get; set; } = true;
    public bool DetectAntiForensicLogWiping { get; set; } = true;
    public List<string> CriticalBinaryPaths { get; set; } = new()
    {
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/etc/shadow",
        "/etc/passwd",
        "/etc/pam.d",
        "C:\\Windows\\System32",
        "C:\\Program Files\\OpenSIEM"
    };
    public List<string> LogLedgerPaths { get; set; } = new()
    {
        "tum_logs",
        "/var/log/tum-siem",
        ".jsonl"
    };

    /// <summary>Attach real kernel probes on StartAsync (Linux, bpftrace >= 0.17, root or CAP_BPF + CAP_PERFMON).</summary>
    public bool EnableKernelProbes { get; set; }

    /// <summary>The bpftrace binary.</summary>
    public string BpftracePath { get; set; } = "bpftrace";
}

/// <summary>
/// Operational statistics for kernel eBPF filesystem hook engine.
/// </summary>
public class EbpfFileMonitorStats
{
    public long TotalFileEventsCaptured { get; set; }
    public long BinaryModificationsDetected { get; set; }
    public long TamperingAlertsGenerated { get; set; }
    public long DeletionsIntercepted { get; set; }
    public long PermissionEscalations { get; set; }
    public long RansomwarePatternsDetected { get; set; }
    public int MonitoredBaselinesCount { get; set; }
    /// <summary>Write events not counted for ransomware bursts because the per-process tracker map was full of active processes.</summary>
    public long UntrackedWriteEvents { get; set; }
    /// <summary>Kernel events whose path was cut at the probe's string limit (detections on the path end may be missed).</summary>
    public long TruncatedPathEvents { get; set; }

    /// <summary>"attached", "disabled", or why the kernel probes are not running (fallback diagnostic).</summary>
    public string KernelProbeStatus { get; set; } = "disabled";
    public long KernelEventsReceived { get; set; }
    /// <summary>Events the kernel dropped because user space fell behind.</summary>
    public long KernelEventsLost { get; set; }
    public double KernelEventsPerSecond { get; set; }
}
