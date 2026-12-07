// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

namespace Tum.Log.Core.Models.Ebpf;

/// <summary>
/// Telemetry event extracted from an eBPF / AF_XDP network packet hook.
/// </summary>
public class EbpfPacketEvent
{
    public Guid EventId { get; set; } = Guid.NewGuid();
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string InterfaceName { get; set; } = "eth0";
    public string Protocol { get; set; } = "TCP";
    public string SourceIp { get; set; } = string.Empty;
    public string DestinationIp { get; set; } = string.Empty;
    public int SourcePort { get; set; }
    public int DestinationPort { get; set; }
    public int PacketSizeBytes { get; set; }
    public string TcpFlags { get; set; } = string.Empty;
    public bool IsSynScan { get; set; }
    public string? DnsQuery { get; set; }
    public string? TlsSni { get; set; }
    public string? PayloadSnippet { get; set; }
}

/// <summary>
/// Options for configuring kernel eBPF packet sniffing.
/// </summary>
public class EbpfSnifferOptions
{
    public string InterfaceName { get; set; } = "eth0";
    public bool EnableDnsExtraction { get; set; } = true;
    public bool EnableTlsSniExtraction { get; set; } = true;
    public bool AutoStreamToRingBuffer { get; set; } = true;
    public int MaxPayloadSnippetLength { get; set; } = 128;

    /// <summary>Attach real kernel probes on StartAsync (Linux, bpftrace >= 0.17, root or CAP_BPF + CAP_PERFMON).</summary>
    public bool EnableKernelProbes { get; set; }

    /// <summary>The bpftrace binary.</summary>
    public string BpftracePath { get; set; } = "bpftrace";
}

/// <summary>
/// Performance statistics and counters for eBPF packet capture.
/// </summary>
public class EbpfSnifferStats
{
    public long TotalPacketsCaptured { get; set; }
    public long TotalBytesCaptured { get; set; }
    public long TcpPackets { get; set; }
    public long UdpPackets { get; set; }
    public long IcmpPackets { get; set; }
    public long SynScansDetected { get; set; }
    public long DnsQueriesExtracted { get; set; }
    /// <summary>SYNs not tracked for scan detection because the per-source tracker map was full of active sources.</summary>
    public long UntrackedSynSources { get; set; }
    /// <summary>Packet entries the RingBuffer refused (full).</summary>
    public long RingBufferRejected { get; set; }

    /// <summary>"attached", "disabled", or why the kernel probes are not running (fallback diagnostic).</summary>
    public string KernelProbeStatus { get; set; } = "disabled";
    public long KernelEventsReceived { get; set; }
    /// <summary>Events the kernel dropped because user space fell behind.</summary>
    public long KernelEventsLost { get; set; }
    public double KernelEventsPerSecond { get; set; }
}
