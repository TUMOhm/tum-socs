// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json.Serialization;
using Tum.Siem.Agent.Configuration;

namespace Tum.Siem.Agent.Models;

/// <summary>
/// Wire payload for POST /api/agents/{agentId}/heartbeat matching Tum.Siem.Server's AgentHeartbeatRequest.
/// </summary>
public sealed record AgentHeartbeatPayload
{
    public string? IpAddress { get; init; }
    public string? OsVersion { get; init; }
    public double? CpuUsagePercent { get; init; }
    public double? MemoryUsagePercent { get; init; }
    public double? DiskUsagePercent { get; init; }
    public int? InstalledPackagesCount { get; init; }
}

/// <summary>
/// Lightweight response payload returned by POST /api/agents/{agentId}/heartbeat.
/// </summary>
public sealed record AgentHeartbeatResponse
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public DateTimeOffset? LastHeartbeatUtc { get; init; }
}

/// <summary>
/// Single endpoint telemetry, FIM alert, or tailed log event sent to POST /api/agents/{agentId}/events.
/// </summary>
public sealed record AgentEventDto
{
    /// <summary>Set once when the event is created, so every retry of it carries the same id and the server can skip
    /// an event it already sealed.</summary>
    public string EventId { get; init; } = Guid.NewGuid().ToString("N");
    public string EventName { get; init; } = string.Empty;
    public string Severity { get; init; } = "Information";
    public string Message { get; init; } = string.Empty;
    public string? SourcePath { get; init; }
    public string? FileHashBefore { get; init; }
    public string? FileHashAfter { get; init; }
    public string Category { get; init; } = "AuditTrail";
    public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>YARA rule names that matched <see cref="SourcePath"/> (FIM.YARA_MATCH events only).</summary>
    public IReadOnlyList<string>? YaraRules { get; init; }

    /// <summary>Tags of the matched YARA rules (FIM.YARA_MATCH events only).</summary>
    public IReadOnlyList<string>? YaraTags { get; init; }
}

/// <summary>
/// Batch envelope for POST /api/agents/{agentId}/events.
/// </summary>
public sealed record AgentEventBatchPayload
{
    public IReadOnlyList<AgentEventDto> Events { get; init; } = Array.Empty<AgentEventDto>();
}

/// <summary>
/// Server acknowledgement payload for POST /api/agents/{agentId}/events.
/// </summary>
public sealed record AgentEventIngestResponse
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public int IngestedCount { get; init; }
    public List<string> LogIds { get; init; } = new();
}

/// <summary>
/// File integrity change classification detected by FileIntegrityMonitor.
/// </summary>
public enum FimChangeType
{
    Created = 1,
    Modified = 2,
    Deleted = 3,
    Renamed = 4
}

/// <summary>
/// Authentic file integrity monitoring change record with cryptographic SHA-256 digests.
/// </summary>
public sealed record FimChangeEvent
{
    public FimChangeType ChangeType { get; init; }
    public string FilePath { get; init; } = string.Empty;
    public string? OldFilePath { get; init; }
    public string? OldHash { get; init; }
    public string? NewHash { get; init; }
    public long? SizeBytes { get; init; }
    public DateTimeOffset DetectedAtUtc { get; init; } = DateTimeOffset.UtcNow;

    public AgentEventDto ToAgentEvent()
    {
        string eventName = ChangeType switch
        {
            FimChangeType.Created => "FIM.FILE_CREATED",
            FimChangeType.Modified => "FIM.FILE_MODIFIED",
            FimChangeType.Deleted => "FIM.FILE_DELETED",
            FimChangeType.Renamed => "FIM.FILE_RENAMED",
            _ => "FIM.FILE_CHANGE"
        };

        string severity = ChangeType == FimChangeType.Created ? "Information" : "Warning";
        string category = ChangeType == FimChangeType.Created ? "AuditTrail" : "SecurityThreat";

        string message = ChangeType switch
        {
            FimChangeType.Created =>
                $"FIM detected file creation at '{FilePath}' (size={SizeBytes ?? 0} bytes, sha256={NewHash ?? "n/a"}).",
            FimChangeType.Modified =>
                $"FIM detected content modification at '{FilePath}' (size={SizeBytes ?? 0} bytes, oldSha256={OldHash ?? "n/a"}, newSha256={NewHash ?? "n/a"}).",
            FimChangeType.Deleted =>
                $"FIM detected file deletion at '{FilePath}' (previousSha256={OldHash ?? "n/a"}).",
            FimChangeType.Renamed =>
                $"FIM detected file rename from '{OldFilePath ?? "unknown"}' to '{FilePath}' (sha256={NewHash ?? OldHash ?? "n/a"}).",
            _ => $"FIM detected change at '{FilePath}'."
        };

        return new AgentEventDto
        {
            EventName = eventName,
            Severity = severity,
            Message = message,
            SourcePath = FilePath,
            FileHashBefore = OldHash,
            FileHashAfter = NewHash,
            Category = category,
            TimestampUtc = DetectedAtUtc
        };
    }
}

/// <summary>
/// A single authentic line tailed from a monitored local log file.
/// </summary>
public sealed record TailedLogLine
{
    public string FilePath { get; init; } = string.Empty;
    public string Line { get; init; } = string.Empty;
    public long ByteOffset { get; init; }
    public DateTimeOffset CapturedAtUtc { get; init; } = DateTimeOffset.UtcNow;

    public AgentEventDto ToAgentEvent()
    {
        string severity = InferSeverity(Line);
        return new AgentEventDto
        {
            EventName = "AGENT.LOG_LINE",
            Severity = severity,
            Message = Line,
            SourcePath = FilePath,
            Category = severity is "Error" or "Critical" ? "SecurityThreat" : "AuditTrail",
            TimestampUtc = CapturedAtUtc
        };
    }

    private static string InferSeverity(string line)
    {
        if (line.Contains("CRITICAL", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("FATAL", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("ALERT", StringComparison.OrdinalIgnoreCase))
        {
            return "Critical";
        }

        if (line.Contains("ERROR", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("FAILED", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("DENIED", StringComparison.OrdinalIgnoreCase))
        {
            return "Error";
        }

        if (line.Contains("WARN", StringComparison.OrdinalIgnoreCase))
        {
            return "Warning";
        }

        return "Information";
    }
}

/// <summary>
/// Installed OS/application software package discovered on the endpoint host.
/// </summary>
public sealed record AgentPackageItem
{
    public string Ecosystem { get; init; } = "Linux";
    public string Name { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string? Architecture { get; init; }
    public string? Description { get; init; }
}

/// <summary>
/// Active local TCP or UDP listening socket observed via kernel/OS network stack.
/// </summary>
public sealed record AgentListeningPortItem
{
    public string Protocol { get; init; } = "TCP";
    public string LocalAddress { get; init; } = string.Empty;
    public int LocalPort { get; init; }
    public string State { get; init; } = "LISTEN";
}

/// <summary>
/// Running OS process snapshot ordered by memory working set.
/// </summary>
public sealed record AgentProcessItem
{
    public int Pid { get; init; }
    public string Name { get; init; } = string.Empty;
    public double WorkingSetMb { get; init; }

    /// <summary>Parent process id where the platform exposes it (Linux /proc); null otherwise.</summary>
    public int? ParentPid { get; init; }

    /// <summary>Parent process name, when the parent was alive in the same snapshot.</summary>
    public string? ParentName { get; init; }
}

/// <summary>
/// Host network interface adapter with authentic MAC and IPv4/IPv6 addresses.
/// </summary>
public sealed record AgentNetworkInterfaceItem
{
    public string Name { get; init; } = string.Empty;
    public string InterfaceType { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string? MacAddress { get; init; }
    public IReadOnlyList<string> IpAddresses { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Full OS IT Hygiene / System Inventory snapshot pushed to POST /api/agents/{agentId}/inventory.
/// </summary>
public sealed record AgentInventoryReportPayload
{
    public string OsDescription { get; init; } = string.Empty;
    public string Architecture { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public DateTimeOffset CollectedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<AgentPackageItem> Packages { get; init; } = Array.Empty<AgentPackageItem>();
    public IReadOnlyList<AgentListeningPortItem> ListeningPorts { get; init; } = Array.Empty<AgentListeningPortItem>();
    public IReadOnlyList<AgentProcessItem> Processes { get; init; } = Array.Empty<AgentProcessItem>();
    public IReadOnlyList<AgentNetworkInterfaceItem> NetworkInterfaces { get; init; } = Array.Empty<AgentNetworkInterfaceItem>();
    public IReadOnlyList<string> CollectionWarnings { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Single file entry in the endpoint's SHA-256 File Integrity Monitoring baseline.
/// </summary>
public sealed record AgentFimBaselineItem
{
    public string FilePath { get; init; } = string.Empty;
    public string Sha256Hex { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTime LastWriteTimeUtc { get; init; }
}

/// <summary>
/// Full SHA-256 FIM baseline inventory pushed to POST /api/agents/{agentId}/fim-snapshot.
/// </summary>
public sealed record AgentFimSnapshotPayload
{
    public DateTimeOffset CapturedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<string> MonitoredPaths { get; init; } = Array.Empty<string>();
    public int TotalIndexedFiles { get; init; }
    public IReadOnlyList<AgentFimBaselineItem> Files { get; init; } = Array.Empty<AgentFimBaselineItem>();
}

/// <summary>
/// Authentic live OS socket entry correlated with its owning process (when accessible).
/// Any field that cannot be read from authentic OS/kernel interfaces is null rather than fabricated.
/// </summary>
public sealed record AgentSocketConnectionItem
{
    public string Protocol { get; init; } = "TCP";
    public string LocalAddress { get; init; } = string.Empty;
    public int LocalPort { get; init; }
    public string? RemoteAddress { get; init; }
    public int? RemotePort { get; init; }
    public string State { get; init; } = string.Empty;
    public int? Pid { get; init; }
    public string? ProcessName { get; init; }
    public string? CommandLine { get; init; }
    public ulong? Inode { get; init; }

    public AgentEventDto ToAgentEvent(DateTimeOffset? capturedAtUtc = null)
    {
        string remote = RemoteAddress is not null && RemotePort.HasValue
            ? $"{RemoteAddress}:{RemotePort.Value}"
            : "none";
        string pidText = Pid.HasValue ? Pid.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : "unavailable";
        string procText = string.IsNullOrWhiteSpace(ProcessName) ? "unavailable" : ProcessName;
        string cmdText = string.IsNullOrWhiteSpace(CommandLine) ? "unavailable" : CommandLine;

        return new AgentEventDto
        {
            EventName = "AGENT.SOCKET_CONNECTION",
            Severity = "Information",
            Message = $"Socket {Protocol} {LocalAddress}:{LocalPort} -> {remote} state={State} pid={pidText} proc={procText} cmd={cmdText}",
            SourcePath = !string.IsNullOrWhiteSpace(CommandLine) ? CommandLine : ProcessName,
            Category = "AuditTrail",
            TimestampUtc = capturedAtUtc ?? DateTimeOffset.UtcNow
        };
    }
}

/// <summary>
/// Snapshot of live OS socket-to-process correlations collected from authentic host interfaces.
/// </summary>
public sealed record SocketCorrelationSnapshot
{
    public DateTimeOffset CollectedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public bool PlatformSupported { get; init; }
    public IReadOnlyList<AgentSocketConnectionItem> Connections { get; init; } = Array.Empty<AgentSocketConnectionItem>();
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Single read-only, allowlist-only OS security posture observation.
/// Never fabricated: inaccessible or unconfigured settings report Available = false and Value = null.
/// </summary>
public sealed record OsPostureObservation
{
    public string CheckKey { get; init; } = string.Empty;
    public string Platform { get; init; } = string.Empty;
    public string Source { get; init; } = string.Empty;
    public bool Available { get; init; }
    public string? Value { get; init; }
    public string? UnavailableReason { get; init; }

    public AgentEventDto ToAgentEvent(DateTimeOffset? capturedAtUtc = null)
    {
        string valuePart = Available
            ? $"value={Value ?? string.Empty}"
            : $"unavailable={UnavailableReason ?? "unavailable"}";

        return new AgentEventDto
        {
            EventName = "AGENT.OS_POSTURE",
            Severity = "Information",
            Message = $"Posture check key={CheckKey} platform={Platform} available={Available} {valuePart} source={Source}",
            SourcePath = Source,
            Category = "AuditTrail",
            TimestampUtc = capturedAtUtc ?? DateTimeOffset.UtcNow
        };
    }
}

/// <summary>
/// Snapshot of opt-in, allowlist-only OS security posture observations collected locally.
/// </summary>
public sealed record OsPostureSnapshot
{
    public DateTimeOffset CollectedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public string Platform { get; init; } = string.Empty;
    public bool PlatformSupported { get; init; }
    public IReadOnlyList<OsPostureObservation> Observations { get; init; } = Array.Empty<OsPostureObservation>();
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Source-generated System.Text.Json serialization context ensuring full Native AOT compatibility.
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(AgentOptions))]
[JsonSerializable(typeof(AgentHeartbeatPayload))]
[JsonSerializable(typeof(AgentHeartbeatResponse))]
[JsonSerializable(typeof(AgentEventDto))]
[JsonSerializable(typeof(AgentEventBatchPayload))]
[JsonSerializable(typeof(AgentEventIngestResponse))]
[JsonSerializable(typeof(AgentPackageItem))]
[JsonSerializable(typeof(AgentListeningPortItem))]
[JsonSerializable(typeof(AgentProcessItem))]
[JsonSerializable(typeof(AgentNetworkInterfaceItem))]
[JsonSerializable(typeof(AgentInventoryReportPayload))]
[JsonSerializable(typeof(AgentFimBaselineItem))]
[JsonSerializable(typeof(AgentFimSnapshotPayload))]
[JsonSerializable(typeof(AgentSocketConnectionItem))]
[JsonSerializable(typeof(IReadOnlyList<AgentSocketConnectionItem>))]
[JsonSerializable(typeof(SocketCorrelationSnapshot))]
[JsonSerializable(typeof(OsPostureObservation))]
[JsonSerializable(typeof(IReadOnlyList<OsPostureObservation>))]
[JsonSerializable(typeof(OsPostureSnapshot))]
public sealed partial class AgentJsonContext : JsonSerializerContext
{
}
