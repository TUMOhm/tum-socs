// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Domain.Entities.Endpoint;

public sealed record InventoryPackageDto
{
    public string Ecosystem { get; set; } = "Linux";
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string? Architecture { get; init; }
    public string? Description { get; init; }
}

public sealed record InventoryPortDto
{
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = string.Empty;
    public int LocalPort { get; init; }
    public string State { get; set; } = "LISTEN";
}

public sealed record InventoryProcessDto
{
    public int Pid { get; init; }
    public string Name { get; set; } = string.Empty;
    public double WorkingSetMb { get; init; }
    public int? ParentPid { get; init; }
    public string? ParentName { get; init; }
}

public sealed record InventoryNetworkInterfaceDto
{
    public string Name { get; set; } = string.Empty;
    public string InterfaceType { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string? MacAddress { get; init; }
    public IReadOnlyList<string> IpAddresses { get; set; } = Array.Empty<string>();
}

public sealed record AgentInventoryReportRequest
{
    public string OsDescription { get; set; } = string.Empty;
    public string Architecture { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public DateTimeOffset CollectedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<InventoryPackageDto> Packages { get; set; } = Array.Empty<InventoryPackageDto>();
    public IReadOnlyList<InventoryPortDto> ListeningPorts { get; set; } = Array.Empty<InventoryPortDto>();
    public IReadOnlyList<InventoryProcessDto> Processes { get; set; } = Array.Empty<InventoryProcessDto>();
    public IReadOnlyList<InventoryNetworkInterfaceDto> NetworkInterfaces { get; set; } = Array.Empty<InventoryNetworkInterfaceDto>();
    public IReadOnlyList<string> CollectionWarnings { get; set; } = Array.Empty<string>();
}

public sealed record AgentInventorySnapshotDto
{
    public string AgentId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string OsDescription { get; set; } = string.Empty;
    public string Architecture { get; set; } = string.Empty;
    public DateTimeOffset CollectedAtUtc { get; init; }
    public DateTimeOffset ReceivedAtUtc { get; init; }
    public IReadOnlyList<InventoryPackageDto> Packages { get; set; } = Array.Empty<InventoryPackageDto>();
    public IReadOnlyList<InventoryPortDto> ListeningPorts { get; set; } = Array.Empty<InventoryPortDto>();
    public IReadOnlyList<InventoryProcessDto> Processes { get; set; } = Array.Empty<InventoryProcessDto>();
    public IReadOnlyList<InventoryNetworkInterfaceDto> NetworkInterfaces { get; set; } = Array.Empty<InventoryNetworkInterfaceDto>();
    public IReadOnlyList<string> CollectionWarnings { get; set; } = Array.Empty<string>();

    /// <summary>Local AI runtimes (LLM daemons, agent builders, MCP servers) found in this report.</summary>
    public IReadOnlyList<AiShadowItFindingDto> AiRuntimeFindings { get; set; } = Array.Empty<AiShadowItFindingDto>();
}

/// <summary>An AI runtime found on an endpoint: discovered (process seen) or exposed (its port bound beyond loopback).</summary>
public sealed record AiShadowItFindingDto
{
    public string AgentId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string Runtime { get; set; } = string.Empty;
    public string Severity { get; set; } = "Low";
    public bool Exposed { get; init; }
    public string? ListenAddress { get; init; }
    public string Evidence { get; set; } = string.Empty;
}

public sealed record AgentFimBaselineFileDto
{
    public string FilePath { get; set; } = string.Empty;
    public string Sha256Hex { get; set; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTime LastWriteTimeUtc { get; init; }
}

public sealed record AgentFimSnapshotRequest
{
    public DateTimeOffset CapturedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<string> MonitoredPaths { get; set; } = Array.Empty<string>();
    public int TotalIndexedFiles { get; init; }
    public IReadOnlyList<AgentFimBaselineFileDto> Files { get; set; } = Array.Empty<AgentFimBaselineFileDto>();
}

public sealed record AgentFimSnapshotDto
{
    public string AgentId { get; set; } = string.Empty;
    public DateTimeOffset CapturedAtUtc { get; init; }
    public DateTimeOffset ReceivedAtUtc { get; init; }
    public IReadOnlyList<string> MonitoredPaths { get; set; } = Array.Empty<string>();
    public int TotalIndexedFiles { get; init; }
    public IReadOnlyList<AgentFimBaselineFileDto> Files { get; set; } = Array.Empty<AgentFimBaselineFileDto>();
}

public sealed record FimAlertRecordDto
{
    public string EventId { get; set; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string AgentName { get; set; } = string.Empty;
    public string EventName { get; set; } = string.Empty;
    public string ChangeType { get; set; } = string.Empty;
    public string Severity { get; set; } = "Information";
    public string FilePath { get; set; } = string.Empty;
    public string? OldHash { get; init; }
    public string? NewHash { get; init; }
    public string Summary { get; set; } = string.Empty;
    public string Source { get; set; } = "AgentFIM";
}

public sealed record FimInventoryFileRowDto
{
    public string AgentId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string Sha256Hex { get; set; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTime LastWriteTimeUtc { get; init; }
}

public sealed record FimModuleSummaryResponse
{
    public int TotalAgentsReporting { get; init; }
    public int TotalMonitoredFiles { get; init; }
    public int TotalFimEvents { get; init; }
    public int CreatedEventsCount { get; init; }
    public int ModifiedEventsCount { get; init; }
    public int DeletedEventsCount { get; init; }
    public int RenamedEventsCount { get; init; }
    public int PassiveEbpfAlertsCount { get; init; }
    public IReadOnlyList<string> MonitoredPaths { get; set; } = Array.Empty<string>();
    public IReadOnlyList<FimAlertRecordDto> RecentEvents { get; set; } = Array.Empty<FimAlertRecordDto>();
    public IReadOnlyList<FimInventoryFileRowDto> AgentFiles { get; set; } = Array.Empty<FimInventoryFileRowDto>();
}

public sealed record AgentGroupDto
{
    public string GroupId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public IReadOnlyList<string> FimMonitoredPaths { get; set; } = Array.Empty<string>();
    public bool CollectInventory { get; set; } = true;
    public int HeartbeatIntervalSeconds { get; set; } = 30;
    public bool IsSystemDefault { get; init; }
    public int AssignedAgentCount { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record UpsertAgentGroupRequest
{
    public string Name { get; set; } = string.Empty;
    public string? Description { get; init; }
    public IReadOnlyList<string>? FimMonitoredPaths { get; init; }
    public bool CollectInventory { get; set; } = true;
    public int HeartbeatIntervalSeconds { get; set; } = 30;
}

public sealed record AgentVulnerabilityFindingDto
{
    public string AgentId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string VulnerabilityId { get; set; } = string.Empty;
    public string PackageName { get; set; } = string.Empty;
    public string InstalledVersion { get; set; } = string.Empty;
    public string Ecosystem { get; set; } = string.Empty;
    public string Severity { get; set; } = "UNKNOWN";
    public string? FixedVersion { get; init; }
    public string Summary { get; set; } = string.Empty;
    public string? ReferenceUrl { get; init; }

    /// <summary>
    /// Other ids of the same vulnerability (e.g. the CVE behind an OSV/GHSA id), for KEV matching. Null for a scan
    /// stored before aliases were captured: such a finding is flagged for rescan rather than silently unmatched.
    /// </summary>
    public IReadOnlyList<string>? Aliases { get; init; }
}

public sealed record AgentVulnerabilityScanResult
{
    public string AgentId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public DateTimeOffset ScannedAtUtc { get; init; }
    public int PackagesEvaluated { get; init; }
    public int FindingsCount { get; init; }
    public int CriticalCount { get; init; }
    public int HighCount { get; init; }
    public int MediumCount { get; init; }
    public int LowCount { get; init; }
    public IReadOnlyList<string> SkippedEcosystemWarnings { get; set; } = Array.Empty<string>();
    public IReadOnlyList<AgentVulnerabilityFindingDto> Findings { get; set; } = Array.Empty<AgentVulnerabilityFindingDto>();
}

public sealed record FleetVulnerabilitySummaryResponse
{
    public int TotalAgentsScanned { get; init; }
    public int TotalPackagesEvaluated { get; init; }
    public int VulnerableAgentsCount { get; init; }
    public int TotalFindings { get; init; }
    public int CriticalCount { get; init; }
    public int HighCount { get; init; }
    public int MediumCount { get; init; }
    public int LowCount { get; init; }
    public IReadOnlyList<AgentVulnerabilityScanResult> AgentSummaries { get; set; } = Array.Empty<AgentVulnerabilityScanResult>();
    public IReadOnlyList<AgentVulnerabilityFindingDto> Findings { get; set; } = Array.Empty<AgentVulnerabilityFindingDto>();
}

public sealed record AgentRecentLogRowDto
{
    public string LogId { get; set; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string EventName { get; set; } = string.Empty;
    public string Severity { get; set; } = "Information";
    public string PayloadSanitized { get; set; } = string.Empty;
}

public sealed record AgentExploreDetailResponse
{
    public AgentSummaryDto Agent { get; set; } = new();
    public AgentInventorySnapshotDto? Inventory { get; init; }
    public AgentFimSnapshotDto? FimSnapshot { get; init; }
    public AgentVulnerabilityScanResult? LatestVulnerabilityScan { get; init; }
    public IReadOnlyList<FimAlertRecordDto> RecentFimEvents { get; set; } = Array.Empty<FimAlertRecordDto>();
    public IReadOnlyList<AgentRecentLogRowDto> RecentLogs { get; set; } = Array.Empty<AgentRecentLogRowDto>();
}

public sealed record DeployWizardStepDto
{
    public int StepNumber { get; init; }
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string CommandSnippet { get; set; } = string.Empty;
}

public sealed record DeployAgentWizardResponse
{
    public string TargetOs { get; set; } = "linux";
    public string ServerUrl { get; set; } = string.Empty;
    public string AgentGroup { get; set; } = "default";
    public string AgentBinaryName { get; set; } = "Tum.Siem.Agent";
    public string? AgentVersion { get; init; }
    public string? BinaryUrl { get; init; }
    public string? BinarySha256 { get; init; }
    public IReadOnlyList<DeployWizardStepDto> Steps { get; set; } = Array.Empty<DeployWizardStepDto>();
}
