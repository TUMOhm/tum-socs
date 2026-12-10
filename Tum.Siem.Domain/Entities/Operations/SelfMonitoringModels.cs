// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>
/// Canonical constants for SIEM self-monitoring alerts, conditions, and silent-asset tracking.
/// </summary>
public static class SelfMonitoringTaxonomy
{
    /// <summary>Distinct alert and incident category for SIEM self-monitoring findings.</summary>
    public const string Category = "SELF_MONITORING";

    public const string StatusHealthy = "healthy";
    public const string StatusFiring = "firing";
    public const string StatusUnsupported = "unsupported";
    public const string StatusError = "error";

    public const string OverallHealthy = "Healthy";
    public const string OverallWarning = "Warning";
    public const string OverallCritical = "Critical";

    public const string KindUdpKernelDrops = "udp_kernel_drops";
    public const string KindIngestionQueueSaturation = "ingestion_queue_saturation";
    public const string KindWormDiskUsage = "worm_disk_usage";
    public const string KindClickHouseDiskUsage = "clickhouse_disk_usage";
    public const string KindSilentAgent = "silent_agent";
    public const string KindSilentLogSource = "silent_log_source";

    public const string AssetTypeAgent = "agent";
    public const string AssetTypeLogSource = "log_source";
}

/// <summary>
/// Current state of a monitored SIEM health condition or silent-asset check.
/// </summary>
public sealed record SelfMonitoringConditionDto
{
    public string ConditionKey { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
    public string Category { get; init; } = SelfMonitoringTaxonomy.Category;
    public string TenantId { get; init; } = TenantIds.Default;
    public string Status { get; init; } = SelfMonitoringTaxonomy.StatusHealthy;
    public string Severity { get; init; } = "Info";
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public double? ObservedValue { get; init; }
    public double? ThresholdValue { get; init; }
    public string? Unit { get; init; }
    public string? IncidentId { get; init; }
    public DateTimeOffset? FirstTriggeredAtUtc { get; init; }
    public DateTimeOffset? LastEvaluatedAtUtc { get; init; }
    public DateTimeOffset? LastResolvedAtUtc { get; init; }
    public bool IsPlatformScope { get; init; }
}

/// <summary>
/// An enrolled endpoint agent or expected/observed log source whose telemetry has gone silent beyond threshold.
/// </summary>
public sealed record SilentAssetDto
{
    public string AssetId { get; init; } = string.Empty;
    public string AssetType { get; init; } = SelfMonitoringTaxonomy.AssetTypeAgent;
    public string DisplayName { get; init; } = string.Empty;
    public string TenantId { get; init; } = TenantIds.Default;
    public DateTimeOffset? LastSeenUtc { get; init; }
    public double? SilentMinutes { get; init; }
    public int ThresholdMinutes { get; init; }
    public bool IsExpectedConfigured { get; init; }
    public string? IncidentId { get; init; }
    public string? IpAddress { get; init; }
}

/// <summary>
/// Active self-monitoring thresholds reflected in the API snapshot.
/// </summary>
public sealed record SelfMonitoringThresholdsDto
{
    public int CheckIntervalSeconds { get; init; }
    public int CooldownSeconds { get; init; }
    public double DiskCriticalThresholdPercent { get; init; }
    public double QueueSaturationThresholdPercent { get; init; }
    public int UdpDropDeltaThreshold { get; init; }
    public int QueueDropDeltaThreshold { get; init; }
    public int SilentAgentThresholdMinutes { get; init; }
    public int SilentSourceThresholdMinutes { get; init; }
    public int ObservedSourceLookbackDays { get; init; }
}

/// <summary>
/// Point-in-time snapshot of SIEM self-monitoring conditions and silent assets scoped to the caller's tenant.
/// </summary>
public sealed record SelfMonitoringSnapshotDto
{
    public string OverallStatus { get; init; } = SelfMonitoringTaxonomy.OverallHealthy;
    public string TenantId { get; init; } = TenantIds.Default;
    public DateTimeOffset? LastEvaluatedAtUtc { get; init; }
    public int ActiveConditionCount { get; init; }
    public int SilentAgentCount { get; init; }
    public int SilentLogSourceCount { get; init; }
    public IReadOnlyList<SelfMonitoringConditionDto> Conditions { get; init; } = Array.Empty<SelfMonitoringConditionDto>();
    public IReadOnlyList<SilentAssetDto> SilentAssets { get; init; } = Array.Empty<SilentAssetDto>();
    public SelfMonitoringThresholdsDto Thresholds { get; init; } = new();
}
