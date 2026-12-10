// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Configuration options for continuous background SIEM self-monitoring and silent-asset detection,
/// bound from <c>Siem:SelfMonitoring</c>.
/// </summary>
public sealed class SelfMonitoringOptions
{
    public const string SectionName = "Siem:SelfMonitoring";

    public const int MinCheckIntervalSeconds = 5;
    public const int MaxCheckIntervalSeconds = 86_400;
    public const int MinCooldownSeconds = 0;
    public const int MaxCooldownSeconds = 86_400;
    public const double MinDiskCriticalThresholdPercent = 10.0;
    public const double MaxDiskCriticalThresholdPercent = 99.9;
    public const double MinQueueSaturationThresholdPercent = 10.0;
    public const double MaxQueueSaturationThresholdPercent = 100.0;
    public const int MinSilenceThresholdMinutes = 1;
    public const int MaxSilenceThresholdMinutes = 43_200;
    public const int MaxObservedSourceLookbackDays = 90;
    public const int MaxTrackedSourcesPerTenantCap = 10_000;

    /// <summary>Enables the continuous background self-monitoring hosted service. Default: true.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Polling interval between background self-monitoring checks, in seconds (5..86400, default 60).</summary>
    public int CheckIntervalSeconds { get; set; } = 60;

    /// <summary>
    /// Minimum cooldown duration (seconds) after a condition auto-resolves before the same condition
    /// can raise a new incident and alert (0..86400, default 300).
    /// </summary>
    public int CooldownSeconds { get; set; } = 300;

    /// <summary>Disk usage percentage at or above which WORM or ClickHouse storage triggers a critical alert (default 85%).</summary>
    public double DiskCriticalThresholdPercent { get; set; } = 85.0;

    /// <summary>Ingestion queue / ring-buffer occupancy percentage at or above which saturation alerts fire (default 80%).</summary>
    public double QueueSaturationThresholdPercent { get; set; } = 80.0;

    /// <summary>Minimum new kernel UDP receive/buffer errors within an evaluation interval to fire an alert (default 1).</summary>
    public int UdpDropDeltaThreshold { get; set; } = 1;

    /// <summary>Minimum new dropped events in an ingestion queue/ring buffer within an evaluation interval to fire an alert (default 1).</summary>
    public int QueueDropDeltaThreshold { get; set; } = 1;

    /// <summary>Minutes without a heartbeat before a previously active enrolled agent is flagged as silent (default 15).</summary>
    public int SilentAgentThresholdMinutes { get; set; } = 15;

    /// <summary>Minutes without ingested events before an expected or recently active log source is flagged as silent (default 60).</summary>
    public int SilentSourceThresholdMinutes { get; set; } = 60;

    /// <summary>
    /// Lookback window (days) for automatically monitoring recently active log sources (0 disables auto-discovered
    /// observed sources; default 7 days).
    /// </summary>
    public int ObservedSourceLookbackDays { get; set; } = 7;

    /// <summary>Upper bound on distinct observed log sources tracked in memory per tenant (DoS protection, default 500).</summary>
    public int MaxObservedSourcesPerTenant { get; set; } = 500;

    /// <summary>Explicitly configured log sources expected to send telemetry continuously, scoped by tenant.</summary>
    public List<ExpectedLogSourceOption> ExpectedLogSources { get; set; } = new();

    public TimeSpan EffectiveCheckInterval =>
        TimeSpan.FromSeconds(Math.Clamp(CheckIntervalSeconds, MinCheckIntervalSeconds, MaxCheckIntervalSeconds));

    public TimeSpan EffectiveCooldown =>
        TimeSpan.FromSeconds(Math.Clamp(CooldownSeconds, MinCooldownSeconds, MaxCooldownSeconds));

    public double EffectiveDiskCriticalThresholdPercent =>
        double.IsFinite(DiskCriticalThresholdPercent)
            ? Math.Clamp(DiskCriticalThresholdPercent, MinDiskCriticalThresholdPercent, MaxDiskCriticalThresholdPercent)
            : 85.0;

    public double EffectiveQueueSaturationThresholdPercent =>
        double.IsFinite(QueueSaturationThresholdPercent)
            ? Math.Clamp(QueueSaturationThresholdPercent, MinQueueSaturationThresholdPercent, MaxQueueSaturationThresholdPercent)
            : 80.0;

    public int EffectiveUdpDropDeltaThreshold => Math.Max(1, UdpDropDeltaThreshold);

    public int EffectiveQueueDropDeltaThreshold => Math.Max(1, QueueDropDeltaThreshold);

    public int EffectiveSilentAgentThresholdMinutes =>
        Math.Clamp(SilentAgentThresholdMinutes, MinSilenceThresholdMinutes, MaxSilenceThresholdMinutes);

    public int EffectiveSilentSourceThresholdMinutes =>
        Math.Clamp(SilentSourceThresholdMinutes, MinSilenceThresholdMinutes, MaxSilenceThresholdMinutes);

    public int EffectiveObservedSourceLookbackDays =>
        Math.Clamp(ObservedSourceLookbackDays, 0, MaxObservedSourceLookbackDays);

    public int EffectiveMaxObservedSourcesPerTenant =>
        Math.Clamp(MaxObservedSourcesPerTenant, 1, MaxTrackedSourcesPerTenantCap);
}

/// <summary>
/// A configured log source (hostname, application identifier, or sender IP) expected to emit telemetry continuously.
/// </summary>
public sealed class ExpectedLogSourceOption
{
    /// <summary>Log source identifier (hostname, application name, or sender IP).</summary>
    public string SourceId { get; set; } = string.Empty;

    /// <summary>Owning tenant ID (defaults to <see cref="TenantIds.Default"/>).</summary>
    public string TenantId { get; set; } = TenantIds.Default;

    /// <summary>Optional per-source silence threshold override in minutes.</summary>
    public int? SilenceThresholdMinutes { get; set; }
}
