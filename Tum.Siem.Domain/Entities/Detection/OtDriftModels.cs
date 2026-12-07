// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Detection;

/// <summary>An OT hygiene or drift alert.</summary>
public sealed record OtDriftAlert(string Kind, string Severity, string DeviceId, string? MetricName, string Summary, DateTimeOffset AtUtc, string LogId);

/// <summary>A learned baseline, as stored and shown (TenantId reserved for multi-tenant installs).</summary>
public sealed class OtBaseline
{
    public string? TenantId { get; set; }
    public string DeviceId { get; set; } = string.Empty;
    public string MetricName { get; set; } = string.Empty;

    /// <summary>"on-shift" or "off-shift".</summary>
    public string Shift { get; set; } = string.Empty;

    public double Mean { get; set; }
    public double Variance { get; set; }
    public long Samples { get; set; }

    /// <summary>Consecutive samples beyond the z threshold (an alert needs three).</summary>
    public int Streak { get; set; }

    /// <summary>Samples needed before a baseline may alert.</summary>
    public const int MinSamples = 30;

    /// <summary>"learning" until <see cref="MinSamples"/>, then "active".</summary>
    public string State => Samples < MinSamples ? "learning" : "active";
}
