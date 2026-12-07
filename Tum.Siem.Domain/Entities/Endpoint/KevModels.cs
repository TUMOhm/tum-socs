// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Endpoint;

/// <summary>One entry of the CISA Known Exploited Vulnerabilities catalog (the fields this server uses).</summary>
public sealed record KevEntry
{
    public string CveId { get; set; } = string.Empty;
    public string VendorProject { get; set; } = string.Empty;
    public string Product { get; set; } = string.Empty;
    public string VulnerabilityName { get; set; } = string.Empty;
    public DateOnly DateAdded { get; init; }

    /// <summary>Federal remediation deadline published with the entry (the BOD due date).</summary>
    public DateOnly DueDate { get; init; }

    public string RequiredAction { get; set; } = string.Empty;
    public bool KnownRansomwareUse { get; init; }
}

/// <summary>Result of a catalog sync or import.</summary>
public sealed record KevSyncResult
{
    public bool Succeeded { get; init; }
    public string CatalogVersion { get; set; } = string.Empty;
    public int EntryCount { get; init; }
    public DateTimeOffset? SyncedAtUtc { get; init; }
    public string? Error { get; init; }
}

/// <summary>A fleet finding that is actively exploited per KEV, with its remediation deadline.</summary>
public sealed record KevUrgentItem
{
    public string AgentId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string CveId { get; set; } = string.Empty;
    public string PackageName { get; set; } = string.Empty;
    public string InstalledVersion { get; set; } = string.Empty;
    public string? FixedVersion { get; init; }
    public string VulnerabilityName { get; set; } = string.Empty;
    public DateOnly DateAdded { get; init; }
    public DateOnly DueDate { get; init; }

    /// <summary>Days until the due date (negative once overdue).</summary>
    public int DaysRemaining { get; init; }

    public bool Overdue { get; init; }
    public bool KnownRansomwareUse { get; init; }
    public string RequiredAction { get; set; } = string.Empty;
}

/// <summary>The KEV urgent queue: overdue first, then by due date.</summary>
public sealed record KevUrgentQueueResponse
{
    public string CatalogVersion { get; set; } = string.Empty;
    public int CatalogEntryCount { get; init; }
    public DateTimeOffset? CatalogSyncedAtUtc { get; init; }
    public int AffectedHostCount { get; init; }
    public int OverdueCount { get; init; }
    public IReadOnlyList<KevUrgentItem> Items { get; set; } = Array.Empty<KevUrgentItem>();

    /// <summary>
    /// Hosts with a non-CVE finding from a scan stored before aliases were captured: their CVE can't be matched
    /// against KEV until the agent is rescanned.
    /// </summary>
    public IReadOnlyList<string> RescanRecommendedHosts { get; set; } = Array.Empty<string>();
}
