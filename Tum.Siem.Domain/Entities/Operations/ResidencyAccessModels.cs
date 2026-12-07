// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>
/// Answer to a federated pushdown query: aggregates computed in-region, never rows. A bucket holding fewer than
/// <see cref="MinBucket"/> events is withheld (listed in <see cref="Suppressed"/>) so small groups cannot single out a person.
/// </summary>
public sealed class ResidencyPushdownResponse
{
    public const int MinBucket = 5;

    public string Region { get; init; } = string.Empty;
    public string Query { get; init; } = string.Empty;
    public int Days { get; init; }

    /// <summary>Matching events, or null when there are fewer than <see cref="MinBucket"/>.</summary>
    public int? Total { get; init; }

    public Dictionary<string, int> BySeverity { get; init; } = new();
    public Dictionary<string, int> ByCategory { get; init; } = new();
    public Dictionary<string, int> ByDay { get; init; } = new();

    /// <summary>Buckets withheld for being too small, as "dimension:value".</summary>
    public List<string> Suppressed { get; init; } = new();

    /// <summary>False when the ledger holds more than the in-memory window, so counts cover only the latest events.</summary>
    public bool Complete { get; init; }
}

/// <summary>Break-glass access to raw in-region events: audited in the WORM ledger before any event is returned.</summary>
public sealed class ResidencyBreakGlassRequest
{
    public string? Query { get; init; }
    public int Days { get; init; } = 1;
    public string? Justification { get; init; }
}

public sealed class ResidencyBreakGlassResponse
{
    /// <summary>The WORM entry that records this access (who, why, what).</summary>
    public string AuditLogId { get; init; } = string.Empty;
    public int Returned { get; init; }
    public bool Truncated { get; init; }
    public List<Tum.Trust.Security.Core.Models.Logging.TumLogEntry> Events { get; init; } = new();
}
