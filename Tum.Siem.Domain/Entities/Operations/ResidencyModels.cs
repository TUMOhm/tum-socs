// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Operations;

/// <summary>One configured outbound destination and where it sits relative to this node's home region.</summary>
public sealed record ResidencyDestinationDto
{
    /// <summary>What sends there (ai-provider, alert-channel:{name}).</summary>
    public string Source { get; init; } = string.Empty;
    public string Host { get; init; } = string.Empty;

    /// <summary>The region the operator declared for this host, "local" for loopback/private, or null when unclassified.</summary>
    public string? Region { get; init; }

    /// <summary>ok, cross-region or unclassified.</summary>
    public string Status { get; init; } = "ok";
    public string Guidance { get; init; } = string.Empty;
}

/// <summary>Pre-flight cross-border check of this node's outbound destinations.</summary>
public sealed record ResidencyCheckResponse
{
    public string HomeRegion { get; init; } = string.Empty;
    public bool AnonymizedRollupOnly { get; init; }
    public IReadOnlyList<ResidencyDestinationDto> Destinations { get; init; } = Array.Empty<ResidencyDestinationDto>();
    public int Warnings { get; init; }

    /// <summary>Organizational obligations this check cannot enforce technically (shown honestly next to the result).</summary>
    public IReadOnlyList<string> OrganizationalObligations { get; init; } = Array.Empty<string>();
}

/// <summary>One day of the anonymized cross-border rollup: schema-allowlisted aggregates only, no raw events.</summary>
public sealed record ResidencyRollupDayDto
{
    public DateOnly Date { get; init; }
    public int Events { get; init; }
    public IReadOnlyDictionary<string, int> BySeverity { get; init; } = new Dictionary<string, int>();
    public IReadOnlyDictionary<string, int> ByCategory { get; init; } = new Dictionary<string, int>();
    public int SecurityThreats { get; init; }
    public int PiiRedactions { get; init; }

    /// <summary>Distinct actors (users and source addresses), counted through a keyed hash with the region-held salt.</summary>
    public int UniqueActors { get; init; }
}

public sealed record ResidencyRollupResponse
{
    public string Region { get; init; } = string.Empty;
    public DateTimeOffset GeneratedAtUtc { get; init; }

    /// <summary>Ledger entries the rollup was computed from (the storage's newest-entries window).</summary>
    public int EntriesSampled { get; init; }
    public DateTimeOffset? OldestSampledUtc { get; init; }

    /// <summary>True when the read held the whole ledger; otherwise the daily counts are partial (lower bounds).</summary>
    public bool Complete { get; init; }
    public bool LedgerChainIntact { get; init; }
    public IReadOnlyList<ResidencyRollupDayDto> Days { get; init; } = Array.Empty<ResidencyRollupDayDto>();

    /// <summary>The fields this rollup may contain; anything else never leaves the region.</summary>
    public IReadOnlyList<string> SchemaAllowlist { get; init; } = Array.Empty<string>();
}
