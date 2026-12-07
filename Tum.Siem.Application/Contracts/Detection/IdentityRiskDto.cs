// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>Risk accumulated by one identity over the rolling window.</summary>
public sealed record IdentityRiskDto
{
    public string Identity { get; init; } = string.Empty;

    /// <summary>"human" or "non-human" (service accounts, OAuth apps, workload identities).</summary>
    public string Kind { get; init; } = "human";

    public double RiskScore { get; init; }
    public int Contributions { get; init; }
    public IReadOnlyList<string> TopRules { get; init; } = Array.Empty<string>();
    public DateTimeOffset LastSeenUtc { get; init; }
    public bool AboveThreshold { get; init; }
}

