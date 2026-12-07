// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>Cross-border data residency: pre-flight destination checks and the anonymized regional rollup.</summary>
public interface IResidencyGuardService
{
    ResidencyCheckResponse Check();

    /// <exception cref="InvalidOperationException">No region salt is configured (the rollup would not be anonymized).</exception>
    Task<ResidencyRollupResponse> BuildRollupAsync(int days, CancellationToken cancellationToken = default);

    /// <summary>Federated pushdown: aggregates for the events matching <paramref name="query"/>, computed in-region;
    /// buckets under <see cref="ResidencyPushdownResponse.MinBucket"/> are withheld.</summary>
    /// <exception cref="ArgumentException">The query does not parse.</exception>
    Task<ResidencyPushdownResponse> PushdownAsync(string? query, int days, CancellationToken cancellationToken = default);

    /// <summary>Break-glass raw access: writes who, why and what to the WORM ledger, then returns the matching events.</summary>
    /// <exception cref="ArgumentException">No justification of at least 20 characters, or the query does not parse.</exception>
    Task<ResidencyBreakGlassResponse> BreakGlassAsync(ResidencyBreakGlassRequest request, string actor, CancellationToken cancellationToken = default);
}
