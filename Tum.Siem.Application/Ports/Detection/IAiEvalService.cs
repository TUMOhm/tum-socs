// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>Evaluates the configured BYOM AI analyzer on a labeled set and gates drift against a promoted baseline.</summary>
public interface IAiEvalService
{
    Task<AiEvalReportDto> RunAsync(string? actor, CancellationToken cancellationToken = default);

    AiEvalReportDto? LastReport { get; }

    /// <summary>Makes the last report the baseline for its provider+model.</summary>
    /// <exception cref="InvalidOperationException">No run yet, or the last run failed its own schema checks.</exception>
    AiEvalReportDto PromoteLastAsBaseline(string actor);
}
