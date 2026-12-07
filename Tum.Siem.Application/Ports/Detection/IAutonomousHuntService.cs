// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Runs the built-in hunt hypotheses over the log query store (all history the store holds, not a recent window) and
/// keeps an audit record of every run. Containment it suggests only ever becomes a pending proposal in the human
/// approval gate.
/// </summary>
public interface IAutonomousHuntService
{
    /// <exception cref="ArgumentException">Unknown template, or an empty/too long window.</exception>
    Task<HuntRunRecord> RunAsync(string template, DateTimeOffset fromUtc, DateTimeOffset toUtc, string trigger, string? requestedBy, CancellationToken cancellationToken = default);

    /// <summary>Most recent runs first.</summary>
    IReadOnlyList<HuntRunRecord> ListRuns(int limit = 50);
}
