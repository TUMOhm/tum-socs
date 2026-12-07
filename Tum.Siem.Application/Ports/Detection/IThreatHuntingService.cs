// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Provides Wazuh-parity Wave B intelligence surfaces computed exclusively from authentic WORM ledger telemetry,
/// loaded Sigma rules, passive sensor alerts, and agent OS process/port inventories.
/// </summary>
public interface IThreatHuntingService
{
    Task<ThreatHuntingSummaryResponse> GetThreatHuntingSummaryAsync(
        string? query = null,
        string? severity = null,
        string? technique = null,
        string? agent = null,
        int limit = 100,
        CancellationToken cancellationToken = default);

    /// <param name="hours">Count hits only in this many hours (within the newest ledger entries); null = all of them.</param>
    Task<MitreMatrixResponse> GetMitreMatrixAsync(int? hours = null, CancellationToken cancellationToken = default);

    /// <summary>The recent events that matched a rule mapped to the technique, newest first.</summary>
    Task<IReadOnlyList<MitreTechniqueHitDto>> GetMitreTechniqueHitsAsync(string techniqueId, int? hours = null, int limit = 50, CancellationToken cancellationToken = default);

    Task<MalwareDetectionSummaryResponse> GetMalwareSummaryAsync(
        int limit = 100,
        CancellationToken cancellationToken = default);
}
