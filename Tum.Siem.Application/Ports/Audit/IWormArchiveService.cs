// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Audit;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Ports.Audit;

/// <summary>
/// Application port for WORM cold archiving, isolated DR restore-and-verify drills,
/// and retention-guarded segment pruning (tenant-scoped, WORM-audited, fail-closed).
/// </summary>
public interface IWormArchiveService
{
    Task<WormArchiveStatusResult> GetStatusAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<WormArchiveSummaryDto>> ListArchivesAsync(CancellationToken cancellationToken = default);

    Task<WormArchiveRunResult> ArchiveNowAsync(
        TriggerWormArchiveRequest? request,
        string actor,
        CancellationToken cancellationToken = default);

    Task<WormDrDrillReport> RunDrDrillAsync(
        RunWormDrDrillRequest request,
        string actor,
        CancellationToken cancellationToken = default);

    Task<WormRetentionPurgeResult> PurgeExpiredSegmentsAsync(
        RunWormRetentionPurgeRequest? request,
        string actor,
        CancellationToken cancellationToken = default);
}
