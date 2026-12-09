// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Contracts.Persistence;

namespace Tum.Siem.Application.Ports.Persistence;

/// <summary>
/// Port for applying runtime retention changes to ClickHouse (<c>ALTER TABLE ... MODIFY TTL</c>).
/// </summary>
public interface IClickHouseRetentionSyncPort
{
    bool HasPendingSync { get; }

    int? LastSyncedRetentionDays { get; }

    Task<ClickHouseRetentionSyncResult> ApplyRetentionDaysAsync(int retentionDays, CancellationToken cancellationToken = default);
}
