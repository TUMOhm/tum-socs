// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Endpoint;

namespace Tum.Siem.Application.Ports.Endpoint;

/// <summary>CISA KEV catalog sync and the fleet "KEV urgent queue" (actively exploited findings with due dates).</summary>
public interface IKevPrioritizerService
{
    /// <summary>Downloads the catalog from the configured feed URL (SSRF-protected) and stores it.</summary>
    Task<KevSyncResult> SyncAsync(CancellationToken cancellationToken = default);

    /// <summary>Stores a catalog supplied as KEV JSON (air-gapped deployments).</summary>
    KevSyncResult Import(string kevJson);

    KevUrgentQueueResponse GetUrgentQueue();
}
