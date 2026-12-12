// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Trust.Security.Core.Models.Alerts;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Dispatches redacted incident/alert notifications to configured external channels
/// (Slack, Microsoft Teams, Discord, Signed Webhook, SMTP Email) with retries and audit logging.
/// </summary>
public interface IExternalNotificationService
{
    /// <summary>Delivers the alert to every matching channel; returns how many accepted it.</summary>
    Task<int> DispatchAsync(string tenantId, AlertNotification alert, CancellationToken cancellationToken = default);

    /// <summary>
    /// Delivers the alert to every matching channel except those in <paramref name="skipChannelIds"/> (channels that
    /// already accepted it) and reports each attempted channel's outcome, so a caller can retry only the failed ones.
    /// A channel whose delivery was cut off by cancellation has no outcome. Throws when cancelled before any channel
    /// accepted the alert.
    /// </summary>
    Task<IReadOnlyList<ChannelDispatchOutcome>> DispatchToChannelsAsync(
        string tenantId,
        AlertNotification alert,
        IReadOnlySet<string> skipChannelIds,
        CancellationToken cancellationToken = default);

    IReadOnlyList<NotificationDeliveryAuditRecord> GetRecentDeliveries(string tenantId, int limit = 100);
}
