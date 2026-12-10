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
    Task<int> DispatchAsync(string tenantId, AlertNotification alert, CancellationToken cancellationToken = default);

    IReadOnlyList<NotificationDeliveryAuditRecord> GetRecentDeliveries(string tenantId, int limit = 100);
}
