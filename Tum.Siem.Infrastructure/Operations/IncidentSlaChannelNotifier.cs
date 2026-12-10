// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Trust.Security.Core.Models.Alerts;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Sends incident SLA breach alerts through one tenant's configured alert channels, reusing the channel filters and
/// the outbound destination checks of <see cref="ExternalNotificationService"/>.
/// </summary>
public static class IncidentSlaChannelNotifier
{
    /// <summary>
    /// The returned delegate answers true when delivery is complete (at least one channel accepted the alert, or no
    /// enabled channel wants it) and false when every eligible channel failed.
    /// </summary>
    public static Func<AlertNotification, CancellationToken, Task<bool>> Create(
        string tenantId,
        IAlertChannelManagerService channels,
        IExternalNotificationService notifications)
    {
        ArgumentNullException.ThrowIfNull(channels);
        ArgumentNullException.ThrowIfNull(notifications);

        return async (alert, cancellationToken) =>
        {
            using (TenantScope.Use(tenantId))
            {
                if (!channels.GetEnabledDispatchChannels().Any(c => ExternalNotificationService.MatchesChannel(c, alert)))
                {
                    return true;
                }

                return await notifications.DispatchAsync(tenantId, alert, cancellationToken).ConfigureAwait(false) > 0;
            }
        };
    }
}
