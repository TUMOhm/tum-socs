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
/// <remarks>
/// Delivery is tracked per channel. The alert counts as delivered only when every eligible channel has accepted it; a
/// retry of an undelivered alert goes only to the channels that have not accepted it yet, so one channel succeeding
/// neither hides another failing nor makes the retry resend to it. The record of accepting channels lives in this
/// process: after a restart, or when another replica takes over the breach, it starts empty and a channel that already
/// accepted the alert may receive it once more (at-least-once; an HTTP receiver can drop the repeat by its
/// <c>Idempotency-Key</c>).
/// </remarks>
public static class IncidentSlaChannelNotifier
{
    // Alerts with at least one accepting channel but not all of them. A record of an alert that is still being retried is
    // never dropped (that would resend to the accepting channels on every sweep). Past this many records, the ones that
    // have not been touched for StaleAfter are pruned: the incident service retries a pending breach every few minutes,
    // so an untouched record belongs to an alert that was resolved, deleted or taken over, and is only dead weight.
    internal const int MaxTrackedAlerts = 1_000;

    internal static readonly TimeSpan StaleAfter = TimeSpan.FromHours(24);

    /// <summary>
    /// The returned delegate answers true when delivery is complete (every eligible channel accepted the alert, or no
    /// enabled channel wants it) and false while at least one eligible channel has not accepted it.
    /// </summary>
    public static Func<AlertNotification, CancellationToken, Task<bool>> Create(
        string tenantId,
        IAlertChannelManagerService channels,
        IExternalNotificationService notifications,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(channels);
        ArgumentNullException.ThrowIfNull(notifications);

        var clock = timeProvider ?? TimeProvider.System;
        var accepted = new Dictionary<string, (HashSet<string> Channels, DateTimeOffset TouchedAt)>(StringComparer.Ordinal);
        var gate = new object();

        return async (alert, cancellationToken) =>
        {
            using (TenantScope.Use(tenantId))
            {
                var eligible = channels.GetEnabledDispatchChannels()
                    .Where(c => ExternalNotificationService.MatchesChannel(c, alert))
                    .Select(c => c.Id)
                    .ToHashSet(StringComparer.Ordinal);

                HashSet<string> delivered;
                lock (gate)
                {
                    // A channel removed or disabled since is no longer owed the alert.
                    delivered = accepted.TryGetValue(alert.AlertId, out var known)
                        ? known.Channels.Where(eligible.Contains).ToHashSet(StringComparer.Ordinal)
                        : new HashSet<string>(StringComparer.Ordinal);
                }

                if (eligible.IsSubsetOf(delivered))
                {
                    lock (gate)
                    {
                        accepted.Remove(alert.AlertId);
                    }

                    return true;
                }

                // A cut-off before any channel accepts it throws, leaving what was recorded earlier for the next try.
                var outcomes = await notifications.DispatchToChannelsAsync(tenantId, alert, delivered, cancellationToken).ConfigureAwait(false);

                foreach (var outcome in outcomes)
                {
                    if (outcome.Succeeded)
                    {
                        delivered.Add(outcome.ChannelId);
                    }
                }

                bool complete = eligible.IsSubsetOf(delivered);
                lock (gate)
                {
                    if (complete || delivered.Count == 0)
                    {
                        accepted.Remove(alert.AlertId);
                    }
                    else
                    {
                        var now = clock.GetUtcNow();
                        if (accepted.Count >= MaxTrackedAlerts && !accepted.ContainsKey(alert.AlertId))
                        {
                            foreach (var stale in accepted.Where(e => now - e.Value.TouchedAt >= StaleAfter).Select(e => e.Key).ToList())
                            {
                                accepted.Remove(stale);
                            }
                        }

                        accepted[alert.AlertId] = (delivered, now);
                    }
                }

                return complete;
            }
        };
    }
}
