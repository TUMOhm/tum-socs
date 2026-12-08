// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Shared awaitable gate serializing WORM retention policy updates across
/// <see cref="ComplianceController"/> and <see cref="SettingsController"/>.
/// </summary>
internal static class RetentionPolicyGate
{
    public static readonly SemaphoreSlim Gate = new(1, 1);

    /// <summary>
    /// A confirmation names the decrease it was given for. Null when it matches (or names none, for older clients);
    /// otherwise the reason it no longer applies: the target was edited, or the policy changed since the form loaded.
    /// </summary>
    public static string? StaleShorteningConsent(int previousDays, int newDays, int? confirmedFrom, int? confirmedTo)
    {
        if (confirmedFrom is null && confirmedTo is null)
        {
            return null;
        }

        return confirmedFrom == previousDays && confirmedTo == newDays
            ? null
            : $"The shortening confirmation was given for {confirmedFrom?.ToString() ?? "?"} -> {confirmedTo?.ToString() ?? "?"} days, but this update lowers {previousDays} -> {newDays} days. Reload and confirm again.";
    }
}
