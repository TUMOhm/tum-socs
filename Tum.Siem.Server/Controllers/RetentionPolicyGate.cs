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
}
