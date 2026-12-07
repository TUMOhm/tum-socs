// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>Read side of the OT drift engine: baselines, recent alerts, and a per-device relearn.</summary>
public interface IOtDriftMonitor
{
    IReadOnlyList<OtBaseline> Baselines();
    IReadOnlyList<OtDriftAlert> RecentAlerts(int limit = 100);

    /// <summary>Drops a device's baselines so it relearns; returns how many were dropped.</summary>
    int Reset(string deviceId);
}
