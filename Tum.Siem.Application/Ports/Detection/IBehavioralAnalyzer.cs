// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Behavioral scoring that static Sigma strings and fixed count/time windows miss: machine-paced cadence,
/// low-and-slow accumulation across 24 h / 7 d, and high-entropy (encoded/obfuscated) payloads.
/// </summary>
public interface IBehavioralAnalyzer
{
    /// <summary>Records the event and returns any anomalies it completes (empty for ordinary traffic).</summary>
    IReadOnlyList<BehavioralFinding> Observe(TumLogEntry entry);
}
