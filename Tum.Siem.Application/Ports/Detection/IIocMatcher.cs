// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>Matches an event against the active threat-intelligence indicators.</summary>
public interface IIocMatcher
{
    /// <summary>The indicators found in the event's IP, domain/host/URL and file-hash fields. Empty when nothing matches or no feed is loaded.</summary>
    IReadOnlyList<IocMatch> Match(TumLogEntry entry);
}

/// <summary>Read side of the IOC feeds, for the admin status endpoint.</summary>
public interface IIocFeedStatusView
{
    IReadOnlyList<IocFeedStatusDto> GetStatus();
}
