// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Siem.Application.Contracts.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>Read side of identity risk-based alerting: identities ranked by risk in the current window.</summary>
public interface IIdentityRiskView
{
    IReadOnlyList<IdentityRiskDto> Top(int limit = 50);
}
