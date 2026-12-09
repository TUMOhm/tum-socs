// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Dashboard;

namespace Tum.Siem.Application.Ports.Dashboard;

/// <summary>
/// Application port for offline IP-to-geography resolution (country, province/subdivision, coordinates, ASN).
/// </summary>
public interface IGeoIpLookupPort
{
    bool IsAvailable { get; }
    GeoIpLocation? Lookup(string ipAddress);
}
