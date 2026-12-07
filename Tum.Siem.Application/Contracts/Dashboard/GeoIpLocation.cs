// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Dashboard;

/// <summary>
/// Geographic metadata resolved from an offline IP geolocation database.
/// </summary>
public sealed record GeoIpLocation(
    string? CountryIso,
    string? CountryName,
    string? Province,
    string? City,
    double? Latitude,
    double? Longitude,
    string? Asn,
    bool IsPrivateIp);
