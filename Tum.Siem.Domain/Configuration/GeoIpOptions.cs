// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Configuration options for offline MaxMind GeoIP2 / GeoLite2 lookup (.mmdb).
/// When <see cref="DatabasePath"/> is unset or missing, GeoIP enrichment degrades gracefully
/// to unavailable without fabricating coordinates or making outbound network requests.
/// </summary>
public sealed class GeoIpOptions
{
    public const string SectionName = "Siem:GeoIp";

    public string? DatabasePath { get; set; }
    public string? AsnDatabasePath { get; set; }
    public double OrgLatitude { get; set; } = 13.7563;
    public double OrgLongitude { get; set; } = 100.5018;
    public string OrgLabel { get; set; } = "TUM-OpenSIEM";
}
