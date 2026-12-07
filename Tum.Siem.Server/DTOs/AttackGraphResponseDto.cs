// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Dashboard;

namespace Tum.Siem.Server.DTOs;

/// <summary>
/// Geographic coordinate anchor for the receiving SIEM / SOC organization.
/// </summary>
public sealed record GeoPointDto(string Label, double Latitude, double Longitude);

/// <summary>
/// Offline GeoIP metadata attached to an AttackerIp node in the attack graph.
/// </summary>
public sealed record AttackGraphGeoDto(
    string? CountryIso,
    string? CountryName,
    string? Province,
    string? City,
    double? Latitude,
    double? Longitude,
    string? Asn,
    bool IsPrivateIp);

/// <summary>
/// Additive attack graph payload keeping <see cref="Nodes"/> and <see cref="Edges"/> backward-compatible
/// while attaching offline GeoIP coordinates and organization anchor for the Global Cyber Threat Map.
/// </summary>
public sealed class AttackGraphResponseDto
{
    public List<AttackGraphNode> Nodes { get; init; } = [];
    public List<AttackGraphEdge> Edges { get; init; } = [];
    public bool GeoAvailable { get; init; }
    public GeoPointDto OrgLocation { get; init; } = new("TUM-OpenSIEM", 13.7563, 100.5018);
    public Dictionary<string, AttackGraphGeoDto> NodeGeo { get; init; } = new(StringComparer.Ordinal);
}
