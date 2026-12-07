// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Dashboard;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Server.DTOs;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Dashboard;

namespace Tum.Siem.Server.Controllers;

[Authorize]
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class DashboardController : ControllerBase
{
    private readonly IThreatAnalyticsEngine _analytics;
    private readonly IGeoIpLookupPort? _geoIp;
    private readonly GeoIpOptions _geoOptions;

    public DashboardController(
        IThreatAnalyticsEngine analytics,
        IGeoIpLookupPort? geoIp = null,
        IOptions<GeoIpOptions>? geoOptions = null)
    {
        _analytics = analytics ?? throw new ArgumentNullException(nameof(analytics));
        _geoIp = geoIp;
        _geoOptions = geoOptions?.Value ?? new GeoIpOptions();
    }

    /// <summary>
    /// Retrieves real-time high-level threat metrics, alerts breakdown, and EPS rate.
    /// </summary>
    [Authorize(Policy = SiemPermissions.RadarRead)]
    [HttpGet("summary")]
    [ProducesResponseType(typeof(ThreatDashboardSummary), StatusCodes.Status200OK)]
    public IActionResult GetSummary()
    {
        var summary = _analytics.GetDashboardSummary();
        return Ok(summary);
    }

    /// <summary>
    /// Generates correlated attack graph topology nodes and relationship edges.
    /// </summary>
    /// <param name="limit">Max correlated nodes to fetch.</param>
    [Authorize(Policy = SiemPermissions.RadarRead)]
    [HttpGet("attack-graph")]
    [ProducesResponseType(typeof(AttackGraphResponseDto), StatusCodes.Status200OK)]
    public IActionResult GetAttackGraph([FromQuery] int? limit)
    {
        var graph = _analytics.GetAttackGraph(limit ?? 50);
        var nodeGeo = new Dictionary<string, AttackGraphGeoDto>(StringComparer.Ordinal);
        if (_geoIp is not null)
        {
            foreach (var node in graph.Nodes)
            {
                if (!string.Equals(node.Type, "AttackerIp", StringComparison.Ordinal))
                {
                    continue;
                }

                var ipCandidate = IPAddress.TryParse(node.Label, out _) ? node.Label : node.Id;
                var loc = _geoIp.Lookup(ipCandidate);
                if (loc is not null)
                {
                    nodeGeo[node.Id] = new AttackGraphGeoDto(
                        loc.CountryIso,
                        loc.CountryName,
                        loc.Province,
                        loc.City,
                        loc.Latitude,
                        loc.Longitude,
                        loc.Asn,
                        loc.IsPrivateIp);
                }
            }
        }

        var orgLocation = _geoOptions.OrgLatitude.HasValue && _geoOptions.OrgLongitude.HasValue
            ? new GeoPointDto(_geoOptions.OrgLabel, _geoOptions.OrgLatitude.Value, _geoOptions.OrgLongitude.Value)
            : null;

        return Ok(new AttackGraphResponseDto
        {
            Nodes = graph.Nodes,
            Edges = graph.Edges,
            GeoAvailable = _geoIp?.IsAvailable ?? false,
            OrgLocation = orgLocation,
            NodeGeo = nodeGeo,
        });
    }

    /// <summary>
    /// Generates cryptographic compliance audit report conforming to Thai CCA Section 26 and ISO 27001.
    /// </summary>
    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("compliance")]
    [ProducesResponseType(typeof(ComplianceAuditSummary), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetComplianceReport()
    {
        var report = await _analytics.GenerateComplianceAuditAsync();
        return Ok(report);
    }
}
