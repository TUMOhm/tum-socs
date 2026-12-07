// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Dashboard;
using Tum.Siem.Application.Ports.Dashboard;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Dashboard;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.DTOs;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Dashboard;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Xunit;

namespace Tum.Log.Tests;

public class GeoIpLookupTests
{
    [Fact]
    public void MissingDatabase_DegradesGracefullyWithoutFabricatingCoordinates()
    {
        var opts = Options.Create(new GeoIpOptions { DatabasePath = "/nonexistent/GeoLite2-City.mmdb" });
        using var adapter = new MaxMindGeoIpLookupAdapter(opts, NullLogger<MaxMindGeoIpLookupAdapter>.Instance);

        Assert.False(adapter.IsAvailable);
        Assert.Null(adapter.Lookup("8.8.8.8"));
        Assert.Null(adapter.Lookup("not-an-ip"));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.5")]
    [InlineData("172.16.10.1")]
    [InlineData("192.168.1.50")]
    [InlineData("100.64.0.1")]
    [InlineData("169.254.1.1")]
    [InlineData("224.0.0.1")]
    [InlineData("::1")]
    [InlineData("fd00::1")]
    [InlineData("fe80::1")]
    [InlineData("ff02::1")]
    [InlineData("::ffff:10.0.0.1")]
    [InlineData("::ffff:192.168.1.1")]
    public void NonPublicAddresses_FlaggedAsPrivateWithNullCoordinates(string ip)
    {
        var opts = Options.Create(new GeoIpOptions());
        using var adapter = new MaxMindGeoIpLookupAdapter(opts, NullLogger<MaxMindGeoIpLookupAdapter>.Instance);

        var result = adapter.Lookup(ip);

        Assert.NotNull(result);
        Assert.True(result!.IsPrivateIp);
        Assert.Null(result.Latitude);
        Assert.Null(result.Longitude);
        Assert.Null(result.CountryIso);
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("1.1.1.1")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("::ffff:8.8.8.8")]
    public void PublicAddresses_ReturnNullWhenDatabaseAbsent(string ip)
    {
        var opts = Options.Create(new GeoIpOptions { AsnDatabasePath = "/nonexistent/GeoLite2-ASN.mmdb" });
        using var adapter = new MaxMindGeoIpLookupAdapter(opts, NullLogger<MaxMindGeoIpLookupAdapter>.Instance);

        Assert.False(adapter.IsAvailable);
        Assert.Null(adapter.Lookup(ip));
        Assert.Null(adapter.Lookup("   "));
    }

    [Fact]
    public void CorruptDatabaseFile_DegradesGracefullyWithoutThrowing()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            File.WriteAllText(tempFile, "not-a-valid-mmdb-file");
            var opts = Options.Create(new GeoIpOptions { DatabasePath = tempFile });
            using var adapter = new MaxMindGeoIpLookupAdapter(opts, NullLogger<MaxMindGeoIpLookupAdapter>.Instance);

            Assert.False(adapter.IsAvailable);
            Assert.Null(adapter.Lookup("8.8.8.8"));
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public void DashboardController_GetAttackGraph_HandlesNullGeoIpAndNonIpLabelFallback()
    {
        var graph = new AttackGraphData
        {
            Nodes =
            [
                new AttackGraphNode { Id = "185.220.101.4", Label = "Tor Exit Node", Type = "AttackerIp", RiskLevel = "Critical", Value = 12 },
            ],
        };

        var controllerWithNullGeo = new DashboardController(new StubThreatAnalytics(graph));
        var okNull = Assert.IsType<OkObjectResult>(controllerWithNullGeo.GetAttackGraph(null));
        var dtoNull = Assert.IsType<AttackGraphResponseDto>(okNull.Value);
        Assert.False(dtoNull.GeoAvailable);
        Assert.Null(dtoNull.OrgLocation);
        Assert.Empty(dtoNull.NodeGeo);

        var controllerWithGeo = new DashboardController(new StubThreatAnalytics(graph), new StubGeoIpPort());
        var okGeo = Assert.IsType<OkObjectResult>(controllerWithGeo.GetAttackGraph(10));
        var dtoGeo = Assert.IsType<AttackGraphResponseDto>(okGeo.Value);
        Assert.True(dtoGeo.GeoAvailable);
        Assert.Null(dtoGeo.OrgLocation);
        Assert.Equal("DE", dtoGeo.NodeGeo["185.220.101.4"].CountryIso);

        var controllerWithAnchor = new DashboardController(
            new StubThreatAnalytics(graph),
            new StubGeoIpPort(),
            Options.Create(new GeoIpOptions { OrgLabel = "HQ", OrgLatitude = 13.75, OrgLongitude = 100.5 }));
        var okAnchor = Assert.IsType<OkObjectResult>(controllerWithAnchor.GetAttackGraph(10));
        var dtoAnchor = Assert.IsType<AttackGraphResponseDto>(okAnchor.Value);
        Assert.NotNull(dtoAnchor.OrgLocation);
        Assert.Equal("HQ", dtoAnchor.OrgLocation!.Label);
        Assert.Equal(13.75, dtoAnchor.OrgLocation.Latitude);
        Assert.Equal(100.5, dtoAnchor.OrgLocation.Longitude);
    }

    [Fact]
    public void RelativeDatabasePath_MissingFileDegradesGracefully()
    {
        var opts = Options.Create(new GeoIpOptions { DatabasePath = "relative-missing-geo.mmdb" });
        using var adapter = new MaxMindGeoIpLookupAdapter(opts, NullLogger<MaxMindGeoIpLookupAdapter>.Instance);
        Assert.False(adapter.IsAvailable);
        Assert.Null(adapter.Lookup("8.8.8.8"));
    }

    [Fact]
    public void DashboardController_GetAttackGraph_EnrichesAttackerNodesPreservingGraph()
    {
        var graph = new AttackGraphData
        {
            Nodes =
            [
                new AttackGraphNode { Id = "185.220.101.4", Label = "185.220.101.4", Type = "AttackerIp", RiskLevel = "Critical", Value = 42 },
                new AttackGraphNode { Id = "10.10.0.10", Label = "10.10.0.10", Type = "AttackerIp", RiskLevel = "Medium", Value = 5 },
                new AttackGraphNode { Id = "T1110", Label = "Brute Force", Type = "MitreTechnique", RiskLevel = "High", Value = 42 },
            ],
            Edges =
            [
                new AttackGraphEdge { Source = "185.220.101.4", Target = "T1110", Relation = "Leverages", Severity = "Critical", Count = 42 },
            ],
        };

        var controller = new DashboardController(
            new StubThreatAnalytics(graph),
            new StubGeoIpPort(),
            Options.Create(new GeoIpOptions { OrgLabel = "Bangkok SOC", OrgLatitude = 13.7563, OrgLongitude = 100.5018 }));

        var ok = Assert.IsType<OkObjectResult>(controller.GetAttackGraph(50));
        var dto = Assert.IsType<AttackGraphResponseDto>(ok.Value);

        Assert.True(dto.GeoAvailable);
        Assert.NotNull(dto.OrgLocation);
        Assert.Equal("Bangkok SOC", dto.OrgLocation!.Label);
        Assert.Equal(3, dto.Nodes.Count);
        Assert.Single(dto.Edges);
        Assert.True(dto.NodeGeo.ContainsKey("185.220.101.4"));
        Assert.Equal("DE", dto.NodeGeo["185.220.101.4"].CountryIso);
        Assert.Equal("Hesse", dto.NodeGeo["185.220.101.4"].Province);
        Assert.True(dto.NodeGeo["10.10.0.10"].IsPrivateIp);
        Assert.False(dto.NodeGeo.ContainsKey("T1110"));
    }

    private sealed class StubGeoIpPort : IGeoIpLookupPort
    {
        public bool IsAvailable => true;

        public GeoIpLocation? Lookup(string ipAddress) => ipAddress switch
        {
            "185.220.101.4" => new GeoIpLocation("DE", "Germany", "Hesse", "Frankfurt", 50.1109, 8.6821, "AS205100", false),
            "10.10.0.10" => new GeoIpLocation(null, null, null, null, null, null, null, true),
            _ => null,
        };
    }

    private sealed class StubThreatAnalytics(AttackGraphData graph) : IThreatAnalyticsEngine
    {
        public void RecordEvent(TumLogEntry entry, IReadOnlyList<SigmaMatchResult>? matches = null) { }
        public ThreatDashboardSummary GetDashboardSummary() => new();
        public AttackGraphData GetAttackGraph(int maxNodes = 50) => graph;
        public Task<ComplianceAuditSummary> GenerateComplianceAuditAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new ComplianceAuditSummary());
    }
}
