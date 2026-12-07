// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>CISA KEV catalog sync/import and the fleet KEV urgent queue (matching, due dates, overdue ordering).</summary>
public sealed class KevPrioritizerTests : IAsyncLifetime
{
    private static readonly string[] ExpectedRescanHosts = ["old-01"];
    /// <summary>An IEndpointDepthService that only answers GetFleetVulnerabilitySummary.</summary>
    public class FleetOnlyDepth : System.Reflection.DispatchProxy
    {
        public FleetVulnerabilitySummaryResponse Summary { get; set; } = new();

        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args)
            => targetMethod?.Name == nameof(IEndpointDepthService.GetFleetVulnerabilitySummary) ? Summary : throw new NotSupportedException(targetMethod?.Name);
    }

    private sealed class NoHttp : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => throw new NotSupportedException();
    }

    /// <summary>OSV stub: openssl has a GHSA id whose alias is a KEV CVE; curl has a CVE that is not in KEV.</summary>
    private sealed class StubCveService : IPostureAndCveService
    {
        public ScaBaselineReport EvaluateScaBaseline() => new();

        public Task<CveScanResponse> ScanPackagesForCvesAsync(CveScanRequest request, CancellationToken cancellationToken = default)
        {
            var results = request.Packages.Select(pkg => new PackageCveResult
            {
                Ecosystem = pkg.Ecosystem,
                Name = pkg.Name,
                Version = pkg.Version,
                VulnerabilityCount = 1,
                Vulnerabilities = pkg.Name switch
                {
                    "openssl" => [new CveVulnerabilityMatch { Id = "GHSA-aaaa-bbbb-cccc", Aliases = ["CVE-2026-1111"], Severity = "CRITICAL", Summary = "openssl rce" }],
                    "drupal" => [new CveVulnerabilityMatch { Id = "CVE-2026-2222", Severity = "HIGH", Summary = "drupal core" }],
                    _ => [new CveVulnerabilityMatch { Id = "CVE-2026-9999", Severity = "LOW", Summary = "not exploited" }]
                }
            }).ToList();
            return Task.FromResult(new CveScanResponse { ScannedAtUtc = DateTimeOffset.UtcNow, TotalPackagesScanned = request.Packages.Count, Results = results });
        }
    }

    private sealed class StubFeed : HttpMessageHandler
    {
        public string Body { get; set; } = "{}";
        public EndlessStream? Endless { get; set; }
        public int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            HttpContent content = Endless != null ? new StreamContent(Endless) : new StringContent(Body, Encoding.UTF8, "application/json");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }

    /// <summary>A body with no Content-Length (like a chunked response) that never ends.</summary>
    private sealed class EndlessStream : Stream
    {
        public long Served { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => Served; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count)
        {
            Array.Fill(buffer, (byte)' ', offset, count);
            Served += count;
            return count;
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "kev_" + Guid.NewGuid().ToString("N"));
    private readonly StubFeed _feed = new();
    private WebApplication? _app;
    private HttpClient? _admin;

    private static string Kev(params (string Cve, int DueInDays, bool Ransomware)[] entries)
    {
        DateOnly today = DateOnly.FromDateTime(DateTime.UtcNow);
        return JsonSerializer.Serialize(new
        {
            catalogVersion = "2026.11.29",
            vulnerabilities = entries.Select(e => new
            {
                cveID = e.Cve,
                vendorProject = "Vendor",
                product = "Product",
                vulnerabilityName = $"{e.Cve} name",
                dateAdded = today.AddDays(-14).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                dueDate = today.AddDays(e.DueInDays).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                requiredAction = "Apply updates per vendor instructions.",
                knownRansomwareCampaignUse = e.Ransomware ? "Known" : "Unknown"
            })
        });
    }

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_kev_test",
            ["Siem:Kev:SyncEnabled"] = "false",
            ["Siem:Kev:FeedUrl"] = "https://kev.example.test/feed.json",
            ["Auth:SigningKey"] = "kev-integration-signing-key-32-bytes-minimum!!!!",
            ["Auth:AdminPassword"] = "KevAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddSingleton<IPostureAndCveService, StubCveService>();
        builder.Services.AddHttpClient(KevPrioritizerService.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _feed);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(KevController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _admin = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await (await _admin.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "KevAdmin!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        _admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

        // Two hosts with scanned packages.
        foreach (var (host, packages) in new[] { ("web-01", new[] { "openssl", "curl" }), ("cms-01", new[] { "drupal" }) })
        {
            var enrolled = await (await _admin.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest { Hostname = host, OsPlatform = "linux", AgentGroup = "default" }))
                .Content.ReadFromJsonAsync<EnrollAgentResponse>();
            using var agent = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
            agent.DefaultRequestHeaders.Add("X-Agent-Token", enrolled!.EnrollmentToken);
            await agent.PostAsJsonAsync($"/api/agents/{enrolled.Agent.AgentId}/inventory", new AgentInventoryReportRequest
            {
                Hostname = host,
                Packages = packages.Select(p => new InventoryPackageDto { Ecosystem = "Debian", Name = p, Version = "1.0" }).ToList()
            });
            Assert.Equal(HttpStatusCode.OK, (await _admin.PostAsync($"/api/agents/{enrolled.Agent.AgentId}/vulnerabilities/scan", null)).StatusCode);
        }
    }

    public async Task DisposeAsync()
    {
        _admin?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    [Fact]
    public async Task Imported_Kev_Matches_Fleet_Findings_By_Cve_Or_Alias_With_Due_Dates_And_Overdue_First()
    {
        var import = await _admin!.PostAsync("/api/vulnerabilities/kev/import",
            new StringContent(Kev(("CVE-2026-1111", 10, true), ("CVE-2026-2222", -3, false), ("CVE-2020-0001", 5, false)), Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, import.StatusCode);

        var queue = await _admin.GetFromJsonAsync<KevUrgentQueueResponse>("/api/vulnerabilities/kev");
        Assert.Equal(3, queue!.CatalogEntryCount);
        Assert.Equal(2, queue.Items.Count);           // curl's CVE is not in KEV; CVE-2020-0001 is on no host
        Assert.Equal(2, queue.AffectedHostCount);
        Assert.Equal(1, queue.OverdueCount);

        var overdue = queue.Items[0];                 // overdue first
        Assert.Equal("CVE-2026-2222", overdue.CveId);
        Assert.Equal("cms-01", overdue.Hostname);
        Assert.True(overdue.Overdue);
        Assert.Equal(-3, overdue.DaysRemaining);

        var viaAlias = queue.Items[1];
        Assert.Equal("CVE-2026-1111", viaAlias.CveId);   // matched through the GHSA id's alias
        Assert.Equal("openssl", viaAlias.PackageName);
        Assert.Equal(10, viaAlias.DaysRemaining);
        Assert.True(viaAlias.KnownRansomwareUse);
    }

    [Fact]
    public async Task Sync_Downloads_The_Feed_And_A_Malformed_Catalog_Is_Rejected_Without_Losing_The_Stored_One()
    {
        _feed.Body = "\uFEFF" + Kev(("CVE-2026-1111", 30, false));   // BOM-prefixed, as some mirrors serve it
        var sync = await _admin!.PostAsync("/api/vulnerabilities/kev/sync", null);
        Assert.Equal(HttpStatusCode.OK, sync.StatusCode);
        Assert.Equal(1, _feed.Calls);
        Assert.Single((await _admin.GetFromJsonAsync<KevUrgentQueueResponse>("/api/vulnerabilities/kev"))!.Items);

        var bad = await _admin.PostAsync("/api/vulnerabilities/kev/import", new StringContent("{\"not\":\"kev\"}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Equal(1, (await _admin.GetFromJsonAsync<KevUrgentQueueResponse>("/api/vulnerabilities/kev"))!.CatalogEntryCount);
    }

    [Fact]
    public async Task A_Catalog_With_A_Malformed_Entry_Is_Rejected_And_The_Stored_One_Kept()
    {
        Assert.Equal(HttpStatusCode.OK, (await _admin!.PostAsync("/api/vulnerabilities/kev/import",
            new StringContent(Kev(("CVE-2026-1111", 10, false)), Encoding.UTF8, "application/json"))).StatusCode);

        var bad = await _admin.PostAsync("/api/vulnerabilities/kev/import", new StringContent(
            "{\"catalogVersion\":\"x\",\"vulnerabilities\":[{\"cveID\":\"CVE-2026-1111\",\"dueDate\":\"invalid\"}]}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        var queue = await _admin.GetFromJsonAsync<KevUrgentQueueResponse>("/api/vulnerabilities/kev");
        Assert.Equal("2026.11.29", queue!.CatalogVersion);
        Assert.Equal(1, queue.CatalogEntryCount);
    }

    [Fact]
    public async Task A_Feed_Without_Content_Length_Is_Cut_Off_At_The_Size_Cap_And_The_Stored_Catalog_Kept()
    {
        Assert.Equal(HttpStatusCode.OK, (await _admin!.PostAsync("/api/vulnerabilities/kev/import",
            new StringContent(Kev(("CVE-2026-1111", 10, false)), Encoding.UTF8, "application/json"))).StatusCode);
        _feed.Endless = new EndlessStream();

        var sync = await _admin.PostAsync("/api/vulnerabilities/kev/sync", null);

        Assert.NotEqual(HttpStatusCode.OK, sync.StatusCode);
        Assert.InRange(_feed.Endless.Served, 32L * 1024 * 1024, 33L * 1024 * 1024);   // stopped at the cap, not at the deadline
        Assert.Equal(1, (await _admin.GetFromJsonAsync<KevUrgentQueueResponse>("/api/vulnerabilities/kev"))!.CatalogEntryCount);
    }

    [Fact]
    public void Findings_From_Scans_Stored_Before_Aliases_Flag_Their_Host_For_Rescan()
    {
        // A legacy stored finding has no "aliases" property: it deserializes to null, not to an empty list.
        var legacy = JsonSerializer.Deserialize<AgentVulnerabilityFindingDto>(
            "{\"AgentId\":\"a1\",\"Hostname\":\"old-01\",\"VulnerabilityId\":\"GHSA-aaaa-bbbb-cccc\"}")!;
        Assert.Null(legacy.Aliases);

        var depth = System.Reflection.DispatchProxy.Create<IEndpointDepthService, FleetOnlyDepth>();
        ((FleetOnlyDepth)(object)depth).Summary = new FleetVulnerabilitySummaryResponse
        {
            Findings =
            [
                legacy,
                new AgentVulnerabilityFindingDto { AgentId = "a2", Hostname = "new-01", VulnerabilityId = "GHSA-dddd-eeee-ffff", Aliases = [] },  // fresh scan, no CVE
                new AgentVulnerabilityFindingDto { AgentId = "a3", Hostname = "cve-01", VulnerabilityId = "CVE-2026-2222" },                   // a CVE id matches directly
            ]
        };
        var kev = new KevPrioritizerService(depth, new NoHttp(),
            Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.SiemServerOptions { StorageDirectory = _dir }),
            new ConfigurationBuilder().Build(), Microsoft.Extensions.Logging.Abstractions.NullLogger<KevPrioritizerService>.Instance);

        Assert.Equal(ExpectedRescanHosts, kev.GetUrgentQueue().RescanRecommendedHosts);
    }
}
