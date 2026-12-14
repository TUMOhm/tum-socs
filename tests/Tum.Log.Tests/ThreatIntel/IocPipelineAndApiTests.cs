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
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Ingestion;
using Tum.Siem.Infrastructure.ThreatIntel;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Alerts;
using Tum.Trust.Security.Infrastructure.Analytics;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Risk;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class IocPipelineAndApiTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "ioc_pipeline_" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        try { Directory.Delete(_dir, true); } catch { }
    }

    private sealed class FixedHandler(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8) });
    }

    private sealed class FixedFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class TenantCapturingDispatcher : IAlertDispatcher
    {
        public List<(string Tenant, AlertNotification Alert)> Dispatched { get; } = new();
        public void RegisterChannel(AlertChannelConfig channel) { }

        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            lock (Dispatched)
            {
                Dispatched.Add((TenantScope.Current ?? TenantIds.Default, alert));
            }

            return Task.FromResult(1);
        }

        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FixedTenant(string id) : ITenantContext
    {
        public string TenantId => id;
    }

    private async Task<EventIngestionPipeline> PipelineAsync(TenantCapturingDispatcher alerts, string? tenant, bool withMatcher = true)
    {
        var feed = new IocFeedOptions { Name = "misp", Format = IocFeedFormat.MispJson, Url = "https://feeds.example.test/f", Enabled = true };
        var ioc = new IocFeedService(new FixedFactory(new FixedHandler("{\"response\":{\"Attribute\":[{\"type\":\"ip-dst\",\"value\":\"203.0.113.7\"},{\"type\":\"domain\",\"value\":\"evil.example.com\"}]}}")), Options.Create(new IocOptions { Enabled = true, Feeds = [feed] }), NullLogger<IocFeedService>.Instance);
        Assert.True(await ioc.SyncAsync(feed));

        var tumOptions = new TumLogOptions { StorageDirectory = _dir };
        var storage = new TamperProofLogChain(tumOptions);
        var pii = new TumPiiSanitizer();
        var engine = new TumLogEngine(pii, new TumThreatDetector(), new OutboundLeakDetector(pii, tumOptions), storage,
            new LogSinkDispatcher(tumOptions, storage), new EndpointRegistry(), tumOptions);
        var sigma = new SigmaRuleEngine();
        return new EventIngestionPipeline(engine, sigma, new DynamicRiskEngine(), new ThreatAnalyticsEngine(storage, sigma, null, tumOptions),
            alerts, Options.Create(new SiemServerOptions { StorageDirectory = _dir }), NullLogger<EventIngestionPipeline>.Instance,
            tenants: tenant == null ? null : new FixedTenant(tenant), ioc: withMatcher ? ioc : null);
    }

    private static async Task<List<(string Tenant, AlertNotification Alert)>> WaitForIocAlertsAsync(TenantCapturingDispatcher alerts, int count)
    {
        for (int i = 0; i < 100; i++)
        {
            lock (alerts.Dispatched)
            {
                var found = alerts.Dispatched.Where(d => d.Alert.StandardAction == "THREAT_INTEL_IOC_MATCH").ToList();
                if (found.Count >= count)
                {
                    return found;
                }
            }

            await Task.Delay(50);
        }

        lock (alerts.Dispatched)
        {
            return alerts.Dispatched.Where(d => d.Alert.StandardAction == "THREAT_INTEL_IOC_MATCH").ToList();
        }
    }

    [Fact]
    public async Task A_Matching_Event_Raises_An_Alert_In_The_Events_Tenant()
    {
        var alerts = new TenantCapturingDispatcher();
        var pipeline = await PipelineAsync(alerts, tenant: "tenant-a");
        var entry = new TumLogEntry
        {
            EventName = "NETWORK.CONNECT",
            ClientIp = "10.1.1.1",
            Attributes = new Dictionary<string, string> { ["DestinationIp"] = "203.0.113.7", ["Hostname"] = "www.evil.example.com" }
        };

        await pipeline.IngestAsync(entry);

        var found = await WaitForIocAlertsAsync(alerts, 2);
        Assert.Equal(2, found.Count);
        Assert.All(found, f => Assert.Equal("tenant-a", f.Tenant));
        var ip = Assert.Single(found, f => f.Alert.Title.Contains("ip 203.0.113.7", StringComparison.Ordinal));
        Assert.Contains("(misp)", ip.Alert.Title);
        Assert.Contains("DestinationIp", ip.Alert.Description);
        Assert.Single(found, f => f.Alert.Title.Contains("domain evil.example.com", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Clean_Event_Or_No_Matcher_Raises_No_Ioc_Alert()
    {
        var alerts = new TenantCapturingDispatcher();
        var pipeline = await PipelineAsync(alerts, tenant: null);
        await pipeline.IngestAsync(new TumLogEntry { EventName = "NETWORK.CONNECT", ClientIp = "10.1.1.1", Attributes = new Dictionary<string, string> { ["DestinationIp"] = "198.51.100.1" } });
        Assert.Empty(await WaitForIocAlertsAsync(alerts, 1));

        var without = new TenantCapturingDispatcher();
        var plain = await PipelineAsync(without, tenant: null, withMatcher: false);
        await plain.IngestAsync(new TumLogEntry { EventName = "NETWORK.CONNECT", ClientIp = "203.0.113.7" });
        Assert.Empty(await WaitForIocAlertsAsync(without, 1));
    }

    [Fact]
    public async Task A_Batch_Event_Is_Matched_Too()
    {
        var alerts = new TenantCapturingDispatcher();
        var pipeline = await PipelineAsync(alerts, tenant: null);

        var results = await pipeline.IngestBatchAsync([new TumLogEntry { EventName = "NETWORK.CONNECT", ClientIp = "203.0.113.7" }]);

        Assert.Null(results[0].Error);
        var alert = Assert.Single(await WaitForIocAlertsAsync(alerts, 1));
        Assert.Equal(TenantIds.Default, alert.Tenant);
    }

    // ----- status endpoint -----

    [Fact]
    public async Task Status_Endpoint_Is_Admin_Only_And_Reports_Feeds_Without_Secrets()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_ioc",
            ["Siem:Tenancy:Enabled"] = "false",
            ["Siem:NtpCheckEnabled"] = "false",
            ["Siem:Hunting:Autonomous:Enabled"] = "false",
            ["Auth:SigningKey"] = "ioc-test-signing-key-32-bytes-minimum!!!!!!",
            ["Auth:AdminPassword"] = "IocAdmin!2026",
            ["Siem:Ioc:Enabled"] = "false",
            ["Siem:Ioc:Feeds:0:Name"] = "feodo",
            ["Siem:Ioc:Feeds:0:Format"] = "FeodoIpBlocklist",
            ["Siem:Ioc:Feeds:0:Url"] = "https://feeds.example.test/feodo",
            ["Siem:Ioc:Feeds:0:ApiKey"] = "do-not-leak-this-key"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(IocFeedsController).Assembly);
        var app = builder.Build();
        app.UseSiemPipeline();
        await app.StartAsync();
        try
        {
            string baseUrl = app.Urls.First();
            using var anon = new HttpClient { BaseAddress = new Uri(baseUrl) };
            using var admin = await LoginAsync(baseUrl, "admin", "IocAdmin!2026");

            Assert.Equal(HttpStatusCode.Unauthorized, (await anon.GetAsync("/api/threat-intel/ioc/feeds")).StatusCode);

            var ok = await admin.GetAsync("/api/threat-intel/ioc/feeds");
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
            string json = await ok.Content.ReadAsStringAsync();
            Assert.DoesNotContain("do-not-leak-this-key", json);
            using var doc = JsonDocument.Parse(json);
            var feed = Assert.Single(doc.RootElement.EnumerateArray());
            Assert.Equal("feodo", feed.GetProperty("name").GetString());
            Assert.False(feed.GetProperty("enabled").GetBoolean());           // the feature is off by default
            Assert.Equal(0, feed.GetProperty("indicatorCounts").GetProperty("ip").GetInt32());
            Assert.Equal(JsonValueKind.Null, feed.GetProperty("lastSyncUtc").ValueKind);
            Assert.Equal(JsonValueKind.Null, feed.GetProperty("lastError").ValueKind);

            var create = await admin.PostAsJsonAsync("/api/users", new CreateUserRequest { Username = "ioc-analyst", Password = "TestPass!2026", Role = "SOCAnalyst" });
            Assert.Equal(HttpStatusCode.Created, create.StatusCode);
            using var analyst = await LoginAsync(baseUrl, "ioc-analyst", "TestPass!2026");
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.GetAsync("/api/threat-intel/ioc/feeds")).StatusCode);
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }

    [Fact]
    public void Status_Controller_Refuses_A_Tenant_Administrator()
    {
        var controller = new IocFeedsController(new EmptyView(), new FixedTenant("tenant-a"));

        var result = Assert.IsType<Microsoft.AspNetCore.Mvc.ObjectResult>(controller.GetStatus());

        Assert.Equal(403, result.StatusCode);
    }

    private sealed class EmptyView : IIocFeedStatusView
    {
        public IReadOnlyList<IocFeedStatusDto> GetStatus() => [];
    }

    private static async Task<HttpClient> LoginAsync(string baseUrl, string user, string password)
    {
        var client = new HttpClient { BaseAddress = new Uri(baseUrl) };
        var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password });
        resp.EnsureSuccessStatusCode();
        var login = (await resp.Content.ReadFromJsonAsync<LoginResponse>())!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
        return client;
    }
}
