// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Canary tokens and decoy routes: any sighting is a Critical alert, normal traffic never is.</summary>
public sealed class CanaryTokenTests : IAsyncLifetime
{
    private sealed class RecordingAlerts : IAlertDispatcher
    {
        public ConcurrentQueue<AlertNotification> Alerts { get; } = new();
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Alerts.Enqueue(alert);
            return Task.FromResult(1);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "canary_" + Guid.NewGuid().ToString("N"));
    private readonly RecordingAlerts _alerts = new();
    private WebApplication? _app;
    private HttpClient? _admin;
    private HttpClient? _anon;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_canary_test",
            ["Auth:SigningKey"] = "canary-integration-signing-key-32-bytes-minimum!!",
            ["Auth:AdminPassword"] = "CanaryAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.Replace(ServiceDescriptor.Singleton<IAlertDispatcher>(_alerts));
        builder.Services.AddMvcCore().AddApplicationPart(typeof(CanaryTokensController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _anon = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        _admin = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await (await _admin.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "CanaryAdmin!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        _admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
    }

    public async Task DisposeAsync()
    {
        _admin?.Dispose();
        _anon?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private async Task<CanaryTokenDto> Mint(string kind, string label)
    {
        var resp = await _admin!.PostAsJsonAsync("/api/canaries", new MintCanaryTokenRequest { Kind = kind, Label = label });
        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        return (await resp.Content.ReadFromJsonAsync<CanaryTokenDto>())!;
    }

    private List<AlertNotification> CanaryAlerts() => _alerts.Alerts.Where(a => a.StandardAction == "CANARY_TRIGGERED").ToList();

    [Fact]
    public async Task A_Canary_Seen_In_Telemetry_A_Decoy_Probe_And_A_Canary_Credential_Each_Raise_A_Critical_Alert()
    {
        var apiKey = await Mint(CanaryTokenKinds.ApiKey, "vault: billing service key");
        var decoy = await Mint(CanaryTokenKinds.DecoyRoute, "fake export endpoint");
        var aws = await Mint(CanaryTokenKinds.AwsKey, "ci .env");

        // Normal traffic first: nothing.
        Assert.Equal(HttpStatusCode.OK, (await _admin!.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "HTTP.REQUEST", ClientIp = "10.0.0.9", PayloadSanitized = "GET /index.html 200" })).StatusCode);
        await _anon!.GetAsync("/api/status");
        Assert.Empty(CanaryAlerts());

        // 1. The key turns up in ingested telemetry (an attacker testing it against an app that logs requests).
        await _admin!.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "HTTP.REQUEST", ClientIp = "203.0.113.50", PayloadSanitized = $"GET /v1/charges api_key={apiKey.Value}" });
        // 2. A scanner probes the decoy route: it gets a plain 404.
        Assert.Equal(HttpStatusCode.NotFound, (await _anon.GetAsync(decoy.Value)).StatusCode);
        // 3. The AWS secret is presented as a bearer credential.
        using var req = new HttpRequestMessage(HttpMethod.Get, "/api/status");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", aws.Secret);
        await _anon.SendAsync(req);

        var alerts = CanaryAlerts();
        Assert.Equal(3, alerts.Count);
        Assert.All(alerts, a => Assert.Equal(Tum.Trust.Security.Core.Models.Risk.RiskSeverityBand.Critical, a.SeverityBand));
        Assert.Contains(alerts, a => a.Description.Contains(apiKey.Id, StringComparison.Ordinal) && a.ClientIp == "203.0.113.50");
        Assert.Contains(alerts, a => a.Description.Contains(decoy.Id, StringComparison.Ordinal) && a.Description.Contains("decoy-route", StringComparison.Ordinal));
        Assert.Contains(alerts, a => a.Description.Contains(aws.Id, StringComparison.Ordinal) && a.Description.Contains("authorization-header", StringComparison.Ordinal));

        var listed = await _admin!.GetFromJsonAsync<List<CanaryTokenDto>>("/api/canaries");
        Assert.Equal(1, listed!.Single(t => t.Id == apiKey.Id).TriggerCount);
    }

    [Fact]
    public async Task A_Revoked_Canary_No_Longer_Alerts_And_Bad_Kinds_Are_Rejected()
    {
        var key = await Mint(CanaryTokenKinds.EnvSecret, "staging .env");
        Assert.Equal(HttpStatusCode.NoContent, (await _admin!.DeleteAsync($"/api/canaries/{key.Id}")).StatusCode);

        var ingest = await _admin.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry { EventName = "HTTP.REQUEST", ClientIp = "203.0.113.51", PayloadSanitized = $"secret={key.Value}" });
        Assert.Equal(HttpStatusCode.OK, ingest.StatusCode);   // detection actually ran on this event
        Assert.Empty(CanaryAlerts());

        Assert.Equal(HttpStatusCode.BadRequest, (await _admin.PostAsJsonAsync("/api/canaries", new MintCanaryTokenRequest { Kind = "not-a-kind" })).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _anon!.GetAsync("/api/canaries")).StatusCode);
    }

    [Fact]
    public async Task Batch_Ingestion_Detects_Canaries_And_Repeated_Decoy_Probes_Alert_Once()
    {
        var key = await Mint(CanaryTokenKinds.ApiKey, "batch key");
        var decoy = await Mint(CanaryTokenKinds.DecoyRoute, "throttled decoy");

        // The batch path (used by the Syslog listener's group commit).
        using (var scope = _app!.Services.CreateScope())
        {
            var pipeline = scope.ServiceProvider.GetRequiredService<Tum.Siem.Application.Ports.Ingestion.IEventIngestionPipeline>();
            var results = await pipeline.IngestBatchAsync(new[]
            {
                new TumLogEntry { EventName = "SYSLOG", ClientIp = "10.0.0.1", PayloadSanitized = "sshd: session opened" },
                new TumLogEntry { EventName = "SYSLOG", ClientIp = "203.0.113.60", PayloadSanitized = $"curl -H 'Authorization: Bearer {key.Value}'" },
            });
            Assert.All(results, r => Assert.Null(r.Error));
        }

        Assert.Single(CanaryAlerts(), a => a.Description.Contains(key.Id, StringComparison.Ordinal));

        for (int i = 0; i < 20; i++)
        {
            Assert.Equal(HttpStatusCode.NotFound, (await _anon!.GetAsync(decoy.Value)).StatusCode);
        }

        Assert.Single(CanaryAlerts(), a => a.Description.Contains(decoy.Id, StringComparison.Ordinal));   // one sighting per source per window
    }

    [Fact]
    public void An_Unreadable_Store_Blocks_Minting_Instead_Of_Being_Overwritten()
    {
        string dir = Path.Combine(Path.GetTempPath(), "canary_corrupt_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "canary_tokens.json"), "{ not json");
            var service = new Tum.Siem.Infrastructure.Detection.CanaryTokenService(
                Microsoft.Extensions.Options.Options.Create(new Tum.Siem.Domain.Configuration.SiemServerOptions { StorageDirectory = dir }),
                Microsoft.Extensions.Logging.Abstractions.NullLogger<Tum.Siem.Infrastructure.Detection.CanaryTokenService>.Instance);

            Assert.Throws<InvalidOperationException>(() => service.Mint(new MintCanaryTokenRequest { Kind = CanaryTokenKinds.ApiKey }, "admin"));
            Assert.Equal("{ not json", File.ReadAllText(Path.Combine(dir, "canary_tokens.json")));
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }
}
