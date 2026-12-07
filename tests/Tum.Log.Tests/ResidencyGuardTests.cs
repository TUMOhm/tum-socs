// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Cross-region destinations are flagged before data flows, and the cross-border rollup carries no identities.</summary>
public sealed class ResidencyGuardTests : IAsyncLifetime
{
    /// <summary>Answers GetConfig (AI) or GetChannels (alert channels) with fixed values.</summary>
    public class Fixed : DispatchProxy
    {
        public object? Answer { get; set; }
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name is "GetConfig" or "GetChannels" ? Answer : throw new NotSupportedException(targetMethod.Name);
    }

    private static T Stub<T>(object answer) where T : class
    {
        var proxy = DispatchProxy.Create<T, Fixed>();
        ((Fixed)(object)proxy).Answer = answer;
        return proxy;
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "residency_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_residency",
            ["Auth:SigningKey"] = "residency-test-signing-key-32-bytes-minimum!!!!!",
            ["Auth:AdminPassword"] = "ResidencyAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        _app = builder.Build();
        await _app.StartAsync();
    }

    public async Task DisposeAsync()
    {
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    /// <summary>Midday, so fixture timestamps a few minutes earlier never cross midnight.</summary>
    private static readonly DateTimeOffset Noon = new(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);

    private ResidencyGuardService Service(Dictionary<string, string?> settings, string aiBaseUrl = "http://localhost:11434", params AlertChannelDto[] channels)
        => new(new ConfigurationBuilder().AddInMemoryCollection(settings).Build(),
            Stub<IAiThreatAnalyzerService>(new AiProviderConfigResponse { Enabled = true, BaseUrl = aiBaseUrl }),
            Stub<IAlertChannelManagerService>(channels.ToList()),
            _app!.Services.GetRequiredService<ITamperProofLogStorage>(),
            new FixedClock(Noon));

    [Fact]
    public void Cross_Region_And_Unclassified_Destinations_Are_Flagged_Before_Data_Flows()
    {
        var check = Service(new()
        {
            ["Siem:Residency:HomeRegion"] = "TH",
            ["Siem:Residency:DestinationRegions:api.openai.com"] = "US",
            ["Siem:Residency:DestinationRegions:*.slack.com"] = "US",
            ["Siem:Residency:DestinationRegions:hooks.th.example"] = "TH",
        }, "https://api.openai.com/v1",
            new AlertChannelDto { Name = "soc-slack", Enabled = true, EndpointUrlMasked = "https://hooks.slack.com/services/***" },
            new AlertChannelDto { Name = "local-th", Enabled = true, EndpointUrlMasked = "https://hooks.th.example/x" },
            new AlertChannelDto { Name = "mystery", Enabled = true, EndpointUrlMasked = "https://hooks.unknown.example/x" },
            new AlertChannelDto { Name = "off", Enabled = false, EndpointUrlMasked = "https://anything.example" }).Check();

        Assert.Equal("cross-region", check.Destinations.Single(d => d.Source == "ai-provider").Status);
        Assert.Equal("cross-region", check.Destinations.Single(d => d.Source == "alert-channel:soc-slack").Status);   // wildcard host match
        Assert.Equal("ok", check.Destinations.Single(d => d.Source == "alert-channel:local-th").Status);
        Assert.Equal("unclassified", check.Destinations.Single(d => d.Source == "alert-channel:mystery").Status);
        Assert.DoesNotContain(check.Destinations, d => d.Source == "alert-channel:off");
        Assert.Equal(3, check.Warnings);
        Assert.Contains("DPIA", check.Destinations.Single(d => d.Source == "ai-provider").Guidance, StringComparison.Ordinal);
        Assert.NotEmpty(check.OrganizationalObligations);
    }

    [Theory]
    [InlineData("http://[fd00::1]:11434")]
    [InlineData("http://[fe80::1]:11434")]
    [InlineData("http://10.1.2.3:11434")]
    public void Private_IPv4_And_IPv6_Endpoints_Are_Local(string url)
        => Assert.Equal("local", Service(new() { ["Siem:Residency:HomeRegion"] = "TH" }, url).Check().Destinations.Single().Region);

    [Fact]
    public void A_Local_Ai_Endpoint_Stays_In_Region()
    {
        var check = Service(new() { ["Siem:Residency:HomeRegion"] = "TH" }).Check();
        Assert.Equal("local", check.Destinations.Single().Region);
        Assert.Equal(0, check.Warnings);
    }

    [Fact]
    public async Task The_Rollup_Carries_Only_Allowlisted_Aggregates_And_Keyed_Actor_Counts()
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var now = Noon;
        await storage.AppendEntryAsync(new TumLogEntry { EventName = "AUTH.FAILED", Severity = "High", Category = LogCategory.SecurityThreat, UserId = "somchai", ClientIp = "203.0.113.77", PayloadSanitized = "login failed for somchai", TimestampUtc = now.AddMinutes(-5) });
        await storage.AppendEntryAsync(new TumLogEntry { EventName = "AUTH.FAILED", Severity = "High", Category = LogCategory.SecurityThreat, UserId = "somchai", ClientIp = "203.0.113.77", PayloadSanitized = "again", TimestampUtc = now.AddMinutes(-4) });
        await storage.AppendEntryAsync(new TumLogEntry { EventName = "HTTP.REQUEST", Severity = "custom-sev", ClientIp = "198.51.100.8", PiiRedactedCount = 2, TimestampUtc = now.AddMinutes(-3) });

        var rollup = await Service(new() { ["Siem:Residency:HomeRegion"] = "TH", ["Siem:Residency:RollupSalt"] = "th-region-salt-0123456789" }).BuildRollupAsync(7);

        var today = Assert.Single(rollup.Days, d => d.Date == DateOnly.FromDateTime(now.UtcDateTime));
        Assert.Equal(3, today.Events);
        Assert.Equal(2, today.SecurityThreats);
        Assert.Equal(2, today.PiiRedactions);
        Assert.Equal(3, today.UniqueActors);                                     // somchai, 203.0.113.77, 198.51.100.8
        Assert.Equal(1, today.BySeverity["Other"]);                              // free-form severity never crosses as-is
        Assert.True(rollup.Complete);                                             // a small ledger is read whole
        Assert.Equal(3, rollup.EntriesSampled);

        string json = JsonSerializer.Serialize(rollup);
        foreach (string identity in new[] { "somchai", "203.0.113.77", "198.51.100.8", "login failed", "custom-sev" })
        {
            Assert.DoesNotContain(identity, json, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task No_Region_Salt_Means_No_Rollup()
        => await Assert.ThrowsAsync<InvalidOperationException>(() => Service(new() { ["Siem:Residency:HomeRegion"] = "TH" }).BuildRollupAsync(7));

    private async Task<ITamperProofLogStorage> SeedAsync()
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        for (int i = 0; i < 6; i++)
        {
            await storage.AppendEntryAsync(new TumLogEntry { EventName = "AUTH.FAILED", Severity = "High", Category = LogCategory.SecurityThreat, UserId = "somchai", ClientIp = "203.0.113.77", PayloadSanitized = "login failed for somchai", TimestampUtc = Noon.AddMinutes(-10 + i) });
        }

        await storage.AppendEntryAsync(new TumLogEntry { EventName = "AUTH.FAILED", Severity = "Critical", Category = LogCategory.SecurityThreat, UserId = "rare-user", ClientIp = "198.51.100.9", TimestampUtc = Noon.AddMinutes(-1) });
        return storage;
    }

    [Fact]
    public async Task Pushdown_Returns_Only_Counts_And_Withholds_Small_Buckets()
    {
        await SeedAsync();
        var service = Service(new() { ["Siem:Residency:HomeRegion"] = "TH" });
        var result = await service.PushdownAsync("event:AUTH.FAILED", 1);

        Assert.Equal(7, result.Total);
        Assert.Equal(6, result.BySeverity["High"]);
        Assert.False(result.BySeverity.ContainsKey("Critical"));                  // one event: withheld
        Assert.Contains("severity:Critical", result.Suppressed);
        Assert.Equal(7, result.ByCategory[nameof(LogCategory.SecurityThreat)]);

        string json = JsonSerializer.Serialize(result);
        foreach (string identity in new[] { "somchai", "rare-user", "203.0.113.77", "198.51.100.9", "login failed" })
        {
            Assert.DoesNotContain(identity, json, StringComparison.Ordinal);
        }

        var tiny = await service.PushdownAsync("user:rare-user", 1);
        Assert.Null(tiny.Total);                                                  // under the minimum, even the total is withheld
        Assert.Empty(tiny.BySeverity);
    }

    [Fact]
    public async Task Break_Glass_Needs_A_Justification_And_Is_Recorded_In_Worm_First()
    {
        var storage = await SeedAsync();
        var service = Service(new() { ["Siem:Residency:HomeRegion"] = "TH" });

        await Assert.ThrowsAsync<ArgumentException>(() => service.BreakGlassAsync(new ResidencyBreakGlassRequest { Query = "*", Justification = "because" }, "auditor"));
        Assert.DoesNotContain(await storage.GetRecentEntriesAsync(50), e => e.EventName == "RESIDENCY.BREAK_GLASS");

        var result = await service.BreakGlassAsync(new ResidencyBreakGlassRequest { Query = "user:rare-user", Justification = "Incident INC-42 requires raw events for the regulator" }, "auditor");

        Assert.Equal(1, result.Returned);
        Assert.Equal("rare-user", result.Events.Single().UserId);
        var audit = Assert.Single(await storage.GetRecentEntriesAsync(50), e => e.EventName == "RESIDENCY.BREAK_GLASS");
        Assert.Equal(result.AuditLogId, audit.LogId);
        Assert.Equal("auditor", audit.UserId);
        Assert.Contains("INC-42", audit.PayloadSanitized, StringComparison.Ordinal);
        Assert.Contains("user:rare-user", audit.PayloadSanitized, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Runtime_Monitor_Alerts_Once_Per_New_Cross_Region_Destination()
    {
        var settings = new Dictionary<string, string?> { ["Siem:Residency:HomeRegion"] = "TH", ["Siem:Residency:DestinationRegions:api.openai.com"] = "US" };
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var monitor = new ResidencyRuntimeMonitor(Service(settings, "https://api.openai.com/v1"), storage, new ConfigurationBuilder().AddInMemoryCollection(settings).Build());

        Assert.Single(await monitor.ScanAsync());
        Assert.Empty(await monitor.ScanAsync());                                  // still open: no repeat alert
        var entry = Assert.Single(await storage.GetRecentEntriesAsync(50), e => e.EventName == "RESIDENCY.DESTINATION_CROSS_REGION");
        Assert.Equal("Critical", entry.Severity);

        var unset = new ResidencyRuntimeMonitor(Service(new(), "https://api.openai.com/v1"), storage, new ConfigurationBuilder().Build());
        Assert.Empty(await unset.ScanAsync());                                    // no home region: nothing to compare
    }
}
