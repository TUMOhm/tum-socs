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
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Executive, IT ops and technical layouts render from the same telemetry; the executive layout has no SOC jargon.</summary>
public sealed class PersonaReportTests : IAsyncLifetime
{
    private static readonly string[] Jargon = ["sigma", "mitre", "att&ck", "cve-", "kev", "ioc", "cvss", "t1", "siem", "worm", "ledger hash"];

    private sealed class StubKev(KevUrgentQueueResponse queue) : IKevPrioritizerService
    {
        public Task<KevSyncResult> SyncAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public KevSyncResult Import(string kevJson) => throw new NotSupportedException();
        public KevUrgentQueueResponse GetUrgentQueue() => queue;
    }

    private sealed class StubFleet(List<AgentSummaryDto> agents) : IAgentFleetService
    {
        public AgentFleetSummaryResponse GetFleetSummary() => new() { Agents = agents, TotalAgents = agents.Count };
        public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null) => throw new NotSupportedException();
        public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request) => throw new NotSupportedException();
        public bool DeleteAgent(string agentId) => throw new NotSupportedException();
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "persona_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_persona",
            ["Siem:Kev:SyncEnabled"] = "false",
            ["Auth:SigningKey"] = "persona-report-signing-key-32-bytes-minimum!!!!",
            ["Auth:AdminPassword"] = "PersonaAdmin!2026",
            ["Auth:AuditorPassword"] = "PersonaAudit!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(PersonaReportController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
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

    [Fact]
    public async Task One_Telemetry_Set_Renders_Executive_ItOps_And_Technical_Layouts()
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var now = DateTimeOffset.UtcNow;
        for (int i = 0; i < 25; i++)
        {
            await storage.AppendEntryAsync(new TumLogEntry { EventName = "HTTP.REQUEST", Severity = "High", Category = LogCategory.SecurityThreat, ClientIp = "203.0.113.5", PayloadSanitized = $"GET /?q=UNION SELECT {i}", TimestampUtc = now.AddDays(-1) });
        }

        for (int i = 0; i < 10; i++)
        {
            await storage.AppendEntryAsync(new TumLogEntry { EventName = "HTTP.REQUEST", Severity = "High", Category = LogCategory.SecurityThreat, ClientIp = "203.0.113.6", PayloadSanitized = "probe", TimestampUtc = now.AddDays(-40) });
        }

        var rules = _app.Services.GetRequiredService<ISigmaRuleEngine>();
        rules.RegisterRule(new SigmaRule
        {
            Id = "persona-sqli", Title = "SQLi", Level = SigmaRuleLevel.High, Tags = ["attack.initial_access", "attack.t1190"],
            Selections = new() { ["selection"] = new() { ["PayloadSanitized|contains"] = ["UNION SELECT"] } }, Condition = "selection"
        });

        DateOnly today = DateOnly.FromDateTime(now.UtcDateTime);
        var kev = new KevUrgentQueueResponse
        {
            AffectedHostCount = 2, OverdueCount = 3,
            Items =
            [
                new KevUrgentItem { AgentId = "a-pay", Hostname = "pay-01", CveId = "CVE-2026-1111", PackageName = "openssl", InstalledVersion = "3.0.1", FixedVersion = "3.0.9", DueDate = today.AddDays(-3), Overdue = true, KnownRansomwareUse = true },
                new KevUrgentItem { AgentId = "a-wiki", Hostname = "wiki-01", CveId = "CVE-2026-2222", PackageName = "curl", InstalledVersion = "8.0", FixedVersion = "8.9", DueDate = today.AddDays(10) },
            ]
        };
        var fleet = new StubFleet(
        [
            new() { AgentId = "a-pay", Hostname = "pay-01", AgentGroup = "payments-prod", Status = AgentStatusValues.Active },
            new() { AgentId = "a-wiki", Hostname = "wiki-01", AgentGroup = "default", Status = AgentStatusValues.Disconnected },
        ]);

        var report = await new PersonaReportService(storage, new StubKev(kev), fleet, rules).BuildAsync(30);

        // Executive: 7 KPIs, traffic lights, trend vs the previous 30 days, decisions for red ones, no jargon.
        Assert.Equal(7, report.Executive.Kpis.Count);
        var alerts = report.Executive.Kpis.Single(k => k.Key == "serious-alerts");
        Assert.Equal(25, alerts.Value);
        Assert.Equal(10, alerts.PreviousValue);
        Assert.Equal(150, alerts.TrendPercent);
        Assert.Equal(ReportStatus.Red, alerts.Status);
        Assert.Equal(ReportStatus.Red, report.Executive.Kpis.Single(k => k.Key == "overdue-patches").Status);
        Assert.Equal(ReportStatus.Red, report.Executive.Kpis.Single(k => k.Key == "monitoring-coverage").Status);   // 50%
        Assert.Contains(report.Executive.DecisionsRequired, d => d.Contains("emergency maintenance", StringComparison.Ordinal));
        string executiveText = string.Join(" ", report.Executive.Brief.Concat(report.Executive.DecisionsRequired).Append(report.Executive.Headline)
            .Concat(report.Executive.Kpis.SelectMany(k => new[] { k.Label, k.Meaning }))).ToLowerInvariant();
        Assert.All(Jargon, j => Assert.DoesNotContain(j, executiveText, StringComparison.Ordinal));
        Assert.Contains(report.Executive.Brief, b => b.Contains("revenue, factory or personal-data", StringComparison.Ordinal));

        // IT ops: the revenue asset with an overdue ransomware fix comes first, with a dated checklist.
        var first = report.ItOps.Assets[0];
        Assert.Equal("pay-01", first.Hostname);
        Assert.Equal("Revenue", first.BusinessArea);
        Assert.True(first.Overdue);
        Assert.Contains("openssl 3.0.1 -> 3.0.9", first.Checklist[0], StringComparison.Ordinal);
        Assert.Equal("Internal", report.ItOps.Assets[1].BusinessArea);

        // Technical appendix: raw rule ids, techniques and WORM hashes for the window's serious events.
        Assert.True(report.Technical.LedgerChainIntact);
        Assert.Equal(25, report.Technical.Findings.Count);
        Assert.All(report.Technical.Findings, f =>
        {
            Assert.Contains("persona-sqli", f.SigmaRuleIds);
            Assert.False(string.IsNullOrEmpty(f.TamperProofHash));
        });
    }

    [Theory]
    [InlineData("payments-prod", "Revenue")]
    [InlineData("hr-portal", "Personal data")]
    [InlineData("factory", "Factory")]
    [InlineData("remote-workstations", "Internal")]          // "ot" inside "remote" is not a factory
    [InlineData("shared-tools", "Internal")]                 // "hr" inside "shared" is not personal data
    public async Task Business_Areas_Match_Whole_Group_Tokens(string group, string area)
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var kev = new KevUrgentQueueResponse { AffectedHostCount = 1, Items = [new KevUrgentItem { AgentId = "a1", Hostname = "h1", CveId = "CVE-2026-1", PackageName = "p", InstalledVersion = "1", DueDate = DateOnly.FromDateTime(DateTime.UtcNow) }] };
        var fleet = new StubFleet([new() { AgentId = "a1", Hostname = "h1", AgentGroup = group, Status = AgentStatusValues.Active }]);

        var report = await new PersonaReportService(storage, new StubKev(kev), fleet, _app.Services.GetRequiredService<ISigmaRuleEngine>()).BuildAsync(30);

        Assert.Equal(area, Assert.Single(report.ItOps.Assets).BusinessArea);
    }

    [Fact]
    public async Task Only_Personal_Data_Leaks_Count_And_Trends_Are_Withheld_Without_Full_History()
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var now = DateTimeOffset.UtcNow;
        await storage.AppendEntryAsync(new TumLogEntry { EventName = "HTTP.RESPONSE", TimestampUtc = now.AddHours(-1), OutboundLeaks =
        [
            new OutboundLeakDetection { LeakType = OutboundLeakType.PiiLeakagePrevented },
            new OutboundLeakDetection { LeakType = OutboundLeakType.DatabaseErrorSuppressed },
        ] });
        for (int i = 0; i < 5; i++)
        {
            await storage.AppendEntryAsync(new TumLogEntry { EventName = "HTTP.REQUEST", Severity = "High", TimestampUtc = now.AddMinutes(-i) });
        }

        var kev = new KevUrgentQueueResponse();
        var fleet = new StubFleet([]);
        var rules = _app.Services.GetRequiredService<ISigmaRuleEngine>();

        var full = await new PersonaReportService(storage, new StubKev(kev), fleet, rules).BuildAsync(30);
        var coverage = full.Executive.Kpis.Single(k => k.Key == "monitoring-coverage");
        Assert.Equal(ReportStatus.Amber, coverage.Status);                       // nothing enrolled is not "100% covered"
        Assert.Equal("None enrolled", coverage.Display);
        Assert.Equal(1, full.Executive.Kpis.Single(k => k.Key == "data-leaks-caught").Value);
        Assert.True(full.Technical.SampleCoversBothPeriods);

        // A storage window of 3 entries can't reach back over the previous 30 days: no trend is claimed.
        var partial = await new PersonaReportService(storage, new StubKev(kev), fleet, rules, logOptions: new TumLogOptions { RecentEntryCacheSize = 3 }).BuildAsync(30);
        Assert.False(partial.Technical.SampleCoversBothPeriods);
        Assert.Equal(3, partial.Technical.EntriesSampled);
        Assert.Null(partial.Executive.Kpis.Single(k => k.Key == "serious-alerts").PreviousValue);
        Assert.Contains(partial.Executive.Brief, b => b.Contains("no comparison", StringComparison.Ordinal));
    }

    /// <summary>A ledger whose verified snapshot is fixed (a full window plus the ledger's real total).</summary>
    public class FixedSnapshotLedger : System.Reflection.DispatchProxy
    {
        public LedgerVerificationSnapshot Snapshot { get; set; } = null!;

        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(ITamperProofLogStorage.VerifyChainWithRecentEntriesAsync)
                ? Task.FromResult(Snapshot)
                : throw new NotSupportedException(targetMethod.Name);
    }

    [Fact]
    public async Task A_Full_Window_Is_Not_Coverage_Even_With_One_Old_Timestamp()
    {
        var now = DateTimeOffset.UtcNow;
        var entries = Enumerable.Range(0, 3).Select(i => new TumLogEntry { EventName = "X", Severity = "High", TimestampUtc = now.AddMinutes(-i) })
            .Append(new TumLogEntry { EventName = "X", Severity = "High", TimestampUtc = now.AddDays(-90) })   // backdated
            .ToList();
        var ledger = System.Reflection.DispatchProxy.Create<ITamperProofLogStorage, FixedSnapshotLedger>();
        ((FixedSnapshotLedger)(object)ledger).Snapshot = new LedgerVerificationSnapshot(true, entries, TotalEntryCount: 5_000);

        var report = await new PersonaReportService(ledger, new StubKev(new KevUrgentQueueResponse()), new StubFleet([]),
            _app!.Services.GetRequiredService<ISigmaRuleEngine>(), logOptions: new TumLogOptions { RecentEntryCacheSize = 4 }).BuildAsync(30);

        Assert.False(report.Technical.SampleCoversBothPeriods);
        Assert.Null(report.Executive.Kpis.Single(k => k.Key == "serious-alerts").PreviousValue);
        Assert.Contains(report.Executive.Brief, b => b.Contains("no comparison", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_Report_Endpoint_Is_Readable_With_Compliance_Read()
    {
        using var client = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        var login = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "auditor", Password = "PersonaAudit!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

        var response = await client.GetAsync("/api/reports/persona?days=7");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var report = await response.Content.ReadFromJsonAsync<PersonaReportResponse>();
        Assert.Equal(7, report!.WindowDays);
        Assert.Equal(7, report.Executive.Kpis.Count);
    }
}
