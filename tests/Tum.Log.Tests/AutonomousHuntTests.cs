// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Built-in hunts over the query store: history beyond the recent window, H1/H2 campaigns, no autonomous action.</summary>
public sealed class AutonomousHuntTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 2, 10, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "hunt_" + Guid.NewGuid().ToString("N"));
    private readonly List<TumLogEntry> _events = new();
    private readonly PagingStore _store;
    private readonly RecordingContainment _containment = new();

    public AutonomousHuntTests()
    {
        Directory.CreateDirectory(_dir);
        _store = new PagingStore(_events);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    /// <summary>A query store over a list, using the real query engine, recording the pages asked for.</summary>
    private sealed class PagingStore(List<TumLogEntry> events) : ILogQueryStore
    {
        private readonly EventQueryEngine _engine = new();
        public List<int> Offsets { get; } = new();
        public bool Fail { get; set; }

        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            if (Fail)
            {
                throw new LogStoreUnavailableException("ClickHouse query failed (503).");
            }

            Offsets.Add(request.Offset);
            var result = _engine.ExecuteQuery(events, request);
            result.Backend = "ClickHouse";
            return Task.FromResult(result);
        }
    }

    /// <summary>Records proposals; nothing is ever approved or executed by the hunt.</summary>
    private sealed class RecordingContainment : IContainmentApprovalService
    {
        public List<ContainmentProposalDto> Registered { get; } = new();
        public int Decisions { get; private set; }
        public bool FailNext { get; set; }

        public Task<AiThreatAnalysisResponse> RegisterAsync(AiThreatAnalysisResponse analysis, string? requestedBy, CancellationToken cancellationToken = default)
        {
            if (FailNext)
            {
                FailNext = false;
                throw new IOException("ledger unavailable");
            }

            var withIds = analysis.ContainmentProposals.Select(p => p with { Id = Guid.NewGuid().ToString("N"), Status = ContainmentStatuses.Pending, RequestedBy = requestedBy }).ToList();
            Registered.AddRange(withIds);
            return Task.FromResult(analysis with { ContainmentProposals = withIds });
        }

        public IReadOnlyList<ContainmentProposalDto> List(string? status = null) => Registered;
        public Task<ContainmentProposalDto> ApproveAsync(string id, string actor, string justification, CancellationToken cancellationToken = default) { Decisions++; throw new InvalidOperationException(); }
        public Task<ContainmentProposalDto> RejectAsync(string id, string actor, string justification, CancellationToken cancellationToken = default) { Decisions++; throw new InvalidOperationException(); }
    }

    private AutonomousHuntService Service() => new(_store, _containment, Path.Combine(_dir, "hunt_runs.jsonl"));

    private static TumLogEntry Web(DateTimeOffset at, string host, string path, long bytes) => new()
    {
        TimestampUtc = at, EventName = "HTTP.REQUEST", HttpMethod = "POST", RequestPath = path, StatusCode = 200, ClientIp = "198.51.100.20",
        Attributes = new() { [TumLogAttributes.Hostname] = host, [TumLogAttributes.BytesReceived] = bytes.ToString(System.Globalization.CultureInfo.InvariantCulture) }
    };

    private static TumLogEntry Allow(DateTimeOffset at, string host, string dst) => new()
    {
        TimestampUtc = at, EventName = "FIREWALL.ALLOW", ClientIp = "10.0.0.5",
        Attributes = new() { [TumLogAttributes.Hostname] = host, [TumLogAttributes.DestinationIp] = dst, [TumLogAttributes.DestinationPort] = "443" }
    };

    /// <summary>Background noise: more events than the 800-entry recent window, all before the campaign.</summary>
    private void Noise(int count)
    {
        for (int i = 0; i < count; i++)
        {
            _events.Add(Allow(T0.AddHours(-5).AddSeconds(i), "web-01", "93.184.216.34"));   // a common destination
        }
    }

    [Fact]
    public async Task H1_Finds_An_Upload_Followed_By_Egress_To_A_Rare_Destination_Beyond_The_Recent_Window()
    {
        Noise(2_500);
        _events.Add(Web(T0, "web-01", "/wp-content/uploads/x.php", 4_000_000));
        _events.Add(Allow(T0.AddMinutes(4), "web-01", "185.220.101.77"));                 // rare, in time: the campaign
        _events.Add(Allow(T0.AddMinutes(4), "web-01", "93.184.216.34"));               // common destination: not a lead
        _events.Add(Allow(T0.AddMinutes(30), "web-01", "185.220.101.88"));                // rare but too late
        _events.Add(Allow(T0.AddMinutes(4), "web-02", "185.220.101.99"));                 // another host
        _events.Add(Web(T0.AddMinutes(1), "web-03", "/upload.php", 2_000));           // small POST: not oversized
        _events.Add(Allow(T0.AddMinutes(2), "web-03", "185.220.101.55"));

        var run = await Service().RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-6), T0.AddHours(1), "manual", "analyst");

        var finding = Assert.Single(run.Findings);
        Assert.Equal("185.220.101.77", finding.Entity);
        Assert.Equal("completed", run.Status);
        Assert.True(run.EventsScanned > 800);                                          // history, not the recent window
        Assert.Contains(2_000, _store.Offsets);                                        // paged through the store

        var proposal = Assert.Single(_containment.Registered);
        Assert.Equal((ContainmentActionKinds.BlockIndicator, "185.220.101.77", ContainmentStatuses.Pending), (proposal.Action, proposal.Target, proposal.Status));
        Assert.Equal(proposal.Id, finding.ProposedContainmentId);
        Assert.Equal(0, _containment.Decisions);                                       // nothing approved or executed
    }

    [Fact]
    public async Task H1_Counts_Every_Allow_For_Rarity_In_One_Spelling_And_Ignores_Non_Global_Addresses()
    {
        _events.Add(Web(T0, "web-01", "/x.php", 2_000_000));
        _events.Add(Allow(T0.AddMinutes(1), "web-01", "185.220.101.10"));
        _events.Add(new TumLogEntry { TimestampUtc = T0.AddMinutes(-30), EventName = "FIREWALL.ALLOW", Attributes = new() { [TumLogAttributes.DestinationIp] = "185.220.101.10" } });   // no host name
        _events.Add(new TumLogEntry { TimestampUtc = T0.AddMinutes(-20), EventName = "FIREWALL.ALLOW", Attributes = new() { [TumLogAttributes.DestinationIp] = "::ffff:185.220.101.10" } });
        _events.Add(Allow(T0.AddMinutes(2), "web-01", "100.64.0.1"));        // shared address space (CGNAT): not public egress

        var run = await Service().RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0.AddHours(1), "manual", null);

        Assert.Empty(run.Findings);   // seen 3x across spellings and hosts: common, not rare
        Assert.Empty(_containment.Registered);
    }

    [Fact]
    public async Task A_Failed_Proposal_Does_Not_Block_The_Next_Run_From_Proposing()
    {
        _events.Add(Web(T0, "web-01", "/x.php", 2_000_000));
        _events.Add(Allow(T0.AddMinutes(2), "web-01", "185.220.101.77"));
        var service = Service();
        _containment.FailNext = true;

        await Assert.ThrowsAsync<IOException>(() => service.RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0.AddHours(1), "schedule", null));
        var failed = Assert.Single(service.ListRuns());   // the failed run is audited before the error propagates
        Assert.Equal(("failed", "ledger unavailable"), (failed.Status, failed.Error));
        var retry = await service.RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0.AddHours(1), "schedule", null);

        Assert.NotNull(Assert.Single(retry.Findings).ProposedContainmentId);
    }

    [Fact]
    public async Task A_Run_That_Cannot_Be_Written_Says_So()
    {
        string asDirectory = Path.Combine(_dir, "runs-dir");
        Directory.CreateDirectory(asDirectory);   // the audit path is a directory: the append fails
        var run = await new AutonomousHuntService(_store, _containment, asDirectory).RunAsync(HuntTemplates.OutageAuthBurst, T0.AddHours(-1), T0, "manual", null);

        Assert.Equal("completed", run.Status);
        Assert.False(run.AuditPersisted);
        Assert.True((await Service().RunAsync(HuntTemplates.OutageAuthBurst, T0.AddHours(-1), T0, "manual", null)).AuditPersisted);
    }

    [Fact]
    public async Task H1_Proposes_A_Block_Once_A_Day_Per_Destination()
    {
        _events.Add(Web(T0, "web-01", "/api/upload.jsp", 2_000_000));
        _events.Add(Allow(T0.AddMinutes(2), "web-01", "185.220.101.77"));
        var service = Service();

        var first = await service.RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0.AddHours(1), "schedule", null);
        var second = await service.RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0.AddHours(1), "schedule", null);

        Assert.NotNull(Assert.Single(first.Findings).ProposedContainmentId);
        Assert.Null(Assert.Single(second.Findings).ProposedContainmentId);
        Assert.Single(_containment.Registered);
    }

    [Fact]
    public async Task H2_Finds_An_Auth_Burst_During_An_Outage_With_The_OAuth_Anomalies_Around_It()
    {
        for (int i = 0; i < 288; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddDays(-1).AddMinutes(i * 5), EventName = "AUTH.FAILED", UserId = "u" + (i % 7) });   // ~1 per bucket baseline
        }

        _events.Add(new TumLogEntry { TimestampUtc = T0, EventName = "CLOUD.SERVICE.OUTAGE", ApplicationName = "MicrosoftGraph", PayloadSanitized = "Exchange Online outage" });
        for (int i = 0; i < 40; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddMinutes(20).AddSeconds(i), EventName = "AUTH.FAILED", UserId = "victim" + i });
        }

        _events.Add(new TumLogEntry { TimestampUtc = T0.AddMinutes(25), EventName = "OAUTH.CONSENT.GRANTED", PayloadSanitized = "oauth consent to unverified app" });

        var run = await Service().RunAsync(HuntTemplates.OutageAuthBurst, T0.AddHours(-1), T0.AddHours(2), "manual", "analyst");

        var finding = Assert.Single(run.Findings);
        Assert.Equal("MicrosoftGraph", finding.Entity);
        Assert.Contains("1 OAuth/phishing", finding.Summary, StringComparison.Ordinal);
        Assert.True(finding.EvidenceLogIds.Count > 10);
        Assert.Empty(_containment.Registered);                                         // H2 only reports
    }

    [Fact]
    public async Task H2_Ignores_A_Burst_In_The_Gap_Between_Two_Outages_And_Keeps_Burst_Evidence()
    {
        for (int i = 0; i < 288; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddDays(-1).AddMinutes(i * 5), EventName = "AUTH.FAILED" });
        }

        for (int i = 0; i < 60; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddSeconds(i), EventName = "CLOUD.SERVICE.OUTAGE", ApplicationName = "MicrosoftGraph", PayloadSanitized = "outage" });
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddHours(8).AddSeconds(i), EventName = "CLOUD.SERVICE.OUTAGE", ApplicationName = "MicrosoftGraph", PayloadSanitized = "outage" });
        }

        for (int i = 0; i < 40; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddHours(4).AddSeconds(i), EventName = "AUTH.FAILED" });   // noon: in neither window
        }

        var quiet = await Service().RunAsync(HuntTemplates.OutageAuthBurst, T0.AddHours(-1), T0.AddHours(10), "manual", null);
        Assert.Empty(quiet.Findings);

        for (int i = 0; i < 40; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddHours(8).AddMinutes(20).AddSeconds(i), EventName = "AUTH.FAILED" });
        }

        var finding = Assert.Single((await Service().RunAsync(HuntTemplates.OutageAuthBurst, T0.AddHours(-1), T0.AddHours(10), "manual", null)).Findings);
        var failures = _events.Where(e => e.EventName == "AUTH.FAILED").Select(e => e.LogId).ToHashSet();
        Assert.Contains(finding.EvidenceLogIds, failures.Contains);   // burst evidence present despite 60 outage signals
        Assert.True(finding.EvidenceLogIds.Count <= 50);
    }

    [Fact]
    public void Scheduled_Windows_Overlap_Per_Template_And_Leave_No_Gap_After_A_Slow_Pass()
    {
        var worker = new AutonomousHuntWorker(Service(), TimeSpan.FromMinutes(15), Microsoft.Extensions.Logging.Abstractions.NullLogger<AutonomousHuntWorker>.Instance);

        Assert.Equal(T0.AddMinutes(-25), worker.WindowStart(HuntTemplates.WebUploadThenRareEgress, T0, null));
        Assert.Equal(T0.AddMinutes(-15).AddHours(-2.5), worker.WindowStart(HuntTemplates.OutageAuthBurst, T0, null));
        // The previous pass ended 40 minutes ago (it ran long): start from there, minus the overlap.
        Assert.Equal(T0.AddMinutes(-50), worker.WindowStart(HuntTemplates.WebUploadThenRareEgress, T0, T0.AddMinutes(-40)));
    }

    [Fact]
    public async Task H2_Does_Not_Count_Failures_Just_Before_The_Outage_Window()
    {
        for (int i = 0; i < 288; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddDays(-1).AddMinutes(i * 5), EventName = "AUTH.FAILED" });
        }

        _events.Add(new TumLogEntry { TimestampUtc = T0.AddMinutes(62), EventName = "CLOUD.SERVICE.OUTAGE", ApplicationName = "MicrosoftGraph", PayloadSanitized = "outage" });
        for (int i = 0; i < 40; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddMinutes(30).AddSeconds(i), EventName = "AUTH.FAILED" });   // window opens at +32 min
        }

        Assert.Empty((await Service().RunAsync(HuntTemplates.OutageAuthBurst, T0, T0.AddHours(3), "manual", null)).Findings);
    }

    [Fact]
    public async Task A_Run_That_Fails_After_A_Proposal_Records_The_Finding_It_Already_Made()
    {
        _events.Add(Web(T0, "web-01", "/x.php", 2_000_000));
        _events.Add(Allow(T0.AddMinutes(2), "web-01", "185.220.101.71"));
        _events.Add(Web(T0, "web-02", "/y.php", 2_000_000));
        _events.Add(Allow(T0.AddMinutes(2), "web-02", "185.220.101.72"));
        var containment = new FailSecond();
        var service = new AutonomousHuntService(_store, containment, Path.Combine(_dir, "runs.jsonl"));

        await Assert.ThrowsAsync<IOException>(() => service.RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0.AddHours(1), "manual", null));

        var failed = Assert.Single(service.ListRuns());
        var kept = Assert.Single(failed.Findings);
        Assert.Equal(containment.FirstId, kept.ProposedContainmentId);   // the accepted proposal is in the audit trail
    }

    private sealed class FailSecond : IContainmentApprovalService
    {
        private int _calls;
        public string? FirstId { get; private set; }

        public Task<AiThreatAnalysisResponse> RegisterAsync(AiThreatAnalysisResponse analysis, string? requestedBy, CancellationToken cancellationToken = default)
        {
            if (++_calls == 2)
            {
                throw new IOException("ledger unavailable");
            }

            FirstId = Guid.NewGuid().ToString("N");
            return Task.FromResult(analysis with { ContainmentProposals = analysis.ContainmentProposals.Select(p => p with { Id = FirstId }).ToList() });
        }

        public IReadOnlyList<ContainmentProposalDto> List(string? status = null) => Array.Empty<ContainmentProposalDto>();
        public Task<ContainmentProposalDto> ApproveAsync(string id, string actor, string justification, CancellationToken cancellationToken = default) => throw new InvalidOperationException();
        public Task<ContainmentProposalDto> RejectAsync(string id, string actor, string justification, CancellationToken cancellationToken = default) => throw new InvalidOperationException();
    }

    [Fact]
    public async Task H2_Stays_Quiet_For_An_Outage_Without_A_Burst_And_A_Burst_Without_An_Outage()
    {
        _events.Add(new TumLogEntry { TimestampUtc = T0, EventName = "CLOUD.SERVICE.OUTAGE", ApplicationName = "MicrosoftGraph", PayloadSanitized = "outage" });
        for (int i = 0; i < 40; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddHours(5).AddSeconds(i), EventName = "AUTH.FAILED" });   // hours later
        }

        var run = await Service().RunAsync(HuntTemplates.OutageAuthBurst, T0.AddHours(-1), T0.AddHours(6), "manual", null);
        Assert.Empty(run.Findings);
    }

    [Fact]
    public async Task Runs_Are_Audited_On_Disk_And_A_Store_Outage_Is_Recorded_Not_Hidden()
    {
        _store.Fail = true;
        var failed = await Service().RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0, "schedule", null);
        Assert.Equal("failed", failed.Status);
        Assert.Contains("503", failed.Error, StringComparison.Ordinal);

        var reloaded = Service().ListRuns();   // a new instance reads the audit file
        Assert.Equal(failed.Id, Assert.Single(reloaded).Id);
        Assert.Null(reloaded[0].TenantId);
    }

    [Theory]
    [InlineData("h9-unknown", 1)]
    [InlineData(HuntTemplates.OutageAuthBurst, 0)]
    [InlineData(HuntTemplates.OutageAuthBurst, 8 * 24)]
    public async Task Bad_Requests_Are_Refused(string template, int hours)
        => await Assert.ThrowsAsync<ArgumentException>(() => Service().RunAsync(template, T0, T0.AddHours(hours), "manual", null));

    [Fact]
    public async Task The_Worker_Runs_Every_Template_And_The_Permission_Is_Analyst_Level()
    {
        var service = Service();
        await new AutonomousHuntWorker(service, TimeSpan.FromMinutes(15), Microsoft.Extensions.Logging.Abstractions.NullLogger<AutonomousHuntWorker>.Instance)
            .RunAllOnceAsync(CancellationToken.None);

        Assert.Equal(HuntTemplates.All.OrderBy(t => t), service.ListRuns().Select(r => r.Template).OrderBy(t => t));
        Assert.All(service.ListRuns(), r => Assert.Equal("schedule", r.Trigger));
        var permission = Assert.Single(SiemPermissions.Catalog, p => p.Code == SiemPermissions.HuntingRun);
        Assert.DoesNotContain(Tum.Siem.Domain.Entities.Identity.AdminUserRoles.ComplianceAuditor, permission.DefaultRoles);
    }
}
