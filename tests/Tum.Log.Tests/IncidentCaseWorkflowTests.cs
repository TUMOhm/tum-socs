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
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class IncidentCaseWorkflowTests
{
    private sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow;

        public FakeTimeProvider(DateTimeOffset startUtc) => _utcNow = startUtc.ToUniversalTime();

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);

        public void SetUtcNow(DateTimeOffset utcNow) => _utcNow = utcNow.ToUniversalTime();
    }

    private sealed class RecordingAlertDispatcher : IAlertDispatcher
    {
        public List<AlertNotification> Dispatched { get; } = new();

        public void RegisterChannel(AlertChannelConfig channel) { }

        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Dispatched.Add(alert);
            return Task.FromResult(1);
        }

        public void Dispose() { }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class InMemoryIncidentStoreHarness : IControlPlaneStore
    {
        private readonly Dictionary<string, ControlPlaneIncidentRecord> _incidents = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ControlPlaneSettingRecord> _settings = new(StringComparer.OrdinalIgnoreCase);

        public string BackendName => ControlPlanePersistenceOptions.PostgresBackendName;
        public Task EnsureSchemaAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);
        public IReadOnlyList<ControlPlaneUserRecord> LoadUsers() => Array.Empty<ControlPlaneUserRecord>();
        public void UpsertUser(ControlPlaneUserRecord user) { }
        public bool DeleteUser(string username) => false;
        public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc) => Array.Empty<ControlPlaneRevokedTokenRecord>();
        public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token) { }
        public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc) => 0;
        public ControlPlaneSettingRecord? LoadSettingJson(string settingKey)
            => _settings.TryGetValue(settingKey, out var value) ? value : null;
        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc)
            => _settings[settingKey] = new ControlPlaneSettingRecord
            {
                SettingKey = settingKey,
                SettingValueJson = jsonValue,
                UpdatedBy = updatedBy,
                UpdatedAtUtc = updatedAtUtc
            };
        public ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default") => null;
        public void UpsertAiConfig(ControlPlaneAiConfigRecord config) { }
        public void AppendAiHistory(ControlPlaneAiHistoryRecord entry) { }
        public IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50) => Array.Empty<ControlPlaneAiHistoryRecord>();
        public IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels() => Array.Empty<ControlPlaneAlertChannelRecord>();
        public void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel) { }
        public bool DeleteAlertChannel(string channelId) => false;
        public IReadOnlyList<ControlPlaneAgentRecord> LoadAgents() => Array.Empty<ControlPlaneAgentRecord>();
        public void UpsertAgent(ControlPlaneAgentRecord agent) { }
        public bool DeleteAgent(string agentId) => false;
        public IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents() => _incidents.Values.ToList();
        public void UpsertIncident(ControlPlaneIncidentRecord incident) => _incidents[incident.IncidentId] = incident;
        public bool DeleteIncident(string incidentId) => _incidents.Remove(incidentId);
    }

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        if (Directory.Exists(dir))
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    // =========================================================================
    // 1. Transition Matrix (Valid & Invalid) + Resolution Reason Code Required
    // =========================================================================

    [Theory]
    [InlineData("open", "investigating", true)]
    [InlineData("new", "investigating", true)]
    [InlineData("investigating", "resolved", true)]
    [InlineData("investigating", "false_positive", true)]
    [InlineData("investigating", "FalsePositive", true)]
    [InlineData("resolved", "investigating", true)]
    [InlineData("false_positive", "investigating", true)]
    [InlineData("open", "resolved", false)]
    [InlineData("open", "false_positive", false)]
    [InlineData("open", "open", false)]
    [InlineData("open", "contained", false)]
    [InlineData("investigating", "open", false)]
    [InlineData("investigating", "investigating", false)]
    [InlineData("investigating", "contained", false)]
    [InlineData("resolved", "open", false)]
    [InlineData("resolved", "false_positive", false)]
    [InlineData("resolved", "resolved", false)]
    [InlineData("false_positive", "open", false)]
    [InlineData("false_positive", "resolved", false)]
    [InlineData("false_positive", "false_positive", false)]
    public void LifecycleTransitionMatrix_EnforcesEveryValidAndInvalidEdge(string fromStatus, string toStatus, bool expectedAllowed)
    {
        Assert.Equal(expectedAllowed, IncidentWorkflowRules.CanTransition(fromStatus, toStatus));
    }

    [Fact]
    public void TransitionIncident_EnforcesStateMachineReasonRequiredAndReopen()
    {
        string dir = CreateTempDir("inc_lifecycle");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 8, 0, 0, TimeSpan.Zero));
            var svc = new IncidentManagementService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<IncidentManagementService>.Instance,
                clock);

            var created = svc.CreateIncident(new CreateIncidentRequest { Title = "Ransomware Canary", Severity = "Critical" }, "analyst1");
            Assert.Equal("open", created.Status);
            Assert.Equal(["investigating"], created.AllowedNextStatuses);
            Assert.Null(created.AcknowledgedAtUtc);

            // Cannot jump directly from open -> resolved or false_positive
            Assert.Throws<InvalidOperationException>(() =>
                svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
                {
                    TargetStatus = "resolved",
                    ResolutionReasonCode = "remediated"
                }, "analyst1"));

            Assert.Throws<InvalidOperationException>(() =>
                svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
                {
                    TargetStatus = "false_positive",
                    ResolutionReasonCode = "false_positive_rule"
                }, "analyst1"));

            // Valid: open -> investigating
            clock.Advance(TimeSpan.FromMinutes(5));
            var investigating = svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
            {
                TargetStatus = "investigating",
                Note = "Started endpoint isolation triage."
            }, "analyst1")!;
            Assert.Equal("investigating", investigating.Status);
            Assert.Equal(clock.GetUtcNow(), investigating.AcknowledgedAtUtc);
            Assert.Equal(["resolved", "false_positive"], investigating.AllowedNextStatuses);
            Assert.Single(investigating.Notes);
            Assert.Single(investigating.TransitionHistory);

            // Closing without resolution reason code -> rejected
            Assert.Throws<ArgumentException>(() =>
                svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
                {
                    TargetStatus = "resolved"
                }, "analyst1"));

            // Closing with unknown reason code -> rejected
            Assert.Throws<ArgumentException>(() =>
                svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
                {
                    TargetStatus = "resolved",
                    ResolutionReasonCode = "made_up_reason"
                }, "analyst1"));

            // Valid close: investigating -> resolved with reason code + optional note
            clock.Advance(TimeSpan.FromMinutes(20));
            DateTimeOffset ackTime = investigating.AcknowledgedAtUtc!.Value;
            var resolved = svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
            {
                TargetStatus = "resolved",
                ResolutionReasonCode = "remediated",
                Note = "Process terminated and credentials rotated."
            }, "analyst1")!;
            Assert.Equal("resolved", resolved.Status);
            Assert.Equal("remediated", resolved.ResolutionReasonCode);
            Assert.Equal("analyst1", resolved.ResolvedBy);
            Assert.Equal(clock.GetUtcNow(), resolved.ResolvedAtUtc);
            Assert.Equal(["investigating"], resolved.AllowedNextStatuses);
            Assert.Equal(2, resolved.Notes.Count);

            // Invalid from resolved: cannot go to open or false_positive
            Assert.Throws<InvalidOperationException>(() =>
                svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest { TargetStatus = "open" }, "analyst1"));
            Assert.Throws<InvalidOperationException>(() =>
                svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
                {
                    TargetStatus = "false_positive",
                    ResolutionReasonCode = "false_positive_rule"
                }, "analyst1"));

            // Valid reopen: resolved -> investigating (clears resolution metadata, keeps original acknowledgement time)
            clock.Advance(TimeSpan.FromMinutes(10));
            var reopened = svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
            {
                TargetStatus = "investigating",
                Note = "Follow-up alert observed on sibling host."
            }, "lead1")!;
            Assert.Equal("investigating", reopened.Status);
            Assert.Null(reopened.ResolutionReasonCode);
            Assert.Null(reopened.ResolvedAtUtc);
            Assert.Null(reopened.ResolvedBy);
            Assert.Equal(ackTime, reopened.AcknowledgedAtUtc);
            Assert.Equal(3, reopened.Notes.Count);
            Assert.Equal(3, reopened.TransitionHistory.Count);

            // Close as false_positive, then reopen again
            clock.Advance(TimeSpan.FromMinutes(5));
            var fp = svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
            {
                TargetStatus = "FalsePositive",
                ResolutionReasonCode = "false_positive_rule"
            }, "lead1")!;
            Assert.Equal("false_positive", fp.Status);
            Assert.Equal("false_positive_rule", fp.ResolutionReasonCode);
            Assert.Equal(["investigating"], fp.AllowedNextStatuses);

            clock.Advance(TimeSpan.FromMinutes(2));
            var reopenedFromFp = svc.TransitionIncident(created.IncidentId, new TransitionIncidentRequest
            {
                TargetStatus = "investigating"
            }, "lead1")!;
            Assert.Equal("investigating", reopenedFromFp.Status);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 2. Assignment Audit Trail (Users + Tiers L1/L2/L3) & Append-Only Notes
    // =========================================================================

    [Fact]
    public void AssignmentAuditAndAppendOnlyNotes_PersistAcrossRestartInStoreAndJsonModes()
    {
        string dir = CreateTempDir("inc_audit_notes");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero));
            var harness = new InMemoryIncidentStoreHarness();
            var opts = Options.Create(new SiemServerOptions { StorageDirectory = dir });

            var svc1 = new IncidentManagementService(opts, NullLogger<IncidentManagementService>.Instance, clock, harness);
            var inc = svc1.CreateIncident(new CreateIncidentRequest { Title = "Suspicious Kerberoasting", Severity = "High" }, "admin");
            Assert.Empty(inc.AssignmentHistory);

            // Assign to L1 tier + analyst.a
            clock.Advance(TimeSpan.FromMinutes(1));
            var a1 = svc1.AssignIncident(inc.IncidentId, new AssignIncidentRequest
            {
                AssignedTo = "analyst.a",
                AssignedTier = "l1",
                Reason = "Initial triage queue"
            }, "admin")!;
            Assert.Equal("analyst.a", a1.AssignedTo);
            Assert.Equal("L1", a1.AssignedTier);
            Assert.Single(a1.AssignmentHistory);
            Assert.Equal("admin", a1.AssignmentHistory[0].Actor);
            Assert.Null(a1.AssignmentHistory[0].FromAssignee);
            Assert.Equal("analyst.a", a1.AssignmentHistory[0].ToAssignee);
            Assert.Null(a1.AssignmentHistory[0].FromTier);
            Assert.Equal("L1", a1.AssignmentHistory[0].ToTier);

            // Reassign to L2 tier + analyst.b
            clock.Advance(TimeSpan.FromMinutes(4));
            var a2 = svc1.AssignIncident(inc.IncidentId, new AssignIncidentRequest
            {
                AssignedTo = "analyst.b",
                AssignedTier = "L2",
                Reason = "Escalated for AD forensics"
            }, "soc.lead")!;
            Assert.Equal("analyst.b", a2.AssignedTo);
            Assert.Equal("L2", a2.AssignedTier);
            Assert.Equal(2, a2.AssignmentHistory.Count);
            Assert.Equal("soc.lead", a2.AssignmentHistory[1].Actor);
            Assert.Equal("analyst.a", a2.AssignmentHistory[1].FromAssignee);
            Assert.Equal("analyst.b", a2.AssignmentHistory[1].ToAssignee);
            Assert.Equal("L1", a2.AssignmentHistory[1].FromTier);
            Assert.Equal("L2", a2.AssignmentHistory[1].ToTier);
            Assert.Equal("Escalated for AD forensics", a2.AssignmentHistory[1].Reason);

            // Invalid tier rejected
            Assert.Throws<ArgumentException>(() =>
                svc1.AssignIncident(inc.IncidentId, new AssignIncidentRequest { AssignedTier = "L9" }, "admin"));

            // Append-only investigation notes with author + server UTC timestamp
            clock.Advance(TimeSpan.FromMinutes(2));
            var n1 = svc1.AddNote(inc.IncidentId, new AddIncidentNoteRequest { Content = "First note: SPN ticket request observed." }, "analyst.a")!;
            clock.Advance(TimeSpan.FromMinutes(3));
            var n2 = svc1.AddNote(inc.IncidentId, new AddIncidentNoteRequest { Content = "Second note: Confirmed service account compromise." }, "analyst.b")!;
            Assert.Equal(2, n2.Notes.Count);
            Assert.Equal(n1.Notes[0].NoteId, n2.Notes[0].NoteId);
            Assert.Equal("analyst.a", n2.Notes[0].Author);
            Assert.Equal("analyst.b", n2.Notes[1].Author);
            Assert.True(n2.Notes[1].CreatedAtUtc > n2.Notes[0].CreatedAtUtc);

            // Empty or oversized notes rejected
            Assert.Throws<ArgumentException>(() => svc1.AddNote(inc.IncidentId, new AddIncidentNoteRequest { Content = "   " }, "analyst.b"));
            Assert.Throws<ArgumentException>(() => svc1.AddNote(inc.IncidentId, new AddIncidentNoteRequest { Content = new string('x', 4001) }, "analyst.b"));

            // Reload from store harness -> assignment history and notes survive restart
            var svc2 = new IncidentManagementService(opts, NullLogger<IncidentManagementService>.Instance, clock, harness);
            var reloaded = svc2.GetIncident(inc.IncidentId)!;
            Assert.Equal("analyst.b", reloaded.AssignedTo);
            Assert.Equal("L2", reloaded.AssignedTier);
            Assert.Equal(2, reloaded.AssignmentHistory.Count);
            Assert.Equal(2, reloaded.Notes.Count);
            Assert.Equal("First note: SPN ticket request observed.", reloaded.Notes[0].Content);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 3. SLA Math at Exact Boundaries & One-Time Breach Escalation Hook
    // =========================================================================

    [Fact]
    public void SlaCalculator_ExactBoundaries_AtRiskExactDueBeforeAfterAndMet()
    {
        var created = new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero);
        var config = IncidentSlaConfigDto.CreateDefault();
        config.AtRiskThresholdPercent = 80;
        config.Targets["Critical"] = new IncidentSlaTargetDto { ResponseMinutes = 100, ResolutionMinutes = 200 };

        // 1s before 80% at-risk threshold (79m 59s) -> ok
        var beforeAtRisk = IncidentSlaCalculator.Evaluate(
            "Critical", "open", created, null, null, false, null, config,
            created.AddMinutes(79).AddSeconds(59));
        Assert.Equal(IncidentSlaStatuses.Ok, beforeAtRisk.Status);
        Assert.Equal(IncidentSlaStatuses.Ok, beforeAtRisk.ResponseStatus);
        Assert.Equal(1201, beforeAtRisk.RemainingSeconds);
        Assert.False(beforeAtRisk.ResponseBreached);

        // Exact 80% at-risk threshold (80m 00s) -> at_risk
        var atExactAtRisk = IncidentSlaCalculator.Evaluate(
            "Critical", "open", created, null, null, false, null, config,
            created.AddMinutes(80));
        Assert.Equal(IncidentSlaStatuses.AtRisk, atExactAtRisk.Status);
        Assert.Equal(IncidentSlaStatuses.AtRisk, atExactAtRisk.ResponseStatus);
        Assert.Equal(1200, atExactAtRisk.RemainingSeconds);
        Assert.False(atExactAtRisk.ResponseBreached);

        // 1s before exact due (99m 59s) -> at_risk, not breached
        var justBeforeDue = IncidentSlaCalculator.Evaluate(
            "Critical", "open", created, null, null, false, null, config,
            created.AddMinutes(99).AddSeconds(59));
        Assert.Equal(IncidentSlaStatuses.AtRisk, justBeforeDue.Status);
        Assert.Equal(1, justBeforeDue.RemainingSeconds);
        Assert.False(justBeforeDue.ResponseBreached);

        // Exact due time (100m 00s) -> at_risk, 0s left, not breached yet
        var exactDue = IncidentSlaCalculator.Evaluate(
            "Critical", "open", created, null, null, false, null, config,
            created.AddMinutes(100));
        Assert.Equal(IncidentSlaStatuses.AtRisk, exactDue.Status);
        Assert.Equal(0, exactDue.RemainingSeconds);
        Assert.False(exactDue.ResponseBreached);

        // 1s after exact due (100m 01s) -> breached, -1s remaining
        var justAfterDue = IncidentSlaCalculator.Evaluate(
            "Critical", "open", created, null, null, false, null, config,
            created.AddMinutes(100).AddSeconds(1));
        Assert.Equal(IncidentSlaStatuses.Breached, justAfterDue.Status);
        Assert.Equal(IncidentSlaStatuses.Breached, justAfterDue.ResponseStatus);
        Assert.Equal(-1, justAfterDue.RemainingSeconds);
        Assert.True(justAfterDue.ResponseBreached);

        // Met at exact response due (100m 00s), now investigating at 159m 59s -> ok on resolution clock
        var metResponse = IncidentSlaCalculator.Evaluate(
            "Critical", "investigating", created, created.AddMinutes(100), null, false, null, config,
            created.AddMinutes(159).AddSeconds(59));
        Assert.Equal(IncidentSlaStatuses.Met, metResponse.ResponseStatus);
        Assert.False(metResponse.ResponseBreached);
        Assert.Equal(IncidentSlaPhases.Resolution, metResponse.ActivePhase);
        Assert.Equal(IncidentSlaStatuses.Ok, metResponse.Status);

        // Resolution at exact 80% threshold (160m 00s) -> at_risk
        var resAtRisk = IncidentSlaCalculator.Evaluate(
            "Critical", "investigating", created, created.AddMinutes(100), null, false, null, config,
            created.AddMinutes(160));
        Assert.Equal(IncidentSlaStatuses.AtRisk, resAtRisk.Status);
        Assert.Equal(IncidentSlaStatuses.AtRisk, resAtRisk.ResolutionStatus);

        // Resolution 1s past due (200m 01s) -> breached
        var resBreached = IncidentSlaCalculator.Evaluate(
            "Critical", "investigating", created, created.AddMinutes(100), null, false, null, config,
            created.AddMinutes(200).AddSeconds(1));
        Assert.Equal(IncidentSlaStatuses.Breached, resBreached.Status);
        Assert.True(resBreached.ResolutionBreached);
        Assert.Equal(-1, resBreached.RemainingSeconds);

        // Closed at exact resolution due (200m 00s) -> ok / met
        var closedOnTime = IncidentSlaCalculator.Evaluate(
            "Critical", "resolved", created, created.AddMinutes(100), created.AddMinutes(200), false, null, config,
            created.AddMinutes(300));
        Assert.Equal(IncidentSlaStatuses.Ok, closedOnTime.Status);
        Assert.Equal(IncidentSlaStatuses.Met, closedOnTime.ResolutionStatus);
        Assert.Equal(IncidentSlaPhases.Completed, closedOnTime.ActivePhase);
        Assert.Equal(0, closedOnTime.RemainingSeconds);
    }

    [Fact]
    public async Task SlaBreachEscalation_EmitsAlertAndAuditStrictlyOnceAndSurvivesRestart()
    {
        string dir = CreateTempDir("inc_sla_breach");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var dispatcher = new RecordingAlertDispatcher();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(dir, "ledger") });
            var opts = Options.Create(new SiemServerOptions { StorageDirectory = dir });

            var svc = new IncidentManagementService(
                opts,
                NullLogger<IncidentManagementService>.Instance,
                clock,
                controlPlaneStore: null,
                alertDispatcher: dispatcher,
                ledger: ledger);

            // Default Critical response SLA is 15 min
            var inc = svc.CreateIncident(new CreateIncidentRequest
            {
                Title = "Production DB Exfiltration",
                Severity = "Critical",
                SourceIp = "198.51.100.99"
            }, "admin");

            // At exact due (15m 00s) -> not breached yet
            clock.Advance(TimeSpan.FromMinutes(15));
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Empty(dispatcher.Dispatched);

            // 1s after due (15m 01s) -> breached, emitted once
            clock.Advance(TimeSpan.FromSeconds(1));
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Single(dispatcher.Dispatched);
            Assert.Equal($"INCIDENT_SLA_BREACH:{inc.IncidentId}", dispatcher.Dispatched[0].StandardAction);

            var flagged = svc.GetIncident(inc.IncidentId)!;
            Assert.True(flagged.Sla!.BreachEscalated);
            Assert.Equal(clock.GetUtcNow(), flagged.Sla.BreachEscalatedAtUtc);

            // WORM audit trail recorded breach
            var recentAudit = await ledger.GetRecentEntriesAsync(50);
            Assert.Contains(recentAudit, e => e.EventName == "INCIDENT.SLA_BREACHED" && e.PayloadSanitized.Contains(inc.IncidentId, StringComparison.Ordinal));

            // Subsequent ticks never re-emit
            clock.Advance(TimeSpan.FromMinutes(10));
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Single(dispatcher.Dispatched);

            // Simulated restart reloads BreachEscalated=true from disk and still never re-emits
            var restarted = new IncidentManagementService(
                opts,
                NullLogger<IncidentManagementService>.Instance,
                clock,
                controlPlaneStore: null,
                alertDispatcher: dispatcher,
                ledger: ledger);
            Assert.Equal(0, await restarted.EvaluateSlaBreachesAsync());
            Assert.Single(dispatcher.Dispatched);
            Assert.True(restarted.GetIncident(inc.IncidentId)!.Sla!.BreachEscalated);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 4. In-Process API: RBAC Fail-Closed + Filters + Custom SLA Config
    // =========================================================================

    [Fact]
    public async Task IncidentsApi_EnforcesFailClosedRbacForAssignmentTransitionNotesAndSlaConfig()
    {
        string dir = CreateTempDir("inc_rbac_api");
        WebApplication? app = null;
        var clients = new List<HttpClient>();
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_inc_rbac",
                ["Auth:SigningKey"] = "incident-workflow-rbac-signing-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "IncAdmin!2026",
                ["Auth:AnalystPassword"] = "IncAnalyst!2026",
                ["Auth:AuditorPassword"] = "IncAuditor!2026"
            });
            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(IncidentsController).Assembly);
            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            Uri baseUri = new(app.Urls.First());
            async Task<HttpClient> LoginAsync(string username, string password)
            {
                var c = new HttpClient { BaseAddress = baseUri };
                clients.Add(c);
                var resp = await c.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
                resp.EnsureSuccessStatusCode();
                var login = (await resp.Content.ReadFromJsonAsync<LoginResponse>())!;
                c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
                return c;
            }

            var admin = await LoginAsync("admin", "IncAdmin!2026");
            var analyst = await LoginAsync("analyst", "IncAnalyst!2026");
            var auditor = await LoginAsync("auditor", "IncAuditor!2026");

            // 1. SLA config: admin can GET/PUT; analyst and auditor get 403
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.GetAsync("/api/incidents/sla-config")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await auditor.GetAsync("/api/incidents/sla-config")).StatusCode);
            var slaGet = await admin.GetAsync("/api/incidents/sla-config");
            Assert.Equal(HttpStatusCode.OK, slaGet.StatusCode);
            var defaultSla = (await slaGet.Content.ReadFromJsonAsync<IncidentSlaConfigDto>())!;
            Assert.Equal(80, defaultSla.AtRiskThresholdPercent);

            var slaUpdatePayload = new UpdateIncidentSlaConfigRequest
            {
                AtRiskThresholdPercent = 75,
                Targets = new Dictionary<string, IncidentSlaTargetDto>
                {
                    ["Critical"] = new() { ResponseMinutes = 10, ResolutionMinutes = 120 },
                    ["High"] = new() { ResponseMinutes = 30, ResolutionMinutes = 240 },
                    ["Medium"] = new() { ResponseMinutes = 120, ResolutionMinutes = 720 },
                    ["Low"] = new() { ResponseMinutes = 720, ResolutionMinutes = 2880 }
                },
                ResolutionReasonCodes = ["remediated", "false_positive_rule", "soc_verified_benign"]
            };
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PutAsJsonAsync("/api/incidents/sla-config", slaUpdatePayload)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await auditor.PutAsJsonAsync("/api/incidents/sla-config", slaUpdatePayload)).StatusCode);
            var slaPut = await admin.PutAsJsonAsync("/api/incidents/sla-config", slaUpdatePayload);
            Assert.Equal(HttpStatusCode.OK, slaPut.StatusCode);

            // 2. Analyst creates unassigned incident, self-assigns, but cannot assign others or tiers
            var createResp = await analyst.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest
            {
                Title = "Lateral Movement SMB",
                Severity = "High"
            });
            Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
            var inc = (await createResp.Content.ReadFromJsonAsync<SecurityIncidentDto>())!;

            // Analyst CANNOT create assigned to another user or tier
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest
            {
                Title = "Spoofed Assignment",
                Severity = "Low",
                AssignedTo = "admin"
            })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest
            {
                Title = "Tier Assignment",
                Severity = "Low",
                AssignedTier = "L2"
            })).StatusCode);

            // Analyst CANNOT assign to another user or tier via /assign
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/assign", new AssignIncidentRequest
            {
                AssignedTo = "admin"
            })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/assign", new AssignIncidentRequest
            {
                AssignedTier = "L2"
            })).StatusCode);

            // Analyst CANNOT bypass via PATCH
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PatchAsJsonAsync($"/api/incidents/{inc.IncidentId}", new UpdateIncidentRequest
            {
                AssignedTo = "admin"
            })).StatusCode);

            // Analyst CAN assign unassigned incident to self
            var selfAssign = await analyst.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/assign", new AssignIncidentRequest
            {
                AssignedTo = "analyst"
            });
            Assert.Equal(HttpStatusCode.OK, selfAssign.StatusCode);

            // Admin CAN reassign to another user and L2 tier
            var adminReassign = await admin.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/assign", new AssignIncidentRequest
            {
                AssignedTo = "admin",
                AssignedTier = "L2",
                Reason = "Escalated to Tier 2"
            });
            Assert.Equal(HttpStatusCode.OK, adminReassign.StatusCode);
            var reassigned = (await adminReassign.Content.ReadFromJsonAsync<SecurityIncidentDto>())!;
            Assert.Equal("admin", reassigned.AssignedTo);
            Assert.Equal("L2", reassigned.AssignedTier);
            Assert.Equal(2, reassigned.AssignmentHistory.Count);

            // Analyst CANNOT steal incident owned by admin
            Assert.Equal(HttpStatusCode.Forbidden, (await analyst.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/assign", new AssignIncidentRequest
            {
                AssignedTo = "analyst"
            })).StatusCode);

            // 3. Analyst CAN transition and add notes; Auditor gets 403
            Assert.Equal(HttpStatusCode.Forbidden, (await auditor.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/transition", new TransitionIncidentRequest
            {
                TargetStatus = "investigating"
            })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await auditor.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/notes", new AddIncidentNoteRequest
            {
                Content = "Auditor should be denied"
            })).StatusCode);

            Assert.Equal(HttpStatusCode.OK, (await analyst.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/transition", new TransitionIncidentRequest
            {
                TargetStatus = "investigating"
            })).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await analyst.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/notes", new AddIncidentNoteRequest
            {
                Content = "Confirmed lateral movement via PsExec."
            })).StatusCode);

            // Closing without reason -> 400; closing with configured custom reason -> 200
            Assert.Equal(HttpStatusCode.BadRequest, (await analyst.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/transition", new TransitionIncidentRequest
            {
                TargetStatus = "resolved"
            })).StatusCode);
            var closeOk = await analyst.PostAsJsonAsync($"/api/incidents/{inc.IncidentId}/transition", new TransitionIncidentRequest
            {
                TargetStatus = "resolved",
                ResolutionReasonCode = "soc_verified_benign"
            });
            Assert.Equal(HttpStatusCode.OK, closeOk.StatusCode);

            // 4. Filters work (?status=resolved&assignee=admin&tier=L2&sla=ok)
            var filtered = await auditor.GetFromJsonAsync<IncidentListResponse>("/api/incidents?status=resolved&assignee=admin&tier=L2&sla=ok");
            Assert.NotNull(filtered);
            Assert.Single(filtered!.Items);
            Assert.Equal(inc.IncidentId, filtered.Items[0].IncidentId);
            Assert.Contains("soc_verified_benign", filtered.ResolutionReasonCodes);
        }
        finally
        {
            clients.ForEach(c => c.Dispose());
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
            CleanupDir(dir);
        }
    }

    // =========================================================================
    // 5. Multi-Tenant Isolation for Incidents, Workflow Actions, and SLA Config
    // =========================================================================

    [Fact]
    public async Task MultiTenantIsolation_IncidentsAndSlaConfigNeverCrossTenants()
    {
        string dir = CreateTempDir("inc_tenant_iso");
        WebApplication? app = null;
        var clients = new List<HttpClient>();
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_inc_tenant",
                ["Siem:Tenancy:Enabled"] = "true",
                ["Auth:SigningKey"] = "incident-workflow-tenancy-signing-key-32-bytes-minimum!",
                ["Auth:AdminPassword"] = "TenantAdmin!2026"
            });
            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(IncidentsController).Assembly);
            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            Uri baseUri = new(app.Urls.First());
            async Task<HttpClient> LoginAsync(string username, string password)
            {
                var c = new HttpClient { BaseAddress = baseUri };
                clients.Add(c);
                var resp = await c.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = username, Password = password });
                resp.EnsureSuccessStatusCode();
                var login = (await resp.Content.ReadFromJsonAsync<LoginResponse>())!;
                c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
                return c;
            }

            var platform = await LoginAsync("admin", "TenantAdmin!2026");
            Assert.Equal(HttpStatusCode.Created, (await platform.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "acme.admin",
                Password = "TenantUser!2026",
                Role = AdminUserRoles.Administrator,
                TenantId = "acme"
            })).StatusCode);
            Assert.Equal(HttpStatusCode.Created, (await platform.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = "globex.admin",
                Password = "TenantUser!2026",
                Role = AdminUserRoles.Administrator,
                TenantId = "globex"
            })).StatusCode);

            var acme = await LoginAsync("acme.admin", "TenantUser!2026");
            var globex = await LoginAsync("globex.admin", "TenantUser!2026");

            // Acme updates its SLA config with custom values and reason codes
            var acmeSlaResp = await acme.PutAsJsonAsync("/api/incidents/sla-config", new UpdateIncidentSlaConfigRequest
            {
                AtRiskThresholdPercent = 50,
                Targets = new Dictionary<string, IncidentSlaTargetDto>
                {
                    ["Critical"] = new() { ResponseMinutes = 5, ResolutionMinutes = 60 },
                    ["High"] = new() { ResponseMinutes = 15, ResolutionMinutes = 120 },
                    ["Medium"] = new() { ResponseMinutes = 60, ResolutionMinutes = 360 },
                    ["Low"] = new() { ResponseMinutes = 240, ResolutionMinutes = 1440 }
                },
                ResolutionReasonCodes = ["acme_contained"]
            });
            Assert.Equal(HttpStatusCode.OK, acmeSlaResp.StatusCode);

            // Globex and Platform retain default SLA config
            var globexSla = (await globex.GetFromJsonAsync<IncidentSlaConfigDto>("/api/incidents/sla-config"))!;
            Assert.Equal(80, globexSla.AtRiskThresholdPercent);
            Assert.Equal(15, globexSla.Targets["Critical"].ResponseMinutes);
            Assert.DoesNotContain("acme_contained", globexSla.ResolutionReasonCodes);

            // Acme creates an incident; Globex cannot view, assign, transition, or add notes to it
            var acmeInc = (await (await acme.PostAsJsonAsync("/api/incidents", new CreateIncidentRequest
            {
                Title = "Acme Secret Case",
                Severity = "Critical"
            })).Content.ReadFromJsonAsync<SecurityIncidentDto>())!;

            Assert.Equal(HttpStatusCode.NotFound, (await globex.GetAsync($"/api/incidents/{acmeInc.IncidentId}")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await globex.PostAsJsonAsync($"/api/incidents/{acmeInc.IncidentId}/assign", new AssignIncidentRequest { AssignedTo = "globex.admin" })).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await globex.PostAsJsonAsync($"/api/incidents/{acmeInc.IncidentId}/transition", new TransitionIncidentRequest { TargetStatus = "investigating" })).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await globex.PostAsJsonAsync($"/api/incidents/{acmeInc.IncidentId}/notes", new AddIncidentNoteRequest { Content = "cross-tenant" })).StatusCode);

            var globexList = (await globex.GetFromJsonAsync<IncidentListResponse>("/api/incidents"))!;
            Assert.Empty(globexList.Items);
        }
        finally
        {
            clients.ForEach(c => c.Dispose());
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
            CleanupDir(dir);
        }
    }
}
