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
using Tum.Trust.Security.Core.Models.Risk;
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

    private sealed class RecordingNotifier
    {
        public List<AlertNotification> Dispatched { get; } = new();

        public bool Delivers { get; set; } = true;

        /// <summary>Runs while an alert is being delivered, as something else happening during a slow dispatch.</summary>
        public Action? OnNotify { get; set; }

        public Task<bool> NotifyAsync(AlertNotification alert, CancellationToken cancellationToken)
        {
            Dispatched.Add(alert);
            OnNotify?.Invoke();
            return Task.FromResult(Delivers);
        }
    }

    /// <summary>A real ledger chain that can be told to refuse appends.</summary>
    private sealed class RefusableLedger : ITamperProofLogStorage
    {
        private readonly TamperProofLogChain _chain;

        public RefusableLedger(string dir) => _chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });

        public bool Refuse { get; set; }

        /// <summary>Runs just before an append, as the caller cancelling while the ledger is busy.</summary>
        public Action? BeforeAppend { get; set; }

        public int Count(string eventName) => _chain.ReadSealedEntries().Count(e => e.EventName == eventName);

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            BeforeAppend?.Invoke();
            cancellationToken.ThrowIfCancellationRequested();
            return Refuse ? throw new IOException("ledger unavailable") : _chain.AppendEntryAsync(entry, cancellationToken);
        }

        public IEnumerable<TumLogEntry> ReadSealedEntries() => _chain.ReadSealedEntries();

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => _chain.VerifyChainIntegrityAsync(cancellationToken);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => _chain.GetRecentEntriesAsync(count, cancellationToken);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => _chain.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);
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
        public void UpsertIncident(ControlPlaneIncidentRecord incident)
        {
            if (FailUpserts)
            {
                throw new IOException("store unavailable");
            }

            _incidents[incident.IncidentId] = incident;
        }

        public bool UpsertIncidentIfUnchanged(ControlPlaneIncidentRecord incident, string expectedStatus, string? expectedAssignedTo)
        {
            if (_incidents.TryGetValue(incident.IncidentId, out var row) &&
                (!string.Equals(row.Status, expectedStatus, StringComparison.OrdinalIgnoreCase) ||
                 !string.Equals(row.AssignedTo, expectedAssignedTo, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            UpsertIncident(incident);
            return true;
        }

        public bool FailUpserts { get; set; }
        public IncidentSlaBreachClaim? Claim { get; set; } = new(false, false);
        public int Released { get; private set; }
        public List<DateTimeOffset> ClaimTimes { get; } = new();
        public IncidentSlaBreachClaim? ClaimIncidentSlaBreach(string incidentId, DateTimeOffset nowUtc, TimeSpan lease)
        {
            ClaimTimes.Add(nowUtc);
            OnClaim?.Invoke();
            return Claim;
        }

        public bool FailReads { get; set; }
        public bool IgnoreDeletes { get; set; }

        /// <summary>Runs when a replica asks for the claim, as something else happening in between.</summary>
        public Action? OnClaim { get; set; }

        public IncidentSlaBreachProgress? ReadIncidentSlaBreachProgress(string incidentId)
            => FailReads ? throw new IOException("store unavailable") : _incidents.TryGetValue(incidentId, out var row)
                ? new IncidentSlaBreachProgress(row.SlaBreachEscalated ? row.SlaBreachEscalatedAtUtc ?? DateTimeOffset.UnixEpoch : null, row.SlaBreachNotifiedAtUtc)
                : null;

        public List<DateTimeOffset?> ReleasedTokens { get; } = new();

        /// <summary>Runs on each SLA progress write, as slow storage would.</summary>
        public Action? OnProgressWrite { get; set; }

        public void ReleaseIncidentSlaBreachClaim(string incidentId, DateTimeOffset? claimedAtUtc)
        {
            Released++;
            ReleasedTokens.Add(claimedAtUtc);
        }
        public bool DeleteIncident(string incidentId) => !IgnoreDeletes && _incidents.Remove(incidentId);

        public bool MarkIncidentSlaBreachProgress(string incidentId, DateTimeOffset? escalatedAtUtc, DateTimeOffset? notifiedAtUtc, DateTimeOffset updatedAtUtc)
        {
            OnProgressWrite?.Invoke();
            if (FailUpserts)
            {
                throw new IOException("store unavailable");
            }

            if (!_incidents.TryGetValue(incidentId, out var row))
            {
                return false;
            }

            _incidents[incidentId] = row with
            {
                SlaBreachEscalated = row.SlaBreachEscalated || escalatedAtUtc.HasValue,
                SlaBreachEscalatedAtUtc = row.SlaBreachEscalatedAtUtc ?? escalatedAtUtc,
                SlaBreachNotifiedAtUtc = row.SlaBreachNotifiedAtUtc ?? notifiedAtUtc,
                UpdatedAtUtc = row.UpdatedAtUtc > updatedAtUtc ? row.UpdatedAtUtc : updatedAtUtc
            };
            return true;
        }

        /// <summary>Changes the stored row the way another replica would, behind the service's cached copy.</summary>
        public void ChangeBehindTheCache(string incidentId, Func<ControlPlaneIncidentRecord, ControlPlaneIncidentRecord> change)
            => _incidents[incidentId] = change(_incidents[incidentId]);

        public ControlPlaneIncidentRecord? Row(string incidentId) => _incidents.TryGetValue(incidentId, out var row) ? row : null;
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
            var dispatcher = new RecordingNotifier();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = Path.Combine(dir, "ledger") });
            var opts = Options.Create(new SiemServerOptions { StorageDirectory = dir });

            var svc = new IncidentManagementService(
                opts,
                NullLogger<IncidentManagementService>.Instance,
                clock,
                controlPlaneStore: null,
                slaNotifier: dispatcher.NotifyAsync,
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
                slaNotifier: dispatcher.NotifyAsync,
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
                ["ConnectionStrings:AppDatabase"] = "",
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
                ["ConnectionStrings:AppDatabase"] = "",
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

    // =========================================================================
    // 5. Breach delivery: durable WORM step, retryable notification, shared store
    // =========================================================================

    private const string Breached = "INCIDENT.SLA_BREACHED";

    private static IncidentManagementService BreachService(
        string dir,
        TimeProvider clock,
        RecordingNotifier notifier,
        ITamperProofLogStorage ledger,
        IControlPlaneStore? store = null)
        => new(
            Options.Create(new SiemServerOptions { StorageDirectory = dir }),
            NullLogger<IncidentManagementService>.Instance,
            clock,
            store,
            notifier.NotifyAsync,
            ledger);

    private static string CreateCritical(IncidentManagementService svc, string title)
        => svc.CreateIncident(new CreateIncidentRequest { Title = title, Severity = "Critical" }, "admin").IncidentId;

    [Fact]
    public async Task SlaBreach_RefusedLedgerAppendStaysPendingWithoutResendingTheNotification()
    {
        string dir = CreateTempDir("inc_sla_refused");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger")) { Refuse = true };
            var svc = BreachService(dir, clock, notifier, ledger);
            string id = CreateCritical(svc, "Ledger outage");
            clock.Advance(TimeSpan.FromMinutes(16));

            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.False(svc.GetIncident(id)!.Sla!.BreachEscalated);
            Assert.Single(notifier.Dispatched);

            // The case closes before the ledger recovers: the breach record is still owed.
            svc.TransitionIncident(id, new TransitionIncidentRequest { TargetStatus = "investigating" }, "admin");
            svc.TransitionIncident(id, new TransitionIncidentRequest { TargetStatus = "resolved", ResolutionReasonCode = "remediated" }, "admin");

            ledger.Refuse = false;
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.True(svc.GetIncident(id)!.Sla!.BreachEscalated);
            Assert.Equal(1, ledger.Count(Breached));
            Assert.Single(notifier.Dispatched);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_UndeliveredNotificationIsRetriedWithoutReappendingTheLedgerEvent()
    {
        string dir = CreateTempDir("inc_sla_undelivered");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier { Delivers = false };
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var svc = BreachService(dir, clock, notifier, ledger);
            CreateCritical(svc, "Channel down");
            clock.Advance(TimeSpan.FromMinutes(16));

            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());   // inside the retry delay
            Assert.Single(notifier.Dispatched);

            notifier.Delivers = true;
            clock.Advance(TimeSpan.FromMinutes(5));
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(2, notifier.Dispatched.Count);

            clock.Advance(TimeSpan.FromHours(1));
            await svc.EvaluateSlaBreachesAsync();
            Assert.Equal(2, notifier.Dispatched.Count);
            Assert.Equal(1, ledger.Count(Breached));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_FailedFlagWriteNeitherReappendsNorStrandsLaterCases()
    {
        string dir = CreateTempDir("inc_sla_flagwrite");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            var svc = BreachService(dir, clock, notifier, ledger, store);
            CreateCritical(svc, "First");
            CreateCritical(svc, "Second");
            clock.Advance(TimeSpan.FromMinutes(16));

            store.FailUpserts = true;
            await Assert.ThrowsAsync<IOException>(() => svc.EvaluateSlaBreachesAsync());
            Assert.Equal(1, ledger.Count(Breached));
            Assert.Equal(1, store.Released);

            store.FailUpserts = false;
            Assert.Equal(2, await svc.EvaluateSlaBreachesAsync());   // the second case was never left reserved
            Assert.All(svc.ListIncidents().Items, i => Assert.True(i.Sla!.BreachEscalated));
            Assert.Equal(2, ledger.Count(Breached));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_RestartAfterAFailedFlagWriteFindsTheSealedEvent()
    {
        string dir = CreateTempDir("inc_sla_restart_flag");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            var svc = BreachService(dir, clock, new RecordingNotifier(), ledger, store);
            string id = CreateCritical(svc, "Crash before flag");
            clock.Advance(TimeSpan.FromMinutes(16));
            store.FailUpserts = true;
            await Assert.ThrowsAsync<IOException>(() => svc.EvaluateSlaBreachesAsync());

            store.FailUpserts = false;
            var restarted = BreachService(dir, clock, new RecordingNotifier(), ledger, store);
            await restarted.EvaluateSlaBreachesAsync();

            Assert.True(restarted.GetIncident(id)!.Sla!.BreachEscalated);
            Assert.Equal(1, ledger.Count(Breached));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_EmitsOnlyWhatTheSharedStoreClaimLeavesPending()
    {
        string dir = CreateTempDir("inc_sla_claim");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness { Claim = null };
            var svc = BreachService(dir, clock, notifier, ledger, store);
            string id = CreateCritical(svc, "Held by another replica");
            clock.Advance(TimeSpan.FromMinutes(16));

            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Empty(notifier.Dispatched);
            Assert.Equal(0, ledger.Count(Breached));

            // The other replica finishes. PostgreSQL then returns no claim at all (its query skips a row with both steps
            // complete), so the completion reaches this replica only through the stored row.
            DateTimeOffset doneAt = clock.GetUtcNow();
            store.ChangeBehindTheCache(id, row => row with { SlaBreachEscalated = true, SlaBreachEscalatedAtUtc = doneAt, SlaBreachNotifiedAtUtc = doneAt });
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Empty(notifier.Dispatched);
            Assert.Equal(0, ledger.Count(Breached));
            Assert.True(svc.GetIncident(id)!.Sla!.BreachEscalated);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    private static IncidentManagementService BreachService(
        string dir,
        TimeProvider clock,
        Func<AlertNotification, CancellationToken, Task<bool>> notify,
        ITamperProofLogStorage ledger,
        IControlPlaneStore? store = null)
        => new(
            Options.Create(new SiemServerOptions { StorageDirectory = dir }),
            NullLogger<IncidentManagementService>.Instance,
            clock,
            store,
            notify,
            ledger);

    [Fact]
    public async Task SlaBreach_RecordedByALateAcknowledgementIsEscalatedEvenAfterTheCaseCloses()
    {
        string dir = CreateTempDir("inc_sla_closed_late");
        try
        {
            var start = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
            var clock = new FakeTimeProvider(start);
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            // A case closed before completion times were recorded: its outcome is unknown and must stay out.
            store.UpsertIncident(new ControlPlaneIncidentRecord
            {
                IncidentId = "legacy-closed",
                Title = "Legacy",
                Severity = "Critical",
                Status = "resolved",
                CreatedAtUtc = start.AddDays(-30),
                UpdatedAtUtc = start.AddDays(-29)
            });
            var svc = BreachService(dir, clock, notifier, ledger, store);
            string id = CreateCritical(svc, "Acknowledged late, closed before the next tick");

            clock.Advance(TimeSpan.FromMinutes(16));
            svc.TransitionIncident(id, new TransitionIncidentRequest { TargetStatus = "investigating" }, "admin");
            svc.TransitionIncident(id, new TransitionIncidentRequest { TargetStatus = "resolved", ResolutionReasonCode = "remediated" }, "admin");
            Assert.Equal(IncidentSlaStatuses.Breached, svc.GetIncident(id)!.Sla!.Status);

            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.True(svc.GetIncident(id)!.Sla!.BreachEscalated);
            Assert.False(svc.GetIncident("legacy-closed")!.Sla!.BreachEscalated);
            Assert.Equal(1, ledger.Count(Breached));
            Assert.Single(notifier.Dispatched);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ConfirmedLedgerRecordIsFlaggedBeforeTheNotificationIsAwaited()
    {
        string dir = CreateTempDir("inc_sla_flag_first");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            using var shutdown = new CancellationTokenSource();
            int calls = 0;
            var svc = BreachService(dir, clock, (_, ct) =>
            {
                calls++;
                if (calls == 1)
                {
                    shutdown.Cancel();   // the host stops while the notification is in flight
                    ct.ThrowIfCancellationRequested();
                }

                return Task.FromResult(true);
            }, ledger, store);
            string id = CreateCritical(svc, "Shutdown during delivery");
            clock.Advance(TimeSpan.FromMinutes(16));

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => svc.EvaluateSlaBreachesAsync(shutdown.Token));
            Assert.True(store.Row(id)!.SlaBreachEscalated);
            Assert.Null(store.Row(id)!.SlaBreachNotifiedAtUtc);
            Assert.Equal(1, ledger.Count(Breached));

            // The notification is still owed and is retried without a second ledger record.
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(2, calls);
            Assert.NotNull(store.Row(id)!.SlaBreachNotifiedAtUtc);
            Assert.Equal(1, ledger.Count(Breached));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_NotificationRetryDelayStartsWhenTheDispatchFails()
    {
        string dir = CreateTempDir("inc_sla_retry_clock");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            int calls = 0;
            var svc = BreachService(dir, clock, (_, _) =>
            {
                calls++;
                clock.Advance(TimeSpan.FromMinutes(6));   // a slow channel exhausts its retries
                return Task.FromResult(false);
            }, ledger);
            CreateCritical(svc, "Slow channel");
            clock.Advance(TimeSpan.FromMinutes(16));

            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(1, calls);   // the delay counts from the failure, not from the start of the scan

            clock.Advance(TimeSpan.FromMinutes(5));
            await svc.EvaluateSlaBreachesAsync();
            Assert.Equal(2, calls);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ProgressWriteKeepsOtherReplicasChangesAndNeverRecreatesADeletedCase()
    {
        string dir = CreateTempDir("inc_sla_partial_write");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            var notifier = new RecordingNotifier();
            var svc = BreachService(dir, clock, notifier, ledger, store);
            string kept = CreateCritical(svc, "Noted elsewhere");
            string deleted = CreateCritical(svc, "Deleted elsewhere");
            clock.Advance(TimeSpan.FromMinutes(16));

            var note = new IncidentNoteDto { NoteId = "n-other", Author = "analyst2", Content = "Added on another replica", CreatedAtUtc = clock.GetUtcNow() };
            store.ChangeBehindTheCache(kept, r => r with { Notes = [.. r.Notes, note] });
            Assert.True(store.DeleteIncident(deleted));

            await svc.EvaluateSlaBreachesAsync();

            var row = store.Row(kept)!;
            Assert.True(row.SlaBreachEscalated);
            Assert.NotNull(row.SlaBreachNotifiedAtUtc);
            Assert.Contains(row.Notes, n => n.NoteId == "n-other");
            Assert.Null(store.Row(deleted));
            // The progress write proved the case gone, so no alert goes out for it.
            Assert.Equal([$"Incident SLA breached (response): {kept}"], notifier.Dispatched.Select(a => a.Title));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_SecondReplicaWithAWarmCacheDoesNotAppendTheSameBreachAgain()
    {
        string dir = CreateTempDir("inc_sla_two_replicas");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            var replicaA = BreachService(dir, clock, new RecordingNotifier(), ledger, store);
            string low = replicaA.CreateIncident(new CreateIncidentRequest { Title = "Slow burner", Severity = "Low" }, "admin").IncidentId;
            var replicaB = BreachService(dir, clock, new RecordingNotifier(), ledger, store);
            CreateCritical(replicaB, "Warms B's cache");

            clock.Advance(TimeSpan.FromMinutes(16));
            Assert.Equal(1, await replicaB.EvaluateSlaBreachesAsync());   // B has now read the ledger once

            clock.Advance(TimeSpan.FromDays(1));
            store.FailUpserts = true;   // A seals the low case's breach but cannot store the flag
            await Assert.ThrowsAsync<IOException>(() => replicaA.EvaluateSlaBreachesAsync());
            Assert.Equal(2, ledger.Count(Breached));

            store.FailUpserts = false;
            await replicaB.EvaluateSlaBreachesAsync();
            Assert.Equal(2, ledger.Count(Breached));
            Assert.True(store.Row(low)!.SlaBreachEscalated);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_NotificationStopsBeforeTheClaimLeaseCanLapse()
    {
        string dir = CreateTempDir("inc_sla_deadline");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            var svc = BreachService(dir, clock, async (_, ct) =>
            {
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
                return true;
            }, ledger, store);
            svc.NotifyDeadline = TimeSpan.FromMilliseconds(200);
            string id = CreateCritical(svc, "Hung channel");
            clock.Advance(TimeSpan.FromMinutes(16));

            var watch = System.Diagnostics.Stopwatch.StartNew();
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5));
            Assert.True(store.Row(id)!.SlaBreachEscalated);
            Assert.Null(store.Row(id)!.SlaBreachNotifiedAtUtc);   // still owed, retried on a later tick
            Assert.Equal(1, store.Released);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_WorkBeforeDispatchCountsAgainstTheClaimLease_AndOnlyThisClaimIsReleased()
    {
        string dir = CreateTempDir("inc_sla_claim_budget");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var token = new DateTimeOffset(2026, 12, 10, 12, 16, 0, 123, TimeSpan.Zero);
            var store = new InMemoryIncidentStoreHarness { Claim = new IncidentSlaBreachClaim(false, false, token) };
            int sent = 0;
            var svc = BreachService(dir, clock, (_, _) =>
            {
                sent++;
                return Task.FromResult(true);
            }, ledger, store);
            string id = CreateCritical(svc, "Slow storage");
            clock.Advance(TimeSpan.FromMinutes(16));

            // The flag write before dispatch takes most of the lease: another replica may claim the breach soon, so
            // this holder must not start sending.
            store.OnProgressWrite = () =>
            {
                store.OnProgressWrite = null;
                clock.Advance(TimeSpan.FromMinutes(4.5));
            };

            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(0, sent);
            Assert.True(store.Row(id)!.SlaBreachEscalated);
            Assert.Null(store.Row(id)!.SlaBreachNotifiedAtUtc);
            Assert.Equal([token], store.ReleasedTokens);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ClaimIsStampedWhenTakenNotWhenTheScanStarted()
    {
        string dir = CreateTempDir("inc_sla_claim_time");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            var svc = BreachService(dir, clock, (_, _) =>
            {
                clock.Advance(TimeSpan.FromMinutes(2));
                return Task.FromResult(true);
            }, ledger, store);
            CreateCritical(svc, "First");
            CreateCritical(svc, "Second");
            clock.Advance(TimeSpan.FromMinutes(16));
            DateTimeOffset scanStart = clock.GetUtcNow();

            Assert.Equal(2, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal([scanStart, scanStart.AddMinutes(2)], store.ClaimTimes);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void Sla_ClosedCaseWithoutRecordedCompletionTimesIsUnknownAndStable()
    {
        var created = new DateTimeOffset(2026, 12, 10, 8, 0, 0, TimeSpan.Zero);
        var config = IncidentSlaConfigDto.CreateDefault();

        foreach (int minutes in new[] { 10, 16, 100_000 })
        {
            var sla = IncidentSlaCalculator.Evaluate("Critical", "resolved", created, null, null, false, null, config, created.AddMinutes(minutes));
            Assert.Equal(IncidentSlaStatuses.Unknown, sla.Status);
            Assert.Equal(IncidentSlaStatuses.Unknown, sla.ResponseStatus);
            Assert.Equal(IncidentSlaStatuses.Unknown, sla.ResolutionStatus);
            Assert.Null(sla.ResponseMetAtUtc);
            Assert.Null(sla.ResolutionMetAtUtc);
            Assert.False(sla.ResponseBreached);
        }

        // A recorded late acknowledgement is still a breach.
        var late = IncidentSlaCalculator.Evaluate("Critical", "resolved", created, created.AddMinutes(20), null, false, null, config, created.AddDays(1));
        Assert.Equal(IncidentSlaStatuses.Breached, late.Status);
    }

    [Theory]
    [InlineData("contained")]
    [InlineData("investigating")]
    public void Sla_LegacyCaseInProgressWithoutAnAcknowledgementHasAnUnknownResponse(string status)
    {
        var created = new DateTimeOffset(2026, 12, 10, 8, 0, 0, TimeSpan.Zero);
        var config = IncidentSlaConfigDto.CreateDefault();

        var sla = IncidentSlaCalculator.Evaluate("Critical", status, created, null, null, false, null, config, created.AddMinutes(20));
        Assert.Equal(IncidentSlaStatuses.Unknown, sla.ResponseStatus);
        Assert.False(sla.ResponseBreached);
        Assert.Equal(IncidentSlaPhases.Resolution, sla.ActivePhase);
        Assert.NotEqual(IncidentSlaStatuses.Breached, sla.Status);

        // The resolution clock keeps running for the same case.
        var overdue = IncidentSlaCalculator.Evaluate("Critical", status, created, null, null, false, null, config, created.AddDays(30));
        Assert.True(overdue.ResolutionBreached);
        Assert.Equal(IncidentSlaStatuses.Breached, overdue.Status);

        // An untouched open case still runs its response clock, and a recorded late acknowledgement is a breach.
        Assert.True(IncidentSlaCalculator.Evaluate("Critical", "open", created, null, null, false, null, config, created.AddMinutes(20)).ResponseBreached);
        Assert.True(IncidentSlaCalculator.Evaluate("Critical", status, created, created.AddMinutes(16), null, false, null, config, created.AddMinutes(20)).ResponseBreached);
    }

    [Fact]
    public void Assignment_AuthorityIsCheckedAgainstTheRecordAtCommit()
    {
        string dir = CreateTempDir("inc_assign_toctou");
        try
        {
            var svc = new IncidentManagementService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<IncidentManagementService>.Instance);
            string id = CreateCritical(svc, "Race");

            // Both analysts read it as unassigned; the second write must not replace the first owner.
            svc.AssignIncident(id, new AssignIncidentRequest { AssignedTo = "analyst1" }, "analyst1", selfAssignOnly: true);
            Assert.Throws<IncidentAssignmentDeniedException>(() =>
                svc.AssignIncident(id, new AssignIncidentRequest { AssignedTo = "analyst2" }, "analyst2", selfAssignOnly: true));
            Assert.Throws<IncidentAssignmentDeniedException>(() =>
                svc.UpdateIncident(id, new UpdateIncidentRequest { AssignedTo = "analyst2" }, "analyst2", selfAssignOnly: true));
            Assert.Throws<IncidentAssignmentDeniedException>(() =>
                svc.UpdateIncident(id, new UpdateIncidentRequest { AssignedTier = "L3" }, "analyst1", selfAssignOnly: true));
            Assert.Equal("analyst1", svc.GetIncident(id)!.AssignedTo);

            // Keeping your own case and authorized reassignment still work.
            Assert.NotNull(svc.AssignIncident(id, new AssignIncidentRequest { AssignedTo = "analyst1" }, "analyst1", selfAssignOnly: true));
            Assert.Equal("analyst2", svc.AssignIncident(id, new AssignIncidentRequest { AssignedTo = "analyst2" }, "lead")!.AssignedTo);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void Assignment_ByAnotherReplicaIsNotReplacedThroughAStaleCachedOwner()
    {
        string dir = CreateTempDir("inc_assign_replica");
        try
        {
            var store = new InMemoryIncidentStoreHarness();
            var svc = new IncidentManagementService(
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<IncidentManagementService>.Instance,
                TimeProvider.System,
                store);
            string id = CreateCritical(svc, "Shared store");

            // Another replica assigns the case; this process still caches it as unassigned.
            store.ChangeBehindTheCache(id, row => row with { AssignedTo = "analyst1" });

            Assert.ThrowsAny<Exception>(() =>
                svc.AssignIncident(id, new AssignIncidentRequest { AssignedTo = "analyst2" }, "analyst2", selfAssignOnly: true));
            Assert.Equal("analyst1", store.Row(id)!.AssignedTo);
            Assert.Empty(store.Row(id)!.AssignmentHistory);

            // The conflict refreshes the cache: the check now sees the real owner.
            Assert.Equal("analyst1", svc.GetIncident(id)!.AssignedTo);
            Assert.Throws<IncidentAssignmentDeniedException>(() =>
                svc.AssignIncident(id, new AssignIncidentRequest { AssignedTo = "analyst2" }, "analyst2", selfAssignOnly: true));

            // A status change behind the cache is protected the same way.
            store.ChangeBehindTheCache(id, row => row with { Status = "investigating" });
            Assert.Throws<IncidentConcurrencyConflictException>(() =>
                svc.AddNote(id, new AddIncidentNoteRequest { Content = "stale" }, "analyst1"));
            Assert.Equal("investigating", store.Row(id)!.Status);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void SlaMonitor_FindsPersistedTenantsWithoutAnyRequest()
    {
        string dir = CreateTempDir("inc_sla_tenants");
        try
        {
            Assert.Equal([TenantIds.Default], IncidentSlaMonitor.PersistedTenantIds(dir));
            foreach (string name in new[] { "acme", "Not Valid", TenantIds.Default })
            {
                Directory.CreateDirectory(Path.Combine(dir, "tenants", name));
            }

            Assert.Equal([TenantIds.Default, "acme"], IncidentSlaMonitor.PersistedTenantIds(dir));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaNotifier_UsesTheTenantsChannelsAndReportsFailedDeliveryAsPending()
    {
        string dir = CreateTempDir("inc_sla_channels");
        try
        {
            var handler = new StatusHandler { Status = HttpStatusCode.ServiceUnavailable };
            using var http = new HttpClient(handler);
            var channels = new AlertChannelManagerService(new TumLogOptions { StorageDirectory = dir }, http);
            var notifications = new ExternalNotificationService(
                channels,
                directHttpClient: http,
                options: Options.Create(new ExternalNotificationOptions { MaxRetries = 1, InitialBackoffMs = 0 }));
            var notify = IncidentSlaChannelNotifier.Create("acme", channels, notifications);
            var alert = new AlertNotification { Title = "breach", RiskScore = 90, SeverityBand = RiskSeverityBand.Critical };

            Assert.True(await notify(alert, CancellationToken.None));   // nothing configured: nothing to send
            Assert.Empty(handler.Hosts);

            var (_, error) = channels.CreateChannel(new CreateAlertChannelRequest
            {
                Name = "soc",
                Type = "webhook",
                EndpointUrl = "https://hooks.example.com/soc",
                MinRiskScore = 80
            });
            Assert.Null(error);

            Assert.False(await notify(alert, CancellationToken.None));
            Assert.True(await notify(new AlertNotification { Title = "minor", RiskScore = 10 }, CancellationToken.None));   // below the channel threshold
            handler.Status = HttpStatusCode.OK;
            Assert.True(await notify(alert, CancellationToken.None));
            Assert.Equal(["hooks.example.com", "hooks.example.com"], handler.Hosts);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_LegacyCaseClosedWithoutAnAcknowledgementKeepsItsResponseUnknown()
    {
        string dir = CreateTempDir("inc_sla_legacy_ack");
        try
        {
            var start = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
            var clock = new FakeTimeProvider(start);
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            // Contained before acknowledgement times were recorded: when it was acknowledged is not known.
            store.UpsertIncident(new ControlPlaneIncidentRecord
            {
                IncidentId = "legacy-contained",
                Title = "Legacy",
                Severity = "Critical",
                Status = "contained",
                CreatedAtUtc = start,
                UpdatedAtUtc = start
            });
            var svc = BreachService(dir, clock, notifier, ledger, store);

            clock.Advance(TimeSpan.FromMinutes(20));
            svc.TransitionIncident("legacy-contained", new TransitionIncidentRequest { TargetStatus = "resolved", ResolutionReasonCode = "remediated" }, "admin");

            var sla = svc.GetIncident("legacy-contained")!.Sla!;
            Assert.Equal(IncidentSlaStatuses.Unknown, sla.ResponseStatus);
            Assert.False(sla.ResponseBreached);
            Assert.Null(sla.ResponseMetAtUtc);
            Assert.Equal(IncidentSlaStatuses.Met, sla.ResolutionStatus);
            Assert.Null(store.Row("legacy-contained")!.AcknowledgedAtUtc);

            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Empty(notifier.Dispatched);
            Assert.Equal(0, ledger.Count(Breached));

            // A recorded late acknowledgement of a closed case is still a breach.
            var late = IncidentSlaCalculator.Evaluate("Critical", "resolved", start, start.AddMinutes(16), start.AddMinutes(20), false, null, IncidentSlaConfigDto.CreateDefault(), start.AddDays(1));
            Assert.True(late.ResponseBreached);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_NotificationRetryKeepsTheRecordedBreachAfterAPolicyChange()
    {
        string dir = CreateTempDir("inc_sla_retry_kind");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier { Delivers = false };
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var svc = BreachService(dir, clock, notifier, ledger);
            CreateCritical(svc, "Policy changes before the retry");
            clock.Advance(TimeSpan.FromMinutes(16));
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());

            var targets = IncidentSlaConfigDto.CreateDefaultTargets();
            targets["Critical"] = new IncidentSlaTargetDto { ResponseMinutes = 30, ResolutionMinutes = 240 };
            svc.UpdateSlaConfig(new UpdateIncidentSlaConfigRequest { Targets = targets }, "admin");

            notifier.Delivers = true;
            clock.Advance(TimeSpan.FromMinutes(5));
            await svc.EvaluateSlaBreachesAsync();

            Assert.Equal(2, notifier.Dispatched.Count);
            Assert.Equal(notifier.Dispatched[0].Title, notifier.Dispatched[1].Title);
            Assert.Equal(notifier.Dispatched[0].Description, notifier.Dispatched[1].Description);
            Assert.Contains("(response)", notifier.Dispatched[1].Title, StringComparison.Ordinal);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_FailedFlagWriteDoesNotBlockDeliveryAndAcceptedDeliveryIsNotResent()
    {
        string dir = CreateTempDir("inc_sla_flag_independent");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness();
            var svc = BreachService(dir, clock, notifier, ledger, store);
            string id = CreateCritical(svc, "Store down, channel up");
            clock.Advance(TimeSpan.FromMinutes(16));

            store.FailUpserts = true;
            await Assert.ThrowsAsync<IOException>(() => svc.EvaluateSlaBreachesAsync());
            Assert.Single(notifier.Dispatched);   // the alert went out although the flag could not be stored

            store.FailUpserts = false;
            clock.Advance(TimeSpan.FromMinutes(10));
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Single(notifier.Dispatched);   // the accepted alert is not sent again
            Assert.True(store.Row(id)!.SlaBreachEscalated);
            Assert.NotNull(store.Row(id)!.SlaBreachNotifiedAtUtc);
            Assert.Equal(1, ledger.Count(Breached));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task ExternalDispatch_CancelledAfterAChannelAcceptedReportsThatDelivery()
    {
        string dir = CreateTempDir("inc_sla_partial_dispatch");
        try
        {
            var handler = new StallingHandler("slow.example.com");
            using var http = new HttpClient(handler);
            var channels = new AlertChannelManagerService(new TumLogOptions { StorageDirectory = dir }, http);
            var notifications = new ExternalNotificationService(
                channels,
                directHttpClient: http,
                options: Options.Create(new ExternalNotificationOptions { MaxRetries = 1, InitialBackoffMs = 0, TimeoutSeconds = 60 }));
            foreach (string host in new[] { "ok.example.com", "slow.example.com" })
            {
                var (_, error) = channels.CreateChannel(new CreateAlertChannelRequest { Name = host, Type = "webhook", EndpointUrl = $"https://{host}/soc" });
                Assert.Null(error);
            }

            var alert = new AlertNotification { Title = "breach", RiskScore = 90, SeverityBand = RiskSeverityBand.Critical };
            using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            Assert.Equal(1, await notifications.DispatchAsync(TenantIds.Default, alert, deadline.Token));
            Assert.Equal(["ok.example.com", "slow.example.com"], handler.Hosts);

            // With nothing accepted, a cancelled dispatch still reports the cancellation.
            handler.StallEverything = true;
            using var second = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => notifications.DispatchAsync(TenantIds.Default, alert, second.Token));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    private sealed class StallingHandler(string stalledHost) : HttpMessageHandler
    {
        public bool StallEverything { get; set; }

        public List<string> Hosts { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string host = request.RequestUri!.Host;
            lock (Hosts)
            {
                Hosts.Add(host);
            }

            if (StallEverything || host == stalledHost)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    // =========================================================================
    // 6. Shared-store refresh, deletion, cancellation, snapshots
    // =========================================================================

    [Fact]
    public async Task SlaBreach_AReplicaThatLosesTheClaimTakesOverWhatTheWinnerStored_AndOnlyThen()
    {
        string dir = CreateTempDir("inc_sla_refresh");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var store = new InMemoryIncidentStoreHarness();
            var svc = BreachService(dir, clock, notifier, new RefusableLedger(Path.Combine(dir, "ledger")), store);
            string id = CreateCritical(svc, "Another replica finishes it");
            clock.Advance(TimeSpan.FromMinutes(16));

            // Another replica holds the claim and has stored nothing yet: the lease alone is not completion.
            store.Claim = null;
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.False(svc.GetIncident(id)!.Sla!.BreachEscalated);

            // It completes both steps; this replica's cached case must show them without a restart.
            DateTimeOffset doneAt = clock.GetUtcNow();
            store.ChangeBehindTheCache(id, row => row with { SlaBreachEscalated = true, SlaBreachEscalatedAtUtc = doneAt, SlaBreachNotifiedAtUtc = doneAt });
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.True(svc.GetIncident(id)!.Sla!.BreachEscalated);
            Assert.Empty(notifier.Dispatched);
            Assert.Equal(0, svc.PendingBreachStateCount);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_NotificationOnlyProgressFromAnotherReplicaKeepsTheLedgerRecordPending()
    {
        string dir = CreateTempDir("inc_sla_notified_only");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier { Delivers = false };
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger")) { Refuse = true };
            var store = new InMemoryIncidentStoreHarness();
            var svc = BreachService(dir, clock, notifier, ledger, store);
            string id = CreateCritical(svc, "Notified elsewhere, never recorded");
            clock.Advance(TimeSpan.FromMinutes(16));

            // Both steps fail here: the ledger record stays pending.
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Single(notifier.Dispatched);

            // Another replica holds the claim and stores the notification only; the case then closes.
            store.Claim = null;
            svc.TransitionIncident(id, new TransitionIncidentRequest { TargetStatus = "investigating" }, "admin");
            svc.TransitionIncident(id, new TransitionIncidentRequest { TargetStatus = "resolved", ResolutionReasonCode = "remediated" }, "admin");
            store.ChangeBehindTheCache(id, row => row with { SlaBreachNotifiedAtUtc = clock.GetUtcNow() });
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.True(svc.PendingBreachStateCount > 0);   // the unconfirmed ledger record is still owed

            // The other replica is gone and the ledger recovers: this one records it, without alerting again.
            store.Claim = new(false, true);
            ledger.Refuse = false;
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(1, ledger.Count(Breached));
            Assert.Single(notifier.Dispatched);
            Assert.True(svc.GetIncident(id)!.Sla!.BreachEscalated);
            Assert.Equal(0, svc.PendingBreachStateCount);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ANotificationRetryIsNotSentForACaseAnotherReplicaDeleted()
    {
        string dir = CreateTempDir("inc_sla_retry_deleted");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier { Delivers = false };
            var store = new InMemoryIncidentStoreHarness();
            var svc = BreachService(dir, clock, notifier, new RefusableLedger(Path.Combine(dir, "ledger")), store);
            string id = CreateCritical(svc, "Deleted while its alert is pending");
            clock.Advance(TimeSpan.FromMinutes(16));

            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Single(notifier.Dispatched);

            // Another replica deletes the case; this one still caches it and its retry timer has run out.
            store.DeleteIncident(id);
            clock.Advance(TimeSpan.FromMinutes(6));
            notifier.Delivers = true;
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());

            Assert.Single(notifier.Dispatched);
            Assert.Null(svc.GetIncident(id));
            Assert.Equal(0, svc.PendingBreachStateCount);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_DeletingACaseClearsItsPendingDeliveryState()
    {
        string dir = CreateTempDir("inc_sla_delete_state");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier { Delivers = false };
            var svc = BreachService(dir, clock, notifier, new RefusableLedger(Path.Combine(dir, "ledger")));
            string id = CreateCritical(svc, "Deleted with a pending alert");
            clock.Advance(TimeSpan.FromMinutes(16));
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.True(svc.PendingBreachStateCount > 0);

            Assert.True(svc.DeleteIncident(id));

            Assert.Equal(0, svc.PendingBreachStateCount);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ACaseNotedWhileItsAlertIsInFlightKeepsTheNewerUpdateTime()
    {
        string dir = CreateTempDir("inc_sla_updated_at");
        try
        {
            var start = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
            var clock = new FakeTimeProvider(start);
            var notifier = new RecordingNotifier();
            var svc = BreachService(dir, clock, notifier, new RefusableLedger(Path.Combine(dir, "ledger")));
            string id = CreateCritical(svc, "Noted during delivery");
            clock.Advance(TimeSpan.FromMinutes(16));
            DateTimeOffset noteAt = clock.GetUtcNow().AddMinutes(1);
            notifier.OnNotify = () =>
            {
                clock.Advance(TimeSpan.FromMinutes(1));
                svc.AddNote(id, new AddIncidentNoteRequest { Content = "analyst note" }, "analyst1");
            };

            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());

            var incident = svc.GetIncident(id)!;
            Assert.Single(incident.Notes);
            Assert.Equal(noteAt, incident.UpdatedAtUtc);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ACancelledScanAppendsNothingToTheLedgerAndALaterScanStillRecordsIt()
    {
        string dir = CreateTempDir("inc_sla_cancelled");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var svc = BreachService(dir, clock, notifier, ledger);
            CreateCritical(svc, "Scan cancelled before it starts");
            clock.Advance(TimeSpan.FromMinutes(16));

            using var cts = new CancellationTokenSource();
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => svc.EvaluateSlaBreachesAsync(cts.Token));
            Assert.Equal(0, ledger.Count(Breached));
            Assert.Empty(notifier.Dispatched);

            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(1, ledger.Count(Breached));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ACaseDeletedWhileItsAlertIsInFlightLeavesNothingToRetry()
    {
        string dir = CreateTempDir("inc_sla_deleted_in_flight");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier { Delivers = false };
            var svc = BreachService(dir, clock, notifier, new RefusableLedger(Path.Combine(dir, "ledger")));
            string id = CreateCritical(svc, "Deleted during delivery");
            clock.Advance(TimeSpan.FromMinutes(16));
            notifier.OnNotify = () => Assert.True(svc.DeleteIncident(id));

            await svc.EvaluateSlaBreachesAsync();

            Assert.Single(notifier.Dispatched);
            Assert.Equal(0, svc.PendingBreachStateCount);
            clock.Advance(TimeSpan.FromMinutes(6));
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Single(notifier.Dispatched);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_AnUnreadableSharedStoreDoesNotStopTheScanAndIsReadAgainLater()
    {
        string dir = CreateTempDir("inc_sla_read_failure");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var store = new InMemoryIncidentStoreHarness { Claim = null, FailReads = true };
            var svc = BreachService(dir, clock, notifier, new RefusableLedger(Path.Combine(dir, "ledger")), store);
            CreateCritical(svc, "Store read fails");
            clock.Advance(TimeSpan.FromMinutes(16));

            // The claim is held elsewhere and its progress cannot be read: nothing is sent, nothing throws.
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Empty(notifier.Dispatched);

            store.FailReads = false;
            store.Claim = new IncidentSlaBreachClaim(false, false);
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Single(notifier.Dispatched);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_AnEscalationAnotherReplicaStoredIsAdoptedAndOnlyItsAlertIsSentHere()
    {
        string dir = CreateTempDir("inc_sla_adopt_escalation");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var store = new InMemoryIncidentStoreHarness { Claim = null };
            var svc = BreachService(dir, clock, notifier, ledger, store);
            string id = CreateCritical(svc, "Escalated elsewhere, alert not yet sent");
            clock.Advance(TimeSpan.FromMinutes(16));

            // The other replica recorded the breach but has not delivered the alert (stored escalation, no notification).
            DateTimeOffset escalatedAt = clock.GetUtcNow();
            store.ChangeBehindTheCache(id, row => row with { SlaBreachEscalated = true, SlaBreachEscalatedAtUtc = escalatedAt });
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.True(svc.GetIncident(id)!.Sla!.BreachEscalated);
            Assert.Empty(notifier.Dispatched);

            // Once this replica holds the claim it delivers the alert but does not record the breach a second time.
            store.Claim = new IncidentSlaBreachClaim(true, false);
            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());
            Assert.Single(notifier.Dispatched);
            Assert.Equal(0, ledger.Count(Breached));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ACaseGoneFromThisReplicaWhileTheClaimWasPendingIsSkipped()
    {
        string dir = CreateTempDir("inc_sla_gone_locally");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var store = new InMemoryIncidentStoreHarness { Claim = null, IgnoreDeletes = true };
            var svc = BreachService(dir, clock, notifier, new RefusableLedger(Path.Combine(dir, "ledger")), store);
            string id = CreateCritical(svc, "Removed here, still stored");
            clock.Advance(TimeSpan.FromMinutes(16));
            store.OnClaim = () => svc.DeleteIncident(id);

            Assert.Equal(0, await svc.EvaluateSlaBreachesAsync());

            Assert.Null(svc.GetIncident(id));
            Assert.Empty(notifier.Dispatched);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SlaBreach_ACancellationDuringTheLedgerAppendStopsTheScanAndALaterScanRecordsTheBreachOnce()
    {
        string dir = CreateTempDir("inc_sla_cancel_append");
        try
        {
            var clock = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var notifier = new RecordingNotifier();
            var ledger = new RefusableLedger(Path.Combine(dir, "ledger"));
            var svc = BreachService(dir, clock, notifier, ledger);
            CreateCritical(svc, "Cancelled while the ledger is busy");
            clock.Advance(TimeSpan.FromMinutes(16));

            using var cts = new CancellationTokenSource();
            ledger.BeforeAppend = cts.Cancel;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => svc.EvaluateSlaBreachesAsync(cts.Token));
            Assert.Equal(0, ledger.Count(Breached));
            Assert.Empty(notifier.Dispatched);

            ledger.BeforeAppend = null;
            Assert.Equal(1, await svc.EvaluateSlaBreachesAsync());
            Assert.Equal(1, ledger.Count(Breached));
            Assert.Single(notifier.Dispatched);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void ListIncidents_UnassignedFilterReturnsOnlyCasesWithoutAnAssignee()
    {
        string dir = CreateTempDir("inc_list_unassigned");
        try
        {
            var svc = BreachService(dir, new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero)), new RecordingNotifier(), new RefusableLedger(Path.Combine(dir, "ledger")));
            string free = CreateCritical(svc, "Nobody yet");
            string taken = CreateCritical(svc, "Taken");
            svc.AssignIncident(taken, new AssignIncidentRequest { AssignedTo = "analyst1" }, "admin");

            Assert.Equal([free], svc.ListIncidents(assigneeFilter: "unassigned").Items.Select(i => i.IncidentId));
            Assert.Equal([taken], svc.ListIncidents(assigneeFilter: "analyst1").Items.Select(i => i.IncidentId));
            Assert.Empty(svc.ListIncidents(assigneeFilter: "someone-else").Items);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void Incident_SnapshotsCannotEditWhatTheServiceHolds()
    {
        string dir = CreateTempDir("inc_snapshot");
        try
        {
            var svc = BreachService(dir, new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero)), new RecordingNotifier(), new RefusableLedger(Path.Combine(dir, "ledger")));
            string id = CreateCritical(svc, "Snapshot");
            svc.AssignIncident(id, new AssignIncidentRequest { AssignedTo = "analyst1" }, "admin");
            var noted = svc.AddNote(id, new AddIncidentNoteRequest { Content = "original" }, "analyst1");
            Assert.NotNull(noted);

            var snapshot = svc.GetIncident(id)!;
            snapshot.AssignmentHistory[0].Actor = "tampered";
            snapshot.Notes[0].Content = "tampered";
            noted.Notes[0].Author = "tampered";

            var again = svc.GetIncident(id)!;
            Assert.Equal("admin", again.AssignmentHistory[0].Actor);
            Assert.Equal("original", again.Notes[0].Content);
            Assert.Equal("analyst1", again.Notes[0].Author);
        }
        finally
        {
            CleanupDir(dir);
        }
    }


    private sealed class StatusHandler : HttpMessageHandler
    {
        public HttpStatusCode Status { get; set; }

        public List<string> Hosts { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Hosts.Add(request.RequestUri!.Host);
            return Task.FromResult(new HttpResponseMessage(Status));
        }
    }
}
