// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>Off-hot-path Sigma sandbox trace, alias suggestion confidence, and dry-run preview.</summary>
[Collection(SigmaExplainTests.TraceCollection)]
public sealed class SigmaExplainTests
{
    // The trace invocation counter is process-wide, so every class that runs traces shares this collection.
    public const string TraceCollection = "SigmaTrace";

    private static SigmaRule Rule(string id, string? product = null, string? service = null, string field = "PayloadSanitized|contains", string value = "needle")
        => new()
        {
            Id = id,
            Title = $"Rule {id}",
            LogSource = new SigmaLogSource { Product = product, Service = service },
            Selections = new() { ["selection"] = new() { [field] = new() { value } } },
            Condition = "selection"
        };

    private static TumLogEntry Entry(string? product = null, string? service = null, string payload = "has needle", string? clientIp = null)
    {
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal);
        if (product != null) attrs[TumLogAttributes.LogSourceProduct] = product;
        if (service != null) attrs[TumLogAttributes.LogSourceService] = service;
        return new TumLogEntry { EventName = "TEST.EVENT", PayloadSanitized = payload, ClientIp = clientIp, Attributes = attrs };
    }

    private static SigmaRuleEngine Engine(params SigmaRule[] rules)
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 });
        engine.RegisterRules(rules);
        return engine;
    }

    private static SigmaEngineTraceResult Trace(SigmaRuleEngine engine, TumLogEntry entry, string? ruleId = null, int maxRules = 100, TimeSpan? timeout = null)
        => SigmaExplainTracer.Trace(entry, engine.GetRules(), engine.GetLogsourceRouting(), engine.GetEvaluationSettings(),
            engine.GetLogsourceRoutingLimits(), ruleId, maxRules, timeout);

    [Fact]
    public void Trace_Match_ReportsBucketsBitmaskAndDecidingSelection()
    {
        var result = Trace(Engine(Rule("m", product: "windows")), Entry(product: "windows"));

        Assert.Equal(1, result.MatchedRuleCount);
        Assert.Contains("product:windows (1)", result.LogsourceStage.MatchedBuckets);
        var rule = Assert.Single(result.RuleTraces);
        Assert.True(rule.Bitmask.Passed);
        Assert.Equal("selection matched", rule.DecidingNode);
        Assert.Empty(result.LogsourceStage.SuggestedAliases);
    }

    [Fact]
    public void Trace_AppliedAlias_IsReportedFromTo()
    {
        var engine = Engine(Rule("k", product: "kubernetes"));
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["k8s"] = "kubernetes" }, null, SigmaLogsourceRoutingLimits.Default));

        var result = Trace(engine, Entry(product: "k8s"));

        var applied = Assert.Single(result.LogsourceStage.AppliedAliases);
        Assert.Equal(("product", "k8s", "kubernetes"), (applied.Dimension, applied.From, applied.To));
        Assert.Equal(1, result.MatchedRuleCount);
    }

    [Theory]
    [InlineData("k8s", null, "kubernetes", null, "k8s", "kubernetes", "curated_synonym")]
    [InlineData("kube", null, "kubernetes", null, "kube", "kubernetes", "curated_synonym")]
    [InlineData(null, "kube_apiserver", null, "kube-apiserver", "kube_apiserver", "kube-apiserver", "exact_normalized")]
    public void Trace_LogsourceMiss_SuggestsOnlyHighConfidenceAlias(
        string? eventProduct, string? eventService, string? ruleProduct, string? ruleService, string from, string to, string confidence)
    {
        var result = Trace(Engine(Rule("r", ruleProduct, ruleService)), Entry(eventProduct, eventService), ruleId: "r");

        Assert.Equal(0, result.MatchedRuleCount);
        var rule = Assert.Single(result.RuleTraces);
        Assert.False(rule.Stage2Matched);
        Assert.Equal("logsource_mismatch", rule.SkippedReason);
        Assert.NotEmpty(result.LogsourceStage.MissedReasons);
        var suggestion = Assert.Single(result.LogsourceStage.SuggestedAliases);
        Assert.Equal((from, to, confidence), (suggestion.From, suggestion.To, suggestion.Confidence));
    }

    [Theory]
    [InlineData("kubernetess", "kubernetes")] // one typo away: never fuzzy-guessed
    [InlineData("linux", "kubernetes")]
    [InlineData("k8s", "windows")] // synonym target is not loaded
    public void Trace_LogsourceMiss_NoGuessSuggestion(string eventProduct, string ruleProduct)
    {
        var result = Trace(Engine(Rule("r", ruleProduct)), Entry(eventProduct));

        Assert.NotEmpty(result.LogsourceStage.MissedReasons);
        Assert.Empty(result.LogsourceStage.SuggestedAliases);
    }

    [Fact]
    public void Trace_AmbiguousNormalizedTarget_IsNotSuggested()
    {
        var result = Trace(Engine(Rule("a", "acme-edr"), Rule("b", "acme_edr")), Entry(product: "acmeedr"));

        Assert.Empty(result.LogsourceStage.SuggestedAliases);
    }

    [Fact]
    public void Trace_AliasThatDoesNotRouteTheEvent_IsNotSuggested()
    {
        // One alias map serves every dimension: win -> windows also turns service 'win' into 'windows', and
        // win -> w-in turns product 'win' into 'w-in', so neither alias routes this event to the rule.
        var result = Trace(Engine(Rule("r", "windows", "w-in")), Entry("win", "win"), ruleId: "r");

        Assert.NotEmpty(result.LogsourceStage.MissedReasons);
        Assert.Empty(result.LogsourceStage.SuggestedAliases);
    }

    [Fact]
    public void Trace_AliasThatRoutesTheEvent_IsStillSuggestedWithMultipleDimensions()
    {
        var result = Trace(Engine(Rule("r", "windows", "w-in")), Entry("win", "w-in"), ruleId: "r");

        var suggestion = Assert.Single(result.LogsourceStage.SuggestedAliases);
        Assert.Equal(("product", "win", "windows"), (suggestion.Dimension, suggestion.From, suggestion.To));
    }

    [Fact]
    public void Trace_MissingRequiredField_ListsIt()
    {
        var engine = Engine(Rule("ip", field: "ClientIp", value: "10.0.0.1"));

        var rule = Assert.Single(Trace(engine, Entry()).RuleTraces);

        Assert.False(rule.Evaluated);
        Assert.Equal("missing_required_fields", rule.SkippedReason);
        Assert.Equal("ClientIp", Assert.Single(rule.Bitmask.MissingRequiredFields));
    }

    [Fact]
    public void Trace_ConditionFalse_NamesTheDecidingFilter_AndRegexResult()
    {
        var rule = Rule("c", field: "PayloadSanitized|re", value: "need[a-z]+");
        rule.Selections["filter"] = new() { ["PayloadSanitized|contains"] = new() { "allowed" } };
        rule.Condition = "selection and not filter";

        var trace = Assert.Single(Trace(Engine(rule), Entry(payload: "needle but allowed")).RuleTraces);

        Assert.True(trace.Evaluated);
        Assert.False(trace.Matched);
        Assert.StartsWith("not filter", trace.DecidingNode, StringComparison.Ordinal);
        var predicate = trace.Selectors.Single(s => s.SelectorName == "selection").Predicates.Single();
        Assert.Equal("regex", predicate.MatchKind);
        Assert.Equal("needle", predicate.RegexMatchValue);
        Assert.Equal("and", trace.ConditionTree!.NodeType);
    }

    [Fact]
    public void Trace_MatchOutcome_AgreesWithEngineForShippedRules()
    {
        string dir = Directory.GetCurrentDirectory();
        while (!Directory.Exists(Path.Combine(dir, "rules"))) dir = Directory.GetParent(dir)!.FullName;
        var rules = Directory.GetFiles(Path.Combine(dir, "rules"), "*.yml", SearchOption.AllDirectories)
            .Select(f => SigmaRuleParser.ParseYaml(File.ReadAllText(f))).Where(r => r.Correlation == null).ToArray();
        // One event per shipped contains value, so the comparison exercises real positives and negatives.
        var needles = rules.SelectMany(r => r.Selections.Values).SelectMany(s => s.Values).SelectMany(v => v).Distinct().ToList();
        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Linear });
        engine.RegisterRules(rules);

        int positives = 0;
        foreach (string needle in needles)
        {
            var entry = new TumLogEntry
            {
                EventName = needle,
                PayloadSanitized = needle,
                RequestPath = needle,
                UserId = needle,
                Severity = "HIGH",
                HttpMethod = "POST",
                StatusCode = 200,
                ClientIp = "10.0.0.1"
            };
            var expected = engine.Evaluate(entry).Select(m => m.RuleId).Order(StringComparer.Ordinal).ToArray();
            var actual = Trace(engine, entry, maxRules: SigmaExplainTracer.HardMaxRules).RuleTraces
                .Where(t => t.Matched).Select(t => t.RuleId).Order(StringComparer.Ordinal).ToArray();
            Assert.Equal(expected, actual);
            positives += expected.Length;
        }

        Assert.True(positives > 0);
    }

    [Fact]
    public void Trace_RuleCapAndTimeout_Truncate()
    {
        var engine = Engine(Rule("a"), Rule("b"));

        var capped = Trace(engine, Entry(), maxRules: 1);
        Assert.True(capped.Truncated);
        Assert.Equal("max_rules_cap", capped.TruncatedReason);
        Assert.Single(capped.RuleTraces);

        var exact = Trace(engine, Entry(), maxRules: 2);
        Assert.False(exact.Truncated);

        var timedOut = Trace(engine, Entry(), timeout: TimeSpan.Zero);
        Assert.Equal("timeout", timedOut.TruncatedReason);
        Assert.Empty(timedOut.RuleTraces);
    }

    [Fact]
    public void Ingestion_NeverInvokesTheTracer()
    {
        var engine = Engine(Rule("a", "windows"));
        long before = SigmaExplainTracer.TotalTraceInvocations;

        for (int i = 0; i < 50; i++)
        {
            engine.Evaluate(Entry(product: "windows"));
            engine.Evaluate(Entry(product: "k8s"));
        }

        Assert.Equal(before, SigmaExplainTracer.TotalTraceInvocations);
        Trace(engine, Entry());
        Assert.Equal(before + 1, SigmaExplainTracer.TotalTraceInvocations);
    }

    [Fact]
    public async Task Service_ValidatesInput_AndGatesStoredEventLookup()
    {
        var ledger = new RecordingLedger(Entry(product: "windows"));
        var service = new SigmaExplainService(Engine(Rule("a", "windows")), ledgerStorage: ledger);
        string id = ledger.Entries[0].LogId;

        await Assert.ThrowsAsync<ArgumentException>(() => service.ExplainAsync(new SigmaExplainRequest(), true));
        await Assert.ThrowsAsync<ArgumentException>(() => service.ExplainAsync(new SigmaExplainRequest { RawLog = "x", EventId = id }, true));
        await Assert.ThrowsAsync<ArgumentException>(() => service.ExplainAsync(
            new SigmaExplainRequest { RawLog = new string('a', LogDecoderPipeline.MaxRawLogLength + 1) }, true));
        await Assert.ThrowsAsync<ArgumentException>(() => service.ExplainAsync(
            new SigmaExplainRequest { RawLog = "x", RuleId = new string('r', SigmaExplainService.MaxIdentifierLength + 1) }, true));
        await Assert.ThrowsAsync<ArgumentException>(() => service.ExplainAsync(new SigmaExplainRequest { RawLog = "x", MaxRules = 0 }, true));
        await Assert.ThrowsAsync<ArgumentException>(() => service.ExplainAsync(
            new SigmaExplainRequest { RawLog = "x", TimeoutMs = SigmaExplainService.MaxTimeoutMs + 1 }, true));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => service.ExplainAsync(new SigmaExplainRequest { EventId = id }, false));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => service.ExplainAsync(new SigmaExplainRequest { EventId = "missing" }, true));

        var boundary = await service.ExplainAsync(new SigmaExplainRequest { RawLog = new string('a', LogDecoderPipeline.MaxRawLogLength) }, true);
        Assert.False(boundary.Persisted);

        var stored = await service.ExplainAsync(new SigmaExplainRequest { EventId = id }, true);
        Assert.Equal("stored_event", stored.DecoderStage.InputKind);
        Assert.Equal(1, stored.MatchedRuleCount);
        Assert.Equal(0, ledger.AppendCount);
    }

    [Fact]
    public async Task Service_RawLog_IsDecodedSanitizedAndNeverPersisted()
    {
        var ledger = new RecordingLedger();
        var service = new SigmaExplainService(Engine(Rule("a", value: "needle")), ledgerStorage: ledger);

        var result = await service.ExplainAsync(new SigmaExplainRequest { RawLog = "needle from alice@example.com" }, false);

        Assert.Equal("raw_log", result.DecoderStage.InputKind);
        Assert.NotEmpty(result.DecoderStage.DecoderName);
        Assert.DoesNotContain("alice@example.com", result.DecoderStage.SanitizedPayloadPreview, StringComparison.Ordinal);
        Assert.True(result.DecoderStage.PiiRedactedCount > 0);
        Assert.Equal(0, ledger.AppendCount);
    }

    [Fact]
    public async Task DryRun_ReportsNewMatches_WithoutChangingTheLiveEngine()
    {
        var ledger = new RecordingLedger(Entry(product: "k8s"));
        var engine = Engine(Rule("k", "kubernetes"));
        var routing = engine.GetLogsourceRouting();
        var mode = engine.GetEvaluationSettings();
        var service = new SigmaExplainService(engine, ledgerStorage: ledger);

        var preview = await service.DryRunConfigAsync(new SigmaEngineDryRunRequest
        {
            AddAlias = new SigmaAliasPatchDto { From = "k8s", To = "kubernetes" },
            Mode = "Linear",
            GlobalBucketProducts = new List<string> { "kubernetes" },
            GlobalBucketWarningThreshold = 1,
            EventId = ledger.Entries[0].LogId
        }, true);

        Assert.False(preview.Persisted);
        Assert.Equal(1, preview.GlobalBucketDelta);
        Assert.True(preview.After.GlobalBucketWarning);
        Assert.Contains(preview.BucketDeltas, d => d.Bucket == "product:kubernetes" && d.Delta == -1);
        Assert.Equal("k", Assert.Single(preview.EventImpact!.NewlyMatchedRules).RuleId);
        Assert.Same(routing, engine.GetLogsourceRouting());
        Assert.Equal(mode, engine.GetEvaluationSettings());
        Assert.Empty(engine.Evaluate(Entry(product: "k8s")));
        Assert.Equal(0, ledger.AppendCount);
    }

    [Fact]
    public async Task DryRun_EventImpact_IsNotCutByTheTraceRuleCap()
    {
        var rules = Enumerable.Range(0, SigmaExplainTracer.HardMaxRules + 5).Select(i => Rule($"w{i:D3}", "windows")).ToList();
        rules.Add(Rule("zzz", "kubernetes"));
        var ledger = new RecordingLedger(Entry(product: "k8s"));
        var engine = Engine(rules.ToArray());
        engine.UpdateEvaluationSettings(SigmaEngineRuntimeMode.Create(SigmaEvaluationMode.Linear, false, 0, 25));
        var service = new SigmaExplainService(engine, ledgerStorage: ledger);

        var preview = await service.DryRunConfigAsync(new SigmaEngineDryRunRequest { EventId = ledger.Entries[0].LogId }, true);

        Assert.Equal(rules.Count, preview.EventImpact!.MatchedCountBefore);
        Assert.Empty(preview.EventImpact.NewlyMatchedRules);
        Assert.Empty(preview.EventImpact.NoLongerMatchedRules);
    }

    [Fact]
    public async Task DryRun_PaddedAliasKey_ReplacesTheExistingEntry()
    {
        var engine = Engine(Rule("w", "windows"));
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["win"] = "windows" }, null, SigmaLogsourceRoutingLimits.Default));
        var service = new SigmaExplainService(engine, ledgerStorage: new RecordingLedger());

        var preview = await service.DryRunConfigAsync(new SigmaEngineDryRunRequest
        {
            AddAlias = new SigmaAliasPatchDto { From = " WIN ", To = "windows" }
        }, false);

        Assert.Equal("windows", Assert.Single(preview.EffectiveLogsourceAliases, kv => kv.Key == "win").Value);
        Assert.Single(preview.EffectiveLogsourceAliases);
    }

    [Fact]
    public async Task Service_RawLogPreview_ShowsTheHostnameTheRuleEvaluates()
    {
        var engine = Engine(Rule("h", field: "Hostname", value: "alpha"));
        var service = new SigmaExplainService(engine, ledgerStorage: new RecordingLedger());

        var result = await service.ExplainAsync(new SigmaExplainRequest
        {
            RawLog = "{\"host\":\"alpha\",\"hostname\":\"beta\",\"message\":\"probe\",\"tag\":\"kept\"}"
        }, false);

        Assert.Equal(1, result.MatchedRuleCount);
        var fields = result.DecoderStage.ExtractedFields;
        Assert.Equal("alpha", fields.First(kv => string.Equals(kv.Key, "hostname", StringComparison.OrdinalIgnoreCase)).Value);
        Assert.Equal("kept", fields.First(kv => string.Equals(kv.Key, "tag", StringComparison.OrdinalIgnoreCase)).Value);
    }

    [Fact]
    public void Engine_DiagnosticSnapshot_NeverMixesRoutingAndModeFromTwoUpdates()
    {
        var engine = Engine(Rule("w", "windows"));
        var aliased = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["linux"] = "windows" }, null, SigmaLogsourceRoutingLimits.Default);
        var indexed = SigmaEngineRuntimeMode.Create(SigmaEvaluationMode.Indexed, false, 0, 25);
        var linear = SigmaEngineRuntimeMode.Create(SigmaEvaluationMode.Linear, false, 0, 25);
        engine.UpdateEngineConfiguration(aliased, indexed);

        using var stop = new CancellationTokenSource();
        var writer = Task.Run(() =>
        {
            for (int i = 0; i < 2000; i++)
            {
                if (i % 2 == 0) engine.UpdateEngineConfiguration(SigmaLogsourceRoutingConfig.Empty, linear);
                else engine.UpdateEngineConfiguration(aliased, indexed);
            }
            stop.Cancel();
        });

        int reads = 0;
        while (!stop.IsCancellationRequested || reads == 0)
        {
            var state = engine.GetDiagnosticSnapshot();
            bool hasAlias = state.Routing.Aliases.Count == 1;
            Assert.Equal(hasAlias, state.RuntimeMode.Mode == SigmaEvaluationMode.Indexed);
            reads++;
        }
        writer.GetAwaiter().GetResult();

        // The config pair is published together and the snapshot copies rule state.
        var snapshot = engine.GetDiagnosticSnapshot();
        engine.SetRuleEnabled("w", false);
        Assert.True(Assert.Single(snapshot.Rules).Enabled);
        Assert.False(Assert.Single(engine.GetDiagnosticSnapshot().Rules).Enabled);
    }

    [Theory]
    [InlineData("nonsense", null, null)]
    [InlineData(null, -1, null)]
    [InlineData(null, SigmaEngineOptions.MaxHybridLinearThreshold + 1, null)]
    [InlineData(null, null, 0)]
    public async Task DryRun_RejectsInvalidRuntimeSettings(string? mode, int? threshold, int? warning)
    {
        var service = new SigmaExplainService(Engine(), ledgerStorage: new RecordingLedger());

        await Assert.ThrowsAsync<ArgumentException>(() => service.DryRunConfigAsync(new SigmaEngineDryRunRequest
        {
            Mode = mode,
            HybridLinearThreshold = threshold,
            GlobalBucketWarningThreshold = warning
        }, false));
    }

    private sealed class RecordingLedger(params TumLogEntry[] entries) : ITamperProofLogStorage
    {
        public TumLogEntry[] Entries { get; } = entries;
        public int AppendCount { get; private set; }

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            AppendCount++;
            throw new InvalidOperationException("The sandbox must never append.");
        }

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Entries);

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default) => Task.FromResult(true);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult("[]");

        public IEnumerable<TumLogEntry> ReadSealedEntries() => Entries;
    }
}
