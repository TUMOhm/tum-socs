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
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Persistence;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

[Collection(SigmaExplainTests.TraceCollection)]
public sealed partial class SigmaLogsourceRoutingTests
{
    private static readonly string[] ExpectedNormalizedGlobals = ["baseline_app", "custom_global"];
    private static readonly string[] EmptyStringGlobal = [""];
    private static readonly string[] WildcardGlobal = ["*"];
    private static readonly string[] ControlCharGlobal = ["bad\0prod"];
    private static readonly string[] ExactBoundaryGlobals = ["prod1234", "p2"];
    private static readonly string[] OverCapGlobals = ["g1", "g2", "g3"];
    private static readonly string[] OverLengthGlobal = ["123456789"];
    private static readonly string[] CorpEdrGlobal = ["CORP_EDR"];
    private static readonly string[] ExpectedCorpBaselineGlobal = ["corp_baseline"];
    private static readonly string[] ExpectedBootGlobal = ["boot_global"];
    private static readonly string[] ExpectedBuiltInTumlog = ["tumlog"];
    private static readonly string[] ExpectedCustomGlobal = ["custom_global"];
    private static readonly string[] ExpectedFileGlobal = ["file_global"];
    private static readonly string[] DelegatedSettingsPermissions = [SiemPermissions.SettingsRead, SiemPermissions.SettingsManage];

    private static SigmaRule MakeRule(string id, string? product, string? service = null, string? category = null, string needle = "alert-payload")
    {
        return new SigmaRule
        {
            Id = id,
            Title = $"Rule {id}",
            LogSource = new SigmaLogSource
            {
                Product = product,
                Service = service,
                Category = category
            },
            Selections = new()
            {
                ["selection"] = new() { ["PayloadSanitized|contains"] = new() { needle } }
            },
            Condition = "selection"
        };
    }

    private static TumLogEntry MakeTaggedEntry(string? product, string? service = null, string? category = null, string payload = "alert-payload")
    {
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal);
        if (product != null) attrs[TumLogAttributes.LogSourceProduct] = product;
        if (service != null) attrs[TumLogAttributes.LogSourceService] = service;
        if (category != null) attrs[TumLogAttributes.LogSourceCategory] = category;

        return new TumLogEntry
        {
            EventName = "TEST.EVENT",
            PayloadSanitized = payload,
            Attributes = attrs
        };
    }

    // =========================================================================
    // 1. Validation: normalization, 1-hop, multi-hop, cycles, self-map, caps
    // =========================================================================

    [Fact]
    public void Validation_NormalizesLowercaseTrimsDeduplicatesAndAllowsFanIn()
    {
        var rawAliases = new Dictionary<string, string>
        {
            ["  K8S "] = " Kubernetes ",
            ["KUBE"] = "kubernetes",
            ["Kube_Api"] = "kube-apiserver"
        };
        var rawGlobals = new List<string> { "  Custom_Global ", "custom_global", "Baseline_App" };

        bool ok = SigmaLogsourceRoutingConfig.TryCreate(
            rawAliases,
            rawGlobals,
            SigmaLogsourceRoutingLimits.Default,
            out var config,
            out string? error);

        Assert.True(ok, error);
        Assert.NotNull(config);
        Assert.Equal(3, config!.Aliases.Count);
        Assert.Equal("kubernetes", config.Aliases["k8s"]);
        Assert.Equal("kubernetes", config.Aliases["kube"]);
        Assert.Equal("kube-apiserver", config.Aliases["kube_api"]);
        Assert.Equal(ExpectedNormalizedGlobals, config.GlobalBucketProducts);
    }

    [Fact]
    public void Validation_RejectsMultiHopChains()
    {
        var aliases = new Dictionary<string, string>
        {
            ["k8s"] = "kube",
            ["kube"] = "kubernetes"
        };

        bool ok = SigmaLogsourceRoutingConfig.TryCreate(
            aliases,
            Array.Empty<string>(),
            SigmaLogsourceRoutingLimits.Default,
            out var config,
            out string? error);

        Assert.False(ok);
        Assert.Null(config);
        Assert.Contains("Multi-hop", error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("a", "b", "b", "a")]
    public void Validation_RejectsTwoNodeCycle(string k1, string v1, string k2, string v2)
    {
        var aliases = new Dictionary<string, string> { [k1] = v1, [k2] = v2 };

        bool ok = SigmaLogsourceRoutingConfig.TryCreate(
            aliases,
            Array.Empty<string>(),
            SigmaLogsourceRoutingLimits.Default,
            out var config,
            out string? error);

        Assert.False(ok);
        Assert.Null(config);
        Assert.Contains("Cycle", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validation_RejectsThreeNodeCycleAndRhoCycle()
    {
        var cycle3 = new Dictionary<string, string>
        {
            ["a"] = "b",
            ["b"] = "c",
            ["c"] = "a"
        };
        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(cycle3, null, SigmaLogsourceRoutingLimits.Default, out _, out string? err3));
        Assert.Contains("Cycle", err3, StringComparison.OrdinalIgnoreCase);

        var rho = new Dictionary<string, string>
        {
            ["x"] = "y",
            ["y"] = "z",
            ["z"] = "y"
        };
        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(rho, null, SigmaLogsourceRoutingLimits.Default, out _, out string? errRho));
        Assert.Contains("Cycle", errRho, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("k8s", "k8s")]
    [InlineData("K8S", "k8s")]
    [InlineData(" k8s ", "K8S")]
    public void Validation_RejectsSelfMaps(string key, string target)
    {
        var aliases = new Dictionary<string, string> { [key] = target };

        bool ok = SigmaLogsourceRoutingConfig.TryCreate(
            aliases,
            null,
            SigmaLogsourceRoutingLimits.Default,
            out _,
            out string? error);

        Assert.False(ok);
        Assert.Contains("Self-mapping", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validation_RejectsDuplicateKeysAfterLowercaseNormalization()
    {
        var aliases = new List<KeyValuePair<string, string>>
        {
            new("K8S", "kubernetes"),
            new("k8s", "openshift")
        };

        bool ok = SigmaLogsourceRoutingConfig.TryCreate(
            aliases,
            null,
            SigmaLogsourceRoutingLimits.Default,
            out _,
            out string? error);

        Assert.False(ok);
        Assert.Contains("Duplicate", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validation_RejectsEmptyWildcardAndControlCharacters()
    {
        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            new[] { new KeyValuePair<string, string>("", "kubernetes") },
            null, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            new[] { new KeyValuePair<string, string>("k8s", "   ") },
            null, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            new[] { new KeyValuePair<string, string>("*", "kubernetes") },
            null, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            new[] { new KeyValuePair<string, string>("k8s", "*") },
            null, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            new[] { new KeyValuePair<string, string>("k8s\n", "kubernetes") },
            null, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            null, EmptyStringGlobal, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            null, WildcardGlobal, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            null, ControlCharGlobal, SigmaLogsourceRoutingLimits.Default, out _, out _));
    }

    [Fact]
    public void Validation_EnforcesHardCapsOnEntryCountAndStringLength_BoundaryExactVsExceed()
    {
        var limits = new SigmaLogsourceRoutingLimits(maxAliases: 2, maxGlobalBucketProducts: 2, maxValueLength: 8);

        // Exact boundary passes
        Assert.True(SigmaLogsourceRoutingConfig.TryCreate(
            new Dictionary<string, string> { ["12345678"] = "abcdefgh", ["k2"] = "v2" },
            ExactBoundaryGlobals,
            limits,
            out var exact,
            out string? exactErr), exactErr);
        Assert.Equal(2, exact!.Aliases.Count);
        Assert.Equal(2, exact.GlobalBucketProducts.Count);

        // Alias count cap exceeded
        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            new Dictionary<string, string> { ["a1"] = "v1", ["a2"] = "v2", ["a3"] = "v3" },
            null, limits, out _, out string? aliasCountErr));
        Assert.Contains("maximum", aliasCountErr, StringComparison.OrdinalIgnoreCase);

        // Global products count cap exceeded
        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            null, OverCapGlobals, limits, out _, out string? globalCountErr));
        Assert.Contains("maximum", globalCountErr, StringComparison.OrdinalIgnoreCase);

        // Key string length exceeded
        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            new Dictionary<string, string> { ["123456789"] = "ok" },
            null, limits, out _, out string? keyLenErr));
        Assert.Contains("length", keyLenErr, StringComparison.OrdinalIgnoreCase);

        // Target string length exceeded
        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            new Dictionary<string, string> { ["ok"] = "123456789" },
            null, limits, out _, out string? valLenErr));
        Assert.Contains("length", valLenErr, StringComparison.OrdinalIgnoreCase);

        // Global product length exceeded
        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            null, OverLengthGlobal, limits, out _, out string? prodLenErr));
        Assert.Contains("length", prodLenErr, StringComparison.OrdinalIgnoreCase);

        // Invalid boot limits fail closed
        Assert.Throws<ArgumentOutOfRangeException>(() => new SigmaLogsourceRoutingLimits(-1, 10, 10));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SigmaLogsourceRoutingLimits(SigmaEngineOptions.AbsoluteMaxLogsourceAliases + 1, 10, 10));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SigmaLogsourceRoutingLimits(10, -1, 10));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SigmaLogsourceRoutingLimits(10, 10, 0));
    }

    // =========================================================================
    // 2. Alias effect on matching (positive + negative) & Global-bucket products
    // =========================================================================

    [Fact]
    public void AliasMap_MatchesRulesAndEventsAcrossProductServiceCategory_PositiveAndNegative()
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0
        });

        engine.RegisterRule(MakeRule("k8s-rule", product: "k8s", service: "kube_api", category: "k8s_audit"));
        engine.RegisterRule(MakeRule("linux-rule", product: "linux", service: "auditd", category: "process_creation"));

        var k8sEvent = MakeTaggedEntry(product: "kubernetes", service: "kube-apiserver", category: "audit");
        var wrongServiceEvent = MakeTaggedEntry(product: "kubernetes", service: "etcd", category: "audit");
        var wrongProductEvent = MakeTaggedEntry(product: "windows", service: "kube-apiserver", category: "audit");

        // Without aliases, k8s rule does NOT match kubernetes event
        Assert.Empty(engine.Evaluate(k8sEvent));

        // Apply 1-hop aliases for product, service, and category
        var routing = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string>
            {
                ["K8S"] = "Kubernetes",
                ["kube_api"] = "kube-apiserver",
                ["k8s_audit"] = "audit"
            },
            Array.Empty<string>());
        engine.UpdateLogsourceRouting(routing);

        // Positive: k8s rule now meets kubernetes event
        var matched = engine.Evaluate(k8sEvent);
        Assert.Single(matched);
        Assert.Equal("k8s-rule", matched[0].RuleId);

        // Reverse direction: event tagged with alias meets rule tagged with canonical
        engine.RegisterRule(MakeRule("canon-k8s-rule", product: "kubernetes"));
        var aliasTaggedEvent = MakeTaggedEntry(product: "k8s", service: "kube_api", category: "k8s_audit");
        var reverseMatched = engine.Evaluate(aliasTaggedEvent).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("k8s-rule", reverseMatched);
        Assert.Contains("canon-k8s-rule", reverseMatched);
        Assert.DoesNotContain("linux-rule", reverseMatched);

        // Negative: mismatched service or product still does NOT match
        Assert.DoesNotContain(engine.Evaluate(wrongServiceEvent), m => m.RuleId == "k8s-rule");
        Assert.Empty(engine.Evaluate(wrongProductEvent));

        // Removing aliases immediately stops matching k8s rule against kubernetes event
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Empty);
        Assert.DoesNotContain(engine.Evaluate(k8sEvent), m => m.RuleId == "k8s-rule");
    }

    [Fact]
    public void GlobalBucketProducts_AlwaysEvaluateExtraConfiguredProductsAlongsideTumlogAndUntyped()
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0
        });

        engine.RegisterRule(MakeRule("tumlog-rule", product: "tumlog", category: "webserver"));
        engine.RegisterRule(MakeRule("untyped-rule", product: null));
        engine.RegisterRule(MakeRule("corp-global-rule", product: "corp_edr", category: "alert"));
        engine.RegisterRule(MakeRule("aliased-global-rule", product: "edr_short", category: "alert"));
        engine.RegisterRule(MakeRule("linux-scoped-rule", product: "linux", category: "process_creation"));

        var windowsEvent = MakeTaggedEntry(product: "windows", category: "process_creation");

        // Initially only tumlog and untyped match
        var initial = engine.Evaluate(windowsEvent).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("tumlog-rule", initial);
        Assert.Contains("untyped-rule", initial);
        Assert.DoesNotContain("corp-global-rule", initial);
        Assert.DoesNotContain("aliased-global-rule", initial);
        Assert.DoesNotContain("linux-scoped-rule", initial);

        // Promote corp_edr to global bucket + alias edr_short -> corp_edr
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["edr_short"] = "corp_edr" },
            CorpEdrGlobal));

        var afterPromote = engine.Evaluate(windowsEvent).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("tumlog-rule", afterPromote);
        Assert.Contains("untyped-rule", afterPromote);
        Assert.Contains("corp-global-rule", afterPromote);
        Assert.Contains("aliased-global-rule", afterPromote);
        Assert.DoesNotContain("linux-scoped-rule", afterPromote);

        // Removing corp_edr moves rules back out of the global bucket
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Empty);
        var afterDemote = engine.Evaluate(windowsEvent).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("tumlog-rule", afterDemote);
        Assert.Contains("untyped-rule", afterDemote);
        Assert.DoesNotContain("corp-global-rule", afterDemote);
        Assert.DoesNotContain("aliased-global-rule", afterDemote);
    }

    // =========================================================================
    // 3. Snapshot atomicity under concurrent evaluate + update
    // =========================================================================

    [Fact]
    public async Task SnapshotSwap_UnderConcurrentEvaluateAndUpdate_NeverExposesPartialOrTornIndex()
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0,
            LogsourceAliases = new Dictionary<string, string> { ["src"] = "alpha" }
        });

        engine.RegisterRule(MakeRule("rule-alpha", product: "alpha"));
        engine.RegisterRule(MakeRule("rule-beta", product: "beta"));

        var configAlpha = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["src"] = "alpha" },
            Array.Empty<string>());
        var configBeta = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["src"] = "beta" },
            Array.Empty<string>());

        var entry = MakeTaggedEntry(product: "src");
        const int readerCount = 4;
        const int targetUpdates = 100;
        const int minEvaluationsPerReader = 50;

        using var hangGuard = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var allReady = new CountdownEvent(readerCount + 1);
        using var startSignal = new ManualResetEventSlim(false);
        using var writerDone = new ManualResetEventSlim(false);
        var anomalies = new ConcurrentQueue<string>();
        int evaluations = 0;
        int updates = 0;

        var readers = Enumerable.Range(0, readerCount).Select(_ => Task.Run(() =>
        {
            allReady.Signal();
            startSignal.Wait(hangGuard.Token);

            int localEvals = 0;
            while (!hangGuard.IsCancellationRequested &&
                   (!writerDone.IsSet || localEvals < minEvaluationsPerReader))
            {
                var matches = engine.Evaluate(entry);
                localEvals++;
                Interlocked.Increment(ref evaluations);
                if (matches.Count != 1 || (matches[0].RuleId != "rule-alpha" && matches[0].RuleId != "rule-beta"))
                {
                    anomalies.Enqueue($"Observed torn/partial match set: [{string.Join(",", matches.Select(m => m.RuleId))}]");
                }
            }
        }, hangGuard.Token)).ToArray();

        var writer = Task.Run(() =>
        {
            try
            {
                allReady.Signal();
                startSignal.Wait(hangGuard.Token);

                bool toggle = false;
                for (int i = 0; i < targetUpdates && !hangGuard.IsCancellationRequested; i++)
                {
                    toggle = !toggle;
                    engine.UpdateLogsourceRouting(toggle ? configBeta : configAlpha);
                    Interlocked.Increment(ref updates);
                }
            }
            finally
            {
                writerDone.Set();
            }
        }, hangGuard.Token);

        Assert.True(allReady.Wait(TimeSpan.FromSeconds(10)), "Workers did not reach ready barrier in time.");
        startSignal.Set();

        await Task.WhenAll(readers.Append(writer));

        Assert.False(hangGuard.IsCancellationRequested, "Concurrency check timed out before completing target progress.");
        Assert.Empty(anomalies);
        Assert.Equal(targetUpdates, updates);
        Assert.True(evaluations >= readerCount * minEvaluationsPerReader, $"Expected >={readerCount * minEvaluationsPerReader} concurrent evaluations, got {evaluations}");
    }

    // =========================================================================
    // 4. Multi-tenant parity in TenantSigmaRuleEngine
    // =========================================================================

    [Fact]
    public void TenantSigmaRuleEngine_PropagatesRoutingUpdatesToExistingAndFutureTenants()
    {
        var opts = new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0
        };
        var tenantCtx = new MutableTenantContext(TenantIds.Default);
        var engine = new TenantSigmaRuleEngine(
            new SigmaRuleEngine(opts),
            () => new SigmaRuleEngine(opts),
            tenantCtx);

        engine.RegisterRule(MakeRule("k8s-rule", product: "k8s"));
        var entry = MakeTaggedEntry(product: "kubernetes");

        // Materialize tenant "acme" before the config update
        tenantCtx.TenantId = "acme";
        Assert.Empty(engine.Evaluate(entry));

        // Apply update on platform
        tenantCtx.TenantId = TenantIds.Default;
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["k8s"] = "kubernetes" },
            Array.Empty<string>()));

        // Existing tenant "acme" immediately sees the updated routing
        tenantCtx.TenantId = "acme";
        Assert.Single(engine.Evaluate(entry));

        // Newly materialized tenant "globex" receives the active routing under catalog lock
        tenantCtx.TenantId = "globex";
        Assert.Single(engine.Evaluate(entry));
    }

    // =========================================================================
    // 5. Persistence (ControlPlaneStore + fail-closed + audit rollback + restart)
    // =========================================================================

    [Fact]
    public async Task ControlPlaneStore_PersistsRestoresAndFailsClosedOnStoreOrAuditFailure()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_cp_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var engineOpts = new SigmaEngineOptions
            {
                Mode = SigmaEvaluationMode.Indexed,
                HybridLinearThreshold = 0,
                MaxLogsourceAliases = 3,
                MaxGlobalBucketProducts = 2,
                MaxLogsourceValueLength = 32
            };
            var engine = new SigmaRuleEngine(engineOpts);
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            var svc = new SigmaEngineConfigService(engine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger);

            // Persist via update
            var updated = await svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["K8S"] = "Kubernetes" },
                GlobalBucketProducts = new List<string> { "Corp_Baseline" }
            }, "alice.admin");

            Assert.Equal("persisted", updated.Config.Source);
            Assert.Equal("alice.admin", updated.Config.UpdatedBy);
            Assert.Equal("kubernetes", updated.Config.LogsourceAliases["k8s"]);
            Assert.Equal(ExpectedCorpBaselineGlobal, updated.Config.GlobalBucketProducts);

            // Control-plane record written under sigma.engine.config
            var stored = store.LoadSettingJson(SigmaEngineConfigService.SettingKey);
            Assert.NotNull(stored);
            Assert.Equal("alice.admin", stored!.UpdatedBy);

            // WORM audit entry written with who + old/new summary
            var auditEntries = ledger.ReadSealedEntries()
                .Where(e => e.Category == LogCategory.AuditTrail && e.EventName == SigmaEngineConfigService.AuditEventUpdated)
                .ToList();
            Assert.Single(auditEntries);
            Assert.Equal("alice.admin", auditEntries[0].UserId);
            Assert.Contains("k8s->kubernetes", auditEntries[0].PayloadSanitized, StringComparison.Ordinal);
            Assert.Contains("corp_baseline", auditEntries[0].PayloadSanitized, StringComparison.Ordinal);

            // Simulated restart with fresh engine & service restores from PostgreSQL store
            var restartedEngine = new SigmaRuleEngine(engineOpts);
            restartedEngine.RegisterRule(MakeRule("k8s-rule", product: "k8s"));
            restartedEngine.RegisterRule(MakeRule("corp-rule", product: "corp_baseline"));
            var restartedSvc = new SigmaEngineConfigService(restartedEngine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger);
            restartedSvc.RestorePersistedConfig();

            Assert.Equal("persisted", restartedSvc.GetConfig().Source);
            var k8sMatches = restartedEngine.Evaluate(MakeTaggedEntry(product: "kubernetes")).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
            Assert.Contains("k8s-rule", k8sMatches);
            Assert.Contains("corp-rule", k8sMatches);

            var windowsMatches = restartedEngine.Evaluate(MakeTaggedEntry(product: "windows")).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
            Assert.Contains("corp-rule", windowsMatches);
            Assert.DoesNotContain("k8s-rule", windowsMatches);

            // Fail-closed when control-plane store is unavailable: live engine stays untouched
            store.SimulateFailure = true;
            await Assert.ThrowsAsync<ControlPlanePersistenceException>(() => restartedSvc.UpdateConfigAsync(
                new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string>(),
                    GlobalBucketProducts = new List<string>()
                }, "alice.admin"));
            Assert.Equal("kubernetes", restartedEngine.GetLogsourceRouting().Aliases["k8s"]);
            store.SimulateFailure = false;

            // Fail-closed when WORM ledger fails: persisted store rolled back and live engine untouched
            var failingLedger = new FailingLedgerStub();
            var svcWithFailingLedger = new SigmaEngineConfigService(restartedEngine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, failingLedger);
            await Assert.ThrowsAsync<IOException>(() => svcWithFailingLedger.UpdateConfigAsync(
                new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string> { ["win"] = "windows" },
                    GlobalBucketProducts = new List<string>()
                }, "alice.admin"));
            Assert.Equal("kubernetes", restartedEngine.GetLogsourceRouting().Aliases["k8s"]);
            Assert.Contains("kubernetes", store.LoadSettingJson(SigmaEngineConfigService.SettingKey)!.SettingValueJson, StringComparison.Ordinal);

            // Hard caps from config cannot be exceeded on restart if caps were tightened
            var stricterOpts = new SigmaEngineOptions
            {
                Mode = SigmaEvaluationMode.Indexed,
                HybridLinearThreshold = 0,
                MaxLogsourceAliases = 0,
                MaxGlobalBucketProducts = 0,
                MaxLogsourceValueLength = 32
            };
            var stricterEngine = new SigmaRuleEngine(stricterOpts);
            var stricterSvc = new SigmaEngineConfigService(stricterEngine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger);
            stricterSvc.RestorePersistedConfig();
            Assert.Empty(stricterEngine.GetLogsourceRouting().Aliases);
            Assert.Equal("defaults", stricterSvc.GetConfig().Source);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task ConfigService_PublishesRoutingAndModeInOneEngineUpdate()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_atomic_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            var engine = new UpdateRecordingEngine(new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed }));
            var svc = new SigmaEngineConfigService(engine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger);

            await svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                Mode = "Linear",
                LogsourceAliases = new Dictionary<string, string> { ["linux"] = "windows" }
            }, "alice.admin");

            var restarted = new UpdateRecordingEngine(new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed }));
            new SigmaEngineConfigService(restarted, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger)
                .RestorePersistedConfig();

            Assert.Equal(new[] { "both" }, engine.Calls);
            Assert.Equal(new[] { "both" }, restarted.Calls);
            Assert.Equal(SigmaEvaluationMode.Linear, restarted.GetEvaluationSettings().Mode);
            Assert.Equal("windows", restarted.GetLogsourceRouting().Aliases["linux"]);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task ConfigService_AliasAdditionsFromTheSameSnapshotAreBothKept()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_add_alias_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            var svc = new SigmaEngineConfigService(new SigmaRuleEngine(new SigmaEngineOptions()), siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger);
            await svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["existing"] = "linux" }
            }, "setup.admin");

            // Both administrators read the same map, then each applies a different suggestion.
            await Task.WhenAll(
                svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest { AddAlias = new SigmaAliasPatchDto { From = "KUBE", To = "Kubernetes" } }, "alice.admin"),
                svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest { AddAlias = new SigmaAliasPatchDto { From = " win ", To = "windows" } }, "bob.admin"));

            var aliases = svc.GetConfig().LogsourceAliases;
            Assert.Equal("linux", aliases["existing"]);
            Assert.Equal("kubernetes", aliases["kube"]);
            Assert.Equal("windows", aliases["win"]);
            Assert.Equal(3, ledger.ReadSealedEntries().Count(e => e.EventName == SigmaEngineConfigService.AuditEventUpdated));   // each addition is audited

            // An added key replaces the saved entry it normalizes to.
            await svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest { AddAlias = new SigmaAliasPatchDto { From = "Existing", To = "unix" } }, "alice.admin");
            Assert.Equal("unix", svc.GetConfig().LogsourceAliases["existing"]);

            // Blank sides and the usual routing rules are refused without changing anything.
            await Assert.ThrowsAsync<ArgumentException>(() => svc.UpdateConfigAsync(
                new UpdateSigmaEngineConfigRequest { AddAlias = new SigmaAliasPatchDto { From = " ", To = "b" } }, "alice.admin"));
            await Assert.ThrowsAsync<ArgumentException>(() => svc.UpdateConfigAsync(
                new UpdateSigmaEngineConfigRequest { AddAlias = new SigmaAliasPatchDto { From = "same", To = "SAME" } }, "alice.admin"));
            Assert.Equal(3, svc.GetConfig().LogsourceAliases.Count);

            // Sent with a full map, the alias is merged into that map (as the dry-run preview does).
            await svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["only"] = "linux" },
                AddAlias = new SigmaAliasPatchDto { From = "eks", To = "kubernetes" }
            }, "alice.admin");
            Assert.Equal(new Dictionary<string, string> { ["only"] = "linux", ["eks"] = "kubernetes" }, svc.GetConfig().LogsourceAliases);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    // =========================================================================
    // 6. Full In-Process HTTP API: RBAC, Export/Import, Audit, Restart, Tenancy
    // =========================================================================

    [Fact]
    public async Task Api_EndToEnd_RbacDenial_Update_ExportImportRoundTrip_Audit_And_RestartRestore()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_api_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            var sharedStore = new InMemoryControlPlaneStoreStub();

            // --- Host 1: Boot with boot-time defaults and hard caps ---
            using (var host1 = await TestHost.StartAsync(tempDir, sharedStore, tenancyEnabled: true, extraConfig: new Dictionary<string, string?>
            {
                ["Sigma:Engine:Mode"] = "Indexed",
                ["Sigma:Engine:HybridLinearThreshold"] = "0",
                ["Sigma:Engine:MaxLogsourceAliases"] = "3",
                ["Sigma:Engine:MaxGlobalBucketProducts"] = "2",
                ["Sigma:Engine:MaxLogsourceValueLength"] = "24",
                ["Sigma:Engine:LogsourceAliases:boot_alias"] = "boot_canon",
                ["Sigma:Engine:GlobalBucketProducts:0"] = "boot_global"
            }))
            {
                // 1. Unauthenticated requests -> 401 Unauthorized (fail closed)
                Assert.Equal(HttpStatusCode.Unauthorized, (await host1.Anonymous.GetAsync("/api/sigma/engine/config")).StatusCode);
                Assert.Equal(HttpStatusCode.Unauthorized, (await host1.Anonymous.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest { LogsourceAliases = new() })).StatusCode);
                Assert.Equal(HttpStatusCode.Unauthorized, (await host1.Anonymous.GetAsync("/api/sigma/engine/config/export")).StatusCode);
                Assert.Equal(HttpStatusCode.Unauthorized, (await host1.Anonymous.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest { SchemaVersion = 1, LogsourceAliases = new(), GlobalBucketProducts = new() })).StatusCode);

                // Create SOCAnalyst, ComplianceAuditor, and non-default tenant Administrator
                await host1.CreateUserAsync("soc.analyst", AdminUserRoles.SocAnalyst, tenantId: null);
                await host1.CreateUserAsync("comp.auditor", AdminUserRoles.ComplianceAuditor, tenantId: null);
                await host1.CreateUserAsync("acme.admin", AdminUserRoles.Administrator, tenantId: "acme");

                using var analyst = await host1.LoginAsync("soc.analyst", "TestPass!2026");
                using var auditor = await host1.LoginAsync("comp.auditor", "TestPass!2026");
                using var tenantAdmin = await host1.LoginAsync("acme.admin", "TestPass!2026");

                // 2. Non-admin roles & non-platform tenant admin -> 403 Forbidden (fail closed)
                foreach (var deniedClient in new[] { analyst, auditor, tenantAdmin })
                {
                    Assert.Equal(HttpStatusCode.Forbidden, (await deniedClient.GetAsync("/api/sigma/engine/config")).StatusCode);
                    Assert.Equal(HttpStatusCode.Forbidden, (await deniedClient.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest { LogsourceAliases = new() })).StatusCode);
                    Assert.Equal(HttpStatusCode.Forbidden, (await deniedClient.GetAsync("/api/sigma/engine/config/export")).StatusCode);
                    Assert.Equal(HttpStatusCode.Forbidden, (await deniedClient.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest { SchemaVersion = 1, LogsourceAliases = new(), GlobalBucketProducts = new() })).StatusCode);
                }

                // 3. Admin reads boot defaults and hard caps
                var initial = await host1.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
                Assert.NotNull(initial);
                Assert.Equal("defaults", initial!.Source);
                Assert.Equal("boot_canon", initial.LogsourceAliases["boot_alias"]);
                Assert.Equal(ExpectedBootGlobal, initial.GlobalBucketProducts);
                Assert.Equal(ExpectedBuiltInTumlog, initial.BuiltInGlobalBucketProducts);
                Assert.Equal(3, initial.Limits.MaxLogsourceAliases);
                Assert.Equal(2, initial.Limits.MaxGlobalBucketProducts);
                Assert.Equal(24, initial.Limits.MaxLogsourceValueLength);

                // 4. Reject invalid updates (multi-hop, cycle, over hard cap) -> 400 Bad Request, state unchanged
                var multiHopResp = await host1.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string> { ["a"] = "b", ["b"] = "c" },
                    GlobalBucketProducts = new List<string>()
                });
                Assert.Equal(HttpStatusCode.BadRequest, multiHopResp.StatusCode);

                var overCapResp = await host1.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string> { ["a1"] = "v1", ["a2"] = "v2", ["a3"] = "v3", ["a4"] = "v4" },
                    GlobalBucketProducts = new List<string>()
                });
                Assert.Equal(HttpStatusCode.BadRequest, overCapResp.StatusCode);

                // Previous boot defaults still intact
                var afterInvalid = await host1.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
                Assert.Equal("boot_canon", afterInvalid!.LogsourceAliases["boot_alias"]);

                // 5. Valid PUT update
                var putResp = await host1.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string>
                    {
                        ["K8S"] = "Kubernetes",
                        ["KUBE"] = "kubernetes"
                    },
                    GlobalBucketProducts = new List<string> { "Custom_Global" }
                });
                Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);
                var updated = await putResp.Content.ReadFromJsonAsync<SigmaEngineConfigResponse>();
                Assert.Equal("persisted", updated!.Source);
                Assert.Equal("kubernetes", updated.LogsourceAliases["k8s"]);
                Assert.Equal("kubernetes", updated.LogsourceAliases["kube"]);
                Assert.Equal(ExpectedCustomGlobal, updated.GlobalBucketProducts);

                // 5b. Adding one alias keeps every alias already saved (no read-modify-write by the client)
                var addResp = await host1.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
                {
                    AddAlias = new SigmaAliasPatchDto { From = "EKS", To = "Kubernetes" }
                });
                Assert.Equal(HttpStatusCode.OK, addResp.StatusCode);
                var added = await addResp.Content.ReadFromJsonAsync<SigmaEngineConfigResponse>();
                Assert.Equal("kubernetes", added!.LogsourceAliases["eks"]);
                Assert.Equal("kubernetes", added.LogsourceAliases["k8s"]);
                Assert.Equal(ExpectedCustomGlobal, added.GlobalBucketProducts);

                // 6. Export JSON
                var exportResp = await host1.Admin.GetAsync("/api/sigma/engine/config/export");
                Assert.Equal(HttpStatusCode.OK, exportResp.StatusCode);
                string exportedJson = await exportResp.Content.ReadAsStringAsync();
                Assert.Contains("\"schemaVersion\": 1", exportedJson, StringComparison.Ordinal);
                Assert.Contains("\"k8s\": \"kubernetes\"", exportedJson, StringComparison.Ordinal);
                Assert.Contains("\"custom_global\"", exportedJson, StringComparison.Ordinal);

                // 7. Mutate to empty, then reject an invalid import (all-or-nothing), then import the exported JSON round-trip
                var clearResp = await host1.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string>(),
                    GlobalBucketProducts = new List<string>()
                });
                Assert.Equal(HttpStatusCode.OK, clearResp.StatusCode);

                // Invalid import (cycle) rejected all-or-nothing
                var badImport = await host1.Admin.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest
                {
                    SchemaVersion = 1,
                    LogsourceAliases = new Dictionary<string, string> { ["x"] = "y", ["y"] = "x" },
                    GlobalBucketProducts = new List<string> { "valid_prod" }
                });
                Assert.Equal(HttpStatusCode.BadRequest, badImport.StatusCode);
                var afterBadImport = await host1.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
                Assert.Empty(afterBadImport!.LogsourceAliases);
                Assert.Empty(afterBadImport.GlobalBucketProducts);

                // Invalid import (wrong schemaVersion) rejected
                var badSchema = await host1.Admin.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest
                {
                    SchemaVersion = 99,
                    LogsourceAliases = new Dictionary<string, string>(),
                    GlobalBucketProducts = new List<string>()
                });
                Assert.Equal(HttpStatusCode.BadRequest, badSchema.StatusCode);

                // Valid round-trip import of exported JSON
                using var importContent = new StringContent(exportedJson, Encoding.UTF8, "application/json");
                var importResp = await host1.Admin.PostAsync("/api/sigma/engine/config/import", importContent);
                Assert.Equal(HttpStatusCode.OK, importResp.StatusCode);
                var imported = await importResp.Content.ReadFromJsonAsync<SigmaEngineConfigResponse>();
                Assert.Equal("kubernetes", imported!.LogsourceAliases["k8s"]);
                Assert.Equal("kubernetes", imported.LogsourceAliases["kube"]);
                Assert.Equal(ExpectedCustomGlobal, imported.GlobalBucketProducts);

                // 8. Verify WORM audit entries recorded for update and import
                var ledger = host1.Services.GetRequiredService<ITamperProofLogStorage>();
                var sealedEntries = ledger.ReadSealedEntries().ToList();
                Assert.Contains(sealedEntries, e =>
                    e.Category == LogCategory.AuditTrail &&
                    e.EventName == SigmaEngineConfigService.AuditEventUpdated &&
                    e.UserId == "admin" &&
                    (e.PayloadSanitized?.Contains("k8s->kubernetes", StringComparison.Ordinal) ?? false));
                Assert.Contains(sealedEntries, e =>
                    e.Category == LogCategory.AuditTrail &&
                    e.EventName == SigmaEngineConfigService.AuditEventImported &&
                    e.UserId == "admin" &&
                    (e.PayloadSanitized?.Contains("custom_global", StringComparison.Ordinal) ?? false));
            }

            // --- Host 2: Restart against the same store; persisted config must restore before serving ---
            using (var host2 = await TestHost.StartAsync(tempDir, sharedStore, tenancyEnabled: false, extraConfig: new Dictionary<string, string?>
            {
                ["Sigma:Engine:Mode"] = "Indexed",
                ["Sigma:Engine:HybridLinearThreshold"] = "0",
                ["Sigma:Engine:MaxLogsourceAliases"] = "3",
                ["Sigma:Engine:MaxGlobalBucketProducts"] = "2",
                ["Sigma:Engine:MaxLogsourceValueLength"] = "24",
                ["Sigma:Engine:LogsourceAliases:boot_alias"] = "boot_canon"
            }))
            {
                // Verify startup restored routing into the engine BEFORE any configuration GET can trigger a lazy sync.
                var sigmaEngine = host2.Services.GetRequiredService<ISigmaRuleEngine>();
                sigmaEngine.RegisterRule(MakeRule("post-restart-k8s", product: "k8s"));
                Assert.Contains(
                    sigmaEngine.Evaluate(MakeTaggedEntry(product: "kubernetes")),
                    m => m.RuleId == "post-restart-k8s");

                var restored = await host2.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
                Assert.NotNull(restored);
                Assert.Equal("persisted", restored!.Source);
                Assert.Equal("kubernetes", restored.LogsourceAliases["k8s"]);
                Assert.Equal("kubernetes", restored.LogsourceAliases["kube"]);
                Assert.Equal(ExpectedCustomGlobal, restored.GlobalBucketProducts);
                Assert.DoesNotContain("boot_alias", restored.LogsourceAliases.Keys);

                // Fail-closed 503 when PostgreSQL control-plane store becomes unavailable
                sharedStore.SimulateFailure = true;
                var failedPut = await host2.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string>(),
                    GlobalBucketProducts = new List<string>()
                });
                Assert.Equal(HttpStatusCode.ServiceUnavailable, failedPut.StatusCode);
                sharedStore.SimulateFailure = false;
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task FileFallback_RestartRestoresPersistedConfigWithoutPostgresStore()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_file_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using (var host1 = await TestHost.StartAsync(tempDir, store: null, tenancyEnabled: false, extraConfig: new Dictionary<string, string?>
            {
                ["Sigma:Engine:Mode"] = "Indexed",
                ["Sigma:Engine:HybridLinearThreshold"] = "0"
            }))
            {
                var putResp = await host1.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" },
                    GlobalBucketProducts = new List<string> { "file_global" }
                });
                Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);
                Assert.True(File.Exists(Path.Combine(tempDir, SigmaEngineConfigService.FallbackFileName)));
            }

            using (var host2 = await TestHost.StartAsync(tempDir, store: null, tenancyEnabled: false, extraConfig: new Dictionary<string, string?>
            {
                ["Sigma:Engine:Mode"] = "Indexed",
                ["Sigma:Engine:HybridLinearThreshold"] = "0"
            }))
            {
                // Check engine routing before the first configuration GET.
                var sigmaEngine = host2.Services.GetRequiredService<ISigmaRuleEngine>();
                Assert.Equal("kubernetes", sigmaEngine.GetLogsourceRouting().Aliases["k8s"]);

                var restored = await host2.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
                Assert.NotNull(restored);
                Assert.Equal("persisted", restored!.Source);
                Assert.Equal("kubernetes", restored.LogsourceAliases["k8s"]);
                Assert.Equal(ExpectedFileGlobal, restored.GlobalBucketProducts);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    // =========================================================================
    // 7. Review Regression Tests (Routing, Persistence, Concurrency, Security)
    // =========================================================================

    [Fact]
    public void GlobalBucket_KeepsTumlogRulesGlobal_WhenTumlogIsAliasedToLocal()
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0
        });

        engine.RegisterRule(MakeRule("tumlog-baseline", product: "tumlog", category: "webserver"));
        engine.RegisterRule(MakeRule("aliased-to-tumlog", product: "my_tum", category: "webserver"));
        engine.RegisterRule(MakeRule("linux-scoped", product: "linux", category: "process_creation"));

        // Alias `tumlog -> local` with NO extra globalBucketProducts: baseline `tumlog` rule must stay global.
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["tumlog"] = "local" },
            Array.Empty<string>()));

        var windowsEvent = MakeTaggedEntry(product: "windows", category: "process_creation");
        var matched = engine.Evaluate(windowsEvent).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("tumlog-baseline", matched);
        Assert.DoesNotContain("linux-scoped", matched);

        // Alias `my_tum -> tumlog` also resolves into the global bucket.
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["my_tum"] = "tumlog" },
            Array.Empty<string>()));

        var matchedAfterTargetTumlog = engine.Evaluate(windowsEvent).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("tumlog-baseline", matchedAfterTargetTumlog);
        Assert.Contains("aliased-to-tumlog", matchedAfterTargetTumlog);
    }

    [Fact]
    public async Task EngineWithoutRoutingSupport_RemainsUsableForEvaluate_AndFailsUpdateBeforePersistOrAudit()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_unsup_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var inner = new SigmaRuleEngine();
            inner.RegisterRule(MakeRule("eval-rule", product: "tumlog"));
            ISigmaRuleEngine unsupportedEngine = new NoRoutingSupportEngineStub(inner);

            // Engine without routing support remains fully usable for evaluation and default reads.
            Assert.False(unsupportedEngine.SupportsLogsourceRoutingUpdates);
            Assert.Empty(unsupportedEngine.GetLogsourceRouting().Aliases);
            Assert.Equal(SigmaLogsourceRoutingLimits.Default, unsupportedEngine.GetLogsourceRoutingLimits());
            Assert.Single(unsupportedEngine.Evaluate(MakeTaggedEntry(product: "windows")));
            Assert.Throws<NotSupportedException>(() => unsupportedEngine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Empty));

            var store = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var svc = new SigmaEngineConfigService(
                unsupportedEngine,
                Options.Create(new SiemServerOptions { StorageDirectory = tempDir }),
                NullLogger<SigmaEngineConfigService>.Instance,
                store,
                ledger);

            // Service fails closed BEFORE persisting or writing a WORM audit entry.
            await Assert.ThrowsAsync<NotSupportedException>(() => svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
            }, "admin"));

            Assert.Equal(0, store.UpsertSettingCount);
            Assert.Null(store.LoadSettingJson(SigmaEngineConfigService.SettingKey));
            Assert.Empty(ledger.ReadSealedEntries());

            // Also verify HTTP controller maps NotSupportedException to 501 Not Implemented.
            using var host = await TestHost.StartAsync(
                tempDir,
                store,
                tenancyEnabled: false,
                configureServices: services => services.Replace(ServiceDescriptor.Singleton<ISigmaRuleEngine>(unsupportedEngine)));

            var putResp = await host.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
            });
            Assert.Equal(HttpStatusCode.NotImplemented, putResp.StatusCode);

            var importResp = await host.Admin.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest
            {
                SchemaVersion = 1,
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" },
                GlobalBucketProducts = new List<string>()
            });
            Assert.Equal(HttpStatusCode.NotImplemented, importResp.StatusCode);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void Restore_RejectsUnversionedStoredConfig_AndKeepsBootDefaults()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_unver_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var opts = new SigmaEngineOptions
            {
                Mode = SigmaEvaluationMode.Indexed,
                HybridLinearThreshold = 0,
                LogsourceAliases = new Dictionary<string, string> { ["boot_a"] = "boot_b" }
            };

            // 1. Unversioned JSON in fallback file (omits schemaVersion) must NOT overwrite boot defaults.
            string fallbackPath = Path.Combine(tempDir, SigmaEngineConfigService.FallbackFileName);
            File.WriteAllText(fallbackPath, """{"logsourceAliases":{},"globalBucketProducts":[]}""", Encoding.UTF8);

            var fileEngine = new SigmaRuleEngine(opts);
            var fileSvc = new SigmaEngineConfigService(
                fileEngine,
                Options.Create(new SiemServerOptions { StorageDirectory = tempDir }),
                NullLogger<SigmaEngineConfigService>.Instance);
            fileSvc.RestorePersistedConfig();

            Assert.Equal("defaults", fileSvc.GetConfig().Source);
            Assert.Equal("boot_b", fileEngine.GetLogsourceRouting().Aliases["boot_a"]);

            // 2. Unversioned JSON in control-plane store must also be rejected.
            var store = new InMemoryControlPlaneStoreStub();
            store.UpsertSettingJson(
                SigmaEngineConfigService.SettingKey,
                """{"logsourceAliases":{},"globalBucketProducts":[]}""",
                "external",
                DateTimeOffset.UtcNow);

            var pgEngine = new SigmaRuleEngine(opts);
            var pgSvc = new SigmaEngineConfigService(
                pgEngine,
                Options.Create(new SiemServerOptions { StorageDirectory = tempDir }),
                NullLogger<SigmaEngineConfigService>.Instance,
                store);
            pgSvc.RestorePersistedConfig();

            Assert.Equal("defaults", pgSvc.GetConfig().Source);
            Assert.Equal("boot_b", pgEngine.GetLogsourceRouting().Aliases["boot_a"]);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void FallbackFile_UnreadableAtStartup_DoesNotCrash_AndRetriesOnceReadable()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_lock_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string fallbackPath = Path.Combine(tempDir, SigmaEngineConfigService.FallbackFileName);
            File.WriteAllText(
                fallbackPath,
                """{"schemaVersion":1,"hasCommittedConfig":true,"revision":1,"logsourceAliases":{"k8s":"kubernetes"},"globalBucketProducts":["corp_global"]}""",
                Encoding.UTF8);

            var opts = new SigmaEngineOptions
            {
                Mode = SigmaEvaluationMode.Indexed,
                HybridLinearThreshold = 0,
                LogsourceAliases = new Dictionary<string, string> { ["boot_a"] = "boot_b" }
            };
            var engine = new SigmaRuleEngine(opts);
            var svc = new SigmaEngineConfigService(
                engine,
                Options.Create(new SiemServerOptions { StorageDirectory = tempDir }),
                NullLogger<SigmaEngineConfigService>.Instance);

            // Lock fallback file exclusively to induce IOException on Windows (and validate non-crashing startup).
            using (var exclusiveLock = new FileStream(fallbackPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                svc.RestorePersistedConfig();

                if (OperatingSystem.IsWindows())
                {
                    // On Windows, FileShare.None blocks File.ReadAllText: startup kept boot defaults and marked restore pending.
                    Assert.True(svc.IsStartupRestorePending);
                    Assert.Equal("boot_b", engine.GetLogsourceRouting().Aliases["boot_a"]);
                    Assert.Throws<IOException>(() => svc.GetConfig());
                }
            }

            // Once unlocked, retry restores the persisted file cleanly.
            svc.TrySyncFromStore();
            Assert.False(svc.IsStartupRestorePending);
            Assert.Equal("persisted", svc.GetConfig().Source);
            Assert.Equal("kubernetes", engine.GetLogsourceRouting().Aliases["k8s"]);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task RollbackReadFailure_AbortsMutationBeforeUpsert()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_rbfail_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var engine = new SigmaRuleEngine();
            var svc = new SigmaEngineConfigService(
                engine,
                Options.Create(new SiemServerOptions { StorageDirectory = tempDir }),
                NullLogger<SigmaEngineConfigService>.Instance,
                store,
                ledger);

            // Seed initial committed config.
            await svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
            }, "alice");

            int upsertsBefore = store.UpsertSettingCount;
            store.SimulateLoadFailure = true;

            await Assert.ThrowsAsync<ControlPlanePersistenceException>(() => svc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["win"] = "windows" }
            }, "alice"));

            // Must abort before any upsert occurs and preserve live routing.
            Assert.Equal(upsertsBefore, store.UpsertSettingCount);
            Assert.Equal("kubernetes", engine.GetLogsourceRouting().Aliases["k8s"]);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task FirstWrite_AuditFailure_DeletesPostgresRow_AndFreshServiceRestoresDefaults()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_fwfail_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub { SupportDelete = true };
            var failingLedger = new FailingLedgerStub();
            var opts = new SigmaEngineOptions
            {
                Mode = SigmaEvaluationMode.Indexed,
                HybridLinearThreshold = 0,
                LogsourceAliases = new Dictionary<string, string> { ["boot_a"] = "boot_b" }
            };
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });

            var engine1 = new SigmaRuleEngine(opts);
            var svc1 = new SigmaEngineConfigService(engine1, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, failingLedger);
            svc1.RestorePersistedConfig();

            await Assert.ThrowsAsync<IOException>(() => svc1.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["bad"] = "rejected" }
            }, "alice"));

            // PostgreSQL row was deleted and fresh service keeps boot defaults.
            Assert.Null(store.LoadSettingJson(SigmaEngineConfigService.SettingKey));
            Assert.True(store.DeleteSettingCount >= 1);

            var engine2 = new SigmaRuleEngine(opts);
            var svc2 = new SigmaEngineConfigService(engine2, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, failingLedger);
            svc2.RestorePersistedConfig();
            Assert.Equal("defaults", svc2.GetConfig().Source);
            Assert.Equal("boot_b", engine2.GetLogsourceRouting().Aliases["boot_a"]);
            Assert.DoesNotContain("bad", engine2.GetLogsourceRouting().Aliases.Keys);

            // Also verify fallback tombstone when a store does not override DeleteSettingJson (SupportDelete = false).
            var noDeleteStore = new InMemoryControlPlaneStoreStub { SupportDelete = false };
            var engine3 = new SigmaRuleEngine(opts);
            var svc3 = new SigmaEngineConfigService(engine3, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, noDeleteStore, failingLedger);
            svc3.RestorePersistedConfig();

            await Assert.ThrowsAsync<IOException>(() => svc3.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["bad"] = "rejected" }
            }, "alice"));

            var engine4 = new SigmaRuleEngine(opts);
            var svc4 = new SigmaEngineConfigService(engine4, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, noDeleteStore, failingLedger);
            svc4.RestorePersistedConfig();
            Assert.Equal("defaults", svc4.GetConfig().Source);
            Assert.Equal("boot_b", engine4.GetLogsourceRouting().Aliases["boot_a"]);
            Assert.DoesNotContain("bad", engine4.GetLogsourceRouting().Aliases.Keys);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task InterruptedPendingEdit_BeforeAuditCompletes_NeverActivatesUnauditedConfigOnRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_crash_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var opts = new SigmaEngineOptions
            {
                Mode = SigmaEvaluationMode.Indexed,
                HybridLinearThreshold = 0,
                LogsourceAliases = new Dictionary<string, string> { ["boot_a"] = "boot_b" }
            };
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });

            // Case 1: First-write crash after Phase 1 (pending staged, audit never ran).
            var firstWriteStore = new InMemoryControlPlaneStoreStub();
            firstWriteStore.UpsertSettingJson(
                SigmaEngineConfigService.SettingKey,
                """
                {
                  "schemaVersion": 1,
                  "hasCommittedConfig": false,
                  "revision": 0,
                  "logsourceAliases": {},
                  "globalBucketProducts": [],
                  "pendingEdit": {
                    "changeId": "crash1",
                    "auditEventName": "SIGMA.ENGINE.CONFIG_UPDATED",
                    "logsourceAliases": { "unaudited": "evil" },
                    "globalBucketProducts": [ "unaudited_global" ],
                    "updatedAtUtc": "2026-12-10T00:00:00Z",
                    "updatedBy": "alice"
                  }
                }
                """,
                "alice",
                DateTimeOffset.UtcNow);

            var engine1 = new SigmaRuleEngine(opts);
            var svc1 = new SigmaEngineConfigService(engine1, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, firstWriteStore);
            svc1.RestorePersistedConfig();

            Assert.Equal("defaults", svc1.GetConfig().Source);
            Assert.Equal("boot_b", engine1.GetLogsourceRouting().Aliases["boot_a"]);
            Assert.DoesNotContain("unaudited", engine1.GetLogsourceRouting().Aliases.Keys);

            // Case 2: Update crash after Phase 1 (committed k8s->kubernetes preserved, pending win->windows ignored).
            var updateStore = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var writerEngine = new SigmaRuleEngine(opts);
            var writerSvc = new SigmaEngineConfigService(writerEngine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, updateStore, ledger);
            await writerSvc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
            }, "alice");

            // Capture the staged JSON by interrupting inside ledger append (snapshot without rollback).
            string? stagedJsonSnapshot = null;
            var crashCapturingLedger = new DelegateLedgerStub((entry, ct) =>
            {
                stagedJsonSnapshot = updateStore.LoadSettingJson(SigmaEngineConfigService.SettingKey)?.SettingValueJson;
                throw new IOException("Simulated crash before audit completes.");
            });
            var crashingSvc = new SigmaEngineConfigService(writerEngine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, updateStore, crashCapturingLedger);
            await Assert.ThrowsAsync<IOException>(() => crashingSvc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["win"] = "windows" }
            }, "alice"));

            Assert.NotNull(stagedJsonSnapshot);
            Assert.Contains("pendingEdit", stagedJsonSnapshot!, StringComparison.Ordinal);

            // Put the exact crashed Phase-1 record into a fresh store and simulate restart.
            var crashedStore = new InMemoryControlPlaneStoreStub();
            crashedStore.UpsertSettingJson(SigmaEngineConfigService.SettingKey, stagedJsonSnapshot!, "alice", DateTimeOffset.UtcNow);

            var restartedEngine = new SigmaRuleEngine(opts);
            var restartedSvc = new SigmaEngineConfigService(restartedEngine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, crashedStore, ledger);
            restartedSvc.RestorePersistedConfig();

            Assert.Equal("persisted", restartedSvc.GetConfig().Source);
            Assert.Equal("kubernetes", restartedEngine.GetLogsourceRouting().Aliases["k8s"]);
            Assert.DoesNotContain("win", restartedEngine.GetLogsourceRouting().Aliases.Keys);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task AuditCancellation_BeforeLedgerSeals_RollsBackEdit_AndAfterLedgerSeals_CompletesCommit()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_cancel_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });

            // Case 1: Cancellation thrown before ledger seals -> rolls back staged write & propagates OperationCanceledException.
            var store1 = new InMemoryControlPlaneStoreStub();
            var cancelBeforeSealLedger = new DelegateLedgerStub((_, ct) =>
                Task.FromCanceled<TamperProofReceipt>(new CancellationToken(canceled: true)));

            var engine1 = new SigmaRuleEngine();
            var svc1 = new SigmaEngineConfigService(engine1, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store1, cancelBeforeSealLedger);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => svc1.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
            }, "alice"));

            Assert.Null(store1.LoadSettingJson(SigmaEngineConfigService.SettingKey));
            Assert.Empty(engine1.GetLogsourceRouting().Aliases);

            // Case 2: Ledger accepts & seals the entry while the request token becomes canceled mid-call -> must commit and apply.
            var store2 = new InMemoryControlPlaneStoreStub();
            using var midCallCts = new CancellationTokenSource();
            var sealThenCancelLedger = new DelegateLedgerStub((entry, _) =>
            {
                midCallCts.Cancel();
                return Task.FromResult(new TamperProofReceipt
                {
                    LogId = entry.LogId,
                    EntryHashSha256 = "sealed-hash"
                });
            });

            var engine2 = new SigmaRuleEngine();
            var svc2 = new SigmaEngineConfigService(engine2, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store2, sealThenCancelLedger);

            var result = await svc2.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
            }, "alice", midCallCts.Token);

            Assert.Equal("persisted", result.Config.Source);
            Assert.Equal("kubernetes", engine2.GetLogsourceRouting().Aliases["k8s"]);
            Assert.Contains("\"k8s\": \"kubernetes\"", store2.LoadSettingJson(SigmaEngineConfigService.SettingKey)!.SettingValueJson, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task MultiReplica_ReplicaBAppliesCommittedUpdateFromReplicaA_ViaSyncWorkerAndGet()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_replica_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var sharedStore = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var engineOpts = new SigmaEngineOptions
            {
                Mode = SigmaEvaluationMode.Indexed,
                HybridLinearThreshold = 0
            };
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });

            var engineA = new SigmaRuleEngine(engineOpts);
            var engineB = new SigmaRuleEngine(engineOpts);
            engineB.RegisterRule(MakeRule("k8s-rule", product: "k8s"));
            engineB.RegisterRule(MakeRule("pod-rule", product: "pod"));

            var replicaA = new SigmaEngineConfigService(engineA, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, sharedStore, ledger);
            var replicaB = new SigmaEngineConfigService(engineB, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, sharedStore, ledger);

            // Both replicas restore initial empty state.
            replicaA.RestorePersistedConfig();
            replicaB.RestorePersistedConfig();
            Assert.Empty(engineB.Evaluate(MakeTaggedEntry(product: "kubernetes")));

            // Start Replica B's background sync worker with a fast poll interval.
            using var worker = new SigmaEngineConfigSyncWorker(
                replicaB,
                NullLogger<SigmaEngineConfigSyncWorker>.Instance,
                recoveryPollInterval: TimeSpan.FromMilliseconds(30),
                replicaPollInterval: TimeSpan.FromMilliseconds(30));
            await worker.StartAsync(CancellationToken.None);

            try
            {
                // Replica A commits revision 1 (`k8s -> kubernetes`).
                await replicaA.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
                }, "admin.a");

                // Wait for Replica B's background worker to apply revision 1 without any GET or restart.
                bool synced = false;
                var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
                while (DateTimeOffset.UtcNow < deadline)
                {
                    if (engineB.Evaluate(MakeTaggedEntry(product: "kubernetes")).Any(m => m.RuleId == "k8s-rule"))
                    {
                        synced = true;
                        break;
                    }

                    await Task.Delay(25);
                }

                Assert.True(synced, "Replica B did not apply Replica A's committed routing update via background sync.");

                // Replica A commits revision 2 (`pod -> kubernetes`); Replica B's GET immediately reflects it.
                await replicaA.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
                {
                    LogsourceAliases = new Dictionary<string, string> { ["pod"] = "kubernetes" }
                }, "admin.a");

                var replicaBConfig = replicaB.GetConfig();
                Assert.Equal("kubernetes", replicaBConfig.LogsourceAliases["pod"]);
                Assert.DoesNotContain("k8s", replicaBConfig.LogsourceAliases.Keys);
                Assert.Contains(engineB.Evaluate(MakeTaggedEntry(product: "kubernetes")), m => m.RuleId == "pod-rule");
            }
            finally
            {
                await worker.StopAsync(CancellationToken.None);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task StartupOutage_BackgroundWorkerRecoversRouting_AndRebuildsCorrelations()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_outage_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            var engineOpts = new SigmaEngineOptions
            {
                Mode = SigmaEvaluationMode.Indexed,
                HybridLinearThreshold = 0
            };

            // Seed committed `k8s -> kubernetes` alias into PostgreSQL store before outage.
            var seedEngine = new SigmaRuleEngine(engineOpts);
            var seedSvc = new SigmaEngineConfigService(seedEngine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger);
            await seedSvc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
            }, "admin");

            // Seal 2 historical `kubernetes` failure events into WORM before restart (threshold = 3).
            var now = DateTimeOffset.UtcNow;
            for (int i = 0; i < 2; i++)
            {
                var sealedEvt = MakeTaggedEntry(product: "kubernetes", payload: "auth-failed");
                sealedEvt.TimestampUtc = now.AddMinutes(-(2 - i));
                sealedEvt.ClientIp = "10.9.9.1";
                await ledger.AppendEntryAsync(sealedEvt);
            }

            // Simulate PostgreSQL outage during startup!
            store.SimulateFailure = true;
            var engine = new SigmaRuleEngine(engineOpts);
            var svc = new SigmaEngineConfigService(engine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger);

            // Startup runs RestorePersistedConfig (fails softly, marks pending), loads rules, warms correlations on boot defaults.
            svc.RestorePersistedConfig();
            Assert.True(svc.IsStartupRestorePending);

            engine.RegisterRule(MakeRule("k8s-auth-fail", product: "k8s", needle: "auth-failed"));
            engine.RegisterRule(new SigmaRule
            {
                Id = "k8s-brute-force",
                Title = "K8s Brute Force",
                Correlation = new SigmaCorrelation
                {
                    Type = SigmaCorrelationType.EventCount,
                    Rules = new List<string> { "k8s-auth-fail" },
                    GroupBy = new List<string> { "ClientIp" },
                    Timespan = TimeSpan.FromMinutes(5),
                    Condition = new SigmaCorrelationCondition { Gte = 3 }
                }
            });
            engine.WarmUpCorrelations(ledger.ReadSealedEntries(), now);

            // While store is still down, k8s alias is not active.
            Assert.Empty(engine.Evaluate(MakeTaggedEntry(product: "kubernetes", payload: "auth-failed")));

            // Bring PostgreSQL back online and run background sync worker.
            store.SimulateFailure = false;
            using var worker = new SigmaEngineConfigSyncWorker(
                svc,
                NullLogger<SigmaEngineConfigSyncWorker>.Instance,
                recoveryPollInterval: TimeSpan.FromMilliseconds(30),
                replicaPollInterval: TimeSpan.FromMilliseconds(100));
            await worker.StartAsync(CancellationToken.None);

            try
            {
                var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
                while (DateTimeOffset.UtcNow < deadline && svc.IsStartupRestorePending)
                {
                    await Task.Delay(25);
                }

                Assert.False(svc.IsStartupRestorePending);
                Assert.Equal("kubernetes", engine.GetLogsourceRouting().Aliases["k8s"]);

                // 3rd event (1 live + 2 re-warmed from sealed ledger) must immediately fire the correlation rule!
                var thirdEvent = MakeTaggedEntry(product: "kubernetes", payload: "auth-failed");
                thirdEvent.TimestampUtc = now.AddSeconds(1);
                thirdEvent.ClientIp = "10.9.9.1";
                var matches = engine.Evaluate(thirdEvent);
                var corrMatch = Assert.Single(matches, m => m.RuleId == "k8s-brute-force");
                Assert.True(corrMatch.IsCorrelation);
                Assert.Equal(3, corrMatch.CorrelatedValue);
            }
            finally
            {
                await worker.StopAsync(CancellationToken.None);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task StartupOutage_RecoveryStaysPendingUntilCorrelationReplayCompletes()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_outage_order_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            var ledger = new TamperProofLogChain(new TumLogOptions { StorageDirectory = tempDir });
            var siemOpts = Options.Create(new SiemServerOptions { StorageDirectory = tempDir });
            var engineOpts = new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 };

            var seedSvc = new SigmaEngineConfigService(new SigmaRuleEngine(engineOpts), siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, ledger);
            await seedSvc.UpdateConfigAsync(new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string> { ["k8s"] = "kubernetes" }
            }, "admin");

            store.SimulateFailure = true;
            var engine = new SigmaRuleEngine(engineOpts);
            engine.RegisterRule(MakeRule("k8s-auth-fail", product: "k8s", needle: "auth-failed"));
            engine.RegisterRule(new SigmaRule
            {
                Id = "k8s-brute-force",
                Title = "K8s Brute Force",
                Correlation = new SigmaCorrelation
                {
                    Type = SigmaCorrelationType.EventCount,
                    Rules = new List<string> { "k8s-auth-fail" },
                    GroupBy = new List<string> { "ClientIp" },
                    Timespan = TimeSpan.FromMinutes(5),
                    Condition = new SigmaCorrelationCondition { Gte = 3 }
                }
            });
            var blockingLedger = new BlockingReplayLedger(ledger);
            var svc = new SigmaEngineConfigService(engine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, blockingLedger);
            svc.RestorePersistedConfig();
            Assert.True(svc.IsStartupRestorePending);

            store.SimulateFailure = false;
            var sync = Task.Run(() => svc.TrySyncFromStore(replayCorrelationsIfPending: true));

            // Replay has started (routing already swapped) but has not finished: recovery must not be published yet.
            Assert.True(blockingLedger.ReplayStarted.Wait(TimeSpan.FromSeconds(30)), "Correlation replay never started.");
            Assert.True(svc.IsStartupRestorePending);
            Assert.False(sync.IsCompleted);

            blockingLedger.ReleaseReplay.Set();
            Assert.True(await sync.WaitAsync(TimeSpan.FromSeconds(30)));
            Assert.False(svc.IsStartupRestorePending);

            // Boundary: a replay that throws still completes recovery so the worker does not poll forever.
            store.SimulateFailure = true;
            var failingEngine = new SigmaRuleEngine(engineOpts);
            var failingSvc = new SigmaEngineConfigService(failingEngine, siemOpts, NullLogger<SigmaEngineConfigService>.Instance, store, new FailingReplayLedger());
            failingSvc.RestorePersistedConfig();
            Assert.True(failingSvc.IsStartupRestorePending);
            failingEngine.RegisterRule(new SigmaRule
            {
                Id = "any-corr",
                Title = "Any Correlation",
                Correlation = new SigmaCorrelation
                {
                    Type = SigmaCorrelationType.EventCount,
                    Rules = new List<string> { "missing" },
                    Timespan = TimeSpan.FromMinutes(1),
                    Condition = new SigmaCorrelationCondition { Gte = 1 }
                }
            });
            store.SimulateFailure = false;
            Assert.True(failingSvc.TrySyncFromStore(replayCorrelationsIfPending: true));
            Assert.False(failingSvc.IsStartupRestorePending);
            Assert.Equal("kubernetes", failingEngine.GetLogsourceRouting().Aliases["k8s"]);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task Api_DeniesNonAdminWithDelegatedSettingsPermissions()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_deleg_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var host = await TestHost.StartAsync(tempDir, store: null, tenancyEnabled: false);

            // Create a platform-tenant SOCAnalyst explicitly granted settings:read and settings:manage.
            await host.CreateUserAsync(
                "delegated.analyst",
                AdminUserRoles.SocAnalyst,
                tenantId: null,
                permissions: DelegatedSettingsPermissions);
            using var delegatedClient = await host.LoginAsync("delegated.analyst", "TestPass!2026");

            // Must be denied 403 Forbidden on all 4 endpoints because Administrator role is required.
            Assert.Equal(HttpStatusCode.Forbidden, (await delegatedClient.GetAsync("/api/sigma/engine/config")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await delegatedClient.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest { LogsourceAliases = new() })).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await delegatedClient.GetAsync("/api/sigma/engine/config/export")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await delegatedClient.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest { SchemaVersion = 1, LogsourceAliases = new(), GlobalBucketProducts = new() })).StatusCode);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task Api_ExportImportRoundTrip_AtMaxSupportedCaps_Succeeds()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_maxcap_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using var host = await TestHost.StartAsync(tempDir, store: null, tenancyEnabled: false, extraConfig: new Dictionary<string, string?>
            {
                ["Sigma:Engine:MaxLogsourceAliases"] = SigmaEngineOptions.AbsoluteMaxLogsourceAliases.ToString(),
                ["Sigma:Engine:MaxGlobalBucketProducts"] = SigmaEngineOptions.AbsoluteMaxGlobalBucketProducts.ToString(),
                ["Sigma:Engine:MaxLogsourceValueLength"] = SigmaEngineOptions.DefaultMaxLogsourceValueLength.ToString()
            });

            string target64 = new('t', SigmaEngineOptions.DefaultMaxLogsourceValueLength);
            var maxAliases = new Dictionary<string, string>(SigmaEngineOptions.AbsoluteMaxLogsourceAliases, StringComparer.Ordinal);
            for (int i = 0; i < SigmaEngineOptions.AbsoluteMaxLogsourceAliases; i++)
            {
                maxAliases[$"a{i:D4}"] = target64;
            }

            var maxGlobals = new List<string>(SigmaEngineOptions.AbsoluteMaxGlobalBucketProducts);
            for (int i = 0; i < SigmaEngineOptions.AbsoluteMaxGlobalBucketProducts; i++)
            {
                maxGlobals.Add($"glob_{i:D3}");
            }

            var putResp = await host.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = maxAliases,
                GlobalBucketProducts = maxGlobals
            });
            Assert.Equal(HttpStatusCode.OK, putResp.StatusCode);

            var exportResp = await host.Admin.GetAsync("/api/sigma/engine/config/export");
            Assert.Equal(HttpStatusCode.OK, exportResp.StatusCode);
            string exportedJson = await exportResp.Content.ReadAsStringAsync();

            // Verify exported payload exceeds the old 256 KB limit.
            Assert.True(Encoding.UTF8.GetByteCount(exportedJson) > 256 * 1024, "Expected max-cap export to exceed 256 KB.");

            // Clear then round-trip import the full export.
            var clearResp = await host.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest
            {
                LogsourceAliases = new Dictionary<string, string>(),
                GlobalBucketProducts = new List<string>()
            });
            Assert.Equal(HttpStatusCode.OK, clearResp.StatusCode);

            using var importBody = new StringContent(exportedJson, Encoding.UTF8, "application/json");
            var importResp = await host.Admin.PostAsync("/api/sigma/engine/config/import", importBody);
            Assert.Equal(HttpStatusCode.OK, importResp.StatusCode);

            var imported = await importResp.Content.ReadFromJsonAsync<SigmaEngineConfigResponse>();
            Assert.NotNull(imported);
            Assert.Equal(SigmaEngineOptions.AbsoluteMaxLogsourceAliases, imported!.LogsourceAliases.Count);
            Assert.Equal(SigmaEngineOptions.AbsoluteMaxGlobalBucketProducts, imported.GlobalBucketProducts.Count);
            Assert.Equal(target64, imported.LogsourceAliases["a4095"]);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task Api_ErrorPaths_FailClosedWithExpectedStatusCodes()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "sigma_cfg_errs_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new InMemoryControlPlaneStoreStub();
            using var host = await TestHost.StartAsync(tempDir, store, tenancyEnabled: false);

            // Empty PUT (neither field provided) -> 400
            var emptyPut = await host.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest());
            Assert.Equal(HttpStatusCode.BadRequest, emptyPut.StatusCode);

            // Incomplete import (missing globalBucketProducts) -> 400
            var incompleteImport = await host.Admin.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest
            {
                SchemaVersion = 1,
                LogsourceAliases = new Dictionary<string, string>()
            });
            Assert.Equal(HttpStatusCode.BadRequest, incompleteImport.StatusCode);

            // Control-plane failure -> 503 on GET, GET /export, PUT, and POST /import
            store.SimulateFailure = true;
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await host.Admin.GetAsync("/api/sigma/engine/config")).StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await host.Admin.GetAsync("/api/sigma/engine/config/export")).StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await host.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest { LogsourceAliases = new() })).StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await host.Admin.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest { SchemaVersion = 1, LogsourceAliases = new(), GlobalBucketProducts = new() })).StatusCode);
            store.SimulateFailure = false;

            // WORM IOException -> 503 on PUT and POST /import
            using var failingLedgerHost = await TestHost.StartAsync(
                tempDir,
                store,
                tenancyEnabled: false,
                configureServices: services => services.Replace(ServiceDescriptor.Singleton<ITamperProofLogStorage>(new FailingLedgerStub())));

            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await failingLedgerHost.Admin.PutAsJsonAsync("/api/sigma/engine/config", new UpdateSigmaEngineConfigRequest { LogsourceAliases = new() })).StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await failingLedgerHost.Admin.PostAsJsonAsync("/api/sigma/engine/config/import", new ImportSigmaEngineConfigRequest { SchemaVersion = 1, LogsourceAliases = new(), GlobalBucketProducts = new() })).StatusCode);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    // =========================================================================
    // Test Helpers (strictly inside tests/)
    // =========================================================================

    private sealed class NoRoutingSupportEngineStub(ISigmaRuleEngine inner) : ISigmaRuleEngine
    {
        public int ActiveRuleCount => inner.ActiveRuleCount;
        public IReadOnlyList<SigmaRule> GetRules() => inner.GetRules();
        public bool RemoveRule(string ruleId) => inner.RemoveRule(ruleId);
        public bool SetRuleEnabled(string ruleId, bool enabled) => inner.SetRuleEnabled(ruleId, enabled);
        public void RegisterRule(SigmaRule rule) => inner.RegisterRule(rule);
        public void RegisterRules(IEnumerable<SigmaRule> rules) => inner.RegisterRules(rules);
        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry) => inner.Evaluate(entry);
        public void ClearRules() => inner.ClearRules();
    }

    private sealed class UpdateRecordingEngine(SigmaRuleEngine inner) : ISigmaRuleEngine
    {
        public List<string> Calls { get; } = new();
        public int ActiveRuleCount => inner.ActiveRuleCount;
        public IReadOnlyList<SigmaRule> GetRules() => inner.GetRules();
        public bool RemoveRule(string ruleId) => inner.RemoveRule(ruleId);
        public bool SetRuleEnabled(string ruleId, bool enabled) => inner.SetRuleEnabled(ruleId, enabled);
        public void RegisterRule(SigmaRule rule) => inner.RegisterRule(rule);
        public void RegisterRules(IEnumerable<SigmaRule> rules) => inner.RegisterRules(rules);
        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry) => inner.Evaluate(entry);
        public void ClearRules() => inner.ClearRules();
        public bool SupportsLogsourceRoutingUpdates => true;
        public SigmaLogsourceRoutingConfig GetLogsourceRouting() => inner.GetLogsourceRouting();
        public SigmaLogsourceRoutingLimits GetLogsourceRoutingLimits() => inner.GetLogsourceRoutingLimits();
        public SigmaEngineRuntimeMode GetEvaluationSettings() => inner.GetEvaluationSettings();

        public void UpdateLogsourceRouting(SigmaLogsourceRoutingConfig config)
        {
            Calls.Add("routing");
            inner.UpdateLogsourceRouting(config);
        }

        public void UpdateEvaluationSettings(SigmaEngineRuntimeMode settings)
        {
            Calls.Add("mode");
            inner.UpdateEvaluationSettings(settings);
        }

        public void UpdateEngineConfiguration(SigmaLogsourceRoutingConfig routing, SigmaEngineRuntimeMode settings)
        {
            Calls.Add("both");
            inner.UpdateEngineConfiguration(routing, settings);
        }
    }

    private sealed class DelegateLedgerStub(Func<TumLogEntry, CancellationToken, Task<TamperProofReceipt>> onAppend) : ITamperProofLogStorage
    {
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => onAppend(entry, cancellationToken);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(true);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult("[]");

        public IEnumerable<TumLogEntry> ReadSealedEntries()
            => Array.Empty<TumLogEntry>();
    }

    private sealed class MutableTenantContext : ITenantContext
    {
        public MutableTenantContext(string tenantId) => TenantId = tenantId;
        public string TenantId { get; set; }
    }

    private sealed class BlockingReplayLedger(ITamperProofLogStorage inner) : ITamperProofLogStorage
    {
        public ManualResetEventSlim ReplayStarted { get; } = new(false);
        public ManualResetEventSlim ReleaseReplay { get; } = new(false);

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => inner.AppendEntryAsync(entry, cancellationToken);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => inner.GetRecentEntriesAsync(count, cancellationToken);

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => inner.VerifyChainIntegrityAsync(cancellationToken);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => inner.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);

        public IEnumerable<TumLogEntry> ReadSealedEntries()
        {
            ReplayStarted.Set();
            if (!ReleaseReplay.Wait(TimeSpan.FromSeconds(30)))
            {
                throw new TimeoutException("Test never released the correlation replay.");
            }
            return inner.ReadSealedEntries();
        }
    }

    private sealed class FailingReplayLedger : ITamperProofLogStorage
    {
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new IOException("Simulated WORM disk failure.");

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(false);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult("[]");

        public IEnumerable<TumLogEntry> ReadSealedEntries()
            => throw new IOException("Simulated WORM read failure during correlation replay.");
    }

    private sealed class FailingLedgerStub : ITamperProofLogStorage
    {
        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new IOException("Simulated WORM disk failure.");

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(false);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult("[]");

        public IEnumerable<TumLogEntry> ReadSealedEntries()
            => Array.Empty<TumLogEntry>();
    }

    private sealed class InMemoryControlPlaneStoreStub : IControlPlaneStore
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, ControlPlaneUserRecord> _users = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ControlPlaneRevokedTokenRecord> _revoked = new(StringComparer.Ordinal);
        private readonly Dictionary<string, ControlPlaneSettingRecord> _settings = new(StringComparer.OrdinalIgnoreCase);

        public string BackendName => ControlPlanePersistenceOptions.PostgresBackendName;
        public bool SimulateFailure { get; set; }
        public bool SimulateLoadFailure { get; set; }
        public bool SupportDelete { get; set; } = true;
        public int UpsertSettingCount { get; private set; }
        public int DeleteSettingCount { get; private set; }

        private void Guard(string op)
        {
            if (SimulateFailure)
            {
                throw new ControlPlanePersistenceException($"Simulated failure in {op}.");
            }
        }

        public Task EnsureSchemaAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default) => Task.FromResult(!SimulateFailure);

        public IReadOnlyList<ControlPlaneUserRecord> LoadUsers() { lock (_gate) { Guard(nameof(LoadUsers)); return _users.Values.ToList(); } }
        public void UpsertUser(ControlPlaneUserRecord user) { lock (_gate) { Guard(nameof(UpsertUser)); _users[user.Username] = user; } }
        public bool DeleteUser(string username) { lock (_gate) { Guard(nameof(DeleteUser)); return _users.Remove(username); } }

        public IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc)
        {
            lock (_gate)
            {
                Guard(nameof(LoadRevokedTokens));
                return _revoked.Values.Where(t => t.ExpiresAtUtc > nowUtc).ToList();
            }
        }

        public void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token) { lock (_gate) { Guard(nameof(UpsertRevokedToken)); _revoked[token.Jti] = token; } }
        public int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc) => 0;

        public ControlPlaneSettingRecord? LoadSettingJson(string settingKey)
        {
            lock (_gate)
            {
                Guard(nameof(LoadSettingJson));
                if (SimulateLoadFailure)
                {
                    throw new ControlPlanePersistenceException("Simulated load failure in LoadSettingJson.");
                }
                return _settings.TryGetValue(settingKey, out var record) ? record : null;
            }
        }

        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc)
        {
            lock (_gate)
            {
                Guard(nameof(UpsertSettingJson));
                UpsertSettingCount++;
                _settings[settingKey] = new ControlPlaneSettingRecord
                {
                    SettingKey = settingKey,
                    SettingValueJson = jsonValue,
                    UpdatedBy = updatedBy,
                    UpdatedAtUtc = updatedAtUtc
                };
            }
        }

        public bool DeleteSettingJson(string settingKey)
        {
            lock (_gate)
            {
                Guard(nameof(DeleteSettingJson));
                if (!SupportDelete)
                {
                    return false;
                }

                DeleteSettingCount++;
                return _settings.Remove(settingKey);
            }
        }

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
        public IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents() => Array.Empty<ControlPlaneIncidentRecord>();
        public void UpsertIncident(ControlPlaneIncidentRecord incident) { }
        public bool DeleteIncident(string incidentId) => false;
    }

    private sealed class TestHost : IDisposable
    {
        private readonly WebApplication _app;
        private readonly List<HttpClient> _clients = new();

        private TestHost(WebApplication app, HttpClient admin, HttpClient anonymous)
        {
            _app = app;
            Admin = admin;
            Anonymous = anonymous;
            _clients.Add(admin);
            _clients.Add(anonymous);
        }

        public HttpClient Admin { get; }
        public HttpClient Anonymous { get; }
        public IServiceProvider Services => _app.Services;

        public static async Task<TestHost> StartAsync(
            string storageDir,
            IControlPlaneStore? store,
            bool tenancyEnabled,
            Dictionary<string, string?>? extraConfig = null,
            Action<IServiceCollection>? configureServices = null)
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            var cfg = new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = storageDir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_sigma_cfg",
                ["Siem:Tenancy:Enabled"] = tenancyEnabled ? "true" : "false",
                ["Siem:NtpCheckEnabled"] = "false",
                ["Siem:Hunting:Autonomous:Enabled"] = "false",
                ["Auth:SigningKey"] = "sigma-cfg-test-signing-key-32-bytes-minimum!!!",
                ["Auth:AdminPassword"] = "SigmaCfgAdmin!2026"
            };
            if (extraConfig != null)
            {
                foreach (var kvp in extraConfig)
                {
                    cfg[kvp.Key] = kvp.Value;
                }
            }

            builder.Configuration.AddInMemoryCollection(cfg);
            builder.Services.AddSiemInfrastructure(builder.Configuration);
            if (store != null)
            {
                builder.Services.Replace(ServiceDescriptor.Singleton<IControlPlaneStore>(store));
            }
            configureServices?.Invoke(builder.Services);

            builder.Services.AddMvcCore().AddApplicationPart(typeof(SigmaEngineConfigController).Assembly);
            var app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            var anon = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            HttpClient admin;
            try
            {
                admin = await LoginCoreAsync(app, "admin", "SigmaCfgAdmin!2026");
            }
            catch
            {
                anon.Dispose();
                await app.StopAsync();
                await app.DisposeAsync();
                throw;
            }

            return new TestHost(app, admin, anon);
        }

        public async Task CreateUserAsync(string username, string role, string? tenantId, IReadOnlyList<string>? permissions = null)
        {
            var resp = await Admin.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = username,
                Password = "TestPass!2026",
                Role = role,
                TenantId = tenantId,
                Permissions = permissions
            });
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        }

        public async Task<HttpClient> LoginAsync(string username, string password)
        {
            var client = await LoginCoreAsync(_app, username, password);
            _clients.Add(client);
            return client;
        }

        private static async Task<HttpClient> LoginCoreAsync(WebApplication app, string username, string password)
        {
            var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            try
            {
                var resp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
                {
                    Username = username,
                    Password = password
                });
                resp.EnsureSuccessStatusCode();
                var login = (await resp.Content.ReadFromJsonAsync<LoginResponse>())!;
                client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.Token);
                return client;
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        public void Dispose()
        {
            foreach (var c in _clients) c.Dispose();
            _app.StopAsync().GetAwaiter().GetResult();
            _app.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }
}
