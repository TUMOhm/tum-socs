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

public sealed class SigmaLogsourceRoutingTests
{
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
        Assert.Equal(new[] { "baseline_app", "custom_global" }, config.GlobalBucketProducts);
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
            null, new[] { "" }, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            null, new[] { "*" }, SigmaLogsourceRoutingLimits.Default, out _, out _));

        Assert.False(SigmaLogsourceRoutingConfig.TryCreate(
            null, new[] { "bad\0prod" }, SigmaLogsourceRoutingLimits.Default, out _, out _));
    }

    [Fact]
    public void Validation_EnforcesHardCapsOnEntryCountAndStringLength_BoundaryExactVsExceed()
    {
        var limits = new SigmaLogsourceRoutingLimits(maxAliases: 2, maxGlobalBucketProducts: 2, maxValueLength: 8);

        // Exact boundary passes
        Assert.True(SigmaLogsourceRoutingConfig.TryCreate(
            new Dictionary<string, string> { ["12345678"] = "abcdefgh", ["k2"] = "v2" },
            new[] { "prod1234", "p2" },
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
            null, new[] { "g1", "g2", "g3" }, limits, out _, out string? globalCountErr));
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
            null, new[] { "123456789" }, limits, out _, out string? prodLenErr));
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
            new[] { "CORP_EDR" }));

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
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var anomalies = new ConcurrentQueue<string>();
        int evaluations = 0;
        int updates = 0;

        var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            while (!cts.IsCancellationRequested)
            {
                var matches = engine.Evaluate(entry);
                Interlocked.Increment(ref evaluations);
                if (matches.Count != 1 || (matches[0].RuleId != "rule-alpha" && matches[0].RuleId != "rule-beta"))
                {
                    anomalies.Enqueue($"Observed torn/partial match set: [{string.Join(",", matches.Select(m => m.RuleId))}]");
                }
            }
        })).ToArray();

        var writer = Task.Run(() =>
        {
            bool toggle = false;
            while (!cts.IsCancellationRequested)
            {
                toggle = !toggle;
                engine.UpdateLogsourceRouting(toggle ? configBeta : configAlpha);
                Interlocked.Increment(ref updates);
            }
        });

        await Task.WhenAll(readers.Append(writer));

        Assert.Empty(anomalies);
        Assert.True(evaluations > 100, $"Expected >100 concurrent evaluations, got {evaluations}");
        Assert.True(updates > 20, $"Expected >20 concurrent updates, got {updates}");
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
            Assert.Equal(new[] { "corp_baseline" }, updated.Config.GlobalBucketProducts);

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
                Assert.Equal(new[] { "boot_global" }, initial.GlobalBucketProducts);
                Assert.Equal(new[] { "tumlog" }, initial.BuiltInGlobalBucketProducts);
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
                Assert.Equal(new[] { "custom_global" }, updated.GlobalBucketProducts);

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
                Assert.Equal(new[] { "custom_global" }, imported.GlobalBucketProducts);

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
                var restored = await host2.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
                Assert.NotNull(restored);
                Assert.Equal("persisted", restored!.Source);
                Assert.Equal("kubernetes", restored.LogsourceAliases["k8s"]);
                Assert.Equal("kubernetes", restored.LogsourceAliases["kube"]);
                Assert.Equal(new[] { "custom_global" }, restored.GlobalBucketProducts);
                Assert.DoesNotContain("boot_alias", restored.LogsourceAliases.Keys);

                // Engine itself already has the restored aliases active immediately after startup
                var sigmaEngine = host2.Services.GetRequiredService<ISigmaRuleEngine>();
                sigmaEngine.RegisterRule(MakeRule("post-restart-k8s", product: "k8s"));
                Assert.Contains(
                    sigmaEngine.Evaluate(MakeTaggedEntry(product: "kubernetes")),
                    m => m.RuleId == "post-restart-k8s");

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
                var restored = await host2.Admin.GetFromJsonAsync<SigmaEngineConfigResponse>("/api/sigma/engine/config");
                Assert.NotNull(restored);
                Assert.Equal("persisted", restored!.Source);
                Assert.Equal("kubernetes", restored.LogsourceAliases["k8s"]);
                Assert.Equal(new[] { "file_global" }, restored.GlobalBucketProducts);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    // =========================================================================
    // Test Helpers (strictly inside tests/)
    // =========================================================================

    private sealed class MutableTenantContext : ITenantContext
    {
        public MutableTenantContext(string tenantId) => TenantId = tenantId;
        public string TenantId { get; set; }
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
                return _settings.TryGetValue(settingKey, out var record) ? record : null;
            }
        }

        public void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc)
        {
            lock (_gate)
            {
                Guard(nameof(UpsertSettingJson));
                _settings[settingKey] = new ControlPlaneSettingRecord
                {
                    SettingKey = settingKey,
                    SettingValueJson = jsonValue,
                    UpdatedBy = updatedBy,
                    UpdatedAtUtc = updatedAtUtc
                };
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
            Dictionary<string, string?>? extraConfig = null)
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

            builder.Services.AddMvcCore().AddApplicationPart(typeof(SigmaEngineConfigController).Assembly);
            var app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            var anon = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            var host = new TestHost(app, await LoginCoreAsync(app, "admin", "SigmaCfgAdmin!2026"), anon);
            return host;
        }

        public async Task CreateUserAsync(string username, string role, string? tenantId)
        {
            var resp = await Admin.PostAsJsonAsync("/api/users", new CreateUserRequest
            {
                Username = username,
                Password = "TestPass!2026",
                Role = role,
                TenantId = tenantId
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

        public void Dispose()
        {
            foreach (var c in _clients) c.Dispose();
            _app.StopAsync().GetAwaiter().GetResult();
            _app.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }
}
