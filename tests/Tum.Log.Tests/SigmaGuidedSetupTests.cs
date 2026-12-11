// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Log.Tests;

/// <summary>
/// Guided Sigma setup: zero-config defaults, unmapped logsource detection, strict-allowlist alias suggestions.
/// </summary>
public sealed class SigmaGuidedSetupTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "sigma-guided-" + Guid.NewGuid().ToString("N"));

    public SigmaGuidedSetupTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
        catch (IOException)
        {
            // best-effort temp cleanup
        }
    }

    private static string FindRepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Tum.Socs.sln")))
            {
                return dir.FullName;
            }
        }

        throw new DirectoryNotFoundException("Could not locate repository root containing Tum.Socs.sln.");
    }

    private static SigmaRule Rule(string id, string? product = null, string? service = null, string? category = null)
        => new()
        {
            Id = id,
            Title = id,
            LogSource = new SigmaLogSource { Product = product, Service = service, Category = category },
            Selections = new() { ["selection"] = new() { ["PayloadSanitized|contains"] = new() { id } } },
            Condition = "selection"
        };

    private static SigmaLogsourceRoutingConfig Routing(
        Dictionary<string, string>? aliases = null,
        IEnumerable<string>? globals = null)
        => SigmaLogsourceRoutingConfig.Create(aliases, globals);

    // ---- 1. zero-config defaults -------------------------------------------------------------

    [Fact]
    public void Defaults_FreshOptions_AreHybridThreshold100PrefilterOn()
    {
        var options = new SigmaEngineOptions();

        Assert.Equal(SigmaEvaluationMode.Hybrid, options.Mode);
        Assert.False(options.ForceAuditLinear);
        Assert.Equal(100, options.HybridLinearThreshold);
        Assert.Equal(100, SigmaEngineOptions.DefaultHybridLinearThreshold);
        Assert.Equal(25, options.GlobalBucketWarningThreshold);
        Assert.True(options.EnableKeywordPrefilter);
        Assert.Empty(options.LogsourceAliases);
        Assert.Empty(options.GlobalBucketProducts);

        var runtime = SigmaEngineRuntimeMode.FromOptions(options);
        Assert.Equal(SigmaEvaluationMode.Hybrid, runtime.EffectiveMode);
        Assert.Equal(100, runtime.HybridLinearThreshold);
        Assert.Equal(runtime, SigmaEngineRuntimeMode.Default);

        var engine = new SigmaRuleEngine(new SigmaEngineOptions());
        Assert.Equal(SigmaEvaluationMode.Hybrid, engine.GetEvaluationSettings().EffectiveMode);
        Assert.Equal(100, engine.GetEvaluationSettings().HybridLinearThreshold);
    }

    [Fact]
    public void Defaults_ShippedAppsettings_BindToTheSameDefaults()
    {
        string path = Path.Combine(FindRepoRoot(), "Tum.Siem.Server", "appsettings.json");
        var config = new ConfigurationBuilder().AddJsonFile(path, optional: false).Build();

        var bound = config.GetSection(SigmaEngineOptions.SectionName).Get<SigmaEngineOptions>();

        Assert.NotNull(bound);
        Assert.Equal(SigmaEvaluationMode.Hybrid, bound!.Mode);
        Assert.False(bound.ForceAuditLinear);
        Assert.Equal(100, bound.HybridLinearThreshold);
        Assert.Equal(25, bound.GlobalBucketWarningThreshold);
        Assert.True(bound.EnableKeywordPrefilter);
        Assert.Empty(bound.LogsourceAliases);
        Assert.Empty(bound.GlobalBucketProducts);
        // The file must not drift from the in-code defaults.
        var fresh = new SigmaEngineOptions();
        Assert.Equal(fresh.HybridLinearThreshold, bound.HybridLinearThreshold);
        Assert.Equal(fresh.GlobalBucketWarningThreshold, bound.GlobalBucketWarningThreshold);
    }

    [Fact]
    public void Defaults_TumlogIsAlwaysEvaluated_WithoutAnyConfiguredGlobalProducts()
    {
        var (isGlobal, bucket, _, _, _) = SigmaLogsourceBucket.Classify(
            new SigmaLogSource { Product = "tumlog" }, SigmaLogsourceRoutingConfig.Empty);

        Assert.True(isGlobal);
        Assert.Equal("global", bucket);
        Assert.Equal("tumlog", SigmaLogsourceRoutingConfig.BuiltInGlobalProduct);
    }

    // ---- 3. unmapped detection ---------------------------------------------------------------

    [Fact]
    public void Unmapped_MappedRules_AreNotReported()
    {
        var rules = new[]
        {
            Rule("a", "windows", "sysmon", "process_creation"),
            Rule("b", "linux", "auditd"),
            Rule("c", "tumlog"),
            Rule("d"),
            Rule("e", "*", "*", "*")
        };

        var report = SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing());

        Assert.Equal(0, report.TotalValues);
        Assert.Equal(0, report.TotalRules);
        Assert.Empty(report.Items);
        Assert.Empty(report.Suggestions);
        Assert.False(report.Truncated);
    }

    [Fact]
    public void Unmapped_AliasedValue_IsMapped_ButUnaliasedIsReported()
    {
        var rules = new[] { Rule("k1", "k8s"), Rule("k2", "k8s") };

        var without = SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing());
        var item = Assert.Single(without.Items);
        Assert.Equal(("product", "k8s", 2), (item.Dimension, item.Value, item.RuleCount));
        Assert.Equal(2, without.TotalRules);

        var with = SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing(new() { ["k8s"] = "kubernetes" }));
        Assert.Empty(with.Items);
        Assert.Equal(0, with.TotalValues);
    }

    [Fact]
    public void Unmapped_ConfiguredGlobalProduct_IsNotAMiss()
    {
        var rules = new[] { Rule("g1", "corp_edr") };

        Assert.Single(SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing()).Items);
        Assert.Empty(SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing(globals: new[] { "corp_edr" })).Items);
    }

    [Fact]
    public void Unmapped_ReportsEachDimension_NormalizesCase_AndSkipsCorrelationRules()
    {
        var correlation = Rule("corr", "solaris");
        correlation.Correlation = new SigmaCorrelation();
        var rules = new[]
        {
            Rule("u1", " Solaris ", "custom_daemon", "exotic_audit"),
            Rule("u2", "solaris"),
            correlation
        };

        var report = SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing());

        Assert.Equal(3, report.TotalValues);
        Assert.Equal(2, report.TotalRules);
        Assert.Equal(("product", "solaris", 2), (report.Items[0].Dimension, report.Items[0].Value, report.Items[0].RuleCount));
        Assert.Contains(report.Items, i => i.Dimension == "service" && i.Value == "custom_daemon" && i.RuleCount == 1);
        Assert.Contains(report.Items, i => i.Dimension == "category" && i.Value == "exotic_audit" && i.RuleCount == 1);
    }

    [Fact]
    public void Unmapped_ListIsCapped_ButTotalsAreExact()
    {
        var rules = Enumerable.Range(0, 120).Select(i => Rule($"r{i}", $"vendor{i:000}")).ToList();

        var report = SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing(), maxItems: 50);

        Assert.Equal(120, report.TotalValues);
        Assert.Equal(120, report.TotalRules);
        Assert.Equal(50, report.Items.Count);
        Assert.Equal(50, report.MaxItems);
        Assert.True(report.Truncated);

        // Exactly at the cap is not truncated; a cap below 1 or above the hard limit is clamped.
        Assert.False(SigmaUnmappedLogsourceAnalyzer.Analyze(rules.Take(50).ToList(), Routing(), maxItems: 50).Truncated);
        Assert.Equal(1, SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing(), maxItems: 0).Items.Count);
        Assert.Equal(
            SigmaUnmappedLogsourceAnalyzer.AbsoluteMaxItems,
            SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing(), maxItems: int.MaxValue).MaxItems);
    }

    // ---- 5. allowlist-only suggestions -------------------------------------------------------

    [Fact]
    public void Suggestions_AllowlistedSynonyms_AreProposedPerDimension()
    {
        var rules = new[]
        {
            Rule("p1", "k8s"), Rule("p2", "kube"), Rule("p3", "win32"),
            Rule("s1", service: "ssh"),
            Rule("c1", category: "proc_creation")
        };

        var suggestions = SigmaUnmappedLogsourceAnalyzer.Analyze(rules, Routing()).Suggestions;

        Assert.Equal(5, suggestions.Count);
        Assert.Contains(suggestions, s => s is { Dimension: "product", From: "k8s", To: "kubernetes", RuleCount: 1 });
        Assert.Contains(suggestions, s => s is { Dimension: "product", From: "kube", To: "kubernetes" });
        Assert.Contains(suggestions, s => s is { Dimension: "product", From: "win32", To: "windows" });
        Assert.Contains(suggestions, s => s is { Dimension: "service", From: "ssh", To: "sshd" });
        Assert.Contains(suggestions, s => s is { Dimension: "category", From: "proc_creation", To: "process_creation" });
    }

    [Theory]
    [InlineData("k8ss")]            // near-miss typo of k8s
    [InlineData("kubernetess")]     // typo of the target itself
    [InlineData("kubernets")]       // edit distance 1 from kubernetes
    [InlineData("windoes")]
    [InlineData("k-8-s")]           // separator variants are not synonyms
    [InlineData("lunix")]
    public void Suggestions_NearMissOrUnlistedValue_GetsNoSuggestion(string product)
    {
        var report = SigmaUnmappedLogsourceAnalyzer.Analyze(new[] { Rule("t", product) }, Routing());

        Assert.Single(report.Items);
        Assert.Empty(report.Suggestions);
    }

    [Fact]
    public void Suggestions_OnlyCaseAndPaddingAreNormalized_NeverSpelling()
    {
        var report = SigmaUnmappedLogsourceAnalyzer.Analyze(new[] { Rule("t", " K8S ") }, Routing());

        Assert.Equal("k8s", Assert.Single(report.Suggestions).From);
    }

    [Fact]
    public void Suggestions_AllowlistedButTargetNotKnownToDecoders_IsNotProposed()
    {
        // httpd -> apache is a known synonym, but no built-in decoder emits 'apache', so aliasing would route nowhere.
        var report = SigmaUnmappedLogsourceAnalyzer.Analyze(new[] { Rule("h", "httpd") }, Routing());

        Assert.Single(report.Items);
        Assert.Empty(report.Suggestions);
    }

    [Fact]
    public void Suggestions_ExistingAlias_CapExceeded_AndConflictingKeys_AreNotProposed()
    {
        // Alias key already defined (to something unknown): never silently replaced.
        var aliased = SigmaUnmappedLogsourceAnalyzer.Analyze(
            new[] { Rule("a", "k8s") }, Routing(new() { ["k8s"] = "openshift" }));
        Assert.Empty(aliased.Suggestions);

        // Alias cap of 0: adding one alias is invalid, so nothing is proposed.
        var capped = SigmaUnmappedLogsourceAnalyzer.Analyze(
            new[] { Rule("b", "k8s") }, Routing(), new SigmaLogsourceRoutingLimits(0, 8, 64));
        Assert.Single(capped.Items);
        Assert.Empty(capped.Suggestions);

        // 1-hop invariant: 'kubernetes' is already an alias key, so k8s -> kubernetes would chain.
        var chained = SigmaUnmappedLogsourceAnalyzer.Analyze(
            new[] { Rule("c", "k8s") }, Routing(new() { ["kubernetes"] = "linux" }));
        Assert.Empty(chained.Suggestions);
    }

    [Fact]
    public void Suggestions_AreInformational_AndTheirImpactMatchesTheRuleCount()
    {
        var engine = new SigmaRuleEngine(new SigmaEngineOptions());
        engine.RegisterRules(new[] { Rule("k1", "k8s"), Rule("k2", "k8s"), Rule("k3", "kubernetes") });

        var routingBefore = engine.GetLogsourceRouting();
        var report = SigmaUnmappedLogsourceAnalyzer.Analyze(engine.GetRules(), routingBefore, engine.GetLogsourceRoutingLimits());
        var suggestion = Assert.Single(report.Suggestions);

        // Analysis alone changed nothing.
        Assert.Empty(engine.GetLogsourceRouting().Aliases);
        Assert.Equal(1, engine.GetBucketStats().ProductBuckets["kubernetes"]);

        // Applying it (what the config PUT does after admin RBAC + audit) newly routes exactly RuleCount rules.
        engine.UpdateLogsourceRouting(Routing(new() { [suggestion.From] = suggestion.To }));
        Assert.Equal(1 + suggestion.RuleCount, engine.GetBucketStats().ProductBuckets["kubernetes"]);
        Assert.Empty(SigmaUnmappedLogsourceAnalyzer.Analyze(engine.GetRules(), engine.GetLogsourceRouting()).Items);
    }

    [Fact]
    public void SynonymAllowlist_IsExactAndCaseSensitive_AndRejectsUnknownDimensions()
    {
        Assert.True(SigmaLogsourceSynonymAllowlist.TryGetTarget("product", "k8s", out string target));
        Assert.Equal("kubernetes", target);
        Assert.False(SigmaLogsourceSynonymAllowlist.TryGetTarget("product", "K8S", out _));
        Assert.False(SigmaLogsourceSynonymAllowlist.TryGetTarget("service", "k8s", out _));
        Assert.False(SigmaLogsourceSynonymAllowlist.TryGetTarget("product", null, out _));
        Assert.False(SigmaLogsourceSynonymAllowlist.TryGetTarget("product", "", out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => SigmaLogsourceSynonymAllowlist.ForDimension("tag"));
    }

    // ---- 3/4. loader health: import never auto-applies, quarantined rules are counted ----------

    private (SigmaRuleEngine Engine, SigmaRuleLoaderService Loader) CreateLoader()
    {
        string emptyRules = Path.Combine(_tempRoot, "builtin_empty");
        Directory.CreateDirectory(emptyRules);
        var engine = new SigmaRuleEngine(new SigmaEngineOptions());
        var loader = new SigmaRuleLoaderService(
            engine,
            Options.Create(new SiemServerOptions
            {
                StorageDirectory = Path.Combine(_tempRoot, "storage"),
                RulesDirectory = emptyRules
            }),
            NullLogger<SigmaRuleLoaderService>.Instance);
        loader.LoadAllRules();
        return (engine, loader);
    }

    private static MemoryStream Yaml(string text) => new(new UTF8Encoding(false).GetBytes(text));

    private const string K8sRule = """
        title: External kube rule
        id: guided-k8s-001
        status: test
        level: low
        logsource:
          product: k8s
        detection:
          selection:
            PayloadSanitized|contains: 'guided-k8s-marker'
          condition: selection
        """;

    private const string BadModifierRule = """
        title: External bad modifier
        id: guided-bad-001
        status: test
        level: low
        logsource:
          product: windows
        detection:
          selection:
            CommandLine|expand: '%SystemRoot%'
          condition: selection
        """;

    [Fact]
    public void LoaderHealth_NothingLoaded_HasNoIssues()
    {
        var (_, loader) = CreateLoader();

        var health = loader.GetLogsourceHealth();

        Assert.False(health.HasIssues);
        Assert.Equal(0, health.QuarantinedRuleCount);
        Assert.Equal(0, health.Unmapped.TotalValues);
    }

    [Fact]
    public void LoaderHealth_BulkImport_ReportsUnmappedAndQuarantined_WithoutApplyingAnything()
    {
        var (engine, loader) = CreateLoader();

        loader.ImportExternalRules(new (string, Stream)[] { ("k8s.yml", Yaml(K8sRule)), ("bad.yml", Yaml(BadModifierRule)) });
        var health = loader.GetLogsourceHealth();

        Assert.True(health.HasIssues);
        Assert.Equal(1, health.QuarantinedRuleCount);
        Assert.Contains(health.Unmapped.Items, i => i.Dimension == "product" && i.Value == "k8s" && i.RuleCount == 1);
        Assert.Contains(health.Unmapped.Suggestions, s => s.From == "k8s" && s.To == "kubernetes");
        // Import is informational: no alias was applied behind the administrator's back.
        Assert.Empty(engine.GetLogsourceRouting().Aliases);
    }

    [Fact]
    public void LoaderHealth_OnlyQuarantinedRules_StillRaisesTheAlert()
    {
        var (_, loader) = CreateLoader();

        loader.ImportExternalRules(new (string, Stream)[] { ("bad.yml", Yaml(BadModifierRule)) });
        var health = loader.GetLogsourceHealth();

        Assert.True(health.HasIssues);
        Assert.Equal(1, health.QuarantinedRuleCount);
        Assert.Equal(0, health.Unmapped.TotalValues);
    }
}
