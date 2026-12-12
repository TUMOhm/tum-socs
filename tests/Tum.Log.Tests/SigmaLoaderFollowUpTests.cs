// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Follow-ups to the external Sigma loader: publish once, rollback scope, capture fidelity, and replay hand-over.
/// </summary>
public sealed class SigmaLoaderFollowUpTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"sigma_followup_{Guid.NewGuid():N}");

    public SigmaLoaderFollowUpTests() => Directory.CreateDirectory(_tempRoot);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
        catch
        {
            // best-effort temp cleanup
        }
    }

    private static string DetectionYaml(string id, string marker, string product = "tumlog") => $"""
        title: Detection {id}
        id: {id}
        status: stable
        description: Follow-up regression rule.
        level: medium
        logsource:
          product: {product}
        detection:
          selection:
            PayloadSanitized|contains: '{marker}'
          condition: selection
        """;

    private static TumLogEntry Marker(string text) => new() { PayloadSanitized = text, TimestampUtc = DateTimeOffset.UtcNow };

    private SigmaRuleLoaderService CreateLoader(ISigmaRuleEngine engine, string name, string? externalDir = null)
    {
        string builtIn = Path.Combine(_tempRoot, name + "_builtin");
        Directory.CreateDirectory(builtIn);
        var options = new SiemServerOptions
        {
            StorageDirectory = Path.Combine(_tempRoot, name + "_storage"),
            RulesDirectory = builtIn,
            ExternalRulesDirectory = externalDir
        };
        return new SigmaRuleLoaderService(engine, Options.Create(options), NullLogger<SigmaRuleLoaderService>.Instance);
    }

    [Fact]
    public void Reload_RoutingChangedAtTheSwap_PublishesTheCatalogOnce()
    {
        string extDir = Path.Combine(_tempRoot, "ext_once");
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "k8s.yml"), DetectionYaml("once-ext", "once", "kube_ext"));

        var inner = new SigmaRuleEngine();
        var engine = new HookedEngine(inner);
        var loader = CreateLoader(engine, "once", extDir);
        loader.LoadAllRules();

        engine.BeforeNextReplace = () => inner.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["kube_ext"] = "kubernetes" },
            Array.Empty<string>(),
            inner.GetLogsourceRoutingLimits()));
        int before = engine.ReplaceCount;
        var report = loader.ReloadExternalRules();

        // A second swap would make the first, already visible, catalog something a failing rebuild must retract.
        Assert.Equal(1, engine.ReplaceCount - before);
        Assert.Equal("product=kubernetes|service=*|category=*", Assert.Single(report.Rules).Bucket);
    }

    [Fact]
    public void Import_RebuildThatFailsBeforeItPublishes_LeavesConcurrentEngineChangesAlone()
    {
        var inner = new SigmaRuleEngine();
        var engine = new HookedEngine(inner);
        var loader = CreateLoader(engine, "scope");
        loader.LoadAllRules();

        // The rebuild starts after the capture; a concurrent change lands, then the rebuild fails before its swap.
        engine.AfterCapture = () => engine.OnRoutingRead = () =>
        {
            inner.RegisterRule(SigmaRuleParser.ParseYaml(DetectionYaml("scope-concurrent", "scope-concurrent-marker")));
            throw new IOException("injected failure before the swap");
        };

        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("scope-upload", "scope-upload-marker")));
        Assert.Throws<IOException>(() => loader.ImportExternalRules([("upload.yml", upload)]));

        Assert.Equal(0, engine.ReplaceCount - 1);   // only the startup load ever swapped
        Assert.Contains(inner.GetRules(), r => r.Id == "scope-concurrent");
        Assert.Contains(inner.Evaluate(Marker("scope-concurrent-marker")), m => m.RuleId == "scope-concurrent");
        Assert.False(File.Exists(Path.Combine(_tempRoot, "scope_storage", "external_rules", "scope-upload.yml")));
    }

    private static SigmaRuleEngine CountEngine(int threshold)
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(new SigmaRule
        {
            Id = "fu-fail",
            Title = "Failure",
            Selections = { ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["EventName"] = new() { "AUTH.FAILED" } } },
            Condition = "selection"
        });
        engine.RegisterRule(new SigmaRule
        {
            Id = "fu-burst",
            Title = "Burst",
            Correlation = new SigmaCorrelation
            {
                Type = SigmaCorrelationType.EventCount,
                Rules = { "fu-fail" },
                Timespan = TimeSpan.FromMinutes(5),
                Condition = new SigmaCorrelationCondition { Gte = threshold },
                Generate = true
            }
        });
        return engine;
    }

    private static TumLogEntry Fail(DateTimeOffset at) => new()
    {
        LogId = Guid.NewGuid().ToString("N"), EventName = "AUTH.FAILED", ClientIp = "198.51.100.9", TimestampUtc = at
    };

    private static bool Fires(SigmaRuleEngine engine, TumLogEntry entry) => engine.Evaluate(entry).Any(m => m.IsCorrelation);

    [Fact]
    public void RestoreCatalogState_PutsBackTheWindowContentsThatWereCaptured()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = CountEngine(threshold: 2);
        Assert.False(Fires(engine, Fail(now.AddSeconds(-30))));        // one hit pending at capture
        var captured = engine.CaptureCatalogState()!;

        Assert.True(Fires(engine, Fail(now.AddSeconds(-20))));         // the second hit consumes the window
        engine.RestoreCatalogState(captured);

        // The pending hit is back: one more hit completes the threshold again (and a restore is repeatable).
        Assert.True(Fires(engine, Fail(now.AddSeconds(-10))));
        engine.RestoreCatalogState(captured);
        Assert.True(Fires(engine, Fail(now.AddSeconds(-5))));
    }

    [Fact]
    public void RestoreCatalogState_PutsBackEnablementForInventoryAndEvaluation()
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(SigmaRuleParser.ParseYaml(DetectionYaml("en-rule", "en-marker")));
        var captured = engine.CaptureCatalogState()!;

        Assert.True(engine.SetRuleEnabled("en-rule", false));
        Assert.Empty(engine.Evaluate(Marker("en-marker")));
        engine.RestoreCatalogState(captured);

        Assert.True(Assert.Single(engine.GetRules()).Enabled);
        Assert.Equal(1, engine.ActiveRuleCount);
        Assert.Contains(engine.Evaluate(Marker("en-marker")), m => m.RuleId == "en-rule");

        // An unrelated registration rebuilds from the writer's rules; the restored rule must keep matching.
        engine.RegisterRule(SigmaRuleParser.ParseYaml(DetectionYaml("en-other", "en-other-marker")));
        Assert.Contains(engine.Evaluate(Marker("en-marker")), m => m.RuleId == "en-rule");
    }

    [Fact]
    public void RestoreCatalogState_PutsBackCorrelationEnablement()
    {
        var engine = CountEngine(threshold: 1);
        var captured = engine.CaptureCatalogState()!;

        Assert.True(engine.SetRuleEnabled("fu-burst", false));
        engine.RestoreCatalogState(captured);

        Assert.True(engine.GetRules().Single(r => r.Id == "fu-burst").Enabled);
        Assert.True(Fires(engine, Fail(DateTimeOffset.UtcNow)));
    }

    [Fact]
    public void WarmUpCorrelations_DoesNotCountAnEventAgainWhenItIsEvaluatedLiveAfterTheReplayReadIt()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = CountEngine(threshold: 2);
        var sealedAndInFlight = Fail(now.AddSeconds(-5));
        var other = Fail(now.AddSeconds(-1));

        // Ingestion sealed the event before evaluating it, so the replay read it and the live path now evaluates it.
        engine.WarmUpCorrelations([sealedAndInFlight], now);
        Assert.False(Fires(engine, sealedAndInFlight));    // already in the window: the threshold of two is not met by itself
        Assert.True(Fires(engine, other));                 // a genuinely new hit completes it
    }

    [Fact]
    public void WarmUpCorrelations_StillCountsADifferentLiveEventWithTheSameShape()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = CountEngine(threshold: 2);
        engine.WarmUpCorrelations([Fail(now.AddSeconds(-5))], now);

        Assert.True(Fires(engine, Fail(now.AddSeconds(-1))));
    }

    private static string CorrelationYaml(string id, params string[] rules) => $"""
        title: Correlation {id}
        id: {id}
        status: stable
        description: Follow-up regression correlation.
        level: high
        correlation:
          type: temporal
          rules: [{string.Join(", ", rules)}]
          timespan: 5m
        """;

    [Fact]
    public void UnreadableExternalSubdirectory_KeepsTheConfiguredRuleThatBacksUpARejectedCustomCorrelation()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_fb");
        string extDir = Path.Combine(_tempRoot, "ext_fb");
        string storageDir = Path.Combine(_tempRoot, "fb_storage");
        string lockedDir = Path.Combine(extDir, "locked");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(lockedDir);
        Directory.CreateDirectory(Path.Combine(storageDir, "custom_rules"));
        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), DetectionYaml("fb-base", "fb-base-marker"));
        // The custom correlation needs a detection that is not in the catalog, so the engine rejects it.
        File.WriteAllText(Path.Combine(storageDir, "custom_rules", "shared.yml"), CorrelationYaml("fb-shared", "fb-base", "fb-absent"));
        File.WriteAllText(Path.Combine(extDir, "shared.yml"), DetectionYaml("fb-shared", "fb-ext-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, "fb", extDir);
        loader.LoadAllRules();
        Assert.Contains(engine.Evaluate(Marker("fb-ext-marker")), m => m.RuleId == "fb-shared");

        using var restore = DenyListing(lockedDir);
        try
        {
            Directory.GetFiles(lockedDir);
            return; // privileged accounts ignore the permission, so there is nothing to observe
        }
        catch (UnauthorizedAccessException)
        {
        }

        var report = loader.ReloadExternalRules();

        Assert.Single(report.Rules, r => r.SkipCode == "DirectoryUnreadable");
        Assert.Contains(engine.GetRules(), r => r.Id == "fb-shared" && r.Correlation == null);
        Assert.Contains(engine.Evaluate(Marker("fb-ext-marker")), m => m.RuleId == "fb-shared");
    }

    private static IDisposable DenyListing(string directory)
    {
        if (OperatingSystem.IsWindows())
        {
            var info = new DirectoryInfo(directory);
            var deny = new System.Security.AccessControl.FileSystemAccessRule(
                System.Security.Principal.WindowsIdentity.GetCurrent().User!,
                System.Security.AccessControl.FileSystemRights.ListDirectory,
                System.Security.AccessControl.AccessControlType.Deny);
            var security = info.GetAccessControl();
            security.AddAccessRule(deny);
            info.SetAccessControl(security);
            return new Undo(() =>
            {
                security.RemoveAccessRule(deny);
                info.SetAccessControl(security);
            });
        }

        var mode = File.GetUnixFileMode(directory);
        File.SetUnixFileMode(directory, UnixFileMode.None);
        return new Undo(() => File.SetUnixFileMode(directory, mode));
    }

    private sealed class Undo(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }

    [Fact]
    public void Import_ReleasesTheRollbackCaptureOnSuccessAndOnFailure()
    {
        var inner = new SigmaRuleEngine();
        var engine = new HookedEngine(inner);
        var loader = CreateLoader(engine, "release");
        loader.LoadAllRules();

        using (var ok = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("release-ok", "release-ok-marker"))))
        {
            loader.ImportExternalRules([("ok.yml", ok)]);
        }

        Assert.Single(engine.Released);

        engine.AfterCapture = () => engine.OnRoutingRead = () => throw new IOException("injected failure");
        using (var failing = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("release-bad", "release-bad-marker"))))
        {
            Assert.Throws<IOException>(() => loader.ImportExternalRules([("bad.yml", failing)]));
        }

        Assert.Equal(2, engine.Released.Count);
    }

    [Fact]
    public void TenantEngine_StopsCapturingLateEnginesOnceTheCaptureIsReleased()
    {
        var tenantCtx = new MutableTenant();
        var late = new HookedEngine(new SigmaRuleEngine());
        int lateCaptures = 0;
        late.AfterCapture = () => lateCaptures++;
        var engine = new Tum.Siem.Infrastructure.Tenancy.TenantSigmaRuleEngine(new SigmaRuleEngine(), () => late, tenantCtx);

        object released = engine.CaptureCatalogState()!;
        tenantCtx.TenantId = "tenant-late";
        engine.Evaluate(Marker("anything"));            // materializes the tenant engine after the capture
        engine.ReleaseCatalogState(released);
        engine.ReplaceRules([SigmaRuleParser.ParseYaml(DetectionYaml("tr-rule", "tr-marker"))]);
        Assert.Equal(0, lateCaptures);                  // released: nothing is retained for a rollback that cannot come

        object kept = engine.CaptureCatalogState()!;
        Assert.Equal(1, lateCaptures);                  // a fresh capture still captures every engine
        engine.ReplaceRules([SigmaRuleParser.ParseYaml(DetectionYaml("tr-rule-2", "tr-marker-2"))]);
        engine.RestoreCatalogState(kept);               // and still restores
        Assert.Contains(late.GetRules(), r => r.Id == "tr-rule");
    }

    private sealed class MutableTenant : Tum.Siem.Application.Ports.Identity.ITenantContext
    {
        public string TenantId { get; set; } = "default";
    }

    private static SigmaRuleCompatibilityResult ValidateWithLogsource(string logsourceLine) => SigmaRuleCompatibilityValidator.ValidateYaml(
        "inline.yml",
        $"""
        title: Inline logsource
        id: inline-ls
        status: stable
        description: Inline logsource regression.
        author: Tester
        license: DRL-1.1
        references:
          - https://example.invalid/inline
        level: low
        {logsourceLine}
        detection:
          selection:
            PayloadSanitized|contains: 'inline-marker'
          condition: selection
        """);

    [Theory]
    [InlineData("logsource: {,}")]
    [InlineData("logsource: {product: windows, , service: sysmon}")]
    [InlineData("logsource: {,product: windows}")]
    [InlineData("logsource: {product: \"\\u0077indows\"}")]
    [InlineData("logsource: {product: \"win\\ndows\"}")]
    public void InlineLogsource_RejectsMissingEntriesAndUnsupportedEscapes_InsteadOfRoutingTheRuleGlobally(string line)
    {
        var result = ValidateWithLogsource(line);

        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, result.Status);
        Assert.Equal("ParseError", result.SkipCode);
    }

    [Theory]
    [InlineData("logsource: {}", null, "EmptyLogsource")]
    [InlineData("logsource: {product: windows,}", "windows", null)]
    [InlineData("logsource: {product: \"windows\", service: 'sysmon'}", "windows", null)]
    [InlineData("logsource: {product: 'win''dows'}", "win'dows", "UnmappedLogsource")]
    [InlineData("logsource: {product: \"win\\\\dows\"}", "win\\dows", "UnmappedLogsource")]
    public void InlineLogsource_KeepsEmptyMappingsTrailingCommasAndSupportedEscapes(string line, string? product, string? warning)
    {
        var result = ValidateWithLogsource(line);

        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, result.Status);
        Assert.Equal(product, result.LogSourceProduct);
        if (warning != null)
        {
            Assert.Contains(result.Warnings, w => w.Code == warning);
        }
    }

    [Fact]
    public void ReplaceRules_KeepingACorrelationWindow_PublishesTheNewlyLoadedMetadata()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = CountEngine(threshold: 2);
        Assert.False(Fires(engine, Fail(now.AddSeconds(-20))));      // one hit pending

        var detection = engine.GetRules().Single(r => r.Id == "fu-fail");
        var corr = engine.GetRules().Single(r => r.Id == "fu-burst");
        var reloaded = new SigmaRule
        {
            Id = corr.Id,
            Title = corr.Title,
            Correlation = corr.Correlation,
            References = { "https://example.invalid/new-attribution" }
        };
        engine.ReplaceRules([detection, reloaded]);

        // Same evaluated definition: the pending hit survives, and the inventory shows the references just loaded.
        Assert.Equal(["https://example.invalid/new-attribution"], engine.GetRules().Single(r => r.Id == "fu-burst").References);
        Assert.True(Fires(engine, Fail(now.AddSeconds(-10))));
    }

    [Fact]
    public void SuppressionRefresh_BuildsTheEnabledInputLookupOncePerRefresh_NotPerTemporalReference()
    {
        var corr = new SigmaCorrelationEngine();
        var alias = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["in-a"] = "in-a", ["in-b"] = "in-b" };
        for (int i = 0; i < 50; i++)
        {
            corr.Register(
                new SigmaRule
                {
                    Id = $"tmp-{i}",
                    Title = "t",
                    Correlation = new SigmaCorrelation
                    {
                        Type = SigmaCorrelationType.Temporal,
                        Rules = { "in-a", "in-b" },
                        Timespan = TimeSpan.FromMinutes(1),
                        Condition = new SigmaCorrelationCondition { Gte = 1 }
                    }
                },
                alias);
        }

        int builds = 0;
        int lookups = 0;
        corr.EnabledBaseRuleLookupFactory = () =>
        {
            builds++;
            return id =>
            {
                lookups++;
                return id == "in-a";    // in-b is disabled: no temporal correlation may suppress its inputs
            };
        };

        _ = corr.RefreshSuppression(alias);

        Assert.Equal(1, builds);
        Assert.True(lookups >= 50);     // every reference is still checked, against the lookup built once
    }

    [Fact]
    public void CaseVariantConfiguredFiles_KeepSeparateOwnership_WhenTheFilesystemTellsThemApart()
    {
        string extDir = Path.Combine(_tempRoot, "ext_case");
        Directory.CreateDirectory(extDir);
        string upper = Path.Combine(extDir, "A.yml");
        string lower = Path.Combine(extDir, "a.yml");
        File.WriteAllText(upper, DetectionYaml("case-upper", "case-upper-marker"));
        if (File.Exists(lower))
        {
            return; // case-insensitive filesystem: A.yml and a.yml are one file, so there is nothing to distinguish
        }

        File.WriteAllText(lower, DetectionYaml("case-lower", "case-lower-marker"));
        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, "case", extDir);
        loader.LoadAllRules();
        Assert.Equal(2, engine.GetRules().Count);

        using (new FileStream(upper, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var report = loader.ReloadExternalRules();

            // A.yml cannot be read: the rule it provided stays active and a.yml's own rule is untouched.
            Assert.Single(report.Rules, r => r.SkipCode == "FileUnreadable");
            Assert.Contains(engine.GetRules(), r => r.Id == "case-upper");
            Assert.Contains(engine.GetRules(), r => r.Id == "case-lower");
        }
    }

    private sealed class HookedEngine(ISigmaRuleEngine inner) : ISigmaRuleEngine
    {
        public int ReplaceCount { get; private set; }
        public Action? BeforeNextReplace { get; set; }
        public Action? AfterCapture { get; set; }
        public Action? OnRoutingRead { get; set; }
        public List<object> Released { get; } = [];

        public int ActiveRuleCount => inner.ActiveRuleCount;
        public IReadOnlyList<SigmaRule> GetRules() => inner.GetRules();
        public bool RemoveRule(string ruleId) => inner.RemoveRule(ruleId);
        public bool SetRuleEnabled(string ruleId, bool enabled) => inner.SetRuleEnabled(ruleId, enabled);
        public void RegisterRule(SigmaRule rule) => inner.RegisterRule(rule);
        public void RegisterRules(IEnumerable<SigmaRule> rules) => inner.RegisterRules(rules);
        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry) => inner.Evaluate(entry);
        public void ClearRules() => inner.ClearRules();

        public object? CaptureCatalogState()
        {
            var state = inner.CaptureCatalogState();
            AfterCapture?.Invoke();
            return state;
        }

        public void RestoreCatalogState(object state) => inner.RestoreCatalogState(state);

        public void ReleaseCatalogState(object state)
        {
            Released.Add(state);
            inner.ReleaseCatalogState(state);
        }

        public bool SupportsLogsourceRoutingUpdates => inner.SupportsLogsourceRoutingUpdates;

        public SigmaLogsourceRoutingConfig GetLogsourceRouting()
        {
            var hook = OnRoutingRead;
            OnRoutingRead = null;
            hook?.Invoke();
            return inner.GetLogsourceRouting();
        }

        public void UpdateLogsourceRouting(SigmaLogsourceRoutingConfig config) => inner.UpdateLogsourceRouting(config);
        public SigmaEngineRuntimeMode GetEvaluationSettings() => inner.GetEvaluationSettings();
        public void UpdateEvaluationSettings(SigmaEngineRuntimeMode settings) => inner.UpdateEvaluationSettings(settings);

        public void ReplaceRules(IEnumerable<SigmaRule> rules)
        {
            ReplaceCount++;
            var hook = BeforeNextReplace;
            BeforeNextReplace = null;
            hook?.Invoke();
            inner.ReplaceRules(rules);
        }
    }
}
