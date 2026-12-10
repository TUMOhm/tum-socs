// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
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
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Verification suite for runtime external Sigma rule loading, logsource bucketing, compatibility validation,
/// ReDoS regex guards, DRL-1.1 attribution preservation, atomic concurrent rebuilds, and fail-closed RBAC APIs.
/// </summary>
public sealed class SigmaExternalRuleLoaderTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"sigma_ext_tests_{Guid.NewGuid():N}");

    public SigmaExternalRuleLoaderTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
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

    private static string FixturesDir() => Path.Combine(FindRepoRoot(), "tests", "Tum.Log.Tests", "Fixtures", "SigmaExternal");

    private static string BuiltInRulesDir() => Path.Combine(FindRepoRoot(), "rules");

    private static MemoryStream BuildZipStream(params (string EntryName, string Content)[] entries)
    {
        var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in entries)
            {
                var entry = archive.CreateEntry(name);
                using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                writer.Write(content);
            }
        }

        ms.Position = 0;
        return ms;
    }

    private static SigmaRuleLoaderService CreateLoader(
        ISigmaRuleEngine engine,
        string storageDir,
        string rulesDir,
        string? externalDir = null,
        Action<SiemServerOptions>? configure = null)
    {
        var opts = new SiemServerOptions
        {
            StorageDirectory = storageDir,
            RulesDirectory = rulesDir,
            ExternalRulesDirectory = externalDir
        };
        configure?.Invoke(opts);
        return new SigmaRuleLoaderService(engine, Options.Create(opts), NullLogger<SigmaRuleLoaderService>.Instance);
    }

    [Fact]
    public void FolderLoad_OnStartAndReload_ValidatesFixtures_ResolvesCollisions_AndPlacesBuckets()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_folder");
        string extDir = Path.Combine(_tempRoot, "external_folder");
        Directory.CreateDirectory(extDir);

        foreach (string fixture in Directory.GetFiles(FixturesDir(), "*.yml"))
        {
            File.Copy(fixture, Path.Combine(extDir, Path.GetFileName(fixture)));
        }

        var engine = new SigmaRuleEngine(new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0
        });
        var loader = CreateLoader(engine, storageDir, BuiltInRulesDir(), extDir);

        int totalCompiled = loader.LoadAllRules();
        Assert.True(totalCompiled > 0);

        var startupReport = loader.GetLastExternalLoadReport();
        Assert.True(startupReport.HasRun);
        Assert.Equal("startup", startupReport.Trigger);
        Assert.Equal(6, startupReport.TotalEvaluated);
        Assert.Equal(2, startupReport.LoadedCount);
        Assert.Equal(1, startupReport.LoadedWithWarningsCount);
        Assert.Equal(3, startupReport.SkippedCount);

        // Verify known decoder logsource contract is published in report
        Assert.Contains("windows", startupReport.KnownLogsource.Products);
        Assert.Contains("sysmon", startupReport.KnownLogsource.Services);
        Assert.Contains("process_creation", startupReport.KnownLogsource.Categories);

        // 1. Valid Windows Sysmon rule -> loaded cleanly into scoped bucket with DRL-1.1 attribution preserved
        var winItem = Assert.Single(startupReport.Rules, r => r.RuleId == "ext-fixture-win-proc-001");
        Assert.Equal("loaded", winItem.Status);
        Assert.Equal("product=windows|service=sysmon|category=process_creation", winItem.Bucket);
        Assert.Equal("TUM Test Suite", winItem.Author);
        Assert.Equal("DRL-1.1", winItem.License);
        Assert.Empty(winItem.Warnings);

        var loadedWinRule = Assert.Single(engine.GetRules(), r => r.Id == "ext-fixture-win-proc-001");
        Assert.Equal("external", loadedWinRule.Source);
        Assert.Equal("TUM Test Suite", loadedWinRule.Author);
        Assert.Equal("DRL-1.1", loadedWinRule.License);
        Assert.Single(loadedWinRule.References);

        // 2. Valid tumlog rule -> loaded cleanly into Global Bucket
        var globalItem = Assert.Single(startupReport.Rules, r => r.RuleId == "ext-fixture-global-001");
        Assert.Equal("loaded", globalItem.Status);
        Assert.Equal("global", globalItem.Bucket);

        // 3. Unmapped logsource + missing DRL-1.1 attribution -> loaded-with-warnings (no crash)
        var warnItem = Assert.Single(startupReport.Rules, r => r.RuleId == "ext-fixture-warn-001");
        Assert.Equal("loaded-with-warnings", warnItem.Status);
        Assert.Equal("product=solaris|service=custom_daemon|category=exotic_audit", warnItem.Bucket);
        Assert.Contains(warnItem.Warnings, w => w.Code == "UnmappedLogsource" && w.Message.Contains("solaris", StringComparison.Ordinal));
        Assert.Contains(warnItem.Warnings, w => w.Code == "MissingAttribution" && w.Message.Contains("author", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(warnItem.Warnings, w => w.Code == "MissingAttribution" && w.Message.Contains("references", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(warnItem.Warnings, w => w.Code == "MissingField" && w.Message.Contains("description", StringComparison.OrdinalIgnoreCase));

        // 4. Unsupported modifier -> skipped
        var badMod = Assert.Single(startupReport.Rules, r => r.RuleId == "ext-fixture-badmod-001");
        Assert.Equal("skipped", badMod.Status);
        Assert.Equal("UnsupportedModifier", badMod.SkipCode);
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "ext-fixture-badmod-001");

        // 5. Unsafe ReDoS regex -> skipped
        var redos = Assert.Single(startupReport.Rules, r => r.RuleId == "ext-fixture-redos-001");
        Assert.Equal("skipped", redos.Status);
        Assert.Equal("UnsafeRegex", redos.SkipCode);
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "ext-fixture-redos-001");

        // 6. ID collision with built-in rule -> built-in wins, external skipped
        var collision = Assert.Single(startupReport.Rules, r => r.RuleId == "c4d5e6f7-a8b9-0123-def0-234567890123");
        Assert.Equal("skipped", collision.Status);
        Assert.Equal("IdCollision", collision.SkipCode);
        var activeBuiltIn = Assert.Single(engine.GetRules(), r => r.Id == "c4d5e6f7-a8b9-0123-def0-234567890123");
        Assert.Equal("standard", activeBuiltIn.Source);
        Assert.DoesNotContain("should-never-replace-builtin", activeBuiltIn.Title, StringComparison.OrdinalIgnoreCase);

        // Verify live indexed bucket evaluation: Windows Sysmon entry matches win rule + global rule; Linux entry skips win rule but still runs global rule
        var winEntry = new TumLogEntry
        {
            PayloadSanitized = "cmd.exe /c ext-fixture-win-marker ext-fixture-global-marker",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.Image] = @"C:\Windows\System32\cmd.exe",
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceService] = "sysmon",
                [TumLogAttributes.LogSourceCategory] = "process_creation"
            }
        };
        var winMatches = engine.Evaluate(winEntry).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("ext-fixture-win-proc-001", winMatches);
        Assert.Contains("ext-fixture-global-001", winMatches);

        var linuxEntry = new TumLogEntry
        {
            PayloadSanitized = "cmd.exe /c ext-fixture-win-marker ext-fixture-global-marker",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.Image] = @"C:\Windows\System32\cmd.exe",
                [TumLogAttributes.LogSourceProduct] = "linux",
                [TumLogAttributes.LogSourceService] = "auditd",
                [TumLogAttributes.LogSourceCategory] = "process_creation"
            }
        };
        var linuxMatches = engine.Evaluate(linuxEntry).Select(m => m.RuleId).ToHashSet(StringComparer.Ordinal);
        Assert.DoesNotContain("ext-fixture-win-proc-001", linuxMatches);
        Assert.Contains("ext-fixture-global-001", linuxMatches);

        // Add another rule to external folder and call explicit ReloadExternalRules()
        File.WriteAllText(
            Path.Combine(extDir, "added_on_reload.yml"),
            """
            title: Added On Reload Rule
            id: ext-reload-added-001
            status: stable
            description: Verifies explicit reload picks up new rules from the configured folder.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/rules/ext-reload-added-001
            level: medium
            logsource:
              product: linux
              service: sshd
              category: authentication
            detection:
              selection:
                PayloadSanitized|contains: 'reload-marker-xyz'
              condition: selection
            """);

        var reloadReport = loader.ReloadExternalRules();
        Assert.Equal("reload", reloadReport.Trigger);
        Assert.Equal(7, reloadReport.TotalEvaluated);
        Assert.Equal(3, reloadReport.LoadedCount);
        Assert.Contains(engine.GetRules(), r => r.Id == "ext-reload-added-001");
    }

    [Fact]
    public void ImportExternalRules_SingleYmlAndZip_PersistsAndSurvivesReload()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_import");
        string emptyBuiltInDir = Path.Combine(_tempRoot, "builtin_empty");
        Directory.CreateDirectory(emptyBuiltInDir);

        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 });
        var loader = CreateLoader(engine, storageDir, emptyBuiltInDir);
        loader.LoadAllRules();

        string winYaml = File.ReadAllText(Path.Combine(FixturesDir(), "valid_windows_proc.yml"));
        string globalYaml = File.ReadAllText(Path.Combine(FixturesDir(), "valid_global_tumlog.yml"));

        using var zipStream = BuildZipStream(
            ("windows/valid_windows_proc.yml", winYaml),
            ("global/valid_global_tumlog.yml", globalYaml));

        var report = loader.ImportExternalRules([("pack.zip", zipStream)]);
        Assert.Equal("import", report.Trigger);
        Assert.Equal(2, report.LoadedCount);
        Assert.Equal(0, report.SkippedCount);
        Assert.Contains(engine.GetRules(), r => r.Id == "ext-fixture-win-proc-001");
        Assert.Contains(engine.GetRules(), r => r.Id == "ext-fixture-global-001");

        // Fresh engine + loader reading from the same storage directory reloads persisted imported rules on startup
        var engine2 = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 });
        var loader2 = CreateLoader(engine2, storageDir, emptyBuiltInDir);
        loader2.LoadAllRules();
        Assert.Contains(engine2.GetRules(), r => r.Id == "ext-fixture-win-proc-001" && r.License == "DRL-1.1");
        Assert.Contains(engine2.GetRules(), r => r.Id == "ext-fixture-global-001");
    }

    [Fact]
    public void ImportExternalRules_ZipExceedingEntryCountOrDecompressedCap_FailsClosed()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_caps");
        string emptyBuiltInDir = Path.Combine(_tempRoot, "builtin_caps");
        Directory.CreateDirectory(emptyBuiltInDir);

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, emptyBuiltInDir, configure: opts =>
        {
            opts.ExternalRulesMaxZipEntries = 2;
            opts.ExternalRulesMaxZipUncompressedBytes = 1024;
            opts.ExternalRulesMaxFileBytes = 600;
        });
        loader.LoadAllRules();

        string minimalRule = """
            title: Small Rule
            id: ext-small-1
            status: stable
            description: Small valid rule
            author: Tester
            license: DRL-1.1
            references:
              - https://example.invalid/1
            level: low
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'abc'
              condition: selection
            """;

        // 1. Entry count exceeded (3 > cap 2) -> fail closed, 0 loaded
        using (var overCountZip = BuildZipStream(
            ("r1.yml", minimalRule.Replace("ext-small-1", "ext-c-1")),
            ("r2.yml", minimalRule.Replace("ext-small-1", "ext-c-2")),
            ("r3.yml", minimalRule.Replace("ext-small-1", "ext-c-3"))))
        {
            var countReport = loader.ImportExternalRules([("over_count.zip", overCountZip)]);
            Assert.Equal(0, countReport.LoadedCount);
            Assert.Equal(0, countReport.LoadedWithWarningsCount);
            Assert.Single(countReport.Rules);
            Assert.Equal("ArchiveCapExceeded", countReport.Rules[0].SkipCode);
            Assert.Empty(engine.GetRules());
        }

        // 2. Total decompressed bytes exceeded (> 1024 bytes) -> fail closed, 0 loaded
        string paddedRule = minimalRule + "\n# " + new string('x', 500);
        using (var overBytesZip = BuildZipStream(
            ("b1.yml", paddedRule.Replace("ext-small-1", "ext-b-1")),
            ("b2.yml", paddedRule.Replace("ext-small-1", "ext-b-2"))))
        {
            var bytesReport = loader.ImportExternalRules([("over_bytes.zip", overBytesZip)]);
            Assert.Equal(0, bytesReport.LoadedCount);
            Assert.Single(bytesReport.Rules);
            Assert.Equal("ArchiveCapExceeded", bytesReport.Rules[0].SkipCode);
            Assert.Empty(engine.GetRules());
        }

        // 3. Single file size exceeded (> 600 bytes) -> fail closed
        string singleBig = minimalRule + "\n# " + new string('z', 700);
        using (var bigStream = new MemoryStream(Encoding.UTF8.GetBytes(singleBig)))
        {
            var singleReport = loader.ImportExternalRules([("too_big.yml", bigStream)]);
            Assert.Equal(0, singleReport.LoadedCount);
            Assert.Single(singleReport.Rules);
            Assert.Equal("FileSizeExceeded", singleReport.Rules[0].SkipCode);
            Assert.Empty(engine.GetRules());
        }
    }

    [Theory]
    [InlineData("../../escape.yml")]
    [InlineData("sub/../../escape.yml")]
    [InlineData("/etc/escape.yml")]
    [InlineData(@"sub\..\escape.yml")]
    public void ImportExternalRules_ZipPathTraversalAttempt_IsRejectedFailClosed(string maliciousEntryPath)
    {
        string storageDir = Path.Combine(_tempRoot, $"storage_trav_{Guid.NewGuid():N}");
        string emptyBuiltInDir = Path.Combine(_tempRoot, $"builtin_trav_{Guid.NewGuid():N}");
        Directory.CreateDirectory(emptyBuiltInDir);

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, emptyBuiltInDir);
        loader.LoadAllRules();

        string validYaml = File.ReadAllText(Path.Combine(FixturesDir(), "valid_global_tumlog.yml"));
        using var zipStream = BuildZipStream(
            ("safe/good.yml", validYaml),
            (maliciousEntryPath, validYaml.Replace("ext-fixture-global-001", "ext-evil-trav")));

        var report = loader.ImportExternalRules([("traversal.zip", zipStream)]);
        Assert.Equal(0, report.LoadedCount);
        Assert.Equal(0, report.LoadedWithWarningsCount);
        Assert.Single(report.Rules);
        Assert.Equal("skipped", report.Rules[0].Status);
        Assert.Equal("PathTraversal", report.Rules[0].SkipCode);
        Assert.Empty(engine.GetRules());
        Assert.False(File.Exists(Path.Combine(_tempRoot, "escape.yml")));
    }

    [Fact]
    public void CompatibilityValidator_RejectsUnsafeRegex_AndWarnsOnNonBacktrackingFallback()
    {
        // 1. Nested quantifier catastrophic backtracking -> rejected
        var nested = SigmaRuleCompatibilityValidator.ValidateRegexSafety("^(a+)+$");
        Assert.False(nested.IsAccepted);
        Assert.Equal("UnsafeRegex", nested.SkipCode);

        // 2. Overlapping alternation ReDoS -> rejected by probe
        var altRedos = SigmaRuleCompatibilityValidator.ValidateRegexSafety("^(a|aa)+$");
        Assert.False(altRedos.IsAccepted);
        Assert.Equal("UnsafeRegex", altRedos.SkipCode);

        // 3. Excessive repetition quantifier -> rejected
        var excessive = SigmaRuleCompatibilityValidator.ValidateRegexSafety("a{500}");
        Assert.False(excessive.IsAccepted);
        Assert.Equal("UnsafeRegex", excessive.SkipCode);

        // 4. Invalid regex syntax -> rejected
        var invalid = SigmaRuleCompatibilityValidator.ValidateRegexSafety("([unclosed");
        Assert.False(invalid.IsAccepted);
        Assert.Equal("InvalidRegex", invalid.SkipCode);

        // 5. Valid linear-time regex (NonBacktracking compatible) -> accepted cleanly with no warning
        var safe = SigmaRuleCompatibilityValidator.ValidateRegexSafety(@"(?i)powershell(\.exe)?\s+-e(nc)?\s+[A-Za-z0-9+/=]{8,}");
        Assert.True(safe.IsAccepted);
        Assert.Null(safe.Warning);

        // 6. Valid lookaround regex (fails NonBacktracking, passes bounded probe) -> accepted with RegexBacktrackingFallback warning
        var lookaround = SigmaRuleCompatibilityValidator.ValidateRegexSafety(@"cmd\.exe\s+(?!\/c\s+echo)\w+");
        Assert.True(lookaround.IsAccepted);
        Assert.NotNull(lookaround.Warning);
        Assert.Equal("RegexBacktrackingFallback", lookaround.Warning!.Code);
    }

    [Fact]
    public void CompatibilityValidator_EnforcesProvenanceGate_AndRejectsUnmappedFieldsAndUnsupportedConditions()
    {
        // Restricted AI provenance tag must be rejected
        string aiTaggedYaml = """
            title: Attempted AI Provenance Bypass
            id: ext-ai-bypass-001
            status: stable
            description: Should be blocked by provenance gate.
            author: Tester
            license: DRL-1.1
            references:
              - https://example.invalid/bypass
            level: high
            tags:
              - tum.provenance.ai-suggested
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'whoami'
              condition: selection
            """;
        var aiRes = SigmaRuleCompatibilityValidator.ValidateYaml("ai.yml", aiTaggedYaml);
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, aiRes.Status);
        Assert.Equal("RestrictedProvenance", aiRes.SkipCode);

        // Unmapped field must be rejected
        string unmappedFieldYaml = """
            title: Unmapped Field Rule
            id: ext-unmapped-field-001
            status: test
            description: Uses a field not in SigmaFieldMap.
            author: Tester
            license: DRL-1.1
            references:
              - https://example.invalid/unmapped
            level: medium
            logsource:
              product: windows
              service: sysmon
              category: process_creation
            detection:
              selection:
                OriginalFileName|contains: 'mimikatz.exe'
              condition: selection
            """;
        var fieldRes = SigmaRuleCompatibilityValidator.ValidateYaml("unmapped.yml", unmappedFieldYaml);
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, fieldRes.Status);
        Assert.Equal("UnmappedField", fieldRes.SkipCode);

        // Aggregation pipe condition must be rejected
        string pipeCondYaml = """
            title: Unsupported Aggregation Condition
            id: ext-pipe-cond-001
            status: test
            description: Uses legacy pipe count syntax.
            author: Tester
            license: DRL-1.1
            references:
              - https://example.invalid/pipe
            level: medium
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'failed login'
              condition: selection | count() > 5
            """;
        var condRes = SigmaRuleCompatibilityValidator.ValidateYaml("pipe.yml", pipeCondYaml);
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, condRes.Status);
        Assert.Equal("UnsupportedFeature", condRes.SkipCode);
    }

    [Fact]
    public async Task AtomicRebuild_UnderConcurrentEvaluation_NeverDropsDetectionsOrThrows()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_concurrent");
        string builtInDir = Path.Combine(_tempRoot, "builtin_concurrent");
        string extDir = Path.Combine(_tempRoot, "ext_concurrent");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);

        File.WriteAllText(
            Path.Combine(builtInDir, "baseline.yml"),
            """
            title: Concurrent Baseline Rule
            id: concurrent-builtin-001
            status: stable
            description: Must never disappear during atomic reloads.
            level: high
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'concurrent-canary-token'
              condition: selection
            """);

        File.Copy(
            Path.Combine(FixturesDir(), "valid_windows_proc.yml"),
            Path.Combine(extDir, "valid_windows_proc.yml"));

        var engine = new SigmaRuleEngine(new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0
        });
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();

        var canaryEntry = new TumLogEntry
        {
            PayloadSanitized = "cmd.exe /c concurrent-canary-token ext-fixture-win-marker",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.Image] = @"C:\Windows\System32\cmd.exe",
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceService] = "sysmon",
                [TumLogAttributes.LogSourceCategory] = "process_creation"
            }
        };

        var errors = new ConcurrentQueue<Exception>();
        int missedBuiltIn = 0;
        int totalEvaluations = 0;
        using var cts = new CancellationTokenSource();

        // 4 concurrent evaluator threads continuously evaluating while reloader swaps snapshots
        var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var matches = engine.Evaluate(canaryEntry);
                    Interlocked.Increment(ref totalEvaluations);
                    if (!matches.Any(m => m.RuleId == "concurrent-builtin-001"))
                    {
                        Interlocked.Increment(ref missedBuiltIn);
                    }
                }
                catch (Exception ex)
                {
                    errors.Enqueue(ex);
                }
            }
        })).ToArray();

        // Repeatedly rebuild atomically on the writer thread
        for (int i = 0; i < 40; i++)
        {
            var report = loader.ReloadExternalRules();
            Assert.Equal(1, report.LoadedCount);
        }

        cts.Cancel();
        await Task.WhenAll(readers);

        Assert.Empty(errors);
        Assert.True(totalEvaluations > 100, $"Expected >100 concurrent evaluations, got {totalEvaluations}");
        Assert.Equal(0, missedBuiltIn);
    }

    [Fact]
    public void TenantSigmaRuleEngine_ReplaceRules_PropagatesAtomicallyToAllTenants()
    {
        var tenantContext = new MutableTenantContext();
        var tenantEngine = new TenantSigmaRuleEngine(
            new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 }),
            () => new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 }),
            tenantContext);

        // Materialize tenant-a engine before atomic rebuild
        tenantContext.TenantId = "tenant-a";
        Assert.Empty(tenantEngine.Evaluate(new TumLogEntry { PayloadSanitized = "tenant-ext-marker" }));

        var replacement = new SigmaRule
        {
            Id = "tenant-ext-001",
            Title = "Tenant External Rule",
            Source = "external",
            LogSource = new SigmaLogSource { Product = "tumlog" },
            Selections = new() { ["selection"] = new() { ["PayloadSanitized|contains"] = ["tenant-ext-marker"] } },
            Condition = "selection"
        };

        tenantEngine.ReplaceRules([replacement]);

        // Both default tenant and previously-created tenant-a must see the replacement rule immediately
        tenantContext.TenantId = TenantIds.Default;
        Assert.Single(tenantEngine.Evaluate(new TumLogEntry { PayloadSanitized = "tenant-ext-marker" }));

        tenantContext.TenantId = "tenant-a";
        Assert.Single(tenantEngine.Evaluate(new TumLogEntry { PayloadSanitized = "tenant-ext-marker" }));
    }

    [Fact]
    public async Task ExternalEndpoints_EnforceAdminOnlyRbacFailClosed_AndServeReportReloadImport()
    {
        string storageDir = Path.Combine(_tempRoot, "http_storage");
        string extDir = Path.Combine(_tempRoot, "http_external");
        Directory.CreateDirectory(extDir);
        File.Copy(Path.Combine(FixturesDir(), "valid_windows_proc.yml"), Path.Combine(extDir, "valid_windows_proc.yml"));
        File.Copy(Path.Combine(FixturesDir(), "unmapped_logsource_no_attribution.yml"), Path.Combine(extDir, "unmapped_logsource_no_attribution.yml"));

        WebApplication? app = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = storageDir,
                ["Siem:RulesDirectory"] = BuiltInRulesDir(),
                ["Siem:ExternalRulesDirectory"] = extDir,
                ["Auth:SigningKey"] = "sigma-external-rbac-test-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "SigmaAdmin!2026",
                ["Auth:AnalystPassword"] = "SigmaAnalyst!2026",
                ["Auth:AuditorPassword"] = "SigmaAuditor!2026"
            });

            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(SigmaController).Assembly);

            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            string baseUrl = app.Urls.First();
            using var client = new HttpClient { BaseAddress = new Uri(baseUrl) };

            // 1. Unauthenticated requests -> 401 Unauthorized on all 3 external endpoints
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/sigma/external/report")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/api/sigma/external/reload", null)).StatusCode);
            using (var unauthForm = new MultipartFormDataContent())
            {
                unauthForm.Add(new StringContent("title: x"), "files", "x.yml");
                Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/api/sigma/external/import", unauthForm)).StatusCode);
            }

            // 2. SOC Analyst (has rules:read, lacks admin-only rules:write) -> 403 Forbidden
            string analystToken = await LoginAsync(client, "analyst", "SigmaAnalyst!2026");
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", analystToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/sigma/external/report")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync("/api/sigma/external/reload", null)).StatusCode);
            using (var analystForm = new MultipartFormDataContent())
            {
                analystForm.Add(new StringContent("title: x"), "files", "x.yml");
                Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync("/api/sigma/external/import", analystForm)).StatusCode);
            }

            // 3. Compliance Auditor (lacks rules:write) -> 403 Forbidden
            string auditorToken = await LoginAsync(client, "auditor", "SigmaAuditor!2026");
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditorToken);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/sigma/external/report")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.PostAsync("/api/sigma/external/reload", null)).StatusCode);

            // 4. Administrator (holds rules:write) -> 200 OK on report, reload, and valid import; 400 on traversal zip
            string adminToken = await LoginAsync(client, "admin", "SigmaAdmin!2026");
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);

            var reportResp = await client.GetAsync("/api/sigma/external/report");
            Assert.Equal(HttpStatusCode.OK, reportResp.StatusCode);
            var startupReport = await reportResp.Content.ReadFromJsonAsync<SigmaExternalLoadReport>();
            Assert.NotNull(startupReport);
            Assert.True(startupReport!.HasRun);
            Assert.Equal("startup", startupReport.Trigger);
            Assert.Equal(1, startupReport.LoadedCount);
            Assert.Equal(1, startupReport.LoadedWithWarningsCount);

            var reloadResp = await client.PostAsync("/api/sigma/external/reload", null);
            Assert.Equal(HttpStatusCode.OK, reloadResp.StatusCode);
            var reloadReport = await reloadResp.Content.ReadFromJsonAsync<SigmaExternalLoadReport>();
            Assert.NotNull(reloadReport);
            Assert.Equal("reload", reloadReport!.Trigger);
            Assert.Equal(1, reloadReport.LoadedCount);

            // Valid .yml import via multipart/form-data
            string globalYaml = File.ReadAllText(Path.Combine(FixturesDir(), "valid_global_tumlog.yml"));
            using (var validForm = new MultipartFormDataContent())
            {
                validForm.Add(new ByteArrayContent(Encoding.UTF8.GetBytes(globalYaml)), "files", "valid_global_tumlog.yml");
                var importResp = await client.PostAsync("/api/sigma/external/import", validForm);
                Assert.Equal(HttpStatusCode.OK, importResp.StatusCode);
                var importReport = await importResp.Content.ReadFromJsonAsync<SigmaExternalLoadReport>();
                Assert.NotNull(importReport);
                Assert.Equal("import", importReport!.Trigger);
                Assert.Equal(1, importReport.LoadedCount);
                Assert.Equal("global", importReport.Rules[0].Bucket);
            }

            // Malicious traversal .zip import -> 400 BadRequest with structured PathTraversal skip code
            using (var travZip = BuildZipStream(("../evil.yml", globalYaml)))
            using (var travForm = new MultipartFormDataContent())
            {
                travForm.Add(new ByteArrayContent(travZip.ToArray()), "files", "evil.zip");
                var travResp = await client.PostAsync("/api/sigma/external/import", travForm);
                Assert.Equal(HttpStatusCode.BadRequest, travResp.StatusCode);
                var travReport = await travResp.Content.ReadFromJsonAsync<SigmaExternalLoadReport>();
                Assert.NotNull(travReport);
                Assert.Equal(0, travReport!.LoadedCount);
                Assert.Equal("PathTraversal", travReport.Rules[0].SkipCode);
            }
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
        }
    }

    private static async Task<string> LoginAsync(HttpClient client, string username, string password)
    {
        var resp = await client.PostAsJsonAsync("/api/auth/login", new { username, password });
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadFromJsonAsync<LoginResponse>();
        Assert.NotNull(body);
        Assert.False(string.IsNullOrWhiteSpace(body!.Token));
        return body.Token;
    }

    private sealed class MutableTenantContext : ITenantContext
    {
        public string TenantId { get; set; } = TenantIds.Default;
    }
}
