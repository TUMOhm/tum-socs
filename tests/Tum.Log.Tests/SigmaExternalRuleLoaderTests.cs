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
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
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

        // 2. Total decompressed bytes exceeded (> 1024 bytes) with every entry under the 600-byte file cap
        string paddedRule = (minimalRule + "\n# ").PadRight(560, 'x');
        using (var overBytesZip = BuildZipStream(
            ("b1.yml", paddedRule.Replace("ext-small-1", "ext-b-1")),
            ("b2.yml", paddedRule.Replace("ext-small-1", "ext-b-2"))))
        {
            var bytesReport = loader.ImportExternalRules([("over_bytes.zip", overBytesZip)]);
            Assert.Equal(0, bytesReport.LoadedCount);
            Assert.Single(bytesReport.Rules);
            Assert.Equal("ArchiveCapExceeded", bytesReport.Rules[0].SkipCode);
            Assert.Contains("decompressed size limit", bytesReport.Rules[0].SkipReason, StringComparison.Ordinal);
            Assert.Empty(engine.GetRules());
        }

        // 2b. BOM bytes count against the archive budget even though they are stripped before parsing
        string bomRule = new string('﻿', 100) + minimalRule;
        Assert.InRange(Encoding.UTF8.GetByteCount(bomRule), 513, 600);
        using (var bomZip = BuildZipStream(
            ("m1.yml", bomRule.Replace("ext-small-1", "ext-m-1")),
            ("m2.yml", bomRule.Replace("ext-small-1", "ext-m-2"))))
        {
            var bomReport = loader.ImportExternalRules([("bom.zip", bomZip)]);
            Assert.Equal(0, bomReport.LoadedCount);
            Assert.Contains("decompressed size limit", Assert.Single(bomReport.Rules).SkipReason, StringComparison.Ordinal);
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
        Assert.Equal(SigmaRuleCompatibilityStatus.LoadedWithWarnings, fieldRes.Status);
        Assert.Contains(fieldRes.Warnings, w => w.Code == "DynamicAttributeFallback");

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

        try
        {
            // Do not start rebuilding until the readers are actually evaluating.
            Assert.True(
                SpinWait.SpinUntil(() => Volatile.Read(ref totalEvaluations) > 100, TimeSpan.FromSeconds(30)),
                "Readers made no progress.");

            // Repeatedly rebuild atomically on the writer thread
            for (int i = 0; i < 40; i++)
            {
                var report = loader.ReloadExternalRules();
                Assert.Equal(1, report.LoadedCount);
            }
        }
        finally
        {
            cts.Cancel();
            await Task.WhenAll(readers);
        }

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
                // Above the controller's hard ceiling (200), so only the ceiling can reject the 201-file request below.
                ["Siem:ExternalRulesMaxFilesPerImport"] = "500",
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

            // Empty multipart upload (no files) -> 400 BadRequest with EmptyRequest
            using (var emptyForm = new MultipartFormDataContent())
            {
                emptyForm.Add(new StringContent("ignored"), "note");
                var emptyResp = await client.PostAsync("/api/sigma/external/import", emptyForm);
                Assert.Equal(HttpStatusCode.BadRequest, emptyResp.StatusCode);
                var emptyReport = await emptyResp.Content.ReadFromJsonAsync<SigmaExternalLoadReport>();
                Assert.NotNull(emptyReport);
                Assert.Equal("EmptyRequest", emptyReport!.Rules[0].SkipCode);
            }

            // Exceeding hard controller file cap (> 200 files) -> 400 BadRequest with ImportCapExceeded
            using (var capForm = new MultipartFormDataContent())
            {
                for (int i = 0; i < 201; i++)
                {
                    capForm.Add(new ByteArrayContent(Encoding.UTF8.GetBytes("title: x")), "files", $"f{i}.yml");
                }

                var capResp = await client.PostAsync("/api/sigma/external/import", capForm);
                Assert.Equal(HttpStatusCode.BadRequest, capResp.StatusCode);
                var capReport = await capResp.Content.ReadFromJsonAsync<SigmaExternalLoadReport>();
                Assert.NotNull(capReport);
                Assert.Equal("ImportCapExceeded", capReport!.Rules[0].SkipCode);
                Assert.Contains("200", capReport.Rules[0].SkipReason);

                // The rejected attempt is the latest import report, as for a rejection by the loader's own cap.
                var latest = await client.GetFromJsonAsync<SigmaExternalLoadReport>("/api/sigma/external/report");
                Assert.NotNull(latest);
                Assert.Equal("import", latest!.Trigger);
                Assert.Equal("ImportCapExceeded", Assert.Single(latest.Rules).SkipCode);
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

    [Fact]
    public async Task ReplaceRules_PublishesDetectionAndCorrelationAtomically_NeverCombinesOldDetectionWithNewCorrelation()
    {
        var engine = new SigmaRuleEngine();

        var oldDetection = new SigmaRule
        {
            Id = "det-atomic-a",
            Title = "Detection A Old",
            LogSource = new SigmaLogSource { Product = "tumlog" },
            Selections = new() { ["selection"] = new() { ["PayloadSanitized|contains"] = ["old-predicate-token"] } },
            Condition = "selection"
        };

        var newDetection = new SigmaRule
        {
            Id = "det-atomic-a",
            Title = "Detection A New",
            LogSource = new SigmaLogSource { Product = "tumlog" },
            Selections = new() { ["selection"] = new() { ["PayloadSanitized|contains"] = ["new-predicate-token"] } },
            Condition = "selection"
        };

        var newCorrelation = new SigmaRule
        {
            Id = "corr-atomic-c",
            Title = "Correlation C",
            Correlation = new SigmaCorrelation
            {
                Type = SigmaCorrelationType.EventCount,
                Rules = ["det-atomic-a"],
                Timespan = TimeSpan.FromMinutes(5),
                Condition = new SigmaCorrelationCondition { Gte = 1 },
                Generate = false
            }
        };

        engine.ReplaceRules([oldDetection]);

        var entry = new TumLogEntry
        {
            PayloadSanitized = "old-predicate-token",
            TimestampUtc = DateTimeOffset.UtcNow
        };

        int impossibleCorrelationHits = 0;
        int totalEvaluations = 0;
        using var cts = new CancellationTokenSource();

        using var readersRunning = new CountdownEvent(4);
        var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            bool signalled = false;
            while (!cts.IsCancellationRequested)
            {
                var matches = engine.Evaluate(entry);
                Interlocked.Increment(ref totalEvaluations);
                if (matches.Any(m => m.RuleId == "corr-atomic-c"))
                {
                    Interlocked.Increment(ref impossibleCorrelationHits);
                }

                if (!signalled)
                {
                    signalled = true;
                    readersRunning.Signal();
                }
            }
        })).ToArray();

        try
        {
            // Every reader is evaluating before the writer starts, so the swaps race real readers.
            Assert.True(readersRunning.Wait(TimeSpan.FromSeconds(30)), "snapshot readers did not start");
            for (int i = 0; i < 400; i++)
            {
                engine.ReplaceRules([newDetection, newCorrelation]);
                engine.ReplaceRules([oldDetection]);
            }

            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref totalEvaluations) > 100, TimeSpan.FromSeconds(30)));
        }
        finally
        {
            cts.Cancel();
            await Task.WhenAll(readers);
        }

        Assert.True(totalEvaluations > 100);
        Assert.Equal(0, impossibleCorrelationHits);
    }

    [Fact]
    public void Parser_InlineLogsource_ScopesRuleToDeclaredProduct_AndRejectsInvalidInlineSyntax()
    {
        string inlineWinYaml = """
            title: Inline Windows Logsource Rule
            id: ext-inline-ls-win
            status: stable
            description: Verifies inline YAML mapping logsource is scoped rather than global.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/inline-ls
            level: high
            logsource: {product: windows}
            detection:
              selection:
                PayloadSanitized|contains: 'inline-ls-marker'
              condition: selection
            """;

        var validRes = SigmaRuleCompatibilityValidator.ValidateYaml("inline_win.yml", inlineWinYaml);
        Assert.Equal(SigmaRuleCompatibilityStatus.Loaded, validRes.Status);
        Assert.Equal("windows", validRes.LogSourceProduct);
        Assert.Equal("product=windows|service=*|category=*", validRes.Bucket);

        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 });
        engine.RegisterRule(validRes.Rule!);

        var linuxEntry = new TumLogEntry
        {
            PayloadSanitized = "inline-ls-marker",
            Attributes = new Dictionary<string, string> { [TumLogAttributes.LogSourceProduct] = "linux" }
        };
        Assert.Empty(engine.Evaluate(linuxEntry));

        var windowsEntry = new TumLogEntry
        {
            PayloadSanitized = "inline-ls-marker",
            Attributes = new Dictionary<string, string> { [TumLogAttributes.LogSourceProduct] = "windows" }
        };
        Assert.Single(engine.Evaluate(windowsEntry));

        // Multi-key quoted inline mapping
        string multiInlineYaml = """
            title: Inline Multi Logsource Rule
            id: ext-inline-ls-multi
            status: stable
            description: Multi-key inline logsource.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/inline-multi
            level: medium
            logsource: { product: 'windows', service: "sysmon", category: process_creation }
            detection:
              selection:
                PayloadSanitized|contains: 'multi-ls-marker'
              condition: selection
            """;
        var multiRes = SigmaRuleCompatibilityValidator.ValidateYaml("multi.yml", multiInlineYaml);
        Assert.Equal(SigmaRuleCompatibilityStatus.Loaded, multiRes.Status);
        Assert.Equal("product=windows|service=sysmon|category=process_creation", multiRes.Bucket);

        // Explicit empty inline mapping `{}` -> empty logsource warning, not a crash
        string emptyInlineYaml = """
            title: Inline Empty Logsource
            id: ext-inline-ls-empty
            status: stable
            description: Empty mapping.
            author: Tester
            license: DRL-1.1
            references:
              - https://example.invalid/empty
            level: low
            logsource: {}
            detection:
              selection:
                PayloadSanitized|contains: 'empty-ls-marker'
              condition: selection
            """;
        var emptyRes = SigmaRuleCompatibilityValidator.ValidateYaml("empty_ls.yml", emptyInlineYaml);
        Assert.Equal(SigmaRuleCompatibilityStatus.LoadedWithWarnings, emptyRes.Status);
        Assert.Contains(emptyRes.Warnings, w => w.Code == "EmptyLogsource");

        // Invalid inline logsource forms must be rejected as ParseError (never silently routed to global)
        foreach (string badLogsource in new[]
        {
            "logsource: windows",
            "logsource: {product: [windows, linux]}",
            "logsource: {missing_colon}",
            "logsource: {product: 'unterminated}"
        })
        {
            string badYaml = inlineWinYaml.Replace("logsource: {product: windows}", badLogsource);
            var badRes = SigmaRuleCompatibilityValidator.ValidateYaml("bad_ls.yml", badYaml);
            Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, badRes.Status);
            Assert.Equal("ParseError", badRes.SkipCode);
        }
    }

    [Fact]
    public void ImportExternalRules_WriteFailureMidBatch_RollsBackEarlierPersistedFiles()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_rollback");
        string emptyBuiltInDir = Path.Combine(_tempRoot, "builtin_rollback");
        Directory.CreateDirectory(emptyBuiltInDir);

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, emptyBuiltInDir);
        loader.LoadAllRules();

        string MakeRule(string id, string marker) => $"""
            title: Rollback Rule {id}
            id: {id}
            status: stable
            description: Verifies atomic rollback on batch write failure.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/{id}
            level: medium
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: '{marker}'
              condition: selection
            """;

        // Pre-seed an existing imported rule so we also verify overwritten files are restored on rollback.
        using (var seedStream = new MemoryStream(Encoding.UTF8.GetBytes(MakeRule("ext-rb-existing", "original-marker"))))
        {
            var seedReport = loader.ImportExternalRules([("seed.yml", seedStream)]);
            Assert.Equal(1, seedReport.LoadedCount);
        }

        // Create a directory at the destination of the 3rd file so File.Move throws mid-batch.
        string blockingDir = Path.Combine(storageDir, "external_rules", "ext-rb-fail.yml");
        Directory.CreateDirectory(blockingDir);

        using var s1 = new MemoryStream(Encoding.UTF8.GetBytes(MakeRule("ext-rb-existing", "overwritten-marker")));
        using var s2 = new MemoryStream(Encoding.UTF8.GetBytes(MakeRule("ext-rb-first", "first-new-marker")));
        using var s3 = new MemoryStream(Encoding.UTF8.GetBytes(MakeRule("ext-rb-fail", "fail-marker")));

        Assert.ThrowsAny<Exception>(() => loader.ImportExternalRules(
        [
            ("overwrite.yml", s1),
            ("first.yml", s2),
            ("fail.yml", s3)
        ]));

        // Newly created file must have been rolled back; overwritten file must contain original content.
        Assert.False(File.Exists(Path.Combine(storageDir, "external_rules", "ext-rb-first.yml")));
        Assert.Contains("original-marker", File.ReadAllText(Path.Combine(storageDir, "external_rules", "ext-rb-existing.yml")));

        // Removing the blocking dir and reloading must NOT activate ext-rb-first and must keep original-marker.
        Directory.Delete(blockingDir, recursive: true);
        loader.ReloadExternalRules();
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "ext-rb-first");
        Assert.Single(engine.Evaluate(new TumLogEntry { PayloadSanitized = "original-marker" }));
        Assert.Empty(engine.Evaluate(new TumLogEntry { PayloadSanitized = "overwritten-marker" }));
    }

    [Fact]
    public void ImportExternalRules_FailedImport_DoesNotPublishUnreloadedDiskEdits()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_rb_noscan");
        string builtInDir = Path.Combine(_tempRoot, "builtin_rb_noscan");
        string extDir = Path.Combine(_tempRoot, "external_rb_noscan");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);

        string Rule(string id, string marker) => $"""
            title: NoScan Rule {id}
            id: {id}
            status: stable
            description: A failed import must not republish from disk.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/{id}
            level: medium
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: '{marker}'
              condition: selection
            """;

        string configuredFile = Path.Combine(extDir, "configured.yml");
        File.WriteAllText(configuredFile, Rule("ext-ns-configured", "loaded-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();
        Assert.Single(engine.Evaluate(new TumLogEntry { PayloadSanitized = "loaded-marker" }));

        // An edit nobody asked to load yet.
        File.WriteAllText(configuredFile, Rule("ext-ns-configured", "edited-marker"));

        Directory.CreateDirectory(Path.Combine(storageDir, "external_rules", "ext-ns-fail.yml"));
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(Rule("ext-ns-fail", "fail-marker")));
        Assert.ThrowsAny<Exception>(() => loader.ImportExternalRules([("fail.yml", stream)]));

        Assert.Single(engine.Evaluate(new TumLogEntry { PayloadSanitized = "loaded-marker" }));
        Assert.Empty(engine.Evaluate(new TumLogEntry { PayloadSanitized = "edited-marker" }));
    }

    [Fact]
    public async Task RuleMutations_SerializedWithCatalogRebuilds_NeverOverwrittenByStaleRebuild()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_serialize");
        string builtInDir = Path.Combine(_tempRoot, "builtin_serialize");
        Directory.CreateDirectory(builtInDir);

        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), """
            title: Serialized Base Rule
            id: ser-base-001
            status: stable
            description: Base rule for mutation serialization test.
            level: medium
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'ser-base-marker'
              condition: selection
            """);

        var innerEngine = new SigmaRuleEngine();
        var pausingEngine = new PausingReplaceEngine(innerEngine);
        var loader = CreateLoader(pausingEngine, storageDir, builtInDir);
        loader.LoadAllRules();

        // Also register a custom rule to test concurrent DeleteRule serialization.
        loader.RegisterFromYaml("""
            title: Serialized Custom Rule
            id: ser-custom-001
            status: stable
            description: Custom rule for delete serialization test.
            level: medium
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'ser-custom-marker'
              condition: selection
            """);

        // Pause inside ReplaceRules (after RebuildAllRulesUnderLock has already read rule_states.json and custom_rules/).
        pausingEngine.ArmPause();
        var started = new List<Task>();
        Task<bool> toggleTask, deleteTask;
        try
        {
            var reloadTask = Task.Run(() => loader.ReloadExternalRules());
            started.Add(reloadTask);
            Assert.True(pausingEngine.EnteredReplace.Wait(TimeSpan.FromSeconds(5)));

            // Issue SetRuleEnabled(false) and DeleteRule while reload is mid-flight. They must serialize behind _reloadLock.
            toggleTask = Task.Run(() => loader.SetRuleEnabled("ser-base-001", false));
            deleteTask = Task.Run(() => loader.DeleteRule("ser-custom-001"));
            started.Add(toggleTask);
            started.Add(deleteTask);

            // Neither mutation should complete before ReplaceRules is released.
            await Task.Delay(100);
            Assert.False(toggleTask.IsCompleted);
            Assert.False(deleteTask.IsCompleted);
        }
        finally
        {
            // Release the pause even when an assertion fails, then drain every started task.
            pausingEngine.ReleaseReplace();
            await Task.WhenAll(started);
        }

        Assert.True(await toggleTask);
        Assert.True(await deleteTask);

        // Mutations must NOT have been overwritten by the stale rebuild.
        var baseRule = Assert.Single(innerEngine.GetRules(), r => r.Id == "ser-base-001");
        Assert.False(baseRule.Enabled);
        Assert.DoesNotContain(innerEngine.GetRules(), r => r.Id == "ser-custom-001");

        // Subsequent reload must still respect both persisted state and deletion.
        loader.ReloadExternalRules();
        Assert.False(Assert.Single(innerEngine.GetRules(), r => r.Id == "ser-base-001").Enabled);
        Assert.DoesNotContain(innerEngine.GetRules(), r => r.Id == "ser-custom-001");
    }

    [Fact]
    public void ExternalReloadAndImport_PreserveUnchangedCorrelationWindowsPerTenant_AndResetChangedOnes()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_corr_preserve");
        string builtInDir = Path.Combine(_tempRoot, "builtin_corr_preserve");
        string extDir = Path.Combine(_tempRoot, "ext_corr_preserve");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);

        string baseRulePath = Path.Combine(extDir, "base_login.yml");
        string MakeBaseRule(string token) => $"""
            title: Failed Login Base
            id: ext-corr-base-001
            name: ext_corr_base_login
            status: stable
            description: Base detection for correlation preservation test.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/base
            level: low
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: '{token}'
              condition: selection
            """;

        string corrRulePath = Path.Combine(extDir, "corr_bruteforce.yml");
        string MakeCorrRule(int gte) => $"""
            title: Brute Force 10-Event Correlation
            id: ext-corr-bf-001
            status: stable
            description: Fires on {gte} failed logins within 5m.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/corr
            level: high
            correlation:
              type: event_count
              rules:
                - ext_corr_base_login
              group-by:
                - ClientIp
              timespan: 5m
              condition:
                gte: {gte}
            """;

        File.WriteAllText(baseRulePath, MakeBaseRule("bf-token-v1"));
        File.WriteAllText(corrRulePath, MakeCorrRule(10));

        var tenantCtx = new MutableTenantContext();
        var tenantEngine = new TenantSigmaRuleEngine(
            new SigmaRuleEngine(),
            () => new SigmaRuleEngine(),
            tenantCtx);
        var loader = CreateLoader(tenantEngine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();

        var baseTime = new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero);
        TumLogEntry MakeEvent(string token, int seconds) => new()
        {
            LogId = Guid.NewGuid().ToString("N"),
            ClientIp = "10.10.0.5",
            PayloadSanitized = token,
            TimestampUtc = baseTime.AddSeconds(seconds)
        };

        // Feed 9 events to default tenant and 4 events to tenant-a.
        tenantCtx.TenantId = TenantIds.Default;
        for (int i = 0; i < 9; i++)
        {
            Assert.Empty(tenantEngine.Evaluate(MakeEvent("bf-token-v1", i)));
        }

        tenantCtx.TenantId = "tenant-a";
        for (int i = 0; i < 4; i++)
        {
            Assert.Empty(tenantEngine.Evaluate(MakeEvent("bf-token-v1", i)));
        }

        // Unrelated external import + explicit reload must preserve BOTH tenants' windows!
        string unrelatedYaml = File.ReadAllText(Path.Combine(FixturesDir(), "valid_global_tumlog.yml"));
        using (var s = new MemoryStream(Encoding.UTF8.GetBytes(unrelatedYaml)))
        {
            var importReport = loader.ImportExternalRules([("unrelated.yml", s)]);
            Assert.Equal(1, importReport.LoadedCount);
        }
        loader.ReloadExternalRules();

        // 10th event on default tenant fires immediately!
        tenantCtx.TenantId = TenantIds.Default;
        var defaultFire = tenantEngine.Evaluate(MakeEvent("bf-token-v1", 20));
        Assert.Contains(defaultFire, m => m.RuleId == "ext-corr-bf-001" && m.IsCorrelation);

        // Tenant-a has 4 prior events -> 5th does not fire, 10th fires!
        tenantCtx.TenantId = "tenant-a";
        for (int i = 4; i < 9; i++)
        {
            Assert.Empty(tenantEngine.Evaluate(MakeEvent("bf-token-v1", 20 + i)));
        }
        var tenantAFire = tenantEngine.Evaluate(MakeEvent("bf-token-v1", 30));
        Assert.Contains(tenantAFire, m => m.RuleId == "ext-corr-bf-001" && m.IsCorrelation);

        // Now verify CHANGED base detection input resets the window.
        tenantCtx.TenantId = TenantIds.Default;
        for (int i = 0; i < 5; i++)
        {
            Assert.Empty(tenantEngine.Evaluate(MakeEvent("bf-token-v1", 40 + i)));
        }
        File.WriteAllText(baseRulePath, MakeBaseRule("bf-token-v2"));
        loader.ReloadExternalRules();

        // 5 events of v2 must NOT fire (old 5 events were reset because base input changed).
        for (int i = 0; i < 5; i++)
        {
            Assert.Empty(tenantEngine.Evaluate(MakeEvent("bf-token-v2", 50 + i)));
        }

        // Now verify CHANGED correlation threshold resets the window too.
        File.WriteAllText(corrRulePath, MakeCorrRule(6));
        loader.ReloadExternalRules();
        for (int i = 0; i < 5; i++)
        {
            Assert.Empty(tenantEngine.Evaluate(MakeEvent("bf-token-v2", 60 + i)));
        }
        var changedCorrFire = tenantEngine.Evaluate(MakeEvent("bf-token-v2", 65));
        Assert.Contains(changedCorrFire, m => m.RuleId == "ext-corr-bf-001" && m.IsCorrelation);
    }

    [Fact]
    public void LiveCatalogRejectedCorrelation_ReportedAsSkippedInReloadAndImport_WhileDistinctTemporalLoads()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_live_corr");
        string builtInDir = Path.Combine(_tempRoot, "builtin_live_corr");
        string extDir = Path.Combine(_tempRoot, "ext_live_corr");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);

        File.WriteAllText(Path.Combine(builtInDir, "det_one.yml"), """
            title: Detection One
            id: det-live-001
            name: det_live_alias_one
            status: stable
            description: First detection rule.
            level: medium
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'det-one-marker'
              condition: selection
            """);

        File.WriteAllText(Path.Combine(builtInDir, "det_two.yml"), """
            title: Detection Two
            id: det-live-002
            name: det_live_alias_two
            status: stable
            description: Second detection rule.
            level: medium
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'det-two-marker'
              condition: selection
            """);

        // References the SAME detection by both ID and Name -> isolated validator accepts, live catalog rejects!
        string duplicateRefCorrYaml = """
            title: Duplicate Reference Temporal Correlation
            id: ext-corr-dup-ref
            status: stable
            description: Invalid temporal referencing one rule via ID and name.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/dup-ref
            level: high
            correlation:
              type: temporal
              rules:
                - det-live-001
                - det_live_alias_one
              timespan: 5m
            """;

        // References TWO distinct detections (one by ID, one by Name) -> live catalog accepts!
        string distinctRefCorrYaml = """
            title: Distinct Reference Temporal Correlation
            id: ext-corr-distinct-ref
            status: stable
            description: Valid temporal referencing two distinct detections.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/distinct-ref
            level: high
            correlation:
              type: temporal
              rules:
                - det-live-001
                - det_live_alias_two
              timespan: 5m
            """;

        File.WriteAllText(Path.Combine(extDir, "dup_corr.yml"), duplicateRefCorrYaml);
        File.WriteAllText(Path.Combine(extDir, "distinct_corr.yml"), distinctRefCorrYaml);

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();

        var reloadReport = loader.ReloadExternalRules();
        var dupItem = Assert.Single(reloadReport.Rules, r => r.RuleId == "ext-corr-dup-ref");
        Assert.Equal("skipped", dupItem.Status);
        Assert.Equal("UnsupportedFeature", dupItem.SkipCode);
        Assert.Contains("same rule twice", dupItem.SkipReason, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "ext-corr-dup-ref");

        var distinctItem = Assert.Single(reloadReport.Rules, r => r.RuleId == "ext-corr-distinct-ref");
        Assert.NotEqual("skipped", distinctItem.Status);
        Assert.Contains(engine.GetRules(), r => r.Id == "ext-corr-distinct-ref");

        // Also test ImportExternalRules path with a fresh duplicate-reference correlation ID
        string dupImportYaml = duplicateRefCorrYaml.Replace("ext-corr-dup-ref", "ext-corr-dup-import");
        using var importStream = new MemoryStream(Encoding.UTF8.GetBytes(dupImportYaml));
        var importReport = loader.ImportExternalRules([("dup_import.yml", importStream)]);
        Assert.Equal(0, importReport.LoadedCount);
        Assert.Equal(0, importReport.LoadedWithWarningsCount);
        Assert.Equal(1, importReport.SkippedCount);
        Assert.Equal("skipped", importReport.Rules[0].Status);
        Assert.Equal("UnsupportedFeature", importReport.Rules[0].SkipCode);
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "ext-corr-dup-import");
        Assert.False(File.Exists(Path.Combine(storageDir, "external_rules", "ext-corr-dup-import.yml")));
    }

    [Fact]
    public void ImportExternalRules_CollisionWithConfiguredExternalRule_ReportedAsSkippedNotLoaded()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_ext_collision");
        string builtInDir = Path.Combine(_tempRoot, "builtin_ext_collision");
        string extDir = Path.Combine(_tempRoot, "ext_ext_collision");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);

        File.WriteAllText(Path.Combine(extDir, "configured.yml"), """
            title: Configured External Winner
            id: ext-shared-id-001
            status: stable
            description: Configured rule that takes precedence over imported upload.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/configured
            level: medium
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'configured-winner-marker'
              condition: selection
            """);

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();

        string collidingUploadYaml = """
            title: Uploaded Colliding Loser
            id: ext-shared-id-001
            status: stable
            description: Same ID as configured rule; must be reported skipped.
            author: TUM Test Suite
            license: DRL-1.1
            references:
              - https://example.invalid/loser
            level: high
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'uploaded-loser-marker'
              condition: selection
            """;

        string nonCollidingUploadYaml = File.ReadAllText(Path.Combine(FixturesDir(), "valid_global_tumlog.yml"));

        using var loserStream = new MemoryStream(Encoding.UTF8.GetBytes(collidingUploadYaml));
        using var winnerStream = new MemoryStream(Encoding.UTF8.GetBytes(nonCollidingUploadYaml));
        var report = loader.ImportExternalRules(
        [
            ("colliding.yml", loserStream),
            ("valid.yml", winnerStream)
        ]);

        Assert.Equal(2, report.TotalEvaluated);
        Assert.Equal(1, report.LoadedCount);
        Assert.Equal(1, report.SkippedCount);

        var skippedItem = Assert.Single(report.Rules, r => r.SourceFile == "colliding.yml");
        Assert.Equal("skipped", skippedItem.Status);
        Assert.Equal("IdCollision", skippedItem.SkipCode);

        var loadedItem = Assert.Single(report.Rules, r => r.SourceFile == "valid.yml");
        Assert.Equal("loaded", loadedItem.Status);

        // Live rule must still be Configured External Winner, and no sleeper file left in external_rules/.
        var liveRule = Assert.Single(engine.GetRules(), r => r.Id == "ext-shared-id-001");
        Assert.Equal("Configured External Winner", liveRule.Title);
        Assert.False(File.Exists(Path.Combine(storageDir, "external_rules", "ext-shared-id-001.yml")));
    }

    [Fact]
    public void CompatibilityValidator_CoversValidationAndWarningBranches()
    {
        // 1. Empty document
        var empty = SigmaRuleCompatibilityValidator.ValidateYaml("", "   ");
        Assert.Equal("ParseError", empty.SkipCode);
        Assert.Equal("(unknown)", empty.SourceFile);

        // 2. Missing explicit id -> deterministic content-hash ID + MissingField warning
        string noIdYaml = """
            title: No Explicit ID Rule
            logsource:
              product: tumlog
            detection:
              selection:
                PayloadSanitized|contains: 'noid-marker'
              condition: selection
            """;
        var noId1 = SigmaRuleCompatibilityValidator.ValidateYaml("noid.yml", noIdYaml);
        var noId2 = SigmaRuleCompatibilityValidator.ValidateYaml("noid.yml", noIdYaml);
        Assert.Equal(SigmaRuleCompatibilityStatus.LoadedWithWarnings, noId1.Status);
        Assert.Equal(noId1.RuleId, noId2.RuleId);
        Assert.StartsWith("ext-", noId1.RuleId);
        Assert.Contains(noId1.Warnings, w => w.Code == "MissingField" && w.Message.Contains("id", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(noId1.Warnings, w => w.Code == "MissingField" && w.Message.Contains("level", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(noId1.Warnings, w => w.Code == "MissingField" && w.Message.Contains("status", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(noId1.Warnings, w => w.Code == "LicenseAttribution");

        // 3. Duplicate external ID in same batch
        var dupBatch = SigmaRuleCompatibilityValidator.ValidateYaml(
            "dup.yml",
            noIdYaml,
            existingExternalRuleIds: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { noId1.RuleId });
        Assert.Equal("IdCollision", dupBatch.SkipCode);

        // 4. Missing title
        var missingTitle = SigmaRuleCompatibilityValidator.ValidateYaml("notitle.yml", "id: x-1\ndetection:\n  selection:\n    PayloadSanitized: 'a'\n  condition: selection\n");
        Assert.Equal("MissingTitle", missingTitle.SkipCode);

        // 5. Missing detection and correlation
        var missingDet = SigmaRuleCompatibilityValidator.ValidateYaml("nodet.yml", "title: Empty\nid: x-2\n");
        Assert.Equal("MissingDetection", missingDet.SkipCode);

        // 6. Invalid correlation rule
        var badCorr = SigmaRuleCompatibilityValidator.ValidateYaml("badcorr.yml", """
            title: Bad Corr
            id: x-corr-1
            correlation:
              type: event_count
              rules:
                - det-1
              timespan: 5m
            """);
        Assert.Equal("UnsupportedFeature", badCorr.SkipCode);

        // 7. Keyword-only selector
        var kwOnly = SigmaRuleCompatibilityValidator.ValidateYaml("kw.yml", """
            title: Keyword Only
            id: x-kw-1
            detection:
              keywords:
                - 'mimikatz'
              condition: keywords
            """);
        Assert.Equal(SigmaRuleCompatibilityStatus.LoadedWithWarnings, kwOnly.Status);

        // 8. Empty selector and empty field values
        var emptySel = SigmaRuleCompatibilityValidator.ValidateYaml("emptysel.yml", """
            title: Empty Sel
            id: x-es-1
            detection:
              selection:
              condition: selection
            """);
        Assert.Equal("UnsupportedFeature", emptySel.SkipCode);

        var emptyVals = SigmaRuleCompatibilityValidator.ValidateYaml("emptyval.yml", """
            title: Empty Val
            id: x-ev-1
            detection:
              selection:
                PayloadSanitized|contains:
              condition: selection
            """);
        Assert.Equal("UnsupportedFeature", emptyVals.SkipCode);

        // 9. Numeric StatusCode: unsupported modifier, non-integer value, and valid integer
        var numBadMod = SigmaRuleCompatibilityValidator.ValidateYaml("nummod.yml", """
            title: Num Bad Mod
            id: x-num-1
            detection:
              selection:
                StatusCode|contains: '404'
              condition: selection
            """);
        Assert.Equal("UnsupportedModifier", numBadMod.SkipCode);

        var numBadVal = SigmaRuleCompatibilityValidator.ValidateYaml("numval.yml", """
            title: Num Bad Val
            id: x-num-2
            detection:
              selection:
                StatusCode: 'not-a-number'
              condition: selection
            """);
        Assert.Equal("UnsupportedFeature", numBadVal.SkipCode);

        var numValid = SigmaRuleCompatibilityValidator.ValidateYaml("numok.yml", """
            title: Num OK
            id: x-num-3
            status: stable
            description: Valid status code rule.
            author: Tester
            license: DRL-1.1
            references:
              - https://example.invalid/num
            level: low
            logsource:
              product: tumlog
            detection:
              selection:
                StatusCode: '403'
              condition: selection
            """);
        Assert.Equal(SigmaRuleCompatibilityStatus.Loaded, numValid.Status);

        // 10. CIDR valid & invalid
        var badCidr = SigmaRuleCompatibilityValidator.ValidateYaml("badcidr.yml", """
            title: Bad CIDR
            id: x-cidr-1
            detection:
              selection:
                ClientIp|cidr: '999.999.999.999/99'
              condition: selection
            """);
        Assert.Equal("UnsupportedFeature", badCidr.SkipCode);

        var goodCidr = SigmaRuleCompatibilityValidator.ValidateYaml("goodcidr.yml", """
            title: Good CIDR
            id: x-cidr-2
            status: stable
            description: Valid CIDR.
            author: Tester
            license: DRL-1.1
            references:
              - https://example.invalid/cidr
            level: low
            logsource:
              product: tumlog
            detection:
              selection:
                ClientIp|cidr: '10.0.0.0/8'
              condition: selection
            """);
        Assert.Equal(SigmaRuleCompatibilityStatus.Loaded, goodCidr.Status);

        // 11. Condition checks: `1 of selection*`, `near`, missing condition, undefined selector (sandbox CompilationFailed)
        var oneOf = SigmaRuleCompatibilityValidator.ValidateYaml("oneof.yml", """
            title: One Of
            id: x-cond-1
            detection:
              selection:
                PayloadSanitized|contains: 'abc'
              condition: 1 of selection*
            """);
        Assert.Equal(SigmaRuleCompatibilityStatus.LoadedWithWarnings, oneOf.Status);

        var badSandbox = SigmaRuleCompatibilityValidator.ValidateYaml("badsb.yml", """
            title: Undefined Selector
            id: x-cond-2
            detection:
              selection:
                PayloadSanitized|contains: 'abc'
              condition: nonexistent_selector
            """);
        Assert.Equal("CompilationFailed", badSandbox.SkipCode);

        // 12. Timeframe warning + SigmaHQ reference without DRL-1.1 license warning
        var tfSigmaHq = SigmaRuleCompatibilityValidator.ValidateYaml("tfsigmahq.yml", """
            title: SigmaHQ With Timeframe
            id: x-tf-1
            status: stable
            description: Mentions SigmaHQ without DRL-1.1 license.
            author: Tester
            references:
              - https://github.com/SigmaHQ/sigma/blob/master/rules/test.yml
            level: medium
            logsource:
              product: windows
            detection:
              selection:
                PayloadSanitized|contains: 'whoami'
              timeframe: 5m
              condition: selection
            """);
        Assert.Equal(SigmaRuleCompatibilityStatus.LoadedWithWarnings, tfSigmaHq.Status);
        Assert.Contains(tfSigmaHq.Warnings, w => w.Code == "UnsupportedFeatureWarning");
        Assert.Contains(tfSigmaHq.Warnings, w => w.Code == "LicenseAttribution" && w.Message.Contains("DRL-1.1"));

        // 13. Regex safety edge cases
        Assert.Equal("InvalidRegex", SigmaRuleCompatibilityValidator.ValidateRegexSafety("").SkipCode);
        Assert.Equal("UnsafeRegex", SigmaRuleCompatibilityValidator.ValidateRegexSafety(new string('a', SigmaRuleCompatibilityValidator.MaxRegexPatternLength + 1)).SkipCode);
        Assert.Equal("UnsafeRegex", SigmaRuleCompatibilityValidator.ValidateRegexSafety("foo.*.*bar").SkipCode);
        Assert.Equal("UnsafeRegex", SigmaRuleCompatibilityValidator.ValidateRegexSafety("((a+))+").SkipCode);
        Assert.Equal("UnsafeRegex", SigmaRuleCompatibilityValidator.ValidateRegexSafety("(a){1,500}").SkipCode);
        Assert.True(SigmaRuleCompatibilityValidator.ValidateRegexSafety(@"[\]a-z]{1,3}?(foo|bar)+[0-9]{1,1}").IsAccepted);
        Assert.True(SigmaRuleCompatibilityValidator.ValidateRegexSafety(@"a\{1,bad\}b{2,}c+?\d").IsAccepted);
    }

    [Fact]
    public void ExternalLoader_CoversEdgeCasesCapsBucketsAndDefaultInterfaceMethod()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_edge");
        string builtInDir = Path.Combine(_tempRoot, "builtin_edge");
        string missingExtDir = Path.Combine(_tempRoot, "does_not_exist_ext");
        Directory.CreateDirectory(builtInDir);

        var engine = new SigmaRuleEngine(new SigmaEngineOptions { Mode = SigmaEvaluationMode.Indexed, HybridLinearThreshold = 0 });
        var loader = CreateLoader(engine, storageDir, builtInDir, missingExtDir, configure: opts =>
        {
            opts.ExternalRulesMaxDirectoryFiles = 1;
            opts.ExternalRulesMaxFilesPerImport = 2;
        });

        // Report before first run -> HasRun == false
        var initialReport = loader.GetLastExternalLoadReport();
        Assert.False(initialReport.HasRun);
        Assert.Equal("none", initialReport.Trigger);

        // Missing configured external dir -> warning, no crash
        loader.LoadAllRules();
        Assert.True(loader.GetLastExternalLoadReport().HasRun);

        // Directory cap exceeded (> 1 file)
        Directory.CreateDirectory(missingExtDir);
        string validGlobal = File.ReadAllText(Path.Combine(FixturesDir(), "valid_global_tumlog.yml"));
        File.WriteAllText(Path.Combine(missingExtDir, "a_first.yml"), validGlobal);
        File.WriteAllText(Path.Combine(missingExtDir, "b_second.yml"), validGlobal.Replace("ext-fixture-global-001", "ext-fixture-global-002"));
        var dirCapReport = loader.ReloadExternalRules();
        Assert.Contains(dirCapReport.Rules, r => r.SkipCode == "DirectoryCapExceeded");

        // Import edge cases: empty request, over file cap, empty filename, path traversal filename, unsupported ext, invalid zip, empty zip, multi-doc YAML
        Assert.Equal("EmptyRequest", loader.ImportExternalRules([]).Rules[0].SkipCode);

        using var s1 = new MemoryStream(Encoding.UTF8.GetBytes("a"));
        using var s2 = new MemoryStream(Encoding.UTF8.GetBytes("b"));
        using var s3 = new MemoryStream(Encoding.UTF8.GetBytes("c"));
        Assert.Equal("ImportCapExceeded", loader.ImportExternalRules([("a.yml", s1), ("b.yml", s2), ("c.yml", s3)]).Rules[0].SkipCode);

        using var emptyNameStream = new MemoryStream(Encoding.UTF8.GetBytes("x"));
        using var travNameStream = new MemoryStream(Encoding.UTF8.GetBytes("x"));
        var invalidNamesReport = loader.ImportExternalRules([("", emptyNameStream), ("../evil.yml", travNameStream)]);
        Assert.Contains(invalidNamesReport.Rules, r => r.SkipCode == "InvalidFileName");
        Assert.Contains(invalidNamesReport.Rules, r => r.SkipCode == "PathTraversal");

        using var badExtStream = new MemoryStream(Encoding.UTF8.GetBytes("x"));
        using var badZipStream = new MemoryStream(Encoding.UTF8.GetBytes("not a zip"));
        var badFilesReport = loader.ImportExternalRules([("rule.txt", badExtStream), ("broken.zip", badZipStream)]);
        Assert.Contains(badFilesReport.Rules, r => r.SkipCode == "UnsupportedExtension");
        Assert.Contains(badFilesReport.Rules, r => r.SkipCode == "InvalidArchive");

        using var emptyZipStream = BuildZipStream(("readme.txt", "no yaml here"));
        var emptyZipReport = loader.ImportExternalRules([("empty.zip", emptyZipStream)]);
        Assert.Equal("EmptyArchive", emptyZipReport.Rules[0].SkipCode);

        // Multi-document YAML
        string multiDoc = validGlobal.Replace("ext-fixture-global-001", "ext-multi-1") + "\n---\n" + validGlobal.Replace("ext-fixture-global-001", "ext-multi-2");
        using var multiStream = new MemoryStream(Encoding.UTF8.GetBytes(multiDoc));
        var multiReport = loader.ImportExternalRules([("multi.yml", multiStream)]);
        Assert.Equal(2, multiReport.LoadedCount);

        // Bucket counts and wildcard logsource classification
        var bucketCounts = engine.GetLogsourceBucketCounts();
        Assert.True(bucketCounts.ContainsKey("global"));
        Assert.True(SigmaLogsourceBucket.Classify(null).IsGlobal);
        Assert.True(SigmaLogsourceBucket.Classify(new SigmaLogSource { Product = "*", Service = "*", Category = "*" }).IsGlobal);
        Assert.True(SigmaDecoderLogsourceContract.IsKnownProduct("*"));
        Assert.True(SigmaDecoderLogsourceContract.IsKnownService(null));

        // Cover ISigmaRuleEngine default interface ReplaceRules method
        ISigmaRuleEngine minimal = new MinimalRuleEngine();
        minimal.ReplaceRules([new SigmaRule { Id = "def-1", Title = "Default Interface Test" }]);
        Assert.Single(minimal.GetRules());
    }

    [Fact]
    public void ExternalLoader_RoutesExternalRuleThroughConfiguredLogsourceAliasAndGlobalBucket()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_alias_routing");
        string builtInDir = Path.Combine(_tempRoot, "builtin_alias_routing");
        string extDir = Path.Combine(_tempRoot, "ext_alias_routing");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);

        string k8sAliasRule = """
            title: External Kubernetes Secret Exec via Alias
            id: ext-k8s-alias-001
            status: stable
            description: Detects suspicious kubectl exec payload using aliased product k8s.
            author: TUM Security Lab
            license: DRL-1.1
            references:
              - https://example.org/sigma/k8s-exec
            level: high
            logsource:
              product: k8s
              category: kubernetes_audit
            detection:
              selection:
                PayloadSanitized|contains: 'kubectl-secret-dump'
              condition: selection
            """;
        File.WriteAllText(Path.Combine(extDir, "k8s_alias.yml"), k8sAliasRule);

        var engineOptions = new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0,
            LogsourceAliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["k8s"] = "kubernetes"
            },
            GlobalBucketProducts = new List<string> { "corp_edr" }
        };
        var engine = new SigmaRuleEngine(engineOptions);
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);

        int loadedCount = loader.LoadAllRules();
        Assert.Equal(1, loadedCount);

        var startupReport = loader.GetLastExternalLoadReport();
        var k8sReportItem = Assert.Single(startupReport.Rules, r => r.RuleId == "ext-k8s-alias-001");
        Assert.Equal("loaded", k8sReportItem.Status);
        Assert.Equal("product=kubernetes|service=*|category=kubernetes_audit", k8sReportItem.Bucket);
        Assert.DoesNotContain(k8sReportItem.Warnings, w => w.Code == "UnmappedLogsource");
        Assert.Equal(1, startupReport.BucketCounts["product=kubernetes|service=*|category=kubernetes_audit"]);
        Assert.Equal(1, engine.GetLogsourceBucketCounts()["product=kubernetes|service=*|category=kubernetes_audit"]);

        // Positive: event tagged with canonical logsource (`kubernetes`) matches the externally loaded `k8s` rule in Indexed mode.
        var k8sEvent = new TumLogEntry
        {
            EventName = "K8S.AUDIT",
            PayloadSanitized = "user ran kubectl-secret-dump in prod",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "kubernetes",
                [TumLogAttributes.LogSourceCategory] = "kubernetes_audit"
            }
        };
        Assert.Contains(engine.Evaluate(k8sEvent), m => m.RuleId == "ext-k8s-alias-001");

        // Negative: event tagged with an unrelated logsource (`windows` / `process_creation`) does NOT match the scoped alias rule.
        var windowsEvent = new TumLogEntry
        {
            EventName = "PROCESS.CREATE",
            PayloadSanitized = "user ran kubectl-secret-dump in prod",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "windows",
                [TumLogAttributes.LogSourceCategory] = "process_creation"
            }
        };
        Assert.DoesNotContain(engine.Evaluate(windowsEvent), m => m.RuleId == "ext-k8s-alias-001");

        // Extra GlobalBucketProducts: externally imported `corp_edr` rule is indexed in the Global Bucket and matches any tagged logsource.
        string globalEdrRule = """
            title: External Corp EDR Tamper Probe
            id: ext-corp-edr-001
            status: stable
            description: Detects EDR tamper sentinel across all telemetry via configured global bucket product.
            author: TUM Security Lab
            license: DRL-1.1
            references:
              - https://example.org/sigma/corp-edr
            level: high
            logsource:
              product: corp_edr
            detection:
              selection:
                PayloadSanitized|contains: 'edr-tamper-sentinel'
              condition: selection
            """;
        using var edrStream = new MemoryStream(Encoding.UTF8.GetBytes(globalEdrRule));
        var importReport = loader.ImportExternalRules([("corp_edr.yml", edrStream)]);
        var edrItem = Assert.Single(importReport.Rules, r => r.RuleId == "ext-corp-edr-001");
        Assert.Equal("loaded", edrItem.Status);
        Assert.Equal("global", edrItem.Bucket);
        Assert.DoesNotContain(edrItem.Warnings, w => w.Code == "UnmappedLogsource");
        Assert.Equal(1, importReport.BucketCounts["global"]);
        Assert.Equal(1, engine.GetLogsourceBucketCounts()["global"]);

        var taggedLinuxEvent = new TumLogEntry
        {
            EventName = "SYSLOG.AUTH",
            PayloadSanitized = "edr-tamper-sentinel triggered",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "linux",
                [TumLogAttributes.LogSourceService] = "sshd"
            }
        };
        Assert.Contains(engine.Evaluate(taggedLinuxEvent), m => m.RuleId == "ext-corp-edr-001");
    }

    [Fact]
    public void ExternalLoader_PreservesRuntimeLogsourceAliasUpdatesAcrossReloadAndTenants()
    {
        string storageDir = Path.Combine(_tempRoot, "storage_alias_runtime");
        string builtInDir = Path.Combine(_tempRoot, "builtin_alias_runtime");
        string extDir = Path.Combine(_tempRoot, "ext_alias_runtime");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);

        string aliasRule = """
            title: Runtime Aliased Kube External Rule
            id: ext-runtime-alias-001
            status: stable
            description: Uses custom product alias kube_ext mapped at runtime to kubernetes.
            author: TUM Security Lab
            license: DRL-1.1
            references:
              - https://example.org/sigma/runtime-alias
            level: medium
            logsource:
              product: kube_ext
              category: kubernetes_audit
            detection:
              selection:
                PayloadSanitized|contains: 'runtime-alias-hit'
              condition: selection
            """;
        File.WriteAllText(Path.Combine(extDir, "runtime_alias.yml"), aliasRule);

        var options = new SigmaEngineOptions
        {
            Mode = SigmaEvaluationMode.Indexed,
            HybridLinearThreshold = 0
        };
        var tenantCtx = new MutableTenantContext();
        var engine = new TenantSigmaRuleEngine(
            new SigmaRuleEngine(options),
            () => new SigmaRuleEngine(options),
            tenantCtx);
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);

        loader.LoadAllRules();

        var canonicalEvent = new TumLogEntry
        {
            EventName = "K8S.AUDIT",
            PayloadSanitized = "runtime-alias-hit observed",
            Attributes = new Dictionary<string, string>
            {
                [TumLogAttributes.LogSourceProduct] = "kubernetes",
                [TumLogAttributes.LogSourceCategory] = "kubernetes_audit"
            }
        };

        // Before runtime alias update: canonical `kubernetes` event does not match `product: kube_ext` in Indexed mode.
        tenantCtx.TenantId = TenantIds.Default;
        Assert.DoesNotContain(engine.Evaluate(canonicalEvent), m => m.RuleId == "ext-runtime-alias-001");
        tenantCtx.TenantId = "tenant-b";
        Assert.DoesNotContain(engine.Evaluate(canonicalEvent), m => m.RuleId == "ext-runtime-alias-001");

        // Configure runtime logsource alias `kube_ext -> kubernetes`: both tenants immediately route canonical events to the external rule.
        var routing = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["kube_ext"] = "kubernetes" },
            Array.Empty<string>(),
            engine.GetLogsourceRoutingLimits());
        engine.UpdateLogsourceRouting(routing);

        tenantCtx.TenantId = TenantIds.Default;
        Assert.Contains(engine.Evaluate(canonicalEvent), m => m.RuleId == "ext-runtime-alias-001");
        tenantCtx.TenantId = "tenant-b";
        Assert.Contains(engine.Evaluate(canonicalEvent), m => m.RuleId == "ext-runtime-alias-001");

        // Atomic external reload (`ReplaceRules`) must preserve the runtime alias map across all tenants and update report buckets.
        var reloadReport = loader.ReloadExternalRules();
        var reloadedItem = Assert.Single(reloadReport.Rules, r => r.RuleId == "ext-runtime-alias-001");
        Assert.Equal("loaded", reloadedItem.Status);
        Assert.Equal("product=kubernetes|service=*|category=kubernetes_audit", reloadedItem.Bucket);

        tenantCtx.TenantId = TenantIds.Default;
        Assert.Contains(engine.Evaluate(canonicalEvent), m => m.RuleId == "ext-runtime-alias-001");
        tenantCtx.TenantId = "tenant-b";
        Assert.Contains(engine.Evaluate(canonicalEvent), m => m.RuleId == "ext-runtime-alias-001");

        // Boundary: clearing runtime aliases immediately stops routing `kubernetes` events to `kube_ext`.
        engine.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Empty);
        tenantCtx.TenantId = TenantIds.Default;
        Assert.DoesNotContain(engine.Evaluate(canonicalEvent), m => m.RuleId == "ext-runtime-alias-001");
        tenantCtx.TenantId = "tenant-b";
        Assert.DoesNotContain(engine.Evaluate(canonicalEvent), m => m.RuleId == "ext-runtime-alias-001");
    }

    private static string DetectionYaml(string id, string marker, string? product = "tumlog") => $"""
        title: Detection {id}
        id: {id}
        status: stable
        description: Review regression rule.
        level: medium
        logsource:
          product: {product}
        detection:
          selection:
            PayloadSanitized|contains: '{marker}'
          condition: selection
        """;

    private static string CorrelationYaml(string id, string type, string extra, params string[] rules) => $"""
        title: Correlation {id}
        id: {id}
        status: stable
        description: Review regression correlation.
        level: high
        correlation:
          type: {type}
          rules: [{string.Join(", ", rules)}]
          timespan: 5m
        {extra}
        """;

    private static TumLogEntry Marker(string text) => new() { PayloadSanitized = text, TimestampUtc = DateTimeOffset.UtcNow };

    [Fact]
    public void WarmUpCorrelations_ReplaysIntoThePublishedFreshWindows()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("warm-base", "warm-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("warm-corr", "event_count", "  condition:\n    gte: 2", "warm-base"))
        ]);

        var first = Marker("warm-marker");
        Assert.DoesNotContain(engine.Evaluate(first), m => m.IsCorrelation);

        // Replaying the same pending hit must not count it twice and consume the window.
        Assert.Equal(1, engine.WarmUpCorrelations([first], DateTimeOffset.UtcNow.AddMinutes(1)));

        Assert.Contains(engine.Evaluate(Marker("warm-marker")), m => m.RuleId == "warm-corr");
    }

    [Fact]
    public async Task WarmUpCorrelations_HoldsLiveEvaluationsUntilTheReplayFinishes()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("gate-base", "gate-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("gate-corr", "event_count", "  condition:\n    gte: 2", "gate-base"))
        ]);

        Task<IReadOnlyList<SigmaMatchResult>>? live = null;
        IEnumerable<TumLogEntry> History()
        {
            // A live hit arrives while the replay is running, before the replay reaches the historical hit.
            using var workerStarted = new ManualResetEventSlim();
            live = Task.Run(() =>
            {
                workerStarted.Set();
                return engine.Evaluate(Marker("gate-marker"));
            });
            Assert.True(workerStarted.Wait(TimeSpan.FromSeconds(30)), "live worker did not start");
            Assert.False(live.Wait(TimeSpan.FromMilliseconds(300)), "live evaluation must wait for the replay");
            yield return Marker("gate-marker");
        }

        Assert.Equal(1, engine.WarmUpCorrelations(History(), DateTimeOffset.UtcNow.AddMinutes(1)));

        var liveResult = await live!.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Contains(liveResult, m => m.RuleId == "gate-corr");
    }

    [Fact]
    public void TemporalCorrelation_WithUnresolvedReference_DoesNotSuppressUntilEveryReferenceExists()
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(SigmaRuleParser.ParseYaml(DetectionYaml("temp-one", "temp-one-marker")));
        engine.RegisterRule(SigmaRuleParser.ParseYaml(CorrelationYaml("temp-corr", "temporal", "", "temp-one", "temp-two")));

        Assert.Contains(engine.Evaluate(Marker("temp-one-marker")), m => m.RuleId == "temp-one");

        engine.RegisterRule(SigmaRuleParser.ParseYaml(DetectionYaml("temp-two", "temp-two-marker")));
        Assert.Empty(engine.Evaluate(Marker("temp-one-marker")));
        Assert.Contains(engine.Evaluate(Marker("temp-two-marker")), m => m.RuleId == "temp-corr");
    }

    [Fact]
    public void Reload_TemporalCorrelationWithMissingReference_IsSkippedAndBaseKeepsAlerting()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_missing_ref");
        string extDir = Path.Combine(_tempRoot, "ext_missing_ref");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), DetectionYaml("miss-base", "miss-marker"));
        File.WriteAllText(
            Path.Combine(extDir, "corr.yml"),
            CorrelationYaml("miss-corr", "temporal", "", "miss-base", "miss-absent"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_missing_ref"), builtInDir, extDir);
        loader.LoadAllRules();

        var item = Assert.Single(loader.ReloadExternalRules().Rules);
        Assert.Equal("skipped", item.Status);
        Assert.Contains("miss-absent", item.SkipReason, StringComparison.Ordinal);
        Assert.Contains(engine.Evaluate(Marker("miss-marker")), m => m.RuleId == "miss-base");
    }

    [Fact]
    public void LogsourceClassification_TreatsAliasToTumlogAsGlobal_AndKeepsDelimitedTuplesDistinct()
    {
        var routing = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["baseline"] = "tumlog" },
            Array.Empty<string>(),
            SigmaLogsourceRoutingLimits.FromOptions(new SigmaEngineOptions()));
        Assert.True(SigmaLogsourceBucket.Classify(new SigmaLogSource { Product = "baseline" }, routing).IsGlobal);

        var left = SigmaLogsourceBucket.Classify(new SigmaLogSource { Product = "p|service=q", Service = "r" });
        var right = SigmaLogsourceBucket.Classify(new SigmaLogSource { Product = "p", Service = "q|service=r" });
        Assert.NotEqual(left.BucketKey, right.BucketKey);

        var ordinary = SigmaLogsourceBucket.Classify(
            new SigmaLogSource { Product = "windows", Service = "sysmon", Category = "process_creation" });
        Assert.Equal("product=windows|service=sysmon|category=process_creation", ordinary.BucketKey);
    }

    [Theory]
    [InlineData("near", null)]
    [InlineData("near and selection", null)]
    [InlineData("selection near other", "UnsupportedFeature")]
    [InlineData("near near", "CompilationFailed")]
    public void CompatibilityValidator_AllowsNearAsSelectorName_ButNotAsOperator(string condition, string? skipCode)
    {
        string yaml = $"""
            title: Near Selector
            id: ext-near-001
            logsource:
              product: tumlog
            detection:
              near:
                PayloadSanitized|contains: 'a'
              selection:
                PayloadSanitized|contains: 'b'
              other:
                PayloadSanitized|contains: 'c'
              condition: {condition}
            """;

        // With no selector called 'near' the word is the unsupported operator.
        if (skipCode == "UnsupportedFeature")
        {
            yaml = yaml.Replace("  near:", "  first:", StringComparison.Ordinal);
        }

        Assert.Equal(skipCode, SigmaRuleCompatibilityValidator.ValidateYaml("near.yml", yaml).SkipCode);
    }

    [Theory]
    [InlineData("[.*.*]", true)]
    [InlineData("a[.+.+]b", true)]
    [InlineData("a.*.*b", false)]
    [InlineData("[a].+.*", false)]
    [InlineData(@"\[.*.*\]", false)]
    [InlineData(@"\.*.*", false)]
    public void ValidateRegexSafety_AdjacentWildcards_IgnoresCharacterClasses(string pattern, bool accepted)
        => Assert.Equal(accepted, SigmaRuleCompatibilityValidator.ValidateRegexSafety(pattern).IsAccepted);

    [Fact]
    public void ExternalDirectoryOverflow_ReportsOneItem_AndLoadsTheFirstFilesByPath()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_overflow");
        string extDir = Path.Combine(_tempRoot, "ext_overflow");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        foreach (string name in new[] { "e", "c", "a", "d", "b" })
        {
            File.WriteAllText(Path.Combine(extDir, name + ".yml"), DetectionYaml("over-" + name, "over"));
        }

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(
            engine, Path.Combine(_tempRoot, "storage_overflow"), builtInDir, extDir,
            o => o.ExternalRulesMaxDirectoryFiles = 2);
        loader.LoadAllRules();
        var report = loader.ReloadExternalRules();

        var overflow = Assert.Single(report.Rules, r => r.SkipCode == "DirectoryCapExceeded");
        Assert.Contains("3 file(s)", overflow.SkipReason, StringComparison.Ordinal);
        Assert.Equal(3, report.Rules.Count);
        Assert.Equal(["over-a", "over-b"], engine.GetRules().Select(r => r.Id).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void UnreadableExternalSubdirectory_DoesNotBlockStartup_OrShrinkTheActiveCatalog()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_locked");
        string extDir = Path.Combine(_tempRoot, "ext_locked");
        string lockedDir = Path.Combine(extDir, "locked");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(lockedDir);
        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), DetectionYaml("lock-base", "lock"));
        File.WriteAllText(Path.Combine(extDir, "open.yml"), DetectionYaml("lock-ext", "lock"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_locked"), builtInDir, extDir);
        loader.LoadAllRules();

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
        Assert.Contains(engine.GetRules(), r => r.Id == "lock-ext");

        var freshEngine = new SigmaRuleEngine();
        CreateLoader(freshEngine, Path.Combine(_tempRoot, "storage_locked_2"), builtInDir, extDir).LoadAllRules();
        Assert.Contains(freshEngine.GetRules(), r => r.Id == "lock-base");
    }

    [Fact]
    public void UnreadableExternalSubdirectory_ImportCannotReplaceAnUnseenConfiguredRule()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_locked_prec");
        string extDir = Path.Combine(_tempRoot, "ext_locked_prec");
        string storageDir = Path.Combine(_tempRoot, "storage_locked_prec");
        string lockedDir = Path.Combine(extDir, "locked");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(lockedDir);
        File.WriteAllText(Path.Combine(extDir, "configured.yml"), DetectionYaml("prec-ext", "configured-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();

        using var restore = DenyListing(lockedDir);
        try
        {
            Directory.GetFiles(lockedDir);
            return; // privileged accounts ignore the permission, so there is nothing to observe
        }
        catch (UnauthorizedAccessException)
        {
        }

        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("prec-ext", "uploaded-marker")));
        var report = loader.ImportExternalRules([("prec.yml", upload)]);

        var item = Assert.Single(report.Rules, r => r.SourceFile == "prec.yml");
        Assert.Equal("skipped", item.Status);
        Assert.Equal("IdCollision", item.SkipCode);
        Assert.Contains(engine.Evaluate(Marker("configured-marker")), m => m.RuleId == "prec-ext");
        Assert.DoesNotContain(engine.Evaluate(Marker("uploaded-marker")), m => m.RuleId == "prec-ext");
        Assert.False(File.Exists(Path.Combine(storageDir, "external_rules", "prec-ext.yml")));
    }

    [Fact]
    public void Reload_RoutingChangingOnEveryAttempt_ReportsThePublishedPlacement()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_race_all");
        string extDir = Path.Combine(_tempRoot, "ext_race_all");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "k8s.yml"), DetectionYaml("race-all", "race", "kube_ext"));

        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_race_all"), builtInDir, extDir);
        loader.LoadAllRules();

        var aliased = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["kube_ext"] = "kubernetes" },
            Array.Empty<string>(),
            inner.GetLogsourceRoutingLimits());
        int replaces = 0;
        engine.BeforeEveryReplace = () => inner.UpdateLogsourceRouting(++replaces % 2 == 1 ? aliased : SigmaLogsourceRoutingConfig.Empty);
        var raced = loader.ReloadExternalRules();
        engine.BeforeEveryReplace = null;

        Assert.Equal(1, replaces);   // one swap: the report follows the routing published at that swap
        var settled = loader.ReloadExternalRules();
        string published = Assert.Single(settled.Rules).Bucket;
        Assert.Equal(published, Assert.Single(raced.Rules).Bucket);
        Assert.Equal(1, raced.BucketCounts[published]);
    }

    private static Restore DenyListing(string directory)
    {
        if (OperatingSystem.IsWindows())
        {
            var info = new DirectoryInfo(directory);
            var deny = new FileSystemAccessRule(
                WindowsIdentity.GetCurrent().User!, FileSystemRights.ListDirectory, AccessControlType.Deny);
            var security = info.GetAccessControl();
            security.AddAccessRule(deny);
            info.SetAccessControl(security);
            return new Restore(() =>
            {
                if (OperatingSystem.IsWindows())
                {
                    security.RemoveAccessRule(deny);
                    info.SetAccessControl(security);
                }
            });
        }

        var mode = File.GetUnixFileMode(directory);
        File.SetUnixFileMode(directory, UnixFileMode.None);
        return new Restore(() =>
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(directory, mode);
            }
        });
    }

    private sealed class Restore(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }

    [Fact]
    public void Reload_RoutingUpdatedBeforeTheSwap_ReportsThePublishedPlacement()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_race");
        string extDir = Path.Combine(_tempRoot, "ext_race");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "k8s.yml"), DetectionYaml("race-ext", "race", "kube_ext"));

        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_race"), builtInDir, extDir);
        loader.LoadAllRules();

        engine.BeforeNextReplace = () => inner.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["kube_ext"] = "kubernetes" },
            Array.Empty<string>(),
            inner.GetLogsourceRoutingLimits()));
        var report = loader.ReloadExternalRules();

        const string published = "product=kubernetes|service=*|category=*";
        Assert.Equal(published, Assert.Single(report.Rules).Bucket);
        Assert.Equal(1, report.BucketCounts[published]);
    }

    private sealed class PausingReplaceEngine(ISigmaRuleEngine inner) : ISigmaRuleEngine
    {
        private readonly ManualResetEventSlim _entered = new(false);
        private readonly ManualResetEventSlim _release = new(true);
        private bool _armed;

        public ManualResetEventSlim EnteredReplace => _entered;

        public void ArmPause()
        {
            _armed = true;
            _entered.Reset();
            _release.Reset();
        }

        public void ReleaseReplace() => _release.Set();

        public int ActiveRuleCount => inner.ActiveRuleCount;
        public IReadOnlyList<SigmaRule> GetRules() => inner.GetRules();
        public bool RemoveRule(string ruleId) => inner.RemoveRule(ruleId);
        public bool SetRuleEnabled(string ruleId, bool enabled) => inner.SetRuleEnabled(ruleId, enabled);
        public void RegisterRule(SigmaRule rule) => inner.RegisterRule(rule);
        public void RegisterRules(IEnumerable<SigmaRule> rules) => inner.RegisterRules(rules);
        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry) => inner.Evaluate(entry);
        public void ClearRules() => inner.ClearRules();
        public Action? AfterCapture { get; set; }

        public object? CaptureCatalogState()
        {
            var state = inner.CaptureCatalogState();
            AfterCapture?.Invoke();
            return state;
        }

        public void RestoreCatalogState(object state) => inner.RestoreCatalogState(state);

        public Action? BeforeNextReplace { get; set; }

        public Action? BeforeEveryReplace { get; set; }

        /// <summary>Runs once, right after the next swap has been published (simulates a failure after publication).</summary>
        public Action? AfterNextReplace { get; set; }

        public bool SupportsLogsourceRoutingUpdates => inner.SupportsLogsourceRoutingUpdates;
        public SigmaLogsourceRoutingConfig GetLogsourceRouting() => inner.GetLogsourceRouting();
        public void UpdateLogsourceRouting(SigmaLogsourceRoutingConfig config) => inner.UpdateLogsourceRouting(config);

        public void ReplaceRules(IEnumerable<SigmaRule> rules)
        {
            var hook = BeforeNextReplace;
            BeforeNextReplace = null;
            hook?.Invoke();
            BeforeEveryReplace?.Invoke();

            if (_armed)
            {
                _armed = false;
                _entered.Set();
                // Watchdog for broken coordination only: expiry fails the reload instead of silently resuming it.
                if (!_release.Wait(TimeSpan.FromSeconds(60)))
                {
                    throw new TimeoutException("The test never released the paused ReplaceRules call.");
                }
            }

            inner.ReplaceRules(rules);

            var after = AfterNextReplace;
            AfterNextReplace = null;
            after?.Invoke();
        }
    }

    [Fact]
    public void TemporalSuppression_FollowsWhetherEveryInputIsEnabled()
    {
        var engine = new SigmaRuleEngine();
        var second = SigmaRuleParser.ParseYaml(DetectionYaml("tmp-off-b", "tmp-off-b-marker"));
        second.Enabled = false;
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("tmp-off-a", "tmp-off-a-marker")),
            second,
            SigmaRuleParser.ParseYaml(CorrelationYaml("tmp-off-corr", "temporal", "  generate: false", "tmp-off-a", "tmp-off-b"))
        ]);

        // A disabled input means the correlation can never complete, so it must not swallow the other input's alert.
        Assert.Contains(engine.Evaluate(Marker("tmp-off-a-marker")), m => m.RuleId == "tmp-off-a");
        Assert.Contains(engine.GetRules(), r => r.Id == "tmp-off-corr");

        Assert.True(engine.SetRuleEnabled("tmp-off-b", true));
        Assert.DoesNotContain(engine.Evaluate(Marker("tmp-off-a-marker")), m => m.RuleId == "tmp-off-a");

        Assert.True(engine.SetRuleEnabled("tmp-off-b", false));
        Assert.Contains(engine.Evaluate(Marker("tmp-off-a-marker")), m => m.RuleId == "tmp-off-a");
    }

    [Fact]
    public void Reload_ConfiguredPathThatIsNotAReadableFolder_KeepsTheActiveConfiguredRules()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_notdir");
        string extDir = Path.Combine(_tempRoot, "ext_notdir");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "keep.yml"), DetectionYaml("notdir-ext", "notdir-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_notdir"), builtInDir, extDir);
        loader.LoadAllRules();
        Assert.Contains(engine.GetRules(), r => r.Id == "notdir-ext");

        // Not a confirmed missing folder: the path exists but cannot be enumerated as one.
        Directory.Delete(extDir, recursive: true);
        File.WriteAllText(extDir, "not a folder");

        var report = loader.ReloadExternalRules();

        Assert.Single(report.Rules, r => r.SkipCode == "DirectoryUnreadable");
        Assert.Contains(engine.GetRules(), r => r.Id == "notdir-ext");

        // A confirmed missing folder is still an empty scan.
        File.Delete(extDir);
        loader.ReloadExternalRules();
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "notdir-ext");
    }

    [Fact]
    public void Reload_ConfiguredFolderBehindAnUntraversableParent_KeepsTheActiveConfiguredRules()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_parent");
        string parentDir = Path.Combine(_tempRoot, "parent_locked");
        string extDir = Path.Combine(parentDir, "ext");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "keep.yml"), DetectionYaml("parent-ext", "parent-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_parent"), builtInDir, extDir);
        loader.LoadAllRules();

        using var restore = DenyListing(parentDir);
        if (Directory.Exists(extDir))
        {
            return; // the platform or account can still reach the folder, so there is nothing to observe
        }

        var report = loader.ReloadExternalRules();
        Assert.Single(report.Rules, r => r.SkipCode == "DirectoryUnreadable");
        Assert.Contains(engine.GetRules(), r => r.Id == "parent-ext");
    }

    [Fact]
    public void ConfiguredFileTemporarilyUnreadable_KeepsItsRule_AndStillOutranksAnUpload()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_transient");
        string extDir = Path.Combine(_tempRoot, "ext_transient");
        string storageDir = Path.Combine(_tempRoot, "storage_transient");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        string configured = Path.Combine(extDir, "configured.yml");
        File.WriteAllText(configured, DetectionYaml("transient-ext", "configured-marker"));
        File.WriteAllText(Path.Combine(extDir, "other.yml"), DetectionYaml("transient-other", "other-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();

        using (new FileStream(configured, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var reload = loader.ReloadExternalRules();
            Assert.Single(reload.Rules, r => r.SkipCode == "FileUnreadable");
            Assert.Contains(engine.Evaluate(Marker("configured-marker")), m => m.RuleId == "transient-ext");
            Assert.Contains(engine.Evaluate(Marker("other-marker")), m => m.RuleId == "transient-other");

            using var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("transient-ext", "uploaded-marker")));
            var report = loader.ImportExternalRules([("transient.yml", upload)]);

            var item = Assert.Single(report.Rules, r => r.SourceFile == "transient.yml");
            Assert.Equal("skipped", item.Status);
            Assert.Equal("IdCollision", item.SkipCode);
            Assert.Contains(engine.Evaluate(Marker("configured-marker")), m => m.RuleId == "transient-ext");
            Assert.DoesNotContain(engine.Evaluate(Marker("uploaded-marker")), m => m.RuleId == "transient-ext");
        }

        Assert.False(File.Exists(Path.Combine(storageDir, "external_rules", "transient-ext.yml")));
    }

    [Fact]
    public void CustomRule_KeepsPrecedenceOverAnExternalRuleWithTheSameId_AcrossReload()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_custom_prec");
        string extDir = Path.Combine(_tempRoot, "ext_custom_prec");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "shared.yml"), DetectionYaml("shared-prec", "external-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_custom_prec"), builtInDir, extDir);
        loader.LoadAllRules();
        Assert.Contains(engine.Evaluate(Marker("external-marker")), m => m.RuleId == "shared-prec");

        loader.RegisterFromYaml(DetectionYaml("shared-prec", "custom-marker"));
        Assert.Contains(engine.Evaluate(Marker("custom-marker")), m => m.RuleId == "shared-prec");

        var report = loader.ReloadExternalRules();

        var external = Assert.Single(report.Rules, r => r.RuleId == "shared-prec");
        Assert.Equal("skipped", external.Status);
        Assert.Equal("IdCollision", external.SkipCode);
        Assert.Contains(engine.Evaluate(Marker("custom-marker")), m => m.RuleId == "shared-prec");
        Assert.DoesNotContain(engine.Evaluate(Marker("external-marker")), m => m.RuleId == "shared-prec");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Import_YamlExactlyAtTheByteCap_StaysWithinTheCapOncePersisted(bool trailingNewline)
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_cap_" + trailingNewline);
        Directory.CreateDirectory(builtInDir);
        string yaml = DetectionYaml("cap-exact", "cap-marker").TrimEnd('\r', '\n') + "\n# pad: ";
        const int cap = 1024;
        string tail = trailingNewline ? "\n" : string.Empty;
        yaml += new string('x', cap - Encoding.UTF8.GetByteCount(yaml + tail)) + tail;
        Assert.Equal(cap, Encoding.UTF8.GetByteCount(yaml));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(
            engine, Path.Combine(_tempRoot, "storage_cap_" + trailingNewline), builtInDir, null,
            o => o.ExternalRulesMaxFileBytes = cap);
        loader.LoadAllRules();

        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(yaml));
        var report = loader.ImportExternalRules([("cap.yml", upload)]);

        var item = Assert.Single(report.Rules);
        Assert.NotEqual("skipped", item.Status);
        Assert.Contains(engine.Evaluate(Marker("cap-marker")), m => m.RuleId == "cap-exact");
        Assert.Contains(loader.ReloadExternalRules().Rules, r => r.RuleId == "cap-exact" && r.Status != "skipped");
    }

    [Fact]
    public void Import_ZipWithACorruptCentralDirectory_IsReportedAsInvalidArchive()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_zip_cd");
        Directory.CreateDirectory(builtInDir);
        byte[] bytes = BuildZipStream(("rule.yml", DetectionYaml("zip-cd", "zip-cd-marker"))).ToArray();
        int cd = -1;
        for (int i = bytes.Length - 4; i >= 0; i--)
        {
            if (bytes[i] == 0x50 && bytes[i + 1] == 0x4B && bytes[i + 2] == 0x01 && bytes[i + 3] == 0x02)
            {
                cd = i;
                break;
            }
        }

        Assert.True(cd >= 0);
        bytes[cd + 3] = 0x09; // the end record still points here, but the header is no longer a central directory entry

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_zip_cd"), builtInDir);
        loader.LoadAllRules();

        using var upload = new MemoryStream(bytes);
        var report = loader.ImportExternalRules([("corrupt.zip", upload)]);

        var item = Assert.Single(report.Rules);
        Assert.Equal("InvalidArchive", item.SkipCode);
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "zip-cd");
    }

    [Fact]
    public void Reload_ConfiguredFolderUnderARegularFile_KeepsTheActiveConfiguredRules()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_file_parent");
        string parentDir = Path.Combine(_tempRoot, "file_parent");
        string extDir = Path.Combine(parentDir, "ext");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "keep.yml"), DetectionYaml("file-parent-ext", "file-parent-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_file_parent"), builtInDir, extDir);
        loader.LoadAllRules();
        Assert.Contains(engine.GetRules(), r => r.Id == "file-parent-ext");

        // An ancestor of the configured folder is now a regular file: the folder is unreachable, not missing.
        Directory.Delete(parentDir, recursive: true);
        File.WriteAllText(parentDir, "not a folder");

        var report = loader.ReloadExternalRules();

        Assert.Single(report.Rules, r => r.SkipCode == "DirectoryUnreadable");
        Assert.Contains(engine.GetRules(), r => r.Id == "file-parent-ext");
    }

    [Fact]
    public void ImportedFileTemporarilyUnreadable_IsNotReportedAsKeptActive()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_imported_locked");
        string storageDir = Path.Combine(_tempRoot, "storage_imported_locked");
        Directory.CreateDirectory(builtInDir);

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();
        using (var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("imported-locked", "imported-locked-marker"))))
        {
            loader.ImportExternalRules([("locked.yml", upload)]);
        }

        string persisted = Assert.Single(Directory.GetFiles(Path.Combine(storageDir, "external_rules"), "*.yml"));
        using (new FileStream(persisted, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var reload = loader.ReloadExternalRules();
            var item = Assert.Single(reload.Rules, r => r.SkipCode == "FileUnreadable");
            Assert.DoesNotContain("kept active", item.SkipReason, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(engine.GetRules(), r => r.Id == "imported-locked");
        }

        loader.ReloadExternalRules();
        Assert.Contains(engine.GetRules(), r => r.Id == "imported-locked");
    }

    [Fact]
    public void ConfiguredFileFirstSeenInARebuild_IsKeptWhenUnreadableOnTheNextReload()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_retry_owner");
        string extDir = Path.Combine(_tempRoot, "ext_retry_owner");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);

        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_retry_owner"), builtInDir, extDir);
        loader.LoadAllRules();

        string added = Path.Combine(extDir, "added.yml");
        File.WriteAllText(added, DetectionYaml("retry-owner", "retry-owner-marker"));
        loader.ReloadExternalRules();
        Assert.Contains(engine.Evaluate(Marker("retry-owner-marker")), m => m.RuleId == "retry-owner");

        using (new FileStream(added, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            // Ownership was recorded when the file's rule was published, so a later read failure keeps the rule.
            var report = loader.ReloadExternalRules();

            Assert.Contains(report.Rules, r => r.SkipCode == "FileUnreadable");
            Assert.Contains(engine.Evaluate(Marker("retry-owner-marker")), m => m.RuleId == "retry-owner");
        }
    }

    [Fact]
    public void InvalidCustomCorrelation_DoesNotShadowAValidExternalRuleWithTheSameId()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_bad_custom");
        string extDir = Path.Combine(_tempRoot, "ext_bad_custom");
        string storageDir = Path.Combine(_tempRoot, "storage_bad_custom");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        Directory.CreateDirectory(Path.Combine(storageDir, "custom_rules"));
        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), DetectionYaml("bad-custom-base", "bad-custom-base-marker"));
        File.WriteAllText(
            Path.Combine(storageDir, "custom_rules", "shared.yml"),
            CorrelationYaml("bad-custom-shared", "temporal", "", "bad-custom-base", "bad-custom-absent"));
        File.WriteAllText(Path.Combine(extDir, "shared.yml"), DetectionYaml("bad-custom-shared", "bad-custom-ext-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();

        Assert.Contains(engine.Evaluate(Marker("bad-custom-ext-marker")), m => m.RuleId == "bad-custom-shared");
        var item = Assert.Single(loader.ReloadExternalRules().Rules, r => r.RuleId == "bad-custom-shared");
        Assert.NotEqual("skipped", item.Status);
        Assert.Contains(engine.Evaluate(Marker("bad-custom-ext-marker")), m => m.RuleId == "bad-custom-shared");

        // A valid custom correlation still takes precedence over the external rule.
        File.WriteAllText(Path.Combine(builtInDir, "second.yml"), DetectionYaml("bad-custom-absent", "bad-custom-second-marker"));
        loader.LoadAllRules();
        var shadowed = Assert.Single(loader.ReloadExternalRules().Rules, r => r.RuleId == "bad-custom-shared");
        Assert.Equal("IdCollision", shadowed.SkipCode);
        Assert.DoesNotContain(engine.Evaluate(Marker("bad-custom-ext-marker")), m => m.RuleId == "bad-custom-shared");
    }

    [Fact]
    public void LastGoodExternalRule_SurvivesAnUnreadableFile_WhenItsCustomCorrelationStillCannotLoad()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_lastgood_corr");
        string extDir = Path.Combine(_tempRoot, "ext_lastgood_corr");
        string storageDir = Path.Combine(_tempRoot, "storage_lastgood_corr");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        Directory.CreateDirectory(Path.Combine(storageDir, "custom_rules"));
        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), DetectionYaml("lg-base", "lg-base-marker"));
        File.WriteAllText(
            Path.Combine(storageDir, "custom_rules", "shared.yml"),
            CorrelationYaml("lg-shared", "temporal", "", "lg-base", "lg-absent"));
        string extFile = Path.Combine(extDir, "shared.yml");
        File.WriteAllText(extFile, DetectionYaml("lg-shared", "lg-ext-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();
        Assert.Contains(engine.Evaluate(Marker("lg-ext-marker")), m => m.RuleId == "lg-shared");

        using (new FileStream(extFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var report = loader.ReloadExternalRules();
            Assert.Contains(report.Rules, r => r.SkipCode == "FileUnreadable");
        }

        // The custom correlation still cannot load, so the last-good external rule must keep matching.
        Assert.Contains(engine.Evaluate(Marker("lg-ext-marker")), m => m.RuleId == "lg-shared");
    }

    [Fact]
    public void CustomCorrelation_WinsOnlyWhenItsReferencesCompile()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_compiled_prec");
        string extDir = Path.Combine(_tempRoot, "ext_compiled_prec");
        string storageDir = Path.Combine(_tempRoot, "storage_compiled_prec");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        Directory.CreateDirectory(Path.Combine(storageDir, "custom_rules"));
        File.WriteAllText(Path.Combine(builtInDir, "a.yml"), DetectionYaml("cp-a", "cp-a-marker"));
        // Parses, but its condition names a selector that does not exist, so the engine cannot compile it.
        File.WriteAllText(Path.Combine(builtInDir, "b.yml"), DetectionYaml("cp-b", "cp-b-marker").Replace("condition: selection", "condition: selection and undefined_selector"));
        File.WriteAllText(
            Path.Combine(storageDir, "custom_rules", "shared.yml"),
            CorrelationYaml("cp-shared", "temporal", "", "cp-a", "cp-b"));
        File.WriteAllText(Path.Combine(extDir, "shared.yml"), DetectionYaml("cp-shared", "cp-ext-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();

        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "cp-b");
        var item = Assert.Single(loader.ReloadExternalRules().Rules, r => r.RuleId == "cp-shared");
        Assert.NotEqual("skipped", item.Status);
        Assert.Contains(engine.Evaluate(Marker("cp-ext-marker")), m => m.RuleId == "cp-shared");
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "cp-shared" && r.Correlation != null);
    }

    [Fact]
    public void FailedImportRebuild_RemovesTheRulesItAlreadyPublished()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_import_revert");
        string storageDir = Path.Combine(_tempRoot, "storage_import_revert");
        Directory.CreateDirectory(builtInDir);
        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();

        // The rebuild publishes the upload and then fails.
        engine.AfterNextReplace = () => throw new IOException("simulated failure");

        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("revert-ext", "revert-marker")));
        Assert.Throws<IOException>(() => loader.ImportExternalRules([("revert.yml", upload)]));

        Assert.DoesNotContain(inner.GetRules(), r => r.Id == "revert-ext");
        Assert.DoesNotContain(engine.Evaluate(Marker("revert-marker")), m => m.RuleId == "revert-ext");
        Assert.False(File.Exists(Path.Combine(storageDir, "external_rules", "revert-ext.yml")));
    }

    [Fact]
    public void Reload_RoutingChangingOnEveryAttempt_RefreshesLogsourceWarnings()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_warn_race");
        string extDir = Path.Combine(_tempRoot, "ext_warn_race");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "k8s.yml"), DetectionYaml("warn-race", "warn-race", "kube_ext"));

        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_warn_race"), builtInDir, extDir);
        loader.LoadAllRules();

        var aliased = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["kube_ext"] = "kubernetes" },
            Array.Empty<string>(),
            inner.GetLogsourceRoutingLimits());
        int replaces = 0;
        engine.BeforeEveryReplace = () => inner.UpdateLogsourceRouting(++replaces % 2 == 1 ? aliased : SigmaLogsourceRoutingConfig.Empty);
        var raced = Assert.Single(loader.ReloadExternalRules().Rules);
        engine.BeforeEveryReplace = null;

        var settled = Assert.Single(loader.ReloadExternalRules().Rules);
        Assert.Equal(settled.Warnings.Select(w => w.Code).OrderBy(c => c), raced.Warnings.Select(w => w.Code).OrderBy(c => c));
        Assert.Equal(settled.Status, raced.Status);
    }

    [Fact]
    public void SavedCustomRule_KeepsAnAuthorWithApostropheAndHash()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_author");
        string storageDir = Path.Combine(_tempRoot, "storage_author");
        Directory.CreateDirectory(builtInDir);
        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();

        foreach (var (id, author) in new[] { ("author-plain", "Plain Author"), ("author-quoted", "O'Brien # Team") })
        {
            loader.RegisterFromYaml(DetectionYaml(id, id + "-marker").Replace("level: medium", $"author: \"{author}\"\nlevel: medium"));
        }

        loader.LoadAllRules();
        Assert.Equal("Plain Author", Assert.Single(engine.GetRules(), r => r.Id == "author-plain").Author);
        Assert.Equal("O'Brien # Team", Assert.Single(engine.GetRules(), r => r.Id == "author-quoted").Author);
    }

    [Fact]
    public void ZipImport_StopsReadingAtTheRemainingArchiveBudget()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_zip_budget");
        Directory.CreateDirectory(builtInDir);
        var loader = CreateLoader(new SigmaRuleEngine(), Path.Combine(_tempRoot, "storage_zip_budget"), builtInDir, null, opts =>
        {
            opts.ExternalRulesMaxFileBytes = 100_000;
            opts.ExternalRulesMaxZipUncompressedBytes = 1_500;
        });
        loader.LoadAllRules();

        using var zipStream = new MemoryStream();
        using (var zip = new ZipArchive(zipStream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (string id in new[] { "zb-1", "zb-2", "zb-3" })
            {
                var entry = zip.CreateEntry(id + ".yml");
                using var w = new StreamWriter(entry.Open());
                w.Write(DetectionYaml(id, id + "-marker") + "\n# " + new string('x', 500));
            }
        }

        zipStream.Position = 0;
        var report = loader.ImportExternalRules([("budget.zip", zipStream)]);
        var item = Assert.Single(report.Rules);
        Assert.Equal("ArchiveCapExceeded", item.SkipCode);
        Assert.Contains("decompressed size limit", item.SkipReason);
    }

    private static string ValidInlineLogsourceYaml(string logsource) => $"""
        title: Inline logsource {logsource.GetHashCode():x}
        id: inline-ls-{Math.Abs(logsource.GetHashCode()):x}
        status: stable
        description: Inline logsource regression rule.
        author: Tester
        license: DRL-1.1
        references:
          - https://example.invalid/inline
        level: low
        logsource: {logsource}
        detection:
          selection:
            PayloadSanitized|contains: 'inline-marker'
          condition: selection
        """;

    private sealed class CountingStream(Stream inner) : Stream
    {
        public long BytesServed { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = inner.Read(buffer, offset, count);
            BytesServed += read;
            return read;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public void ReadBoundedText_AcceptsAnExactFit_AndStopsOneByteAfterTheBudget()
    {
        var exact = new CountingStream(new MemoryStream(new byte[100].Select(_ => (byte)'a').ToArray()));
        Assert.Equal(100, SigmaRuleLoaderService.ReadBoundedText(exact, 100, out long read).Length);
        Assert.Equal(100, read);

        var over = new CountingStream(new MemoryStream(new byte[1_000_000].Select(_ => (byte)'a').ToArray()));
        Assert.Throws<InvalidOperationException>(() => SigmaRuleLoaderService.ReadBoundedText(over, 100, out _));
        Assert.True(over.BytesServed <= 101, $"read {over.BytesServed} bytes past a 100 byte budget");

        var bom = new CountingStream(new MemoryStream([0xEF, 0xBB, 0xBF, (byte)'a', (byte)'b']));
        Assert.Equal("ab", SigmaRuleLoaderService.ReadBoundedText(bom, 5, out _));
    }

    [Fact]
    public void CompatibilityValidator_RejectsADetectionWithNoDeclaredCondition_ButKeepsAnExplicitOne()
    {
        string withCondition = DetectionYaml("cond-explicit", "cond-marker");
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, SigmaRuleCompatibilityValidator.ValidateYaml("c.yml", withCondition).Status);

        string missing = withCondition.Replace("  condition: selection", string.Empty);
        var missingRes = SigmaRuleCompatibilityValidator.ValidateYaml("m.yml", missing);
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, missingRes.Status);
        Assert.Equal("UnsupportedFeature", missingRes.SkipCode);

        var emptyRes = SigmaRuleCompatibilityValidator.ValidateYaml("e.yml", withCondition.Replace("condition: selection", "condition:"));
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, emptyRes.Status);
        Assert.Equal("UnsupportedFeature", emptyRes.SkipCode);
    }

    [Fact]
    public void RegexSafety_AcceptsFixedRepetitions_AndStillRejectsNestedVariableRepetition()
    {
        Assert.True(SigmaRuleCompatibilityValidator.ValidateRegexSafety("^(ab{2}){2}$").IsAccepted);
        Assert.True(SigmaRuleCompatibilityValidator.ValidateRegexSafety("^(a{3}){3}$").IsAccepted);
        Assert.False(SigmaRuleCompatibilityValidator.ValidateRegexSafety("^(a+)+$").IsAccepted);
        Assert.False(SigmaRuleCompatibilityValidator.ValidateRegexSafety("^(a{1,2}){1,2}$").IsAccepted);
        Assert.False(SigmaRuleCompatibilityValidator.ValidateRegexSafety("^(a{2,}){2}$").IsAccepted);
        Assert.False(SigmaRuleCompatibilityValidator.ValidateRegexSafety("a{500}").IsAccepted);
    }

    [Fact]
    public void InlineLogsource_TreatsAnApostropheInAPlainValueAsData_ButStillRejectsAnUnterminatedQuote()
    {
        var ok = SigmaRuleCompatibilityValidator.ValidateYaml(
            "apos.yml", ValidInlineLogsourceYaml("{product: windows, definition: vendor's events}"));
        Assert.NotEqual(SigmaRuleCompatibilityStatus.Skipped, ok.Status);
        Assert.Equal("windows", ok.LogSourceProduct);

        foreach (string bad in new[] { "{product: 'windows}", "{product: windows, service: \"sysmon}" })
        {
            var res = SigmaRuleCompatibilityValidator.ValidateYaml("bad.yml", ValidInlineLogsourceYaml(bad));
            Assert.Equal("ParseError", res.SkipCode);
        }
    }

    [Fact]
    public void ReplaceRules_RejectsATemporalCorrelationThatWouldDisplaceItsOwnInput()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("disp-x", "disp-x-marker")),
            SigmaRuleParser.ParseYaml(DetectionYaml("disp-a", "disp-a-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("disp-x", "temporal", "", "disp-x", "disp-a"))
        ]);

        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "disp-x" && r.Correlation != null);
        Assert.Contains(engine.GetRules(), r => r.Id == "disp-x" && r.Correlation == null);
        Assert.Contains(engine.Evaluate(Marker("disp-x-marker")), m => m.RuleId == "disp-x");
    }

    [Fact]
    public void ReplaceRules_RejectsATemporalCorrelationWhoseInputAnotherAcceptedCorrelationDisplaces()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("disp2-a", "disp2-a-marker")),
            SigmaRuleParser.ParseYaml(DetectionYaml("disp2-b", "disp2-b-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("disp2-t", "temporal", "", "disp2-a", "disp2-b")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("disp2-a", "event_count", "  condition:\n    gte: 2", "disp2-b"))
        ]);

        var live = engine.GetRules();
        Assert.DoesNotContain(live, r => r.Id == "disp2-t");
        Assert.Contains(live, r => r.Id == "disp2-a" && r.Correlation != null);
        Assert.Contains(live, r => r.Id == "disp2-b" && r.Correlation == null);
    }

    [Fact]
    public async Task ReplaceRules_WaitsForARunningCorrelationReplayBeforePublishingTheNewCatalog()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("swap-base", "swap-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("swap-corr", "event_count", "  condition:\n    gte: 2", "swap-base"))
        ]);

        Task? swap = null;
        IEnumerable<TumLogEntry> History()
        {
            swap = Task.Run(() => engine.ReplaceRules(
            [
                SigmaRuleParser.ParseYaml(DetectionYaml("swap-base", "swap-marker-new")),
                SigmaRuleParser.ParseYaml(DetectionYaml("swap-extra", "swap-extra-marker")),
                SigmaRuleParser.ParseYaml(CorrelationYaml("swap-corr", "event_count", "  condition:\n    gte: 2", "swap-base"))
            ]));
            // The swap is compiled and then waits for the write side of the replay gate: prove it is queued there (not
            // still starting or compiling) before asserting that the old catalog is still the published one.
            var gate = (ReaderWriterLockSlim)typeof(SigmaRuleEngine)
                .GetField("_replayGate", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
                .GetValue(engine)!;
            Assert.True(SpinWait.SpinUntil(() => gate.WaitingWriteCount > 0, TimeSpan.FromSeconds(30)), "the swap never reached the replay gate");
            Assert.False(swap.IsCompleted, "a catalog swap must wait for the replay");
            Assert.DoesNotContain(engine.GetRules(), r => r.Id == "swap-extra");
            yield return Marker("swap-marker");
        }

        Assert.Equal(1, engine.WarmUpCorrelations(History(), DateTimeOffset.UtcNow.AddMinutes(1)));
        await swap!.WaitAsync(TimeSpan.FromSeconds(10));
        _ = engine.Evaluate(Marker("swap-marker-new"));
        Assert.Contains(engine.Evaluate(Marker("swap-marker-new")), m => m.RuleId == "swap-corr");
    }

    [Fact]
    public void BothSameIdCorrelationsValid_TheCustomOneRunsAndTheExternalOneIsOnlyAFallback()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_both_corr");
        string extDir = Path.Combine(_tempRoot, "ext_both_corr");
        string storageDir = Path.Combine(_tempRoot, "storage_both_corr");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        Directory.CreateDirectory(Path.Combine(storageDir, "custom_rules"));
        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), DetectionYaml("both-base", "both-marker"));
        File.WriteAllText(
            Path.Combine(storageDir, "custom_rules", "shared.yml"),
            CorrelationYaml("both-shared", "event_count", "  condition:\n    gte: 2", "both-base"));
        File.WriteAllText(
            Path.Combine(extDir, "shared.yml"),
            CorrelationYaml("both-shared", "event_count", "  condition:\n    gte: 3", "both-base"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir, extDir);
        loader.LoadAllRules();
        var item = Assert.Single(loader.ReloadExternalRules().Rules, r => r.RuleId == "both-shared");

        Assert.Equal("IdCollision", item.SkipCode);
        Assert.Equal("custom", Assert.Single(engine.GetRules(), r => r.Id == "both-shared").Source);
        Assert.DoesNotContain(engine.Evaluate(Marker("both-marker")), m => m.RuleId == "both-shared");
        Assert.Contains(engine.Evaluate(Marker("both-marker")), m => m.RuleId == "both-shared");
    }

    [Fact]
    public void UploadedCorrelation_WinsOverARejectedCustomCorrelation_AndKeepsItsFile()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_upload_corr");
        string storageDir = Path.Combine(_tempRoot, "storage_upload_corr");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(Path.Combine(storageDir, "custom_rules"));
        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), DetectionYaml("up-base", "up-marker"));
        File.WriteAllText(
            Path.Combine(storageDir, "custom_rules", "shared.yml"),
            CorrelationYaml("up-shared", "temporal", "", "up-base", "up-absent"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();

        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(
            CorrelationYaml("up-shared", "event_count", "  condition:\n    gte: 2", "up-base")));
        var report = loader.ImportExternalRules([("shared.yml", upload)]);

        var item = Assert.Single(report.Rules);
        Assert.NotEqual("skipped", item.Status);
        Assert.True(File.Exists(Path.Combine(storageDir, "external_rules", "up-shared.yml")));
        var live = Assert.Single(engine.GetRules(), r => r.Id == "up-shared");
        Assert.NotNull(live.Correlation);
        Assert.Equal("external", live.Source);
    }

    [Fact]
    public void UnreadableConfiguredFile_OnItsFirstScan_IsNotReportedAsKeptActive()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_first_scan");
        string extDir = Path.Combine(_tempRoot, "ext_first_scan");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        string file = Path.Combine(extDir, "locked.yml");
        File.WriteAllText(file, DetectionYaml("first-scan", "first-scan-marker"));

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_first_scan"), builtInDir, extDir);
        using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            loader.LoadAllRules();
            var item = Assert.Single(loader.ReloadExternalRules().Rules, r => r.SkipCode == "FileUnreadable");
            Assert.DoesNotContain("kept active", item.SkipReason, StringComparison.OrdinalIgnoreCase);
        }

        loader.ReloadExternalRules();
        Assert.Contains(engine.GetRules(), r => r.Id == "first-scan");
        using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var item = Assert.Single(loader.ReloadExternalRules().Rules, r => r.SkipCode == "FileUnreadable");
            Assert.Contains("kept active", item.SkipReason, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(engine.GetRules(), r => r.Id == "first-scan");
        }
    }

    [Fact]
    public void Reload_RoutingChangingOnEveryAttempt_ReportsTheSameLogsourceDimensionsAsASettledReload()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_dims_race");
        string extDir = Path.Combine(_tempRoot, "ext_dims_race");
        Directory.CreateDirectory(builtInDir);
        Directory.CreateDirectory(extDir);
        File.WriteAllText(Path.Combine(extDir, "k8s.yml"), DetectionYaml("dims-race", "dims-race", "kube_ext"));

        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_dims_race"), builtInDir, extDir);
        loader.LoadAllRules();

        var aliased = SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["kube_ext"] = "kubernetes" },
            Array.Empty<string>(),
            inner.GetLogsourceRoutingLimits());
        int replaces = 0;
        engine.BeforeEveryReplace = () => inner.UpdateLogsourceRouting(++replaces % 2 == 1 ? aliased : SigmaLogsourceRoutingConfig.Empty);
        var raced = Assert.Single(loader.ReloadExternalRules().Rules);
        engine.BeforeEveryReplace = null;

        var settled = Assert.Single(loader.ReloadExternalRules().Rules);
        Assert.Equal(settled.Bucket, raced.Bucket);
        Assert.Equal(settled.LogSourceProduct, raced.LogSourceProduct);
        Assert.Equal(settled.LogSourceService, raced.LogSourceService);
        Assert.Equal(settled.LogSourceCategory, raced.LogSourceCategory);
    }

    [Fact]
    public void Import_RoutingUpdatedBeforeTheSwap_ForwardsTheRebuildLogsourceDimensions()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_dims_import");
        Directory.CreateDirectory(builtInDir);
        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_dims_import"), builtInDir);
        loader.LoadAllRules();

        engine.BeforeNextReplace = () => inner.UpdateLogsourceRouting(SigmaLogsourceRoutingConfig.Create(
            new Dictionary<string, string> { ["kube_ext"] = "kubernetes" },
            Array.Empty<string>(),
            inner.GetLogsourceRoutingLimits()));
        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("dims-import", "dims-import", "kube_ext")));
        var item = Assert.Single(loader.ImportExternalRules([("k8s.yml", upload)]).Rules);

        Assert.Equal("product=kubernetes|service=*|category=*", item.Bucket);
        Assert.Equal("kubernetes", item.LogSourceProduct);
    }

    [Fact]
    public void DeleteRule_WhenTheBackingFileCannotBeDeleted_KeepsTheRuleActiveAndReportsAStorageError()
    {
        if (!OperatingSystem.IsWindows() && Environment.UserName == "root")
        {
            return; // root ignores directory permissions, so a refused delete cannot be provoked
        }

        string builtInDir = Path.Combine(_tempRoot, "builtin_del_fail");
        string storageDir = Path.Combine(_tempRoot, "storage_del_fail");
        Directory.CreateDirectory(builtInDir);
        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();
        loader.RegisterFromYaml(DetectionYaml("del-fail", "del-fail-marker"));
        string customDir = Path.Combine(storageDir, "custom_rules");
        string persisted = Assert.Single(Directory.GetFiles(customDir, "*.yml"));

        WithUndeletableFile(persisted, () => Assert.Throws<SigmaRuleStorageException>(() => loader.DeleteRule("del-fail")));

        Assert.Contains(engine.GetRules(), r => r.Id == "del-fail");
        Assert.True(File.Exists(persisted));

        Assert.True(loader.DeleteRule("del-fail"));
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "del-fail");
        Assert.False(File.Exists(persisted));
        Assert.False(loader.DeleteRule("del-fail"));
    }

    private static void WithUndeletableFile(string file, Action act)
    {
        if (OperatingSystem.IsWindows())
        {
            using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                act();
            }

            return;
        }

        string dir = Path.GetDirectoryName(file)!;
        var mode = File.GetUnixFileMode(dir);
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            act();
        }
        finally
        {
            File.SetUnixFileMode(dir, mode);
        }
    }

    [Fact]
    public void DeleteRuleEndpoint_WhenStorageRefusesTheDelete_Returns500AndKeepsTheRule()
    {
        if (!OperatingSystem.IsWindows() && Environment.UserName == "root")
        {
            return;
        }

        string builtInDir = Path.Combine(_tempRoot, "builtin_del_api");
        string storageDir = Path.Combine(_tempRoot, "storage_del_api");
        Directory.CreateDirectory(builtInDir);
        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();
        loader.RegisterFromYaml(DetectionYaml("del-api", "del-api-marker"));
        string persisted = Assert.Single(Directory.GetFiles(Path.Combine(storageDir, "custom_rules"), "*.yml"));
        var controller = new SigmaController(engine, loader);

        WithUndeletableFile(persisted, () =>
        {
            var result = Assert.IsType<ObjectResult>(controller.DeleteRule("del-api"));
            Assert.Equal(500, result.StatusCode);
        });

        Assert.Contains(engine.GetRules(), r => r.Id == "del-api");
        Assert.IsType<OkObjectResult>(controller.DeleteRule("del-api"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReplaceRules_RejectedOverrideNeverCostsItsDependents_WhateverTheSubmissionOrder(bool overrideFirst)
    {
        var detections = new[]
        {
            SigmaRuleParser.ParseYaml(DetectionYaml("ord-x", "ord-x-marker")),
            SigmaRuleParser.ParseYaml(DetectionYaml("ord-a", "ord-a-marker"))
        };
        var dependent = SigmaRuleParser.ParseYaml(CorrelationYaml("ord-t", "temporal", "", "ord-x", "ord-a"));
        var badOverride = SigmaRuleParser.ParseYaml(CorrelationYaml("ord-x", "temporal", "", "ord-a", "ord-missing"));
        var submitted = detections.Concat(overrideFirst ? [badOverride, dependent] : [dependent, badOverride]).ToList();

        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(submitted);

        var live = engine.GetRules();
        Assert.Contains(live, r => r.Id == "ord-t" && r.Correlation != null);
        Assert.Contains(live, r => r.Id == "ord-x" && r.Correlation == null);
    }

    [Fact]
    public void ReplaceRules_CountCorrelationNeedsAResolvableInputToDisplaceADetection()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("cnt-x", "cnt-x-marker")),
            SigmaRuleParser.ParseYaml(DetectionYaml("cnt-y", "cnt-y-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("cnt-x", "event_count", "  condition:\n    gte: 2", "cnt-missing")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("cnt-y", "event_count", "  condition:\n    gte: 2", "cnt-x", "cnt-missing"))
        ]);

        var live = engine.GetRules();
        Assert.Contains(live, r => r.Id == "cnt-x" && r.Correlation == null);
        Assert.Contains(live, r => r.Id == "cnt-y" && r.Correlation != null);
    }

    private static string FlowListYaml(string value, string extraRoot = "") => $"""
        title: Flow list
        id: flow-list-rule
        status: stable
        description: Flow list regression.
        author: Test Author
        level: medium
        {extraRoot}
        logsource:
          product: tumlog
        detection:
          selection:
            PayloadSanitized|contains: {value}
          condition: selection
        """;

    [Fact]
    public void FlowSequence_IsParsedAsSeparateValues_WhileAQuotedBracketTextStaysOneLiteral()
    {
        var list = SigmaRuleParser.ParseYaml(FlowListYaml("[alpha-one, 'beta, two']"));
        Assert.Equal(["alpha-one", "beta, two"], list.Selections["selection"]["PayloadSanitized|contains"]);

        var quoted = SigmaRuleParser.ParseYaml(FlowListYaml("'[alpha-one, beta-two]'"));
        Assert.Equal(["[alpha-one, beta-two]"], quoted.Selections["selection"]["PayloadSanitized|contains"]);

        var engine = new SigmaRuleEngine();
        engine.ReplaceRules([list]);
        Assert.NotEmpty(engine.Evaluate(Marker("xx alpha-one xx")));
        Assert.NotEmpty(engine.Evaluate(Marker("xx beta, two xx")));
        Assert.Empty(engine.Evaluate(Marker("xx gamma xx")));
    }

    [Theory]
    [InlineData("[ready,")]
    [InlineData("[ready")]
    [InlineData("[ready, 'done'")]
    public void FlowSequence_SplitAcrossLines_IsUnsupportedSoTheRuleIsSkippedInsteadOfMatchingTheFirstLine(string firstLine)
    {
        string yaml = FlowListYaml(firstLine + "\n      done]");
        Assert.Empty(SigmaRuleParser.ParseYaml(yaml).Selections["selection"]["PayloadSanitized|contains"]);
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, SigmaRuleCompatibilityValidator.ValidateYaml("split.yml", yaml).Status);

        // Quoted bracket text is still one scalar.
        Assert.Equal(["[x"], SigmaRuleParser.ParseYaml(FlowListYaml("'[x'")).Selections["selection"]["PayloadSanitized|contains"]);
        Assert.Equal(["[x"], SigmaRuleParser.ParseYaml(FlowListYaml("\"[x\"")).Selections["selection"]["PayloadSanitized|contains"]);
    }

    [Fact]
    public void BlankStatus_KeepsTheStableDefault_AndInlineReferencesAreKept()
    {
        var rule = SigmaRuleParser.ParseYaml(FlowListYaml("alpha", "status:\nreferences: [https://example.invalid/one, 'https://example.invalid/two']"));
        Assert.Equal("stable", rule.Status);
        Assert.Equal(["https://example.invalid/one", "https://example.invalid/two"], rule.References);

        var validated = SigmaRuleCompatibilityValidator.ValidateYaml(
            "inline-refs.yml", FlowListYaml("alpha", "references: [https://example.invalid/one]"));
        Assert.DoesNotContain(validated.Warnings, w => w.Message.Contains("'references'"));
    }

    [Fact]
    public void CustomRuleAuthorWithBothQuoteStyles_SurvivesPersistAndReload()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_author");
        string storageDir = Path.Combine(_tempRoot, "storage_author");
        Directory.CreateDirectory(builtInDir);
        const string author = "O'Brien \"Ops\" # Team";
        foreach (string name in new[] { author, "Plain Name", "O'Brien # Team" })
        {
            var engine = new SigmaRuleEngine();
            var loader = CreateLoader(engine, storageDir, builtInDir);
            loader.LoadAllRules();
            string escaped = name.Replace("\\", "\\\\").Replace("\"", "\\\"");
            loader.RegisterFromYaml(FlowListYaml("alpha").Replace("author: Test Author", $"author: \"{escaped}\""));

            var reloadEngine = new SigmaRuleEngine();
            CreateLoader(reloadEngine, storageDir, builtInDir).LoadAllRules();
            Assert.Equal(name, Assert.Single(reloadEngine.GetRules(), r => r.Id == "flow-list-rule").Author);
            Assert.True(loader.DeleteRule("flow-list-rule"));
        }
    }

    [Fact]
    public void FailedImport_WhoseCompensatingRebuildAlsoFails_RestoresThePreImportCatalog()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_imp_restore");
        Directory.CreateDirectory(builtInDir);
        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, Path.Combine(_tempRoot, "storage_imp_restore"), builtInDir);
        loader.LoadAllRules();
        loader.RegisterFromYaml(DetectionYaml("imp-keep", "imp-keep-marker"));

        // The rebuild publishes the upload and then fails; the rollback is a direct restore of the captured state,
        // never a rebuild from disk (which a directory that cannot be listed would also fail).
        engine.AfterNextReplace = () => throw new IOException("directory cannot be listed");

        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("imp-new", "imp-new-marker")));
        Assert.Throws<IOException>(() => loader.ImportExternalRules([("new.yml", upload)]));

        var live = inner.GetRules();
        Assert.DoesNotContain(live, r => r.Id == "imp-new");
        Assert.Contains(live, r => r.Id == "imp-keep");
        Assert.Empty(inner.Evaluate(Marker("imp-new-marker")));
    }

    [Fact]
    public void FailedImport_ThatFailsWhilePersistingBeforePublication_DoesNotOverwriteConcurrentEngineChanges()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_imp_prepub");
        string storageDir = Path.Combine(_tempRoot, "storage_imp_prepub");
        Directory.CreateDirectory(builtInDir);
        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();

        // The first file cannot be written: a directory sits at its destination.
        Directory.CreateDirectory(Path.Combine(storageDir, "external_rules", "flow-list-rule.yml"));
        // A concurrent change (such as a deferred startup recovery) lands after the pre-import capture.
        engine.AfterCapture = () => inner.RegisterRule(SigmaRuleParser.ParseYaml(DetectionYaml("imp-concurrent", "imp-concurrent-marker")));

        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(FlowListYaml("alpha")));
        Assert.ThrowsAny<Exception>(() => loader.ImportExternalRules([("new.yml", upload)]));

        // Nothing was published, so nothing is restored over the concurrent change.
        Assert.Contains(inner.GetRules(), r => r.Id == "imp-concurrent");
        Assert.NotEmpty(inner.Evaluate(Marker("imp-concurrent-marker")));
    }

    [Fact]
    public void DeleteRule_WhenOneOfTwoBackingFilesCannotBeDeleted_KeepsBothFilesAndTheLiveRule()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // a per-file refusal needs a file lock; directory permissions would refuse both files at once
        }

        string builtInDir = Path.Combine(_tempRoot, "builtin_del_two");
        string storageDir = Path.Combine(_tempRoot, "storage_del_two");
        Directory.CreateDirectory(builtInDir);
        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();
        using (var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("del-two", "del-two-marker"))))
        {
            loader.ImportExternalRules([("two.yml", upload)]);
        }

        loader.RegisterFromYaml(DetectionYaml("del-two", "del-two-marker"));
        string custom = Assert.Single(Directory.GetFiles(Path.Combine(storageDir, "custom_rules"), "*.yml"));
        string external = Assert.Single(Directory.GetFiles(Path.Combine(storageDir, "external_rules"), "*.yml"));
        byte[] customBytes = File.ReadAllBytes(custom);

        WithUndeletableFile(external, () => Assert.Throws<SigmaRuleStorageException>(() => loader.DeleteRule("del-two")));

        Assert.Contains(engine.GetRules(), r => r.Id == "del-two" && r.Source == "custom");
        Assert.Equal(customBytes, File.ReadAllBytes(custom));
        Assert.True(File.Exists(external));
        Assert.Empty(Directory.GetFiles(Path.Combine(storageDir, "custom_rules"), "*.deleting"));
    }

    [Fact]
    public void DeleteRule_WhenTheStorageFolderIsInaccessible_IsAStorageErrorNotASuccess()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
        {
            return; // needs POSIX directory permissions and a non-root user
        }

        string builtInDir = Path.Combine(_tempRoot, "builtin_del_noaccess");
        string storageDir = Path.Combine(_tempRoot, "storage_del_noaccess");
        Directory.CreateDirectory(builtInDir);
        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();
        using (var upload = new MemoryStream(Encoding.UTF8.GetBytes(DetectionYaml("del-noaccess", "del-noaccess-marker"))))
        {
            loader.ImportExternalRules([("na.yml", upload)]);
        }

        string dir = Path.Combine(storageDir, "external_rules");
        var mode = File.GetUnixFileMode(dir);
        File.SetUnixFileMode(dir, UnixFileMode.None);
        try
        {
            Assert.Throws<SigmaRuleStorageException>(() => loader.DeleteRule("del-noaccess"));
            Assert.Contains(engine.GetRules(), r => r.Id == "del-noaccess");
        }
        finally
        {
            File.SetUnixFileMode(dir, mode);
        }
    }

    private static string Named(string yaml, string name) => yaml.Replace("status: stable", $"name: {name}\nstatus: stable");

    private const string CountGte2 = "  condition:\n    gte: 2";

    [Fact]
    public void OverrideLeavingACountCorrelationWithoutInputs_DropsThatCorrelation()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("ov-x", "ov-x-marker")),
            SigmaRuleParser.ParseYaml(DetectionYaml("ov-other", "ov-other-marker")),
            // Replaces detection ov-x with a correlation fed by ov-other.
            SigmaRuleParser.ParseYaml(CorrelationYaml("ov-x", "event_count", CountGte2, "ov-other")),
            // Fed only by the detection the override removes: it can never receive a hit.
            SigmaRuleParser.ParseYaml(CorrelationYaml("ov-orphan", "event_count", CountGte2, "ov-x")),
            // Keeps a resolvable alternative.
            SigmaRuleParser.ParseYaml(CorrelationYaml("ov-kept", "event_count", CountGte2, "ov-x", "ov-other"))
        ]);

        var ids = engine.GetRules().Select(r => r.Id).ToList();
        Assert.DoesNotContain("ov-orphan", ids);
        Assert.Contains("ov-kept", ids);
        Assert.Contains(engine.GetRules(), r => r.Id == "ov-x" && r.Correlation != null);
    }

    [Fact]
    public void CountCorrelationWithNoInputsAtAll_StaysPending()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("pend-base", "pend-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("pend-corr", "event_count", CountGte2, "not-there-yet"))
        ]);

        Assert.Contains(engine.GetRules(), r => r.Id == "pend-corr");
    }

    [Fact]
    public void OverrideCannotBeFedByADetectionNamedLikeTheRemovedId()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("nm-x", "nm-x-marker")),
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("nm-a", "nm-a-marker"), "nm-x")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("nm-x", "event_count", CountGte2, "nm-x"))
        ]);

        // The reference meant the detection nm-x; the override would remove it, and the name must not stand in for it.
        Assert.Contains(engine.GetRules(), r => r.Id == "nm-x" && r.Correlation == null);
        Assert.DoesNotContain(engine.GetRules(), r => r.Id == "nm-x" && r.Correlation != null);

        // A distinct surviving input keeps the override.
        var withInput = new SigmaRuleEngine();
        withInput.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("nm2-x", "nm2-x-marker")),
            SigmaRuleParser.ParseYaml(DetectionYaml("nm2-d", "nm2-d-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("nm2-x", "event_count", CountGte2, "nm2-x", "nm2-d"))
        ]);
        Assert.Contains(withInput.GetRules(), r => r.Id == "nm2-x" && r.Correlation != null);
    }

    [Fact]
    public void DisplacedIdStaysReservedAfterAnIncrementalRegistration()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("dr-x", "dr-x-marker")),
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("dr-a", "dr-a-marker"), "dr-x")),
            SigmaRuleParser.ParseYaml(DetectionYaml("dr-b", "dr-b-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("dr-x", "event_count", CountGte2, "dr-b", "dr-x"))
        ]);
        Assert.Contains(engine.GetRules(), r => r.Id == "dr-x" && r.Correlation != null);

        // An unrelated registration rebuilds the alias map; the reserved id must survive it.
        engine.RegisterRule(SigmaRuleParser.ParseYaml(DetectionYaml("dr-unrelated", "dr-unrelated-marker")));

        Assert.DoesNotContain(engine.Evaluate(Marker("dr-a-marker")), m => m.IsCorrelation);
        Assert.DoesNotContain(engine.Evaluate(Marker("dr-a-marker")), m => m.IsCorrelation);
        Assert.DoesNotContain(engine.Evaluate(Marker("dr-b-marker")), m => m.IsCorrelation);
        Assert.Contains(engine.Evaluate(Marker("dr-b-marker")), m => m.IsCorrelation);
    }

    [Fact]
    public void CorrelationThatDisplacesNoDetection_DoesNotHideADetectionNamedLikeItsId()
    {
        SigmaRule[] Catalog() =>
        [
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("nd-a", "nd-a-marker"), "nd-shared")),
            SigmaRuleParser.ParseYaml(DetectionYaml("nd-b", "nd-b-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("nd-t", "temporal", "", "nd-shared", "nd-b"))
        ];
        var unrelatedCount = SigmaRuleParser.ParseYaml(CorrelationYaml("nd-shared", "event_count", CountGte2, "nd-b"));

        // Incremental registration: no detection has the id 'nd-shared', so nothing is displaced or reserved.
        var incremental = new SigmaRuleEngine();
        incremental.ReplaceRules(Catalog());
        incremental.RegisterRule(unrelatedCount);
        Assert.Contains(incremental.GetRules(), r => r.Id == "nd-t" && r.Correlation != null);
        Assert.DoesNotContain(incremental.Evaluate(Marker("nd-a-marker")), m => m.IsCorrelation);
        Assert.Contains(incremental.Evaluate(Marker("nd-b-marker")), m => m.IsCorrelation && m.RuleId == "nd-t");

        // Bulk rebuild gives the same outcome.
        var bulk = new SigmaRuleEngine();
        bulk.ReplaceRules(Catalog().Append(unrelatedCount));
        Assert.Contains(bulk.GetRules(), r => r.Id == "nd-t" && r.Correlation != null);
        Assert.DoesNotContain(bulk.Evaluate(Marker("nd-a-marker")), m => m.IsCorrelation);
        Assert.Contains(bulk.Evaluate(Marker("nd-b-marker")), m => m.IsCorrelation && m.RuleId == "nd-t");
    }

    [Fact]
    public void SharedNameBecomesUsableOnceOneHolderIsRemoved_WhenItIsNotAReservedId()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("sn-a", "sn-a-marker"), "sn-shared")),
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("sn-b", "sn-b-marker"), "sn-shared")),
            SigmaRuleParser.ParseYaml(DetectionYaml("sn-target", "sn-t-marker")),
            // Displaces sn-b, which leaves sn-a as the only holder of the name.
            SigmaRuleParser.ParseYaml(CorrelationYaml("sn-b", "event_count", CountGte2, "sn-target")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("sn-by-name", "event_count", CountGte2, "sn-shared"))
        ]);

        Assert.Contains(engine.GetRules(), r => r.Id == "sn-by-name");

        // The surviving holder must actually feed the correlation: the first hit is pending, the second fires.
        Assert.DoesNotContain(engine.Evaluate(Marker("sn-a-marker")), m => m.RuleId == "sn-by-name");
        Assert.Contains(engine.Evaluate(Marker("sn-a-marker")), m => m.RuleId == "sn-by-name");
    }

    [Fact]
    public void RestoreCatalogState_PutsBackRulesAndInProgressCorrelationWindows()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("rs-base", "rs-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("rs-corr", "event_count", CountGte2, "rs-base"))
        ]);
        Assert.DoesNotContain(engine.Evaluate(Marker("rs-marker")), m => m.IsCorrelation);

        object? state = engine.CaptureCatalogState();
        Assert.NotNull(state);

        // A changed base predicate publishes fresh windows.
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("rs-base", "rs-changed")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("rs-corr", "event_count", CountGte2, "rs-base"))
        ]);
        Assert.Empty(engine.Evaluate(Marker("rs-marker")));

        engine.RestoreCatalogState(state!);

        Assert.Contains(engine.Evaluate(Marker("rs-marker")), m => m.RuleId == "rs-corr");
        Assert.Throws<ArgumentException>(() => engine.RestoreCatalogState(new object()));
    }

    [Fact]
    public void FailedImport_KeepsThePendingCorrelationHitOfARuleItsPublicationReset()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_import_windows");
        string storageDir = Path.Combine(_tempRoot, "storage_import_windows");
        Directory.CreateDirectory(builtInDir);
        File.WriteAllText(Path.Combine(builtInDir, "base.yml"), Named(DetectionYaml("iw-base", "iw-marker"), "iw-name"));
        File.WriteAllText(Path.Combine(builtInDir, "corr.yml"), CorrelationYaml("iw-corr", "event_count", CountGte2, "iw-name"));
        var inner = new SigmaRuleEngine();
        var engine = new PausingReplaceEngine(inner);
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();
        Assert.Contains(inner.GetRules(), r => r.Id == "iw-corr");
        Assert.DoesNotContain(engine.Evaluate(Marker("iw-marker")), m => m.IsCorrelation);

        // The upload makes the correlation's name ambiguous (so its resolved input changes and its window is reset),
        // and the rebuild then fails after publishing.
        engine.AfterNextReplace = () => throw new IOException("simulated failure");

        using var upload = new MemoryStream(Encoding.UTF8.GetBytes(Named(DetectionYaml("iw-ext", "iw-ext-marker"), "iw-name")));
        Assert.Throws<IOException>(() => loader.ImportExternalRules([("iw.yml", upload)]));

        Assert.DoesNotContain(inner.GetRules(), r => r.Id == "iw-ext");
        Assert.Contains(engine.Evaluate(Marker("iw-marker")), m => m.RuleId == "iw-corr");
    }

    [Fact]
    public void TenantEngineCreatedAfterCapture_KeepsItsPendingHitWhenTheCatalogIsRestored()
    {
        var tenantCtx = new MutableTenantContext();
        var engine = new TenantSigmaRuleEngine(new SigmaRuleEngine(), () => new SigmaRuleEngine(), tenantCtx);
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("tc-base", "tc-marker"), "tc-name")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("tc-corr", "event_count", CountGte2, "tc-name"))
        ]);
        object? captured = engine.CaptureCatalogState();

        // The first event of a new tenant arrives after the capture and before the import publishes.
        tenantCtx.TenantId = "tenant-late";
        Assert.DoesNotContain(engine.Evaluate(Marker("tc-marker")), m => m.IsCorrelation);

        // The publication makes the reference ambiguous, which resets that tenant's window; the import then fails.
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("tc-base", "tc-marker"), "tc-name")),
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("tc-ext", "tc-ext-marker"), "tc-name")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("tc-corr", "event_count", CountGte2, "tc-name"))
        ]);
        engine.RestoreCatalogState(captured!);

        Assert.Contains(engine.Evaluate(Marker("tc-marker")), m => m.RuleId == "tc-corr");

        // Another tenant never inherits that window.
        tenantCtx.TenantId = "tenant-other";
        Assert.DoesNotContain(engine.Evaluate(Marker("tc-marker")), m => m.IsCorrelation);
    }

    [Fact]
    public void SavedCustomRule_KeepsEmptyAndSpacePaddedComparisonValues()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_lossless");
        string storageDir = Path.Combine(_tempRoot, "storage_lossless");
        Directory.CreateDirectory(builtInDir);
        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();

        loader.RegisterFromYaml(FlowListYaml("[' padded ', 'it''s']"));
        loader.LoadAllRules();
        Assert.Equal([" padded ", "it's"], Assert.Single(engine.GetRules(), r => r.Id == "flow-list-rule").Selections["selection"]["PayloadSanitized|contains"]);

        loader.RegisterFromYaml(FlowListYaml("['']"));
        loader.LoadAllRules();
        Assert.Equal([""], Assert.Single(engine.GetRules(), r => r.Id == "flow-list-rule").Selections["selection"]["PayloadSanitized|contains"]);

        loader.RegisterFromYaml(FlowListYaml("plain"));
        loader.LoadAllRules();
        Assert.Equal(["plain"], Assert.Single(engine.GetRules(), r => r.Id == "flow-list-rule").Selections["selection"]["PayloadSanitized|contains"]);
    }

    [Fact]
    public void SavedCustomRule_KeepsLiteralBoundaryQuotesInComparisonValues()
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_boundary_quotes");
        string storageDir = Path.Combine(_tempRoot, "storage_boundary_quotes");
        Directory.CreateDirectory(builtInDir);
        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();

        foreach (string literal in new[] { "\"ready\"", "'ready'", "\"half", "tail'" })
        {
            // A double-quoted flow item states the literal value exactly (backslash and double quote escaped).
            string flow = "[\"" + literal.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"]";
            Assert.Equal([literal], FlowValues(flow));
            loader.RegisterFromYaml(FlowListYaml(flow));
            loader.LoadAllRules();
            Assert.Equal([literal], Assert.Single(engine.GetRules(), r => r.Id == "flow-list-rule").Selections["selection"]["PayloadSanitized|contains"]);
        }
    }

    private static List<string> FlowValues(string value)
        => SigmaRuleParser.ParseYaml(FlowListYaml(value)).Selections["selection"]["PayloadSanitized|contains"];

    [Fact]
    public void FlowSequence_ScannerIsLinear_AndKeepsApostrophesInsidePlainItems()
    {
        // 200k apostrophes inside one plain item: a linear scan needs milliseconds, a scan that copies the item prefix
        // at every quote needs tens of seconds. The bound is far above the former and far below the latter.
        string big = new string('a', 200_000);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var values = FlowValues($"[{string.Concat(Enumerable.Repeat("it's ", 200_000))}, {big}]");
        watch.Stop();

        Assert.Equal(2, values.Count);
        Assert.StartsWith("it's it's", values[0], StringComparison.Ordinal);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(3), $"flow scan took {watch.Elapsed}");
    }

    [Theory]
    [InlineData("[[alpha, beta], gamma]")]
    [InlineData("[alpha, {k: v}]")]
    [InlineData("[alpha, be]ta]")]
    [InlineData("['alpha'x, beta]")]
    [InlineData("['alpha, beta]")]
    [InlineData("[\"a\\nb\"]")]
    public void FlowSequence_UnrepresentableContent_YieldsNoValuesSoTheRuleIsSkipped(string flow)
    {
        Assert.Empty(FlowValues(flow));

        var result = SigmaRuleCompatibilityValidator.ValidateYaml("nested.yml", FlowListYaml(flow));
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, result.Status);
    }

    [Fact]
    public void FlowSequence_MissingItemAfterARepeatedField_RejectsTheRuleInsteadOfKeepingTheEarlierValue()
    {
        string Repeated(string second) => FlowListYaml("alpha").Replace(
            "  condition: selection",
            "    PayloadSanitized|contains: " + second + "\n  condition: selection");

        var malformed = SigmaRuleCompatibilityValidator.ValidateYaml("missing.yml", Repeated("[beta, , gamma]"));
        Assert.Equal(SigmaRuleCompatibilityStatus.Skipped, malformed.Status);

        // A genuinely empty or trailing-comma list keeps the earlier value.
        Assert.Equal(["alpha"], SigmaRuleParser.ParseYaml(Repeated("[]")).Selections["selection"]["PayloadSanitized|contains"]);
        Assert.Equal(["alpha", "beta"], SigmaRuleParser.ParseYaml(Repeated("[beta,]")).Selections["selection"]["PayloadSanitized|contains"]);
    }

    [Fact]
    public void FlowSequence_QuotedBracketsEscapesAndEmptyStrings_AreDecodedFaithfully()
    {
        Assert.Equal(["[a]", "b, c"], FlowValues("['[a]', \"b, c\"]"));
        Assert.Equal(["say \"hello\" today", "back\\slash", "it's"], FlowValues("[\"say \\\"hello\\\" today\", \"back\\\\slash\", 'it''s']"));
        Assert.Equal([""], FlowValues("['']"));
        Assert.Equal(["", "x"], FlowValues("[\"\", x]"));
        Assert.Empty(FlowValues("[]"));
        Assert.Equal(["a", "b"], FlowValues("[a, b,]"));
        Assert.Empty(FlowValues("[a, , b]"));
        Assert.Empty(FlowValues("[, a]"));
        Assert.Empty(FlowValues("[a, , b,]"));

        var engine = new SigmaRuleEngine();
        engine.ReplaceRules([SigmaRuleParser.ParseYaml(FlowListYaml("[\"say \\\"hello\\\" today\"]"))]);
        Assert.NotEmpty(engine.Evaluate(Marker("x say \"hello\" today x")));
        Assert.Empty(engine.Evaluate(Marker("x say \\\"hello\\\" today x")));
    }

    [Fact]
    public void InlineReferences_BlankEntriesDoNotCountAsAttribution()
    {
        var rule = SigmaRuleParser.ParseYaml(FlowListYaml("alpha", "references: [' ', '']"));
        Assert.Empty(rule.References);

        var validated = SigmaRuleCompatibilityValidator.ValidateYaml(
            "blank-refs.yml", FlowListYaml("alpha", "references: [' ']"));
        Assert.Contains(validated.Warnings, w => w.Message.Contains("'references'"));
    }

    [Fact]
    public void ReplaceRules_TemporalCorrelationIsJudgedAgainstTheSurvivingCatalog_NotTheFullOne()
    {
        // 'shared' names two detections, so it is ambiguous in the full catalog; the count correlation displaces one
        // of them, leaving the name unique for the temporal correlation.
        string Named(string yaml, string name) => yaml.Replace("status: stable", $"name: {name}\nstatus: stable");
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("shr-a", "shr-a-marker"), "shared")),
            SigmaRuleParser.ParseYaml(Named(DetectionYaml("shr-x", "shr-x-marker"), "shared")),
            SigmaRuleParser.ParseYaml(DetectionYaml("shr-b", "shr-b-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("shr-x", "event_count", "  condition:\n    gte: 2", "shr-b")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("shr-t", "temporal", "", "shared", "shr-b"))
        ]);

        var live = engine.GetRules();
        Assert.Contains(live, r => r.Id == "shr-t" && r.Correlation != null);
        Assert.Contains(live, r => r.Id == "shr-x" && r.Correlation != null);
    }

    [Fact]
    public void ReplaceRules_CountCorrelationWhoseOnlyInputIsTheDisplacedDetection_DoesNotDisplaceIt()
    {
        var engine = new SigmaRuleEngine();
        engine.ReplaceRules(
        [
            SigmaRuleParser.ParseYaml(DetectionYaml("self-x", "self-x-marker")),
            SigmaRuleParser.ParseYaml(CorrelationYaml("self-x", "event_count", "  condition:\n    gte: 2", "self-x"))
        ]);

        Assert.Contains(engine.GetRules(), r => r.Id == "self-x" && r.Correlation == null);
        Assert.NotEmpty(engine.Evaluate(Marker("self-x-marker")));
    }

    [Theory]
    [InlineData("'\"Rule-A\"'")]
    [InlineData("'\"Rule-A'")]
    [InlineData("'Rule-A\"'")]
    [InlineData("'Rule-A\\'")]
    public void RuleIdWithLiteralBoundaryQuotes_KeepsItsIdentityAndDisabledStateAcrossReload(string yamlId)
    {
        string builtInDir = Path.Combine(_tempRoot, "builtin_idq_" + Guid.NewGuid().ToString("N"));
        string storageDir = Path.Combine(_tempRoot, "storage_idq_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(builtInDir);
        string expectedId = yamlId.Trim('\'');

        var engine = new SigmaRuleEngine();
        var loader = CreateLoader(engine, storageDir, builtInDir);
        loader.LoadAllRules();
        loader.RegisterFromYaml(DetectionYaml("placeholder", "idq-marker").Replace("id: placeholder", $"id: {yamlId}"));
        Assert.Contains(engine.GetRules(), r => r.Id == expectedId);
        Assert.True(loader.SetRuleEnabled(expectedId, false));

        var reloadEngine = new SigmaRuleEngine();
        CreateLoader(reloadEngine, storageDir, builtInDir).LoadAllRules();
        var reloaded = Assert.Single(reloadEngine.GetRules(), r => r.Id == expectedId);
        Assert.False(reloaded.Enabled);
    }

    [Fact]
    public void BuiltInDecoderPacks_AllEmittedLogsourceValuesAreRegisteredInContract()
    {
        string repoRoot = FindRepoRoot();
        string decoderPacksDir = Path.Combine(repoRoot, "decoder-packs");
        string[] yamlFiles = Directory.GetFiles(decoderPacksDir, "*.yml", SearchOption.AllDirectories);
        Assert.NotEmpty(yamlFiles);

        var store = new Tum.Log.Infrastructure.Decoders.Packs.DecoderPackStore(
            Tum.Siem.Domain.Configuration.DecoderPacksOptions.DefaultDirectory,
            repoRoot);
        var snapshot = store.Reload();

        Assert.Equal(yamlFiles.Length, store.BuiltInPacks.Count);
        Assert.Empty(snapshot.Errors);

        foreach (var pack in store.BuiltInPacks)
        {
            Assert.False(string.IsNullOrWhiteSpace(pack.LogSource.Product), $"Pack '{pack.Id}' is missing logsource.product.");
            Assert.False(string.IsNullOrWhiteSpace(pack.LogSource.Service), $"Pack '{pack.Id}' is missing logsource.service.");
            Assert.Contains(pack.LogSource.Product, SigmaDecoderLogsourceContract.KnownProducts);
            Assert.Contains(pack.LogSource.Service, SigmaDecoderLogsourceContract.KnownServices);
            Assert.True(SigmaDecoderLogsourceContract.IsKnownProduct(pack.LogSource.Product));
            Assert.True(SigmaDecoderLogsourceContract.IsKnownService(pack.LogSource.Service));

            if (!string.IsNullOrWhiteSpace(pack.LogSource.Category))
            {
                Assert.Contains(pack.LogSource.Category, SigmaDecoderLogsourceContract.KnownCategories);
                Assert.True(SigmaDecoderLogsourceContract.IsKnownCategory(pack.LogSource.Category));
            }
        }

        Assert.False(SigmaDecoderLogsourceContract.IsKnownProduct("unknown-vendor-xyz"));
        Assert.False(SigmaDecoderLogsourceContract.IsKnownService("unknown-service-xyz"));
        Assert.False(SigmaDecoderLogsourceContract.IsKnownCategory("unknown-category-xyz"));
    }

    private sealed class MinimalRuleEngine : ISigmaRuleEngine
    {
        private readonly List<SigmaRule> _rules = new();
        public int ActiveRuleCount => _rules.Count;
        public IReadOnlyList<SigmaRule> GetRules() => _rules.ToList();
        public bool RemoveRule(string ruleId) => _rules.RemoveAll(r => r.Id == ruleId) > 0;
        public bool SetRuleEnabled(string ruleId, bool enabled) => false;
        public void RegisterRule(SigmaRule rule) => _rules.Add(rule);
        public void RegisterRules(IEnumerable<SigmaRule> rules) => _rules.AddRange(rules);
        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry) => Array.Empty<SigmaMatchResult>();
        public void ClearRules() => _rules.Clear();
    }

    private sealed class MutableTenantContext : ITenantContext
    {
        public string TenantId { get; set; } = TenantIds.Default;
    }
}
