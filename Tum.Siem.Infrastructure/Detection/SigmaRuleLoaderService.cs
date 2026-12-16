// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Production service for discovering, compiling, persisting, toggling, and registering SigmaHQ rules.
/// </summary>
public sealed class SigmaRuleLoaderService : ISigmaRuleLoaderService
{
    private const string CustomRulesFolderName = "custom_rules";
    private const string ExternalRulesFolderName = "external_rules";
    private const string RuleStatesFileName = "rule_states.json";
    private const int MaxFilesPerUpload = 50;
    private const long MaxSingleRuleFileBytes = 512 * 1024; // 512 KB per text rule file
    private const int MaxZipEntries = 200;
    private const long MaxZipTotalUncompressedBytes = 5 * 1024 * 1024; // 5 MB total decompressed

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly SiemServerOptions _options;
    private readonly ILogger<SigmaRuleLoaderService> _logger;
    private readonly object _fileLock = new();
    private readonly object _reloadLock = new();
    private volatile SigmaExternalLoadReport? _lastExternalLoadReport;

    // IDs the last complete scan loaded from the configured external directory (guarded by _reloadLock). An
    // incomplete scan reserves them so an imported rule cannot replace a configured rule it never saw.
    private HashSet<string> _configuredExternalRuleIds = new(StringComparer.OrdinalIgnoreCase);

    // File paths compare the way the filesystem does: A.yml and a.yml are two files on a case-sensitive filesystem, so
    // their rule ownership must not share a key. Rule IDs always compare case-insensitively.
    private static readonly StringComparer FilePathComparer =
        OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    // Rule IDs each configured file contributed to the last published catalog, so a transient read failure keeps them.
    private Dictionary<string, string[]> _configuredExternalRuleIdsByFile = new(FilePathComparer);

    public SigmaRuleLoaderService(
        ISigmaRuleEngine sigmaEngine,
        IOptions<SiemServerOptions> options,
        ILogger<SigmaRuleLoaderService> logger)
    {
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _options = options?.Value ?? new SiemServerOptions();
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public int LoadAllRules()
    {
        lock (_reloadLock)
        {
            var (_, totalLoaded, _) = RebuildAllRulesUnderLock(trigger: "startup");
            return totalLoaded;
        }
    }

    public SigmaExternalLoadReport ReloadExternalRules()
    {
        lock (_reloadLock)
        {
            var (report, _, _) = RebuildAllRulesUnderLock(trigger: "reload");
            return report;
        }
    }

    public SigmaExternalLoadReport RecordRejectedImport(string skipCode, string skipReason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(skipCode);
        var items = new List<SigmaExternalRuleReportItemDto> { CreateSkippedReportItem("(request)", skipCode, skipReason) };
        lock (_reloadLock)
        {
            return FinalizeImportReport(items);
        }
    }

    public SigmaExternalLoadReport GetLastExternalLoadReport()
    {
        var existing = _lastExternalLoadReport;
        if (existing != null)
        {
            return existing;
        }

        var currentRules = _sigmaEngine.GetRules();
        return new SigmaExternalLoadReport
        {
            HasRun = false,
            Trigger = "none",
            ExternalDirectory = ResolveExternalRulesDirectory(),
            ActiveRuleCount = _sigmaEngine.ActiveRuleCount,
            TotalRuleCount = currentRules.Count,
            BucketCounts = ComputeBucketCounts(currentRules, _sigmaEngine.GetLogsourceRouting()),
            KnownLogsource = BuildKnownLogsourceDto(),
            Rules = Array.Empty<SigmaExternalRuleReportItemDto>()
        };
    }

    public SigmaLogsourceHealthResponse GetLogsourceHealth()
    {
        var unmapped = SigmaUnmappedLogsourceAnalyzer.Analyze(
            _sigmaEngine.GetRules(),
            _sigmaEngine.GetLogsourceRouting(),
            _sigmaEngine.GetLogsourceRoutingLimits());
        int quarantined = _lastExternalLoadReport?.SkippedCount ?? 0;
        return new SigmaLogsourceHealthResponse
        {
            Unmapped = unmapped,
            QuarantinedRuleCount = quarantined,
            HasIssues = unmapped.TotalValues > 0 || quarantined > 0
        };
    }

    public SigmaExternalLoadReport ImportExternalRules(IReadOnlyList<(string FileName, Stream Content)> files)
    {
        long maxFileBytes = GetEffectiveExternalMaxFileBytes();
        int maxFilesPerImport = GetEffectiveExternalMaxFilesPerImport();
        int maxZipEntries = GetEffectiveExternalMaxZipEntries();
        long maxZipBytes = GetEffectiveExternalMaxZipUncompressedBytes();

        var reportItems = new List<SigmaExternalRuleReportItemDto>();
        var acceptedRules = new List<(SigmaRule Rule, string RawYaml, int ReportIndex)>();
        SigmaExternalLoadReport? rebuildReport = null;

        if (files == null || files.Count == 0)
        {
            reportItems.Add(CreateSkippedReportItem("(request)", "EmptyRequest", "No external Sigma rule files were provided."));
            return FinalizeImportReport(reportItems);
        }

        if (files.Count > maxFilesPerImport)
        {
            reportItems.Add(CreateSkippedReportItem("(request)", "ImportCapExceeded", $"Maximum {maxFilesPerImport} files allowed per external import request."));
            return FinalizeImportReport(reportItems);
        }

        lock (_reloadLock)
        {
            var builtInIds = CollectBuiltInRuleIds();
            var batchExternalIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var routing = _sigmaEngine.GetLogsourceRouting();

            foreach (var (rawFileName, stream) in files)
            {
                if (string.IsNullOrWhiteSpace(rawFileName))
                {
                    reportItems.Add(CreateSkippedReportItem("(unnamed)", "InvalidFileName", "Uploaded file name is empty."));
                    continue;
                }

                if (ContainsPathTraversal(rawFileName))
                {
                    reportItems.Add(CreateSkippedReportItem(
                        SigmaLogText.Sanitize(rawFileName),
                        "PathTraversal",
                        "Uploaded file name contains prohibited path traversal characters."));
                    continue;
                }

                string safeName = Path.GetFileName(rawFileName.Trim());
                if (string.IsNullOrWhiteSpace(safeName))
                {
                    reportItems.Add(CreateSkippedReportItem("(unnamed)", "InvalidFileName", "Uploaded file name is empty."));
                    continue;
                }

                string ext = Path.GetExtension(safeName).ToLowerInvariant();
                if (ext is ".yml" or ".yaml")
                {
                    string content;
                    try
                    {
                        content = ReadBoundedText(stream, maxFileBytes);
                    }
                    catch (Exception ex)
                    {
                        reportItems.Add(CreateSkippedReportItem(safeName, "FileSizeExceeded", ex.Message));
                        continue;
                    }

                    ValidateAndCollectYamlDocuments(safeName, content, builtInIds, batchExternalIds, routing, acceptedRules, reportItems);
                }
                else if (ext == ".zip")
                {
                    ExtractAndValidateExternalZip(
                        safeName,
                        stream,
                        maxFileBytes,
                        maxZipEntries,
                        maxZipBytes,
                        builtInIds,
                        batchExternalIds,
                        routing,
                        acceptedRules,
                        reportItems);
                }
                else
                {
                    reportItems.Add(CreateSkippedReportItem(
                        safeName,
                        "UnsupportedExtension",
                        $"Unsupported external rule file extension '{ext}'. Allowed formats: .yml, .yaml, .zip."));
                }
            }

            if (acceptedRules.Count > 0)
            {
                var writtenBackups = new List<(string TargetPath, bool ExistedBefore, byte[]? PreviousBytes, int ReportIndex, string RuleId)>(acceptedRules.Count);
                Dictionary<(string FullPath, string RuleId), SigmaExternalRuleReportItemDto> rebuildOutcomes;

                // INVARIANT (import rollback): a failed import must leave the live catalog exactly as it was before the
                // import, and must not need any directory scan to do so. The pre-import catalog and rule ownership
                // are captured here and re-published directly if the compensating rebuild cannot run.
                var priorCatalog = _sigmaEngine.GetRules().ToList();
                var priorState = _sigmaEngine.CaptureCatalogState();
                var priorConfiguredIds = _configuredExternalRuleIds;
                var priorConfiguredIdsByFile = _configuredExternalRuleIdsByFile;
                var progress = new RebuildProgress();

                try
                {
                    foreach (var (rule, rawYaml, reportIndex) in acceptedRules)
                    {
                        var (targetPath, existedBefore, previousBytes) = PersistExternalRuleWithBackup(rule.Id, rawYaml);
                        writtenBackups.Add((targetPath, existedBefore, previousBytes, reportIndex, rule.Id));
                    }

                    // Atomically rebuild the engine (built-in + custom + configured external dir + persisted imported external rules).
                    (rebuildReport, _, rebuildOutcomes) = RebuildAllRulesUnderLock(trigger: "import", overrideLastReport: false, progress);
                }
                catch
                {
                    // Put the engine back from what was captured before the import, in-progress correlation windows
                    // included. Never rebuild from disk here: that would publish files edited since the last load.
                    // A failure before the rebuild reached its swap (persisting files, or reading and validating them)
                    // never touched the engine, so restoring it would only overwrite concurrent changes such as a
                    // deferred startup recovery: roll back files only.
                    bool mayHavePublished = progress.PublishAttempted;
                    bool restored = !mayHavePublished;
                    if (mayHavePublished && priorState != null)
                    {
                        try
                        {
                            _sigmaEngine.RestoreCatalogState(priorState);
                            restored = true;
                        }
                        catch (Exception restoreEx)
                        {
                            _logger.LogError(restoreEx, "Failed to restore the pre-import Sigma engine state after a failed external import; falling back to the saved catalog.");
                        }
                    }

                    RollbackExternalRuleWrites(writtenBackups);
                    if (!restored)
                    {
                        _sigmaEngine.ReplaceRules(priorCatalog);
                    }

                    _configuredExternalRuleIds = priorConfiguredIds;
                    _configuredExternalRuleIdsByFile = priorConfiguredIdsByFile;

                    throw;
                }
                finally
                {
                    // The capture only serves this import's rollback; let the engine drop it on success and on failure.
                    if (priorState != null)
                    {
                        _sigmaEngine.ReleaseCatalogState(priorState);
                    }
                }

                // Reconcile each uploaded item against its actual rebuild outcome (by exact persisted file path + rule ID,
                // never by ID presence alone, so an upload shadowed by a configured rule or rejected by the live catalog is skipped).
                foreach (var (targetPath, existedBefore, _, reportIndex, ruleId) in writtenBackups)
                {
                    var key = (Path.GetFullPath(targetPath), ruleId);
                    if (!rebuildOutcomes.TryGetValue(key, out var outcome) ||
                        string.Equals(outcome.Status, "skipped", StringComparison.Ordinal))
                    {
                        reportItems[reportIndex] = reportItems[reportIndex] with
                        {
                            Status = "skipped",
                            SkipCode = outcome?.SkipCode ?? "RebuildSkipped",
                            SkipReason = outcome?.SkipReason ?? "Imported rule was not activated during catalog rebuild.",
                            Warnings = outcome?.Warnings ?? reportItems[reportIndex].Warnings
                        };

                        // Clean up newly created files that lost the rebuild so they cannot activate on a later reload.
                        if (!existedBefore)
                        {
                            TryDeleteExternalFileUnderLock(targetPath);
                        }
                    }
                    else
                    {
                        reportItems[reportIndex] = reportItems[reportIndex] with
                        {
                            Status = outcome.Status,
                            Bucket = outcome.Bucket,
                            LogSourceProduct = outcome.LogSourceProduct,
                            LogSourceService = outcome.LogSourceService,
                            LogSourceCategory = outcome.LogSourceCategory,
                            Warnings = outcome.Warnings
                        };
                    }
                }
            }

            return FinalizeImportReport(reportItems, rebuildReport);
        }
    }

    /// <summary>
    /// Returns the first <paramref name="cap"/> rule files in relative-path order, plus how many more exist, without
    /// materializing the whole directory.
    /// </summary>
    private static bool IsConfirmedMissingDirectory(string path)
    {
        if (Directory.Exists(path))
        {
            return false;
        }

        try
        {
            using var probe = Directory.EnumerateFileSystemEntries(path).GetEnumerator();
            probe.MoveNext();
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            // A file at the path or at any ancestor (ENOTDIR on Unix) makes the folder unreachable, not missing.
            for (string? current = path; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
            {
                if (File.Exists(current))
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    private static (List<(string Label, string FullPath)> Files, int Overflow) SelectExternalRuleFiles(string root, int cap)
    {
        var selected = new SortedSet<(string Relative, string FullPath)>(
            Comparer<(string Relative, string FullPath)>.Create(static (a, b) =>
            {
                int order = StringComparer.OrdinalIgnoreCase.Compare(a.Relative, b.Relative);
                return order != 0 ? order : string.CompareOrdinal(a.Relative, b.Relative);
            }));
        int overflow = 0;

        foreach (string file in Directory.EnumerateFiles(root, "*.yml", SearchOption.AllDirectories)
                     .Concat(Directory.EnumerateFiles(root, "*.yaml", SearchOption.AllDirectories)))
        {
            selected.Add((Path.GetRelativePath(root, file), file));
            if (selected.Count > cap)
            {
                selected.Remove(selected.Max);
                overflow++;
            }
        }

        return (selected.Select(f => (f.Relative.Replace('\\', '/'), f.FullPath)).ToList(), overflow);
    }

    private sealed class PathRuleIdKeyComparer : IEqualityComparer<(string FullPath, string RuleId)>
    {
        public static readonly PathRuleIdKeyComparer Instance = new();

        public bool Equals((string FullPath, string RuleId) x, (string FullPath, string RuleId) y)
            => FilePathComparer.Equals(x.FullPath, y.FullPath)
            && string.Equals(x.RuleId, y.RuleId, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string FullPath, string RuleId) obj)
            => HashCode.Combine(
                FilePathComparer.GetHashCode(obj.FullPath),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.RuleId));
    }

    /// <summary>Set by a rebuild just before it swaps the catalog, so a caller knows whether the engine may have changed.</summary>
    private sealed class RebuildProgress
    {
        public bool PublishAttempted { get; set; }
    }

    private (SigmaExternalLoadReport Report, int TotalLoaded, Dictionary<(string FullPath, string RuleId), SigmaExternalRuleReportItemDto> OutcomesByPathAndId)
        RebuildAllRulesUnderLock(string trigger, bool overrideLastReport = true, RebuildProgress? progress = null)
    {
        var finalRulesById = new Dictionary<string, SigmaRule>(StringComparer.OrdinalIgnoreCase);
        var finalOrder = new List<string>();
        var builtInIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var customIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddOrReplaceRule(SigmaRule rule)
        {
            if (!finalRulesById.ContainsKey(rule.Id))
            {
                finalOrder.Add(rule.Id);
            }
            finalRulesById[rule.Id] = rule;
        }

        int loadedCount = 0;

        // 1. Load built-in standard rules from configured rules directory
        string? rulesDir = ResolveRulesDirectory();
        if (rulesDir == null || !Directory.Exists(rulesDir))
        {
            _logger.LogWarning("Sigma rules directory not found at configured path '{RulesDir}'. Operating with zero built-in rules.", _options.RulesDirectory);
        }
        else
        {
            _logger.LogInformation("Discovering and compiling built-in Sigma rules from: {RulesDir}", rulesDir);
            var yamlFiles = Directory.GetFiles(rulesDir, "*.yml", SearchOption.AllDirectories)
                .Concat(Directory.GetFiles(rulesDir, "*.yaml", SearchOption.AllDirectories))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            foreach (var file in yamlFiles)
            {
                try
                {
                    string yaml = File.ReadAllText(file);
                    var rule = SigmaRuleParser.ParseYaml(yaml);
                    rule.Source = "standard";
                    rule.Enabled = true;
                    builtInIds.Add(rule.Id);
                    AddOrReplaceRule(rule);
                    loadedCount++;
                    _logger.LogDebug("Compiled standard Sigma rule '{Title}' ({Id}) from {File}", rule.Title, rule.Id, Path.GetFileName(file));
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to compile built-in Sigma rule file: {File}", file);
                }
            }
        }

        // 2. Load persisted custom rules from {storageDir}/custom_rules/*.yml
        string customDir = GetCustomRulesDirectory();
        if (Directory.Exists(customDir))
        {
            var customFiles = Directory.GetFiles(customDir, "*.yml", SearchOption.TopDirectoryOnly)
                .Concat(Directory.GetFiles(customDir, "*.yaml", SearchOption.TopDirectoryOnly))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            foreach (var file in customFiles)
            {
                try
                {
                    string yaml = File.ReadAllText(file);
                    var rule = SigmaRuleParser.ParseYaml(yaml);
                    rule.Source = "custom";
                    rule.Enabled = true;
                    customIds.Add(rule.Id);
                    AddOrReplaceRule(rule);
                    loadedCount++;
                    _logger.LogDebug("Loaded persisted custom Sigma rule '{Title}' ({Id}) from {File}", rule.Title, rule.Id, Path.GetFileName(file));
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to load persisted custom Sigma rule file: {File}", file);
                }
            }
        }

        // 3. Scan configured external rules directory (recursive) and persisted imported external rules ({storageDir}/external_rules)
        var externalReportItems = new List<SigmaExternalRuleReportItemDto>();
        var seenExternalIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long maxFileBytes = GetEffectiveExternalMaxFileBytes();
        int maxDirFiles = GetEffectiveExternalMaxDirectoryFiles();
        string? configuredExternalDir = ResolveExternalRulesDirectory();

        var externalSources = new List<(string Label, string FullPath)>();
        bool scanIncomplete = false;
        if (!string.IsNullOrWhiteSpace(configuredExternalDir))
        {
            // Directory.Exists is also false when the folder cannot be reached (for example a denied parent);
            // only a confirmed missing folder is an empty scan, anything else is unreadable.
            if (!IsConfirmedMissingDirectory(configuredExternalDir))
            {
                try
                {
                    var (selected, overflow) = SelectExternalRuleFiles(configuredExternalDir, maxDirFiles);
                    externalSources.AddRange(selected);
                    if (overflow > 0)
                    {
                        externalReportItems.Add(CreateSkippedReportItem(
                            "external rules directory",
                            "DirectoryCapExceeded",
                            $"External rules directory exceeded maximum allowed file count ({maxDirFiles}); {overflow} file(s) were not loaded."));
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    scanIncomplete = true;
                    externalReportItems.Add(CreateSkippedReportItem(
                        "external rules directory",
                        "DirectoryUnreadable",
                        $"External rules directory could not be fully enumerated; already active external rules were kept. {ex.Message}"));
                }
            }
            else
            {
                _logger.LogWarning(
                    "Configured external Sigma rules directory '{ExternalDir}' does not exist; skipping external folder scan.",
                    SigmaLogText.Sanitize(configuredExternalDir));
            }
        }

        int configuredSourceCount = externalSources.Count;
        if (scanIncomplete)
        {
            // Configured rules stay active through the carry-over below; keep their IDs ahead of imported rules, as a
            // readable directory would (the import is then reported as IdCollision).
            foreach (var active in _sigmaEngine.GetRules())
            {
                if (active.Source == "external" && _configuredExternalRuleIds.Contains(active.Id))
                {
                    seenExternalIds.Add(active.Id);
                }
            }
        }

        string importedExternalDir = GetExternalRulesDirectory();
        if (Directory.Exists(importedExternalDir))
        {
            var importedFiles = Directory.GetFiles(importedExternalDir, "*.yml", SearchOption.TopDirectoryOnly)
                .Concat(Directory.GetFiles(importedExternalDir, "*.yaml", SearchOption.TopDirectoryOnly))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            foreach (var file in importedFiles)
            {
                externalSources.Add(($"imported/{Path.GetFileName(file)}", file));
            }
        }

        var outcomesByPathAndId = new Dictionary<(string FullPath, string RuleId), SigmaExternalRuleReportItemDto>(PathRuleIdKeyComparer.Instance);
        var acceptedExternalTracking = new List<(int ReportIndex, string NormalizedFullPath, SigmaRule Rule)>();
        var routing = _sigmaEngine.GetLogsourceRouting();
        var configuredAcceptedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var configuredIdsByFile = new Dictionary<string, string[]>(FilePathComparer);
        int sourceIndex = 0;

        // External rules held back by a same-ID custom rule, restored below if that custom rule cannot load.
        var shadowedExternal = new Dictionary<string, (SigmaRule Rule, int ReportIndex, string NormalizedFullPath, bool FromConfiguredDir, SigmaExternalRuleReportItemDto Original)>(StringComparer.OrdinalIgnoreCase);

        foreach (var (label, fullPath) in externalSources)
        {
            bool fromConfiguredDir = sourceIndex++ < configuredSourceCount;
            string normalizedFullPath = Path.GetFullPath(fullPath);
            string content;
            try
            {
                using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                content = ReadBoundedText(fs, maxFileBytes);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Transient: keep the rules this configured file last published so they keep their precedence.
                externalReportItems.Add(CreateSkippedReportItem(
                    label,
                    "FileUnreadable",
                    "Rule file could not be read in this run."));
                if (fromConfiguredDir && _configuredExternalRuleIdsByFile.TryGetValue(normalizedFullPath, out var lastGoodIds))
                {
                    var kept = new List<string>();
                    int unreadableIndex = externalReportItems.Count - 1;
                    foreach (var active in _sigmaEngine.GetRules())
                    {
                        if (active.Source == "external" && lastGoodIds.Contains(active.Id, StringComparer.OrdinalIgnoreCase) &&
                            !builtInIds.Contains(active.Id) && customIds.Contains(active.Id) &&
                            finalRulesById.TryGetValue(active.Id, out var customHolder) && customHolder.Source == "custom" &&
                            customHolder.Correlation != null && seenExternalIds.Add(active.Id))
                        {
                            // Same precedence decision as a readable file: the custom correlation wins only if the
                            // engine accepts it, otherwise this last-good rule keeps the ID.
                            shadowedExternal.TryAdd(
                                active.Id,
                                (active, unreadableIndex, normalizedFullPath, true, externalReportItems[unreadableIndex]));
                        }
                        else if (active.Source == "external" && lastGoodIds.Contains(active.Id, StringComparer.OrdinalIgnoreCase) &&
                            !builtInIds.Contains(active.Id) && !customIds.Contains(active.Id) && seenExternalIds.Add(active.Id))
                        {
                            AddOrReplaceRule(active);
                            configuredAcceptedIds.Add(active.Id);
                            kept.Add(active.Id);
                            loadedCount++;
                        }
                    }

                    configuredIdsByFile[normalizedFullPath] = kept.ToArray();
                    if (kept.Count > 0)
                    {
                        // Retention is only claimed once these rules are confirmed to be carried into the rebuilt catalog.
                        externalReportItems[unreadableIndex] = externalReportItems[unreadableIndex] with
                        {
                            SkipReason = "Rule file could not be read; rules it previously provided were kept active."
                        };
                    }
                }

                continue;
            }
            catch (Exception ex)
            {
                externalReportItems.Add(CreateSkippedReportItem(label, "FileSizeExceeded", ex.Message));
                continue;
            }

            int startIdx = externalReportItems.Count;
            var acceptedFromFile = new List<(SigmaRule Rule, string RawYaml, int ReportIndex)>();
            ValidateAndCollectYamlDocuments(label, content, builtInIds, seenExternalIds, routing, acceptedFromFile, externalReportItems);

            // Custom rules outrank external ones (as when a custom rule is registered over an active external rule).
            for (int a = acceptedFromFile.Count - 1; a >= 0; a--)
            {
                var (shadowed, _, shadowedIndex) = acceptedFromFile[a];
                if (customIds.Contains(shadowed.Id))
                {
                    shadowedExternal.TryAdd(
                        shadowed.Id,
                        (shadowed, shadowedIndex, normalizedFullPath, fromConfiguredDir, externalReportItems[shadowedIndex]));
                    externalReportItems[shadowedIndex] = externalReportItems[shadowedIndex] with
                    {
                        Status = "skipped",
                        SkipCode = "IdCollision",
                        SkipReason = $"Rule ID '{shadowed.Id}' collides with a custom rule; custom rules take precedence."
                    };
                    acceptedFromFile.RemoveAt(a);
                }
            }

            for (int idx = startIdx; idx < externalReportItems.Count; idx++)
            {
                var item = externalReportItems[idx];
                if (!string.IsNullOrEmpty(item.RuleId))
                {
                    outcomesByPathAndId[(normalizedFullPath, item.RuleId)] = item;
                }
            }

            foreach (var (extRule, _, reportIndex) in acceptedFromFile)
            {
                extRule.Source = "external";
                extRule.Enabled = true;
                AddOrReplaceRule(extRule);
                acceptedExternalTracking.Add((reportIndex, normalizedFullPath, extRule));
                if (fromConfiguredDir)
                {
                    configuredAcceptedIds.Add(extRule.Id);
                }

                loadedCount++;
            }

            if (fromConfiguredDir)
            {
                configuredIdsByFile[normalizedFullPath] = acceptedFromFile.Select(x => x.Rule.Id).ToArray();
            }
        }

        // A custom correlation outranks a same-ID external rule only if the engine accepts it against the detections it
        // actually compiles, so the held external rule is offered to the engine alongside it and the outcome is read back.
        var competingExternal = shadowedExternal
            .Where(kv => finalRulesById.TryGetValue(kv.Key, out var holder) && holder.Source == "custom" && holder.Correlation != null)
            .ToList();
        foreach (var competing in competingExternal)
        {
            competing.Value.Rule.Source = "external";
            competing.Value.Rule.Enabled = true;
        }

        // An incomplete scan must not shrink detection coverage: carry over external rules that are already active.
        var carriedFallbacks = new Dictionary<string, SigmaRule>(StringComparer.OrdinalIgnoreCase);
        if (scanIncomplete)
        {
            foreach (var active in _sigmaEngine.GetRules().Where(r => r.Source == "external").ToList())
            {
                if (!finalRulesById.TryGetValue(active.Id, out var holder))
                {
                    AddOrReplaceRule(active);
                    loadedCount++;
                }
                else if (holder.Source == "custom" && holder.Correlation != null && !shadowedExternal.ContainsKey(active.Id))
                {
                    // The live engine rejected this custom correlation (an external rule holds the ID). The folder could
                    // not be read, so that rule is carried over as the fallback, as when the folder was readable.
                    carriedFallbacks.TryAdd(active.Id, active);
                }
            }
        }

        // 4. Apply persisted enabled/disabled state overrides from {storageDir}/rule_states.json BEFORE atomic swap
        var savedStates = ReadRuleStatesUnderLock();
        foreach (var kvp in savedStates)
        {
            if (finalRulesById.TryGetValue(kvp.Key, out var target))
            {
                target.Enabled = kvp.Value;
            }
        }

        // The engine keeps the last of two same-ID correlations, so each held external candidate is submitted just
        // before its custom holder: the custom correlation wins whenever the engine accepts it, and the external rule
        // is only the fallback.
        var competingById = competingExternal.ToDictionary(c => c.Key, c => c.Value.Rule, StringComparer.OrdinalIgnoreCase);
        foreach (var (carriedId, carriedRule) in carriedFallbacks)
        {
            competingById.TryAdd(carriedId, carriedRule);
        }

        var orderedFinalRules = new List<SigmaRule>(finalOrder.Count + competingExternal.Count);
        foreach (string id in finalOrder)
        {
            if (competingById.TryGetValue(id, out var fallbackRule))
            {
                if (savedStates.TryGetValue(id, out bool competingEnabled))
                {
                    fallbackRule.Enabled = competingEnabled;
                }

                orderedFinalRules.Add(fallbackRule);
            }

            orderedFinalRules.Add(finalRulesById[id]);
        }

        // 5. Atomic rebuild across default and all tenant engines (zero empty window for concurrent Evaluate callers)
        if (progress != null)
        {
            progress.PublishAttempted = true;
        }

        _sigmaEngine.ReplaceRules(orderedFinalRules);

        // The engine keeps the custom correlation when it accepts it; otherwise the external rule holds the ID.
        if (competingExternal.Count > 0)
        {
            var published = _sigmaEngine.GetRules();
            foreach (var (shadowedId, held) in competingExternal)
            {
                var live = published.FirstOrDefault(r => string.Equals(r.Id, shadowedId, StringComparison.OrdinalIgnoreCase));
                if (live is { Source: "custom" })
                {
                    continue;
                }

                _logger.LogWarning(
                    "Persisted custom Sigma correlation '{RuleId}' was rejected by the engine for the current catalog; the external rule with the same ID is used instead.",
                    SigmaLogText.Sanitize(shadowedId));
                externalReportItems[held.ReportIndex] = held.Original;
                outcomesByPathAndId[(held.NormalizedFullPath, shadowedId)] = held.Original;
                acceptedExternalTracking.Add((held.ReportIndex, held.NormalizedFullPath, held.Rule));
                if (held.FromConfiguredDir)
                {
                    configuredAcceptedIds.Add(shadowedId);
                    configuredIdsByFile[held.NormalizedFullPath] = configuredIdsByFile.TryGetValue(held.NormalizedFullPath, out var ids)
                        ? ids.Append(shadowedId).ToArray()
                        : [shadowedId];
                }
            }
        }

        // Record ownership for the published catalog straight after the swap.
        if (!scanIncomplete)
        {
            _configuredExternalRuleIds = configuredAcceptedIds;
            _configuredExternalRuleIdsByFile = configuredIdsByFile;
        }

        // INVARIANT (publish once): this rebuild swaps the catalog exactly once. A routing update can land between
        // validation and the swap; the engine indexes the catalog under the routing current at the swap, so the report
        // is re-derived from that routing below instead of rebuilding and publishing a second time (a second swap would
        // make a first, already visible, catalog the thing a failed rebuild has to retract).
        var publishedRouting = _sigmaEngine.GetLogsourceRouting();
        if (!ReferenceEquals(routing, publishedRouting))
        {
            routing = publishedRouting;
            foreach (var (reportIndex, normalizedFullPath, extRule) in acceptedExternalTracking)
            {
                if (extRule.Correlation != null)
                {
                    continue;
                }

                var (_, bucketKey, normProduct, normService, normCategory) = SigmaLogsourceBucket.Classify(extRule.LogSource, routing);
                var current = externalReportItems[reportIndex];
                var refreshedWarnings = current.Warnings
                    .Where(w => w.Code is not ("EmptyLogsource" or "UnmappedLogsource"))
                    .Concat(SigmaRuleCompatibilityValidator.GetLogsourceWarnings(extRule, routing)
                        .Select(w => new SigmaRuleCompatibilityWarningDto { Code = w.Code, Message = w.Message }))
                    .ToArray();
                var refreshed = current with
                {
                    Bucket = bucketKey,
                    LogSourceProduct = normProduct,
                    LogSourceService = normService,
                    LogSourceCategory = normCategory,
                    Warnings = refreshedWarnings,
                    Status = current.Status == "skipped" ? current.Status : (refreshedWarnings.Length > 0 ? "loaded-with-warnings" : "loaded")
                };
                externalReportItems[reportIndex] = refreshed;
                outcomesByPathAndId[(normalizedFullPath, extRule.Id)] = refreshed;
            }
        }

        var activeRulesSnapshot = _sigmaEngine.GetRules();
        var liveRuleIds = new HashSet<string>(activeRulesSnapshot.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);
        var activeDetectionRules = activeRulesSnapshot.Where(r => r.Correlation == null).ToList();

        // Reconcile external report items against live catalog outcomes (e.g., temporal correlations whose references
        // resolved to the same base detection rule in the live catalog and were rejected by ReplaceRules).
        foreach (var (reportIndex, normalizedFullPath, extRule) in acceptedExternalTracking)
        {
            if (!liveRuleIds.Contains(extRule.Id))
            {
                string skipCode;
                string skipReason;
                if (extRule.Correlation != null &&
                    SigmaRuleEngine.ValidateCorrelationForCatalog(extRule.Correlation, activeDetectionRules) is { } corrProblem)
                {
                    skipCode = "UnsupportedFeature";
                    skipReason = $"Invalid correlation rule: {corrProblem}.";
                }
                else
                {
                    skipCode = "CompilationFailed";
                    skipReason = "Rule was rejected by the live Sigma engine during catalog rebuild.";
                }

                var updated = externalReportItems[reportIndex] with
                {
                    Status = "skipped",
                    SkipCode = skipCode,
                    SkipReason = skipReason
                };
                externalReportItems[reportIndex] = updated;
                outcomesByPathAndId[(normalizedFullPath, extRule.Id)] = updated;
                loadedCount = Math.Max(0, loadedCount - 1);
            }
        }

        var report = BuildExternalLoadReport(trigger, configuredExternalDir, externalReportItems, activeRulesSnapshot, routing);

        if (overrideLastReport)
        {
            _lastExternalLoadReport = report;
            LogExternalLoadReportSummary(report);
        }

        _logger.LogInformation(
            "Successfully compiled {LoadedCount} Sigma detection rules (Active: {ActiveCount}, Total: {TotalCount})",
            loadedCount,
            _sigmaEngine.ActiveRuleCount,
            activeRulesSnapshot.Count);

        return (report, loadedCount, outcomesByPathAndId);
    }

    public SigmaRule RegisterFromYaml(string yamlContent)
    {
        if (string.IsNullOrWhiteSpace(yamlContent))
        {
            throw new ArgumentException("YAML rule definition cannot be empty.", nameof(yamlContent));
        }

        return RegisterParsed(SigmaRuleParser.ParseYaml(yamlContent));
    }

    public const string AiSuggestedTag = "tum.provenance.ai-suggested";

    /// <summary>The benign corpus must be at least this large, or the false-positive check proves too little (fail closed).</summary>
    public const int MinBenignCorpusSize = 200;

    /// <summary>Most lab captures accepted per AI rule (bounds the gate's work per request).</summary>
    public const int MaxPositiveSamples = 100;

    /// <summary>
    /// One rule evaluation slower than this is treated as catastrophic regex backtracking (ReDoS). It is half the
    /// engine's 100 ms regex budget: a timed-out match returns "no match" silently, and its timer is coarse enough to
    /// stop a little early, so a threshold at 100 ms would miss it.
    /// </summary>
    public static readonly TimeSpan MaxEvaluationTime = TimeSpan.FromMilliseconds(50);

    private static readonly Regex CodeFence = new(@"^\s*```[A-Za-z]*[ \t]*\r?\n(?<body>.*?)\r?\n\s*```\s*$", RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly Regex Base64Token = new(@"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly Regex DashFlag = new(@"(?<=^|\s)-(?=[A-Za-z])", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

    /// <inheritdoc />
    public SigmaRule RegisterAiSuggestedFromYaml(string yamlContent, IReadOnlyList<TumLogEntry>? positiveSamples)
    {
        if (string.IsNullOrWhiteSpace(yamlContent))
        {
            throw new ArgumentException("YAML rule definition cannot be empty.", nameof(yamlContent));
        }

        // Model output often arrives wrapped in a Markdown code fence: keep only the YAML inside it.
        Match fence = CodeFence.Match(yamlContent);
        string yaml = fence.Success ? fence.Groups["body"].Value : yamlContent;

        var rule = SigmaRuleParser.ParseYaml(yaml);
        if (rule.Correlation != null)
        {
            throw new InvalidOperationException("AI-suggested correlation rules are not accepted; author correlations manually.");
        }

        if (rule.Selections.Count == 0)
        {
            throw new InvalidOperationException("Sigma rule must contain at least one detection selection block.");
        }

        foreach (var (name, fields) in rule.Selections)
        {
            bool wildcardOnly = fields.Count == 0 || fields.Values.All(values =>
                values.Count == 0 || values.All(v => string.IsNullOrWhiteSpace(v) || v.Trim('*', ' ', '?').Length == 0));
            if (wildcardOnly)
            {
                throw new InvalidOperationException($"AI-suggested rule rejected: selection '{name}' matches anything (wildcard-only values).");
            }
        }

        if (positiveSamples is not { Count: > 0 })
        {
            throw new InvalidOperationException("AI-suggested rule rejected: no lab capture (positive samples) was supplied, so it cannot be shown to detect anything.");
        }

        if (positiveSamples.Count > MaxPositiveSamples)
        {
            throw new InvalidOperationException($"AI-suggested rule rejected: at most {MaxPositiveSamples} positive samples are accepted.");
        }

        // Sandbox: compile in an isolated engine so nothing below touches the live rule set.
        var sandbox = new SigmaRuleEngine();
        sandbox.RegisterRule(SigmaRuleParser.ParseYaml(yaml));
        if (!sandbox.GetRules().Any())
        {
            throw new InvalidOperationException("AI-suggested rule rejected: it does not compile (unmapped field names or an invalid condition).");
        }

        var benignCorpus = LoadBenignBaseline();
        if (benignCorpus.Count < MinBenignCorpusSize)
        {
            throw new InvalidOperationException(
                $"AI-suggested rule rejected: the benign baseline corpus has {benignCorpus.Count} events; at least {MinBenignCorpusSize} are needed for the false-positive check.");
        }

        Matches(sandbox, new TumLogEntry());   // warm-up: the first evaluation pays one-off JIT and regex costs

        // ReDoS: a long near-miss string makes a backtracking pattern blow up.
        string probe = new string('a', 20_000) + "!";
        Matches(sandbox, new TumLogEntry { EventName = probe, PayloadSanitized = probe, RequestPath = probe, UserId = probe, HttpMethod = probe });

        // Recall: it must fire on the lab capture, and keep firing when Windows command-line flags switch from - to /.
        int truePositives = 0;
        foreach (var sample in positiveSamples)
        {
            if (sample == null || !Matches(sandbox, sample))
            {
                continue;
            }

            truePositives++;

            // ReDoS on the path this sample takes: other conditions still hold, one field at a time becomes the
            // near-miss string, so a regex behind an earlier condition is reached and timed too.
            foreach (var nearMiss in NearMisses(sample, probe))
            {
                Matches(sandbox, nearMiss);
            }

            if (WindowsDashVariant(sample) is { } variant && !Matches(sandbox, variant))
            {
                throw new InvalidOperationException(
                    "AI-suggested rule rejected: it is evaded when a command-line flag uses / instead of - (use the windash modifier).");
            }

            foreach (var shifted in Base64OffsetVariants(sample))
            {
                if (!Matches(sandbox, shifted))
                {
                    throw new InvalidOperationException(
                        "AI-suggested rule rejected: it is evaded when the base64-encoded part starts at another offset (use the base64offset modifier on the decoded text).");
                }
            }
        }

        if (truePositives == 0)
        {
            throw new InvalidOperationException("AI-suggested rule rejected: it matched none of the lab capture (a dead rule).");
        }

        foreach (var benign in benignCorpus)
        {
            if (Matches(sandbox, benign))
            {
                throw new InvalidOperationException($"AI-suggested rule rejected: the sandbox dry-run matched a benign baseline event ({benign.EventName}).");
            }
        }

        if (!rule.Tags.Contains(AiSuggestedTag, StringComparer.OrdinalIgnoreCase))
        {
            rule.Tags.Add(AiSuggestedTag);
        }

        // Never live on arrival: staged as experimental and disabled until an Administrator enables it (audited).
        rule.Status = "experimental";
        return RegisterParsed(rule, enabled: false);
    }

    private static bool Matches(SigmaRuleEngine sandbox, TumLogEntry entry)
    {
        long started = Stopwatch.GetTimestamp();
        bool matched = sandbox.Evaluate(entry).Count > 0;
        // A GC pause or a busy host can stretch one run; catastrophic backtracking is slow every time, so re-time once.
        if (Stopwatch.GetElapsedTime(started) > MaxEvaluationTime && !FastOnRetry(sandbox, entry))
        {
            throw new InvalidOperationException(
                $"AI-suggested rule rejected: one evaluation took longer than {MaxEvaluationTime.TotalMilliseconds:0} ms (possible catastrophic regex backtracking).");
        }

        return matched;
    }

    private static bool FastOnRetry(SigmaRuleEngine sandbox, TumLogEntry entry)
    {
        long started = Stopwatch.GetTimestamp();
        sandbox.Evaluate(entry);
        return Stopwatch.GetElapsedTime(started) <= MaxEvaluationTime;
    }

    /// <summary>Copies of <paramref name="sample"/> with one string field at a time replaced by <paramref name="probe"/>.</summary>
    private static IEnumerable<TumLogEntry> NearMisses(TumLogEntry sample, string probe)
    {
        foreach (Action<TumLogEntry> set in new Action<TumLogEntry>[]
        {
            e => e.PayloadSanitized = probe, e => e.EventName = probe, e => e.RequestPath = probe,
            e => e.UserId = probe, e => e.HttpMethod = probe, e => e.ClientIp = probe, e => e.ApplicationName = probe,
        })
        {
            var copy = AotJson.Deserialize<TumLogEntry>(AotJson.Serialize(sample))!;
            set(copy);
            yield return copy;
        }
    }

    /// <summary>
    /// Copies of the event whose base64 text (decoding to printable UTF-8) is re-encoded with one and two leading
    /// spaces, so the same command appears at the other two base64 offsets. Empty when there is no such text.
    /// </summary>
    private static IEnumerable<TumLogEntry> Base64OffsetVariants(TumLogEntry sample)
    {
        string payload = sample.PayloadSanitized ?? string.Empty;
        foreach (Match token in Base64Token.Matches(payload))
        {
            string? plain = TryDecodePrintable(token.Value);
            if (plain == null)
            {
                continue;
            }

            foreach (string pad in new[] { " ", "  " })
            {
                var copy = AotJson.Deserialize<TumLogEntry>(AotJson.Serialize(sample))!;
                copy.PayloadSanitized = payload.Replace(token.Value, Convert.ToBase64String(Encoding.UTF8.GetBytes(pad + plain)), StringComparison.Ordinal);
                yield return copy;
            }

            yield break;   // one encoded part is enough to show the rule does not depend on its offset
        }
    }

    private static string? TryDecodePrintable(string token)
    {
        if (token.Length % 4 != 0)
        {
            return null;
        }

        try
        {
            string text = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(Convert.FromBase64String(token));
            return text.Length > 0 && text.All(c => !char.IsControl(c) || c is '\n' or '\r' or '\t') ? text : null;
        }
        catch (FormatException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The same event with Windows-style flags (<c>-enc</c> → <c>/enc</c>), or null when it has none.</summary>
    private static TumLogEntry? WindowsDashVariant(TumLogEntry sample)
    {
        string payload = sample.PayloadSanitized ?? string.Empty;
        // ponytail: Windows heuristic; Unix flags (ls -la) have no / form, so they are not varied.
        bool windowsCommand = payload.Contains(".exe", StringComparison.OrdinalIgnoreCase)
            || payload.Contains("powershell", StringComparison.OrdinalIgnoreCase)
            || payload.Contains("cmd", StringComparison.OrdinalIgnoreCase);
        if (!windowsCommand)
        {
            return null;
        }

        string varied = DashFlag.Replace(payload, "/");
        if (varied == payload)
        {
            return null;
        }

        var copy = AotJson.Deserialize<TumLogEntry>(AotJson.Serialize(sample))!;
        copy.PayloadSanitized = varied;
        return copy;
    }

    /// <summary>Approved benign corpus for the AI-rule dry-run, shipped with the rules: <c>{RulesDirectory}/baseline/benign_events.json</c>.</summary>
    public const string BenignBaselineRelativePath = "baseline/benign_events.json";

    /// <summary>Loads the approved benign corpus; without it the AI gate cannot dry-run, so AI rules are refused (fail closed).</summary>
    private List<TumLogEntry> LoadBenignBaseline()
    {
        string? rulesDir = ResolveRulesDirectory();
        string? path = rulesDir == null ? null : Path.Combine(rulesDir, BenignBaselineRelativePath);
        if (path == null || !File.Exists(path))
        {
            throw new InvalidOperationException(
                $"AI-suggested rule rejected: the benign baseline corpus ({BenignBaselineRelativePath} under the rules directory) is missing, so the dry-run cannot run.");
        }

        var events = AotJson.Deserialize<List<TumLogEntry>>(File.ReadAllText(path), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        if (events is not { Count: > 0 })
        {
            throw new InvalidOperationException($"AI-suggested rule rejected: the benign baseline corpus at {path} is empty.");
        }

        return events;
    }

    public IReadOnlyList<TumLogEntry> GetBenignBaseline()
    {
        try
        {
            return LoadBenignBaseline();
        }
        catch (InvalidOperationException)
        {
            return Array.Empty<TumLogEntry>();
        }
    }

    private static bool HasRestrictedProvenanceTag(SigmaRule rule)
        => rule.Tags.Contains(AiSuggestedTag, StringComparer.OrdinalIgnoreCase) ||
           rule.Tags.Contains(PurpleRuleSynthesisService.SynthesizedTag, StringComparer.OrdinalIgnoreCase);

    private SigmaRule RegisterParsed(SigmaRule rule, bool enabled = true)
    {
        if (enabled && HasRestrictedProvenanceTag(rule))
        {
            throw new InvalidOperationException(
                "Rules with AI-suggested or purple-synthesized provenance tags cannot be registered enabled; submit via the AI rule gate so they are staged disabled.");
        }

        if (rule.Selections.Count == 0 && rule.Correlation == null)
        {
            throw new InvalidOperationException("Sigma rule must contain at least one detection selection block or a correlation block.");
        }

        if (rule.Correlation != null && SigmaCorrelationParser.Validate(rule.Correlation) is { } correlationProblem)
        {
            throw new InvalidOperationException($"Sigma correlation rule '{rule.Title}' ({rule.Id}) is invalid: {correlationProblem}.");
        }

        rule.Source = "custom";
        rule.Enabled = enabled;

        lock (_reloadLock)
        {
            _sigmaEngine.RegisterRule(rule);
            if (!IsRuleRegistered(rule.Id))
            {
                throw new InvalidOperationException(
                    $"Sigma rule '{rule.Title}' ({rule.Id}) was rejected: unmapped field names, an invalid condition expression, or an id/name that collides with another rule.");
            }

            if (enabled)
            {
                PersistCustomRule(rule);
                UpdateRuleStatePersistence(rule.Id, enabled: true, removeOnlyIfPresent: true);
            }
            else
            {
                // Disabled override first: if writing it fails, no rule file exists to be reloaded enabled after a restart.
                // One lock section for both writes, so a concurrent DeleteRule cannot remove the override in between and
                // leave a rule file that a restart loads enabled. (lock is reentrant; both helpers take it too.)
                lock (_fileLock)
                {
                    UpdateRuleStatePersistence(rule.Id, enabled: false, removeOnlyIfPresent: false);
                    PersistCustomRule(rule);
                }
            }
        }

        _logger.LogInformation("Dynamically registered and persisted custom Sigma rule '{Title}' ({Id})", SigmaLogText.Sanitize(rule.Title), SigmaLogText.Sanitize(rule.Id));
        return rule;
    }

    public UploadSigmaRulesResponse ImportFromFiles(IReadOnlyList<(string FileName, Stream Content)> files)
    {
        var imported = new List<SigmaRuleImportedItemDto>();
        var errors = new List<SigmaRuleImportErrorDto>();

        if (files == null || files.Count == 0)
        {
            errors.Add(new SigmaRuleImportErrorDto
            {
                SourceFile = "(request)",
                Error = "No rule configuration files were provided."
            });
            return BuildUploadResponse(imported, errors);
        }

        if (files.Count > MaxFilesPerUpload)
        {
            errors.Add(new SigmaRuleImportErrorDto
            {
                SourceFile = "(request)",
                Error = $"Maximum {MaxFilesPerUpload} files allowed per upload request."
            });
            return BuildUploadResponse(imported, errors);
        }

        lock (_reloadLock)
        {
            foreach (var (rawFileName, stream) in files)
            {
                string safeName = Path.GetFileName(rawFileName ?? string.Empty);
                if (string.IsNullOrWhiteSpace(safeName))
                {
                    errors.Add(new SigmaRuleImportErrorDto
                    {
                        SourceFile = "(unnamed)",
                        Error = "Uploaded file name is empty."
                    });
                    continue;
                }

                string ext = Path.GetExtension(safeName).ToLowerInvariant();
                try
                {
                    switch (ext)
                    {
                        case ".yml":
                        case ".yaml":
                            ImportTextRules(safeName, ReadBoundedText(stream, MaxSingleRuleFileBytes), isJson: false, imported, errors);
                            break;

                        case ".json":
                            ImportTextRules(safeName, ReadBoundedText(stream, MaxSingleRuleFileBytes), isJson: true, imported, errors);
                            break;

                        case ".zip":
                            ImportZipArchive(safeName, stream, imported, errors);
                            break;

                        default:
                            errors.Add(new SigmaRuleImportErrorDto
                            {
                                SourceFile = safeName,
                                Error = $"Unsupported file extension '{ext}'. Allowed formats: .yml, .yaml, .json, .zip."
                            });
                            break;
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to import Sigma rule file '{FileName}'", safeName);
                    errors.Add(new SigmaRuleImportErrorDto
                    {
                        SourceFile = safeName,
                        Error = ex.Message
                    });
                }
            }

            return BuildUploadResponse(imported, errors);
        }
    }

    public bool SetRuleEnabled(string ruleId, bool enabled)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return false;
        }

        string trimmedId = ruleId.Trim();
        lock (_reloadLock)
        {
            if (!_sigmaEngine.SetRuleEnabled(trimmedId, enabled))
            {
                return false;
            }

            UpdateRuleStatePersistence(trimmedId, enabled, removeOnlyIfPresent: false);
            return true;
        }
    }

    public bool DeleteRule(string ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return false;
        }

        string trimmedId = ruleId.Trim();
        lock (_reloadLock)
        {
            if (!_sigmaEngine.GetRules().Any(r => string.Equals(r.Id, trimmedId, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            // INVARIANT (delete): the live rule is removed only after every backing file is confirmed gone. Each
            // existing file is first renamed aside (contents untouched, so it can be renamed back); only a confirmed
            // missing file or folder counts as absent, any other failure (including an inaccessible folder) keeps the
            // rule live and restores whatever was already moved aside.
            var staged = new List<(string Original, string Aside)>(2);
            lock (_fileLock)
            {
                try
                {
                    foreach (string path in new[] { GetCustomRuleFilePath(trimmedId), GetExternalRuleFilePath(trimmedId) })
                    {
                        string aside = $"{path}.{Guid.NewGuid():N}.deleting";
                        try
                        {
                            File.Move(path, aside);
                            staged.Add((path, aside));
                        }
                        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                        {
                            // .NET reports "not found" for an unreachable file too (stat fails with a permission error on
                            // Unix), so absence is only accepted after an exact-path probe reports it missing rather than inaccessible.
                            ConfirmFileAbsent(path);
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    foreach (var (original, aside) in staged)
                    {
                        try
                        {
                            File.Move(aside, original);
                        }
                        catch (Exception restoreEx)
                        {
                            _logger.LogError(restoreEx, "Failed to restore a staged Sigma rule file after a failed delete.");
                        }
                    }

                    _logger.LogError(ex, "Failed to delete the persisted file of Sigma rule '{RuleId}'; the rule stays active.", SigmaLogText.Sanitize(trimmedId));
                    throw new SigmaRuleStorageException($"The persisted definition of Sigma rule '{trimmedId}' could not be deleted; the rule was not removed.", ex);
                }

                foreach (var (_, aside) in staged)
                {
                    try
                    {
                        File.Delete(aside);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Removed Sigma rule '{RuleId}' but could not clean up a staged file.", SigmaLogText.Sanitize(trimmedId));
                    }
                }
            }

            if (!_sigmaEngine.RemoveRule(trimmedId))
            {
                return false;
            }

            lock (_fileLock)
            {
                try
                {
                    string statesPath = GetRuleStatesFilePath();
                    if (File.Exists(statesPath))
                    {
                        var states = ReadRuleStatesNoLock(statesPath);
                        if (states.Remove(trimmedId))
                        {
                            WriteRuleStatesAtomicNoLock(statesPath, states);
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Removed Sigma rule '{RuleId}' and its file, but failed to clean up its persisted enabled state.", SigmaLogText.Sanitize(trimmedId));
                }
            }

            return true;
        }
    }

    private void ImportZipArchive(
        string archiveName,
        Stream stream,
        List<SigmaRuleImportedItemDto> imported,
        List<SigmaRuleImportErrorDto> errors)
    {
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        int processedEntries = 0;
        long totalUncompressed = 0;
        int matchedRuleFiles = 0;

        foreach (var entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.Name))
            {
                continue; // directory entry
            }

            if (entry.FullName.Contains("..", StringComparison.Ordinal) ||
                entry.FullName.StartsWith("__MACOSX/", StringComparison.OrdinalIgnoreCase) ||
                entry.Name.StartsWith("._", StringComparison.Ordinal))
            {
                continue;
            }

            string entryExt = Path.GetExtension(entry.Name).ToLowerInvariant();
            if (entryExt is not (".yml" or ".yaml" or ".json"))
            {
                continue;
            }

            matchedRuleFiles++;
            processedEntries++;
            if (processedEntries > MaxZipEntries)
            {
                errors.Add(new SigmaRuleImportErrorDto
                {
                    SourceFile = archiveName,
                    Error = $"ZIP archive exceeded maximum allowed rule file count ({MaxZipEntries})."
                });
                break;
            }

            string displayPath = $"{archiveName}:{entry.FullName}";
            try
            {
                using var entryStream = entry.Open();
                string content = ReadBoundedArchiveText(
                    entryStream,
                    MaxSingleRuleFileBytes,
                    ref totalUncompressed,
                    MaxZipTotalUncompressedBytes);

                ImportTextRules(displayPath, content, isJson: entryExt == ".json", imported, errors);
            }
            catch (ZipBudgetExceededException ex)
            {
                errors.Add(new SigmaRuleImportErrorDto
                {
                    SourceFile = archiveName,
                    Error = ex.Message
                });
                break;
            }
            catch (Exception ex)
            {
                errors.Add(new SigmaRuleImportErrorDto
                {
                    SourceFile = displayPath,
                    Error = ex.Message
                });
            }
        }

        if (matchedRuleFiles == 0)
        {
            errors.Add(new SigmaRuleImportErrorDto
            {
                SourceFile = archiveName,
                Error = "No .yml, .yaml, or .json rule files were found inside the ZIP archive."
            });
        }
    }

    private void ImportTextRules(
        string sourceName,
        string content,
        bool isJson,
        List<SigmaRuleImportedItemDto> imported,
        List<SigmaRuleImportErrorDto> errors)
    {
        var parsedRules = new List<(string Label, SigmaRule Rule)>();
        if (isJson)
        {
            var jsonRules = SigmaRuleParser.ParseJson(content);
            for (int i = 0; i < jsonRules.Count; i++)
            {
                string label = jsonRules.Count > 1 ? $"{sourceName} [#{i + 1}]" : sourceName;
                parsedRules.Add((label, jsonRules[i]));
            }
        }
        else
        {
            var rawDocs = SigmaRuleParser.SplitYamlDocuments(content);
            int nonEmptyCount = 0;
            foreach (var doc in rawDocs)
            {
                if (!string.IsNullOrWhiteSpace(doc)) nonEmptyCount++;
            }

            int docIndex = 0;
            foreach (var doc in rawDocs)
            {
                if (string.IsNullOrWhiteSpace(doc)) continue;
                docIndex++;
                string label = nonEmptyCount > 1 ? $"{sourceName} [#{docIndex}]" : sourceName;
                try
                {
                    var rule = SigmaRuleParser.ParseYaml(doc);
                    if (!string.IsNullOrWhiteSpace(rule.Title) || rule.Selections.Count > 0 || rule.Correlation != null)
                    {
                        parsedRules.Add((label, rule));
                    }
                }
                catch (Exception ex)
                {
                    errors.Add(new SigmaRuleImportErrorDto
                    {
                        SourceFile = label,
                        Error = ex.Message
                    });
                }
            }

            if (parsedRules.Count == 0 && errors.Count == 0)
            {
                throw new ArgumentException("No valid Sigma rule documents were found in YAML content.");
            }
        }

        for (int i = 0; i < parsedRules.Count; i++)
        {
            var (label, rule) = parsedRules[i];

            if (string.IsNullOrWhiteSpace(rule.Title))
            {
                errors.Add(new SigmaRuleImportErrorDto
                {
                    SourceFile = label,
                    Error = "Rule is missing a required 'title' field."
                });
                continue;
            }

            if (HasRestrictedProvenanceTag(rule))
            {
                errors.Add(new SigmaRuleImportErrorDto
                {
                    SourceFile = label,
                    Error = "Rules with AI-suggested or purple-synthesized provenance tags cannot be imported enabled; submit via the AI rule gate."
                });
                continue;
            }

            if (rule.Selections.Count == 0 && rule.Correlation == null)
            {
                errors.Add(new SigmaRuleImportErrorDto
                {
                    SourceFile = label,
                    Error = $"Rule '{rule.Title}' has no detection selections or correlation block."
                });
                continue;
            }

            if (rule.Correlation != null && SigmaCorrelationParser.Validate(rule.Correlation) is { } correlationProblem)
            {
                errors.Add(new SigmaRuleImportErrorDto
                {
                    SourceFile = label,
                    Error = $"Correlation rule '{rule.Title}' ({rule.Id}) is invalid: {correlationProblem}."
                });
                continue;
            }

            try
            {
                rule.Source = "custom";
                rule.Enabled = true;

                _sigmaEngine.RegisterRule(rule);
                if (!IsRuleRegistered(rule.Id))
                {
                    errors.Add(new SigmaRuleImportErrorDto
                    {
                        SourceFile = label,
                        Error = $"Rule '{rule.Title}' ({rule.Id}) rejected: unmapped detection field(s) or invalid condition '{rule.Condition}'."
                    });
                    continue;
                }

                PersistCustomRule(rule);
                UpdateRuleStatePersistence(rule.Id, enabled: true, removeOnlyIfPresent: true);

                imported.Add(new SigmaRuleImportedItemDto
                {
                    SourceFile = label,
                    RuleId = rule.Id,
                    Title = rule.Title,
                    Level = rule.Level.ToString().ToLowerInvariant()
                });
                _logger.LogInformation("Imported and persisted custom Sigma rule '{Title}' ({Id}) from {Source}", SigmaLogText.Sanitize(rule.Title), SigmaLogText.Sanitize(rule.Id), SigmaLogText.Sanitize(label));
            }
            catch (Exception ex)
            {
                errors.Add(new SigmaRuleImportErrorDto
                {
                    SourceFile = label,
                    Error = ex.Message
                });
            }
        }
    }

    private bool IsRuleRegistered(string ruleId)
    {
        return _sigmaEngine.GetRules().Any(r =>
            string.Equals(r.Id, ruleId, StringComparison.OrdinalIgnoreCase));
    }

    private void PersistCustomRule(SigmaRule rule)
    {
        lock (_fileLock)
        {
            string customDir = GetCustomRulesDirectory();
            Directory.CreateDirectory(customDir);

            string targetPath = GetCustomRuleFilePath(rule.Id);
            string tempPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";
            string yaml = SerializeRuleToYaml(rule);

            File.WriteAllText(tempPath, yaml, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, targetPath, overwrite: true);
        }
    }

    private Dictionary<string, bool> ReadRuleStatesUnderLock()
    {
        lock (_fileLock)
        {
            return ReadRuleStatesNoLock(GetRuleStatesFilePath());
        }
    }

    private Dictionary<string, bool> ReadRuleStatesNoLock(string statesPath)
    {
        var result = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(statesPath))
        {
            return result;
        }

        try
        {
            string json = File.ReadAllText(statesPath, Encoding.UTF8);
            var parsed = AotJson.Deserialize<Dictionary<string, bool>>(json, JsonOptions);
            if (parsed != null)
            {
                foreach (var kvp in parsed)
                {
                    if (!string.IsNullOrWhiteSpace(kvp.Key))
                    {
                        result[kvp.Key.Trim()] = kvp.Value;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to parse persisted Sigma rule states file '{Path}'.", statesPath);
        }

        return result;
    }

    private void UpdateRuleStatePersistence(string ruleId, bool enabled, bool removeOnlyIfPresent)
    {
        lock (_fileLock)
        {
            string statesPath = GetRuleStatesFilePath();
            var states = ReadRuleStatesNoLock(statesPath);

            if (removeOnlyIfPresent)
            {
                if (!states.Remove(ruleId))
                {
                    return;
                }
            }
            else
            {
                states[ruleId] = enabled;
            }

            WriteRuleStatesAtomicNoLock(statesPath, states);
        }
    }

    private static void WriteRuleStatesAtomicNoLock(string statesPath, Dictionary<string, bool> states)
    {
        string? dir = Path.GetDirectoryName(statesPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{statesPath}.{Guid.NewGuid():N}.tmp";
        string json = AotJson.Serialize(states, JsonOptions);
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, statesPath, overwrite: true);
    }

    private string ResolveStorageDirectory()
    {
        return Path.IsPathRooted(_options.StorageDirectory)
            ? _options.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, _options.StorageDirectory);
    }

    private string GetCustomRulesDirectory()
    {
        return Path.Combine(ResolveStorageDirectory(), CustomRulesFolderName);
    }

    private string GetExternalRulesDirectory()
    {
        return Path.Combine(ResolveStorageDirectory(), ExternalRulesFolderName);
    }

    private string? ResolveExternalRulesDirectory()
    {
        if (string.IsNullOrWhiteSpace(_options.ExternalRulesDirectory))
        {
            return null;
        }

        string configured = _options.ExternalRulesDirectory.Trim();
        return Path.IsPathRooted(configured)
            ? Path.GetFullPath(configured)
            : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, configured));
    }

    private long GetEffectiveExternalMaxFileBytes()
        => _options.ExternalRulesMaxFileBytes > 0 ? _options.ExternalRulesMaxFileBytes : MaxSingleRuleFileBytes;

    private int GetEffectiveExternalMaxFilesPerImport()
        => _options.ExternalRulesMaxFilesPerImport > 0 ? _options.ExternalRulesMaxFilesPerImport : MaxFilesPerUpload;

    private int GetEffectiveExternalMaxZipEntries()
        => _options.ExternalRulesMaxZipEntries > 0 ? _options.ExternalRulesMaxZipEntries : 500;

    private long GetEffectiveExternalMaxZipUncompressedBytes()
        => _options.ExternalRulesMaxZipUncompressedBytes > 0 ? _options.ExternalRulesMaxZipUncompressedBytes : 10 * 1024 * 1024;

    private int GetEffectiveExternalMaxDirectoryFiles()
        => _options.ExternalRulesMaxDirectoryFiles > 0 ? _options.ExternalRulesMaxDirectoryFiles : 2000;

    private string GetExternalRuleFilePath(string ruleId)
    {
        string externalDir = Path.GetFullPath(GetExternalRulesDirectory());
        string safeId = SanitizeRuleIdForFileName(ruleId);
        string candidate = Path.GetFullPath(Path.Combine(externalDir, $"{safeId}.yml"));
        string prefix = externalDir.EndsWith(Path.DirectorySeparatorChar)
            ? externalDir
            : externalDir + Path.DirectorySeparatorChar;

        if (!candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Resolved external rule file path escaped the external_rules directory.");
        }

        return candidate;
    }

    private (string TargetPath, bool ExistedBefore, byte[]? PreviousBytes) PersistExternalRuleWithBackup(string ruleId, string rawYaml)
    {
        lock (_fileLock)
        {
            string externalDir = GetExternalRulesDirectory();
            Directory.CreateDirectory(externalDir);

            string targetPath = GetExternalRuleFilePath(ruleId);
            bool existedBefore = File.Exists(targetPath);
            byte[]? previousBytes = existedBefore ? File.ReadAllBytes(targetPath) : null;
            string tempPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";

            try
            {
                File.WriteAllText(tempPath, rawYaml, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                File.Move(tempPath, targetPath, overwrite: true);
            }
            catch
            {
                try
                {
                    if (File.Exists(tempPath))
                    {
                        File.Delete(tempPath);
                    }
                }
                catch
                {
                    // best-effort temp file cleanup
                }

                throw;
            }

            return (targetPath, existedBefore, previousBytes);
        }
    }

    private void RollbackExternalRuleWrites(
        IReadOnlyList<(string TargetPath, bool ExistedBefore, byte[]? PreviousBytes, int ReportIndex, string RuleId)> writtenBackups)
    {
        lock (_fileLock)
        {
            for (int i = writtenBackups.Count - 1; i >= 0; i--)
            {
                var (targetPath, existedBefore, previousBytes, _, _) = writtenBackups[i];
                try
                {
                    if (existedBefore && previousBytes != null)
                    {
                        string tempPath = $"{targetPath}.{Guid.NewGuid():N}.rollback.tmp";
                        File.WriteAllBytes(tempPath, previousBytes);
                        File.Move(tempPath, targetPath, overwrite: true);
                    }
                    else if (File.Exists(targetPath))
                    {
                        File.Delete(targetPath);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to roll back external Sigma rule file '{Path}' after batch write error.", SigmaLogText.Sanitize(targetPath));
                }
            }
        }
    }

    private void TryDeleteExternalFileUnderLock(string targetPath)
    {
        lock (_fileLock)
        {
            try
            {
                if (File.Exists(targetPath))
                {
                    File.Delete(targetPath);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to clean up skipped external Sigma rule file '{Path}'.", SigmaLogText.Sanitize(targetPath));
            }
        }
    }

    private HashSet<string> CollectBuiltInRuleIds()
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in _sigmaEngine.GetRules())
        {
            if (string.Equals(rule.Source, "standard", StringComparison.OrdinalIgnoreCase))
            {
                ids.Add(rule.Id);
            }
        }

        string? rulesDir = ResolveRulesDirectory();
        if (rulesDir != null && Directory.Exists(rulesDir))
        {
            var yamlFiles = Directory.GetFiles(rulesDir, "*.yml", SearchOption.AllDirectories)
                .Concat(Directory.GetFiles(rulesDir, "*.yaml", SearchOption.AllDirectories))
                .Distinct(StringComparer.OrdinalIgnoreCase);

            foreach (var file in yamlFiles)
            {
                try
                {
                    var rule = SigmaRuleParser.ParseYaml(File.ReadAllText(file));
                    if (!string.IsNullOrWhiteSpace(rule.Id))
                    {
                        ids.Add(rule.Id);
                    }
                }
                catch
                {
                    // Skip unreadable built-in rule file; logged during startup/reload.
                }
            }
        }

        return ids;
    }

    private static void ValidateAndCollectYamlDocuments(
        string sourceLabel,
        string content,
        HashSet<string> builtInIds,
        HashSet<string> seenExternalIds,
        SigmaLogsourceRoutingConfig routing,
        List<(SigmaRule Rule, string RawYaml, int ReportIndex)> acceptedRules,
        List<SigmaExternalRuleReportItemDto> reportItems)
    {
        IReadOnlyList<string> rawDocs;
        try
        {
            rawDocs = SigmaRuleParser.SplitYamlDocuments(content);
        }
        catch (Exception ex)
        {
            reportItems.Add(CreateSkippedReportItem(sourceLabel, "ParseError", ex.Message));
            return;
        }

        var nonEmptyDocs = rawDocs.Where(d => !string.IsNullOrWhiteSpace(d)).ToList();
        if (nonEmptyDocs.Count == 0)
        {
            reportItems.Add(CreateSkippedReportItem(sourceLabel, "ParseError", "YAML file contains no Sigma rule documents."));
            return;
        }

        for (int i = 0; i < nonEmptyDocs.Count; i++)
        {
            string doc = nonEmptyDocs[i];
            string label = nonEmptyDocs.Count > 1 ? $"{sourceLabel} [#{i + 1}]" : sourceLabel;
            var result = SigmaRuleCompatibilityValidator.ValidateYaml(label, doc, builtInIds, seenExternalIds, routing);

            int reportIndex = reportItems.Count;
            reportItems.Add(ToReportItemDto(result));

            if (result.Status != SigmaRuleCompatibilityStatus.Skipped && result.Rule != null)
            {
                seenExternalIds.Add(result.Rule.Id);
                acceptedRules.Add((result.Rule, doc, reportIndex));
            }
        }
    }

    private static void ExtractAndValidateExternalZip(
        string archiveName,
        Stream stream,
        long maxFileBytes,
        int maxZipEntries,
        long maxZipUncompressedBytes,
        HashSet<string> builtInIds,
        HashSet<string> batchExternalIds,
        SigmaLogsourceRoutingConfig routing,
        List<(SigmaRule Rule, string RawYaml, int ReportIndex)> acceptedRules,
        List<SigmaExternalRuleReportItemDto> reportItems)
    {
        ZipArchive archive;
        try
        {
            archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
        }
        catch (Exception ex)
        {
            reportItems.Add(CreateSkippedReportItem(archiveName, "InvalidArchive", $"Invalid ZIP archive: {ex.Message}"));
            return;
        }

        using (archive)
        {
            // Phase 1: Fail-closed security & resource cap validation over the entire archive before accepting any rule.
            var extractedEntries = new List<(string DisplayPath, string Content)>();
            long totalUncompressedBytes = 0;
            int yamlEntryCount = 0;

            // Read mode loads the central directory lazily, on the first Entries access.
            IReadOnlyCollection<ZipArchiveEntry> entries;
            try
            {
                entries = archive.Entries;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException)
            {
                reportItems.Add(CreateSkippedReportItem(archiveName, "InvalidArchive", $"Invalid ZIP archive: {ex.Message}"));
                return;
            }

            foreach (var entry in entries)
            {
                string fullName = entry.FullName ?? string.Empty;

                if (ContainsPathTraversal(fullName))
                {
                    reportItems.Add(CreateSkippedReportItem(
                        $"{archiveName}:{SigmaLogText.Sanitize(fullName)}",
                        "PathTraversal",
                        $"ZIP archive rejected: entry '{SigmaLogText.Sanitize(fullName)}' attempts path traversal."));
                    return;
                }

                if (string.IsNullOrEmpty(entry.Name) ||
                    fullName.StartsWith("__MACOSX/", StringComparison.OrdinalIgnoreCase) ||
                    entry.Name.StartsWith("._", StringComparison.Ordinal))
                {
                    continue;
                }

                string entryExt = Path.GetExtension(entry.Name).ToLowerInvariant();
                if (entryExt is not (".yml" or ".yaml"))
                {
                    continue;
                }

                yamlEntryCount++;
                if (yamlEntryCount > maxZipEntries)
                {
                    reportItems.Add(CreateSkippedReportItem(
                        archiveName,
                        "ArchiveCapExceeded",
                        $"ZIP archive rejected: exceeded maximum allowed rule file count ({maxZipEntries})."));
                    return;
                }

                string displayPath = $"{archiveName}:{fullName}";
                string content;
                long entryBytes;
                long remainingBudget = Math.Max(0, maxZipUncompressedBytes - totalUncompressedBytes);
                bool budgetIsTighter = remainingBudget < maxFileBytes;
                try
                {
                    using var entryStream = entry.Open();
                    content = ReadBoundedText(entryStream, budgetIsTighter ? remainingBudget : maxFileBytes, out entryBytes);
                }
                catch (InvalidOperationException) when (budgetIsTighter)
                {
                    reportItems.Add(CreateSkippedReportItem(
                        archiveName,
                        "ArchiveCapExceeded",
                        $"ZIP archive rejected: exceeded maximum decompressed size limit ({maxZipUncompressedBytes} bytes)."));
                    return;
                }
                catch (Exception ex)
                {
                    reportItems.Add(CreateSkippedReportItem(
                        displayPath,
                        "ArchiveCapExceeded",
                        $"ZIP archive rejected: {ex.Message}"));
                    return;
                }

                // Budget the bytes read from the archive: the decoded text has had any BOMs removed.
                totalUncompressedBytes += entryBytes;
                if (totalUncompressedBytes > maxZipUncompressedBytes)
                {
                    reportItems.Add(CreateSkippedReportItem(
                        archiveName,
                        "ArchiveCapExceeded",
                        $"ZIP archive rejected: exceeded maximum decompressed size limit ({maxZipUncompressedBytes} bytes)."));
                    return;
                }

                extractedEntries.Add((displayPath, content));
            }

            if (extractedEntries.Count == 0)
            {
                reportItems.Add(CreateSkippedReportItem(
                    archiveName,
                    "EmptyArchive",
                    "No .yml or .yaml Sigma rule files were found inside the ZIP archive."));
                return;
            }

            // Phase 2: Deterministic compatibility validation in archive path order.
            foreach (var (displayPath, content) in extractedEntries.OrderBy(e => e.DisplayPath, StringComparer.OrdinalIgnoreCase))
            {
                ValidateAndCollectYamlDocuments(displayPath, content, builtInIds, batchExternalIds, routing, acceptedRules, reportItems);
            }
        }
    }

    private static bool ContainsPathTraversal(string rawPath)
    {
        if (string.IsNullOrEmpty(rawPath))
        {
            return false;
        }

        if (rawPath.Contains('\0', StringComparison.Ordinal) || rawPath.Contains(':', StringComparison.Ordinal))
        {
            return true;
        }

        string normalized = rawPath.Replace('\\', '/');
        if (normalized.StartsWith('/'))
        {
            return true;
        }

        foreach (string segment in normalized.Split('/'))
        {
            if (segment == "..")
            {
                return true;
            }
        }

        // Belt-and-suspenders full-path containment check against a synthetic root.
        string syntheticRoot = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "tum_sigma_zip_guard"));
        string prefix = syntheticRoot.EndsWith(Path.DirectorySeparatorChar)
            ? syntheticRoot
            : syntheticRoot + Path.DirectorySeparatorChar;
        string combined = Path.GetFullPath(Path.Combine(syntheticRoot, normalized));
        return !combined.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(combined, syntheticRoot, StringComparison.OrdinalIgnoreCase);
    }

    private SigmaExternalLoadReport FinalizeImportReport(
        List<SigmaExternalRuleReportItemDto> reportItems,
        SigmaExternalLoadReport? rebuild = null)
    {
        var currentRules = _sigmaEngine.GetRules();
        var report = BuildExternalLoadReport(
            "import",
            ResolveExternalRulesDirectory(),
            reportItems,
            currentRules,
            _sigmaEngine.GetLogsourceRouting());
        if (rebuild != null)
        {
            // Aggregate counts must use the same routing as the per-rule placements from the rebuild.
            report = report with { BucketCounts = rebuild.BucketCounts };
        }

        _lastExternalLoadReport = report;
        LogExternalLoadReportSummary(report);
        return report;
    }

    private SigmaExternalLoadReport BuildExternalLoadReport(
        string trigger,
        string? externalDirectory,
        IReadOnlyList<SigmaExternalRuleReportItemDto> items,
        IReadOnlyList<SigmaRule> activeEngineRules,
        SigmaLogsourceRoutingConfig routing)
    {
        int loaded = items.Count(i => string.Equals(i.Status, "loaded", StringComparison.Ordinal));
        int loadedWithWarnings = items.Count(i => string.Equals(i.Status, "loaded-with-warnings", StringComparison.Ordinal));
        int skipped = items.Count(i => string.Equals(i.Status, "skipped", StringComparison.Ordinal));

        return new SigmaExternalLoadReport
        {
            HasRun = true,
            Trigger = trigger,
            LoadedAtUtc = DateTimeOffset.UtcNow,
            ExternalDirectory = externalDirectory,
            TotalEvaluated = items.Count,
            LoadedCount = loaded,
            LoadedWithWarningsCount = loadedWithWarnings,
            SkippedCount = skipped,
            ActiveRuleCount = _sigmaEngine.ActiveRuleCount,
            TotalRuleCount = activeEngineRules.Count,
            BucketCounts = ComputeBucketCounts(activeEngineRules, routing),
            KnownLogsource = BuildKnownLogsourceDto(),
            Rules = items
        };
    }

    private void LogExternalLoadReportSummary(SigmaExternalLoadReport report)
    {
        _logger.LogInformation(
            "External Sigma rule {Trigger} summary: evaluated={Evaluated}, loaded={Loaded}, loadedWithWarnings={LoadedWithWarnings}, skipped={Skipped}, activeRules={ActiveRules}, totalRules={TotalRules}",
            report.Trigger,
            report.TotalEvaluated,
            report.LoadedCount,
            report.LoadedWithWarningsCount,
            report.SkippedCount,
            report.ActiveRuleCount,
            report.TotalRuleCount);

        foreach (var item in report.Rules)
        {
            if (string.Equals(item.Status, "skipped", StringComparison.Ordinal))
            {
                _logger.LogWarning(
                    "External Sigma rule skipped [{SkipCode}] '{SourceFile}' ({RuleId}): {Reason}",
                    SigmaLogText.Sanitize(item.SkipCode),
                    SigmaLogText.Sanitize(item.SourceFile),
                    SigmaLogText.Sanitize(item.RuleId),
                    SigmaLogText.Sanitize(item.SkipReason));
            }
            else if (item.Warnings.Count > 0)
            {
                _logger.LogWarning(
                    "External Sigma rule loaded with {WarningCount} warning(s) '{Title}' ({RuleId}) into bucket '{Bucket}': {Warnings}",
                    item.Warnings.Count,
                    SigmaLogText.Sanitize(item.Title),
                    SigmaLogText.Sanitize(item.RuleId),
                    SigmaLogText.Sanitize(item.Bucket),
                    SigmaLogText.Sanitize(string.Join("; ", item.Warnings.Select(w => $"[{w.Code}] {w.Message}"))));
            }
        }
    }

    private static Dictionary<string, int> ComputeBucketCounts(
        IReadOnlyList<SigmaRule> rules,
        SigmaLogsourceRoutingConfig? routing)
    {
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in rules)
        {
            if (rule.Correlation != null) continue;
            var (_, bucketKey, _, _, _) = SigmaLogsourceBucket.Classify(rule.LogSource, routing);
            counts[bucketKey] = counts.TryGetValue(bucketKey, out int existing) ? existing + 1 : 1;
        }
        return counts;
    }

    private static SigmaKnownLogsourceContractDto BuildKnownLogsourceDto() => new()
    {
        Products = SigmaDecoderLogsourceContract.KnownProducts,
        Services = SigmaDecoderLogsourceContract.KnownServices,
        Categories = SigmaDecoderLogsourceContract.KnownCategories
    };

    private static SigmaExternalRuleReportItemDto CreateSkippedReportItem(string sourceFile, string skipCode, string skipReason) => new()
    {
        SourceFile = sourceFile,
        Status = "skipped",
        SkipCode = skipCode,
        SkipReason = skipReason
    };

    private static SigmaExternalRuleReportItemDto ToReportItemDto(SigmaRuleCompatibilityResult result) => new()
    {
        SourceFile = result.SourceFile,
        RuleId = result.RuleId,
        Title = result.Title,
        Author = result.Author,
        License = result.License,
        LogSourceProduct = result.LogSourceProduct,
        LogSourceService = result.LogSourceService,
        LogSourceCategory = result.LogSourceCategory,
        Bucket = result.Bucket,
        Status = result.Status switch
        {
            SigmaRuleCompatibilityStatus.Loaded => "loaded",
            SigmaRuleCompatibilityStatus.LoadedWithWarnings => "loaded-with-warnings",
            _ => "skipped"
        },
        SkipCode = result.SkipCode,
        SkipReason = result.SkipReason,
        Warnings = result.Warnings.Select(w => new SigmaRuleCompatibilityWarningDto
        {
            Code = w.Code,
            Message = w.Message
        }).ToArray()
    };

    private string GetRuleStatesFilePath()
    {
        return Path.Combine(ResolveStorageDirectory(), RuleStatesFileName);
    }

    private string GetCustomRuleFilePath(string ruleId)
    {
        string customDir = Path.GetFullPath(GetCustomRulesDirectory());
        string safeId = SanitizeRuleIdForFileName(ruleId);
        string candidate = Path.GetFullPath(Path.Combine(customDir, $"{safeId}.yml"));
        string prefix = customDir.EndsWith(Path.DirectorySeparatorChar)
            ? customDir
            : customDir + Path.DirectorySeparatorChar;

        if (!candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Resolved custom rule file path escaped the custom_rules directory.");
        }

        return candidate;
    }

    private static string SanitizeRuleIdForFileName(string ruleId)
    {
        string trimmed = (ruleId ?? string.Empty).Trim();
        var sb = new StringBuilder(trimmed.Length);
        bool modified = false;

        foreach (char c in trimmed)
        {
            if (char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_')
            {
                sb.Append(c);
            }
            else
            {
                sb.Append('_');
                modified = true;
            }
        }

        string cleaned = sb.ToString();
        if (string.IsNullOrEmpty(cleaned) || cleaned.Length > 100 || modified)
        {
            string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(trimmed)))[..12].ToLowerInvariant();
            string prefix = cleaned.Length > 80 ? cleaned[..80] : cleaned;
            return string.IsNullOrEmpty(prefix) ? $"rule_{hash}" : $"{prefix}_{hash}";
        }

        return cleaned;
    }

    private static string SerializeRuleToYaml(SigmaRule rule)
    {
        var sb = new StringBuilder();
        sb.Append("title: ").AppendLine(FormatYamlRootScalar(rule.Title));
        sb.Append("id: ").AppendLine(FormatYamlRootScalar(rule.Id));
        if (!string.IsNullOrWhiteSpace(rule.Name))
        {
            sb.Append("name: ").AppendLine(FormatYamlRootScalar(rule.Name));
        }
        sb.Append("status: ").AppendLine(FormatYamlRootScalar(string.IsNullOrWhiteSpace(rule.Status) ? "stable" : rule.Status));

        if (!string.IsNullOrWhiteSpace(rule.Description))
        {
            sb.Append("description: ").AppendLine(FormatYamlRootScalar(rule.Description));
        }

        if (!string.IsNullOrWhiteSpace(rule.Author))
        {
            sb.Append("author: ").AppendLine(FormatYamlRootScalar(rule.Author));
        }

        if (!string.IsNullOrWhiteSpace(rule.License))
        {
            sb.Append("license: ").AppendLine(FormatYamlRootScalar(rule.License));
        }

        if (rule.References.Count > 0)
        {
            sb.AppendLine("references:");
            foreach (var reference in rule.References)
            {
                if (!string.IsNullOrWhiteSpace(reference))
                {
                    sb.Append("  - ").AppendLine(FormatYamlScalar(reference));
                }
            }
        }

        sb.Append("level: ").AppendLine(rule.Level.ToString().ToLowerInvariant());

        if (rule.Tags.Count > 0)
        {
            sb.AppendLine("tags:");
            foreach (var tag in rule.Tags)
            {
                if (!string.IsNullOrWhiteSpace(tag))
                {
                    sb.Append("  - ").AppendLine(FormatYamlScalar(tag));
                }
            }
        }

        if (rule.LogSource != null &&
            (!string.IsNullOrWhiteSpace(rule.LogSource.Category) ||
             !string.IsNullOrWhiteSpace(rule.LogSource.Product) ||
             !string.IsNullOrWhiteSpace(rule.LogSource.Service)))
        {
            sb.AppendLine("logsource:");
            if (!string.IsNullOrWhiteSpace(rule.LogSource.Category))
            {
                sb.Append("  category: ").AppendLine(FormatYamlScalar(rule.LogSource.Category));
            }
            if (!string.IsNullOrWhiteSpace(rule.LogSource.Product))
            {
                sb.Append("  product: ").AppendLine(FormatYamlScalar(rule.LogSource.Product));
            }
            if (!string.IsNullOrWhiteSpace(rule.LogSource.Service))
            {
                sb.Append("  service: ").AppendLine(FormatYamlScalar(rule.LogSource.Service));
            }
        }

        if (rule.Correlation != null)
        {
            AppendCorrelationYaml(sb, rule.Correlation);
            AppendFalsePositivesYaml(sb, rule);
            return sb.ToString();
        }

        sb.AppendLine("detection:");
        foreach (var selection in rule.Selections)
        {
            sb.Append("  ").Append(selection.Key).AppendLine(":");
            foreach (var field in selection.Value)
            {
                if (field.Value.Any(IsLossyAsPlainScalar))
                {
                    // An empty, space-padded or boundary-quoted comparison value would be trimmed (or unquoted) by the scalar reader, so
                    // the whole field is written as a quoted flow list, which the reader decodes exactly.
                    sb.Append("    ").Append(field.Key).Append(": [")
                        .Append(string.Join(", ", field.Value.Select(v => "'" + v.Replace("\r", " ").Replace("\n", " ").Replace("'", "''") + "'")))
                        .AppendLine("]");
                }
                else if (field.Value.Count == 1)
                {
                    sb.Append("    ").Append(field.Key).Append(": ").AppendLine(FormatYamlScalar(field.Value[0]));
                }
                else
                {
                    sb.Append("    ").Append(field.Key).AppendLine(":");
                    foreach (var val in field.Value)
                    {
                        sb.Append("      - ").AppendLine(FormatYamlScalar(val));
                    }
                }
            }
        }

        string condition = string.IsNullOrWhiteSpace(rule.Condition)
            ? "selection"
            : rule.Condition.Replace("\r", " ").Replace("\n", " ").Trim();
        sb.Append("  condition: ").AppendLine(condition);
        AppendFalsePositivesYaml(sb, rule);
        return sb.ToString();
    }

    private static void AppendFalsePositivesYaml(StringBuilder sb, SigmaRule rule)
    {
        if (rule.FalsePositives.Count > 0)
        {
            sb.AppendLine("falsepositives:");
            foreach (var fp in rule.FalsePositives)
            {
                if (!string.IsNullOrWhiteSpace(fp))
                {
                    sb.Append("  - ").AppendLine(FormatYamlScalar(fp));
                }
            }
        }
    }

    private static void AppendCorrelationYaml(StringBuilder sb, SigmaCorrelation correlation)
    {
        sb.AppendLine("correlation:");
        sb.Append("  type: ").AppendLine(correlation.Type switch
        {
            SigmaCorrelationType.ValueCount => "value_count",
            SigmaCorrelationType.Temporal => "temporal",
            SigmaCorrelationType.TemporalOrdered => "temporal_ordered",
            _ => "event_count"
        });
        sb.AppendLine("  rules:");
        foreach (var reference in correlation.Rules)
        {
            sb.Append("    - ").AppendLine(FormatYamlScalar(reference));
        }

        if (correlation.GroupBy.Count > 0)
        {
            sb.AppendLine("  group-by:");
            foreach (var field in correlation.GroupBy)
            {
                sb.Append("    - ").AppendLine(FormatYamlScalar(field));
            }
        }

        sb.Append("  timespan: ").AppendLine(FormatSigmaTimespan(correlation.Timespan));
        if (!string.IsNullOrWhiteSpace(correlation.Field))
        {
            sb.Append("  field: ").AppendLine(FormatYamlScalar(correlation.Field));
        }

        sb.Append("  generate: ").AppendLine(correlation.Generate ? "true" : "false");
        var c = correlation.Condition;
        if (!c.Gt.HasValue && !c.Gte.HasValue && !c.Eq.HasValue && !c.Lt.HasValue && !c.Lte.HasValue)
        {
            return; // temporal correlations carry no count condition
        }

        sb.AppendLine("  condition:");
        if (c.Gt.HasValue) sb.Append("    gt: ").AppendLine(c.Gt.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (c.Gte.HasValue) sb.Append("    gte: ").AppendLine(c.Gte.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (c.Eq.HasValue) sb.Append("    eq: ").AppendLine(c.Eq.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (c.Lt.HasValue) sb.Append("    lt: ").AppendLine(c.Lt.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (c.Lte.HasValue) sb.Append("    lte: ").AppendLine(c.Lte.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>Largest whole Sigma unit (d, h, m, s) that represents the timespan exactly.</summary>
    private static string FormatSigmaTimespan(TimeSpan span)
    {
        long seconds = (long)span.TotalSeconds;
        if (seconds % 86400 == 0) return $"{seconds / 86400}d";
        if (seconds % 3600 == 0) return $"{seconds / 3600}h";
        if (seconds % 60 == 0) return $"{seconds / 60}m";
        return $"{seconds}s";
    }

    private static void ConfirmFileAbsent(string path)
    {
        // An exact-path probe, so a folder that can be searched but not listed still confirms a missing file. A folder
        // that cannot be searched fails the probe with an access error (not "not found"), which keeps the rule live.
        try
        {
            File.GetAttributes(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return; // the file or its folder is confirmed missing
        }

        throw new IOException($"The rule file '{Path.GetFileName(path)}' exists but could not be accessed.");
    }

    /// <summary>
    /// Encoder paired with <c>SigmaRuleParser.DecodeRootScalar</c> for root-level fields.
    /// Invariant: the model value is DATA, never YAML syntax. Text holding an apostrophe, or starting or ending with a
    /// double quote, is therefore always double-quoted with backslash and double quote escaped (so a literal boundary
    /// quote survives a save and reload); every other value uses the plain scalar form.
    /// </summary>
    private static string FormatYamlRootScalar(string? value)
    {
        string singleLine = (value ?? string.Empty).Replace("\r", " ").Replace("\n", " ").Trim();
        if (singleLine.Contains('\'') || singleLine.StartsWith('"') || singleLine.EndsWith('"'))
        {
            return "\"" + singleLine.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }

        return FormatYamlScalar(value);
    }

    // A value with a literal boundary quote would be written as YAML quoting syntax and lose that quote on reload.
    private static bool IsLossyAsPlainScalar(string value)
        => value.Length == 0 || !string.Equals(value, value.Trim(), StringComparison.Ordinal) ||
           value[0] is '"' or '\'' || value[^1] is '"' or '\'';

    private static string FormatYamlScalar(string? value)
    {
        string singleLine = (value ?? string.Empty).Replace("\r", " ").Replace("\n", " ").Trim();
        if (singleLine.Length == 0)
        {
            return "''";
        }

        if (singleLine.StartsWith('\'') || singleLine.EndsWith('\'') ||
            singleLine.StartsWith('"') || singleLine.EndsWith('"'))
        {
            return singleLine;
        }

        // The rule reader decodes quotes by trimming them (no '' escape), so a value holding an apostrophe is written
        // double-quoted to survive a save and reload; the comment stripper keeps a '#' inside the quotes.
        if (singleLine.Contains('\'') && !singleLine.Contains('"'))
        {
            return $"\"{singleLine}\"";
        }

        return $"'{singleLine}'";
    }

    private UploadSigmaRulesResponse BuildUploadResponse(
        List<SigmaRuleImportedItemDto> imported,
        List<SigmaRuleImportErrorDto> errors)
    {
        return new UploadSigmaRulesResponse
        {
            ImportedCount = imported.Count,
            FailedCount = errors.Count,
            ActiveRuleCount = _sigmaEngine.ActiveRuleCount,
            Imported = imported,
            Errors = errors
        };
    }

    private sealed class ZipBudgetExceededException(string message) : InvalidOperationException(message);

    private static string ReadBoundedArchiveText(
        Stream stream,
        long maxEntryBytes,
        ref long archiveTotalBytes,
        long maxArchiveBytes)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        long entryRead = 0;
        long remainingArchive = Math.Max(0, maxArchiveBytes - archiveTotalBytes);
        long effectiveLimit = Math.Min(maxEntryBytes, remainingArchive);
        int bytesRead;

        while ((bytesRead = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, Math.Max(1, effectiveLimit - entryRead + 1)))) > 0)
        {
            entryRead += bytesRead;
            archiveTotalBytes += bytesRead;
            if (archiveTotalBytes > maxArchiveBytes)
            {
                throw new ZipBudgetExceededException(
                    $"ZIP archive exceeded maximum decompressed size limit ({maxArchiveBytes / (1024 * 1024)} MB).");
            }

            if (entryRead > maxEntryBytes)
            {
                throw new InvalidOperationException($"Rule file exceeds maximum allowed size of {maxEntryBytes / 1024} KB.");
            }

            ms.Write(buffer, 0, bytesRead);
        }

        return Encoding.UTF8.GetString(ms.ToArray()).TrimStart('\uFEFF');
    }

    private static string ReadBoundedText(Stream stream, long maxBytes)
        => ReadBoundedText(stream, maxBytes, out _);

    internal static string ReadBoundedText(Stream stream, long maxBytes, out long totalRead)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        totalRead = 0;
        int bytesRead;

        // Read at most one byte past the limit: enough to tell an exact fit from an overflow.
        while ((bytesRead = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, Math.Max(1, maxBytes - totalRead + 1)))) > 0)
        {
            totalRead += bytesRead;
            if (totalRead > maxBytes)
            {
                throw new InvalidOperationException($"Rule file exceeds maximum allowed size of {maxBytes / 1024} KB.");
            }
            ms.Write(buffer, 0, bytesRead);
        }

        return Encoding.UTF8.GetString(ms.ToArray()).TrimStart('\uFEFF');
    }

    public string? ResolveRulesDirectory()
    {
        string configured = _options.RulesDirectory;
        if (Path.IsPathRooted(configured) && Directory.Exists(configured))
        {
            return configured;
        }

        var searchRoots = new[]
        {
            Directory.GetCurrentDirectory(),
            AppContext.BaseDirectory,
            AppDomain.CurrentDomain.BaseDirectory
        };

        foreach (var root in searchRoots)
        {
            if (string.IsNullOrEmpty(root)) continue;

            var dir = new DirectoryInfo(root);
            while (dir != null)
            {
                string candidate = Path.Combine(dir.FullName, configured);
                if (Directory.Exists(candidate))
                {
                    return candidate;
                }
                dir = dir.Parent;
            }
        }

        return null;
    }
}
