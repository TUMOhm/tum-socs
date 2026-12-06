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
                .ToArray();

            foreach (var file in yamlFiles)
            {
                try
                {
                    string yaml = File.ReadAllText(file);
                    var rule = SigmaRuleParser.ParseYaml(yaml);
                    rule.Source = "standard";
                    rule.Enabled = true;
                    _sigmaEngine.RegisterRule(rule);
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
                    _sigmaEngine.RegisterRule(rule);
                    loadedCount++;
                    _logger.LogDebug("Loaded persisted custom Sigma rule '{Title}' ({Id}) from {File}", rule.Title, rule.Id, Path.GetFileName(file));
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to load persisted custom Sigma rule file: {File}", file);
                }
            }
        }

        // 3. Apply persisted enabled/disabled state overrides from {storageDir}/rule_states.json
        var savedStates = ReadRuleStatesUnderLock();
        foreach (var kvp in savedStates)
        {
            _sigmaEngine.SetRuleEnabled(kvp.Key, kvp.Value);
        }

        _logger.LogInformation(
            "Successfully compiled {LoadedCount} Sigma detection rules (Active: {ActiveCount}, Total: {TotalCount})",
            loadedCount,
            _sigmaEngine.ActiveRuleCount,
            _sigmaEngine.GetRules().Count);

        return loadedCount;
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
    private IReadOnlyList<TumLogEntry> LoadBenignBaseline()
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

    public bool SetRuleEnabled(string ruleId, bool enabled)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return false;
        }

        string trimmedId = ruleId.Trim();
        if (!_sigmaEngine.SetRuleEnabled(trimmedId, enabled))
        {
            return false;
        }

        UpdateRuleStatePersistence(trimmedId, enabled, removeOnlyIfPresent: false);
        return true;
    }

    public bool DeleteRule(string ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return false;
        }

        string trimmedId = ruleId.Trim();
        if (!_sigmaEngine.RemoveRule(trimmedId))
        {
            return false;
        }

        lock (_fileLock)
        {
            try
            {
                string customFilePath = GetCustomRuleFilePath(trimmedId);
                if (File.Exists(customFilePath))
                {
                    File.Delete(customFilePath);
                }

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
                _logger.LogWarning(ex, "Removed Sigma rule '{RuleId}' from engine, but failed to clean up disk artifact.", SigmaLogText.Sanitize(trimmedId));
            }
        }

        return true;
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
                string content = ReadBoundedText(entryStream, MaxSingleRuleFileBytes);
                totalUncompressed += Encoding.UTF8.GetByteCount(content);
                if (totalUncompressed > MaxZipTotalUncompressedBytes)
                {
                    errors.Add(new SigmaRuleImportErrorDto
                    {
                        SourceFile = archiveName,
                        Error = $"ZIP archive exceeded maximum decompressed size limit ({MaxZipTotalUncompressedBytes / (1024 * 1024)} MB)."
                    });
                    break;
                }

                ImportTextRules(displayPath, content, isJson: entryExt == ".json", imported, errors);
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
        sb.Append("title: ").AppendLine(FormatYamlScalar(rule.Title));
        sb.Append("id: ").AppendLine(FormatYamlScalar(rule.Id));
        if (!string.IsNullOrWhiteSpace(rule.Name))
        {
            sb.Append("name: ").AppendLine(FormatYamlScalar(rule.Name));
        }
        sb.Append("status: ").AppendLine(FormatYamlScalar(string.IsNullOrWhiteSpace(rule.Status) ? "stable" : rule.Status));

        if (!string.IsNullOrWhiteSpace(rule.Description))
        {
            sb.Append("description: ").AppendLine(FormatYamlScalar(rule.Description));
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
                if (field.Value.Count == 1)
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

    private static string ReadBoundedText(Stream stream, long maxBytes)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        long totalRead = 0;
        int bytesRead;

        while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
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
