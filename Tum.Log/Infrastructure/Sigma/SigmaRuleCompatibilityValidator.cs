// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>Outcome of compatibility validation for a single Sigma rule.</summary>
    public enum SigmaRuleCompatibilityStatus
    {
        Loaded = 0,
        LoadedWithWarnings = 1,
        Skipped = 2
    }

    /// <summary>A non-fatal compatibility or provenance warning recorded for a loaded Sigma rule.</summary>
    public sealed record SigmaCompatibilityWarning(string Code, string Message);

    /// <summary>Detailed validation result for a single external Sigma rule document.</summary>
    public sealed record SigmaRuleCompatibilityResult
    {
        public string SourceFile { get; init; } = string.Empty;
        public string RuleId { get; init; } = string.Empty;
        public string Title { get; init; } = string.Empty;
        public string? Author { get; init; }
        public string? License { get; init; }
        public string? LogSourceProduct { get; init; }
        public string? LogSourceService { get; init; }
        public string? LogSourceCategory { get; init; }
        public string Bucket { get; init; } = "global";
        public SigmaRuleCompatibilityStatus Status { get; init; } = SigmaRuleCompatibilityStatus.Skipped;
        public string? SkipCode { get; init; }
        public string? SkipReason { get; init; }
        public IReadOnlyList<SigmaCompatibilityWarning> Warnings { get; init; } = Array.Empty<SigmaCompatibilityWarning>();
        public SigmaRule? Rule { get; init; }
    }

    /// <summary>
    /// Validates external Sigma YAML rules against the native <see cref="SigmaRuleEngine"/> contract:
    /// checks field mappings, value modifiers, condition syntax, ReDoS/regex safety, decoder logsource
    /// coverage, missing metadata fields, restricted provenance tags, and DRL-1.1 attribution.
    /// </summary>
    public static class SigmaRuleCompatibilityValidator
    {
        public const int MaxRegexPatternLength = 2048;
        public const int MaxRegexQuantifierBound = 200;

        /// <summary>Short probe timeout used during validation to catch catastrophic backtracking before loading.</summary>
        private static readonly TimeSpan ValidationProbeTimeout = TimeSpan.FromMilliseconds(25);
        private static readonly TimeSpan ValidationSlowProbeThreshold = TimeSpan.FromMilliseconds(20);

        private static readonly string[] RedosProbes =
        [
            new string('a', 40) + "!",
            new string('0', 40) + "!",
            new string(' ', 40) + "!",
            string.Concat(Enumerable.Repeat("ab", 30)) + "!",
            new string('a', 2000) + "!"
        ];

        private static readonly HashSet<string> RestrictedProvenanceTags = new(StringComparer.OrdinalIgnoreCase)
        {
            "tum.provenance.ai-suggested",
            "tum.provenance.purple-synthesized"
        };

        private static readonly Regex SigmaHqMarkerRegex = new(
            @"github\.com/SigmaHQ|\bSigmaHQ\b",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(100));

        /// <summary>
        /// Parses and validates a single Sigma YAML document and returns a structured compatibility report.
        /// Never throws for malformed or incompatible rule definitions; errors are reported as <see cref="SigmaRuleCompatibilityStatus.Skipped"/>.
        /// </summary>
        public static SigmaRuleCompatibilityResult ValidateYaml(
            string sourceFile,
            string yamlDocument,
            IReadOnlySet<string>? builtInRuleIds = null,
            IReadOnlySet<string>? existingExternalRuleIds = null,
            SigmaLogsourceRoutingConfig? routing = null)
        {
            string safeSource = string.IsNullOrWhiteSpace(sourceFile) ? "(unknown)" : sourceFile;
            if (string.IsNullOrWhiteSpace(yamlDocument))
            {
                return Skipped(safeSource, string.Empty, string.Empty, null, "ParseError", "YAML document is empty.");
            }

            SigmaRule rule;
            SigmaYamlParseMetadata metadata;
            try
            {
                (rule, metadata) = SigmaRuleParser.ParseYamlWithMetadata(yamlDocument);
            }
            catch (Exception ex)
            {
                return Skipped(safeSource, string.Empty, string.Empty, null, "ParseError", $"Failed to parse Sigma YAML: {ex.Message}");
            }

            var warnings = new List<SigmaCompatibilityWarning>();

            // Assign a deterministic ID when omitted so repeated scans, imports, and reloads are idempotent.
            if (!metadata.HasExplicitId)
            {
                rule.Id = BuildDeterministicExternalId(yamlDocument);
                warnings.Add(new SigmaCompatibilityWarning(
                    "MissingField",
                    $"Rule is missing explicit 'id'; assigned deterministic ID '{rule.Id}'."));
            }

            var (isGlobal, bucketKey, normProd, normSvc, normCat) = SigmaLogsourceIndex<object>.Classify(rule.LogSource, routing);

            if (!metadata.HasTitle || string.IsNullOrWhiteSpace(rule.Title))
            {
                return Skipped(safeSource, rule.Id, string.Empty, rule, "MissingTitle", "Rule is missing a required 'title' field.", bucketKey, normProd, normSvc, normCat, warnings);
            }

            // Preserve existing provenance gate: AI-suggested / purple-synthesized rules cannot bypass the staged-disabled gate.
            if (rule.Tags.Any(t => RestrictedProvenanceTags.Contains(t)))
            {
                return Skipped(
                    safeSource,
                    rule.Id,
                    rule.Title,
                    rule,
                    "RestrictedProvenance",
                    "External rule carries a restricted AI/purple provenance tag and cannot be loaded enabled via the external loader.",
                    bucketKey,
                    normProd,
                    normSvc,
                    normCat,
                    warnings);
            }

            // Deterministic ID collision resolution: built-in rules always win; duplicates in the same external batch skip.
            if (builtInRuleIds != null && builtInRuleIds.Contains(rule.Id))
            {
                return Skipped(
                    safeSource,
                    rule.Id,
                    rule.Title,
                    rule,
                    "IdCollision",
                    $"Rule ID '{rule.Id}' collides with a built-in rule; built-in rules take precedence.",
                    bucketKey,
                    normProd,
                    normSvc,
                    normCat,
                    warnings);
            }

            if (existingExternalRuleIds != null && existingExternalRuleIds.Contains(rule.Id))
            {
                return Skipped(
                    safeSource,
                    rule.Id,
                    rule.Title,
                    rule,
                    "IdCollision",
                    $"Rule ID '{rule.Id}' collides with an earlier external rule in the same load batch.",
                    bucketKey,
                    normProd,
                    normSvc,
                    normCat,
                    warnings);
            }

            if (rule.Selections.Count == 0 && rule.Correlation == null)
            {
                return Skipped(
                    safeSource,
                    rule.Id,
                    rule.Title,
                    rule,
                    "MissingDetection",
                    "Rule has neither a 'detection' selection block nor a 'correlation' block.",
                    bucketKey,
                    normProd,
                    normSvc,
                    normCat,
                    warnings);
            }

            // Validate correlation rules
            if (rule.Correlation != null)
            {
                string? corrProblem = SigmaCorrelationParser.Validate(rule.Correlation);
                if (corrProblem != null)
                {
                    return Skipped(safeSource, rule.Id, rule.Title, rule, "UnsupportedFeature", $"Invalid correlation rule: {corrProblem}.", bucketKey, normProd, normSvc, normCat, warnings);
                }
            }
            else
            {
                // Keyword-only selectors (e.g. 'keywords:') map to PayloadSanitized|contains via SigmaFieldMap.

                // Validate selections, fields, modifiers, values, and regex safety
                foreach (var (selectorName, fields) in rule.Selections)
                {
                    if (fields == null || fields.Count == 0)
                    {
                        return Skipped(
                            safeSource,
                            rule.Id,
                            rule.Title,
                            rule,
                            "UnsupportedFeature",
                            $"Detection selector '{selectorName}' has no field criteria (empty or unsupported YAML structure).",
                            bucketKey,
                            normProd,
                            normSvc,
                            normCat,
                            warnings);
                    }

                    foreach (var (fieldWithModifiers, values) in fields)
                    {
                        if (values == null || values.Count == 0)
                        {
                            return Skipped(
                                safeSource,
                                rule.Id,
                                rule.Title,
                                rule,
                                "UnsupportedFeature",
                                $"Field '{fieldWithModifiers}' in selector '{selectorName}' has no comparison values.",
                                bucketKey,
                                normProd,
                                normSvc,
                                normCat,
                                warnings);
                        }

                        string[] parts = fieldWithModifiers.Split('|');
                        string fieldName = parts[0].Trim();

                        // Check modifiers first so unsupported modifiers report clearly even if paired with any field.
                        var modParts = string.IsNullOrEmpty(fieldName)
                            && !parts.Skip(1).Any(m => m.Trim().ToLowerInvariant() is "contains" or "startswith" or "endswith" or "re" or "cidr")
                            ? parts.Skip(1).Prepend("contains")
                            : parts.Skip(1);
                        if (!SigmaModifiers.TryParse(modParts, out var modifiers, out string? modifierError))
                        {
                            return Skipped(
                                safeSource,
                                rule.Id,
                                rule.Title,
                                rule,
                                "UnsupportedModifier",
                                $"Field '{fieldWithModifiers}' uses unsupported or conflicting modifier: {modifierError}.",
                                bucketKey,
                                normProd,
                                normSvc,
                                normCat,
                                warnings);
                        }

                        if (!SigmaFieldMap.TryResolve(fieldName, out string mappedProperty))
                        {
                            return Skipped(
                                safeSource,
                                rule.Id,
                                rule.Title,
                                rule,
                                "UnmappedField",
                                $"Detection field '{fieldName}' is not mapped in SigmaFieldMap.",
                                bucketKey,
                                normProd,
                                normSvc,
                                normCat,
                                warnings);
                        }

                        if (!SigmaFieldMap.TryResolveStatic(fieldName, out _))
                        {
                            warnings.Add(new SigmaCompatibilityWarning(
                                "DynamicAttributeFallback",
                                $"Detection field '{fieldName}' is not statically mapped; falling back to dynamic Attributes['{fieldName.Trim()}']."));
                        }

                        bool isNumericField = string.Equals(mappedProperty, nameof(Tum.Trust.Security.Core.Models.Logging.TumLogEntry.StatusCode), StringComparison.Ordinal);

                        foreach (string rawVal in values)
                        {
                            var expanded = modifiers.ExpandValue(rawVal).ToList();
                            if (expanded.Count == 0)
                            {
                                return Skipped(
                                    safeSource,
                                    rule.Id,
                                    rule.Title,
                                    rule,
                                    "UnsupportedFeature",
                                    $"Value '{rawVal}' for '{fieldWithModifiers}' cannot be expanded (empty base64offset or exceeds max windash positions).",
                                    bucketKey,
                                    normProd,
                                    normSvc,
                                    normCat,
                                    warnings);
                            }

                            if (isNumericField)
                            {
                                if (modifiers.Match != SigmaMatch.Exact)
                                {
                                    return Skipped(
                                        safeSource,
                                        rule.Id,
                                        rule.Title,
                                        rule,
                                        "UnsupportedModifier",
                                        $"Modifier '{modifiers.Match}' is not supported on numeric field '{fieldName}'.",
                                        bucketKey,
                                        normProd,
                                        normSvc,
                                        normCat,
                                        warnings);
                                }

                                foreach (string variant in expanded)
                                {
                                    if (!int.TryParse(variant, NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
                                    {
                                        return Skipped(
                                            safeSource,
                                            rule.Id,
                                            rule.Title,
                                            rule,
                                            "UnsupportedFeature",
                                            $"Numeric field '{fieldName}' received non-integer value '{variant}'.",
                                            bucketKey,
                                            normProd,
                                            normSvc,
                                            normCat,
                                            warnings);
                                    }
                                }
                            }
                            else if (modifiers.Match == SigmaMatch.Cidr)
                            {
                                foreach (string variant in expanded)
                                {
                                    if (!IPNetwork.TryParse(variant.Trim(), out _))
                                    {
                                        return Skipped(
                                            safeSource,
                                            rule.Id,
                                            rule.Title,
                                            rule,
                                            "UnsupportedFeature",
                                            $"Invalid CIDR network '{variant}' on field '{fieldName}'.",
                                            bucketKey,
                                            normProd,
                                            normSvc,
                                            normCat,
                                            warnings);
                                    }
                                }
                            }
                            else if (modifiers.Match == SigmaMatch.Regex)
                            {
                                foreach (string variant in expanded)
                                {
                                    var regexCheck = ValidateRegexSafety(variant);
                                    if (!regexCheck.IsAccepted)
                                    {
                                        return Skipped(
                                            safeSource,
                                            rule.Id,
                                            rule.Title,
                                            rule,
                                            regexCheck.SkipCode!,
                                            regexCheck.Reason!,
                                            bucketKey,
                                            normProd,
                                            normSvc,
                                            normCat,
                                            warnings);
                                    }

                                    if (regexCheck.Warning != null)
                                    {
                                        warnings.Add(regexCheck.Warning);
                                    }
                                }
                            }
                        }
                    }
                }

                // Validate condition syntax (detect common SigmaHQ features not supported by the native expression engine)
                // The model defaults an absent condition to 'selection', so only a declared, non-empty condition counts.
                if (!metadata.HasCondition || string.IsNullOrWhiteSpace(rule.Condition))
                {
                    return Skipped(safeSource, rule.Id, rule.Title, rule, "UnsupportedFeature", "Detection block is missing a valid 'condition' expression.", bucketKey, normProd, normSvc, normCat, warnings);
                }

                string cond = rule.Condition.Trim();
                if (cond.Contains('|', StringComparison.Ordinal))
                {
                    return Skipped(safeSource, rule.Id, rule.Title, rule, "UnsupportedFeature", $"Detection condition '{cond}' uses aggregation pipe syntax ('|'), which is not supported by the expression engine (use Sigma v2 correlation rules instead).", bucketKey, normProd, normSvc, normCat, warnings);
                }

                // 'near' is also a legal selector name; the sandbox compile below rejects any misuse of such a selector.
                bool usesNearOperator = cond
                    .Split(new[] { ' ', '\t', '\r', '\n', '(', ')' }, StringSplitOptions.RemoveEmptyEntries)
                    .Any(t => string.Equals(t, "near", StringComparison.OrdinalIgnoreCase)
                        && !rule.Selections.Keys.Contains(t, StringComparer.OrdinalIgnoreCase));
                if (usesNearOperator)
                {
                    return Skipped(safeSource, rule.Id, rule.Title, rule, "UnsupportedFeature", $"Detection condition '{cond}' uses 'near' operator, which is not supported.", bucketKey, normProd, normSvc, normCat, warnings);
                }

                if (!SigmaConditionQuantifierExpander.TryExpand(cond, rule.Selections.Keys, out _))
                {
                    return Skipped(safeSource, rule.Id, rule.Title, rule, "UnsupportedFeature", $"Detection condition '{cond}' uses unsupported quantifier selector syntax ('of').", bucketKey, normProd, normSvc, normCat, warnings);
                }
            }

            // Final proof: compile the rule inside an isolated sandbox engine
            var sandbox = new SigmaRuleEngine();
            try
            {
                sandbox.RegisterRule(rule);
            }
            catch (Exception ex)
            {
                return Skipped(safeSource, rule.Id, rule.Title, rule, "CompilationFailed", $"Sandbox compilation failed: {ex.Message}", bucketKey, normProd, normSvc, normCat, warnings);
            }

            if (sandbox.GetRules().Count == 0)
            {
                return Skipped(
                    safeSource,
                    rule.Id,
                    rule.Title,
                    rule,
                    "CompilationFailed",
                    $"Rule failed to compile in the Sigma engine (check condition '{rule.Condition}' and selector references).",
                    bucketKey,
                    normProd,
                    normSvc,
                    normCat,
                    warnings);
            }

            // Non-fatal compatibility & governance warnings
            CollectNonFatalWarnings(yamlDocument, rule, metadata, isGlobal, normProd, normSvc, normCat, warnings);

            rule.Source = "external";

            var status = warnings.Count > 0
                ? SigmaRuleCompatibilityStatus.LoadedWithWarnings
                : SigmaRuleCompatibilityStatus.Loaded;

            return new SigmaRuleCompatibilityResult
            {
                SourceFile = safeSource,
                RuleId = rule.Id,
                Title = rule.Title,
                Author = rule.Author,
                License = rule.License,
                LogSourceProduct = normProd,
                LogSourceService = normSvc,
                LogSourceCategory = normCat,
                Bucket = bucketKey,
                Status = status,
                Warnings = warnings,
                Rule = rule
            };
        }

        /// <summary>
        /// Checks a regex pattern against the engine's ReDoS guard: syntax, length cap, static catastrophic-backtracking
        /// detection, <see cref="RegexOptions.NonBacktracking"/> compatibility, and bounded adversarial probe evaluation.
        /// </summary>
        public static (bool IsAccepted, string? SkipCode, string? Reason, SigmaCompatibilityWarning? Warning) ValidateRegexSafety(string pattern)
            => ValidateRegexSafety(pattern, Stopwatch.GetTimestamp);

        internal static (bool IsAccepted, string? SkipCode, string? Reason, SigmaCompatibilityWarning? Warning) ValidateRegexSafety(string pattern, Func<long> timestamp)
        {
            if (string.IsNullOrEmpty(pattern))
            {
                return (false, "InvalidRegex", "Regular expression pattern cannot be empty.", null);
            }

            if (pattern.Length > MaxRegexPatternLength)
            {
                return (false, "UnsafeRegex", $"Regular expression exceeds maximum safe length ({MaxRegexPatternLength} characters).", null);
            }

            if (!SigmaModifiers.TryCreateRegex(pattern, out var compiled, out string? syntaxError))
            {
                return (false, "InvalidRegex", syntaxError ?? $"Invalid regular expression '{pattern}'.", null);
            }

            if (TryDetectUnsafeBacktrackingPattern(pattern, out string? staticReason))
            {
                return (false, "UnsafeRegex", $"Rejected potentially catastrophic regular expression '{pattern}': {staticReason}", null);
            }

            // Probe under a tight timeout so overlapping alternations like (a|a)+$ or (a|aa)+$ are rejected before loading.
            Regex probeRegex;
            try
            {
                probeRegex = new Regex(pattern, RegexOptions.CultureInvariant, ValidationProbeTimeout);
            }
            catch (ArgumentException ex)
            {
                return (false, "InvalidRegex", $"Invalid regular expression '{pattern}': {ex.Message}", null);
            }

            foreach (string probe in RedosProbes)
            {
                // A single slow run can be scheduler jitter on a loaded host; only reject when the probe stays slow on a retry.
                // Genuine catastrophic backtracking still hits the probe timeout on the first run.
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    long started = timestamp();
                    try
                    {
                        _ = probeRegex.IsMatch(probe);
                    }
                    catch (RegexMatchTimeoutException)
                    {
                        // A single 25 ms timeout can occur under OS scheduler contention on CI runners;
                        // retry once before rejecting, while genuine catastrophic backtracking times out again.
                        if (attempt == 1)
                        {
                            return (false, "UnsafeRegex", $"Regular expression '{pattern}' timed out during ReDoS safety probe (catastrophic backtracking).", null);
                        }

                        continue;
                    }

                    if (Stopwatch.GetElapsedTime(started, timestamp()) <= ValidationSlowProbeThreshold)
                    {
                        break;
                    }

                    if (attempt == 1)
                    {
                        return (false, "UnsafeRegex", $"Regular expression '{pattern}' exceeded ReDoS safety probe budget ({ValidationSlowProbeThreshold.TotalMilliseconds:0} ms).", null);
                    }
                }
            }

            // Compatibility classification only: every accepted pattern is matched at runtime by the backtracking engine
            // under SigmaModifiers.RegexTimeout. Patterns that a linear-time engine could not run (lookarounds,
            // backreferences) additionally carry a warning; a clean result is not a linear-time guarantee.
            try
            {
                _ = new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, ValidationProbeTimeout);
                return (true, null, null, null);
            }
            catch (NotSupportedException)
            {
                // Still keep compiled reference validated above.
                _ = compiled;
                return (
                    true,
                    null,
                    null,
                    new SigmaCompatibilityWarning(
                        "RegexBacktrackingFallback",
                        $"Regular expression '{pattern}' uses constructs unsupported by NonBacktracking (e.g., lookaround or backreference) and will run under the engine's {SigmaModifiers.RegexTimeout.TotalMilliseconds:0} ms timeout guard."));
            }
            catch (Exception ex)
            {
                return (false, "UnsafeRegex", $"Regular expression '{pattern}' failed NonBacktracking safety check: {ex.Message}", null);
            }
        }

        /// <summary>
        /// Recomputes the logsource coverage warnings (<c>EmptyLogsource</c>, <c>UnmappedLogsource</c>) of an accepted rule
        /// under <paramref name="routing"/>, so a report can follow the routing the engine finally published.
        /// </summary>
        public static IReadOnlyList<SigmaCompatibilityWarning> GetLogsourceWarnings(SigmaRule rule, SigmaLogsourceRoutingConfig? routing)
        {
            ArgumentNullException.ThrowIfNull(rule);
            var (isGlobal, _, prod, svc, cat) = SigmaLogsourceIndex<object>.Classify(rule.LogSource, routing);
            var warnings = new List<SigmaCompatibilityWarning>();
            CollectLogsourceWarnings(isGlobal, prod, svc, cat, warnings);
            return warnings;
        }

        private static void CollectLogsourceWarnings(
            bool isGlobalBucket,
            string? normProd,
            string? normSvc,
            string? normCat,
            List<SigmaCompatibilityWarning> warnings)
        {
            if (normProd == null && normSvc == null && normCat == null)
            {
                warnings.Add(new SigmaCompatibilityWarning(
                    "EmptyLogsource",
                    "Rule specifies no logsource (product/service/category); placed in the Global Bucket and evaluated against all logs."));
            }
            else
            {
                if (normProd != null && !isGlobalBucket && !SigmaDecoderLogsourceContract.IsKnownProduct(normProd))
                {
                    warnings.Add(new SigmaCompatibilityWarning(
                        "UnmappedLogsource",
                        $"logsource.product '{normProd}' is not emitted by any built-in decoder (known products: {string.Join(", ", SigmaDecoderLogsourceContract.KnownProducts)})."));
                }

                if (normSvc != null && !SigmaDecoderLogsourceContract.IsKnownService(normSvc))
                {
                    warnings.Add(new SigmaCompatibilityWarning(
                        "UnmappedLogsource",
                        $"logsource.service '{normSvc}' is not emitted by any built-in decoder (known services: {string.Join(", ", SigmaDecoderLogsourceContract.KnownServices)})."));
                }

                if (normCat != null && !SigmaDecoderLogsourceContract.IsKnownCategory(normCat))
                {
                    warnings.Add(new SigmaCompatibilityWarning(
                        "UnmappedLogsource",
                        $"logsource.category '{normCat}' is not emitted by any built-in decoder (known categories: {string.Join(", ", SigmaDecoderLogsourceContract.KnownCategories)})."));
                }
            }
        }

        private static void CollectNonFatalWarnings(
            string rawYaml,
            SigmaRule rule,
            SigmaYamlParseMetadata metadata,
            bool isGlobalBucket,
            string? normProd,
            string? normSvc,
            string? normCat,
            List<SigmaCompatibilityWarning> warnings)
        {
            // 1. Logsource coverage against known decoder contract
            CollectLogsourceWarnings(isGlobalBucket, normProd, normSvc, normCat, warnings);

            // 2. Missing recommended metadata fields
            if (!metadata.HasDescription)
            {
                warnings.Add(new SigmaCompatibilityWarning("MissingField", "Rule is missing recommended metadata field 'description'."));
            }

            if (!metadata.HasLevel)
            {
                warnings.Add(new SigmaCompatibilityWarning("MissingField", "Rule is missing 'level'; defaulted to 'medium'."));
            }

            if (!metadata.HasStatus)
            {
                warnings.Add(new SigmaCompatibilityWarning("MissingField", "Rule is missing 'status'; defaulted to 'stable'."));
            }

            if (metadata.HasTimeframe && rule.Correlation == null)
            {
                warnings.Add(new SigmaCompatibilityWarning(
                    "UnsupportedFeatureWarning",
                    "Detection rule declares 'timeframe', which is ignored on stateless detection rules (use Sigma v2 correlation rules for windowed matching)."));
            }

            // 3. DRL-1.1 attribution & provenance preservation (warn, never crash)
            if (!metadata.HasAuthor || string.IsNullOrWhiteSpace(rule.Author))
            {
                warnings.Add(new SigmaCompatibilityWarning(
                    "MissingAttribution",
                    "Rule is missing 'author' attribution (DRL-1.1 requires preserving author attribution for external Sigma rules)."));
            }

            if (!metadata.HasReferences || rule.References.Count == 0)
            {
                warnings.Add(new SigmaCompatibilityWarning(
                    "MissingAttribution",
                    "Rule is missing 'references' attribution (recommended for DRL-1.1 provenance traceability)."));
            }

            bool mentionsSigmaHq = SigmaHqMarkerRegex.IsMatch(rawYaml) ||
                                   rule.References.Any(r => SigmaHqMarkerRegex.IsMatch(r));
            bool hasDrlLicense = string.Equals(rule.License?.Trim(), "DRL-1.1", StringComparison.OrdinalIgnoreCase);
            if (mentionsSigmaHq && !hasDrlLicense)
            {
                warnings.Add(new SigmaCompatibilityWarning(
                    "LicenseAttribution",
                    "SigmaHQ-referenced external rule does not declare 'license: DRL-1.1'."));
            }
            else if (!metadata.HasLicense)
            {
                warnings.Add(new SigmaCompatibilityWarning(
                    "LicenseAttribution",
                    "Rule does not declare a 'license' field (e.g., 'DRL-1.1')."));
            }
        }

        /// <summary>True for <c>.*.*</c>, <c>.+.+</c>, <c>.*.+</c> or <c>.+.*</c> starting at <paramref name="index"/>.</summary>
        private static bool StartsAdjacentWildcards(string pattern, int index)
            => index + 3 < pattern.Length
                && pattern[index] == '.' && pattern[index + 1] is '*' or '+'
                && pattern[index + 2] == '.' && pattern[index + 3] is '*' or '+';

        private static bool TryDetectUnsafeBacktrackingPattern(string pattern, out string? reason)
        {
            reason = null;

            const string adjacentWildcards = "adjacent unbounded wildcards can cause polynomial/exponential backtracking.";
            bool inCharClass = false;
            var groupHasRepeatingQuantifier = new Stack<bool>();
            var groupHasAlternation = new Stack<bool>();

            for (int i = 0; i < pattern.Length; i++)
            {
                char c = pattern[i];
                if (c == '\\')
                {
                    i++; // skip escaped char
                    if (!inCharClass && StartsAdjacentWildcards(pattern, i))
                    {
                        reason = adjacentWildcards;
                        return true;
                    }
                    continue;
                }

                if (inCharClass)
                {
                    if (c == ']')
                    {
                        inCharClass = false;
                    }
                    continue;
                }

                if (StartsAdjacentWildcards(pattern, i))
                {
                    reason = adjacentWildcards;
                    return true;
                }

                if (c == '[')
                {
                    inCharClass = true;
                    continue;
                }

                if (c == '(')
                {
                    groupHasRepeatingQuantifier.Push(false);
                    groupHasAlternation.Push(false);
                    continue;
                }

                if (c == '|' && groupHasAlternation.Count > 0)
                {
                    groupHasAlternation.Pop();
                    groupHasAlternation.Push(true);
                    continue;
                }

                if (c == ')' && groupHasRepeatingQuantifier.Count > 0)
                {
                    bool innerHadQuantifier = groupHasRepeatingQuantifier.Pop();
                    bool innerHadAlternation = groupHasAlternation.Pop();

                    int nextIdx = i + 1;
                    bool outerRepeats = TryReadQuantifier(pattern, ref nextIdx, out bool excessiveOuter, out string? boundReason);
                    if (excessiveOuter)
                    {
                        reason = boundReason;
                        return true;
                    }

                    if (outerRepeats)
                    {
                        if (innerHadQuantifier)
                        {
                            reason = "nested repeating quantifiers (e.g., '(a+)+') can cause catastrophic ReDoS backtracking.";
                            return true;
                        }

                        if (innerHadAlternation)
                        {
                            // Propagate to parent; alternation under repetition is checked by runtime probes and flagged if nested.
                            if (groupHasRepeatingQuantifier.Count > 0)
                            {
                                groupHasRepeatingQuantifier.Pop();
                                groupHasRepeatingQuantifier.Push(true);
                            }
                        }
                        else if (groupHasRepeatingQuantifier.Count > 0)
                        {
                            groupHasRepeatingQuantifier.Pop();
                            groupHasRepeatingQuantifier.Push(true);
                        }

                        i = nextIdx - 1;
                    }
                    else if (innerHadQuantifier && groupHasRepeatingQuantifier.Count > 0)
                    {
                        // Propagate inner quantifier up to enclosing group (e.g. '((a+))+')
                        groupHasRepeatingQuantifier.Pop();
                        groupHasRepeatingQuantifier.Push(true);
                    }

                    continue;
                }

                if (c is '+' or '*' or '{')
                {
                    int qIdx = i;
                    bool repeats = TryReadQuantifier(pattern, ref qIdx, out bool excessive, out string? boundReason);
                    if (excessive)
                    {
                        reason = boundReason;
                        return true;
                    }

                    if (repeats)
                    {
                        if (groupHasRepeatingQuantifier.Count > 0)
                        {
                            groupHasRepeatingQuantifier.Pop();
                            groupHasRepeatingQuantifier.Push(true);
                        }
                        i = qIdx - 1;
                    }
                }
            }

            return false;
        }

        private static bool TryReadQuantifier(string pattern, ref int index, out bool excessiveBound, out string? reason)
        {
            excessiveBound = false;
            reason = null;

            if (index >= pattern.Length)
            {
                return false;
            }

            char c = pattern[index];
            if (c is '+' or '*')
            {
                index++;
                if (index < pattern.Length && pattern[index] is '?' or '+')
                {
                    index++;
                }
                return true;
            }

            if (c == '{')
            {
                int close = pattern.IndexOf('}', index + 1);
                if (close > index + 1)
                {
                    string body = pattern.Substring(index + 1, close - index - 1);
                    string[] parts = body.Split(',');
                    if (parts.Length is 1 or 2 &&
                        int.TryParse(parts[0].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int min))
                    {
                        int? max = null;
                        bool valid = true;
                        if (parts.Length == 2)
                        {
                            string second = parts[1].Trim();
                            if (second.Length > 0)
                            {
                                if (int.TryParse(second, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedMax))
                                {
                                    max = parsedMax;
                                }
                                else
                                {
                                    valid = false;
                                }
                            }
                        }
                        else
                        {
                            max = min;
                        }

                        if (valid)
                        {
                            index = close + 1;
                            if (index < pattern.Length && pattern[index] is '?' or '+')
                            {
                                index++;
                            }

                            if (min > MaxRegexQuantifierBound || (max.HasValue && max.Value > MaxRegexQuantifierBound))
                            {
                                excessiveBound = true;
                                reason = $"quantifier '{{{body}}}' exceeds maximum safe repetition bound ({MaxRegexQuantifierBound}).";
                                return true;
                            }

                            // Only a quantifier that leaves a choice of repeat counts can backtrack: {0,1}, {1,1} and an exact
                            // count such as {2} match one fixed shape, so they are not repeating.
                            return !max.HasValue || (max.Value > 1 && max.Value != min);
                        }
                    }
                }
            }

            return false;
        }

        private static string BuildDeterministicExternalId(string yamlDocument)
        {
            string canonical = yamlDocument.Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
            return $"ext-{Convert.ToHexString(hash)[..16].ToLowerInvariant()}";
        }

        private static SigmaRuleCompatibilityResult Skipped(
            string sourceFile,
            string ruleId,
            string title,
            SigmaRule? rule,
            string skipCode,
            string skipReason,
            string bucket = "global",
            string? product = null,
            string? service = null,
            string? category = null,
            IReadOnlyList<SigmaCompatibilityWarning>? warnings = null)
        {
            return new SigmaRuleCompatibilityResult
            {
                SourceFile = sourceFile,
                RuleId = ruleId,
                Title = title,
                Author = rule?.Author,
                License = rule?.License,
                LogSourceProduct = product,
                LogSourceService = service,
                LogSourceCategory = category,
                Bucket = bucket,
                Status = SigmaRuleCompatibilityStatus.Skipped,
                SkipCode = skipCode,
                SkipReason = skipReason,
                Warnings = warnings ?? Array.Empty<SigmaCompatibilityWarning>(),
                Rule = null
            };
        }
    }
}
