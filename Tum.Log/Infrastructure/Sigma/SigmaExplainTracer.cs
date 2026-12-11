// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Strictly off-hot-path 4-stage Sigma sandbox tracer and dry-run configuration impact evaluator.
    /// Never invoked by production ingestion (<see cref="SigmaRuleEngine.Evaluate"/>) and never mutates
    /// live engine snapshots, correlation windows, or durable storage.
    /// </summary>
    public static class SigmaExplainTracer
    {
        public const int DefaultMaxRules = 100;
        public const int HardMaxRules = 200;
        public const int MaxValuePreviewLength = 200;
        public const int MaxRegexMatchPreviewLength = 120;
        public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(3);

        private static long _totalTraceInvocations;

        /// <summary>
        /// Monotonic invocation counter incremented exclusively by off-hot-path sandbox trace calls.
        /// Used by architecture and regression tests to assert that production ingestion never triggers tracing.
        /// </summary>
        public static long TotalTraceInvocations => Volatile.Read(ref _totalTraceInvocations);

        // Curated high-confidence synonym allowlist (no fuzzy/Levenshtein guessing).
        // A suggestion is only emitted when the canonical target actually exists in loaded Sigma rules
        // and passes SigmaLogsourceRoutingConfig 1-hop validation.
        private static readonly Dictionary<string, string> ProductSynonyms = new(StringComparer.Ordinal)
        {
            ["k8s"] = "kubernetes",
            ["kube"] = "kubernetes",
            ["win"] = "windows",
            ["mswindows"] = "windows",
            ["ms-windows"] = "windows",
            ["win32"] = "windows",
            ["httpd"] = "apache",
            ["apache2"] = "apache",
            ["openresty"] = "nginx"
        };

        private static readonly Dictionary<string, string> ServiceSynonyms = new(StringComparer.Ordinal)
        {
            ["kube_api"] = "kube-apiserver",
            ["kubeapi"] = "kube-apiserver",
            ["openssh"] = "sshd",
            ["ssh"] = "sshd",
            ["pwsh"] = "powershell",
            ["microsoft-windows-sysmon"] = "sysmon",
            ["microsoft-windows-security-auditing"] = "security",
            ["microsoft-windows-powershell"] = "powershell"
        };

        private static readonly Dictionary<string, string> CategorySynonyms = new(StringComparer.Ordinal)
        {
            ["proc_creation"] = "process_creation",
            ["process_create"] = "process_creation",
            ["web"] = "webserver",
            ["http"] = "webserver",
            ["fw"] = "firewall",
            ["net_connection"] = "network_connection"
        };

        /// <summary>
        /// Executes Stages 2–4 of the Sigma sandbox trace off the hot path with bounded rule count and wall-clock budget.
        /// </summary>
        public static SigmaEngineTraceResult Trace(
            TumLogEntry entry,
            IReadOnlyList<SigmaRule> rules,
            SigmaLogsourceRoutingConfig routing,
            SigmaEngineRuntimeMode runtimeMode,
            SigmaLogsourceRoutingLimits? routingLimits = null,
            string? ruleIdFilter = null,
            int maxRules = DefaultMaxRules,
            TimeSpan? timeout = null,
            Func<string, string>? valueSanitizer = null,
            CancellationToken cancellationToken = default)
            => TraceCore(entry, rules, routing, runtimeMode, routingLimits, ruleIdFilter,
                Math.Clamp(maxRules <= 0 ? DefaultMaxRules : maxRules, 1, HardMaxRules),
                timeout, valueSanitizer, cancellationToken);

        private static SigmaEngineTraceResult TraceCore(
            TumLogEntry entry,
            IReadOnlyList<SigmaRule> rules,
            SigmaLogsourceRoutingConfig routing,
            SigmaEngineRuntimeMode runtimeMode,
            SigmaLogsourceRoutingLimits? routingLimits,
            string? ruleIdFilter,
            int ruleCap,
            TimeSpan? timeout,
            Func<string, string>? valueSanitizer,
            CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(entry);
            ArgumentNullException.ThrowIfNull(rules);
            ArgumentNullException.ThrowIfNull(routing);
            ArgumentNullException.ThrowIfNull(runtimeMode);

            Interlocked.Increment(ref _totalTraceInvocations);

            var sw = Stopwatch.StartNew();
            TimeSpan budget = timeout ?? DefaultTimeout;
            if (budget < TimeSpan.Zero)
            {
                budget = TimeSpan.Zero;
            }

            var effectiveLimits = routingLimits ?? SigmaLogsourceRoutingLimits.Default;

            // Correlation rules have no field detection block; trace detection rules only.
            var detectionRules = rules.Where(r => r.Correlation == null).ToList();
            var index = SigmaLogsourceIndex<SigmaRule>.Build(detectionRules, r => r.LogSource, routing);
            var globalSet = new HashSet<SigmaRule>(index.GlobalBucket, ReferenceEqualityComparer.Instance);

            bool hasEntryTags = SigmaLogsourceIndex<SigmaRule>.TryGetEntryLogSource(
                entry,
                out string? rawProd,
                out string? rawSvc,
                out string? rawCat);

            string? resolvedProd = index.ResolveSingleTag(rawProd, out string? normProd, out bool prodAliased);
            string? resolvedSvc = index.ResolveSingleTag(rawSvc, out string? normSvc, out bool svcAliased);
            string? resolvedCat = index.ResolveSingleTag(rawCat, out string? normCat, out bool catAliased);

            var appliedAliases = new List<SigmaAppliedAlias>();
            if (prodAliased && normProd != null && resolvedProd != null)
            {
                appliedAliases.Add(new SigmaAppliedAlias { Dimension = "product", From = normProd, To = resolvedProd });
            }
            if (svcAliased && normSvc != null && resolvedSvc != null)
            {
                appliedAliases.Add(new SigmaAppliedAlias { Dimension = "service", From = normSvc, To = resolvedSvc });
            }
            if (catAliased && normCat != null && resolvedCat != null)
            {
                appliedAliases.Add(new SigmaAppliedAlias { Dimension = "category", From = normCat, To = resolvedCat });
            }

            var effectiveMode = runtimeMode.EffectiveMode;
            string routingStrategy;
            List<SigmaRule> indexedCandidates;

            if (effectiveMode is SigmaEvaluationMode.Linear or SigmaEvaluationMode.ForceAuditLinear)
            {
                routingStrategy = "linear_mode";
                indexedCandidates = detectionRules;
            }
            else if (effectiveMode == SigmaEvaluationMode.Hybrid && detectionRules.Count <= runtimeMode.HybridLinearThreshold)
            {
                routingStrategy = "hybrid_below_threshold";
                indexedCandidates = detectionRules;
            }
            else if (hasEntryTags)
            {
                routingStrategy = "indexed";
                indexedCandidates = index.GetCandidates(rawProd, rawSvc, rawCat);
            }
            else
            {
                routingStrategy = "untagged_linear_fallback";
                indexedCandidates = detectionRules;
            }

            var candidateSet = new HashSet<SigmaRule>(indexedCandidates, ReferenceEqualityComparer.Instance);

            var matchedBuckets = new List<string>();
            if (index.GlobalBucket.Length > 0)
            {
                matchedBuckets.Add($"global ({index.GlobalBucket.Length})");
            }
            if (resolvedProd != null && index.ByProduct.TryGetValue(resolvedProd, out var prodRules))
            {
                matchedBuckets.Add($"product:{resolvedProd} ({prodRules.Length})");
            }
            if (resolvedSvc != null && index.ByService.TryGetValue(resolvedSvc, out var svcRules))
            {
                matchedBuckets.Add($"service:{resolvedSvc} ({svcRules.Length})");
            }
            if (resolvedCat != null && index.ByCategory.TryGetValue(resolvedCat, out var catRules))
            {
                matchedBuckets.Add($"category:{resolvedCat} ({catRules.Length})");
            }

            // Determine miss diagnostics and high-confidence alias suggestions.
            var missedReasons = new List<string>();
            var suggestedAliases = new List<SigmaAliasSuggestion>();
            var seenSuggestions = new HashSet<string>(StringComparer.Ordinal);

            CheckDimensionMissAndSuggest(
                "product",
                normProd,
                resolvedProd,
                index.ByProduct,
                ProductSynonyms,
                routing,
                effectiveLimits,
                missedReasons,
                suggestedAliases,
                seenSuggestions);

            CheckDimensionMissAndSuggest(
                "service",
                normSvc,
                resolvedSvc,
                index.ByService,
                ServiceSynonyms,
                routing,
                effectiveLimits,
                missedReasons,
                suggestedAliases,
                seenSuggestions);

            CheckDimensionMissAndSuggest(
                "category",
                normCat,
                resolvedCat,
                index.ByCategory,
                CategorySynonyms,
                routing,
                effectiveLimits,
                missedReasons,
                suggestedAliases,
                seenSuggestions);

            if (suggestedAliases.Count > 0)
            {
                // One alias map serves every dimension (and rule tags), so a suggestion that is valid on its own can
                // still leave the event unrouted. Keep only suggestions that make an intended rule newly eligible.
                string? intendedRuleId = string.IsNullOrWhiteSpace(ruleIdFilter) ? null : ruleIdFilter.Trim();
                var currentCandidates = new HashSet<SigmaRule>(
                    index.GetCandidates(rawProd, rawSvc, rawCat), ReferenceEqualityComparer.Instance);
                suggestedAliases.RemoveAll(s => !AliasRoutesNewRule(
                    s, detectionRules, routing, effectiveLimits, rawProd, rawSvc, rawCat, currentCandidates, intendedRuleId));
            }

            if (!hasEntryTags)
            {
                missedReasons.Add("Event carries no logsource tags (product/service/category); engine falls back to linear evaluation.");
            }

            string? trimmedFilter = string.IsNullOrWhiteSpace(ruleIdFilter) ? null : ruleIdFilter.Trim();
            List<SigmaRule> rulesToTrace;
            if (trimmedFilter != null)
            {
                rulesToTrace = detectionRules
                    .Where(r => string.Equals(r.Id, trimmedFilter, StringComparison.OrdinalIgnoreCase))
                    .ToList();
            }
            else
            {
                rulesToTrace = indexedCandidates;
            }

            ulong presentMask = SigmaFieldBitmask.ComputePresentFieldsMask(entry);
            var presentFields = SigmaFieldBitmask.GetFieldNames(presentMask);

            var ruleTraces = new List<SigmaRuleEvaluationTrace>(Math.Min(Math.Max(rulesToTrace.Count, 1), ruleCap));
            int bitmaskPassed = 0;
            int bitmaskSkipped = 0;
            int evaluatedCount = 0;
            int matchedCount = 0;
            bool truncated = false;
            string? truncatedReason = null;

            if (trimmedFilter != null && rulesToTrace.Count == 0)
            {
                var corrRule = rules.FirstOrDefault(r =>
                    r.Correlation != null && string.Equals(r.Id, trimmedFilter, StringComparison.OrdinalIgnoreCase));
                if (corrRule != null)
                {
                    ruleTraces.Add(new SigmaRuleEvaluationTrace
                    {
                        RuleId = corrRule.Id,
                        RuleTitle = corrRule.Title,
                        Level = corrRule.Level.ToString().ToLowerInvariant(),
                        Enabled = corrRule.Enabled,
                        LogSource = new SigmaLogSourceTags
                        {
                            Product = corrRule.LogSource?.Product,
                            Service = corrRule.LogSource?.Service,
                            Category = corrRule.LogSource?.Category
                        },
                        InGlobalBucket = false,
                        Stage2Matched = false,
                        Evaluated = false,
                        Matched = false,
                        SkippedReason = "correlation_rule",
                        DecidingNode = "Correlation rules aggregate multiple events over time and are not evaluated as single-event detection rules."
                    });
                }
            }

            for (int i = 0; i < rulesToTrace.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (i >= ruleCap)
                {
                    truncated = true;
                    truncatedReason = "max_rules_cap";
                    break;
                }

                if (sw.Elapsed >= budget)
                {
                    truncated = true;
                    truncatedReason = "timeout";
                    break;
                }

                var rule = rulesToTrace[i];
                bool inGlobal = globalSet.Contains(rule);
                bool stage2Matched = candidateSet.Contains(rule);
                string? stage2SkipReason = stage2Matched
                    ? null
                    : DescribeLogsourceMismatch(rule, index, resolvedProd, resolvedSvc, resolvedCat);

                if (!stage2Matched && stage2SkipReason != null && trimmedFilter != null &&
                    !missedReasons.Contains(stage2SkipReason, StringComparer.Ordinal))
                {
                    missedReasons.Add(stage2SkipReason);
                }

                ulong requiredMask = ComputeRuleRequiredMask(rule);
                var requiredFields = SigmaFieldBitmask.GetFieldNames(requiredMask);
                var presentRequired = SigmaFieldBitmask.GetFieldNames(requiredMask & presentMask);
                var missingRequired = SigmaFieldBitmask.GetFieldNames(requiredMask & ~presentMask);
                bool bitmaskOk = (presentMask & requiredMask) == requiredMask;

                var bitmaskTrace = new SigmaRuleBitmaskTrace
                {
                    RequiredFields = requiredFields,
                    PresentRequiredFields = presentRequired,
                    MissingRequiredFields = missingRequired,
                    Passed = bitmaskOk
                };

                if (stage2Matched)
                {
                    if (bitmaskOk)
                    {
                        bitmaskPassed++;
                    }
                    else
                    {
                        bitmaskSkipped++;
                    }
                }

                var ruleTrace = new SigmaRuleEvaluationTrace
                {
                    RuleId = rule.Id,
                    RuleTitle = rule.Title,
                    Level = rule.Level.ToString().ToLowerInvariant(),
                    Enabled = rule.Enabled,
                    LogSource = new SigmaLogSourceTags
                    {
                        Product = rule.LogSource?.Product,
                        Service = rule.LogSource?.Service,
                        Category = rule.LogSource?.Category
                    },
                    InGlobalBucket = inGlobal,
                    Stage2Matched = stage2Matched,
                    Stage2SkipReason = stage2SkipReason,
                    Bitmask = bitmaskTrace
                };

                if (!stage2Matched)
                {
                    ruleTrace.Evaluated = false;
                    ruleTrace.Matched = false;
                    ruleTrace.SkippedReason = "logsource_mismatch";
                    ruleTrace.DecidingNode = stage2SkipReason ?? "Skipped by logsource routing";
                }
                else if (!rule.Enabled)
                {
                    ruleTrace.Evaluated = false;
                    ruleTrace.Matched = false;
                    ruleTrace.SkippedReason = "rule_disabled";
                    ruleTrace.DecidingNode = "Rule is disabled";
                }
                else if (!bitmaskOk)
                {
                    ruleTrace.Evaluated = false;
                    ruleTrace.Matched = false;
                    ruleTrace.SkippedReason = "missing_required_fields";
                    ruleTrace.DecidingNode = $"Missing required fields: {string.Join(", ", missingRequired)}";
                }
                else
                {
                    evaluatedCount++;
                    EvaluateRuleWithTrace(entry, rule, ruleTrace, valueSanitizer);
                    if (ruleTrace.Matched)
                    {
                        matchedCount++;
                    }
                }

                ruleTraces.Add(ruleTrace);
            }

            sw.Stop();

            return new SigmaEngineTraceResult
            {
                LogsourceStage = new SigmaLogsourceTraceStage
                {
                    EffectiveMode = effectiveMode.ToString(),
                    RoutingStrategy = routingStrategy,
                    TotalRuleCount = detectionRules.Count,
                    HybridLinearThreshold = runtimeMode.HybridLinearThreshold,
                    RawLogSource = new SigmaLogSourceTags
                    {
                        Product = normProd,
                        Service = normSvc,
                        Category = normCat
                    },
                    ResolvedLogSource = new SigmaLogSourceTags
                    {
                        Product = resolvedProd,
                        Service = resolvedSvc,
                        Category = resolvedCat
                    },
                    AppliedAliases = appliedAliases,
                    MatchedBuckets = matchedBuckets,
                    GlobalBucketRuleCount = index.GlobalBucket.Length,
                    CandidateRuleCount = indexedCandidates.Count,
                    SkippedByLogsourceCount = Math.Max(0, detectionRules.Count - indexedCandidates.Count),
                    MissedReasons = missedReasons,
                    SuggestedAliases = suggestedAliases
                },
                BitmaskStage = new SigmaBitmaskTraceStage
                {
                    PresentFields = presentFields,
                    CandidateCount = CountCandidates(rulesToTrace, candidateSet),
                    PassedCount = bitmaskPassed,
                    SkippedCount = bitmaskSkipped
                },
                RuleTraces = ruleTraces,
                MatchedRuleCount = matchedCount,
                EvaluatedRuleCount = evaluatedCount,
                Truncated = truncated,
                TruncatedReason = truncatedReason,
                DurationMs = sw.ElapsedMilliseconds
            };
        }

        /// <summary>
        /// Summarizes, with counts only, which scoped logsource bucket <paramref name="entry"/> lands in and which
        /// bitmask-tracked event fields the bucket's enabled rules require but the entry does not carry. Uses the same
        /// logsource index, alias resolution, present-field mask and required-field mask as <see cref="Trace"/>, but
        /// never evaluates rule conditions. Global-bucket rules are counted but excluded from field requirements,
        /// because they apply to every event regardless of the decoder.
        /// </summary>
        public static SigmaBucketFieldSummary SummarizeBucketFieldRequirements(
            TumLogEntry entry,
            IReadOnlyList<SigmaRule> rules,
            SigmaLogsourceRoutingConfig routing,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(entry);
            ArgumentNullException.ThrowIfNull(rules);
            ArgumentNullException.ThrowIfNull(routing);

            var detectionRules = rules.Where(r => r.Correlation == null).ToList();
            var index = SigmaLogsourceIndex<SigmaRule>.Build(detectionRules, r => r.LogSource, routing);
            var globalSet = new HashSet<SigmaRule>(index.GlobalBucket, ReferenceEqualityComparer.Instance);

            bool hasTags = SigmaLogsourceIndex<SigmaRule>.TryGetEntryLogSource(entry, out string? rawProd, out string? rawSvc, out string? rawCat);
            string? resolvedProd = index.ResolveSingleTag(rawProd, out _, out _);
            string? resolvedSvc = index.ResolveSingleTag(rawSvc, out _, out _);
            string? resolvedCat = index.ResolveSingleTag(rawCat, out _, out _);

            var summary = new SigmaBucketFieldSummary
            {
                HasLogsourceTags = hasTags,
                ResolvedLogSource = new SigmaLogSourceTags { Product = resolvedProd, Service = resolvedSvc, Category = resolvedCat },
                TotalRuleCount = detectionRules.Count,
                GlobalBucketRuleCount = index.GlobalBucket.Length
            };

            if (resolvedProd != null && index.ByProduct.TryGetValue(resolvedProd, out var prodRules))
            {
                summary.MatchedBuckets.Add($"product:{resolvedProd} ({prodRules.Length})");
            }
            if (resolvedSvc != null && index.ByService.TryGetValue(resolvedSvc, out var svcRules))
            {
                summary.MatchedBuckets.Add($"service:{resolvedSvc} ({svcRules.Length})");
            }
            if (resolvedCat != null && index.ByCategory.TryGetValue(resolvedCat, out var catRules))
            {
                summary.MatchedBuckets.Add($"category:{resolvedCat} ({catRules.Length})");
            }

            if (!hasTags)
            {
                return summary;
            }

            List<SigmaRule> candidates = index.GetCandidates(rawProd, rawSvc, rawCat);
            summary.CandidateRuleCount = candidates.Count;

            ulong presentMask = SigmaFieldBitmask.ComputePresentFieldsMask(entry);
            var requiredCounts = new Dictionary<string, int>(StringComparer.Ordinal);
            var missingCounts = new Dictionary<string, int>(StringComparer.Ordinal);

            foreach (SigmaRule rule in candidates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (globalSet.Contains(rule))
                {
                    continue;
                }

                summary.ScopedCandidateRuleCount++;
                if (!rule.Enabled)
                {
                    continue;
                }

                summary.EnabledScopedRuleCount++;
                ulong required = ComputeRuleRequiredMask(rule);
                ulong missing = required & ~presentMask;
                if (missing != 0UL)
                {
                    summary.BlockedByMissingFieldsCount++;
                }

                foreach (string name in SigmaFieldBitmask.GetFieldNames(required))
                {
                    requiredCounts[name] = requiredCounts.GetValueOrDefault(name) + 1;
                }

                foreach (string name in SigmaFieldBitmask.GetFieldNames(missing))
                {
                    missingCounts[name] = missingCounts.GetValueOrDefault(name) + 1;
                }
            }

            summary.Fields = requiredCounts
                .Select(kv => new SigmaFieldRequirementCount
                {
                    FieldName = kv.Key,
                    RequiredByRuleCount = kv.Value,
                    MissingForRuleCount = missingCounts.GetValueOrDefault(kv.Key)
                })
                .OrderByDescending(f => f.MissingForRuleCount)
                .ThenByDescending(f => f.RequiredByRuleCount)
                .ThenBy(f => f.FieldName, StringComparer.Ordinal)
                .ToList();

            return summary;
        }

        private static int CountCandidates(List<SigmaRule> rulesToTrace, HashSet<SigmaRule> candidateSet)
        {
            int count = 0;
            for (int i = 0; i < rulesToTrace.Count; i++)
            {
                if (candidateSet.Contains(rulesToTrace[i]))
                {
                    count++;
                }
            }
            return count;
        }

        /// <summary>
        /// Computes a strictly read-only dry-run impact preview comparing current vs proposed routing &amp; mode settings
        /// without persisting or mutating live engine snapshots.
        /// </summary>
        public static SigmaDryRunPreviewResult PreviewConfigImpact(
            IReadOnlyList<SigmaRule> rules,
            SigmaLogsourceRoutingConfig currentRouting,
            SigmaEngineRuntimeMode currentMode,
            SigmaLogsourceRoutingConfig proposedRouting,
            SigmaEngineRuntimeMode proposedMode,
            TumLogEntry? sampleEntry = null,
            TimeSpan? timeout = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(rules);
            ArgumentNullException.ThrowIfNull(currentRouting);
            ArgumentNullException.ThrowIfNull(currentMode);
            ArgumentNullException.ThrowIfNull(proposedRouting);
            ArgumentNullException.ThrowIfNull(proposedMode);

            var detectionRules = rules.Where(r => r.Correlation == null).ToList();
            int enabledCount = detectionRules.Count(r => r.Enabled);

            var beforeIndex = SigmaLogsourceIndex<SigmaRule>.Build(detectionRules, r => r.LogSource, currentRouting);
            var afterIndex = SigmaLogsourceIndex<SigmaRule>.Build(detectionRules, r => r.LogSource, proposedRouting);

            var beforeStats = beforeIndex.GetBucketStats(enabledCount, currentMode.GlobalBucketWarningThreshold);
            var afterStats = afterIndex.GetBucketStats(enabledCount, proposedMode.GlobalBucketWarningThreshold);

            var deltas = ComputeBucketDeltas(beforeStats, afterStats);

            SigmaDryRunEventImpact? eventImpact = null;
            bool truncated = false;
            string? truncatedReason = null;

            if (sampleEntry != null)
            {
                // Every candidate is evaluated on both sides (bounded by the time budget only): a rule-count cap
                // would cut the two candidate lists at different rules and report false match changes.
                var beforeTrace = TraceCore(sampleEntry, detectionRules, currentRouting, currentMode,
                    null, null, int.MaxValue, timeout, null, cancellationToken);
                var afterTrace = TraceCore(sampleEntry, detectionRules, proposedRouting, proposedMode,
                    null, null, int.MaxValue, timeout, null, cancellationToken);

                truncated = beforeTrace.Truncated || afterTrace.Truncated;
                truncatedReason = afterTrace.TruncatedReason ?? beforeTrace.TruncatedReason;

                var beforeMatched = beforeTrace.RuleTraces
                    .Where(r => r.Matched)
                    .ToDictionary(r => r.RuleId, r => r, StringComparer.OrdinalIgnoreCase);

                var afterMatched = afterTrace.RuleTraces
                    .Where(r => r.Matched)
                    .ToDictionary(r => r.RuleId, r => r, StringComparer.OrdinalIgnoreCase);

                var newlyMatched = afterMatched.Values
                    .Where(r => !beforeMatched.ContainsKey(r.RuleId))
                    .Select(r => new SigmaDryRunMatchedRuleSummary
                    {
                        RuleId = r.RuleId,
                        Title = r.RuleTitle,
                        Level = r.Level
                    })
                    .OrderBy(r => r.RuleId, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                var noLongerMatched = beforeMatched.Values
                    .Where(r => !afterMatched.ContainsKey(r.RuleId))
                    .Select(r => new SigmaDryRunMatchedRuleSummary
                    {
                        RuleId = r.RuleId,
                        Title = r.RuleTitle,
                        Level = r.Level
                    })
                    .OrderBy(r => r.RuleId, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                // A timed-out side is partial, so a match diff would be wrong: report bucket counts only.
                eventImpact = truncated ? null : new SigmaDryRunEventImpact
                {
                    CandidateCountBefore = beforeTrace.LogsourceStage.CandidateRuleCount,
                    CandidateCountAfter = afterTrace.LogsourceStage.CandidateRuleCount,
                    MatchedCountBefore = beforeMatched.Count,
                    MatchedCountAfter = afterMatched.Count,
                    NewlyMatchedRules = newlyMatched,
                    NoLongerMatchedRules = noLongerMatched
                };
            }

            return new SigmaDryRunPreviewResult
            {
                Before = beforeStats,
                After = afterStats,
                GlobalBucketDelta = afterStats.GlobalBucketCount - beforeStats.GlobalBucketCount,
                BucketDeltas = deltas,
                EventImpact = eventImpact,
                Truncated = truncated,
                TruncatedReason = truncatedReason
            };
        }

        private static List<SigmaDryRunBucketDelta> ComputeBucketDeltas(SigmaBucketStats before, SigmaBucketStats after)
        {
            var deltas = new List<SigmaDryRunBucketDelta>();

            if (before.GlobalBucketCount != after.GlobalBucketCount)
            {
                deltas.Add(new SigmaDryRunBucketDelta
                {
                    Bucket = "global",
                    BeforeCount = before.GlobalBucketCount,
                    AfterCount = after.GlobalBucketCount,
                    Delta = after.GlobalBucketCount - before.GlobalBucketCount
                });
            }

            AddMapDeltas(deltas, "product", before.ProductBuckets, after.ProductBuckets);
            AddMapDeltas(deltas, "service", before.ServiceBuckets, after.ServiceBuckets);
            AddMapDeltas(deltas, "category", before.CategoryBuckets, after.CategoryBuckets);

            return deltas;
        }

        private static void AddMapDeltas(
            List<SigmaDryRunBucketDelta> deltas,
            string prefix,
            Dictionary<string, int> before,
            Dictionary<string, int> after)
        {
            var keys = new SortedSet<string>(before.Keys, StringComparer.Ordinal);
            foreach (string k in after.Keys) keys.Add(k);

            foreach (string key in keys)
            {
                int b = before.TryGetValue(key, out int bv) ? bv : 0;
                int a = after.TryGetValue(key, out int av) ? av : 0;
                if (b != a)
                {
                    deltas.Add(new SigmaDryRunBucketDelta
                    {
                        Bucket = $"{prefix}:{key}",
                        BeforeCount = b,
                        AfterCount = a,
                        Delta = a - b
                    });
                }
            }
        }

        private static void CheckDimensionMissAndSuggest(
            string dimension,
            string? rawValue,
            string? resolvedValue,
            IReadOnlyDictionary<string, SigmaRule[]> knownBuckets,
            Dictionary<string, string> curatedSynonyms,
            SigmaLogsourceRoutingConfig activeRouting,
            SigmaLogsourceRoutingLimits limits,
            List<string> missedReasons,
            List<SigmaAliasSuggestion> suggestions,
            HashSet<string> seenSuggestions)
        {
            if (rawValue == null || resolvedValue == null)
            {
                return;
            }

            if (knownBuckets.ContainsKey(resolvedValue))
            {
                return;
            }

            // Built-in global product 'tumlog' or configured global products are intentionally in Global Bucket, not a miss.
            if (dimension == "product" &&
                (string.Equals(rawValue, SigmaLogsourceRoutingConfig.BuiltInGlobalProduct, StringComparison.Ordinal) ||
                 activeRouting.GlobalBucketProducts.Contains(resolvedValue, StringComparer.Ordinal)))
            {
                return;
            }

            missedReasons.Add($"No scoped Sigma rules exist for {dimension} '{resolvedValue}'.");

            // Cannot suggest if already aliased or if knownBuckets is empty.
            if (activeRouting.Aliases.ContainsKey(rawValue) || knownBuckets.Count == 0)
            {
                return;
            }

            // Confidence Rule A: exact match after separator stripping (e.g. kube_apiserver -> kube-apiserver, process-creation -> process_creation).
            // Must be unique (unambiguous) among known targets in this dimension.
            string strippedRaw = StripSeparators(rawValue);
            if (strippedRaw.Length > 0)
            {
                string? uniqueNormalizedTarget = null;
                bool ambiguous = false;
                foreach (string known in knownBuckets.Keys)
                {
                    if (string.Equals(StripSeparators(known), strippedRaw, StringComparison.Ordinal))
                    {
                        if (uniqueNormalizedTarget == null)
                        {
                            uniqueNormalizedTarget = known;
                        }
                        else if (!string.Equals(uniqueNormalizedTarget, known, StringComparison.Ordinal))
                        {
                            ambiguous = true;
                            break;
                        }
                    }
                }

                if (!ambiguous &&
                    uniqueNormalizedTarget != null &&
                    !string.Equals(rawValue, uniqueNormalizedTarget, StringComparison.Ordinal) &&
                    CanAddAliasSafely(rawValue, uniqueNormalizedTarget, activeRouting, limits))
                {
                    string sig = $"{dimension}:{rawValue}->{uniqueNormalizedTarget}";
                    if (seenSuggestions.Add(sig))
                    {
                        suggestions.Add(new SigmaAliasSuggestion
                        {
                            Dimension = dimension,
                            From = rawValue,
                            To = uniqueNormalizedTarget,
                            Confidence = "exact_normalized",
                            Reason = $"'{rawValue}' matches known {dimension} '{uniqueNormalizedTarget}' after separator normalization."
                        });
                    }
                    return;
                }
            }

            // Confidence Rule B: small curated synonym allowlist (e.g. k8s/kube -> kubernetes),
            // strictly gated on the target existing in the currently loaded rule corpus.
            if (curatedSynonyms.TryGetValue(rawValue, out string? curatedTarget) &&
                knownBuckets.ContainsKey(curatedTarget) &&
                !string.Equals(rawValue, curatedTarget, StringComparison.Ordinal) &&
                CanAddAliasSafely(rawValue, curatedTarget, activeRouting, limits))
            {
                string sig = $"{dimension}:{rawValue}->{curatedTarget}";
                if (seenSuggestions.Add(sig))
                {
                    suggestions.Add(new SigmaAliasSuggestion
                    {
                        Dimension = dimension,
                        From = rawValue,
                        To = curatedTarget,
                        Confidence = "curated_synonym",
                        Reason = $"'{rawValue}' is a known synonym for loaded {dimension} '{curatedTarget}'."
                    });
                }
            }
        }

        private static bool AliasRoutesNewRule(
            SigmaAliasSuggestion suggestion,
            IReadOnlyList<SigmaRule> detectionRules,
            SigmaLogsourceRoutingConfig activeRouting,
            SigmaLogsourceRoutingLimits limits,
            string? rawProd,
            string? rawSvc,
            string? rawCat,
            HashSet<SigmaRule> currentCandidates,
            string? intendedRuleId)
        {
            var merged = new Dictionary<string, string>(activeRouting.Aliases, StringComparer.Ordinal)
            {
                [suggestion.From] = suggestion.To
            };
            if (!SigmaLogsourceRoutingConfig.TryCreate(merged, activeRouting.GlobalBucketProducts, limits, out var proposed, out _) ||
                proposed == null)
            {
                return false;
            }

            var proposedIndex = SigmaLogsourceIndex<SigmaRule>.Build(detectionRules, r => r.LogSource, proposed);
            foreach (var rule in proposedIndex.GetCandidates(rawProd, rawSvc, rawCat))
            {
                if (!currentCandidates.Contains(rule) &&
                    (intendedRuleId == null || string.Equals(rule.Id, intendedRuleId, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool CanAddAliasSafely(
            string from,
            string to,
            SigmaLogsourceRoutingConfig activeRouting,
            SigmaLogsourceRoutingLimits limits)
        {
            var merged = new Dictionary<string, string>(activeRouting.Aliases, StringComparer.Ordinal)
            {
                [from] = to
            };
            return SigmaLogsourceRoutingConfig.TryCreate(
                merged,
                activeRouting.GlobalBucketProducts,
                limits,
                out _,
                out _);
        }

        private static string StripSeparators(string value)
        {
            var sb = new StringBuilder(value.Length);
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c is '-' or '_' or '.' or ' ')
                {
                    continue;
                }
                sb.Append(char.ToLowerInvariant(c));
            }
            return sb.ToString();
        }

        private static string DescribeLogsourceMismatch(
            SigmaRule rule,
            SigmaLogsourceIndex<SigmaRule> index,
            string? resolvedEntryProd,
            string? resolvedEntrySvc,
            string? resolvedEntryCat)
        {
            string? ruleProd = index.ResolveSingleTag(rule.LogSource?.Product, out _, out _);
            string? ruleSvc = index.ResolveSingleTag(rule.LogSource?.Service, out _, out _);
            string? ruleCat = index.ResolveSingleTag(rule.LogSource?.Category, out _, out _);

            var diffs = new List<string>(3);
            if (ruleProd != null && resolvedEntryProd != null && !string.Equals(ruleProd, resolvedEntryProd, StringComparison.Ordinal))
            {
                diffs.Add($"product (event='{resolvedEntryProd}', rule='{ruleProd}')");
            }
            if (ruleSvc != null && resolvedEntrySvc != null && !string.Equals(ruleSvc, resolvedEntrySvc, StringComparison.Ordinal))
            {
                diffs.Add($"service (event='{resolvedEntrySvc}', rule='{ruleSvc}')");
            }
            if (ruleCat != null && resolvedEntryCat != null && !string.Equals(ruleCat, resolvedEntryCat, StringComparison.Ordinal))
            {
                diffs.Add($"category (event='{resolvedEntryCat}', rule='{ruleCat}')");
            }

            return diffs.Count > 0
                ? $"Logsource mismatch on {string.Join(", ", diffs)}."
                : "Rule was excluded by logsource index routing.";
        }

        private static ulong ComputeRuleRequiredMask(SigmaRule rule)
        {
            if (rule.Selections == null || rule.Selections.Count == 0)
            {
                return 0UL;
            }

            var selectorMasks = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
            foreach (var kvp in rule.Selections)
            {
                ulong mask = 0UL;
                if (kvp.Value != null)
                {
                    foreach (string fieldWithModifier in kvp.Value.Keys)
                    {
                        string fieldName = fieldWithModifier.Split('|')[0].Trim();
                        mask |= SigmaFieldBitmask.GetFieldBitMask(fieldName);
                    }
                }
                selectorMasks[kvp.Key] = mask;
            }

            string condition = string.IsNullOrWhiteSpace(rule.Condition) ? "selection" : rule.Condition.Trim();
            var tokens = TokenizeCondition(condition);
            if (tokens.Count == 0)
            {
                return 0UL;
            }

            int idx = 0;
            if (!TryParseConditionAst(tokens, ref idx, out var ast) || idx != tokens.Count || ast == null)
            {
                return 0UL;
            }

            return ComputeAstRequiredMask(ast, selectorMasks);
        }

        private static ulong ComputeAstRequiredMask(ConditionAstNode node, Dictionary<string, ulong> selectorMasks)
        {
            switch (node.Kind)
            {
                case ConditionAstKind.Selector:
                    return selectorMasks.TryGetValue(node.SelectorName!, out ulong m) ? m : 0UL;
                case ConditionAstKind.Not:
                    return 0UL;
                case ConditionAstKind.And:
                    ulong andMask = 0UL;
                    for (int i = 0; i < node.Children.Count; i++)
                    {
                        andMask |= ComputeAstRequiredMask(node.Children[i], selectorMasks);
                    }
                    return andMask;
                case ConditionAstKind.Or:
                    if (node.Children.Count == 0) return 0UL;
                    ulong orMask = ComputeAstRequiredMask(node.Children[0], selectorMasks);
                    for (int i = 1; i < node.Children.Count; i++)
                    {
                        orMask &= ComputeAstRequiredMask(node.Children[i], selectorMasks);
                    }
                    return orMask;
                default:
                    return 0UL;
            }
        }

        private static void EvaluateRuleWithTrace(
            TumLogEntry entry,
            SigmaRule rule,
            SigmaRuleEvaluationTrace target,
            Func<string, string>? valueSanitizer)
        {
            if (rule.Selections == null || rule.Selections.Count == 0)
            {
                target.Evaluated = false;
                target.Matched = false;
                target.SkippedReason = "invalid_rule";
                target.DecidingNode = "Rule has no detection selections";
                return;
            }

            string condition = string.IsNullOrWhiteSpace(rule.Condition) ? "selection" : rule.Condition.Trim();
            var tokens = TokenizeCondition(condition);
            int idx = 0;
            if (tokens.Count == 0 || !TryParseConditionAst(tokens, ref idx, out var ast) || idx != tokens.Count || ast == null)
            {
                target.Evaluated = false;
                target.Matched = false;
                target.SkippedReason = "invalid_condition";
                target.DecidingNode = $"Unable to parse condition '{condition}'";
                return;
            }

            // Evaluate raw form first (matches SigmaRuleEngine.CompileEvasionResistant semantics).
            var rawSelectors = EvaluateAllSelectors(entry, rule, normalized: false, valueSanitizer);
            var rawTree = EvaluateAstNode(ast, rawSelectors);

            bool hasContains = rule.Selections.Values.Any(f => f != null && f.Keys.Any(k => k.Split('|').Skip(1)
                .Any(m => m.Trim().Equals("contains", StringComparison.OrdinalIgnoreCase))));

            if (!rawTree.Matched && hasContains)
            {
                var normSelectors = EvaluateAllSelectors(entry, rule, normalized: true, valueSanitizer);
                var normTree = EvaluateAstNode(ast, normSelectors);
                if (normTree.Matched)
                {
                    target.Evaluated = true;
                    target.Matched = true;
                    target.MatchedViaNormalized = true;
                    target.Selectors = normSelectors.Values.ToList();
                    target.ConditionTree = normTree;
                    target.DecidingNode = DescribeDecidingNode(normTree, normSelectors, matchedViaNormalized: true);
                    return;
                }
            }

            target.Evaluated = true;
            target.Matched = rawTree.Matched;
            target.MatchedViaNormalized = false;
            target.Selectors = rawSelectors.Values.ToList();
            target.ConditionTree = rawTree;
            target.DecidingNode = DescribeDecidingNode(rawTree, rawSelectors, matchedViaNormalized: false);
        }

        private static Dictionary<string, SigmaSelectorTrace> EvaluateAllSelectors(
            TumLogEntry entry,
            SigmaRule rule,
            bool normalized,
            Func<string, string>? valueSanitizer)
        {
            var result = new Dictionary<string, SigmaSelectorTrace>(StringComparer.OrdinalIgnoreCase);

            foreach (var kvp in rule.Selections)
            {
                string selectorName = kvp.Key;
                var fieldDict = kvp.Value;
                var predicates = new List<SigmaPredicateTrace>();
                bool allFieldsMatched = fieldDict != null && fieldDict.Count > 0;

                if (fieldDict != null)
                {
                    foreach (var fieldKvp in fieldDict)
                    {
                        var predTrace = EvaluateFieldPredicate(entry, fieldKvp.Key, fieldKvp.Value, normalized, valueSanitizer);
                        predicates.Add(predTrace);
                        if (!predTrace.Matched)
                        {
                            allFieldsMatched = false;
                        }
                    }
                }

                result[selectorName] = new SigmaSelectorTrace
                {
                    SelectorName = selectorName,
                    Matched = allFieldsMatched,
                    Predicates = predicates
                };
            }

            return result;
        }

        private static SigmaPredicateTrace EvaluateFieldPredicate(
            TumLogEntry entry,
            string fieldWithModifier,
            List<string>? values,
            bool normalized,
            Func<string, string>? valueSanitizer)
        {
            string[] parts = fieldWithModifier.Split('|');
            string fieldName = parts[0].Trim();
            var rawModifierList = parts.Skip(1).Select(m => m.Trim().ToLowerInvariant()).Where(m => m.Length > 0).ToList();

            bool resolved = SigmaFieldMap.TryResolve(fieldName, out string resolvedField);
            bool modifiersOk = SigmaModifiers.TryParse(parts.Skip(1), out var modifiers, out _);

            bool fieldPresent = false;
            string? actualValue = null;
            if (resolved && SigmaFieldMap.TryGetValue(entry, fieldName, out string? rawVal))
            {
                actualValue = rawVal;
                fieldPresent = rawVal != null;
            }

            string? preview = FormatPreview(actualValue, MaxValuePreviewLength, valueSanitizer);

            var trace = new SigmaPredicateTrace
            {
                Field = fieldWithModifier,
                ResolvedField = resolved ? resolvedField : "(unmapped)",
                MatchKind = modifiersOk ? modifiers.Match.ToString().ToLowerInvariant() : "invalid",
                Modifiers = rawModifierList,
                FieldPresent = fieldPresent,
                ActualValuePreview = preview,
                Matched = false
            };

            if (!resolved || !modifiersOk || values == null || values.Count == 0 || !fieldPresent || actualValue == null)
            {
                return trace;
            }

            bool isNumericField = string.Equals(resolvedField, nameof(TumLogEntry.StatusCode), StringComparison.Ordinal);
            if (isNumericField && modifiers.Match != SigmaMatch.Exact)
            {
                return trace;
            }

            bool overallMatched = modifiers.All;
            string? firstMatchedPattern = null;
            string? firstRegexMatch = null;
            bool anyRegexTimedOut = false;
            bool matchedViaNorm = false;

            foreach (string val in values)
            {
                var variants = modifiers.ExpandValue(val).ToList();
                bool valueMatched = false;

                foreach (string variant in variants)
                {
                    bool variantHit = EvaluateSingleComparison(
                        actualValue,
                        variant,
                        modifiers.Match,
                        isNumericField,
                        normalized,
                        out bool regexTimedOut,
                        out string? regexMatch,
                        out bool usedNormalized);

                    if (regexTimedOut)
                    {
                        anyRegexTimedOut = true;
                    }

                    if (variantHit)
                    {
                        valueMatched = true;
                        firstMatchedPattern ??= val;
                        if (regexMatch != null && firstRegexMatch == null)
                        {
                            firstRegexMatch = FormatPreview(regexMatch, MaxRegexMatchPreviewLength, valueSanitizer);
                        }
                        if (usedNormalized)
                        {
                            matchedViaNorm = true;
                        }
                        break;
                    }
                }

                if (modifiers.All)
                {
                    if (!valueMatched)
                    {
                        overallMatched = false;
                        break;
                    }
                }
                else
                {
                    if (valueMatched)
                    {
                        overallMatched = true;
                        break;
                    }
                }
            }

            trace.Matched = overallMatched;
            trace.MatchedPattern = overallMatched ? firstMatchedPattern : null;
            trace.RegexTimedOut = anyRegexTimedOut;
            trace.RegexMatchValue = overallMatched ? firstRegexMatch : null;
            trace.MatchedViaNormalized = overallMatched && matchedViaNorm;
            return trace;
        }

        private static bool EvaluateSingleComparison(
            string actualValue,
            string pattern,
            SigmaMatch matchKind,
            bool isNumericField,
            bool normalized,
            out bool regexTimedOut,
            out string? regexMatchValue,
            out bool usedNormalized)
        {
            regexTimedOut = false;
            regexMatchValue = null;
            usedNormalized = false;

            if (isNumericField)
            {
                return int.TryParse(actualValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out int actualInt) &&
                       int.TryParse(pattern, NumberStyles.Integer, CultureInfo.InvariantCulture, out int targetInt) &&
                       actualInt == targetInt;
            }

            switch (matchKind)
            {
                case SigmaMatch.Contains:
                {
                    if (!normalized)
                    {
                        return actualValue.Contains(pattern, StringComparison.OrdinalIgnoreCase);
                    }

                    string canonicalPattern = SigmaEvasionNormalizer.Normalize(pattern);
                    if (canonicalPattern.Length > 0 || pattern.Length == 0)
                    {
                        bool hit = SigmaEvasionNormalizer.Normalize(actualValue)
                            .Contains(canonicalPattern, StringComparison.OrdinalIgnoreCase);
                        usedNormalized = hit;
                        return hit;
                    }
                    return actualValue.Contains(pattern, StringComparison.OrdinalIgnoreCase);
                }
                case SigmaMatch.StartsWith:
                    return actualValue.StartsWith(pattern, StringComparison.OrdinalIgnoreCase);
                case SigmaMatch.EndsWith:
                    return actualValue.EndsWith(pattern, StringComparison.OrdinalIgnoreCase);
                case SigmaMatch.Regex:
                {
                    if (!SigmaModifiers.TryCreateRegex(pattern, out var regex, out _))
                    {
                        return false;
                    }
                    try
                    {
                        var m = regex.Match(actualValue);
                        if (m.Success)
                        {
                            regexMatchValue = m.Value;
                            return true;
                        }
                        return false;
                    }
                    catch (RegexMatchTimeoutException)
                    {
                        regexTimedOut = true;
                        return false;
                    }
                }
                case SigmaMatch.Cidr:
                {
                    if (!IPNetwork.TryParse(pattern.Trim(), out var network) ||
                        !IPAddress.TryParse(actualValue.Trim(), out var addr))
                    {
                        return false;
                    }
                    if (addr.IsIPv4MappedToIPv6 && network.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    {
                        addr = addr.MapToIPv4();
                    }
                    return network.Contains(addr);
                }
                default:
                    return string.Equals(actualValue, pattern, StringComparison.OrdinalIgnoreCase);
            }
        }

        private static SigmaConditionNodeTrace EvaluateAstNode(
            ConditionAstNode node,
            Dictionary<string, SigmaSelectorTrace> selectors)
        {
            switch (node.Kind)
            {
                case ConditionAstKind.Selector:
                {
                    bool matched = selectors.TryGetValue(node.SelectorName!, out var sel) && sel.Matched;
                    return new SigmaConditionNodeTrace
                    {
                        NodeType = "selector",
                        Label = node.SelectorName!,
                        SelectorName = node.SelectorName,
                        Matched = matched,
                        Decided = true
                    };
                }
                case ConditionAstKind.Not:
                {
                    var child = EvaluateAstNode(node.Children[0], selectors);
                    child.Decided = true;
                    return new SigmaConditionNodeTrace
                    {
                        NodeType = "not",
                        Label = node.Label,
                        Matched = !child.Matched,
                        Decided = true,
                        Children = new List<SigmaConditionNodeTrace> { child }
                    };
                }
                case ConditionAstKind.And:
                {
                    var children = new List<SigmaConditionNodeTrace>(node.Children.Count);
                    bool overall = true;
                    int decidingIdx = -1;
                    for (int i = 0; i < node.Children.Count; i++)
                    {
                        if (!overall)
                        {
                            children.Add(BuildShortCircuitedNode(node.Children[i]));
                            continue;
                        }

                        var evaluated = EvaluateAstNode(node.Children[i], selectors);
                        children.Add(evaluated);
                        if (!evaluated.Matched)
                        {
                            overall = false;
                            decidingIdx = i;
                        }
                    }

                    for (int i = 0; i < children.Count; i++)
                    {
                        children[i].Decided = overall || i == decidingIdx;
                    }

                    return new SigmaConditionNodeTrace
                    {
                        NodeType = "and",
                        Label = node.Label,
                        Matched = overall,
                        Decided = true,
                        Children = children
                    };
                }
                case ConditionAstKind.Or:
                {
                    var children = new List<SigmaConditionNodeTrace>(node.Children.Count);
                    bool overall = false;
                    int decidingIdx = -1;
                    for (int i = 0; i < node.Children.Count; i++)
                    {
                        if (overall)
                        {
                            children.Add(BuildShortCircuitedNode(node.Children[i]));
                            continue;
                        }

                        var evaluated = EvaluateAstNode(node.Children[i], selectors);
                        children.Add(evaluated);
                        if (evaluated.Matched)
                        {
                            overall = true;
                            decidingIdx = i;
                        }
                    }

                    for (int i = 0; i < children.Count; i++)
                    {
                        children[i].Decided = !overall || i == decidingIdx;
                    }

                    return new SigmaConditionNodeTrace
                    {
                        NodeType = "or",
                        Label = node.Label,
                        Matched = overall,
                        Decided = true,
                        Children = children
                    };
                }
                default:
                    return new SigmaConditionNodeTrace
                    {
                        NodeType = "unknown",
                        Label = node.Label,
                        Matched = false,
                        Decided = true
                    };
            }
        }

        private static SigmaConditionNodeTrace BuildShortCircuitedNode(ConditionAstNode node)
        {
            return new SigmaConditionNodeTrace
            {
                NodeType = node.Kind.ToString().ToLowerInvariant(),
                Label = node.Label,
                SelectorName = node.SelectorName,
                Matched = false,
                ShortCircuited = true,
                Decided = false
            };
        }

        private static string DescribeDecidingNode(
            SigmaConditionNodeTrace root,
            Dictionary<string, SigmaSelectorTrace> selectors,
            bool matchedViaNormalized)
        {
            var leaf = FindPrimaryDecidingLeaf(root);
            string suffix = matchedViaNormalized ? " (via evasion normalization)" : string.Empty;

            if (leaf.NodeType == "not" && leaf.Children.Count > 0)
            {
                var inner = leaf.Children[0];
                return leaf.Matched
                    ? $"{leaf.Label} (excluded condition '{inner.Label}' did not match){suffix}"
                    : $"{leaf.Label} ('{inner.Label}' matched, negating rule to false)";
            }

            if (leaf.SelectorName != null && selectors.TryGetValue(leaf.SelectorName, out var sel))
            {
                if (sel.Matched)
                {
                    return $"{sel.SelectorName} matched{suffix}";
                }

                var failedPred = sel.Predicates.FirstOrDefault(p => !p.Matched);
                if (failedPred != null)
                {
                    if (failedPred.RegexTimedOut)
                    {
                        return $"{sel.SelectorName} failed: {failedPred.Field} regex timed out";
                    }
                    if (!failedPred.FieldPresent)
                    {
                        return $"{sel.SelectorName} failed: field '{failedPred.Field}' absent";
                    }
                    return $"{sel.SelectorName} failed: {failedPred.Field} ({failedPred.MatchKind}) did not match";
                }

                return $"{sel.SelectorName} did not match";
            }

            return root.Matched
                ? $"{root.Label} matched{suffix}"
                : $"{root.Label} evaluated to false";
        }

        private static SigmaConditionNodeTrace FindPrimaryDecidingLeaf(SigmaConditionNodeTrace node)
        {
            if (node.NodeType == "not")
            {
                return node;
            }

            if (node.Children.Count == 0)
            {
                return node;
            }

            // When an AND fails, descend into the deciding false child; when an OR succeeds, descend into the deciding true child.
            foreach (var child in node.Children)
            {
                if (child.Decided && !child.ShortCircuited)
                {
                    if ((node.NodeType == "and" && !node.Matched && !child.Matched) ||
                        (node.NodeType == "or" && node.Matched && child.Matched))
                    {
                        return FindPrimaryDecidingLeaf(child);
                    }
                }
            }

            // Otherwise descend into the first deciding child.
            foreach (var child in node.Children)
            {
                if (child.Decided && !child.ShortCircuited)
                {
                    return FindPrimaryDecidingLeaf(child);
                }
            }

            return node;
        }

        private static string? FormatPreview(string? value, int maxLength, Func<string, string>? sanitizer)
        {
            if (value == null)
            {
                return null;
            }

            string clean = sanitizer != null ? sanitizer(value) : value;
            if (clean.Length <= maxLength)
            {
                return clean;
            }

            return clean[..maxLength] + "...";
        }

        private enum ConditionAstKind { Selector, Not, And, Or }

        private sealed class ConditionAstNode
        {
            public ConditionAstKind Kind { get; init; }
            public string Label { get; init; } = string.Empty;
            public string? SelectorName { get; init; }
            public List<ConditionAstNode> Children { get; init; } = new();
        }

        private static List<string> TokenizeCondition(string condition)
        {
            var tokens = new List<string>();
            int i = 0;
            while (i < condition.Length)
            {
                char c = condition[i];
                if (char.IsWhiteSpace(c))
                {
                    i++;
                    continue;
                }

                if (c == '(' || c == ')')
                {
                    tokens.Add(c.ToString());
                    i++;
                    continue;
                }

                int start = i;
                while (i < condition.Length && !char.IsWhiteSpace(condition[i]) && condition[i] != '(' && condition[i] != ')')
                {
                    i++;
                }
                tokens.Add(condition.Substring(start, i - start));
            }
            return tokens;
        }

        private static bool TryParseConditionAst(List<string> tokens, ref int index, out ConditionAstNode? node)
            => TryParseOrAst(tokens, ref index, out node);

        private static bool TryParseOrAst(List<string> tokens, ref int index, out ConditionAstNode? node)
        {
            if (!TryParseAndAst(tokens, ref index, out var first) || first == null)
            {
                node = null;
                return false;
            }

            if (index >= tokens.Count || !tokens[index].Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                node = first;
                return true;
            }

            var children = new List<ConditionAstNode> { first };
            while (index < tokens.Count && tokens[index].Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseAndAst(tokens, ref index, out var right) || right == null)
                {
                    node = null;
                    return false;
                }
                children.Add(right);
            }

            node = new ConditionAstNode
            {
                Kind = ConditionAstKind.Or,
                Label = string.Join(" or ", children.Select(c => c.Label)),
                Children = children
            };
            return true;
        }

        private static bool TryParseAndAst(List<string> tokens, ref int index, out ConditionAstNode? node)
        {
            if (!TryParseNotAst(tokens, ref index, out var first) || first == null)
            {
                node = null;
                return false;
            }

            if (index >= tokens.Count || !tokens[index].Equals("and", StringComparison.OrdinalIgnoreCase))
            {
                node = first;
                return true;
            }

            var children = new List<ConditionAstNode> { first };
            while (index < tokens.Count && tokens[index].Equals("and", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseNotAst(tokens, ref index, out var right) || right == null)
                {
                    node = null;
                    return false;
                }
                children.Add(right);
            }

            node = new ConditionAstNode
            {
                Kind = ConditionAstKind.And,
                Label = string.Join(" and ", children.Select(c => c.Label)),
                Children = children
            };
            return true;
        }

        private static bool TryParseNotAst(List<string> tokens, ref int index, out ConditionAstNode? node)
        {
            if (index < tokens.Count && tokens[index].Equals("not", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseNotAst(tokens, ref index, out var inner) || inner == null)
                {
                    node = null;
                    return false;
                }

                node = new ConditionAstNode
                {
                    Kind = ConditionAstKind.Not,
                    Label = $"not {inner.Label}",
                    Children = new List<ConditionAstNode> { inner }
                };
                return true;
            }

            return TryParsePrimaryAst(tokens, ref index, out node);
        }

        private static bool TryParsePrimaryAst(List<string> tokens, ref int index, out ConditionAstNode? node)
        {
            if (index >= tokens.Count)
            {
                node = null;
                return false;
            }

            string token = tokens[index];
            if (token == "(")
            {
                index++;
                if (!TryParseOrAst(tokens, ref index, out var inner) || inner == null)
                {
                    node = null;
                    return false;
                }

                if (index >= tokens.Count || tokens[index] != ")")
                {
                    node = null;
                    return false;
                }

                index++;
                node = inner;
                return true;
            }

            if (token == ")" ||
                token.Equals("and", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                node = null;
                return false;
            }

            index++;
            node = new ConditionAstNode
            {
                Kind = ConditionAstKind.Selector,
                Label = token,
                SelectorName = token
            };
            return true;
        }
    }
}
