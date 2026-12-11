// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Sigma
{
    /// <summary>
    /// Normalized Sigma logsource triple (<c>product</c>, <c>service</c>, <c>category</c>).
    /// </summary>
    public sealed class SigmaLogSourceTags
    {
        public string? Product { get; set; }
        public string? Service { get; set; }
        public string? Category { get; set; }
    }

    /// <summary>
    /// Live rule distribution across the Global Bucket and scoped logsource buckets.
    /// </summary>
    public sealed class SigmaBucketStats
    {
        public int TotalRules { get; set; }
        public int EnabledRules { get; set; }
        public int GlobalBucketCount { get; set; }
        public int GlobalBucketWarningThreshold { get; set; } = SigmaEngineOptions.DefaultGlobalBucketWarningThreshold;
        public bool GlobalBucketWarning { get; set; }
        public Dictionary<string, int> ProductBuckets { get; set; } = new(StringComparer.Ordinal);
        public Dictionary<string, int> ServiceBuckets { get; set; } = new(StringComparer.Ordinal);
        public Dictionary<string, int> CategoryBuckets { get; set; } = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// Records an active 1-hop logsource alias applied to an event dimension during Stage 2 routing.
    /// </summary>
    public sealed class SigmaAppliedAlias
    {
        public string Dimension { get; set; } = string.Empty;
        public string From { get; set; } = string.Empty;
        public string To { get; set; } = string.Empty;
    }

    /// <summary>
    /// High-confidence alias suggestion produced only when an event tag matches a known rule logsource
    /// after separator normalization or via the built-in curated synonym allowlist (never fuzzy guessing).
    /// </summary>
    public sealed class SigmaAliasSuggestion
    {
        public string Dimension { get; set; } = string.Empty;
        public string From { get; set; } = string.Empty;
        public string To { get; set; } = string.Empty;
        public string Confidence { get; set; } = string.Empty;
        public string Reason { get; set; } = string.Empty;
    }

    /// <summary>
    /// Stage 2 trace output: logsource normalization, alias resolution, bucket routing, miss diagnostics, and high-confidence alias fixes.
    /// </summary>
    public sealed class SigmaLogsourceTraceStage
    {
        public string EffectiveMode { get; set; } = string.Empty;
        public string RoutingStrategy { get; set; } = string.Empty;
        public int TotalRuleCount { get; set; }
        public int HybridLinearThreshold { get; set; }
        public SigmaLogSourceTags RawLogSource { get; set; } = new();
        public SigmaLogSourceTags ResolvedLogSource { get; set; } = new();
        public List<SigmaAppliedAlias> AppliedAliases { get; set; } = new();
        public List<string> MatchedBuckets { get; set; } = new();
        public int GlobalBucketRuleCount { get; set; }
        public int CandidateRuleCount { get; set; }
        public int SkippedByLogsourceCount { get; set; }
        public List<string> MissedReasons { get; set; } = new();
        public List<SigmaAliasSuggestion> SuggestedAliases { get; set; } = new();
    }

    /// <summary>
    /// Stage 3 per-rule bitmask check: required fields present vs missing on the traced event.
    /// </summary>
    public sealed class SigmaRuleBitmaskTrace
    {
        public List<string> RequiredFields { get; set; } = new();
        public List<string> PresentRequiredFields { get; set; } = new();
        public List<string> MissingRequiredFields { get; set; } = new();
        public bool Passed { get; set; }
    }

    /// <summary>
    /// Stage 3 summary across all candidate rules.
    /// </summary>
    public sealed class SigmaBitmaskTraceStage
    {
        public List<string> PresentFields { get; set; } = new();
        public int CandidateCount { get; set; }
        public int PassedCount { get; set; }
        public int SkippedCount { get; set; }
    }

    /// <summary>
    /// Stage 4 field predicate evaluation trace (including exact/substring/CIDR/regex match details and regex timeout status).
    /// </summary>
    public sealed class SigmaPredicateTrace
    {
        public string Field { get; set; } = string.Empty;
        public string ResolvedField { get; set; } = string.Empty;
        public string MatchKind { get; set; } = string.Empty;
        public List<string> Modifiers { get; set; } = new();
        public bool FieldPresent { get; set; }
        public string? ActualValuePreview { get; set; }
        public bool Matched { get; set; }
        public string? MatchedPattern { get; set; }
        public bool RegexTimedOut { get; set; }
        public string? RegexMatchValue { get; set; }
        public bool MatchedViaNormalized { get; set; }
    }

    /// <summary>
    /// Stage 4 selector evaluation trace (<c>selection</c>, <c>filter</c>, etc.).
    /// </summary>
    public sealed class SigmaSelectorTrace
    {
        public string SelectorName { get; set; } = string.Empty;
        public bool Matched { get; set; }
        public List<SigmaPredicateTrace> Predicates { get; set; } = new();
    }

    /// <summary>
    /// Stage 4 recursive condition AST node trace showing boolean evaluation, short-circuiting, and which node decided the outcome.
    /// </summary>
    public sealed class SigmaConditionNodeTrace
    {
        public string NodeType { get; set; } = string.Empty;
        public string Label { get; set; } = string.Empty;
        public string? SelectorName { get; set; }
        public bool Matched { get; set; }
        public bool ShortCircuited { get; set; }
        public bool Decided { get; set; }
        public List<SigmaConditionNodeTrace> Children { get; set; } = new();
    }

    /// <summary>
    /// Complete Stages 2–4 trace for a single Sigma rule against the sandbox event.
    /// </summary>
    public sealed class SigmaRuleEvaluationTrace
    {
        public string RuleId { get; set; } = string.Empty;
        public string RuleTitle { get; set; } = string.Empty;
        public string Level { get; set; } = string.Empty;
        public bool Enabled { get; set; }
        public SigmaLogSourceTags LogSource { get; set; } = new();
        public bool InGlobalBucket { get; set; }
        public bool Stage2Matched { get; set; }
        public string? Stage2SkipReason { get; set; }
        public SigmaRuleBitmaskTrace Bitmask { get; set; } = new();
        public bool Evaluated { get; set; }
        public bool Matched { get; set; }
        public bool MatchedViaNormalized { get; set; }
        public string? SkippedReason { get; set; }
        public string DecidingNode { get; set; } = string.Empty;
        public List<SigmaSelectorTrace> Selectors { get; set; } = new();
        public SigmaConditionNodeTrace? ConditionTree { get; set; }
    }

    /// <summary>
    /// Engine-level result for Stages 2–4 of the off-hot-path sandbox trace.
    /// </summary>
    public sealed class SigmaEngineTraceResult
    {
        public SigmaLogsourceTraceStage LogsourceStage { get; set; } = new();
        public SigmaBitmaskTraceStage BitmaskStage { get; set; } = new();
        public List<SigmaRuleEvaluationTrace> RuleTraces { get; set; } = new();
        public int MatchedRuleCount { get; set; }
        public int EvaluatedRuleCount { get; set; }
        public bool Truncated { get; set; }
        public string? TruncatedReason { get; set; }
        public long DurationMs { get; set; }
    }

    /// <summary>
    /// Bucket rule-count delta between current and proposed Sigma logsource routing configs.
    /// </summary>
    public sealed class SigmaDryRunBucketDelta
    {
        public string Bucket { get; set; } = string.Empty;
        public int BeforeCount { get; set; }
        public int AfterCount { get; set; }
        public int Delta { get; set; }
    }

    /// <summary>
    /// Compact summary of a rule whose match outcome changes under a proposed routing config.
    /// </summary>
    public sealed class SigmaDryRunMatchedRuleSummary
    {
        public string RuleId { get; set; } = string.Empty;
        public string Title { get; set; } = string.Empty;
        public string Level { get; set; } = string.Empty;
    }

    /// <summary>
    /// Dry-run impact on a single event comparing current vs proposed Sigma routing configuration.
    /// </summary>
    public sealed class SigmaDryRunEventImpact
    {
        public int CandidateCountBefore { get; set; }
        public int CandidateCountAfter { get; set; }
        public int MatchedCountBefore { get; set; }
        public int MatchedCountAfter { get; set; }
        public List<SigmaDryRunMatchedRuleSummary> NewlyMatchedRules { get; set; } = new();
        public List<SigmaDryRunMatchedRuleSummary> NoLongerMatchedRules { get; set; } = new();
    }

    /// <summary>
    /// Complete dry-run impact preview comparing current vs proposed Sigma engine configuration without persisting.
    /// </summary>
    public sealed class SigmaDryRunPreviewResult
    {
        public SigmaBucketStats Before { get; set; } = new();
        public SigmaBucketStats After { get; set; } = new();
        public int GlobalBucketDelta { get; set; }
        public List<SigmaDryRunBucketDelta> BucketDeltas { get; set; } = new();
        public SigmaDryRunEventImpact? EventImpact { get; set; }
        public bool Truncated { get; set; }
        public string? TruncatedReason { get; set; }
    }
}
