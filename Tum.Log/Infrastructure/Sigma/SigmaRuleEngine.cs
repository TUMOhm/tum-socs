// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Native Sigma Rule Engine compiling open SigmaHQ rules into in-memory Expression Trees.
    /// Evaluates incoming log streams with zero reflection during runtime for ultra-low latency.
    /// </summary>
    public class SigmaRuleEngine : ISigmaRuleEngine
    {
        private class CompiledSigmaRule
        {
            public SigmaRule Rule { get; set; } = null!;
            public Func<TumLogEntry, bool> Evaluator { get; set; } = null!;
            public ulong RequiredFieldsMask { get; set; }
            public int EstimatedCost { get; set; }
            public SigmaPreFilterFormula PrefilterFormula { get; set; }
        }

        private readonly record struct CompiledExprNode(
            Expression Expr,
            int Cost,
            ulong RequiredMask,
            SigmaPreFilterFormula PrefilterFormula);

        private sealed class EngineSnapshot
        {
            public static readonly EngineSnapshot Empty = new(
                Array.Empty<CompiledSigmaRule>(),
                SigmaLogsourceIndex<CompiledSigmaRule>.Empty,
                SigmaLogsourceRoutingConfig.Empty,
                SigmaKeywordPrefilter.Empty,
                prefilterEnabled: true);

            public EngineSnapshot(
                CompiledSigmaRule[] rules,
                SigmaLogsourceIndex<CompiledSigmaRule> index,
                SigmaLogsourceRoutingConfig routing,
                SigmaKeywordPrefilter prefilter,
                bool prefilterEnabled)
            {
                Rules = rules;
                Index = index;
                Routing = routing;
                Prefilter = prefilter;
                PrefilterEnabled = prefilterEnabled;
            }

            public CompiledSigmaRule[] Rules { get; }
            public SigmaLogsourceIndex<CompiledSigmaRule> Index { get; }
            public SigmaLogsourceRoutingConfig Routing { get; }
            public SigmaKeywordPrefilter Prefilter { get; }
            public bool PrefilterEnabled { get; }
        }

        private readonly List<CompiledSigmaRule> _rules = new();
        private volatile EngineSnapshot _snapshot = EngineSnapshot.Empty;
        private readonly object _lock = new();
        private readonly ILogger<SigmaRuleEngine> _logger;
        private readonly SigmaEngineOptions _options;
        private readonly SigmaLogsourceRoutingLimits _routingLimits;
        private readonly SigmaCorrelationEngine _correlations = new();
        private volatile Dictionary<string, string> _aliasMap = new(StringComparer.OrdinalIgnoreCase);

        private static readonly MethodInfo AttributeGetMethod = typeof(TumLogAttributes).GetMethod(nameof(TumLogAttributes.Get))!;

        private static readonly MethodInfo StringContainsMethod = typeof(string).GetMethod(
            nameof(string.Contains),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringStartsWithMethod = typeof(string).GetMethod(
            nameof(string.StartsWith),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringEndsWithMethod = typeof(string).GetMethod(
            nameof(string.EndsWith),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringEqualsMethod = typeof(string).GetMethod(
            nameof(string.Equals),
            new[] { typeof(string), typeof(StringComparison) })!;

        /// <inheritdoc />
        public int ActiveRuleCount
        {
            get
            {
                lock (_lock)
                {
                    return _rules.Count(r => r.Rule.Enabled) + _correlations.Rules.Count(r => r.Enabled);
                }
            }
        }

        /// <inheritdoc />
        public IReadOnlyList<SigmaRule> GetRules()
        {
            lock (_lock)
            {
                return _rules.Select(r => r.Rule).Concat(_correlations.Rules).ToList().AsReadOnly();
            }
        }

        /// <inheritdoc />
        public bool RemoveRule(string ruleId)
        {
            if (string.IsNullOrWhiteSpace(ruleId))
            {
                return false;
            }

            string trimmedId = ruleId.Trim();
            lock (_lock)
            {
                int removed = _rules.RemoveAll(r =>
                    string.Equals(r.Rule.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                if (removed > 0)
                {
                    RebuildSnapshotsUnderLock();
                }
                var aliasMap = BuildAliasMapUnderLock();
                if (_correlations.Remove(trimmedId, aliasMap))
                {
                    removed++;
                }

                if (removed > 0)
                {
                    _correlations.RefreshSuppression(aliasMap);
                    _logger.LogInformation("Removed Sigma rule '{RuleId}' (remaining active: {Count})", SanitizeForLog(trimmedId), _rules.Count(r => r.Rule.Enabled));
                    return true;
                }

                return false;
            }
        }

        /// <inheritdoc />
        public bool SetRuleEnabled(string ruleId, bool enabled)
        {
            if (string.IsNullOrWhiteSpace(ruleId))
            {
                return false;
            }

            string trimmedId = ruleId.Trim();
            lock (_lock)
            {
                var aliasMap = BuildAliasMapUnderLock();
                var correlation = _correlations.Rules.FirstOrDefault(r =>
                    string.Equals(r.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                if (correlation != null)
                {
                    correlation.Enabled = enabled;
                    _correlations.RefreshSuppression(aliasMap);
                    _logger.LogInformation("Set Sigma correlation rule '{RuleId}' enabled={Enabled}", SanitizeForLog(trimmedId), enabled);
                    return true;
                }

                var target = _rules.FirstOrDefault(r =>
                    string.Equals(r.Rule.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                if (target == null)
                {
                    return false;
                }

                target.Rule.Enabled = enabled;
                _logger.LogInformation(
                    "Set Sigma rule '{RuleId}' enabled={Enabled} (active: {ActiveCount}/{TotalCount})",
                    SanitizeForLog(trimmedId),
                    enabled,
                    _rules.Count(r => r.Rule.Enabled),
                    _rules.Count);
                return true;
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SigmaRuleEngine"/> class with default Hybrid options.
        /// </summary>
        /// <param name="logger">Optional logger instance.</param>
        public SigmaRuleEngine(ILogger<SigmaRuleEngine>? logger = null)
            : this(new SigmaEngineOptions(), logger)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SigmaRuleEngine"/> class with explicit engine options.
        /// Validates boot-time hard caps and initial logsource routing defaults fail-closed.
        /// </summary>
        public SigmaRuleEngine(SigmaEngineOptions options, ILogger<SigmaRuleEngine>? logger = null)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
            _logger = logger ?? NullLogger<SigmaRuleEngine>.Instance;
            _routingLimits = SigmaLogsourceRoutingLimits.FromOptions(_options);
            var initialRouting = SigmaLogsourceRoutingConfig.Create(
                _options.LogsourceAliases,
                _options.GlobalBucketProducts,
                _routingLimits);
            var initialIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(
                Array.Empty<CompiledSigmaRule>(),
                r => r.Rule.LogSource,
                initialRouting);
            _snapshot = new EngineSnapshot(
                Array.Empty<CompiledSigmaRule>(),
                initialIndex,
                initialRouting,
                SigmaKeywordPrefilter.Empty,
                _options.EnableKeywordPrefilter);
        }

        /// <summary>Active engine options.</summary>
        public SigmaEngineOptions Options => _options;

        /// <summary>Returns immutable diagnostics for the active snapshot's Aho-Corasick keyword pre-filter.</summary>
        public SigmaKeywordPrefilterStats GetKeywordPrefilterStats() => _snapshot.Prefilter.Stats;

        /// <summary>
        /// Enables or disables the Aho-Corasick keyword pre-filter and publishes an atomically rebuilt snapshot.
        /// </summary>
        public void SetKeywordPrefilterEnabled(bool enabled)
        {
            lock (_lock)
            {
                _options.EnableKeywordPrefilter = enabled;
                RebuildSnapshotsUnderLock();
            }
        }

        /// <inheritdoc />
        public bool SupportsLogsourceRoutingUpdates => true;

        /// <inheritdoc />
        public SigmaLogsourceRoutingConfig GetLogsourceRouting() => _snapshot.Routing;

        /// <inheritdoc />
        public SigmaLogsourceRoutingLimits GetLogsourceRoutingLimits() => _routingLimits;

        /// <inheritdoc />
        public void UpdateLogsourceRouting(SigmaLogsourceRoutingConfig config)
        {
            ArgumentNullException.ThrowIfNull(config);
            var validated = SigmaLogsourceRoutingConfig.Create(
                config.Aliases,
                config.GlobalBucketProducts,
                _routingLimits);

            lock (_lock)
            {
                var rulesArray = _rules.ToArray();
                var rebuiltIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(rulesArray, r => r.Rule.LogSource, validated);
                bool prefilterEnabled = _options.EnableKeywordPrefilter;
                var prefilter = prefilterEnabled == _snapshot.PrefilterEnabled && _snapshot.Rules.Length == rulesArray.Length
                    ? _snapshot.Prefilter
                    : (prefilterEnabled
                        ? SigmaKeywordPrefilter.Build(rulesArray, static r => r.PrefilterFormula)
                        : SigmaKeywordPrefilter.Empty);
                _snapshot = new EngineSnapshot(rulesArray, rebuiltIndex, validated, prefilter, prefilterEnabled);
            }
        }

        /// <inheritdoc />
        public void RegisterRule(SigmaRule rule)
        {
            bool dirty = false;
            RegisterRuleCore(rule, rebuildSnapshot: true, ref dirty);
        }

        private void RegisterRuleCore(SigmaRule rule, bool rebuildSnapshot, ref bool dirty)
        {
            ArgumentNullException.ThrowIfNull(rule);

            if (rule.Correlation != null)
            {
                RegisterCorrelationRuleCore(rule, rebuildSnapshot, ref dirty);
                return;
            }

            try
            {
                var compiled = CompileEvasionResistant(rule);
                if (compiled.Evaluator == null)
                {
                    lock (_lock)
                    {
                        int removed = _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                        if (removed > 0)
                        {
                            dirty = true;
                            if (rebuildSnapshot)
                            {
                                RebuildSnapshotsUnderLock();
                            }
                        }
                        _correlations.RefreshSuppression(BuildAliasMapUnderLock());
                    }
                    _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}) because it contains unmapped fields or invalid condition.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
                    return;
                }

                string? collidesWith;
                lock (_lock)
                {
                    collidesWith = FindIdentifierCollisionUnderLock(rule);
                    _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                    _rules.Add(new CompiledSigmaRule
                    {
                        Rule = rule,
                        Evaluator = compiled.Evaluator,
                        RequiredFieldsMask = compiled.RequiredFieldsMask,
                        EstimatedCost = compiled.EstimatedCost,
                        PrefilterFormula = compiled.PrefilterFormula
                    });
                    dirty = true;
                    if (rebuildSnapshot)
                    {
                        RebuildSnapshotsUnderLock();
                    }
                    var aliasMap = BuildAliasMapUnderLock();
                    _correlations.Remove(rule.Id, aliasMap);
                }

                if (collidesWith != null)
                {
                    _logger.LogWarning(
                        "Sigma rule '{Title}' ({Id}) has an id or name that collides with rule {OtherId}; the colliding name is not usable as a correlation reference (ids take precedence).",
                        SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(collidesWith));
                }

                _logger.LogInformation("Compiled and registered Sigma rule '{Title}' ({Id})", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to compile Sigma rule '{Title}' ({Id}): {Message}", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(ex.Message));
                throw;
            }
        }

        private void RegisterCorrelationRuleCore(SigmaRule rule, bool rebuildSnapshot, ref bool dirty)
        {
            string? problem = SigmaCorrelationParser.Validate(rule.Correlation!);
            lock (_lock)
            {
                int removed = _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                if (removed > 0)
                {
                    dirty = true;
                    if (rebuildSnapshot)
                    {
                        RebuildSnapshotsUnderLock();
                    }
                }
                var aliasMap = BuildAliasMapUnderLock();
                var correlation = rule.Correlation!;
                // A reference may be a rule ID or a name: two spellings of one detection would let a single event (or
                // two events of one detection) satisfy a temporal correlation. Compare what they resolve to.
                if (problem == null && correlation.Type is SigmaCorrelationType.Temporal or SigmaCorrelationType.TemporalOrdered &&
                    correlation.Rules.Select(r => aliasMap.TryGetValue(r, out var id) ? id : r).Distinct(StringComparer.OrdinalIgnoreCase).Count() != correlation.Rules.Count)
                {
                    problem = "temporal correlations must not reference the same rule twice";
                }

                if (problem != null)
                {
                    _correlations.Remove(rule.Id, aliasMap);
                }
                else
                {
                    _correlations.Register(rule, aliasMap);
                }
            }

            if (problem != null)
            {
                _logger.LogWarning("Rejected Sigma correlation rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(problem));
                return;
            }

            var c = rule.Correlation!;
            _logger.LogInformation(
                "Registered Sigma correlation rule '{Title}' ({Id}): {Type} over {Timespan} by [{GroupBy}] when {Condition}",
                SanitizeForLog(rule.Title),
                SanitizeForLog(rule.Id),
                c.Type,
                c.Timespan,
                SanitizeForLog(string.Join(", ", c.GroupBy)),
                SanitizeForLog(c.Condition.ToString()));
        }

        /// <inheritdoc />
        public void RegisterRules(IEnumerable<SigmaRule> rules)
        {
            ArgumentNullException.ThrowIfNull(rules);
            bool dirty = false;
            try
            {
                foreach (var rule in rules)
                {
                    RegisterRuleCore(rule, rebuildSnapshot: false, ref dirty);
                }
            }
            finally
            {
                if (dirty)
                {
                    lock (_lock)
                    {
                        RebuildSnapshotsUnderLock();
                    }
                }
            }
        }

        /// <inheritdoc />
        public int WarmUpCorrelations(IEnumerable<TumLogEntry> history, DateTimeOffset nowUtc)
        {
            ArgumentNullException.ThrowIfNull(history);
            var timespans = _correlations.Rules.Where(r => r.Enabled && r.Correlation != null).Select(r => r.Correlation!.Timespan).ToList();
            if (timespans.Count == 0)
            {
                return 0;
            }

            // Replay the whole retained history in append order (the order live processing saw), not sorted by time
            // and not cut to a horizon: a threshold group's reset phase depends on every earlier match, so any shorter
            // replay can leave a different pending state than live processing did (a continuous burst shows it).
            // Reset windows first so a deferred re-warmup (e.g. after startup config restore) never double-counts.
            // ponytail: O(ledger) evaluation at start-up; persist correlation state instead if that gets too slow.
            _correlations.ResetWindows();
            int replayed = 0;
            foreach (var entry in history.Where(e => e.TimestampUtc <= nowUtc))
            {
                _ = Evaluate(entry);
                replayed++;
            }

            _logger.LogInformation("Replayed {Count} ledger entries to restore Sigma correlation windows.", replayed);
            return replayed;
        }

        /// <inheritdoc />
        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry)
        {
            var effectiveMode = _options.ForceAuditLinear
                ? SigmaEvaluationMode.ForceAuditLinear
                : _options.Mode;
            return EvaluateWithMode(entry, effectiveMode);
        }

        /// <summary>
        /// Evaluates all enabled rules linearly (used by ForceAuditLinear and A/B equivalence verification).
        /// </summary>
        public IReadOnlyList<SigmaMatchResult> EvaluateLinear(TumLogEntry entry)
            => EvaluateWithMode(entry, SigmaEvaluationMode.Linear);

        /// <summary>
        /// Evaluates using LogsourceIndex (+ Global/tumlog bucket) for tagged entries, or linear fallback for untagged entries.
        /// </summary>
        public IReadOnlyList<SigmaMatchResult> EvaluateIndexed(TumLogEntry entry)
            => EvaluateWithMode(entry, SigmaEvaluationMode.Indexed);

        private IReadOnlyList<SigmaMatchResult> EvaluateWithMode(TumLogEntry entry, SigmaEvaluationMode mode)
        {
            if (entry == null) return Array.Empty<SigmaMatchResult>();

            var snapshot = _snapshot;
            var allRules = snapshot.Rules;
            if (allRules.Length == 0)
            {
                return Array.Empty<SigmaMatchResult>();
            }

            bool isLinearMode =
                mode is SigmaEvaluationMode.Linear or SigmaEvaluationMode.ForceAuditLinear ||
                (mode == SigmaEvaluationMode.Hybrid && allRules.Length <= _options.HybridLinearThreshold);

            bool usePrefilter =
                !isLinearMode &&
                _options.EnableKeywordPrefilter &&
                snapshot.PrefilterEnabled &&
                !snapshot.Prefilter.IsEmpty;

            var fields = SigmaEntryFieldSnapshot.Capture(entry);
            ulong presentMask = fields.PresentMask;
            List<(SigmaRule Rule, SigmaMatchResult Match)>? matchedEntries = null;
            HashSet<string>? matchedIdentifiers = null;
            var aliasMap = _aliasMap;

            if (usePrefilter)
            {
                bool hasLogSource = SigmaLogsourceIndex<CompiledSigmaRule>.TryGetEntryLogSource(
                    entry, out var prod, out var svc, out var cat);
                string? resolvedProd = null;
                string? resolvedSvc = null;
                string? resolvedCat = null;
                if (hasLogSource)
                {
                    snapshot.Index.ResolveNormalizedEntryTags(
                        prod, svc, cat, out resolvedProd, out resolvedSvc, out resolvedCat);
                }

                int candidateCount = snapshot.Prefilter.FindCandidates(in fields, out int[] candidateBuffer);
                int[] keywordless = snapshot.Prefilter.KeywordlessRuleIndices;

                // Two-pointer sorted merge over disjoint ascending rule-index arrays preserves exact
                // registration order (0..N-1) with zero per-evaluation heap allocations.
                int ci = 0;
                int ki = 0;
                while (ci < candidateCount || ki < keywordless.Length)
                {
                    int ruleIdx;
                    if (ci < candidateCount && (ki >= keywordless.Length || candidateBuffer[ci] < keywordless[ki]))
                    {
                        ruleIdx = candidateBuffer[ci++];
                    }
                    else
                    {
                        ruleIdx = keywordless[ki++];
                    }

                    if (hasLogSource && !snapshot.Index.IsRuleCompatible(ruleIdx, resolvedProd, resolvedSvc, resolvedCat))
                    {
                        continue;
                    }

                    EvaluateCandidateRule(
                        allRules[ruleIdx],
                        entry,
                        presentMask,
                        aliasMap,
                        ref matchedEntries,
                        ref matchedIdentifiers);
                }
            }
            else
            {
                IReadOnlyList<CompiledSigmaRule> candidates;
                if (isLinearMode)
                {
                    candidates = allRules;
                }
                else if (SigmaLogsourceIndex<CompiledSigmaRule>.TryGetEntryLogSource(entry, out var prod, out var svc, out var cat))
                {
                    candidates = snapshot.Index.GetCandidates(prod, svc, cat);
                }
                else
                {
                    // Untagged raw logs automatically fall back to Linear so 0 detections are missed.
                    candidates = allRules;
                }

                for (int i = 0; i < candidates.Count; i++)
                {
                    EvaluateCandidateRule(
                        candidates[i],
                        entry,
                        presentMask,
                        aliasMap,
                        ref matchedEntries,
                        ref matchedIdentifiers);
                }
            }

            // No base rule matched: correlation rules only observe events matching a referenced base rule.
            if (matchedEntries == null)
            {
                return Array.Empty<SigmaMatchResult>();
            }

            // Capture suppression & correlation state from a single atomic snapshot so concurrent removal or toggle cannot desync base matches.
            var correlated = _correlations.Process(entry, matchedIdentifiers!, out var suppressedSnapshot);
            if (correlated.Count == 0 && suppressedSnapshot.Ids.Count == 0 && suppressedSnapshot.Aliases.Count == 0)
            {
                return matchedEntries.Select(x => x.Match).ToList();
            }

            // Correlation matches first: they are the higher-signal finding (alert titles use the first match).
            correlated.AddRange(matchedEntries
                .Where(x => !SigmaCorrelationEngine.IsRuleSuppressed(x.Rule, suppressedSnapshot))
                .Select(x => x.Match));
            return correlated;
        }

        private void EvaluateCandidateRule(
            CompiledSigmaRule item,
            TumLogEntry entry,
            ulong presentMask,
            Dictionary<string, string> aliasMap,
            ref List<(SigmaRule Rule, SigmaMatchResult Match)>? matchedEntries,
            ref HashSet<string>? matchedIdentifiers)
        {
            if (!item.Rule.Enabled)
            {
                return;
            }

            if ((presentMask & item.RequiredFieldsMask) != item.RequiredFieldsMask)
            {
                return;
            }

            try
            {
                if (item.Evaluator(entry))
                {
                    matchedEntries ??= new List<(SigmaRule Rule, SigmaMatchResult Match)>();
                    matchedIdentifiers ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    matchedIdentifiers.Add(item.Rule.Id);
                    // Only a name that resolves to this rule counts; a shadowed or ambiguous name must not feed another rule's correlation.
                    if (!string.IsNullOrWhiteSpace(item.Rule.Name) &&
                        aliasMap.TryGetValue(item.Rule.Name!, out string? owner) &&
                        string.Equals(owner, item.Rule.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedIdentifiers.Add(item.Rule.Name!);
                    }

                    var matchResult = new SigmaMatchResult
                    {
                        RuleId = item.Rule.Id,
                        RuleTitle = item.Rule.Title,
                        Level = item.Rule.Level,
                        MitreTechniques = item.Rule.GetMitreTechniques(),
                        LogId = entry.LogId,
                        MatchedAtUtc = DateTimeOffset.UtcNow
                    };
                    matchedEntries.Add((item.Rule, matchResult));
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error evaluating Sigma rule '{Title}': {Message}", SanitizeForLog(item.Rule.Title), SanitizeForLog(ex.Message));
            }
        }

        /// <inheritdoc />
        public void ClearRules()
        {
            lock (_lock)
            {
                _rules.Clear();
                RebuildSnapshotsUnderLock();
                _correlations.Clear();
            }
        }

        private void RebuildSnapshotsUnderLock()
        {
            var rulesArray = _rules.ToArray();
            var routing = _snapshot.Routing;
            var rebuiltIndex = SigmaLogsourceIndex<CompiledSigmaRule>.Build(rulesArray, r => r.Rule.LogSource, routing);
            bool prefilterEnabled = _options.EnableKeywordPrefilter;
            var rebuiltPrefilter = prefilterEnabled
                ? SigmaKeywordPrefilter.Build(rulesArray, static r => r.PrefilterFormula)
                : SigmaKeywordPrefilter.Empty;
            _snapshot = new EngineSnapshot(rulesArray, rebuiltIndex, routing, rebuiltPrefilter, prefilterEnabled);
        }

        /// <summary>
        /// Maps every correlation reference (rule id or name) to the detection rule id it resolves to.
        /// Ids always win; a name that equals some rule's id, or that several rules share, is left out
        /// so it can never resolve to (or feed, or suppress) the wrong rule. The result is also published
        /// to <see cref="_aliasMap"/> for <see cref="Evaluate"/>.
        /// </summary>
        private Dictionary<string, string> BuildAliasMapUnderLock()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var compiled in _rules)
            {
                map[compiled.Rule.Id] = compiled.Rule.Id;
            }

            var ids = new HashSet<string>(map.Keys, StringComparer.OrdinalIgnoreCase);
            var ambiguousNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var compiled in _rules)
            {
                string? name = compiled.Rule.Name;
                if (string.IsNullOrWhiteSpace(name) || ids.Contains(name) || ambiguousNames.Contains(name))
                {
                    continue; // empty, shadowed by an id, or already known to be ambiguous
                }

                if (!map.TryAdd(name, compiled.Rule.Id))
                {
                    map.Remove(name); // a second rule uses this name: neither keeps it
                    ambiguousNames.Add(name);
                }
            }

            _aliasMap = map;
            return map;
        }

        private static string SanitizeForLog(string? input) => SigmaLogText.Sanitize(input);

        /// <summary>
        /// A detection rule's <c>name</c> is a second identifier that correlations can reference, so it must not
        /// shadow another rule's id or name. Returns the conflicting rule's id, or null when there is no conflict.
        /// </summary>
        private string? FindIdentifierCollisionUnderLock(SigmaRule rule)
        {
            // ponytail: only detection rules are checked; correlations can't reference correlations yet.
            foreach (var other in _rules.Select(r => r.Rule))
            {
                if (string.Equals(other.Id, rule.Id, StringComparison.OrdinalIgnoreCase))
                {
                    continue; // same rule being replaced
                }

                bool nameHitsOther = !string.IsNullOrWhiteSpace(rule.Name) &&
                    (string.Equals(rule.Name, other.Id, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(rule.Name, other.Name, StringComparison.OrdinalIgnoreCase));
                bool idHitsOtherName = !string.IsNullOrWhiteSpace(other.Name) &&
                    string.Equals(rule.Id, other.Name, StringComparison.OrdinalIgnoreCase);
                if (nameHitsOther || idHitsOtherName)
                {
                    return other.Id;
                }
            }

            return null;
        }

        /// <summary>
        /// The rule as written OR the rule evaluated on evasion-normalized text (<see cref="SigmaEvasionNormalizer"/>),
        /// decided per whole rule: the normalized form can add matches but never suppress one (a normalized `not`
        /// filter can't hide an event the raw rule matches).
        /// </summary>
        private (Func<TumLogEntry, bool>? Evaluator, ulong RequiredFieldsMask, int EstimatedCost, SigmaPreFilterFormula PrefilterFormula) CompileEvasionResistant(SigmaRule rule)
        {
            bool hasContains = rule.Selections?.Values.Any(f => f != null && f.Keys.Any(k => k.Split('|').Skip(1)
                .Any(m => m.Trim().Equals("contains", StringComparison.OrdinalIgnoreCase)))) == true;

            var raw = CompileRuleExpression(rule, normalized: false, extractPrefilter: true, evasionAware: hasContains);
            if (raw.Evaluator == null)
            {
                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
            }

            var normalizedForm = hasContains
                ? CompileRuleExpression(rule, normalized: true, extractPrefilter: false, evasionAware: false)
                : (Evaluator: (Func<TumLogEntry, bool>?)null, RequiredFieldsMask: raw.RequiredFieldsMask, EstimatedCost: raw.EstimatedCost, PrefilterFormula: SigmaPreFilterFormula.Unconstrained);
            if (normalizedForm.Evaluator == null)
            {
                return raw;
            }

            ulong combinedMask = raw.RequiredFieldsMask & normalizedForm.RequiredFieldsMask;
            return (entry => raw.Evaluator!(entry) || normalizedForm.Evaluator(entry), combinedMask, raw.EstimatedCost, raw.PrefilterFormula);
        }

        private (Func<TumLogEntry, bool>? Evaluator, ulong RequiredFieldsMask, int EstimatedCost, SigmaPreFilterFormula PrefilterFormula) CompileRuleExpression(
            SigmaRule rule,
            bool normalized,
            bool extractPrefilter,
            bool evasionAware)
        {
            if (rule.Selections == null || rule.Selections.Count == 0)
            {
                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
            }

            var entryParam = Expression.Parameter(typeof(TumLogEntry), "entry");
            var selectorExpressions = new Dictionary<string, CompiledExprNode>(StringComparer.OrdinalIgnoreCase);

            foreach (var kvp in rule.Selections)
            {
                string selectorName = kvp.Key;
                var fieldDict = kvp.Value;
                if (fieldDict == null || fieldDict.Count == 0)
                {
                    return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                }

                var fieldExpressions = new List<CompiledExprNode>();

                foreach (var fieldKvp in fieldDict)
                {
                    string fieldWithModifier = fieldKvp.Key;
                    var values = fieldKvp.Value;
                    if (values == null || values.Count == 0)
                    {
                        return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                    }

                    string[] parts = fieldWithModifier.Split('|');
                    string fieldName = parts[0].Trim();

                    var propExpr = ResolvePropertyExpression(entryParam, fieldName);
                    if (propExpr == null)
                    {
                        _logger.LogWarning("Unmapped Sigma field '{FieldName}' in rule '{Title}' ({Id}); failing closed.", SanitizeForLog(fieldName), SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
                        return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                    }

                    if (!SigmaModifiers.TryParse(parts.Skip(1), out var modifiers, out string? modifierError))
                    {
                        _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(modifierError));
                        return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                    }

                    // Each value expands to its variants (windash / base64 forms): any variant matches the value.
                    // Values combine with OR, or with AND under the `all` modifier.
                    var valueExpressions = new List<Expression>();
                    foreach (var val in values)
                    {
                        var variantExpressions = new List<Expression>();
                        foreach (string variant in modifiers.ExpandValue(val))
                        {
                            var variantExpr = BuildFieldComparison(propExpr, variant, modifiers, normalized, out string? valueError);
                            if (variantExpr == null)
                            {
                                _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id),
                                    SanitizeForLog(valueError ?? $"value '{val}' cannot be compared with field '{fieldName}' using '{fieldWithModifier}'"));
                                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                            }

                            variantExpressions.Add(variantExpr);
                        }

                        if (variantExpressions.Count == 0)
                        {
                            _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): value '{Value}' of '{Field}' expands to no comparable form (empty base64offset value, or too many windash positions).",
                                SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(val), SanitizeForLog(fieldWithModifier));
                            return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                        }

                        valueExpressions.Add(variantExpressions.Aggregate(Expression.OrElse));
                    }

                    var combinedValues = modifiers.All
                        ? valueExpressions.Aggregate(Expression.AndAlso)
                        : valueExpressions.Aggregate(Expression.OrElse);

                    int predicateCost = GetPredicateCost(modifiers.Match, normalized) * Math.Max(1, valueExpressions.Count);
                    ulong fieldMask = SigmaFieldBits.GetFieldBitMask(fieldName);
                    var fieldFormula = extractPrefilter
                        ? SigmaPreFilterFormula.FromFieldPredicate(fieldName, propExpr.Type, values, modifiers, evasionAware)
                        : SigmaPreFilterFormula.Unconstrained;
                    fieldExpressions.Add(new CompiledExprNode(combinedValues, predicateCost, fieldMask, fieldFormula));
                }

                if (fieldExpressions.Count == 0)
                {
                    return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
                }

                // Condition Cost Ordering: evaluate cheap predicates first (== -> StartsWith/EndsWith -> Cidr -> Contains -> Regex).
                fieldExpressions.Sort((a, b) => a.Cost.CompareTo(b.Cost));

                Expression combinedFields = fieldExpressions[0].Expr;
                int totalCost = fieldExpressions[0].Cost;
                ulong combinedMask = fieldExpressions[0].RequiredMask;
                SigmaPreFilterFormula combinedFormula = fieldExpressions[0].PrefilterFormula;
                for (int f = 1; f < fieldExpressions.Count; f++)
                {
                    combinedFields = Expression.AndAlso(combinedFields, fieldExpressions[f].Expr);
                    totalCost += fieldExpressions[f].Cost;
                    combinedMask |= fieldExpressions[f].RequiredMask;
                    combinedFormula = SigmaPreFilterFormula.And(combinedFormula, fieldExpressions[f].PrefilterFormula);
                }
                selectorExpressions[selectorName] = new CompiledExprNode(combinedFields, totalCost, combinedMask, combinedFormula);
            }

            // Build condition expression tree with parentheses, NOT, AND, OR precedence + cost ordering
            if (!TryBuildConditionExpression(rule.Condition, selectorExpressions, out var conditionNode))
            {
                return (null, 0UL, 0, SigmaPreFilterFormula.Unconstrained);
            }

            var lambda = Expression.Lambda<Func<TumLogEntry, bool>>(conditionNode.Expr, entryParam);
            return (lambda.Compile(), conditionNode.RequiredMask, conditionNode.Cost, conditionNode.PrefilterFormula);
        }

        private static bool TryBuildConditionExpression(
            string condition,
            Dictionary<string, CompiledExprNode> selectors,
            out CompiledExprNode result)
        {
            string normalized = string.IsNullOrWhiteSpace(condition) ? "selection" : condition.Trim();
            var tokens = TokenizeCondition(normalized);
            if (tokens.Count == 0)
            {
                result = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                return false;
            }

            int index = 0;
            bool ok = TryParseOr(tokens, ref index, selectors, out result);
            if (!ok || index != tokens.Count)
            {
                result = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                return false;
            }

            return true;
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

        private static bool TryParseOr(List<string> tokens, ref int index, Dictionary<string, CompiledExprNode> selectors, out CompiledExprNode node)
        {
            if (!TryParseAnd(tokens, ref index, selectors, out node))
            {
                return false;
            }

            while (index < tokens.Count && tokens[index].Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseAnd(tokens, ref index, selectors, out var right))
                {
                    return false;
                }
                node = new CompiledExprNode(
                    Expression.OrElse(node.Expr, right.Expr),
                    node.Cost + right.Cost,
                    node.RequiredMask & right.RequiredMask,
                    SigmaPreFilterFormula.Or(node.PrefilterFormula, right.PrefilterFormula));
            }

            return true;
        }

        private static bool TryParseAnd(List<string> tokens, ref int index, Dictionary<string, CompiledExprNode> selectors, out CompiledExprNode node)
        {
            if (!TryParseNot(tokens, ref index, selectors, out var first))
            {
                node = first;
                return false;
            }

            if (index >= tokens.Count || !tokens[index].Equals("and", StringComparison.OrdinalIgnoreCase))
            {
                node = first;
                return true;
            }

            var factors = new List<CompiledExprNode> { first };
            while (index < tokens.Count && tokens[index].Equals("and", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseNot(tokens, ref index, selectors, out var right))
                {
                    node = right;
                    return false;
                }
                factors.Add(right);
            }

            factors.Sort((a, b) => a.Cost.CompareTo(b.Cost));
            Expression combined = factors[0].Expr;
            int cost = factors[0].Cost;
            ulong mask = factors[0].RequiredMask;
            SigmaPreFilterFormula formula = factors[0].PrefilterFormula;
            for (int i = 1; i < factors.Count; i++)
            {
                combined = Expression.AndAlso(combined, factors[i].Expr);
                cost += factors[i].Cost;
                mask |= factors[i].RequiredMask;
                formula = SigmaPreFilterFormula.And(formula, factors[i].PrefilterFormula);
            }

            node = new CompiledExprNode(combined, cost, mask, formula);
            return true;
        }

        private static bool TryParseNot(List<string> tokens, ref int index, Dictionary<string, CompiledExprNode> selectors, out CompiledExprNode node)
        {
            if (index < tokens.Count && tokens[index].Equals("not", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseNot(tokens, ref index, selectors, out var inner))
                {
                    node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                    return false;
                }
                node = new CompiledExprNode(
                    Expression.Not(inner.Expr),
                    inner.Cost,
                    0UL,
                    SigmaPreFilterFormula.Not(inner.PrefilterFormula));
                return true;
            }

            return TryParsePrimary(tokens, ref index, selectors, out node);
        }

        private static bool TryParsePrimary(List<string> tokens, ref int index, Dictionary<string, CompiledExprNode> selectors, out CompiledExprNode node)
        {
            if (index >= tokens.Count)
            {
                node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                return false;
            }

            string token = tokens[index];
            if (token == "(")
            {
                index++;
                if (!TryParseOr(tokens, ref index, selectors, out node))
                {
                    return false;
                }

                if (index >= tokens.Count || tokens[index] != ")")
                {
                    node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                    return false;
                }

                index++;
                return true;
            }

            if (token == ")" ||
                token.Equals("and", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
                return false;
            }

            index++;
            if (selectors.TryGetValue(token, out var selNode))
            {
                node = selNode;
                return true;
            }

            node = new CompiledExprNode(Expression.Constant(false), 0, 0UL, SigmaPreFilterFormula.Unconstrained);
            return false;
        }

        private static int GetPredicateCost(SigmaMatch matchKind, bool normalized) => matchKind switch
        {
            SigmaMatch.Exact => 1,
            SigmaMatch.StartsWith or SigmaMatch.EndsWith => 2,
            SigmaMatch.Cidr => 3,
            SigmaMatch.Contains => normalized ? 5 : 4,
            SigmaMatch.Regex => 5,
            _ => 4
        };

        private static Expression? ResolvePropertyExpression(ParameterExpression entryParam, string fieldName)
        {
            if (!SigmaFieldMap.TryResolve(fieldName, out string mappedName)) return null;

            if (mappedName.StartsWith(SigmaFieldMap.AttributePrefix, StringComparison.Ordinal))
            {
                // A structured attribute: compared as text, like any other string field (null when absent).
                return Expression.Call(AttributeGetMethod, entryParam, Expression.Constant(mappedName[SigmaFieldMap.AttributePrefix.Length..]));
            }

            var prop = typeof(TumLogEntry).GetProperty(mappedName);
            if (prop == null) return null;

            return Expression.Property(entryParam, prop);
        }

        private static BinaryExpression? BuildFieldComparison(Expression propExpr, string value, SigmaModifiers modifiers, bool normalized, out string? error)
        {
            error = null;
            var comparisonConst = Expression.Constant(StringComparison.OrdinalIgnoreCase);

            // Handle string properties
            if (propExpr.Type == typeof(string))
            {
                var valConst = Expression.Constant(value, typeof(string));
                var notNullCheck = Expression.NotEqual(propExpr, Expression.Constant(null, typeof(string)));

                Expression matchExpr;
                switch (modifiers.Match)
                {
                    case SigmaMatch.Contains:
                        // The normalized rule form compares canonical text with the canonical value. A value that
                        // normalizes to nothing (e.g. only zero-width characters) keeps its raw comparison, so it
                        // can't turn into "matches everything".
                        string canonicalValue = SigmaEvasionNormalizer.Normalize(value);
                        matchExpr = normalized && (canonicalValue.Length > 0 || value.Length == 0)
                            ? Expression.Call(
                                Expression.Call(SigmaEvasionNormalizer.NormalizeMethod, propExpr),
                                StringContainsMethod,
                                Expression.Constant(canonicalValue, typeof(string)),
                                comparisonConst)
                            : Expression.Call(propExpr, StringContainsMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.StartsWith:
                        matchExpr = Expression.Call(propExpr, StringStartsWithMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.EndsWith:
                        matchExpr = Expression.Call(propExpr, StringEndsWithMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.Regex:
                        if (!SigmaModifiers.TryCreateRegex(value, out var regex, out error))
                        {
                            return null;
                        }

                        matchExpr = Expression.Call(SigmaModifiers.RegexIsMatchMethod, Expression.Constant(regex), propExpr);
                        break;
                    case SigmaMatch.Cidr:
                        if (!System.Net.IPNetwork.TryParse(value.Trim(), out var network))
                        {
                            error = $"'{value}' is not a valid CIDR network";
                            return null;
                        }

                        matchExpr = Expression.Call(SigmaModifiers.CidrContainsMethod, Expression.Constant(network), propExpr);
                        break;
                    default:
                        matchExpr = Expression.Call(propExpr, StringEqualsMethod, valConst, comparisonConst);
                        break;
                }

                return Expression.AndAlso(notNullCheck, matchExpr);
            }

            // Handle nullable int properties (e.g. StatusCode): exact match only.
            if (propExpr.Type == typeof(int?))
            {
                if (modifiers.Match != SigmaMatch.Exact)
                {
                    error = $"modifier '{modifiers.Match}' is not supported on numeric fields";
                    return null;
                }

                if (int.TryParse(value, out int intVal))
                {
                    var valConst = Expression.Constant((int?)intVal, typeof(int?));
                    return Expression.Equal(propExpr, valConst);
                }
            }

            return null;
        }
    }
}
