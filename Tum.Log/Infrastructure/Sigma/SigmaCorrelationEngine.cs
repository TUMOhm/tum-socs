// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Streaming evaluation of Sigma correlation rules. For every event that matched a referenced rule, the
    /// event is added to a bounded event-time sliding window <c>[Newest - Timespan, Newest]</c> for its group-by key;
    /// out-of-order arrivals within the active window are counted, while events older than <c>Newest - Timespan</c>
    /// exceed allowed lateness and are dropped without modifying window state. When the aggregate satisfies the condition,
    /// one correlation match is produced and that group's window restarts so sustained bursts alert once per crossing.
    /// Memory is bounded per correlation by <see cref="MaxGroupsPerCorrelation"/>.
    /// </summary>
    internal sealed class SigmaCorrelationEngine
    {
        /// <summary>Distinct group keys tracked per correlation; expired groups are evicted first, then the oldest.</summary>
        public const int MaxGroupsPerCorrelation = 50_000;

        /// <summary>Upper bound on queued events or distinct values retained per group window to prevent unbounded growth.</summary>
        internal const int MaxRetainedEventsPerGroup = 100_000;

        /// <summary>
        /// Immutable per-generation correlation view published alongside <see cref="SigmaRuleEngine"/>'s
        /// detection snapshot so in-flight evaluations always run detection rules and correlations from the
        /// exact same catalog generation.
        /// </summary>
        internal sealed class CorrelationSnapshot
        {
            public static readonly CorrelationSnapshot Empty = new(
                Array.Empty<CorrelationState>(),
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                new HashSet<string>(StringComparer.OrdinalIgnoreCase));

            private readonly CorrelationState[] _activeStates;
            private readonly HashSet<string> _suppressedIds;
            private readonly HashSet<string> _suppressedAliases;

            internal CorrelationSnapshot(
                CorrelationState[] activeStates,
                HashSet<string> suppressedIds,
                HashSet<string> suppressedAliases)
            {
                _activeStates = activeStates;
                _suppressedIds = suppressedIds;
                _suppressedAliases = suppressedAliases;
            }

            /// <summary>True while a correlation with this id is enabled and able to fire in this published snapshot.</summary>
            internal bool IsActive(string ruleId)
            {
                foreach (var state in _activeStates)
                {
                    if (string.Equals(state.Rule.Id, ruleId, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }

                return false;
            }

            public List<SigmaMatchResult> Process(
                TumLogEntry entry,
                ICollection<string> matchedRuleIdentifiers,
                out (HashSet<string> Ids, HashSet<string> Aliases) suppressedSnapshot)
            {
                suppressedSnapshot = (_suppressedIds, _suppressedAliases);
                if (matchedRuleIdentifiers.Count == 0 || _activeStates.Length == 0)
                {
                    return new List<SigmaMatchResult>();
                }

                var results = new List<SigmaMatchResult>();
                foreach (var state in _activeStates)
                {
                    if (!state.Correlation.Rules.Any(matchedRuleIdentifiers.Contains))
                    {
                        continue;
                    }

                    var match = state.IsTemporal
                        ? state.ObserveTemporal(entry, matchedRuleIdentifiers)
                        : state.Observe(entry);
                    if (match != null)
                    {
                        results.Add(match);
                    }
                }

                return results;
            }
        }

        private readonly object _lock = new();
        private readonly Dictionary<string, CorrelationState> _states = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Builds, once per suppression refresh, a lookup that reports whether a resolved base detection id is enabled;
        /// called while the owning engine holds its lock. A temporal correlation with a disabled input can never
        /// complete, so it must not suppress its other inputs. Built once per refresh so the work does not grow with
        /// the number of temporal references times the number of detections.
        /// </summary>
        internal Func<Func<string, bool>>? EnabledBaseRuleLookupFactory { get; set; }

        public IReadOnlyList<SigmaRule> Rules
        {
            get { lock (_lock) return _states.Values.Select(s => s.Rule).ToList(); }
        }

        /// <summary>
        /// Copies the registered correlation states together with the contents of their windows, so later hits on the
        /// live windows (or a replacement that reuses them) cannot change what a restore puts back.
        /// </summary>
        public Dictionary<string, CorrelationState> CaptureStates()
        {
            lock (_lock)
            {
                var copy = new Dictionary<string, CorrelationState>(_states.Count, StringComparer.OrdinalIgnoreCase);
                foreach (var kvp in _states)
                {
                    copy[kvp.Key] = kvp.Value.Clone();
                }

                return copy;
            }
        }

        /// <summary>
        /// Puts back states captured by <see cref="CaptureStates"/>, windows included, and returns the snapshot built
        /// over those restored windows (the previously published snapshot still points at the live ones).
        /// The captured states stay untouched, so the same capture can be restored again.
        /// </summary>
        public CorrelationSnapshot RestoreStates(
            IReadOnlyDictionary<string, CorrelationState> states,
            IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock)
            {
                _states.Clear();
                foreach (var kvp in states)
                {
                    _states[kvp.Key] = kvp.Value.Clone();
                }

                return RefreshSuppressionAndBuildSnapshotUnderLock(aliasToCanonicalId);
            }
        }

        /// <summary>Adds or replaces a correlation rule (replacing resets its windows) and returns the new snapshot.</summary>
        public CorrelationSnapshot Register(SigmaRule rule, IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock)
            {
                _states[rule.Id] = new CorrelationState(rule);
                return RefreshSuppressionAndBuildSnapshotUnderLock(aliasToCanonicalId);
            }
        }

        public bool Remove(string ruleId, IReadOnlyDictionary<string, string>? aliasToCanonicalId, out CorrelationSnapshot snapshot)
        {
            lock (_lock)
            {
                bool removed = _states.Remove(ruleId);
                snapshot = RefreshSuppressionAndBuildSnapshotUnderLock(aliasToCanonicalId);
                return removed;
            }
        }

        public CorrelationSnapshot Clear()
        {
            lock (_lock)
            {
                _states.Clear();
                return CorrelationSnapshot.Empty;
            }
        }

        /// <summary>
        /// Replaces all correlation rules under lock while preserving in-progress per-group windows for correlations
        /// whose definition and resolved base detection inputs are unchanged; resets windows for changed correlations.
        /// Returns an immutable <see cref="CorrelationSnapshot"/> to be published atomically with the detection snapshot.
        /// </summary>
        public CorrelationSnapshot ReplaceAll(
            IEnumerable<SigmaRule> correlationRules,
            IReadOnlyDictionary<string, SigmaRule>? previousBaseRules,
            IReadOnlyDictionary<string, string>? previousAliasMap,
            IReadOnlyDictionary<string, SigmaRule>? newBaseRules,
            IReadOnlyDictionary<string, string>? newAliasMap)
        {
            lock (_lock)
            {
                var nextStates = new Dictionary<string, CorrelationState>(StringComparer.OrdinalIgnoreCase);
                foreach (var rule in correlationRules)
                {
                    if (rule.Correlation == null)
                    {
                        continue;
                    }

                    if (_states.TryGetValue(rule.Id, out var existingState) &&
                        CanPreserveWindow(existingState, rule, previousBaseRules, previousAliasMap, newBaseRules, newAliasMap))
                    {
                        existingState.AdoptRuleMetadata(rule);
                        nextStates[rule.Id] = existingState;
                    }
                    else
                    {
                        nextStates[rule.Id] = new CorrelationState(rule);
                    }
                }

                _states.Clear();
                foreach (var kvp in nextStates)
                {
                    _states[kvp.Key] = kvp.Value;
                }

                return RefreshSuppressionAndBuildSnapshotUnderLock(newAliasMap);
            }
        }

        /// <summary>
        /// Resets all correlation sliding windows while keeping registered correlation rules intact, and returns the
        /// snapshot over the fresh windows for the caller to publish.
        /// </summary>
        public CorrelationSnapshot ResetWindows(IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock)
            {
                foreach (var id in _states.Keys.ToList())
                {
                    _states[id] = new CorrelationState(_states[id].Rule);
                }

                return RefreshSuppressionAndBuildSnapshotUnderLock(aliasToCanonicalId);
            }
        }

        /// <summary>Call after a correlation rule's <see cref="SigmaRule.Enabled"/> flag or base rule identities change.</summary>
        public CorrelationSnapshot RefreshSuppression(IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock) return RefreshSuppressionAndBuildSnapshotUnderLock(aliasToCanonicalId);
        }

        internal static bool HasDuplicateResolvedReferences(
            SigmaCorrelation correlation,
            IReadOnlyDictionary<string, string>? aliasToCanonicalId)
        {
            if (correlation.Type is not (SigmaCorrelationType.Temporal or SigmaCorrelationType.TemporalOrdered))
            {
                return false;
            }

            return correlation.Rules
                .Select(r => aliasToCanonicalId != null && aliasToCanonicalId.TryGetValue(r, out var id) ? id : r)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count() != correlation.Rules.Count;
        }

        /// <summary>
        /// A temporal correlation needs every referenced detection, so with an unresolved reference it can never fire.
        /// </summary>
        internal static bool HasUnresolvedTemporalReferences(
            SigmaCorrelation correlation,
            IReadOnlyDictionary<string, string>? aliasToCanonicalId)
            => aliasToCanonicalId != null
                && correlation.Type is SigmaCorrelationType.Temporal or SigmaCorrelationType.TemporalOrdered
                && !correlation.Rules.All(aliasToCanonicalId.ContainsKey);

        /// <summary>
        /// A count correlation (event_count / value_count) with no resolvable referenced detection
        /// can never receive a match, so it must not displace a working detection.
        /// </summary>
        internal static bool HasNoResolvableCountInputs(
            SigmaCorrelation correlation,
            IReadOnlyDictionary<string, string>? aliasToCanonicalId)
            => aliasToCanonicalId != null
                && correlation.Type is not (SigmaCorrelationType.Temporal or SigmaCorrelationType.TemporalOrdered)
                && !correlation.Rules.Any(aliasToCanonicalId.ContainsKey);

        private static bool HasDisabledTemporalInput(
            SigmaCorrelation correlation,
            IReadOnlyDictionary<string, string>? aliasToCanonicalId,
            Lazy<Func<string, bool>?> enabledLookup)
        {
            if (aliasToCanonicalId == null ||
                correlation.Type is not (SigmaCorrelationType.Temporal or SigmaCorrelationType.TemporalOrdered))
            {
                return false;
            }

            var isEnabled = enabledLookup.Value;
            if (isEnabled == null)
            {
                return false;
            }

            foreach (string reference in correlation.Rules)
            {
                if (aliasToCanonicalId.TryGetValue(reference, out var resolved) && !isEnabled(resolved))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool CanPreserveWindow(
            CorrelationState existingState,
            SigmaRule newRule,
            IReadOnlyDictionary<string, SigmaRule>? previousBaseRules,
            IReadOnlyDictionary<string, string>? previousAliasMap,
            IReadOnlyDictionary<string, SigmaRule>? newBaseRules,
            IReadOnlyDictionary<string, string>? newAliasMap)
        {
            if (existingState.HasDuplicateReferences || newRule.Correlation == null)
            {
                return false;
            }

            if (HasDuplicateResolvedReferences(newRule.Correlation, newAliasMap))
            {
                return false;
            }

            if (!AreCorrelationRulesEqual(existingState.Rule, newRule))
            {
                return false;
            }

            if (previousBaseRules == null || newBaseRules == null)
            {
                return false;
            }

            foreach (string reference in newRule.Correlation.Rules)
            {
                string oldResolved = previousAliasMap != null && previousAliasMap.TryGetValue(reference, out var oid) ? oid : reference;
                string newResolved = newAliasMap != null && newAliasMap.TryGetValue(reference, out var nid) ? nid : reference;

                if (!string.Equals(oldResolved, newResolved, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                bool hadOld = previousBaseRules.TryGetValue(oldResolved, out var oldBase);
                bool hasNew = newBaseRules.TryGetValue(newResolved, out var newBase);
                if (hadOld != hasNew)
                {
                    return false;
                }

                if (hadOld && hasNew && !AreDetectionRulesEqual(oldBase!, newBase!))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool AreCorrelationRulesEqual(SigmaRule a, SigmaRule b)
        {
            if (a.Correlation == null || b.Correlation == null)
            {
                return false;
            }

            var ca = a.Correlation;
            var cb = b.Correlation;

            return string.Equals(a.Id, b.Id, StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.Title, b.Title, StringComparison.Ordinal)
                && string.Equals(a.Name, b.Name, StringComparison.OrdinalIgnoreCase)
                && a.Level == b.Level
                && a.Enabled == b.Enabled
                && string.Equals(a.Description, b.Description, StringComparison.Ordinal)
                && string.Equals(a.Status, b.Status, StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.Source, b.Source, StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.Author, b.Author, StringComparison.Ordinal)
                && string.Equals(a.License, b.License, StringComparison.Ordinal)
                && a.Tags.SequenceEqual(b.Tags, StringComparer.OrdinalIgnoreCase)
                && ca.Type == cb.Type
                && ca.Timespan == cb.Timespan
                && string.Equals(ca.Field, cb.Field, StringComparison.OrdinalIgnoreCase)
                && ca.Generate == cb.Generate
                && ca.Condition.Gt == cb.Condition.Gt
                && ca.Condition.Gte == cb.Condition.Gte
                && ca.Condition.Lt == cb.Condition.Lt
                && ca.Condition.Lte == cb.Condition.Lte
                && ca.Condition.Eq == cb.Condition.Eq
                && ca.GroupBy.SequenceEqual(cb.GroupBy, StringComparer.OrdinalIgnoreCase)
                && ca.Rules.SequenceEqual(cb.Rules, StringComparer.OrdinalIgnoreCase);
        }

        private static bool AreDetectionRulesEqual(SigmaRule a, SigmaRule b)
        {
            if (!string.Equals(a.Id, b.Id, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(a.Name, b.Name, StringComparison.OrdinalIgnoreCase)
                || a.Enabled != b.Enabled
                || !string.Equals(a.Condition?.Trim(), b.Condition?.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            var lsA = SigmaLogsourceBucket.Classify(a.LogSource);
            var lsB = SigmaLogsourceBucket.Classify(b.LogSource);
            if (!string.Equals(lsA.BucketKey, lsB.BucketKey, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (a.Selections.Count != b.Selections.Count)
            {
                return false;
            }

            foreach (var (selKey, fieldsA) in a.Selections)
            {
                if (!b.Selections.TryGetValue(selKey, out var fieldsB) || fieldsA.Count != fieldsB.Count)
                {
                    return false;
                }

                foreach (var (fieldKey, valsA) in fieldsA)
                {
                    if (!fieldsB.TryGetValue(fieldKey, out var valsB) || !valsA.SequenceEqual(valsB, StringComparer.Ordinal))
                    {
                        return false;
                    }
                }
            }

            return true;
        }

        public static bool IsRuleSuppressed(SigmaRule rule, (HashSet<string> Ids, HashSet<string> Aliases) suppressedSnapshot)
        {
            if (suppressedSnapshot.Ids.Count > 0 && suppressedSnapshot.Ids.Contains(rule.Id))
            {
                return true;
            }

            // Unresolved references are not matched by name: a usable name always resolves to an id, so an
            // unresolved one is either a rule not loaded yet or a shadowed/ambiguous name that must not
            // suppress whichever rule happens to carry it.
            return suppressedSnapshot.Aliases.Count > 0 && suppressedSnapshot.Aliases.Contains(rule.Id);
        }

        private CorrelationSnapshot RefreshSuppressionAndBuildSnapshotUnderLock(IReadOnlyDictionary<string, string>? aliasToCanonicalId)
        {
            var suppressedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var generatedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var suppressedAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var generatedAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var activeStates = new List<CorrelationState>();
            var enabledLookup = new Lazy<Func<string, bool>?>(() => EnabledBaseRuleLookupFactory?.Invoke());

            foreach (var state in _states.Values)
            {
                bool hasDup = HasDuplicateResolvedReferences(state.Correlation, aliasToCanonicalId);
                state.HasDuplicateReferences = hasDup;
                if (state.Rule.Enabled && !hasDup && !HasUnresolvedTemporalReferences(state.Correlation, aliasToCanonicalId) &&
                    !HasDisabledTemporalInput(state.Correlation, aliasToCanonicalId, enabledLookup))
                {
                    activeStates.Add(state);
                }
            }

            // A correlation that cannot fire (duplicate or unresolved temporal references) must not suppress its base rules.
            foreach (var state in activeStates)
            {
                foreach (string reference in state.Correlation.Rules)
                {
                    if (aliasToCanonicalId != null && aliasToCanonicalId.TryGetValue(reference, out var resolved))
                    {
                        (state.Correlation.Generate ? generatedIds : suppressedIds).Add(resolved);
                    }
                    else
                    {
                        (state.Correlation.Generate ? generatedAliases : suppressedAliases).Add(reference);
                    }
                }
            }

            suppressedIds.ExceptWith(generatedIds);
            suppressedAliases.ExceptWith(generatedAliases);
            suppressedAliases.ExceptWith(generatedIds);
            return new CorrelationSnapshot(activeStates.ToArray(), suppressedIds, suppressedAliases);
        }

        internal static DateTimeOffset SafeSubtractWindow(DateTimeOffset timestamp, TimeSpan window)
        {
            var utc = timestamp.ToUniversalTime();
            if (window <= TimeSpan.Zero) return utc;
            return (utc - DateTimeOffset.MinValue) <= window
                ? DateTimeOffset.MinValue
                : utc - window;
        }

        internal sealed class CorrelationState
        {
            private readonly object _gate = new();
            private readonly Dictionary<string, GroupWindow> _groups = new(StringComparer.Ordinal);
            private readonly PriorityQueue<string, DateTimeOffset> _groupNewestQueue = new();

            private volatile SigmaRule _rule;

            public CorrelationState(SigmaRule rule)
            {
                _rule = rule;
                Correlation = rule.Correlation!;
            }

            /// <summary>The published rule. It is replaced (not the window) when a reload keeps the window of an equal correlation.</summary>
            public SigmaRule Rule => _rule;

            public SigmaCorrelation Correlation { get; }

            /// <summary>
            /// Publishes newly loaded metadata (references, dates, ...) for a correlation whose evaluated definition is
            /// unchanged, so its window is kept while inventory and match results describe the rule that was just loaded.
            /// </summary>
            public void AdoptRuleMetadata(SigmaRule rule) => _rule = rule;

            /// <summary>An independent copy of this state with the same window contents (the rule definition is shared).</summary>
            public CorrelationState Clone()
            {
                var copy = new CorrelationState(Rule) { HasDuplicateReferences = HasDuplicateReferences };
                lock (_gate)
                {
                    foreach (var kvp in _groups)
                    {
                        copy._groups[kvp.Key] = kvp.Value.Clone();
                    }

                    foreach (var (key, newest) in _groupNewestQueue.UnorderedItems)
                    {
                        copy._groupNewestQueue.Enqueue(key, newest);
                    }

                    foreach (var kvp in _temporal)
                    {
                        copy._temporal[kvp.Key] = kvp.Value.Clone();
                    }
                }

                return copy;
            }

            public bool IsTemporal => Correlation.Type is SigmaCorrelationType.Temporal or SigmaCorrelationType.TemporalOrdered;

            /// <summary>
            /// Two references resolve to the same detection (id + name): one event would satisfy both. Re-evaluated on
            /// every rule-set change, so a detection registered after the correlation is still caught.
            /// </summary>
            public bool HasDuplicateReferences { get; set; }

            // Per group. temporal: when each referenced rule (by index in Correlation.Rules) was last seen.
            // temporal_ordered: for each k, the in-order prefixes that have matched k steps, as (start, last step)
            // pairs. Only non-dominated pairs are kept (a later start and an earlier last step are both better), so
            // out-of-order arrivals that could still complete some prefix are never dropped.
            private readonly Dictionary<string, TemporalProgress> _temporal = new(StringComparer.Ordinal);

            private sealed class TemporalProgress
            {
                public TemporalProgress(int ruleCount)
                {
                    SeenAt = new DateTimeOffset?[ruleCount];
                    Stages = new List<(DateTimeOffset Start, DateTimeOffset Last)>[ruleCount];
                    for (int k = 0; k < ruleCount; k++)
                    {
                        Stages[k] = new List<(DateTimeOffset Start, DateTimeOffset Last)>();
                    }
                }

                public DateTimeOffset?[] SeenAt { get; }
                public List<(DateTimeOffset Start, DateTimeOffset Last)>[] Stages { get; }
                public DateTimeOffset LastTouched { get; set; } = DateTimeOffset.MinValue;

                public TemporalProgress Clone()
                {
                    var copy = new TemporalProgress(SeenAt.Length) { LastTouched = LastTouched };
                    Array.Copy(SeenAt, copy.SeenAt, SeenAt.Length);
                    for (int k = 0; k < Stages.Length; k++)
                    {
                        copy.Stages[k].AddRange(Stages[k]);
                    }

                    return copy;
                }
            }

            /// <summary>
            /// temporal: fires once every referenced rule has matched within the timespan (any order).
            /// temporal_ordered: fires once they matched in the referenced order, all within the timespan of the first.
            /// The group restarts after firing, like the count correlations.
            /// </summary>
            public SigmaMatchResult? ObserveTemporal(TumLogEntry entry, ICollection<string> matchedRuleIdentifiers)
            {
                var (key, display) = BuildGroupKey(entry);
                DateTimeOffset ts = entry.TimestampUtc;
                var matchedIndexes = Enumerable.Range(0, Correlation.Rules.Count)
                    .Where(i => matchedRuleIdentifiers.Contains(Correlation.Rules[i]))
                    .ToList();

                lock (_gate)
                {
                    if (!_temporal.TryGetValue(key, out var progress))
                    {
                        EnsureTemporalCapacity(ts);
                        progress = new TemporalProgress(Correlation.Rules.Count);
                        _temporal[key] = progress;
                    }

                    // Monotonic: an out-of-order event must not make a live group look stale to the capacity sweep.
                    if (ts > progress.LastTouched)
                    {
                        progress.LastTouched = ts;
                    }

                    bool complete = Correlation.Type == SigmaCorrelationType.TemporalOrdered
                        ? AdvanceOrdered(progress, matchedIndexes, ts)
                        : AdvanceUnordered(progress, matchedIndexes, ts);
                    if (!complete)
                    {
                        return null;
                    }

                    _temporal.Remove(key);
                    return new SigmaMatchResult
                    {
                        RuleId = Rule.Id,
                        RuleTitle = Rule.Title,
                        Level = Rule.Level,
                        MitreTechniques = Rule.GetMitreTechniques(),
                        LogId = entry.LogId,
                        MatchedAtUtc = DateTimeOffset.UtcNow,
                        IsCorrelation = true,
                        GroupKey = display,
                        CorrelatedValue = Correlation.Rules.Count
                    };
                }
            }

            private bool AdvanceUnordered(TemporalProgress progress, List<int> matchedIndexes, DateTimeOffset ts)
            {
                foreach (int i in matchedIndexes)
                {
                    if (progress.SeenAt[i] is not { } seen || ts > seen)
                    {
                        progress.SeenAt[i] = ts;
                    }
                }

                DateTimeOffset windowStart = SafeSubtractWindow(progress.SeenAt.Max() ?? ts, Correlation.Timespan);
                for (int i = 0; i < progress.SeenAt.Length; i++)
                {
                    if (progress.SeenAt[i] is { } seen && seen < windowStart)
                    {
                        progress.SeenAt[i] = null; // expired out of the window
                    }
                }

                return progress.SeenAt.All(s => s.HasValue);
            }

            /// <summary>Prefixes kept per stage. ponytail: cap; the oldest start goes first under pathological interleaving.</summary>
            private const int MaxPrefixesPerStage = 16;

            private bool AdvanceOrdered(TemporalProgress progress, List<int> matchedIndexes, DateTimeOffset ts)
            {
                int n = progress.Stages.Length;

                // The group's active window is [Newest - Timespan, Newest] (LastTouched is the newest timestamp seen):
                // prefixes that started before it have expired, and an arrival older than it is outside the window.
                DateTimeOffset windowStart = SafeSubtractWindow(progress.LastTouched, Correlation.Timespan);
                foreach (var stage in progress.Stages)
                {
                    stage?.RemoveAll(p => p.Start < windowStart);
                }

                if (ts < windowStart)
                {
                    return false;
                }

                // Highest stage first, so one event never counts as two consecutive steps of the same prefix.
                for (int k = n - 1; k >= 1; k--)
                {
                    if (!matchedIndexes.Contains(k))
                    {
                        continue;
                    }

                    // Next expected step: not earlier than the prefix's previous step, within Timespan of its first.
                    foreach (var (start, last) in progress.Stages[k].ToList())
                    {
                        if (ts < last || ts - start > Correlation.Timespan)
                        {
                            continue;
                        }

                        if (k + 1 == n)
                        {
                            return true;
                        }

                        AddPrefix(progress.Stages[k + 1], (start, ts));
                    }
                }

                // A matching first step always starts a new prefix (even if the same event also advanced an older one).
                if (matchedIndexes.Contains(0))
                {
                    if (n == 1)
                    {
                        return true;
                    }

                    AddPrefix(progress.Stages[1], (ts, ts));
                }

                return false;
            }

            private static void AddPrefix(List<(DateTimeOffset Start, DateTimeOffset Last)> stage, (DateTimeOffset Start, DateTimeOffset Last) prefix)
            {
                if (stage.Any(p => p.Start >= prefix.Start && p.Last <= prefix.Last))
                {
                    return; // an existing prefix is at least as good
                }

                stage.RemoveAll(p => p.Start <= prefix.Start && p.Last >= prefix.Last);
                stage.Add(prefix);
                if (stage.Count > MaxPrefixesPerStage)
                {
                    stage.Remove(stage.MinBy(p => p.Start));
                }
            }

            private void EnsureTemporalCapacity(DateTimeOffset now)
            {
                if (_temporal.Count < MaxGroupsPerCorrelation)
                {
                    return;
                }

                // ponytail: O(groups) sweep only when the cap is hit; an expiry heap like the count path's if it ever matters.
                DateTimeOffset horizon = SafeSubtractWindow(now, Correlation.Timespan);
                foreach (var stale in _temporal.Where(kv => kv.Value.LastTouched < horizon).Select(kv => kv.Key).ToList())
                {
                    _temporal.Remove(stale);
                }

                if (_temporal.Count >= MaxGroupsPerCorrelation)
                {
                    _temporal.Remove(_temporal.MinBy(kv => kv.Value.LastTouched).Key);
                }
            }

            public SigmaMatchResult? Observe(TumLogEntry entry)
            {
                var (key, display) = BuildGroupKey(entry);
                string? value = null;
                if (Correlation.Type == SigmaCorrelationType.ValueCount)
                {
                    SigmaFieldMap.TryGetValue(entry, Correlation.Field!, out value);
                }

                lock (_gate)
                {
                    if (!_groups.TryGetValue(key, out var group))
                    {
                        EnsureCapacity(entry.TimestampUtc);
                        group = new GroupWindow(Correlation.Type == SigmaCorrelationType.ValueCount);
                        _groups[key] = group;
                    }
                    else if (group.Count > 0)
                    {
                        // Explicit bounded lateness: events older than [Newest - Timespan] are outside the active window.
                        DateTimeOffset activeStart = SafeSubtractWindow(group.Newest, Correlation.Timespan);
                        if (entry.TimestampUtc < activeStart)
                        {
                            return null;
                        }
                    }

                    DateTimeOffset prevNewest = group.Newest;
                    group.Add(entry.TimestampUtc, value);
                    if (group.Newest != prevNewest)
                    {
                        _groupNewestQueue.Enqueue(key, group.Newest);
                        if (_groupNewestQueue.Count > (_groups.Count * 2) + 64)
                        {
                            _groupOrderCompactUnderGate();
                        }
                    }

                    DateTimeOffset windowStart = SafeSubtractWindow(group.Newest, Correlation.Timespan);
                    group.EvictBefore(windowStart);

                    long aggregate = group.Aggregate;
                    if (!Correlation.Condition.IsSatisfiedBy(aggregate))
                    {
                        return null;
                    }

                    _groups.Remove(key); // restart the window: one alert per threshold crossing
                    return new SigmaMatchResult
                    {
                        RuleId = Rule.Id,
                        RuleTitle = Rule.Title,
                        Level = Rule.Level,
                        MitreTechniques = Rule.GetMitreTechniques(),
                        LogId = entry.LogId,
                        MatchedAtUtc = DateTimeOffset.UtcNow,
                        IsCorrelation = true,
                        GroupKey = display,
                        CorrelatedValue = aggregate
                    };
                }
            }

            private (string Key, string Display) BuildGroupKey(TumLogEntry entry)
            {
                if (Correlation.GroupBy.Count == 0)
                {
                    return ("*", "*");
                }

                var values = Correlation.GroupBy
                    .Select(field =>
                    {
                        SigmaFieldMap.TryGetValue(entry, field, out string? v);
                        return (field, v);
                    })
                    .ToList();

                // Length-prefixed tokens keep null ("N") and arbitrary string values unambiguous.
                string key = string.Join("|", values.Select(p => p.v == null ? "N" : $"S{p.v.Length}:{p.v}"));
                string display = string.Join(", ", values.Select(p => $"{p.field}={p.v}"));
                return (key, display);
            }

            private void EnsureCapacity(DateTimeOffset now)
            {
                if (_groups.Count < MaxGroupsPerCorrelation)
                {
                    return;
                }

                DateTimeOffset horizon = SafeSubtractWindow(now, Correlation.Timespan);
                while (_groupNewestQueue.TryPeek(out string? key, out DateTimeOffset ts) && ts < horizon)
                {
                    _groupNewestQueue.Dequeue();
                    if (_groups.TryGetValue(key, out var group) && group.Newest == ts)
                    {
                        _groups.Remove(key);
                    }
                }

                while (_groups.Count >= MaxGroupsPerCorrelation && _groupNewestQueue.TryDequeue(out string? oldestKey, out DateTimeOffset oldestTs))
                {
                    if (_groups.TryGetValue(oldestKey, out var group) && group.Newest == oldestTs)
                    {
                        _groups.Remove(oldestKey);
                    }
                }
            }

            private void _groupOrderCompactUnderGate()
            {
                _groupNewestQueue.Clear();
                foreach (var kvp in _groups)
                {
                    _groupNewestQueue.Enqueue(kvp.Key, kvp.Value.Newest);
                }
            }
        }

        private sealed class GroupWindow
        {
            private readonly bool _isValueCount;
            private readonly PriorityQueue<DateTimeOffset, DateTimeOffset>? _eventTimestamps;
            private readonly Dictionary<string, DateTimeOffset>? _latestValueTimestamps;
            private readonly PriorityQueue<(string Value, DateTimeOffset Timestamp), DateTimeOffset>? _valueQueue;

            public GroupWindow(bool isValueCount)
            {
                _isValueCount = isValueCount;
                if (isValueCount)
                {
                    _latestValueTimestamps = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
                    _valueQueue = new PriorityQueue<(string Value, DateTimeOffset Timestamp), DateTimeOffset>();
                }
                else
                {
                    _eventTimestamps = new PriorityQueue<DateTimeOffset, DateTimeOffset>();
                }
            }

            public DateTimeOffset Newest { get; private set; } = DateTimeOffset.MinValue;

            public GroupWindow Clone()
            {
                var copy = new GroupWindow(_isValueCount) { Newest = Newest };
                if (_isValueCount)
                {
                    foreach (var kvp in _latestValueTimestamps!)
                    {
                        copy._latestValueTimestamps![kvp.Key] = kvp.Value;
                    }

                    foreach (var (item, priority) in _valueQueue!.UnorderedItems)
                    {
                        copy._valueQueue!.Enqueue(item, priority);
                    }
                }
                else
                {
                    foreach (var (item, priority) in _eventTimestamps!.UnorderedItems)
                    {
                        copy._eventTimestamps!.Enqueue(item, priority);
                    }
                }

                return copy;
            }

            public int Count => _isValueCount
                ? _latestValueTimestamps!.Count
                : _eventTimestamps!.Count;

            public long Aggregate => Count;

            public void Add(DateTimeOffset timestamp, string? value)
            {
                if (timestamp > Newest) Newest = timestamp;

                if (_isValueCount)
                {
                    if (string.IsNullOrEmpty(value))
                    {
                        return;
                    }

                    if (_latestValueTimestamps!.TryGetValue(value, out DateTimeOffset existingTs))
                    {
                        if (timestamp <= existingTs)
                        {
                            return;
                        }
                    }
                    else
                    {
                        while (_latestValueTimestamps.Count >= MaxRetainedEventsPerGroup &&
                               _valueQueue!.TryDequeue(out var oldestItem, out DateTimeOffset oldestTs))
                        {
                            if (_latestValueTimestamps.TryGetValue(oldestItem.Value, out DateTimeOffset currentTs) && currentTs == oldestTs)
                            {
                                _latestValueTimestamps.Remove(oldestItem.Value);
                            }
                        }
                    }

                    _latestValueTimestamps[value] = timestamp;
                    _valueQueue!.Enqueue((value, timestamp), timestamp);

                    // Compact superseded entries periodically so memory stays O(distinctValues).
                    if (_valueQueue.Count > (_latestValueTimestamps.Count * 2) + 64)
                    {
                        _valueQueue.Clear();
                        foreach (var kvp in _latestValueTimestamps)
                        {
                            _valueQueue.Enqueue((kvp.Key, kvp.Value), kvp.Value);
                        }
                    }

                    return;
                }

                if (_eventTimestamps!.Count >= MaxRetainedEventsPerGroup)
                {
                    _eventTimestamps.Dequeue();
                }

                _eventTimestamps.Enqueue(timestamp, timestamp);
            }

            /// <summary>Evicts events older than <paramref name="windowStart"/> in amortized O(log N) per event.</summary>
            public void EvictBefore(DateTimeOffset windowStart)
            {
                if (_isValueCount)
                {
                    while (_valueQueue!.TryPeek(out var item, out DateTimeOffset ts) && ts < windowStart)
                    {
                        _valueQueue.Dequeue();
                        if (_latestValueTimestamps!.TryGetValue(item.Value, out DateTimeOffset currentTs) && currentTs == item.Timestamp)
                        {
                            _latestValueTimestamps.Remove(item.Value);
                        }
                    }

                    return;
                }

                while (_eventTimestamps!.TryPeek(out _, out DateTimeOffset ts) && ts < windowStart)
                {
                    _eventTimestamps.Dequeue();
                }
            }
        }
    }
}
