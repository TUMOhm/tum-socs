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

        private readonly object _lock = new();
        private readonly Dictionary<string, CorrelationState> _states = new(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> _suppressedIds = new(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> _suppressedAliases = new(StringComparer.OrdinalIgnoreCase);

        public int Count
        {
            get { lock (_lock) return _states.Count; }
        }

        public IReadOnlyList<SigmaRule> Rules
        {
            get { lock (_lock) return _states.Values.Select(s => s.Rule).ToList(); }
        }

        public bool Contains(string ruleId)
        {
            lock (_lock) return _states.ContainsKey(ruleId);
        }

        /// <summary>Adds or replaces a correlation rule (replacing resets its windows).</summary>
        public void Register(SigmaRule rule, IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock)
            {
                _states[rule.Id] = new CorrelationState(rule);
                RefreshSuppressionUnderLock(aliasToCanonicalId);
            }
        }

        public bool Remove(string ruleId, IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock)
            {
                bool removed = _states.Remove(ruleId);
                RefreshSuppressionUnderLock(aliasToCanonicalId);
                return removed;
            }
        }

        public void Clear()
        {
            lock (_lock)
            {
                _states.Clear();
                RefreshSuppressionUnderLock(null);
            }
        }

        /// <summary>
        /// Atomically replaces all correlation rules under lock so concurrent evaluations never observe an empty intermediate set.
        /// </summary>
        public void ReplaceAll(IEnumerable<SigmaRule> correlationRules, IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock)
            {
                _states.Clear();
                foreach (var rule in correlationRules)
                {
                    if (rule.Correlation != null)
                    {
                        _states[rule.Id] = new CorrelationState(rule);
                    }
                }
                RefreshSuppressionUnderLock(aliasToCanonicalId);
            }
        }

        /// <summary>Call after a correlation rule's <see cref="SigmaRule.Enabled"/> flag or base rule identities change.</summary>
        public void RefreshSuppression(IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock) RefreshSuppressionUnderLock(aliasToCanonicalId);
        }

        /// <summary>
        /// Snapshots enabled correlation rules and both resolved and unresolved suppression sets under one lock,
        /// so concurrent enable/disable/removal cannot desynchronize base-rule suppression from correlation hits.
        /// </summary>
        public List<SigmaMatchResult> Process(
            TumLogEntry entry,
            ICollection<string> matchedRuleIdentifiers,
            out (HashSet<string> Ids, HashSet<string> Aliases) suppressedSnapshot)
        {
            List<CorrelationState> states;
            lock (_lock)
            {
                suppressedSnapshot = (_suppressedIds, _suppressedAliases);
                if (matchedRuleIdentifiers.Count == 0 || _states.Count == 0)
                {
                    return new List<SigmaMatchResult>();
                }

                states = _states.Values.Where(s => s.Rule.Enabled).ToList();
            }

            var results = new List<SigmaMatchResult>();
            foreach (var state in states)
            {
                if (!state.Correlation.Rules.Any(matchedRuleIdentifiers.Contains))
                {
                    continue;
                }

                if (state.HasDuplicateReferences)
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

        private void RefreshSuppressionUnderLock(IReadOnlyDictionary<string, string>? aliasToCanonicalId)
        {
            var suppressedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var generatedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var suppressedAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var generatedAliases = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var state in _states.Values)
            {
                state.HasDuplicateReferences = state.IsTemporal && state.Correlation.Rules
                    .Select(r => aliasToCanonicalId != null && aliasToCanonicalId.TryGetValue(r, out var id) ? id : r)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Count() != state.Correlation.Rules.Count;
            }

            // An invalid correlation (duplicate references) never fires, so it must not suppress its base rules either.
            foreach (var state in _states.Values.Where(s => s.Rule.Enabled && !s.HasDuplicateReferences))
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
            _suppressedIds = suppressedIds;
            _suppressedAliases = suppressedAliases;
        }

        internal static DateTimeOffset SafeSubtractWindow(DateTimeOffset timestamp, TimeSpan window)
        {
            var utc = timestamp.ToUniversalTime();
            if (window <= TimeSpan.Zero) return utc;
            return (utc - DateTimeOffset.MinValue) <= window
                ? DateTimeOffset.MinValue
                : utc - window;
        }

        private sealed class CorrelationState
        {
            private readonly object _gate = new();
            private readonly Dictionary<string, GroupWindow> _groups = new(StringComparer.Ordinal);
            private readonly PriorityQueue<string, DateTimeOffset> _groupNewestQueue = new();

            public CorrelationState(SigmaRule rule)
            {
                Rule = rule;
                Correlation = rule.Correlation!;
            }

            public SigmaRule Rule { get; }
            public SigmaCorrelation Correlation { get; }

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
