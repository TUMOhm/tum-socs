// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Numerics;
using Tum.Log.Infrastructure.Text;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Canonical bit positions for the 18 <see cref="SigmaFieldMap"/> fields on <see cref="TumLogEntry"/>,
    /// shared by required-field bitmask pruning and the Aho-Corasick keyword pre-filter.
    /// </summary>
    internal static class SigmaFieldBits
    {
        public const int EventName = 0;
        public const int PayloadSanitized = 1;
        public const int ClientIp = 2;
        public const int RequestPath = 3;
        public const int HttpMethod = 4;
        public const int StatusCode = 5;
        public const int UserId = 6;
        public const int Severity = 7;
        public const int StandardAction = 8;
        public const int ApplicationName = 9;
        public const int Environment = 10;
        public const int ParentImage = 11;
        public const int Image = 12;
        public const int DestinationIp = 13;
        public const int DestinationPort = 14;
        public const int BytesReceived = 15;
        public const int Hostname = 16;
        public const int ProcessId = 17;

        /// <summary>Fields with low cardinality across large rule sets (deprioritized when higher-entropy clauses exist).</summary>
        public const ulong LowEntropyFieldsMask =
            (1UL << HttpMethod) |
            (1UL << Severity) |
            (1UL << StandardAction) |
            (1UL << Environment);

        public static ulong GetFieldBitMask(string fieldName)
        {
            if (!SigmaFieldMap.TryResolve(fieldName, out string mapped))
            {
                return 0UL;
            }

            int bit = mapped switch
            {
                nameof(TumLogEntry.EventName) => EventName,
                nameof(TumLogEntry.PayloadSanitized) => PayloadSanitized,
                nameof(TumLogEntry.ClientIp) => ClientIp,
                nameof(TumLogEntry.RequestPath) => RequestPath,
                nameof(TumLogEntry.HttpMethod) => HttpMethod,
                nameof(TumLogEntry.StatusCode) => StatusCode,
                nameof(TumLogEntry.UserId) => UserId,
                nameof(TumLogEntry.Severity) => Severity,
                nameof(TumLogEntry.StandardAction) => StandardAction,
                nameof(TumLogEntry.ApplicationName) => ApplicationName,
                nameof(TumLogEntry.Environment) => Environment,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.ParentImage => ParentImage,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.Image => Image,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.DestinationIp => DestinationIp,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.DestinationPort => DestinationPort,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.BytesReceived => BytesReceived,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.Hostname => Hostname,
                SigmaFieldMap.AttributePrefix + TumLogAttributes.ProcessId => ProcessId,
                _ => -1
            };

            return bit >= 0 ? (1UL << bit) : 0UL;
        }
    }

    /// <summary>
    /// Stack-allocated capture of an entry's present-field bitmask and attribute string references so
    /// <see cref="TumLogAttributes.Get"/> is never called twice per field during one evaluation.
    /// </summary>
    internal ref struct SigmaEntryFieldSnapshot
    {
        public ulong PresentMask;
        public string? EventName;
        public string? PayloadSanitized;
        public string? ClientIp;
        public string? RequestPath;
        public string? HttpMethod;
        public string? UserId;
        public string? Severity;
        public string? StandardAction;
        public string? ApplicationName;
        public string? Environment;
        public string? ParentImage;
        public string? Image;
        public string? DestinationIp;
        public string? DestinationPort;
        public string? BytesReceived;
        public string? Hostname;
        public string? ProcessId;

        public static SigmaEntryFieldSnapshot Capture(TumLogEntry entry)
        {
            var snap = new SigmaEntryFieldSnapshot
            {
                EventName = entry.EventName,
                PayloadSanitized = entry.PayloadSanitized,
                ClientIp = entry.ClientIp,
                RequestPath = entry.RequestPath,
                HttpMethod = entry.HttpMethod,
                UserId = entry.UserId,
                Severity = entry.Severity,
                StandardAction = entry.StandardAction,
                ApplicationName = entry.ApplicationName,
                Environment = entry.Environment
            };

            ulong mask = 0UL;
            if (snap.EventName != null) mask |= 1UL << SigmaFieldBits.EventName;
            if (snap.PayloadSanitized != null) mask |= 1UL << SigmaFieldBits.PayloadSanitized;
            if (snap.ClientIp != null) mask |= 1UL << SigmaFieldBits.ClientIp;
            if (snap.RequestPath != null) mask |= 1UL << SigmaFieldBits.RequestPath;
            if (snap.HttpMethod != null) mask |= 1UL << SigmaFieldBits.HttpMethod;
            if (entry.StatusCode.HasValue) mask |= 1UL << SigmaFieldBits.StatusCode;
            if (snap.UserId != null) mask |= 1UL << SigmaFieldBits.UserId;
            if (snap.Severity != null) mask |= 1UL << SigmaFieldBits.Severity;
            if (snap.StandardAction != null) mask |= 1UL << SigmaFieldBits.StandardAction;
            if (snap.ApplicationName != null) mask |= 1UL << SigmaFieldBits.ApplicationName;
            if (snap.Environment != null) mask |= 1UL << SigmaFieldBits.Environment;

            if (entry.Attributes is { Count: > 0 })
            {
                snap.ParentImage = TumLogAttributes.Get(entry, TumLogAttributes.ParentImage);
                if (snap.ParentImage != null) mask |= 1UL << SigmaFieldBits.ParentImage;

                snap.Image = TumLogAttributes.Get(entry, TumLogAttributes.Image);
                if (snap.Image != null) mask |= 1UL << SigmaFieldBits.Image;

                snap.DestinationIp = TumLogAttributes.Get(entry, TumLogAttributes.DestinationIp);
                if (snap.DestinationIp != null) mask |= 1UL << SigmaFieldBits.DestinationIp;

                snap.DestinationPort = TumLogAttributes.Get(entry, TumLogAttributes.DestinationPort);
                if (snap.DestinationPort != null) mask |= 1UL << SigmaFieldBits.DestinationPort;

                snap.BytesReceived = TumLogAttributes.Get(entry, TumLogAttributes.BytesReceived);
                if (snap.BytesReceived != null) mask |= 1UL << SigmaFieldBits.BytesReceived;

                snap.Hostname = TumLogAttributes.Get(entry, TumLogAttributes.Hostname);
                if (snap.Hostname != null) mask |= 1UL << SigmaFieldBits.Hostname;

                snap.ProcessId = TumLogAttributes.Get(entry, TumLogAttributes.ProcessId);
                if (snap.ProcessId != null) mask |= 1UL << SigmaFieldBits.ProcessId;
            }

            snap.PresentMask = mask;
            return snap;
        }

        public readonly string? GetStringFieldByBit(int bit) => bit switch
        {
            SigmaFieldBits.EventName => EventName,
            SigmaFieldBits.PayloadSanitized => PayloadSanitized,
            SigmaFieldBits.ClientIp => ClientIp,
            SigmaFieldBits.RequestPath => RequestPath,
            SigmaFieldBits.HttpMethod => HttpMethod,
            SigmaFieldBits.UserId => UserId,
            SigmaFieldBits.Severity => Severity,
            SigmaFieldBits.StandardAction => StandardAction,
            SigmaFieldBits.ApplicationName => ApplicationName,
            SigmaFieldBits.Environment => Environment,
            SigmaFieldBits.ParentImage => ParentImage,
            SigmaFieldBits.Image => Image,
            SigmaFieldBits.DestinationIp => DestinationIp,
            SigmaFieldBits.DestinationPort => DestinationPort,
            SigmaFieldBits.BytesReceived => BytesReceived,
            SigmaFieldBits.Hostname => Hostname,
            SigmaFieldBits.ProcessId => ProcessId,
            _ => null
        };
    }

    /// <summary>
    /// A disjunctive clause of already case-folded, non-empty, BMP-only literal substrings:
    /// if the enclosing Sigma sub-expression matches an event, at least one literal in <see cref="Literals"/>
    /// MUST appear in one of the fields indicated by <see cref="FieldMask"/> (or in the evasion-normalized
    /// form of a field in <see cref="NormalizedFieldMask"/>).
    /// </summary>
    internal sealed class SigmaKeywordClause
    {
        public string[] Literals { get; }
        public ulong FieldMask { get; }
        public ulong NormalizedFieldMask { get; }
        public int MinLiteralLength { get; }

        public SigmaKeywordClause(string[] literals, ulong fieldMask, ulong normalizedFieldMask)
        {
            Literals = literals;
            FieldMask = fieldMask;
            NormalizedFieldMask = normalizedFieldMask;

            int minLen = int.MaxValue;
            for (int i = 0; i < literals.Length; i++)
            {
                if (literals[i].Length < minLen)
                {
                    minLen = literals[i].Length;
                }
            }

            MinLiteralLength = minLen == int.MaxValue ? 0 : minLen;
        }
    }

    /// <summary>
    /// Conjunction (CNF) of necessary <see cref="SigmaKeywordClause"/>s extracted at rule compile time.
    /// An empty <see cref="Clauses"/> array represents an unconstrained formula (no necessary literal;
    /// the rule must always be treated as a candidate).
    /// </summary>
    internal readonly struct SigmaPreFilterFormula
    {
        internal const int MaxClauseLiterals = 64;
        internal const int MaxClausesPerFormula = 32;

        public static readonly SigmaPreFilterFormula Unconstrained = new(Array.Empty<SigmaKeywordClause>());

        public SigmaKeywordClause[] Clauses { get; }

        public bool IsUnconstrained => Clauses == null || Clauses.Length == 0;

        public SigmaPreFilterFormula(SigmaKeywordClause[] clauses)
        {
            Clauses = clauses ?? Array.Empty<SigmaKeywordClause>();
        }

        /// <summary>
        /// Extracts provably necessary keyword clauses for a single Sigma field predicate.
        /// </summary>
        public static SigmaPreFilterFormula FromFieldPredicate(
            string fieldName,
            Type propertyType,
            List<string> values,
            SigmaModifiers modifiers,
            bool evasionAware)
        {
            if (propertyType != typeof(string) || values.Count == 0)
            {
                return Unconstrained;
            }

            if (modifiers.Match is not (SigmaMatch.Exact or SigmaMatch.Contains or SigmaMatch.StartsWith or SigmaMatch.EndsWith))
            {
                return Unconstrained;
            }

            ulong fieldBit = SigmaFieldBits.GetFieldBitMask(fieldName);
            if (fieldBit == 0UL)
            {
                return Unconstrained;
            }

            bool isContainsEvasion = evasionAware && modifiers.Match == SigmaMatch.Contains;

            if (!modifiers.All)
            {
                // OR across values: every value must yield bounded non-empty BMP literals, or the whole OR is unconstrained.
                var sink = new HashSet<string>(StringComparer.Ordinal);
                bool anyNormalized = false;
                for (int i = 0; i < values.Count; i++)
                {
                    if (!TryCollectValueLiterals(values[i], modifiers, isContainsEvasion, sink, ref anyNormalized))
                    {
                        return Unconstrained;
                    }
                }

                if (sink.Count == 0)
                {
                    return Unconstrained;
                }

                return new SigmaPreFilterFormula([
                    new SigmaKeywordClause(ToSortedArray(sink), fieldBit, anyNormalized ? fieldBit : 0UL)
                ]);
            }

            // AND across values (`|all`): each constrained value contributes its own necessary clause.
            // An individual unconstrained value (e.g. empty string or excessive windash fanout) is simply omitted.
            var clauses = new List<SigmaKeywordClause>(Math.Min(values.Count, MaxClausesPerFormula));
            for (int i = 0; i < values.Count; i++)
            {
                var sink = new HashSet<string>(StringComparer.Ordinal);
                bool anyNormalized = false;
                if (TryCollectValueLiterals(values[i], modifiers, isContainsEvasion, sink, ref anyNormalized) && sink.Count > 0)
                {
                    clauses.Add(new SigmaKeywordClause(ToSortedArray(sink), fieldBit, anyNormalized ? fieldBit : 0UL));
                    if (clauses.Count >= MaxClausesPerFormula)
                    {
                        break;
                    }
                }
            }

            return clauses.Count == 0 ? Unconstrained : new SigmaPreFilterFormula(clauses.ToArray());
        }

        /// <summary>
        /// Conjunction: if <c>left AND right</c> holds, every clause required by <paramref name="left"/>
        /// and every clause required by <paramref name="right"/> must hold.
        /// </summary>
        public static SigmaPreFilterFormula And(SigmaPreFilterFormula left, SigmaPreFilterFormula right)
        {
            if (left.IsUnconstrained) return right;
            if (right.IsUnconstrained) return left;

            int total = left.Clauses.Length + right.Clauses.Length;
            if (total <= MaxClausesPerFormula)
            {
                var merged = new SigmaKeywordClause[total];
                Array.Copy(left.Clauses, 0, merged, 0, left.Clauses.Length);
                Array.Copy(right.Clauses, 0, merged, left.Clauses.Length, right.Clauses.Length);
                return new SigmaPreFilterFormula(merged);
            }

            var combined = new List<SigmaKeywordClause>(total);
            combined.AddRange(left.Clauses);
            combined.AddRange(right.Clauses);
            combined.Sort(CompareClauseCompactness);
            return new SigmaPreFilterFormula(combined.GetRange(0, MaxClausesPerFormula).ToArray());
        }

        /// <summary>
        /// Disjunction: if <c>left OR right</c> holds and both sides have necessary clauses,
        /// picking one clause from each side and taking their union is provably necessary.
        /// If either side is unconstrained (e.g. a <c>not</c> or regex-only branch), the disjunction is unconstrained.
        /// </summary>
        public static SigmaPreFilterFormula Or(SigmaPreFilterFormula left, SigmaPreFilterFormula right)
        {
            if (left.IsUnconstrained || right.IsUnconstrained)
            {
                return Unconstrained;
            }

            SigmaKeywordClause bestLeft = PickMostCompactClause(left.Clauses);
            SigmaKeywordClause bestRight = PickMostCompactClause(right.Clauses);

            var mergedSet = new HashSet<string>(bestLeft.Literals, StringComparer.Ordinal);
            for (int i = 0; i < bestRight.Literals.Length; i++)
            {
                mergedSet.Add(bestRight.Literals[i]);
                if (mergedSet.Count > MaxClauseLiterals)
                {
                    return Unconstrained;
                }
            }

            return new SigmaPreFilterFormula([
                new SigmaKeywordClause(
                    ToSortedArray(mergedSet),
                    bestLeft.FieldMask | bestRight.FieldMask,
                    bestLeft.NormalizedFieldMask | bestRight.NormalizedFieldMask)
            ]);
        }

        /// <summary>
        /// Negation: <c>not X</c> can match without any positive literal, so it is always unconstrained.
        /// </summary>
        public static SigmaPreFilterFormula Not(SigmaPreFilterFormula _) => Unconstrained;

        private static bool TryCollectValueLiterals(
            string value,
            SigmaModifiers modifiers,
            bool isContainsEvasion,
            HashSet<string> sink,
            ref bool anyNormalized)
        {
            bool sawVariant = false;
            foreach (string variant in modifiers.ExpandValue(value))
            {
                sawVariant = true;
                if (string.IsNullOrEmpty(variant) || ContainsSurrogate(variant))
                {
                    return false;
                }

                string foldedRaw = AhoCorasickAutomaton<int>.FoldStringOrdinalIgnoreCase(variant);
                sink.Add(foldedRaw);
                if (sink.Count > MaxClauseLiterals)
                {
                    return false;
                }

                if (isContainsEvasion)
                {
                    // Aligns strictly with SigmaRuleEngine.BuildFieldComparison:
                    // when canonicalValue is non-empty, normalizedForm searches Normalize(field) for canonicalValue;
                    // when canonicalValue is empty (e.g. zero-width-only literal), normalizedForm falls back to raw variant.
                    string canonical = SigmaEvasionNormalizer.Normalize(variant);
                    if (canonical.Length > 0)
                    {
                        if (ContainsSurrogate(canonical))
                        {
                            return false;
                        }

                        string foldedCanon = AhoCorasickAutomaton<int>.FoldStringOrdinalIgnoreCase(canonical);
                        sink.Add(foldedCanon);
                        if (sink.Count > MaxClauseLiterals)
                        {
                            return false;
                        }

                        anyNormalized = true;
                    }
                }
            }

            return sawVariant;
        }

        private static bool ContainsSurrogate(string text)
        {
            for (int i = 0; i < text.Length; i++)
            {
                if (char.IsSurrogate(text[i]))
                {
                    return true;
                }
            }

            return false;
        }

        private static SigmaKeywordClause PickMostCompactClause(SigmaKeywordClause[] clauses)
        {
            SigmaKeywordClause best = clauses[0];
            for (int i = 1; i < clauses.Length; i++)
            {
                if (CompareClauseCompactness(clauses[i], best) < 0)
                {
                    best = clauses[i];
                }
            }

            return best;
        }

        private static int CompareClauseCompactness(SigmaKeywordClause a, SigmaKeywordClause b)
        {
            int cmp = a.Literals.Length.CompareTo(b.Literals.Length);
            if (cmp != 0) return cmp;
            return b.MinLiteralLength.CompareTo(a.MinLiteralLength);
        }

        private static string[] ToSortedArray(HashSet<string> set)
        {
            var arr = new string[set.Count];
            set.CopyTo(arr);
            if (arr.Length > 1)
            {
                Array.Sort(arr, StringComparer.Ordinal);
            }

            return arr;
        }
    }

    /// <summary>
    /// Snapshot-immutable diagnostics for <see cref="SigmaKeywordPrefilter"/>.
    /// </summary>
    public readonly record struct SigmaKeywordPrefilterStats(
        int TotalRules,
        int IndexedRules,
        int KeywordlessRules,
        int PatternCount,
        int StateCount);

    /// <summary>
    /// Immutable snapshot Aho-Corasick pre-filter over compiled Sigma rules.
    /// Selects the most selective provably-necessary clause(s) per rule at snapshot build time,
    /// scans only the relevant present string fields once in O(n) time at evaluation, and returns
    /// candidate rule indices in deterministic registration order (to be merged with keyword-less rules).
    /// </summary>
    internal sealed class SigmaKeywordPrefilter
    {
        public static readonly SigmaKeywordPrefilter Empty = new(
            AhoCorasickAutomaton<RuleClauseOutput>.Empty,
            Array.Empty<byte>(),
            Array.Empty<int>(),
            indexedRuleCount: 0,
            scannedFieldsMask: 0UL,
            normalizedFieldsMask: 0UL);

        private const int MaxSelectedClausesPerRule = 4; // bits 0..3; bit 7 (0x80) is EmittedBit
        private const int SecondaryClauseMaxDf = 32;
        private const int SecondaryClauseMinLength = 3;
        private const int SecondaryClauseMaxLiterals = 8;
        private const byte EmittedBit = 0x80;

        private readonly struct RuleClauseOutput
        {
            public readonly int RuleIndex;
            public readonly byte ClauseBit;

            public RuleClauseOutput(int ruleIndex, byte clauseBit)
            {
                RuleIndex = ruleIndex;
                ClauseBit = clauseBit;
            }
        }

        private sealed class ScanScratch
        {
            public uint Generation;
            public uint[] OutputGen = Array.Empty<uint>();
            public uint[] RuleGen = Array.Empty<uint>();
            public byte[] RuleClauseMask = Array.Empty<byte>();
            public int[] CandidateRules = Array.Empty<int>();

            public uint BeginScan(int ruleCount, int outputNodeCount)
            {
                if (OutputGen.Length < outputNodeCount)
                {
                    OutputGen = new uint[Math.Max(outputNodeCount, 64)];
                }

                if (RuleGen.Length < ruleCount)
                {
                    int cap = Math.Max(ruleCount, 64);
                    RuleGen = new uint[cap];
                    RuleClauseMask = new byte[cap];
                    CandidateRules = new int[cap];
                }

                Generation++;
                if (Generation == 0)
                {
                    Array.Clear(OutputGen);
                    Array.Clear(RuleGen);
                    Generation = 1;
                }

                return Generation;
            }
        }

        private struct RuleCandidateVisitor : IAhoCorasickVisitor<RuleClauseOutput>
        {
            private readonly uint[] _ruleGen;
            private readonly byte[] _ruleClauseMask;
            private readonly byte[] _requiredClauseMask;
            private readonly int[] _candidateRules;
            private readonly uint _generation;
            public int CandidateCount;

            public RuleCandidateVisitor(
                uint[] ruleGen,
                byte[] ruleClauseMask,
                byte[] requiredClauseMask,
                int[] candidateRules,
                uint generation)
            {
                _ruleGen = ruleGen;
                _ruleClauseMask = ruleClauseMask;
                _requiredClauseMask = requiredClauseMask;
                _candidateRules = candidateRules;
                _generation = generation;
                CandidateCount = 0;
            }

            public void OnOutput(ReadOnlySpan<RuleClauseOutput> outputs)
            {
                for (int i = 0; i < outputs.Length; i++)
                {
                    int ruleIdx = outputs[i].RuleIndex;
                    byte mask;
                    if (_ruleGen[ruleIdx] != _generation)
                    {
                        _ruleGen[ruleIdx] = _generation;
                        mask = outputs[i].ClauseBit;
                    }
                    else
                    {
                        mask = (byte)(_ruleClauseMask[ruleIdx] | outputs[i].ClauseBit);
                    }

                    if (mask == _requiredClauseMask[ruleIdx])
                    {
                        // Mark EmittedBit (0x80) so subsequent hits for this rule cannot duplicate it.
                        _ruleClauseMask[ruleIdx] = (byte)(mask | EmittedBit);
                        _candidateRules[CandidateCount++] = ruleIdx;
                    }
                    else
                    {
                        _ruleClauseMask[ruleIdx] = mask;
                    }
                }
            }
        }

        [ThreadStatic]
        private static ScanScratch? _scratch;

        private readonly AhoCorasickAutomaton<RuleClauseOutput> _automaton;
        private readonly byte[] _requiredClauseMask;
        private readonly int[] _keywordlessRuleIndices;
        private readonly int _indexedRuleCount;
        private readonly ulong _scannedFieldsMask;
        private readonly ulong _normalizedFieldsMask;

        private SigmaKeywordPrefilter(
            AhoCorasickAutomaton<RuleClauseOutput> automaton,
            byte[] requiredClauseMask,
            int[] keywordlessRuleIndices,
            int indexedRuleCount,
            ulong scannedFieldsMask,
            ulong normalizedFieldsMask)
        {
            _automaton = automaton;
            _requiredClauseMask = requiredClauseMask;
            _keywordlessRuleIndices = keywordlessRuleIndices;
            _indexedRuleCount = indexedRuleCount;
            _scannedFieldsMask = scannedFieldsMask;
            _normalizedFieldsMask = normalizedFieldsMask;
        }

        public bool IsEmpty => _automaton.IsEmpty;

        public int[] KeywordlessRuleIndices => _keywordlessRuleIndices;

        public SigmaKeywordPrefilterStats Stats => new(
            TotalRules: _requiredClauseMask.Length,
            IndexedRules: _indexedRuleCount,
            KeywordlessRules: _keywordlessRuleIndices.Length,
            PatternCount: _automaton.PatternCount,
            StateCount: _automaton.StateCount);

        public static SigmaKeywordPrefilter Build<TCompiled>(
            TCompiled[] rules,
            Func<TCompiled, SigmaPreFilterFormula> formulaSelector)
        {
            if (rules.Length == 0)
            {
                return Empty;
            }

            // 1. Compute per-literal rule document frequency across the snapshot so we select
            //    the rarest, most selective clause(s) per rule and avoid high-fanout tokens like "POST".
            var literalDf = new Dictionary<string, int>(StringComparer.Ordinal);
            var perRuleSeen = new HashSet<string>(StringComparer.Ordinal);
            var formulas = new SigmaPreFilterFormula[rules.Length];

            for (int r = 0; r < rules.Length; r++)
            {
                var formula = formulaSelector(rules[r]);
                formulas[r] = formula;
                if (formula.IsUnconstrained)
                {
                    continue;
                }

                perRuleSeen.Clear();
                for (int c = 0; c < formula.Clauses.Length; c++)
                {
                    string[] lits = formula.Clauses[c].Literals;
                    for (int l = 0; l < lits.Length; l++)
                    {
                        if (perRuleSeen.Add(lits[l]))
                        {
                            literalDf[lits[l]] = literalDf.TryGetValue(lits[l], out int count) ? count + 1 : 1;
                        }
                    }
                }
            }

            // 2. Partition rules into keyword-indexed vs keyword-less and build one case-insensitive automaton
            //    for the snapshot so incoming raw event text is case-folded on the fly via FoldOrdinalIgnoreCase.
            var builder = new AhoCorasickAutomaton<RuleClauseOutput>.Builder(ignoreCase: true);
            var requiredMasks = new byte[rules.Length];
            var keywordless = new List<int>();
            int indexedCount = 0;
            ulong scannedFieldsMask = 0UL;
            ulong normalizedFieldsMask = 0UL;

            var scoredClauses = new List<(SigmaKeywordClause Clause, long Score, int SumDf)>();
            var selectedClauses = new List<SigmaKeywordClause>(MaxSelectedClausesPerRule);

            for (int r = 0; r < rules.Length; r++)
            {
                var formula = formulas[r];
                if (formula.IsUnconstrained)
                {
                    keywordless.Add(r);
                    continue;
                }

                scoredClauses.Clear();
                for (int c = 0; c < formula.Clauses.Length; c++)
                {
                    SigmaKeywordClause clause = formula.Clauses[c];
                    int sumDf = 0;
                    for (int l = 0; l < clause.Literals.Length; l++)
                    {
                        sumDf += literalDf[clause.Literals[l]];
                    }

                    long score = ComputeClauseScore(clause, sumDf);
                    scoredClauses.Add((clause, score, sumDf));
                }

                if (scoredClauses.Count > 1)
                {
                    scoredClauses.Sort(static (a, b) =>
                    {
                        int cmp = a.Score.CompareTo(b.Score);
                        if (cmp != 0) return cmp;
                        cmp = a.Clause.Literals.Length.CompareTo(b.Clause.Literals.Length);
                        if (cmp != 0) return cmp;
                        return string.CompareOrdinal(a.Clause.Literals[0], b.Clause.Literals[0]);
                    });
                }

                // Always keep the single most selective clause; keep up to MaxSelectedClausesPerRule - 1
                // additional clauses only when they are themselves selective (low DF, >= 3 chars, compact).
                selectedClauses.Clear();
                for (int i = 0; i < scoredClauses.Count && selectedClauses.Count < MaxSelectedClausesPerRule; i++)
                {
                    var (clause, _, sumDf) = scoredClauses[i];
                    if (selectedClauses.Count > 0)
                    {
                        if (sumDf > SecondaryClauseMaxDf ||
                            clause.MinLiteralLength < SecondaryClauseMinLength ||
                            clause.Literals.Length > SecondaryClauseMaxLiterals)
                        {
                            continue;
                        }

                        if (IsDuplicateClause(selectedClauses, clause))
                        {
                            continue;
                        }
                    }

                    byte clauseBit = (byte)(1 << selectedClauses.Count);
                    for (int l = 0; l < clause.Literals.Length; l++)
                    {
                        builder.Add(clause.Literals[l], new RuleClauseOutput(r, clauseBit));
                    }

                    scannedFieldsMask |= clause.FieldMask;
                    normalizedFieldsMask |= clause.NormalizedFieldMask;
                    selectedClauses.Add(clause);
                }

                requiredMasks[r] = (byte)((1 << selectedClauses.Count) - 1);
                indexedCount++;
            }

            return new SigmaKeywordPrefilter(
                builder.Build(),
                requiredMasks,
                keywordless.ToArray(),
                indexedCount,
                scannedFieldsMask,
                normalizedFieldsMask);
        }

        /// <summary>
        /// Runs one O(n) automaton pass over the entry's relevant present string fields and writes
        /// matching candidate rule indices (sorted ascending) into <paramref name="candidateBuffer"/>.
        /// </summary>
        public int FindCandidates(in SigmaEntryFieldSnapshot fields, out int[] candidateBuffer)
        {
            ulong fieldsToScan = fields.PresentMask & _scannedFieldsMask;
            if (_automaton.IsEmpty || fieldsToScan == 0UL)
            {
                candidateBuffer = Array.Empty<int>();
                return 0;
            }

            ScanScratch scratch = _scratch ??= new ScanScratch();
            uint generation = scratch.BeginScan(_requiredClauseMask.Length, _automaton.OutputNodeCount);

            var visitor = new RuleCandidateVisitor(
                scratch.RuleGen,
                scratch.RuleClauseMask,
                _requiredClauseMask,
                scratch.CandidateRules,
                generation);

            ulong remaining = fieldsToScan;
            while (remaining != 0UL)
            {
                int bit = BitOperations.TrailingZeroCount(remaining);
                remaining &= remaining - 1UL;

                string? value = fields.GetStringFieldByBit(bit);
                if (string.IsNullOrEmpty(value))
                {
                    continue;
                }

                _automaton.Scan(value.AsSpan(), scratch.OutputGen, generation, ref visitor);

                if (((1UL << bit) & _normalizedFieldsMask) != 0UL)
                {
                    string normalized = SigmaEvasionNormalizer.Normalize(value);
                    if (!ReferenceEquals(normalized, value) && normalized.Length > 0)
                    {
                        _automaton.Scan(normalized.AsSpan(), scratch.OutputGen, generation, ref visitor);
                    }
                }
            }

            int count = visitor.CandidateCount;
            if (count > 1)
            {
                scratch.CandidateRules.AsSpan(0, count).Sort();
            }

            candidateBuffer = scratch.CandidateRules;
            return count;
        }

        private static long ComputeClauseScore(SigmaKeywordClause clause, int sumDf)
        {
            long shortPenalty = clause.MinLiteralLength switch
            {
                <= 1 => 10_000,
                2 => 1_000,
                _ => 0
            };

            bool onlyLowEntropy =
                (clause.FieldMask & SigmaFieldBits.LowEntropyFieldsMask) != 0UL &&
                (clause.FieldMask & ~SigmaFieldBits.LowEntropyFieldsMask) == 0UL;
            long entropyPenalty = onlyLowEntropy ? 500 : 0;

            return (long)sumDf * 10
                   + shortPenalty
                   + entropyPenalty
                   + clause.Literals.Length * 4
                   - Math.Min(clause.MinLiteralLength, 16);
        }

        private static bool IsDuplicateClause(
            List<SigmaKeywordClause> selectedClauses,
            SigmaKeywordClause candidate)
        {
            for (int j = 0; j < selectedClauses.Count; j++)
            {
                string[] prev = selectedClauses[j].Literals;
                if (prev.Length != candidate.Literals.Length)
                {
                    continue;
                }

                bool equal = true;
                for (int k = 0; k < prev.Length; k++)
                {
                    if (!string.Equals(prev[k], candidate.Literals[k], StringComparison.Ordinal))
                    {
                        equal = false;
                        break;
                    }
                }

                if (equal)
                {
                    return true;
                }
            }

            return false;
        }
    }
}
