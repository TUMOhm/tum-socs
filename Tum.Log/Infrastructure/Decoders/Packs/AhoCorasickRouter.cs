// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Log.Infrastructure.Text;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    /// <summary>
    /// Immutable single-pass Aho-Corasick multi-literal router over compiled declarative decoder packs.
    /// Scans an incoming raw log line once in O(n) time to select only candidate packs whose literal
    /// pre-match strings appear, returning candidates in deterministic <c>(Priority, Id)</c> order.
    /// </summary>
    public sealed class AhoCorasickRouter
    {
        public static readonly AhoCorasickRouter Empty = new(Array.Empty<CompiledDecoderPack>());

        private readonly CompiledDecoderPack[] _packs;
        private readonly AhoCorasickAutomaton<OutputEntry> _automaton;
        private readonly bool[] _unrouted;

        [ThreadStatic]
        private static ScanScratch? _scratch;

        private readonly struct OutputEntry
        {
            public readonly int PackIndex;
            public readonly uint LiteralBit;

            public OutputEntry(int packIndex, uint literalBit)
            {
                PackIndex = packIndex;
                LiteralBit = literalBit;
            }
        }

        private sealed class ScanScratch
        {
            public uint Generation;
            public uint[] OutputGen = Array.Empty<uint>();
            public uint[] PackGen = Array.Empty<uint>();
            public uint[] PackMasks = Array.Empty<uint>();
            public int[] HitIndices = Array.Empty<int>();

            public uint BeginScan(int packCount, int outputNodeCount)
            {
                if (OutputGen.Length < outputNodeCount)
                {
                    OutputGen = new uint[Math.Max(outputNodeCount, 64)];
                }

                if (PackGen.Length < packCount)
                {
                    int cap = Math.Max(packCount, 64);
                    PackGen = new uint[cap];
                    PackMasks = new uint[cap];
                    HitIndices = new int[cap];
                }

                Generation++;
                if (Generation == 0)
                {
                    Array.Clear(OutputGen);
                    Array.Clear(PackGen);
                    Generation = 1;
                }

                return Generation;
            }
        }

        private struct PackHitVisitor : IAhoCorasickVisitor<OutputEntry>
        {
            private readonly uint[] _packGen;
            private readonly uint[] _packMasks;
            private readonly int[] _hitIndices;
            private readonly uint _generation;
            public int HitCount;
            public int OutputStateVisits;

            public PackHitVisitor(uint[] packGen, uint[] packMasks, int[] hitIndices, uint generation)
            {
                _packGen = packGen;
                _packMasks = packMasks;
                _hitIndices = hitIndices;
                _generation = generation;
                HitCount = 0;
                OutputStateVisits = 0;
            }

            public void OnOutput(ReadOnlySpan<OutputEntry> outputs)
            {
                OutputStateVisits++;
                for (int o = 0; o < outputs.Length; o++)
                {
                    int pIdx = outputs[o].PackIndex;
                    if (_packGen[pIdx] != _generation)
                    {
                        _packGen[pIdx] = _generation;
                        _packMasks[pIdx] = outputs[o].LiteralBit;
                        _hitIndices[HitCount++] = pIdx;
                    }
                    else
                    {
                        _packMasks[pIdx] |= outputs[o].LiteralBit;
                    }
                }
            }
        }

        /// <summary>
        /// Builds an immutable Aho-Corasick router from <paramref name="packs"/>, ordering packs deterministically
        /// by <see cref="CompiledDecoderPack.Priority"/> ascending then <see cref="CompiledDecoderPack.Id"/> ordinal ascending.
        /// </summary>
        public AhoCorasickRouter(IEnumerable<CompiledDecoderPack> packs)
        {
            ArgumentNullException.ThrowIfNull(packs);

            _packs = packs
                .Where(p => p is not null)
                .OrderBy(p => p.Priority)
                .ThenBy(p => p.Id, StringComparer.Ordinal)
                .ToArray();

            // Candidate merging keys packs by (Priority, Id), so two distinct packs sharing an id would be conflated.
            var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var pack in _packs)
            {
                if (!seenIds.Add(pack.Id))
                {
                    throw new ArgumentException($"Duplicate decoder pack id '{pack.Id}'; pack ids must be unique.", nameof(packs));
                }
            }

            _unrouted = new bool[_packs.Length];
            if (_packs.Length == 0)
            {
                _automaton = AhoCorasickAutomaton<OutputEntry>.Empty;
                return;
            }

            var builder = new AhoCorasickAutomaton<OutputEntry>.Builder(ignoreCase: true);
            for (int packIndex = 0; packIndex < _packs.Length; packIndex++)
            {
                var pack = _packs[packIndex];

                // Unicode case rules do not reduce to a per-char fold, so such packs skip the trie and are
                // checked directly with the same ordinal-ignore-case comparison as MatchesPreCondition.
                if (pack.MatchIgnoreCase && pack.Literals.Any(l => !System.Text.Ascii.IsValid(l)))
                {
                    _unrouted[packIndex] = true;
                    continue;
                }

                for (int litIndex = 0; litIndex < pack.Literals.Count; litIndex++)
                {
                    builder.Add(pack.Literals[litIndex], new OutputEntry(packIndex, 1u << litIndex));
                }
            }

            _automaton = builder.Build();
        }

        /// <summary>Gets all packs indexed by this router in deterministic <c>(Priority, Id)</c> order.</summary>
        public IReadOnlyList<CompiledDecoderPack> OrderedPacks => _packs;

        /// <summary>Gets the number of indexed packs.</summary>
        public int PackCount => _packs.Length;

        /// <summary>Gets the number of unique output-emitting trie states.</summary>
        internal int OutputNodeCount => _automaton.OutputNodeCount;

        /// <summary>
        /// Runs a single O(n) pass over <paramref name="rawLog"/> and returns all candidate packs whose
        /// pre-match condition and exclude-literal rules hold, in deterministic <c>(Priority, Id)</c> order.
        /// </summary>
        public IReadOnlyList<CompiledDecoderPack> MatchCandidates(string rawLog) =>
            MatchCandidates(rawLog, out _);

        internal IReadOnlyList<CompiledDecoderPack> MatchCandidates(string rawLog, out int outputStateVisits)
        {
            outputStateVisits = 0;
            if (_packs.Length == 0 || string.IsNullOrWhiteSpace(rawLog))
            {
                return Array.Empty<CompiledDecoderPack>();
            }

            ReadOnlySpan<char> trimmed = rawLog.AsSpan().Trim();
            if (trimmed.IsEmpty)
            {
                return Array.Empty<CompiledDecoderPack>();
            }

            ScanScratch scratch = _scratch ??= new ScanScratch();
            uint generation = scratch.BeginScan(_packs.Length, _automaton.OutputNodeCount);

            var visitor = new PackHitVisitor(scratch.PackGen, scratch.PackMasks, scratch.HitIndices, generation);
            if (!_automaton.IsEmpty)
            {
                _automaton.Scan(trimmed, scratch.OutputGen, generation, ref visitor);
            }

            outputStateVisits = visitor.OutputStateVisits;

            // The automaton fold is a sound superset of OrdinalIgnoreCase (e.g. Kelvin sign folds to 'k'), so for
            // non-ASCII input the hit mask may over-approximate; verify those packs directly instead of trusting it.
            bool asciiInput = System.Text.Ascii.IsValid(trimmed);
            int hitCount = visitor.HitCount;
            for (int p = 0; p < _unrouted.Length; p++)
            {
                if (_unrouted[p])
                {
                    scratch.HitIndices[hitCount++] = p;
                }
            }

            if (hitCount == 0)
            {
                return Array.Empty<CompiledDecoderPack>();
            }

            // Sort hit indices ascending so candidates strictly preserve (Priority, Id) order.
            Span<int> activeHits = scratch.HitIndices.AsSpan(0, hitCount);
            if (hitCount > 1)
            {
                activeHits.Sort();
            }

            List<CompiledDecoderPack>? candidates = null;
            for (int i = 0; i < hitCount; i++)
            {
                int pIdx = activeHits[i];
                CompiledDecoderPack pack = _packs[pIdx];
                if (pack.MatchesPreCondition(trimmed, _unrouted[pIdx] || !asciiInput ? null : scratch.PackMasks[pIdx]))
                {
                    candidates ??= new List<CompiledDecoderPack>(Math.Min(hitCount, 4));
                    candidates.Add(pack);
                }
            }

            return candidates is null ? Array.Empty<CompiledDecoderPack>() : candidates;
        }
    }
}
