// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;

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
        private readonly bool[] _unrouted;
        private readonly Node[] _nodes;
        private readonly int[] _rootAscii;
        private readonly int _outputNodeCount;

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

        private sealed class Node
        {
            public readonly Dictionary<char, int> Transitions = new();
            public int Fail;
            public int DictLink = -1;
            public int OutputSlot = -1;
            public OutputEntry[] Outputs = Array.Empty<OutputEntry>();
            public List<OutputEntry>? BuildOutputs;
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

            _rootAscii = new int[128];
            _unrouted = new bool[_packs.Length];
            if (_packs.Length == 0)
            {
                _nodes = [new Node()];
                return;
            }

            var nodes = new List<Node> { new() };

            // 1. Insert every pack's ASCII-lowercased pre-match literals into the trie.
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
                    string literal = pack.Literals[litIndex];
                    int state = 0;
                    for (int i = 0; i < literal.Length; i++)
                    {
                        char c = FoldAscii(literal[i]);
                        if (!nodes[state].Transitions.TryGetValue(c, out int next))
                        {
                            next = nodes.Count;
                            nodes.Add(new Node());
                            nodes[state].Transitions[c] = next;
                        }
                        state = next;
                    }

                    nodes[state].BuildOutputs ??= new List<OutputEntry>(1);
                    nodes[state].BuildOutputs!.Add(new OutputEntry(packIndex, 1u << litIndex));
                }
            }

            // 2. Build failure links and dictionary suffix links via BFS without duplicating inherited output lists.
            var queue = new Queue<int>();
            foreach (var (ch, nextState) in nodes[0].Transitions)
            {
                nodes[nextState].Fail = 0;
                nodes[nextState].DictLink = -1;
                if (ch < 128)
                {
                    _rootAscii[ch] = nextState;
                }
                queue.Enqueue(nextState);
            }

            while (queue.Count > 0)
            {
                int current = queue.Dequeue();
                foreach (var (ch, target) in nodes[current].Transitions)
                {
                    queue.Enqueue(target);

                    int failState = nodes[current].Fail;
                    while (failState != 0 && !nodes[failState].Transitions.ContainsKey(ch))
                    {
                        failState = nodes[failState].Fail;
                    }

                    int resolvedFail = nodes[failState].Transitions.TryGetValue(ch, out int fNext) ? fNext : 0;
                    nodes[target].Fail = resolvedFail;
                    nodes[target].DictLink = nodes[resolvedFail].BuildOutputs is { Count: > 0 }
                        ? resolvedFail
                        : nodes[resolvedFail].DictLink;
                }
            }

            int outputSlot = 0;
            for (int i = 0; i < nodes.Count; i++)
            {
                if (nodes[i].BuildOutputs is { Count: > 0 } list)
                {
                    nodes[i].Outputs = list.ToArray();
                    nodes[i].OutputSlot = outputSlot++;
                    nodes[i].BuildOutputs = null;
                }
            }

            _outputNodeCount = outputSlot;
            _nodes = nodes.ToArray();
        }

        // Ordinal-ignore-case never equates a non-ASCII char with an ASCII one, so only A-Z may fold.
        private static char FoldAscii(char c) => char.IsAsciiLetterUpper(c) ? (char)(c | 0x20) : c;

        /// <summary>Gets all packs indexed by this router in deterministic <c>(Priority, Id)</c> order.</summary>
        public IReadOnlyList<CompiledDecoderPack> OrderedPacks => _packs;

        /// <summary>Gets the number of indexed packs.</summary>
        public int PackCount => _packs.Length;

        /// <summary>Gets the number of unique output-emitting trie states.</summary>
        internal int OutputNodeCount => _outputNodeCount;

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

            int packCount = _packs.Length;
            Span<uint> masks = packCount <= 64 ? stackalloc uint[packCount] : new uint[packCount];
            Span<int> hitIndices = packCount <= 64 ? stackalloc int[packCount] : new int[packCount];
            int visitedWords = (_outputNodeCount + 63) >> 6;
            Span<ulong> visitedOutputs = visitedWords <= 64 ? stackalloc ulong[visitedWords] : new ulong[visitedWords];
            int hitCount = 0;

            for (int p = 0; p < packCount; p++)
            {
                if (_unrouted[p])
                {
                    hitIndices[hitCount++] = p;
                }
            }

            int state = 0;
            for (int i = 0; i < trimmed.Length; i++)
            {
                char c = FoldAscii(trimmed[i]);

                if (state == 0)
                {
                    if (c < 128)
                    {
                        state = _rootAscii[c];
                    }
                    else if (_nodes[0].Transitions.TryGetValue(c, out int nextNonAscii))
                    {
                        state = nextNonAscii;
                    }
                }
                else
                {
                    while (state != 0 && !_nodes[state].Transitions.ContainsKey(c))
                    {
                        state = _nodes[state].Fail;
                    }

                    if (state == 0)
                    {
                        if (c < 128)
                        {
                            state = _rootAscii[c];
                        }
                        else if (_nodes[0].Transitions.TryGetValue(c, out int nextNonAscii))
                        {
                            state = nextNonAscii;
                        }
                    }
                    else
                    {
                        state = _nodes[state].Transitions[c];
                    }
                }

                int outState = _nodes[state].OutputSlot >= 0 ? state : _nodes[state].DictLink;
                while (outState >= 0)
                {
                    Node outNode = _nodes[outState];
                    int slot = outNode.OutputSlot;
                    ulong bit = 1UL << (slot & 63);
                    int word = slot >> 6;
                    if ((visitedOutputs[word] & bit) != 0)
                    {
                        // This state and its entire dictionary-suffix chain were already processed in this scan.
                        break;
                    }

                    visitedOutputs[word] |= bit;
                    outputStateVisits++;
                    OutputEntry[] outputs = outNode.Outputs;
                    for (int o = 0; o < outputs.Length; o++)
                    {
                        int pIdx = outputs[o].PackIndex;
                        if (masks[pIdx] == 0)
                        {
                            hitIndices[hitCount++] = pIdx;
                        }
                        masks[pIdx] |= outputs[o].LiteralBit;
                    }

                    outState = outNode.DictLink;
                }
            }

            if (hitCount == 0)
            {
                return Array.Empty<CompiledDecoderPack>();
            }

            // Sort hit indices ascending so candidates strictly preserve (Priority, Id) order.
            Span<int> activeHits = hitIndices.Slice(0, hitCount);
            activeHits.Sort();

            List<CompiledDecoderPack>? candidates = null;
            for (int i = 0; i < hitCount; i++)
            {
                int pIdx = activeHits[i];
                CompiledDecoderPack pack = _packs[pIdx];
                if (pack.MatchesPreCondition(trimmed, _unrouted[pIdx] ? null : masks[pIdx]))
                {
                    candidates ??= new List<CompiledDecoderPack>(Math.Min(hitCount, 4));
                    candidates.Add(pack);
                }
            }

            return candidates is null ? Array.Empty<CompiledDecoderPack>() : candidates;
        }
    }
}
