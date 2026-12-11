// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;

namespace Tum.Log.Infrastructure.Text
{
    /// <summary>
    /// Zero-allocation value-type visitor invoked when an <see cref="AhoCorasickAutomaton{TPayload}"/>
    /// reaches a matching output state during a single-pass scan.
    /// </summary>
    public interface IAhoCorasickVisitor<TPayload>
    {
        /// <summary>Receives all payloads attached to a matched automaton output state.</summary>
        void OnOutput(ReadOnlySpan<TPayload> outputs);
    }

    /// <summary>
    /// Immutable, Native-AOT-safe Aho-Corasick multi-pattern automaton packed into contiguous
    /// Compressed Sparse Row (CSR) value-type arrays with an O(1) ASCII root transition table.
    /// Scans arbitrary text spans in O(n) time with zero per-scan heap allocations.
    /// </summary>
    public sealed class AhoCorasickAutomaton<TPayload>
    {
        public static readonly AhoCorasickAutomaton<TPayload> Empty = new();

        private readonly struct StateNode
        {
            public readonly int EdgeStart;
            public readonly int EdgeCount;
            public readonly int Fail;
            public readonly int DictLink;
            public readonly int OutputSlot;
            public readonly int OutputStart;
            public readonly int OutputCount;

            public StateNode(
                int edgeStart,
                int edgeCount,
                int fail,
                int dictLink,
                int outputSlot,
                int outputStart,
                int outputCount)
            {
                EdgeStart = edgeStart;
                EdgeCount = edgeCount;
                Fail = fail;
                DictLink = dictLink;
                OutputSlot = outputSlot;
                OutputStart = outputStart;
                OutputCount = outputCount;
            }
        }

        private readonly StateNode[] _nodes;
        private readonly int[] _rootAscii;
        private readonly char[] _edgeChars;
        private readonly int[] _edgeTargets;
        private readonly TPayload[] _outputs;
        private readonly int _outputNodeCount;
        private readonly int _patternCount;
        private readonly bool _ignoreCase;

        private AhoCorasickAutomaton()
        {
            _nodes = [new StateNode(0, 0, 0, -1, -1, 0, 0)];
            _rootAscii = new int[128];
            _edgeChars = Array.Empty<char>();
            _edgeTargets = Array.Empty<int>();
            _outputs = Array.Empty<TPayload>();
            _outputNodeCount = 0;
            _patternCount = 0;
            _ignoreCase = true;
        }

        private AhoCorasickAutomaton(
            StateNode[] nodes,
            int[] rootAscii,
            char[] edgeChars,
            int[] edgeTargets,
            TPayload[] outputs,
            int outputNodeCount,
            int patternCount,
            bool ignoreCase)
        {
            _nodes = nodes;
            _rootAscii = rootAscii;
            _edgeChars = edgeChars;
            _edgeTargets = edgeTargets;
            _outputs = outputs;
            _outputNodeCount = outputNodeCount;
            _patternCount = patternCount;
            _ignoreCase = ignoreCase;
        }

        /// <summary>Gets the total number of trie states in this automaton.</summary>
        public int StateCount => _nodes.Length;

        /// <summary>Gets the number of distinct states that emit one or more pattern payloads.</summary>
        public int OutputNodeCount => _outputNodeCount;

        /// <summary>Gets the number of inserted pattern-payload entries.</summary>
        public int PatternCount => _patternCount;

        /// <summary>Gets whether this automaton contains no patterns.</summary>
        public bool IsEmpty => _patternCount == 0;

        /// <summary>
        /// Case-folds a single UTF-16 BMP code unit in a manner sound with respect to
        /// <see cref="StringComparison.OrdinalIgnoreCase"/>: any two BMP characters that compare equal
        /// under <see cref="StringComparison.OrdinalIgnoreCase"/> always map to the same folded character.
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static char FoldOrdinalIgnoreCase(char c)
        {
            if (c < 128)
            {
                return (uint)(c - 'A') <= ('Z' - 'A') ? (char)(c | 0x20) : c;
            }

            // .NET OrdinalIgnoreCase folds BMP characters via invariant uppercase (unifying e.g. 'ς'/'σ'/'Σ',
            // 'µ'/'μ'/'Μ', 'ſ'/'s'/'S'). Applying ToLowerInvariant afterwards also unifies characters such as
            // Kelvin sign '\u212A' with 'k' (at worst a harmless pre-filter candidate, never a false negative).
            return char.ToLowerInvariant(char.ToUpperInvariant(c));
        }

        /// <summary>
        /// Returns the case-folded string representation of <paramref name="value"/> using
        /// <see cref="FoldOrdinalIgnoreCase"/>.
        /// </summary>
        public static string FoldStringOrdinalIgnoreCase(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return value;
            }

            return string.Create(value.Length, value, static (span, src) =>
            {
                for (int i = 0; i < src.Length; i++)
                {
                    span[i] = FoldOrdinalIgnoreCase(src[i]);
                }
            });
        }

        /// <summary>
        /// Scans <paramref name="text"/> in a single O(n) pass starting from state 0, invoking
        /// <paramref name="visitor"/> at most once per output state for the given <paramref name="generation"/>.
        /// Multiple calls over different fields of the same event may share <paramref name="visitedOutputGen"/>
        /// and <paramref name="generation"/> to deduplicate hits across fields while keeping field boundaries isolated.
        /// </summary>
        public void Scan<TVisitor>(
            ReadOnlySpan<char> text,
            uint[] visitedOutputGen,
            uint generation,
            ref TVisitor visitor)
            where TVisitor : struct, IAhoCorasickVisitor<TPayload>
        {
            if (_patternCount == 0 || text.IsEmpty)
            {
                return;
            }

            StateNode[] nodes = _nodes;
            int[] rootAscii = _rootAscii;
            TPayload[] outputs = _outputs;
            bool ignoreCase = _ignoreCase;

            int state = 0;
            for (int i = 0; i < text.Length; i++)
            {
                char raw = text[i];
                char c = ignoreCase ? FoldOrdinalIgnoreCase(raw) : raw;

                if (state == 0)
                {
                    state = c < 128 ? rootAscii[c] : TryFindEdge(0, c);
                }
                else
                {
                    int next = TryFindEdge(state, c);
                    if (next == 0)
                    {
                        int fail = nodes[state].Fail;
                        while (fail != 0)
                        {
                            next = TryFindEdge(fail, c);
                            if (next != 0)
                            {
                                break;
                            }
                            fail = nodes[fail].Fail;
                        }

                        if (next == 0)
                        {
                            next = c < 128 ? rootAscii[c] : TryFindEdge(0, c);
                        }
                    }

                    state = next;
                }

                ref readonly StateNode current = ref nodes[state];
                int outState = current.OutputSlot >= 0 ? state : current.DictLink;
                while (outState >= 0)
                {
                    ref readonly StateNode outNode = ref nodes[outState];
                    int slot = outNode.OutputSlot;
                    if (visitedOutputGen[slot] == generation)
                    {
                        // This state and its entire dictionary-suffix chain were already processed in this scan.
                        break;
                    }

                    visitedOutputGen[slot] = generation;
                    visitor.OnOutput(outputs.AsSpan(outNode.OutputStart, outNode.OutputCount));
                    outState = outNode.DictLink;
                }
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private int TryFindEdge(int state, char c)
        {
            ref readonly StateNode node = ref _nodes[state];
            int count = node.EdgeCount;
            if (count == 0)
            {
                return 0;
            }

            int start = node.EdgeStart;
            char[] edgeChars = _edgeChars;
            if (count == 1)
            {
                return edgeChars[start] == c ? _edgeTargets[start] : 0;
            }

            if (count <= 8)
            {
                int end = start + count;
                for (int k = start; k < end; k++)
                {
                    char ec = edgeChars[k];
                    if (ec == c)
                    {
                        return _edgeTargets[k];
                    }

                    if (ec > c)
                    {
                        return 0;
                    }
                }

                return 0;
            }

            int lo = start;
            int hi = start + count - 1;
            while (lo <= hi)
            {
                int mid = (int)((uint)(lo + hi) >> 1);
                char ec = edgeChars[mid];
                if (ec == c)
                {
                    return _edgeTargets[mid];
                }

                if (ec < c)
                {
                    lo = mid + 1;
                }
                else
                {
                    hi = mid - 1;
                }
            }

            return 0;
        }

        /// <summary>
        /// Mutable trie builder that constructs an immutable CSR <see cref="AhoCorasickAutomaton{TPayload}"/>.
        /// </summary>
        public sealed class Builder
        {
            private sealed class BuildNode
            {
                public Dictionary<char, int>? Transitions;
                public int Fail;
                public int DictLink = -1;
                public List<TPayload>? Outputs;
            }

            private readonly List<BuildNode> _nodes = [new BuildNode()];
            private readonly bool _ignoreCase;
            private int _patternCount;

            public Builder(bool ignoreCase = true)
            {
                _ignoreCase = ignoreCase;
            }

            /// <summary>
            /// Inserts <paramref name="pattern"/> with associated <paramref name="payload"/>.
            /// Empty patterns are ignored.
            /// </summary>
            public void Add(string pattern, TPayload payload)
            {
                if (string.IsNullOrEmpty(pattern))
                {
                    return;
                }

                int state = 0;
                for (int i = 0; i < pattern.Length; i++)
                {
                    char c = _ignoreCase ? FoldOrdinalIgnoreCase(pattern[i]) : pattern[i];
                    BuildNode current = _nodes[state];
                    current.Transitions ??= new Dictionary<char, int>(1);
                    if (!current.Transitions.TryGetValue(c, out int next))
                    {
                        next = _nodes.Count;
                        _nodes.Add(new BuildNode());
                        current.Transitions[c] = next;
                    }

                    state = next;
                }

                _nodes[state].Outputs ??= new List<TPayload>(1);
                _nodes[state].Outputs!.Add(payload);
                _patternCount++;
            }

            /// <summary>
            /// Compiles BFS failure links, dictionary suffix links, and packs the trie into an immutable CSR automaton.
            /// </summary>
            public AhoCorasickAutomaton<TPayload> Build()
            {
                if (_patternCount == 0)
                {
                    return Empty;
                }

                int[] rootAscii = new int[128];
                var queue = new Queue<int>();

                if (_nodes[0].Transitions is { Count: > 0 } rootTrans)
                {
                    foreach (var (ch, nextState) in rootTrans)
                    {
                        _nodes[nextState].Fail = 0;
                        _nodes[nextState].DictLink = -1;
                        if (ch < 128)
                        {
                            rootAscii[ch] = nextState;
                        }

                        queue.Enqueue(nextState);
                    }
                }

                while (queue.Count > 0)
                {
                    int current = queue.Dequeue();
                    if (_nodes[current].Transitions is not { Count: > 0 } transitions)
                    {
                        continue;
                    }

                    foreach (var (ch, target) in transitions)
                    {
                        queue.Enqueue(target);

                        int failState = _nodes[current].Fail;
                        while (failState != 0 &&
                               (_nodes[failState].Transitions == null || !_nodes[failState].Transitions!.ContainsKey(ch)))
                        {
                            failState = _nodes[failState].Fail;
                        }

                        int resolvedFail = _nodes[failState].Transitions != null &&
                                           _nodes[failState].Transitions!.TryGetValue(ch, out int fNext)
                            ? fNext
                            : 0;

                        _nodes[target].Fail = resolvedFail;
                        _nodes[target].DictLink = _nodes[resolvedFail].Outputs is { Count: > 0 }
                            ? resolvedFail
                            : _nodes[resolvedFail].DictLink;
                    }
                }

                int nodeCount = _nodes.Count;
                int totalEdges = 0;
                int totalOutputs = 0;
                int outputNodeCount = 0;

                for (int i = 0; i < nodeCount; i++)
                {
                    BuildNode bn = _nodes[i];
                    if (bn.Transitions is { Count: > 0 } tr)
                    {
                        totalEdges += tr.Count;
                    }

                    if (bn.Outputs is { Count: > 0 } outs)
                    {
                        totalOutputs += outs.Count;
                        outputNodeCount++;
                    }
                }

                var frozenNodes = new StateNode[nodeCount];
                var edgeChars = totalEdges > 0 ? new char[totalEdges] : Array.Empty<char>();
                var edgeTargets = totalEdges > 0 ? new int[totalEdges] : Array.Empty<int>();
                var outputs = totalOutputs > 0 ? new TPayload[totalOutputs] : Array.Empty<TPayload>();

                int edgeCursor = 0;
                int outputCursor = 0;
                int outputSlot = 0;

                for (int i = 0; i < nodeCount; i++)
                {
                    BuildNode bn = _nodes[i];
                    int edgeStart = edgeCursor;
                    int edgeCount = 0;
                    if (bn.Transitions is { Count: > 0 } tr)
                    {
                        edgeCount = tr.Count;
                        int pos = edgeStart;
                        foreach (var (ch, target) in tr)
                        {
                            edgeChars[pos] = ch;
                            edgeTargets[pos] = target;
                            pos++;
                        }

                        if (edgeCount > 1)
                        {
                            Array.Sort(edgeChars, edgeTargets, edgeStart, edgeCount);
                        }

                        edgeCursor += edgeCount;
                    }

                    int outStart = outputCursor;
                    int outCount = 0;
                    int slot = -1;
                    if (bn.Outputs is { Count: > 0 } outs)
                    {
                        outCount = outs.Count;
                        for (int o = 0; o < outCount; o++)
                        {
                            outputs[outputCursor++] = outs[o];
                        }

                        slot = outputSlot++;
                    }

                    frozenNodes[i] = new StateNode(
                        edgeStart,
                        edgeCount,
                        bn.Fail,
                        bn.DictLink,
                        slot,
                        outStart,
                        outCount);
                }

                return new AhoCorasickAutomaton<TPayload>(
                    frozenNodes,
                    rootAscii,
                    edgeChars,
                    edgeTargets,
                    outputs,
                    outputNodeCount,
                    _patternCount,
                    _ignoreCase);
            }
        }
    }
}
