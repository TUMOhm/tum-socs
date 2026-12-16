// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Trust.Security.Infrastructure.Query
{
    /// <summary>
    /// In-memory evaluation of Lucene-like event queries. Parsing is shared with
    /// <see cref="ClickHouseQueryTranslator"/> through <see cref="EventQueryParser"/>, so a query
    /// means the same thing whether it runs here or in ClickHouse.
    /// </summary>
    public class EventQueryEngine : IEventQueryEngine
    {
        private readonly ILogger<EventQueryEngine> _logger;

        /// <summary>
        /// Initializes a new instance of the <see cref="EventQueryEngine"/> class.
        /// </summary>
        /// <param name="logger">Optional logger instance.</param>
        public EventQueryEngine(ILogger<EventQueryEngine>? logger = null)
        {
            _logger = logger ?? NullLogger<EventQueryEngine>.Instance;
        }

        /// <inheritdoc />
        public Func<TumLogEntry, bool> CompilePredicate(string query)
            => Compile(EventQueryParser.Parse(query));

        /// <inheritdoc />
        public string TranslateToSqlWhere(string query)
            => ClickHouseQueryTranslator.Translate(query).ToDisplayString();

        /// <inheritdoc />
        public EventQueryResult ExecuteQuery(IEnumerable<TumLogEntry> entries, EventQueryRequest request)
        {
            ArgumentNullException.ThrowIfNull(entries);
            ArgumentNullException.ThrowIfNull(request);

            var sw = Stopwatch.StartNew();
            var predicate = CompilePredicate(request.Query);
            HashSet<string>? logIdSet = request.LogIds is null
                ? null
                : new HashSet<string>(request.LogIds, StringComparer.Ordinal);

            long scanned = 0;
            var matched = new List<TumLogEntry>();

            foreach (var entry in entries)
            {
                scanned++;

                if (request.FromUtc.HasValue && entry.TimestampUtc < request.FromUtc.Value) continue;
                if (request.ToUtc.HasValue && entry.TimestampUtc > request.ToUtc.Value) continue;
                if (request.Category.HasValue && entry.Category != request.Category.Value) continue;
                if (logIdSet is not null && !logIdSet.Contains(entry.LogId)) continue;

                if (predicate(entry))
                {
                    matched.Add(entry);
                }
            }

            int skip = Math.Max(0, request.Offset);
            int take = Math.Clamp(request.Limit, 1, 10_000);
            var page = matched.Skip(skip).Take(take).ToList();

            sw.Stop();

            return new EventQueryResult
            {
                QueryExecuted = request.Query,
                TotalScanned = scanned,
                TotalMatched = matched.Count,
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds,
                Items = page,
                TranslatedSqlWhere = TranslateToSqlWhere(request.Query)
            };
        }

        private static Func<TumLogEntry, bool> Compile(QueryNode root)
        {
            var work = new Stack<(QueryNode Node, bool Expanded, int Count)>();
            var results = new Stack<Func<TumLogEntry, bool>>();
            int visitedNodes = 0;

            work.Push((root, false, 0));

            while (work.Count > 0)
            {
                var (node, expanded, count) = work.Pop();

                if (expanded)
                {
                    switch (node)
                    {
                        case AndNode:
                        {
                            var children = new Func<TumLogEntry, bool>[count];
                            for (int i = count - 1; i >= 0; i--)
                            {
                                children[i] = results.Pop();
                            }

                            results.Push(e =>
                            {
                                for (int i = 0; i < children.Length; i++)
                                {
                                    if (!children[i](e))
                                    {
                                        return false;
                                    }
                                }

                                return true;
                            });
                            break;
                        }
                        case OrNode:
                        {
                            var children = new Func<TumLogEntry, bool>[count];
                            for (int i = count - 1; i >= 0; i--)
                            {
                                children[i] = results.Pop();
                            }

                            results.Push(e =>
                            {
                                for (int i = 0; i < children.Length; i++)
                                {
                                    if (children[i](e))
                                    {
                                        return true;
                                    }
                                }

                                return false;
                            });
                            break;
                        }
                        case NotNode:
                        {
                            var inner = results.Pop();
                            results.Push(e => !inner(e));
                            break;
                        }
                    }

                    continue;
                }

                if (++visitedNodes > EventQueryParser.MaxNodeCount)
                {
                    throw new ArgumentException($"Query exceeds maximum AST node count of {EventQueryParser.MaxNodeCount}.");
                }

                switch (node)
                {
                    case MatchAllNode:
                        results.Push(_ => true);
                        break;
                    case MatchNoneNode:
                        results.Push(_ => false);
                        break;
                    case AndNode:
                    {
                        var flat = CollectFlatChildren<AndNode>(node, n => (n.Left, n.Right), ref visitedNodes);
                        work.Push((node, true, flat.Count));
                        for (int i = flat.Count - 1; i >= 0; i--)
                        {
                            work.Push((flat[i], false, 0));
                        }

                        break;
                    }
                    case OrNode:
                    {
                        var flat = CollectFlatChildren<OrNode>(node, n => (n.Left, n.Right), ref visitedNodes);
                        work.Push((node, true, flat.Count));
                        for (int i = flat.Count - 1; i >= 0; i--)
                        {
                            work.Push((flat[i], false, 0));
                        }

                        break;
                    }
                    case NotNode not:
                        work.Push((node, true, 1));
                        work.Push((not.Inner, false, 0));
                        break;
                    case FreeTextNode text:
                    {
                        string term = text.Term;
                        results.Push(e =>
                            Contains(e.PayloadSanitized, term) ||
                            Contains(e.EventName, term) ||
                            Contains(e.RequestPath, term) ||
                            Contains(e.ClientIp, term));
                        break;
                    }
                    case FieldNode field:
                        results.Push(CompileField(field));
                        break;
                    default:
                        throw new NotSupportedException(node.GetType().Name);
                }
            }

            return results.Pop();
        }

        private static List<QueryNode> CollectFlatChildren<TNode>(
            QueryNode root,
            Func<TNode, (QueryNode Left, QueryNode Right)> split,
            ref int visitedNodes) where TNode : QueryNode
        {
            var flat = new List<QueryNode>();
            var stack = new Stack<QueryNode>();
            var (rootLeft, rootRight) = split((TNode)root);
            stack.Push(rootRight);
            stack.Push(rootLeft);

            while (stack.Count > 0)
            {
                var current = stack.Pop();
                if (current is TNode branch)
                {
                    if (++visitedNodes > EventQueryParser.MaxNodeCount)
                    {
                        throw new ArgumentException($"Query exceeds maximum AST node count of {EventQueryParser.MaxNodeCount}.");
                    }

                    var (left, right) = split(branch);
                    stack.Push(right);
                    stack.Push(left);
                }
                else
                {
                    flat.Add(current);
                }
            }

            return flat;
        }

        private static Func<TumLogEntry, bool> CompileField(FieldNode node)
        {
            Func<TumLogEntry, string?> getter = node.Field switch
            {
                QueryField.Category => e => e.Category.ToString(),
                QueryField.Severity => e => e.Severity,
                QueryField.EventName => e => e.EventName,
                QueryField.ClientIp => e => e.ClientIp,
                QueryField.UserId => e => e.UserId,
                QueryField.RequestPath => e => e.RequestPath,
                QueryField.HttpMethod => e => e.HttpMethod,
                QueryField.StandardAction => e => e.StandardAction,
                QueryField.ApplicationName => e => e.ApplicationName,
                QueryField.Environment => e => e.Environment,
                QueryField.LogId => e => e.LogId,
                QueryField.CorrelationId => e => e.CorrelationId,
                QueryField.Payload => e => e.PayloadSanitized,
                QueryField.StatusCode => _ => null,
                QueryField.ParentImage => e => TumLogAttributes.Get(e, TumLogAttributes.ParentImage),
                QueryField.Image => e => TumLogAttributes.Get(e, TumLogAttributes.Image),
                QueryField.DestinationIp => e => TumLogAttributes.Get(e, TumLogAttributes.DestinationIp),
                QueryField.DestinationPort => e => TumLogAttributes.Get(e, TumLogAttributes.DestinationPort),
                QueryField.BytesReceived => e => TumLogAttributes.Get(e, TumLogAttributes.BytesReceived),
                _ => throw new ArgumentOutOfRangeException(nameof(node))
            };

            string value = node.Value;
            if (node.Field == QueryField.ClientIp
                && value.Contains('/', StringComparison.Ordinal)
                && IPNetwork.TryParse(value, out var cidr))
            {
                return e => !string.IsNullOrEmpty(e.ClientIp)
                    && IPAddress.TryParse(e.ClientIp, out var ip)
                    && cidr.Contains(ip);
            }

            switch (EventQueryParser.MatchKindOf(node.Field))
            {
                case MatchKind.Integer:
                    return int.TryParse(value, out int code)
                        ? e => e.StatusCode == code
                        : _ => false;
                case MatchKind.Wildcard:
                    return e => MatchWildcard(getter(e) ?? string.Empty, value);
                case MatchKind.Contains:
                    return e => Contains(getter(e), value);
                case MatchKind.Exact:
                    return e => string.Equals(getter(e), value, StringComparison.Ordinal);
                default:
                    return e => (getter(e) ?? string.Empty).Equals(value, StringComparison.OrdinalIgnoreCase);
            }
        }

        private static bool Contains(string? haystack, string needle)
            => haystack?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false;

        private static bool MatchWildcard(string input, string pattern)
        {
            if (string.IsNullOrEmpty(input) && string.IsNullOrEmpty(pattern)) return true;
            if (string.IsNullOrEmpty(input)) return false;

            if (pattern.EndsWith('*') && pattern.StartsWith('*'))
            {
                return input.Contains(pattern.Trim('*'), StringComparison.OrdinalIgnoreCase);
            }
            if (pattern.EndsWith('*'))
            {
                return input.StartsWith(pattern.TrimEnd('*'), StringComparison.OrdinalIgnoreCase);
            }
            if (pattern.StartsWith('*'))
            {
                return input.EndsWith(pattern.TrimStart('*'), StringComparison.OrdinalIgnoreCase);
            }

            return input.Equals(pattern, StringComparison.OrdinalIgnoreCase);
        }
    }
}
