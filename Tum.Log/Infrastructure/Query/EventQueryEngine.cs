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

            long scanned = 0;
            var matched = new List<TumLogEntry>();

            foreach (var entry in entries)
            {
                scanned++;

                if (request.FromUtc.HasValue && entry.TimestampUtc < request.FromUtc.Value) continue;
                if (request.ToUtc.HasValue && entry.TimestampUtc > request.ToUtc.Value) continue;
                if (request.Category.HasValue && entry.Category != request.Category.Value) continue;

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

        private static Func<TumLogEntry, bool> Compile(QueryNode node)
        {
            switch (node)
            {
                case MatchAllNode:
                    return _ => true;
                case MatchNoneNode:
                    return _ => false;
                case AndNode and:
                {
                    var left = Compile(and.Left);
                    var right = Compile(and.Right);
                    return e => left(e) && right(e);
                }
                case OrNode or:
                {
                    var left = Compile(or.Left);
                    var right = Compile(or.Right);
                    return e => left(e) || right(e);
                }
                case NotNode not:
                {
                    var inner = Compile(not.Inner);
                    return e => !inner(e);
                }
                case FreeTextNode text:
                {
                    string term = text.Term;
                    return e =>
                        Contains(e.PayloadSanitized, term) ||
                        Contains(e.EventName, term) ||
                        Contains(e.RequestPath, term) ||
                        Contains(e.ClientIp, term);
                }
                case FieldNode field:
                    return CompileField(field);
                default:
                    throw new NotSupportedException(node.GetType().Name);
            }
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
