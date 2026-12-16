// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Query
{
    /// <summary>A bound query parameter, sent to ClickHouse as <c>param_{Name}</c>.</summary>
    public sealed record ClickHouseQueryParameter(string Name, string Type, string Value);

    /// <summary>
    /// A WHERE expression that references user input only through <c>{name:Type}</c> placeholders.
    /// </summary>
    public sealed class ClickHouseSqlFilter
    {
        private static readonly Regex PlaceholderRegex = new(
            @"\{(?<name>[A-Za-z_][A-Za-z0-9_]*):(?<type>[A-Za-z0-9_()]+)\}",
            RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(100));

        public ClickHouseSqlFilter(string sql, IReadOnlyList<ClickHouseQueryParameter> parameters)
        {
            Sql = sql;
            Parameters = parameters;
        }

        /// <summary>Executable SQL with placeholders.</summary>
        public string Sql { get; }

        public IReadOnlyList<ClickHouseQueryParameter> Parameters { get; }

        /// <summary>
        /// Human-readable SQL with values inlined as escaped literals. For display only;
        /// it is never sent to the database.
        /// </summary>
        public string ToDisplayString()
        {
            var byName = new Dictionary<string, ClickHouseQueryParameter>(StringComparer.Ordinal);
            foreach (var p in Parameters)
            {
                byName[p.Name] = p;
            }

            return PlaceholderRegex.Replace(Sql, m =>
            {
                if (!byName.TryGetValue(m.Groups["name"].Value, out var p))
                {
                    return m.Value;
                }

                return p.Type == "String"
                    ? "'" + p.Value.Replace("\\", "\\\\").Replace("'", "\\'") + "'"
                    : p.Value;
            });
        }
    }

    /// <summary>
    /// Compiles an event query into a parameterized ClickHouse WHERE expression with the same
    /// semantics as <see cref="EventQueryEngine.CompilePredicate"/>: case-insensitive matching,
    /// leading/trailing '*' wildcards on wildcard fields, NULL treated as an empty string.
    /// </summary>
    public static class ClickHouseQueryTranslator
    {
        public static ClickHouseSqlFilter Translate(string? query, string parameterPrefix = "q")
        {
            var builder = new Builder(parameterPrefix);
            string sql = builder.Emit(EventQueryParser.Parse(query));
            return new ClickHouseSqlFilter(sql, builder.Parameters);
        }

        /// <summary>Escapes LIKE metacharacters so user text matches literally.</summary>
        internal static string EscapeLike(string value)
            => value.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");

        /// <summary>Mirrors EventQueryEngine wildcard handling: only leading/trailing '*' are special.</summary>
        internal static string WildcardToLikePattern(string pattern)
        {
            if (pattern.StartsWith('*') && pattern.EndsWith('*'))
            {
                return "%" + EscapeLike(pattern.Trim('*')) + "%";
            }

            if (pattern.EndsWith('*'))
            {
                return EscapeLike(pattern.TrimEnd('*')) + "%";
            }

            if (pattern.StartsWith('*'))
            {
                return "%" + EscapeLike(pattern.TrimStart('*'));
            }

            return EscapeLike(pattern);
        }

        private static string ColumnOf(QueryField field) => field switch
        {
            QueryField.Category => "category",
            QueryField.Severity => "severity",
            QueryField.EventName => "event_name",
            QueryField.ClientIp => "client_ip",
            QueryField.UserId => "ifNull(user_id, '')",
            QueryField.RequestPath => "ifNull(request_path, '')",
            QueryField.HttpMethod => "ifNull(http_method, '')",
            QueryField.StandardAction => "standard_action",
            QueryField.ApplicationName => "application_name",
            QueryField.Environment => "environment",
            QueryField.LogId => "log_id",
            QueryField.CorrelationId => "correlation_id",
            QueryField.StatusCode => "status_code",
            QueryField.Payload => "payload_sanitized",
            QueryField.ParentImage => AttributeColumn(TumLogAttributes.ParentImage),
            QueryField.Image => AttributeColumn(TumLogAttributes.Image),
            QueryField.DestinationIp => AttributeColumn(TumLogAttributes.DestinationIp),
            QueryField.DestinationPort => AttributeColumn(TumLogAttributes.DestinationPort),
            QueryField.BytesReceived => AttributeColumn(TumLogAttributes.BytesReceived),
            _ => throw new ArgumentOutOfRangeException(nameof(field), field, null)
        };

        /// <summary>
        /// The attribute under any spelling of the key (in-memory matching is case-insensitive, and rows written before
        /// keys were canonicalized may hold another case); '' when absent, like the ifNull columns. Keys are constants.
        /// </summary>
        private static string AttributeColumn(string key)
            => $"arrayElement(mapValues(mapFilter((k, v) -> lower(k) = '{key.ToLowerInvariant()}', attributes)), 1)";

        private sealed class Builder
        {
            public const int MaxSqlLength = 131_072;

            private enum EmitOpKind { Node, Text }

            private readonly struct EmitOp
            {
                public EmitOpKind Kind { get; init; }
                public QueryNode? Node { get; init; }
                public string? Text { get; init; }

                public static EmitOp ForNode(QueryNode node) => new() { Kind = EmitOpKind.Node, Node = node };
                public static EmitOp ForText(string text) => new() { Kind = EmitOpKind.Text, Text = text };
            }

            private readonly string _prefix;
            private readonly List<ClickHouseQueryParameter> _parameters = new();

            public Builder(string prefix) => _prefix = prefix;

            public IReadOnlyList<ClickHouseQueryParameter> Parameters => _parameters;

            public string Emit(QueryNode root)
            {
                var sb = new System.Text.StringBuilder();
                var stack = new Stack<EmitOp>();
                stack.Push(EmitOp.ForNode(root));
                int visitedNodes = 0;

                while (stack.Count > 0)
                {
                    var op = stack.Pop();
                    if (op.Kind == EmitOpKind.Text)
                    {
                        sb.Append(op.Text);
                        if (sb.Length > MaxSqlLength)
                        {
                            throw new ArgumentException($"Translated ClickHouse SQL exceeds maximum length of {MaxSqlLength} characters.");
                        }

                        continue;
                    }

                    var node = op.Node!;
                    if (++visitedNodes > EventQueryParser.MaxNodeCount)
                    {
                        throw new ArgumentException($"Query exceeds maximum AST node count of {EventQueryParser.MaxNodeCount}.");
                    }

                    switch (node)
                    {
                        case MatchAllNode:
                            sb.Append('1');
                            break;
                        case MatchNoneNode:
                            sb.Append('0');
                            break;
                        case AndNode and:
                            stack.Push(EmitOp.ForText(")"));
                            stack.Push(EmitOp.ForNode(and.Right));
                            stack.Push(EmitOp.ForText(" AND "));
                            stack.Push(EmitOp.ForNode(and.Left));
                            stack.Push(EmitOp.ForText("("));
                            break;
                        case OrNode or:
                            stack.Push(EmitOp.ForText(")"));
                            stack.Push(EmitOp.ForNode(or.Right));
                            stack.Push(EmitOp.ForText(" OR "));
                            stack.Push(EmitOp.ForNode(or.Left));
                            stack.Push(EmitOp.ForText("("));
                            break;
                        case NotNode not:
                            stack.Push(EmitOp.ForText(")"));
                            stack.Push(EmitOp.ForNode(not.Inner));
                            stack.Push(EmitOp.ForText("NOT ("));
                            break;
                        case FreeTextNode text:
                            sb.Append(EmitFreeText(text.Term));
                            break;
                        case FieldNode field:
                            sb.Append(EmitField(field));
                            break;
                        default:
                            throw new NotSupportedException(node.GetType().Name);
                    }

                    if (sb.Length > MaxSqlLength)
                    {
                        throw new ArgumentException($"Translated ClickHouse SQL exceeds maximum length of {MaxSqlLength} characters.");
                    }
                }

                return sb.ToString();
            }

            private string EmitFreeText(string term)
            {
                if (term.Length == 0)
                {
                    return "1";
                }

                if (System.Text.Ascii.IsValid(term))
                {
                    // Reuse one bound lowercase pattern across lowerUTF8()-indexed columns so ClickHouse
                    // can evaluate skip indexes across every OR branch instead of falling back to a full scan.
                    string p = Bind("String", "%" + EscapeLike(term.ToLowerInvariant()) + "%");
                    string expr = $"like(lowerUTF8(payload_sanitized), {p}) OR like(lowerUTF8(event_name), {p}) OR like(lowerUTF8(ifNull(request_path, '')), {p})";
                    if (IsIpSubstringCandidate(term))
                    {
                        expr += $" OR like(lowerUTF8(client_ip), {p})";
                    }

                    return $"({expr})";
                }

                string raw = Bind("String", "%" + EscapeLike(term) + "%");
                return $"({PayloadContains(term)} OR ilike(event_name, {raw}) OR ilike(ifNull(request_path, ''), {raw}))";
            }

            private static bool IsIpSubstringCandidate(string term)
            {
                for (int i = 0; i < term.Length; i++)
                {
                    char c = term[i];
                    bool ok = (c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f')
                        || (c >= 'A' && c <= 'F')
                        || c == '.'
                        || c == ':'
                        || c == '%';
                    if (!ok)
                    {
                        return false;
                    }
                }

                return true;
            }

            /// <summary>
            /// Case-insensitive substring on the payload as like() over lowerUTF8(): the n-gram skip index is built on that
            /// expression and supports like, not ilike. .NET's invariant lowering and ClickHouse's lowerUTF8 agree on ASCII
            /// but not on every other letter (the Kelvin sign becomes k in .NET only), so a non-ASCII term also tries
            /// ilike() on the term as typed; that OR gives up the index for such terms only.
            /// </summary>
            private string PayloadContains(string term)
            {
                string indexed = $"like(lowerUTF8(payload_sanitized), {Bind("String", "%" + EscapeLike(term.ToLowerInvariant()) + "%")})";
                return System.Text.Ascii.IsValid(term)
                    ? indexed
                    : $"({indexed} OR ilike(payload_sanitized, {Bind("String", "%" + EscapeLike(term) + "%")}))";
            }

            private string EmitField(FieldNode node)
            {
                string column = ColumnOf(node.Field);
                if (node.Field is QueryField.ClientIp or QueryField.UserId)
                {
                    return EmitIndexedIdentifierOrIpField(node, column);
                }

                switch (EventQueryParser.MatchKindOf(node.Field))
                {
                    case MatchKind.Integer:
                        // ifNull(..., 0): a missing status is "not equal" (false), not NULL, so NOT status:x
                        // includes it exactly as the in-memory engine does.
                        return int.TryParse(node.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int code)
                            ? $"ifNull({column} = {Bind("Int32", code.ToString(CultureInfo.InvariantCulture))}, 0)"
                            : "0";
                    case MatchKind.Wildcard:
                        // In memory, an empty value never matches a non-empty pattern (so user:* skips logs without a user).
                        string wildcard = $"ilike({column}, {Bind("String", WildcardToLikePattern(node.Value))})";
                        return node.Value.Length == 0 ? wildcard : $"({column} != '' AND {wildcard})";
                    case MatchKind.Contains:
                        return node.Field == QueryField.Payload
                            ? PayloadContains(node.Value)
                            : $"ilike({column}, {Bind("String", "%" + EscapeLike(node.Value) + "%")})";
                    case MatchKind.Exact:
                        return $"{column} = {Bind("String", node.Value)}";
                    default:
                        return $"ilike({column}, {Bind("String", EscapeLike(node.Value))})";
                }
            }

            private string Bind(string type, string value)
            {
                string name = _prefix + _parameters.Count.ToString(CultureInfo.InvariantCulture);
                _parameters.Add(new ClickHouseQueryParameter(name, type, value));
                return "{" + name + ":" + type + "}";
            }

            private string EmitIndexedIdentifierOrIpField(FieldNode node, string column)
            {
                if (node.Value.Length == 0)
                {
                    return $"{column} = {Bind("String", string.Empty)}";
                }

                if (node.Field == QueryField.ClientIp
                    && node.Value.Contains('/', StringComparison.Ordinal)
                    && IPNetwork.TryParse(node.Value, out var network))
                {
                    string cidrTypeCheck = network.BaseAddress.AddressFamily == AddressFamily.InterNetwork
                        ? "isIPv4String(client_ip)"
                        : "isIPv6String(client_ip)";
                    return $"({cidrTypeCheck} AND isIPAddressInRange(client_ip, {Bind("String", node.Value)}))";
                }

                if (!node.Value.Contains('*', StringComparison.Ordinal))
                {
                    return System.Text.Ascii.IsValid(node.Value)
                        ? $"lowerUTF8({column}) = {Bind("String", node.Value.ToLowerInvariant())}"
                        : $"({column} != '' AND ilike({column}, {Bind("String", EscapeLike(node.Value))}))";
                }

                if (node.Value.Trim('*').Length == 0)
                {
                    return $"{column} != ''";
                }

                return System.Text.Ascii.IsValid(node.Value)
                    ? $"({column} != '' AND like(lowerUTF8({column}), {Bind("String", WildcardToLikePattern(node.Value.ToLowerInvariant()))}))"
                    : $"({column} != '' AND ilike({column}, {Bind("String", WildcardToLikePattern(node.Value))}))";
            }
        }
    }
}
