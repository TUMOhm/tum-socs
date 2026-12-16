// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace Tum.Trust.Security.Infrastructure.Query
{
    /// <summary>Parsed form of a Lucene-like event query. Every backend compiles from this one tree.</summary>
    internal abstract record QueryNode;

    internal sealed record MatchAllNode : QueryNode;

    internal sealed record MatchNoneNode : QueryNode;

    internal sealed record AndNode(QueryNode Left, QueryNode Right) : QueryNode;

    internal sealed record OrNode(QueryNode Left, QueryNode Right) : QueryNode;

    internal sealed record NotNode(QueryNode Inner) : QueryNode;

    /// <summary>Unqualified term: case-insensitive substring match across the free-text fields.</summary>
    internal sealed record FreeTextNode(string Term) : QueryNode;

    /// <summary><c>field:value</c> term; <see cref="Field"/> is the canonical field.</summary>
    internal sealed record FieldNode(QueryField Field, string Value) : QueryNode;

    internal enum QueryField
    {
        Category,
        Severity,
        EventName,
        ClientIp,
        UserId,
        RequestPath,
        HttpMethod,
        StandardAction,
        ApplicationName,
        Environment,
        StatusCode,
        LogId,
        CorrelationId,

        /// <summary>Structured attributes (<c>TumLogEntry.Attributes</c>), matched as text.</summary>
        ParentImage,
        Image,
        DestinationIp,
        DestinationPort,
        BytesReceived,

        /// <summary>Unknown field name: falls back to a payload substring match.</summary>
        Payload
    }

    /// <summary>How a field compares its value. Shared by every backend so semantics cannot drift.</summary>
    internal enum MatchKind
    {
        /// <summary>Case-sensitive equality: identifiers such as log ids, where Evt-A and evt-a are different entries.</summary>
        Exact,

        /// <summary>Case-insensitive equality; '*' has no special meaning.</summary>
        EqualsIgnoreCase,

        /// <summary>Case-insensitive; a leading and/or trailing '*' turns it into a suffix/prefix/contains match.</summary>
        Wildcard,

        /// <summary>Case-insensitive substring.</summary>
        Contains,

        /// <summary>Integer equality; non-integer values match nothing.</summary>
        Integer
    }

    /// <summary>
    /// Recursive-descent parser. Precedence: NOT &gt; AND (explicit or implicit) &gt; OR; parentheses group.
    /// Malformed input degrades the same way the original delegate compiler did (stray operators match nothing,
    /// a missing closing parenthesis is tolerated) so existing saved queries keep their meaning.
    /// </summary>
    internal static class EventQueryParser
    {
        public const int MaxQueryLength = 8192;
        public const int MaxNestingDepth = 64;
        public const int MaxNodeCount = 512;

        private static readonly Regex TokenizerRegex = new(
            @"\(|\)|(?:[^\s""'()]+|""[^""]*""|'[^']*')+",
            RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(100));

        public static QueryNode Parse(string? query)
        {
            if (string.IsNullOrWhiteSpace(query) || query.Trim() == "*")
            {
                return new MatchAllNode();
            }

            string trimmed = query.Trim();
            if (trimmed.Length > MaxQueryLength)
            {
                throw new ArgumentException($"Query exceeds maximum length of {MaxQueryLength} characters.", nameof(query));
            }

            var tokens = Tokenize(trimmed);
            if (tokens.Count == 0)
            {
                return new MatchAllNode();
            }

            if (tokens.Count > MaxNodeCount * 2)
            {
                throw new ArgumentException($"Query exceeds maximum token count of {MaxNodeCount * 2}.", nameof(query));
            }

            int index = 0;
            int nodeCount = 0;
            return ParseOr(tokens, ref index, 0, ref nodeCount);
        }

        public static MatchKind MatchKindOf(QueryField field) => field switch
        {
            QueryField.EventName or QueryField.ClientIp or QueryField.UserId
                or QueryField.RequestPath or QueryField.StandardAction
                or QueryField.ParentImage or QueryField.Image or QueryField.DestinationIp => MatchKind.Wildcard,
            QueryField.StatusCode => MatchKind.Integer,
            QueryField.LogId or QueryField.CorrelationId => MatchKind.Exact,
            QueryField.Payload => MatchKind.Contains,
            _ => MatchKind.EqualsIgnoreCase
        };

        private static List<string> Tokenize(string query)
        {
            var tokens = new List<string>();
            foreach (Match m in TokenizerRegex.Matches(query))
            {
                string val = m.Value.Trim();
                if (val.Length > 0)
                {
                    tokens.Add(val);
                }
            }

            return tokens;
        }

        private static bool IsKeyword(string token, string keyword)
            => token.Equals(keyword, StringComparison.OrdinalIgnoreCase);

        private static T CountNode<T>(T node, ref int nodeCount) where T : QueryNode
        {
            if (++nodeCount > MaxNodeCount)
            {
                throw new ArgumentException($"Query exceeds maximum AST node count of {MaxNodeCount}.");
            }

            return node;
        }

        private static QueryNode ParseOr(List<string> tokens, ref int index, int depth, ref int nodeCount)
        {
            var left = ParseAnd(tokens, ref index, depth, ref nodeCount);
            while (index < tokens.Count && IsKeyword(tokens[index], "OR"))
            {
                index++;
                if (index >= tokens.Count || tokens[index] == ")")
                {
                    break;
                }

                left = CountNode(new OrNode(left, ParseAnd(tokens, ref index, depth, ref nodeCount)), ref nodeCount);
            }

            return left;
        }

        private static QueryNode ParseAnd(List<string> tokens, ref int index, int depth, ref int nodeCount)
        {
            var left = ParseNot(tokens, ref index, depth, ref nodeCount);
            while (index < tokens.Count && tokens[index] != ")" && !IsKeyword(tokens[index], "OR"))
            {
                if (IsKeyword(tokens[index], "AND"))
                {
                    index++;
                    if (index >= tokens.Count || tokens[index] == ")")
                    {
                        break;
                    }
                }

                left = CountNode(new AndNode(left, ParseNot(tokens, ref index, depth, ref nodeCount)), ref nodeCount);
            }

            return left;
        }

        private static QueryNode ParseNot(List<string> tokens, ref int index, int depth, ref int nodeCount)
        {
            int notCount = 0;
            while (index < tokens.Count && IsKeyword(tokens[index], "NOT"))
            {
                if (depth + (++notCount) > MaxNestingDepth)
                {
                    throw new ArgumentException($"Query exceeds maximum nesting depth of {MaxNestingDepth}.");
                }

                index++;
            }

            var node = ParsePrimary(tokens, ref index, depth + notCount, ref nodeCount);
            for (int i = 0; i < notCount; i++)
            {
                node = CountNode(new NotNode(node), ref nodeCount);
            }

            return node;
        }

        private static QueryNode ParsePrimary(List<string> tokens, ref int index, int depth, ref int nodeCount)
        {
            if (index >= tokens.Count)
            {
                return CountNode(new MatchAllNode(), ref nodeCount);
            }

            string token = tokens[index];
            if (token == "(")
            {
                if (depth + 1 > MaxNestingDepth)
                {
                    throw new ArgumentException($"Query exceeds maximum nesting depth of {MaxNestingDepth}.");
                }

                index++;
                var inner = ParseOr(tokens, ref index, depth + 1, ref nodeCount);
                if (index < tokens.Count && tokens[index] == ")")
                {
                    index++;
                }

                return inner;
            }

            index++;
            if (token == ")" || IsKeyword(token, "AND") || IsKeyword(token, "OR"))
            {
                return CountNode(new MatchNoneNode(), ref nodeCount);
            }

            return CountNode(ParseTerm(token), ref nodeCount);
        }

        private static QueryNode ParseTerm(string token)
        {
            int colonIdx = token.IndexOf(':');
            if (colonIdx <= 0)
            {
                return new FreeTextNode(token.Trim('"', '\''));
            }

            string field = token.Substring(0, colonIdx).Trim().ToLowerInvariant();
            string value = token.Substring(colonIdx + 1).Trim().Trim('"', '\'');

            var canonical = field switch
            {
                "category" => QueryField.Category,
                "severity" => QueryField.Severity,
                "event" or "eventname" => QueryField.EventName,
                "ip" or "clientip" => QueryField.ClientIp,
                "user" or "userid" => QueryField.UserId,
                "path" or "requestpath" => QueryField.RequestPath,
                "method" or "httpmethod" => QueryField.HttpMethod,
                "action" or "standardaction" => QueryField.StandardAction,
                "app" or "application" => QueryField.ApplicationName,
                "env" or "environment" => QueryField.Environment,
                "status" or "statuscode" => QueryField.StatusCode,
                "logid" or "id" => QueryField.LogId,
                "correlation" or "correlationid" or "correlation_id" => QueryField.CorrelationId,
                "parentimage" or "parent" => QueryField.ParentImage,
                "image" or "process" => QueryField.Image,
                "dstip" or "destinationip" or "dst_ip" => QueryField.DestinationIp,
                "dstport" or "destinationport" or "dst_port" => QueryField.DestinationPort,
                "bytesreceived" or "bytes_in" => QueryField.BytesReceived,
                _ => QueryField.Payload
            };

            return new FieldNode(canonical, value);
        }
    }
}
