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

            var tokens = Tokenize(query.Trim());
            if (tokens.Count == 0)
            {
                return new MatchAllNode();
            }

            int index = 0;
            return ParseOr(tokens, ref index);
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

        private static QueryNode ParseOr(List<string> tokens, ref int index)
        {
            var left = ParseAnd(tokens, ref index);
            while (index < tokens.Count && IsKeyword(tokens[index], "OR"))
            {
                index++;
                if (index >= tokens.Count || tokens[index] == ")")
                {
                    break;
                }

                left = new OrNode(left, ParseAnd(tokens, ref index));
            }

            return left;
        }

        private static QueryNode ParseAnd(List<string> tokens, ref int index)
        {
            var left = ParseNot(tokens, ref index);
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

                left = new AndNode(left, ParseNot(tokens, ref index));
            }

            return left;
        }

        private static QueryNode ParseNot(List<string> tokens, ref int index)
        {
            if (index < tokens.Count && IsKeyword(tokens[index], "NOT"))
            {
                index++;
                return new NotNode(ParseNot(tokens, ref index));
            }

            return ParsePrimary(tokens, ref index);
        }

        private static QueryNode ParsePrimary(List<string> tokens, ref int index)
        {
            if (index >= tokens.Count)
            {
                return new MatchAllNode();
            }

            string token = tokens[index];
            if (token == "(")
            {
                index++;
                var inner = ParseOr(tokens, ref index);
                if (index < tokens.Count && tokens[index] == ")")
                {
                    index++;
                }

                return inner;
            }

            index++;
            if (token == ")" || IsKeyword(token, "AND") || IsKeyword(token, "OR"))
            {
                return new MatchNoneNode();
            }

            return ParseTerm(token);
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
