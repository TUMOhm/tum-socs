// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Trust.Security.Infrastructure.Query
{
    /// <summary>
    /// Checks a model's proposed hunt before anything runs. The model may only answer with
    /// <c>{ "dslQuery", "fromUtc", "toUtc", "category"?, "limit"? }</c>; the query must be event-query DSL (never SQL),
    /// parse, stay small (at most <see cref="MaxNodes"/> nodes, no bare <c>*</c>), cover a bounded window (at most
    /// <see cref="MaxWindow"/>, ending no later than now) and ask for at most <see cref="MaxLimit"/> rows. Anything else
    /// is refused with the reason; nothing is repaired.
    /// </summary>
    public static partial class PromptQueryValidator
    {
        public const int MaxNodes = 20;
        public const int MaxLimit = 500;
        public const int MaxQueryLength = 512;
        public static readonly TimeSpan MaxWindow = TimeSpan.FromHours(24);

        /// <summary>Clock skew allowed between the model's "now" and ours.</summary>
        public static readonly TimeSpan FutureTolerance = TimeSpan.FromMinutes(5);

        private static readonly HashSet<string> AllowedKeys = new(StringComparer.Ordinal) { "dslQuery", "fromUtc", "toUtc", "category", "limit" };

        // Statement shapes and comment/terminator tokens: the DSL has no use for any of them.
        [GeneratedRegex(@"(?i)^\s*(select|insert|update|delete|drop|alter|create|truncate|with|exec|execute|merge|grant|union)\b|;|--|/\*|\*/|`|\b(union\s+(all\s+)?select|or\s+1\s*=\s*1|sleep\s*\(|benchmark\s*\()", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
        private static partial Regex SqlShapeRegex();

        /// <summary>Validates the raw model output; on success returns the request to run.</summary>
        public static bool TryValidate(string? modelOutput, DateTimeOffset nowUtc, out EventQueryRequest? request, out string error)
        {
            request = null;
            if (string.IsNullOrWhiteSpace(modelOutput))
            {
                error = "The model returned nothing.";
                return false;
            }

            JsonElement root;
            try
            {
                using var document = JsonDocument.Parse(StripCodeFence(modelOutput));
                root = document.RootElement.Clone();
            }
            catch (JsonException)
            {
                error = "The model did not return a JSON object.";
                return false;
            }

            if (root.ValueKind != JsonValueKind.Object)
            {
                error = "The model did not return a JSON object.";
                return false;
            }

            foreach (var property in root.EnumerateObject())
            {
                if (!AllowedKeys.Contains(property.Name))
                {
                    error = $"Unexpected key '{Truncate(property.Name)}': only dslQuery, fromUtc, toUtc, category and limit are allowed.";
                    return false;
                }
            }

            if (!TryString(root, "dslQuery", out string? dsl) || string.IsNullOrWhiteSpace(dsl))
            {
                error = "dslQuery is required.";
                return false;
            }

            dsl = dsl.Trim();
            if (dsl.Length > MaxQueryLength)
            {
                error = $"dslQuery is longer than {MaxQueryLength} characters.";
                return false;
            }

            if (IsSqlShaped(dsl))
            {
                error = "dslQuery looks like SQL; only the event query DSL is accepted.";
                return false;
            }

            var ast = EventQueryParser.Parse(dsl);
            if (ast is MatchAllNode || HasUnboundedWildcard(ast))
            {
                error = "dslQuery must not match everything (no bare '*' terms).";
                return false;
            }

            int nodes = CountNodes(ast);
            if (nodes > MaxNodes)
            {
                error = $"dslQuery has {nodes} terms and operators; the limit is {MaxNodes}.";
                return false;
            }

            if (!TryTime(root, "fromUtc", out var from) || !TryTime(root, "toUtc", out var to))
            {
                error = "fromUtc and toUtc are required ISO-8601 timestamps.";
                return false;
            }

            if (to <= from)
            {
                error = "toUtc must be after fromUtc.";
                return false;
            }

            if (to - from > MaxWindow)
            {
                error = $"The time window is longer than {MaxWindow.TotalHours:0} hours.";
                return false;
            }

            if (to > nowUtc + FutureTolerance)
            {
                error = "toUtc is in the future.";
                return false;
            }

            LogCategory? category = null;
            if (root.TryGetProperty("category", out var categoryElement) && categoryElement.ValueKind != JsonValueKind.Null)
            {
                if (categoryElement.ValueKind != JsonValueKind.String ||
                    !Enum.TryParse(categoryElement.GetString(), ignoreCase: true, out LogCategory parsed) ||
                    !Enum.IsDefined(parsed) || int.TryParse(categoryElement.GetString(), out _))
                {
                    error = "category is not a known log category.";
                    return false;
                }

                category = parsed;
            }

            int limit = 100;
            if (root.TryGetProperty("limit", out var limitElement) && limitElement.ValueKind != JsonValueKind.Null)
            {
                if (limitElement.ValueKind != JsonValueKind.Number || !limitElement.TryGetInt32(out limit) || limit < 1 || limit > MaxLimit)
                {
                    error = $"limit must be a whole number from 1 to {MaxLimit}.";
                    return false;
                }
            }

            request = new EventQueryRequest
            {
                Query = dsl,
                FromUtc = from,
                ToUtc = to,
                Category = category,
                Limit = limit
            };
            error = string.Empty;
            return true;
        }

        internal static bool IsSqlShaped(string dsl)
        {
            try
            {
                return SqlShapeRegex().IsMatch(dsl);
            }
            catch (RegexMatchTimeoutException)
            {
                return true;   // fail closed
            }
        }

        internal static int CountNodes(QueryNode node) => node switch
        {
            AndNode n => 1 + CountNodes(n.Left) + CountNodes(n.Right),
            OrNode n => 1 + CountNodes(n.Left) + CountNodes(n.Right),
            NotNode n => 1 + CountNodes(n.Inner),
            _ => 1
        };

        /// <summary>A term that is only wildcards matches every event that has the field: a disguised match-all.</summary>
        private static bool HasUnboundedWildcard(QueryNode node) => node switch
        {
            AndNode n => HasUnboundedWildcard(n.Left) || HasUnboundedWildcard(n.Right),
            OrNode n => HasUnboundedWildcard(n.Left) || HasUnboundedWildcard(n.Right),
            NotNode n => HasUnboundedWildcard(n.Inner),
            FreeTextNode t => t.Term.Trim('*', '?').Length == 0,
            FieldNode f => f.Value.Trim('*', '?').Length == 0,
            MatchAllNode => true,
            _ => false
        };

        private static bool TryString(JsonElement root, string name, out string? value)
        {
            value = root.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            return value != null;
        }

        private static bool TryTime(JsonElement root, string name, out DateTimeOffset value)
        {
            value = default;
            return TryString(root, name, out string? text) &&
                   DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out value);
        }

        /// <summary>Models often wrap JSON in a ```json fence; that is the only wrapping tolerated.</summary>
        private static string StripCodeFence(string text)
        {
            string trimmed = text.Trim();
            if (!trimmed.StartsWith("```", StringComparison.Ordinal))
            {
                return trimmed;
            }

            int firstNewline = trimmed.IndexOf('\n');
            int closing = trimmed.LastIndexOf("```", StringComparison.Ordinal);
            return firstNewline > 0 && closing > firstNewline ? trimmed[(firstNewline + 1)..closing] : trimmed;
        }

        private static string Truncate(string value) => value.Length <= 40 ? value : value[..40] + "...";
    }
}
