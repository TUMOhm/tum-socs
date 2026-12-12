// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Parses and validates the <c>correlation:</c> block of Sigma correlation rules (specification v2).
    /// Supported types: <c>event_count</c>, <c>value_count</c>. Temporal correlations are rejected explicitly.
    /// </summary>
    public static class SigmaCorrelationParser
    {
        /// <summary>Parses the indented lines that followed <c>correlation:</c> in a YAML rule.</summary>
        /// <exception cref="ArgumentException">Unsupported correlation type or malformed value.</exception>
        public static SigmaCorrelation ParseYamlBlock(IReadOnlyList<(int Indent, string Text)> lines)
        {
            var correlation = new SigmaCorrelation();
            if (lines.Count == 0)
            {
                return correlation;
            }

            int baseIndent = lines.Where(l => !l.Text.StartsWith('-')).Select(l => l.Indent).DefaultIfEmpty(lines[0].Indent).Min();
            string? listKey = null;
            bool inCondition = false;
            bool hasType = false;

            foreach (var (indent, text) in lines)
            {
                if (text.StartsWith('-'))
                {
                    if (listKey != null)
                    {
                        AddListValue(correlation, listKey, Unquote(text.Substring(1)));
                    }

                    continue;
                }

                SplitKeyValue(text, out string key, out string value);
                if (indent > baseIndent)
                {
                    if (inCondition)
                    {
                        SetConditionProperty(correlation, key, value);
                    }

                    continue;
                }

                listKey = null;
                inCondition = false;
                switch (key)
                {
                    case "type":
                        correlation.Type = ParseType(value);
                        hasType = true;
                        break;
                    case "rules":
                    case "group-by":
                        if (value.Length == 0)
                        {
                            listKey = key;
                        }
                        else
                        {
                            foreach (string item in ParseInlineList(value))
                            {
                                AddListValue(correlation, key, item);
                            }
                        }

                        break;
                    case "timespan":
                        correlation.Timespan = ParseTimespan(value);
                        break;
                    case "field":
                        correlation.Field = Unquote(value);
                        break;
                    case "generate":
                        correlation.Generate = ParseBool(value);
                        break;
                    case "condition":
                        if (value.Length == 0)
                        {
                            inCondition = true;
                        }
                        else
                        {
                            // Inline map: { gte: 20, lt: 100 } or { field: UserId, gte: 3 }
                            foreach (string pair in SplitTopLevel(value.Trim().TrimStart('{').TrimEnd('}')))
                            {
                                SplitKeyValue(pair, out string op, out string bound);
                                SetConditionProperty(correlation, op, bound);
                            }
                        }

                        break;
                }
            }

            if (!hasType)
            {
                throw new ArgumentException("correlation.type is required and must be event_count, value_count, temporal or temporal_ordered.");
            }

            return correlation;
        }

        /// <summary>Parses a single-line flow YAML <c>correlation: { ... }</c> mapping.</summary>
        public static SigmaCorrelation ParseYamlInline(string inlineMapping)
        {
            string trimmed = inlineMapping.Trim();
            if (!trimmed.StartsWith('{') || !trimmed.EndsWith('}'))
            {
                throw new ArgumentException("Inline correlation value must be a YAML flow mapping '{ ... }'.");
            }

            var pseudoLines = new List<(int Indent, string Text)>();
            foreach (string entry in SplitTopLevel(trimmed.Substring(1, trimmed.Length - 2)))
            {
                pseudoLines.Add((0, entry));
            }

            return ParseYamlBlock(pseudoLines);
        }

        private static IEnumerable<string> SplitTopLevel(string text)
        {
            int braceDepth = 0;
            int bracketDepth = 0;
            char quote = '\0';
            int start = 0;

            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (quote != '\0')
                {
                    if (quote == '"' && c == '\\' && i + 1 < text.Length)
                    {
                        i++;
                        continue;
                    }

                    if (c == quote)
                    {
                        quote = '\0';
                    }

                    continue;
                }

                if (c is '\'' or '"') quote = c;
                else if (c == '{') braceDepth++;
                else if (c == '}') braceDepth = Math.Max(0, braceDepth - 1);
                else if (c == '[') bracketDepth++;
                else if (c == ']') bracketDepth = Math.Max(0, bracketDepth - 1);
                else if (c == ',' && braceDepth == 0 && bracketDepth == 0)
                {
                    string item = text.Substring(start, i - start).Trim();
                    if (item.Length > 0) yield return item;
                    start = i + 1;
                }
            }

            string tail = text.Substring(start).Trim();
            if (tail.Length > 0) yield return tail;
        }

        /// <summary>Parses a JSON <c>correlation</c> object.</summary>
        public static SigmaCorrelation ParseJson(JsonElement obj)
        {
            var correlation = new SigmaCorrelation();
            bool hasType = false;
            foreach (var prop in obj.EnumerateObject())
            {
                string key = prop.Name.ToLowerInvariant();
                var v = prop.Value;
                switch (key)
                {
                    case "type":
                        correlation.Type = ParseType(v.GetString() ?? string.Empty);
                        hasType = true;
                        break;
                    case "rules":
                    case "group-by":
                    case "groupby":
                        string listKey = key == "rules" ? "rules" : "group-by";
                        if (v.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var item in v.EnumerateArray())
                            {
                                AddListValue(correlation, listKey, item.ToString());
                            }
                        }
                        else if (v.ValueKind == JsonValueKind.String)
                        {
                            AddListValue(correlation, listKey, v.GetString() ?? string.Empty);
                        }

                        break;
                    case "timespan":
                        correlation.Timespan = ParseTimespan(v.GetString() ?? string.Empty);
                        break;
                    case "field":
                        correlation.Field = v.GetString();
                        break;
                    case "generate":
                        correlation.Generate = v.ValueKind == JsonValueKind.True ||
                                               (v.ValueKind == JsonValueKind.String && ParseBool(v.GetString() ?? string.Empty));
                        break;
                    case "condition" when v.ValueKind == JsonValueKind.Object:
                        foreach (var bound in v.EnumerateObject())
                        {
                            string boundName = bound.Name.ToLowerInvariant();
                            string boundValue = bound.Value.ValueKind == JsonValueKind.String
                                ? (bound.Value.GetString() ?? string.Empty)
                                : bound.Value.ToString();
                            SetConditionProperty(correlation, boundName, boundValue);
                        }

                        break;
                }
            }

            if (!hasType)
            {
                throw new ArgumentException("correlation.type is required and must be event_count, value_count, temporal or temporal_ordered.");
            }

            return correlation;
        }

        /// <summary>Returns a reason the correlation cannot run, or null if it is valid.</summary>
        public static string? Validate(SigmaCorrelation correlation)
        {
            if (correlation.Rules.Count == 0)
                return "correlation.rules must reference at least one rule";
            if (correlation.Timespan <= TimeSpan.Zero)
                return "correlation.timespan must be a positive duration such as 5m";

            if (correlation.Type is SigmaCorrelationType.Temporal or SigmaCorrelationType.TemporalOrdered)
            {
                // Temporal correlations fire when all referenced rules occur; no count condition is involved.
                if (correlation.Rules.Count < 2)
                    return "temporal correlations must reference at least two rules";
                if (correlation.Rules.Distinct(StringComparer.OrdinalIgnoreCase).Count() != correlation.Rules.Count)
                    return "temporal correlations must not reference the same rule twice";
                foreach (string field in correlation.GroupBy)
                {
                    if (!SigmaFieldMap.TryResolveStatic(field, out _))
                        return $"correlation.group-by field '{field}' is not a known log field";
                }

                return null;
            }

            if (!correlation.Condition.HasLowerBound)
                return "correlation.condition needs gt, gte or eq (absence of events cannot be detected in streaming mode)";

            long minRequired = 0;
            if (correlation.Condition.Gt.HasValue)
            {
                minRequired = Math.Max(minRequired, correlation.Condition.Gt.Value == long.MaxValue ? long.MaxValue : correlation.Condition.Gt.Value + 1);
            }

            if (correlation.Condition.Gte.HasValue)
            {
                minRequired = Math.Max(minRequired, correlation.Condition.Gte.Value);
            }

            if (correlation.Condition.Eq.HasValue)
            {
                minRequired = Math.Max(minRequired, correlation.Condition.Eq.Value);
            }

            long maxAllowed = long.MaxValue;
            if (correlation.Condition.Lt.HasValue)
            {
                maxAllowed = Math.Min(maxAllowed, correlation.Condition.Lt.Value == long.MinValue ? long.MinValue : correlation.Condition.Lt.Value - 1);
            }

            if (correlation.Condition.Lte.HasValue)
            {
                maxAllowed = Math.Min(maxAllowed, correlation.Condition.Lte.Value);
            }

            if (correlation.Condition.Eq.HasValue)
            {
                maxAllowed = Math.Min(maxAllowed, correlation.Condition.Eq.Value);
            }

            if (minRequired > maxAllowed || !correlation.Condition.IsSatisfiedBy(minRequired))
                return "correlation.condition bounds cannot be satisfied by any count";

            if (minRequired > SigmaCorrelationEngine.MaxRetainedEventsPerGroup)
                return $"correlation.condition threshold ({minRequired}) exceeds per-group retention limit ({SigmaCorrelationEngine.MaxRetainedEventsPerGroup})";

            foreach (string field in correlation.GroupBy)
            {
                if (!SigmaFieldMap.TryResolveStatic(field, out _))
                    return $"correlation.group-by field '{field}' is not a known log field";
            }

            if (correlation.Type == SigmaCorrelationType.ValueCount)
            {
                if (string.IsNullOrWhiteSpace(correlation.Field))
                    return "value_count correlations require correlation.field";
                if (!SigmaFieldMap.TryResolveStatic(correlation.Field, out _))
                    return $"correlation.field '{correlation.Field}' is not a known log field";
            }

            return null;
        }

        /// <summary>Parses Sigma durations: a positive integer followed by s, m, h or d (e.g. 30s, 5m, 1h, 2d).</summary>
        public static TimeSpan ParseTimespan(string value)
        {
            string v = value.Trim().ToLowerInvariant();
            if (v.Length >= 2 &&
                long.TryParse(v.AsSpan(0, v.Length - 1), NumberStyles.None, CultureInfo.InvariantCulture, out long n) && n > 0)
            {
                try
                {
                    switch (v[^1])
                    {
                        case 's': return TimeSpan.FromSeconds(n);
                        case 'm': return TimeSpan.FromMinutes(n);
                        case 'h': return TimeSpan.FromHours(n);
                        case 'd': return TimeSpan.FromDays(n);
                    }
                }
                catch (OverflowException ex)
                {
                    throw new ArgumentException($"Correlation timespan '{value}' exceeds the maximum representable TimeSpan.", ex);
                }
            }

            throw new ArgumentException($"Invalid correlation timespan '{value}'. Use a number followed by s, m, h or d (e.g. 5m).");
        }

        private static SigmaCorrelationType ParseType(string value) => value.Trim().ToLowerInvariant() switch
        {
            "event_count" => SigmaCorrelationType.EventCount,
            "value_count" => SigmaCorrelationType.ValueCount,
            "temporal" => SigmaCorrelationType.Temporal,
            "temporal_ordered" => SigmaCorrelationType.TemporalOrdered,
            _ => throw new ArgumentException($"Unknown correlation type '{value}'.")
        };

        private static void SetConditionProperty(SigmaCorrelation correlation, string key, string value)
        {
            if (string.Equals(key, "field", StringComparison.Ordinal))
            {
                correlation.Field = Unquote(value);
                return;
            }

            SetConditionBound(correlation.Condition, key, value);
        }

        private static void SetConditionBound(SigmaCorrelationCondition condition, string op, string value)
        {
            if (!long.TryParse(Unquote(value), NumberStyles.Integer, CultureInfo.InvariantCulture, out long n))
            {
                throw new ArgumentException($"Correlation condition '{op}' needs an integer value, got '{value}'.");
            }

            switch (op)
            {
                case "gt": condition.Gt = n; break;
                case "gte": condition.Gte = n; break;
                case "lt": condition.Lt = n; break;
                case "lte": condition.Lte = n; break;
                case "eq": condition.Eq = n; break;
                default: throw new ArgumentException($"Unknown correlation condition operator '{op}'.");
            }
        }

        private static void AddListValue(SigmaCorrelation correlation, string listKey, string value)
        {
            value = Unquote(value);
            if (value.Length == 0) return;
            (listKey == "rules" ? correlation.Rules : correlation.GroupBy).Add(value);
        }

        private static IEnumerable<string> ParseInlineList(string value)
            => value.Trim().TrimStart('[').TrimEnd(']').Split(',').Select(Unquote).Where(s => s.Length > 0);

        private static void SplitKeyValue(string text, out string key, out string value)
        {
            int colon = text.IndexOf(':');
            key = (colon < 0 ? text : text.Substring(0, colon)).Trim().ToLowerInvariant();
            value = colon < 0 ? string.Empty : Unquote(text.Substring(colon + 1));
        }

        private static bool ParseBool(string value) => value.Trim().ToLowerInvariant() is "true" or "yes";

        private static string Unquote(string value) => value.Trim().Trim('\'', '"').Trim();
    }
}
