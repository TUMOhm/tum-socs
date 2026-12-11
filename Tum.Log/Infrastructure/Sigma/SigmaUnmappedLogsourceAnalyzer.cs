// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Finds the logsource values of loaded rules that match no built-in decoder output and no configured alias, and
    /// proposes aliases only from <see cref="SigmaLogsourceSynonymAllowlist"/>. Read-only: it never changes routing.
    /// </summary>
    public static class SigmaUnmappedLogsourceAnalyzer
    {
        public const int DefaultMaxItems = 50;
        public const int AbsoluteMaxItems = 500;

        public static SigmaUnmappedLogsourceReport Analyze(
            IReadOnlyList<SigmaRule> rules,
            SigmaLogsourceRoutingConfig? routing,
            SigmaLogsourceRoutingLimits? limits = null,
            int maxItems = DefaultMaxItems)
        {
            ArgumentNullException.ThrowIfNull(rules);
            routing ??= SigmaLogsourceRoutingConfig.Empty;
            limits ??= SigmaLogsourceRoutingLimits.Default;
            int cap = Math.Clamp(maxItems, 1, AbsoluteMaxItems);

            var counts = new Dictionary<(string Dimension, string Value), int>();
            int affectedRules = 0;

            foreach (var rule in rules)
            {
                if (rule.Correlation != null)
                {
                    continue;
                }

                var (isGlobal, _, product, service, category) = SigmaLogsourceBucket.Classify(rule.LogSource, routing);
                bool affected = false;

                // The built-in global product (and configured global products) are evaluated for every event, so a
                // product on that list is never a routing miss; service and category are checked either way.
                affected |= Record(counts, SigmaLogsourceSynonymAllowlist.ProductDimension, rule.LogSource?.Product, product,
                    !isGlobal && !SigmaDecoderLogsourceContract.IsKnownProduct(product));
                affected |= Record(counts, SigmaLogsourceSynonymAllowlist.ServiceDimension, rule.LogSource?.Service, service,
                    !SigmaDecoderLogsourceContract.IsKnownService(service));
                affected |= Record(counts, SigmaLogsourceSynonymAllowlist.CategoryDimension, rule.LogSource?.Category, category,
                    !SigmaDecoderLogsourceContract.IsKnownCategory(category));

                if (affected)
                {
                    affectedRules++;
                }
            }

            var ordered = counts
                .Select(kv => new SigmaUnmappedLogsourceValue { Dimension = kv.Key.Dimension, Value = kv.Key.Value, RuleCount = kv.Value })
                .OrderByDescending(v => v.RuleCount)
                .ThenBy(v => v.Dimension, StringComparer.Ordinal)
                .ThenBy(v => v.Value, StringComparer.Ordinal)
                .ToList();

            var suggestions = BuildSuggestions(ordered, routing, limits);

            return new SigmaUnmappedLogsourceReport
            {
                TotalValues = ordered.Count,
                TotalRules = affectedRules,
                MaxItems = cap,
                Truncated = ordered.Count > cap || suggestions.Count > cap,
                Items = ordered.Take(cap).ToList(),
                Suggestions = suggestions.Take(cap).ToList()
            };
        }

        private static bool Record(
            Dictionary<(string Dimension, string Value), int> counts,
            string dimension,
            string? rawValue,
            string? resolvedValue,
            bool unmapped)
        {
            if (!unmapped || resolvedValue == null || string.IsNullOrWhiteSpace(rawValue))
            {
                return false;
            }

            string value = rawValue.Trim().ToLowerInvariant();
            var key = (dimension, value);
            counts[key] = counts.TryGetValue(key, out int existing) ? existing + 1 : 1;
            return true;
        }

        private static List<SigmaUnmappedLogsourceSuggestion> BuildSuggestions(
            List<SigmaUnmappedLogsourceValue> unmapped,
            SigmaLogsourceRoutingConfig routing,
            SigmaLogsourceRoutingLimits limits)
        {
            var suggestions = new List<SigmaUnmappedLogsourceSuggestion>();
            // One flat alias map serves every dimension, so a key may be proposed once.
            var proposedKeys = new HashSet<string>(StringComparer.Ordinal);

            foreach (var item in unmapped)
            {
                if (!SigmaLogsourceSynonymAllowlist.TryGetTarget(item.Dimension, item.Value, out string target) ||
                    string.Equals(item.Value, target, StringComparison.Ordinal) ||
                    !IsKnown(item.Dimension, target) ||
                    routing.Aliases.ContainsKey(item.Value) ||
                    !proposedKeys.Add(item.Value))
                {
                    continue;
                }

                var merged = new Dictionary<string, string>(routing.Aliases, StringComparer.Ordinal)
                {
                    [item.Value] = target
                };
                if (!SigmaLogsourceRoutingConfig.TryCreate(merged, routing.GlobalBucketProducts, limits, out _, out _))
                {
                    continue;
                }

                suggestions.Add(new SigmaUnmappedLogsourceSuggestion
                {
                    Dimension = item.Dimension,
                    From = item.Value,
                    To = target,
                    RuleCount = item.RuleCount
                });
            }

            return suggestions;
        }

        private static bool IsKnown(string dimension, string value) => dimension switch
        {
            SigmaLogsourceSynonymAllowlist.ProductDimension => SigmaDecoderLogsourceContract.IsKnownProduct(value),
            SigmaLogsourceSynonymAllowlist.ServiceDimension => SigmaDecoderLogsourceContract.IsKnownService(value),
            _ => SigmaDecoderLogsourceContract.IsKnownCategory(value)
        };
    }
}
