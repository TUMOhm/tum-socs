// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Public classifier partitioning Sigma <see cref="SigmaLogSource"/> specs into the Global Bucket
    /// (<c>global</c>) or a canonical scoped <c>product|service|category</c> bucket key.
    /// </summary>
    public static class SigmaLogsourceBucket
    {
        public static (bool IsGlobal, string BucketKey, string? Product, string? Service, string? Category) Classify(SigmaLogSource? logSource)
            => SigmaLogsourceIndex<object>.Classify(logSource);
    }

    /// <summary>
    /// Immutable snapshot index partitioning compiled Sigma rules by verified <see cref="SigmaLogSource"/>
    /// (<c>Product</c>, <c>Service</c>, <c>Category</c>), while routing <c>product: tumlog</c> and untyped
    /// rules into the always-evaluated Global Bucket so baseline rules are never skipped.
    /// </summary>
    internal sealed class SigmaLogsourceIndex<TCompiled>
    {
        public static readonly SigmaLogsourceIndex<TCompiled> Empty = new(
            Array.Empty<TCompiled>(),
            Array.Empty<IndexedEntry>());

        internal readonly record struct IndexedEntry(
            TCompiled Rule,
            string? Product,
            string? Service,
            string? Category);

        private readonly TCompiled[] _globalBucket;
        private readonly IndexedEntry[] _scopedRules;
        private readonly Dictionary<string, TCompiled[]> _byProduct;
        private readonly Dictionary<string, TCompiled[]> _byCategory;
        private readonly Dictionary<string, TCompiled[]> _byService;

        private SigmaLogsourceIndex(
            TCompiled[] globalBucket,
            IndexedEntry[] scopedRules)
        {
            _globalBucket = globalBucket;
            _scopedRules = scopedRules;
            _byProduct = new Dictionary<string, TCompiled[]>(StringComparer.OrdinalIgnoreCase);
            _byCategory = new Dictionary<string, TCompiled[]>(StringComparer.OrdinalIgnoreCase);
            _byService = new Dictionary<string, TCompiled[]>(StringComparer.OrdinalIgnoreCase);

            var prodLists = new Dictionary<string, List<TCompiled>>(StringComparer.OrdinalIgnoreCase);
            var catLists = new Dictionary<string, List<TCompiled>>(StringComparer.OrdinalIgnoreCase);
            var svcLists = new Dictionary<string, List<TCompiled>>(StringComparer.OrdinalIgnoreCase);

            foreach (var item in scopedRules)
            {
                if (item.Product != null)
                {
                    if (!prodLists.TryGetValue(item.Product, out var list))
                    {
                        list = new List<TCompiled>();
                        prodLists[item.Product] = list;
                    }
                    list.Add(item.Rule);
                }

                if (item.Category != null)
                {
                    if (!catLists.TryGetValue(item.Category, out var list))
                    {
                        list = new List<TCompiled>();
                        catLists[item.Category] = list;
                    }
                    list.Add(item.Rule);
                }

                if (item.Service != null)
                {
                    if (!svcLists.TryGetValue(item.Service, out var list))
                    {
                        list = new List<TCompiled>();
                        svcLists[item.Service] = list;
                    }
                    list.Add(item.Rule);
                }
            }

            foreach (var kvp in prodLists) _byProduct[kvp.Key] = kvp.Value.ToArray();
            foreach (var kvp in catLists) _byCategory[kvp.Key] = kvp.Value.ToArray();
            foreach (var kvp in svcLists) _byService[kvp.Key] = kvp.Value.ToArray();
        }

        public TCompiled[] GlobalBucket => _globalBucket;

        public IReadOnlyDictionary<string, int> GetBucketCounts()
        {
            var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            if (_globalBucket.Length > 0)
            {
                counts["global"] = _globalBucket.Length;
            }

            foreach (var item in _scopedRules)
            {
                string key = FormatScopedBucketKey(item.Product, item.Service, item.Category);
                counts[key] = counts.TryGetValue(key, out int existing) ? existing + 1 : 1;
            }

            return counts;
        }

        /// <summary>
        /// Classifies a rule's <see cref="SigmaLogSource"/> into the Global Bucket or a canonical scoped bucket key.
        /// </summary>
        public static (bool IsGlobal, string BucketKey, string? Product, string? Service, string? Category) Classify(SigmaLogSource? logSource)
        {
            string? product = NormalizeTag(logSource?.Product);
            string? service = NormalizeTag(logSource?.Service);
            string? category = NormalizeTag(logSource?.Category);

            bool isGlobal =
                (product == null && service == null && category == null) ||
                string.Equals(product, "tumlog", StringComparison.OrdinalIgnoreCase);

            string bucketKey = isGlobal
                ? "global"
                : FormatScopedBucketKey(product, service, category);

            return (isGlobal, bucketKey, product, service, category);
        }

        private static string FormatScopedBucketKey(string? product, string? service, string? category)
            => $"product={product ?? "*"}|service={service ?? "*"}|category={category ?? "*"}";

        public static SigmaLogsourceIndex<TCompiled> Build(
            IReadOnlyList<TCompiled> rules,
            Func<TCompiled, SigmaLogSource> logSourceSelector)
        {
            if (rules.Count == 0)
            {
                return Empty;
            }

            var global = new List<TCompiled>();
            var scoped = new List<IndexedEntry>();

            for (int i = 0; i < rules.Count; i++)
            {
                var compiled = rules[i];
                var ls = logSourceSelector(compiled);
                var (isGlobal, _, product, service, category) = Classify(ls);

                // Critical invariant: untyped rules AND `product: tumlog` rules always enter the Global Bucket
                // so decoder-tagged events never silently skip baseline TUM-OpenSIEM rules.
                if (isGlobal)
                {
                    global.Add(compiled);
                }
                else
                {
                    scoped.Add(new IndexedEntry(compiled, product, service, category));
                }
            }

            return new SigmaLogsourceIndex<TCompiled>(global.ToArray(), scoped.ToArray());
        }

        /// <summary>
        /// Extracts verified decoder logsource tags from <see cref="TumLogEntry.Attributes"/>.
        /// Returns false when the entry carries no logsource tags (untagged raw log).
        /// </summary>
        public static bool TryGetEntryLogSource(
            TumLogEntry entry,
            out string? product,
            out string? service,
            out string? category)
        {
            product = NormalizeTag(TumLogAttributes.Get(entry, TumLogAttributes.LogSourceProduct));
            service = NormalizeTag(TumLogAttributes.Get(entry, TumLogAttributes.LogSourceService));
            category = NormalizeTag(TumLogAttributes.Get(entry, TumLogAttributes.LogSourceCategory));
            return product != null || service != null || category != null;
        }

        /// <summary>
        /// Returns candidate rules for a tagged entry: Global Bucket + any scoped rule whose non-null
        /// (Product, Service, Category) dimensions are compatible with the entry's tags.
        /// </summary>
        public List<TCompiled> GetCandidates(string? product, string? service, string? category)
        {
            var result = new List<TCompiled>(_globalBucket.Length + 16);
            result.AddRange(_globalBucket);

            for (int i = 0; i < _scopedRules.Length; i++)
            {
                var scoped = _scopedRules[i];
                if (scoped.Product != null && product != null &&
                    !string.Equals(scoped.Product, product, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (scoped.Service != null && service != null &&
                    !string.Equals(scoped.Service, service, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (scoped.Category != null && category != null &&
                    !string.Equals(scoped.Category, category, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                result.Add(scoped.Rule);
            }

            return result;
        }

        private static string? NormalizeTag(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            string trimmed = value.Trim();
            return trimmed == "*" ? null : trimmed.ToLowerInvariant();
        }
    }
}
