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
        public static (bool IsGlobal, string BucketKey, string? Product, string? Service, string? Category) Classify(
            SigmaLogSource? logSource,
            SigmaLogsourceRoutingConfig? routing = null)
            => SigmaLogsourceIndex<object>.Classify(logSource, routing);
    }

    /// <summary>
    /// Immutable snapshot index partitioning compiled Sigma rules by verified <see cref="SigmaLogSource"/>
    /// (<c>Product</c>, <c>Service</c>, <c>Category</c>) after applying the snapshot's 1-hop logsource alias map,
    /// while routing <c>product: tumlog</c>, configured extra global-bucket products, and untyped rules into
    /// the always-evaluated Global Bucket so baseline rules are never skipped.
    /// </summary>
    internal sealed class SigmaLogsourceIndex<TCompiled>
    {
        private static readonly Dictionary<string, string> EmptyAliases = new(StringComparer.Ordinal);

        public static readonly SigmaLogsourceIndex<TCompiled> Empty = new(
            Array.Empty<TCompiled>(),
            Array.Empty<IndexedEntry>(),
            Array.Empty<RuleLogsourceMeta>(),
            EmptyAliases);

        internal readonly record struct IndexedEntry(
            TCompiled Rule,
            string? Product,
            string? Service,
            string? Category);

        private readonly struct RuleLogsourceMeta
        {
            public readonly bool IsGlobal;
            public readonly string? Product;
            public readonly string? Service;
            public readonly string? Category;

            public RuleLogsourceMeta(bool isGlobal, string? product, string? service, string? category)
            {
                IsGlobal = isGlobal;
                Product = product;
                Service = service;
                Category = category;
            }
        }

        private readonly TCompiled[] _globalBucket;
        private readonly IndexedEntry[] _scopedRules;
        private readonly RuleLogsourceMeta[] _ruleMeta;
        private readonly Dictionary<string, string> _aliases;
        private readonly Dictionary<string, TCompiled[]> _byProduct;
        private readonly Dictionary<string, TCompiled[]> _byCategory;
        private readonly Dictionary<string, TCompiled[]> _byService;

        private SigmaLogsourceIndex(
            TCompiled[] globalBucket,
            IndexedEntry[] scopedRules,
            RuleLogsourceMeta[] ruleMeta,
            Dictionary<string, string> aliases)
        {
            _globalBucket = globalBucket;
            _scopedRules = scopedRules;
            _ruleMeta = ruleMeta;
            _aliases = aliases;
            _byProduct = new Dictionary<string, TCompiled[]>(StringComparer.Ordinal);
            _byCategory = new Dictionary<string, TCompiled[]>(StringComparer.Ordinal);
            _byService = new Dictionary<string, TCompiled[]>(StringComparer.Ordinal);

            var prodLists = new Dictionary<string, List<TCompiled>>(StringComparer.Ordinal);
            var catLists = new Dictionary<string, List<TCompiled>>(StringComparer.Ordinal);
            var svcLists = new Dictionary<string, List<TCompiled>>(StringComparer.Ordinal);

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
        /// Classifies a rule's <see cref="SigmaLogSource"/> into the Global Bucket or a canonical scoped bucket key,
        /// optionally applying a 1-hop logsource alias map and extra global-bucket products from <paramref name="routing"/>.
        /// </summary>
        public static (bool IsGlobal, string BucketKey, string? Product, string? Service, string? Category) Classify(
            SigmaLogSource? logSource,
            SigmaLogsourceRoutingConfig? routing = null)
        {
            var aliases = routing != null && routing.Aliases.Count > 0
                ? routing.Aliases
                : EmptyAliases;

            string? normalizedProduct = NormalizeTag(logSource?.Product);
            string? product = ResolveAlias(normalizedProduct, aliases);
            string? service = ResolveAlias(NormalizeTag(logSource?.Service), aliases);
            string? category = ResolveAlias(NormalizeTag(logSource?.Category), aliases);

            // Same decision as Build: an alias that resolves to the built-in product is global too.
            bool isGlobal =
                (product == null && service == null && category == null) ||
                string.Equals(normalizedProduct, SigmaLogsourceRoutingConfig.BuiltInGlobalProduct, StringComparison.Ordinal) ||
                string.Equals(product, SigmaLogsourceRoutingConfig.BuiltInGlobalProduct, StringComparison.Ordinal) ||
                (product != null && IsConfiguredGlobalProduct(product, routing, aliases));

            string bucketKey = isGlobal
                ? "global"
                : FormatScopedBucketKey(product, service, category);

            return (isGlobal, bucketKey, product, service, category);
        }

        private static bool IsConfiguredGlobalProduct(
            string resolvedProduct,
            SigmaLogsourceRoutingConfig? routing,
            IReadOnlyDictionary<string, string> aliases)
        {
            if (routing == null || routing.GlobalBucketProducts.Count == 0)
            {
                return false;
            }

            for (int i = 0; i < routing.GlobalBucketProducts.Count; i++)
            {
                string? resolvedGlobal = ResolveAlias(NormalizeTag(routing.GlobalBucketProducts[i]), aliases);
                if (resolvedGlobal != null && string.Equals(resolvedProduct, resolvedGlobal, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }

        private static string FormatScopedBucketKey(string? product, string? service, string? category)
            => $"product={EscapeKeyPart(product)}|service={EscapeKeyPart(service)}|category={EscapeKeyPart(category)}";

        // Escaping the delimiter keeps distinct tuples distinct; ordinary tag values are unchanged.
        private static string EscapeKeyPart(string? value)
            => value?.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("|", "\\|", StringComparison.Ordinal) ?? "*";

        public IndexedEntry[] ScopedRules => _scopedRules;

        public IReadOnlyDictionary<string, TCompiled[]> ByProduct => _byProduct;
        public IReadOnlyDictionary<string, TCompiled[]> ByService => _byService;
        public IReadOnlyDictionary<string, TCompiled[]> ByCategory => _byCategory;

        public SigmaBucketStats GetBucketStats(int enabledRuleCount, int globalBucketWarningThreshold)
        {
            int totalRules = _globalBucket.Length + _scopedRules.Length;
            var productCounts = new SortedDictionary<string, int>(StringComparer.Ordinal);
            foreach (var kvp in _byProduct) productCounts[kvp.Key] = kvp.Value.Length;

            var serviceCounts = new SortedDictionary<string, int>(StringComparer.Ordinal);
            foreach (var kvp in _byService) serviceCounts[kvp.Key] = kvp.Value.Length;

            var categoryCounts = new SortedDictionary<string, int>(StringComparer.Ordinal);
            foreach (var kvp in _byCategory) categoryCounts[kvp.Key] = kvp.Value.Length;

            return new SigmaBucketStats
            {
                TotalRules = totalRules,
                EnabledRules = enabledRuleCount,
                GlobalBucketCount = _globalBucket.Length,
                GlobalBucketWarningThreshold = globalBucketWarningThreshold,
                GlobalBucketWarning = _globalBucket.Length >= globalBucketWarningThreshold,
                ProductBuckets = new Dictionary<string, int>(productCounts, StringComparer.Ordinal),
                ServiceBuckets = new Dictionary<string, int>(serviceCounts, StringComparer.Ordinal),
                CategoryBuckets = new Dictionary<string, int>(categoryCounts, StringComparer.Ordinal)
            };
        }

        public string? ResolveSingleTag(string? rawValue, out string? normalizedRaw, out bool aliasApplied)
        {
            normalizedRaw = NormalizeTag(rawValue);
            if (normalizedRaw == null)
            {
                aliasApplied = false;
                return null;
            }

            if (_aliases.Count > 0 && _aliases.TryGetValue(normalizedRaw, out string? canonical))
            {
                aliasApplied = true;
                return canonical;
            }

            aliasApplied = false;
            return normalizedRaw;
        }

        public static SigmaLogsourceIndex<TCompiled> Build(
            IReadOnlyList<TCompiled> rules,
            Func<TCompiled, SigmaLogSource> logSourceSelector,
            SigmaLogsourceRoutingConfig? routing = null)
        {
            var effectiveRouting = routing ?? SigmaLogsourceRoutingConfig.Empty;
            var aliases = effectiveRouting.Aliases.Count == 0
                ? EmptyAliases
                : new Dictionary<string, string>(effectiveRouting.Aliases, StringComparer.Ordinal);

            if (rules.Count == 0)
            {
                return aliases.Count == 0
                    ? Empty
                    : new SigmaLogsourceIndex<TCompiled>(
                        Array.Empty<TCompiled>(),
                        Array.Empty<IndexedEntry>(),
                        Array.Empty<RuleLogsourceMeta>(),
                        aliases);
            }

            var globalProducts = new HashSet<string>(StringComparer.Ordinal)
            {
                SigmaLogsourceRoutingConfig.BuiltInGlobalProduct
            };
            for (int i = 0; i < effectiveRouting.GlobalBucketProducts.Count; i++)
            {
                string? resolvedGlobal = ResolveAlias(NormalizeTag(effectiveRouting.GlobalBucketProducts[i]), aliases);
                if (resolvedGlobal != null)
                {
                    globalProducts.Add(resolvedGlobal);
                }
            }

            var global = new List<TCompiled>();
            var scoped = new List<IndexedEntry>();
            var ruleMeta = new RuleLogsourceMeta[rules.Count];

            for (int i = 0; i < rules.Count; i++)
            {
                var compiled = rules[i];
                var ls = logSourceSelector(compiled);
                string? normalizedProduct = NormalizeTag(ls?.Product);
                string? product = ResolveAlias(normalizedProduct, aliases);
                string? service = ResolveAlias(NormalizeTag(ls?.Service), aliases);
                string? category = ResolveAlias(NormalizeTag(ls?.Category), aliases);

                // Critical invariant: untyped rules, `product: tumlog` (even when `tumlog` is itself aliased),
                // and configured extra global-bucket products (or aliases targeting them) always enter the
                // Global Bucket so baseline rules are never skipped.
                bool isGlobal =
                    (product == null && service == null && category == null) ||
                    string.Equals(normalizedProduct, SigmaLogsourceRoutingConfig.BuiltInGlobalProduct, StringComparison.Ordinal) ||
                    (product != null && globalProducts.Contains(product));

                ruleMeta[i] = new RuleLogsourceMeta(isGlobal, product, service, category);

                if (isGlobal)
                {
                    global.Add(compiled);
                }
                else
                {
                    scoped.Add(new IndexedEntry(compiled, product, service, category));
                }
            }

            return new SigmaLogsourceIndex<TCompiled>(global.ToArray(), scoped.ToArray(), ruleMeta, aliases);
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
        /// Resolves already-normalized tags (from <see cref="TryGetEntryLogSource"/>) through this snapshot's
        /// 1-hop alias map with zero heap allocations.
        /// </summary>
        public void ResolveNormalizedEntryTags(
            string? normalizedProduct,
            string? normalizedService,
            string? normalizedCategory,
            out string? resolvedProduct,
            out string? resolvedService,
            out string? resolvedCategory)
        {
            resolvedProduct = ResolveAlias(normalizedProduct, _aliases);
            resolvedService = ResolveAlias(normalizedService, _aliases);
            resolvedCategory = ResolveAlias(normalizedCategory, _aliases);
        }

        /// <summary>
        /// O(1), zero-allocation logsource compatibility check for rule <paramref name="ruleIndex"/> against
        /// alias-resolved entry tags. Semantically identical to membership in <see cref="GetCandidates"/>.
        /// </summary>
        public bool IsRuleCompatible(
            int ruleIndex,
            string? resolvedProduct,
            string? resolvedService,
            string? resolvedCategory)
        {
            ref readonly RuleLogsourceMeta meta = ref _ruleMeta[ruleIndex];
            if (meta.IsGlobal)
            {
                return true;
            }

            if (meta.Product != null && resolvedProduct != null &&
                !string.Equals(meta.Product, resolvedProduct, StringComparison.Ordinal))
            {
                return false;
            }

            if (meta.Service != null && resolvedService != null &&
                !string.Equals(meta.Service, resolvedService, StringComparison.Ordinal))
            {
                return false;
            }

            if (meta.Category != null && resolvedCategory != null &&
                !string.Equals(meta.Category, resolvedCategory, StringComparison.Ordinal))
            {
                return false;
            }

            return true;
        }

        /// <summary>
        /// Returns candidate rules for a tagged entry: Global Bucket + any scoped rule whose non-null
        /// (Product, Service, Category) dimensions are compatible with the entry's canonicalized tags
        /// after applying this snapshot's 1-hop alias map.
        /// </summary>
        public List<TCompiled> GetCandidates(string? product, string? service, string? category)
        {
            string? resolvedProduct = ResolveAlias(NormalizeTag(product), _aliases);
            string? resolvedService = ResolveAlias(NormalizeTag(service), _aliases);
            string? resolvedCategory = ResolveAlias(NormalizeTag(category), _aliases);

            var result = new List<TCompiled>(_globalBucket.Length + 16);
            result.AddRange(_globalBucket);

            for (int i = 0; i < _scopedRules.Length; i++)
            {
                var scoped = _scopedRules[i];
                if (scoped.Product != null && resolvedProduct != null &&
                    !string.Equals(scoped.Product, resolvedProduct, StringComparison.Ordinal))
                {
                    continue;
                }

                if (scoped.Service != null && resolvedService != null &&
                    !string.Equals(scoped.Service, resolvedService, StringComparison.Ordinal))
                {
                    continue;
                }

                if (scoped.Category != null && resolvedCategory != null &&
                    !string.Equals(scoped.Category, resolvedCategory, StringComparison.Ordinal))
                {
                    continue;
                }

                result.Add(scoped.Rule);
            }

            return result;
        }

        private static string? ResolveAlias(string? normalizedTag, IReadOnlyDictionary<string, string> aliases)
        {
            if (normalizedTag == null || aliases.Count == 0)
            {
                return normalizedTag;
            }

            return aliases.TryGetValue(normalizedTag, out string? canonical) ? canonical : normalizedTag;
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
