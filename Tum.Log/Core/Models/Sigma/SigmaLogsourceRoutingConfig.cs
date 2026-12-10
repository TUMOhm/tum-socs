// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;

namespace Tum.Trust.Security.Core.Models.Sigma
{
    /// <summary>
    /// Immutable boot-time hard caps governing runtime logsource alias and global-bucket product edits.
    /// </summary>
    public sealed record SigmaLogsourceRoutingLimits
    {
        public static SigmaLogsourceRoutingLimits Default { get; } = new(
            SigmaEngineOptions.DefaultMaxLogsourceAliases,
            SigmaEngineOptions.DefaultMaxGlobalBucketProducts,
            SigmaEngineOptions.DefaultMaxLogsourceValueLength);

        public int MaxAliases { get; }
        public int MaxGlobalBucketProducts { get; }
        public int MaxValueLength { get; }

        public SigmaLogsourceRoutingLimits(int maxAliases, int maxGlobalBucketProducts, int maxValueLength)
        {
            if (maxAliases < 0 || maxAliases > SigmaEngineOptions.AbsoluteMaxLogsourceAliases)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(maxAliases),
                    maxAliases,
                    $"MaxLogsourceAliases must be between 0 and {SigmaEngineOptions.AbsoluteMaxLogsourceAliases}.");
            }

            if (maxGlobalBucketProducts < 0 || maxGlobalBucketProducts > SigmaEngineOptions.AbsoluteMaxGlobalBucketProducts)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(maxGlobalBucketProducts),
                    maxGlobalBucketProducts,
                    $"MaxGlobalBucketProducts must be between 0 and {SigmaEngineOptions.AbsoluteMaxGlobalBucketProducts}.");
            }

            if (maxValueLength < 1 || maxValueLength > SigmaEngineOptions.AbsoluteMaxLogsourceValueLength)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(maxValueLength),
                    maxValueLength,
                    $"MaxLogsourceValueLength must be between 1 and {SigmaEngineOptions.AbsoluteMaxLogsourceValueLength}.");
            }

            MaxAliases = maxAliases;
            MaxGlobalBucketProducts = maxGlobalBucketProducts;
            MaxValueLength = maxValueLength;
        }

        public static SigmaLogsourceRoutingLimits FromOptions(SigmaEngineOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);
            return new SigmaLogsourceRoutingLimits(
                options.MaxLogsourceAliases,
                options.MaxGlobalBucketProducts,
                options.MaxLogsourceValueLength);
        }
    }

    /// <summary>
    /// Immutable, validated 1-hop flat logsource alias map and extra global-bucket products
    /// used by <see cref="Tum.Trust.Security.Infrastructure.Sigma.SigmaLogsourceIndex{TCompiled}"/>.
    /// </summary>
    public sealed class SigmaLogsourceRoutingConfig
    {
        /// <summary>
        /// Built-in baseline product that always evaluates in the Global Bucket.
        /// </summary>
        public const string BuiltInGlobalProduct = "tumlog";

        public static SigmaLogsourceRoutingConfig Empty { get; } = new(
            new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.Ordinal)),
            Array.Empty<string>());

        private SigmaLogsourceRoutingConfig(
            IReadOnlyDictionary<string, string> aliases,
            IReadOnlyList<string> globalBucketProducts)
        {
            Aliases = aliases;
            GlobalBucketProducts = globalBucketProducts;
        }

        /// <summary>
        /// Canonical lowercase 1-hop alias map (alias -&gt; canonical target), sorted deterministically by key.
        /// </summary>
        public IReadOnlyDictionary<string, string> Aliases { get; }

        /// <summary>
        /// Canonical lowercase extra global-bucket products (beyond <c>tumlog</c> and untyped rules), sorted deterministically.
        /// </summary>
        public IReadOnlyList<string> GlobalBucketProducts { get; }

        /// <summary>
        /// Validates and constructs an immutable <see cref="SigmaLogsourceRoutingConfig"/>.
        /// Throws <see cref="ArgumentException"/> on any validation failure.
        /// </summary>
        public static SigmaLogsourceRoutingConfig Create(
            IEnumerable<KeyValuePair<string, string>>? rawAliases,
            IEnumerable<string>? rawGlobalProducts,
            SigmaLogsourceRoutingLimits? limits = null)
        {
            if (!TryCreate(rawAliases, rawGlobalProducts, limits ?? SigmaLogsourceRoutingLimits.Default, out var config, out string? error))
            {
                throw new ArgumentException(error ?? "Invalid Sigma logsource routing configuration.");
            }

            return config!;
        }

        /// <summary>
        /// Validates and constructs an immutable <see cref="SigmaLogsourceRoutingConfig"/> all-or-nothing.
        /// Enforces canonical lowercase normalization, 1-hop flat invariant (no multi-hop chains, cycles, or self-maps),
        /// non-empty/non-wildcard/control-free values, and configured hard caps.
        /// </summary>
        public static bool TryCreate(
            IEnumerable<KeyValuePair<string, string>>? rawAliases,
            IEnumerable<string>? rawGlobalProducts,
            SigmaLogsourceRoutingLimits limits,
            out SigmaLogsourceRoutingConfig? config,
            out string? error)
        {
            ArgumentNullException.ThrowIfNull(limits);

            var normalizedAliases = new Dictionary<string, string>(StringComparer.Ordinal);
            if (rawAliases != null)
            {
                if (rawAliases is ICollection<KeyValuePair<string, string>> aliasCollection &&
                    aliasCollection.Count > limits.MaxAliases)
                {
                    config = null;
                    error = $"Logsource alias count ({aliasCollection.Count}) exceeds the configured maximum of {limits.MaxAliases}.";
                    return false;
                }

                int seenAliases = 0;
                foreach (var kvp in rawAliases)
                {
                    seenAliases++;
                    if (seenAliases > limits.MaxAliases)
                    {
                        config = null;
                        error = $"Logsource alias count exceeds the configured maximum of {limits.MaxAliases}.";
                        return false;
                    }

                    if (!TryNormalizeToken(kvp.Key, limits.MaxValueLength, "Alias key", out string key, out error))
                    {
                        config = null;
                        return false;
                    }

                    if (!TryNormalizeToken(kvp.Value, limits.MaxValueLength, $"Alias target for '{key}'", out string target, out error))
                    {
                        config = null;
                        return false;
                    }

                    if (string.Equals(key, target, StringComparison.Ordinal))
                    {
                        config = null;
                        error = $"Self-mapping alias is not allowed: '{key}' -> '{target}'.";
                        return false;
                    }

                    if (!normalizedAliases.TryAdd(key, target))
                    {
                        config = null;
                        error = $"Duplicate alias key after lowercase normalization: '{key}'.";
                        return false;
                    }
                }

                // Enforce 1-hop flat invariant: no alias target may itself be an alias key (rejects cycles and multi-hop chains).
                foreach (var kvp in normalizedAliases)
                {
                    string key = kvp.Key;
                    string target = kvp.Value;
                    if (!normalizedAliases.ContainsKey(target))
                    {
                        continue;
                    }

                    var visited = new HashSet<string>(StringComparer.Ordinal) { key };
                    string current = target;
                    while (normalizedAliases.TryGetValue(current, out string? next))
                    {
                        if (!visited.Add(current) || visited.Contains(next))
                        {
                            config = null;
                            error = $"Cycle detected in logsource aliases involving '{key}' -> '{target}'.";
                            return false;
                        }

                        current = next;
                    }

                    config = null;
                    error = $"Multi-hop alias chain is not allowed: '{key}' -> '{target}' -> '{normalizedAliases[target]}'. Alias targets must not themselves be alias keys.";
                    return false;
                }
            }

            var normalizedGlobals = new HashSet<string>(StringComparer.Ordinal);
            if (rawGlobalProducts != null)
            {
                if (rawGlobalProducts is ICollection<string> globalCollection &&
                    globalCollection.Count > limits.MaxGlobalBucketProducts)
                {
                    config = null;
                    error = $"Global-bucket product count ({globalCollection.Count}) exceeds the configured maximum of {limits.MaxGlobalBucketProducts}.";
                    return false;
                }

                int seenGlobals = 0;
                foreach (string rawProduct in rawGlobalProducts)
                {
                    seenGlobals++;
                    if (seenGlobals > limits.MaxGlobalBucketProducts)
                    {
                        config = null;
                        error = $"Global-bucket product count exceeds the configured maximum of {limits.MaxGlobalBucketProducts}.";
                        return false;
                    }

                    if (!TryNormalizeToken(rawProduct, limits.MaxValueLength, "Global-bucket product", out string product, out error))
                    {
                        config = null;
                        return false;
                    }

                    normalizedGlobals.Add(product);
                }
            }

            var sortedAliases = new SortedDictionary<string, string>(normalizedAliases, StringComparer.Ordinal);
            var sortedGlobals = normalizedGlobals.OrderBy(x => x, StringComparer.Ordinal).ToArray();

            config = new SigmaLogsourceRoutingConfig(
                new ReadOnlyDictionary<string, string>(sortedAliases),
                Array.AsReadOnly(sortedGlobals));
            error = null;
            return true;
        }

        private static bool TryNormalizeToken(
            string? raw,
            int maxLength,
            string label,
            out string normalized,
            out string? error)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                normalized = string.Empty;
                error = $"{label} cannot be empty or whitespace.";
                return false;
            }

            for (int i = 0; i < raw.Length; i++)
            {
                if (char.IsControl(raw[i]))
                {
                    normalized = string.Empty;
                    error = $"{label} must not contain control characters.";
                    return false;
                }
            }

            string trimmed = raw.Trim();
            if (trimmed.Length > maxLength)
            {
                normalized = string.Empty;
                error = $"{label} exceeds maximum length of {maxLength} characters.";
                return false;
            }

            string lowered = trimmed.ToLowerInvariant();
            if (string.Equals(lowered, "*", StringComparison.Ordinal))
            {
                normalized = string.Empty;
                error = $"{label} cannot be the reserved wildcard '*'.";
                return false;
            }

            normalized = lowered;
            error = null;
            return true;
        }
    }
}
