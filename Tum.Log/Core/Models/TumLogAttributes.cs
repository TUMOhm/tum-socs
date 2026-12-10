// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Logging
{
    /// <summary>
    /// Well-known <see cref="TumLogEntry.Attributes"/> keys (Sigma field names) and the limits applied before an entry
    /// is sealed. Decoders may add other keys; these are the ones detection and query understand.
    /// </summary>
    public static class TumLogAttributes
    {
        public const string ParentImage = "ParentImage";
        public const string Image = "Image";
        public const string DestinationIp = "DestinationIp";
        public const string DestinationPort = "DestinationPort";
        public const string BytesReceived = "BytesReceived";
        public const string SourcePort = "SourcePort";
        public const string Protocol = "Protocol";
        public const string Hostname = "Hostname";
        public const string ParentProcessId = "ParentProcessId";
        public const string ProcessId = "ProcessId";
        public const string LogSourceProduct = "logsource.product";
        public const string LogSourceService = "logsource.service";
        public const string LogSourceCategory = "logsource.category";

        /// <summary>The keys detection and query read: kept first, and under this spelling, whatever the source wrote.</summary>
        public static readonly IReadOnlyList<string> WellKnown = new[]
        {
            ParentImage, Image, DestinationIp, DestinationPort, BytesReceived, SourcePort, Protocol, Hostname, ParentProcessId, ProcessId,
            LogSourceProduct, LogSourceService, LogSourceCategory
        };

        /// <summary>
        /// Sets canonical lowercase <c>logsource.*</c> tags on <paramref name="attributes"/>.
        /// </summary>
        public static void SetLogSource(
            IDictionary<string, string> attributes,
            string? product,
            string? service,
            string? category)
        {
            if (attributes == null) return;
            SetNormalizedTag(attributes, LogSourceProduct, product);
            SetNormalizedTag(attributes, LogSourceService, service);
            SetNormalizedTag(attributes, LogSourceCategory, category);
        }

        private static void SetNormalizedTag(IDictionary<string, string> attributes, string key, string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            string trimmed = value.Trim();
            if (trimmed == "*") return;
            attributes[key] = trimmed.ToLowerInvariant();
        }

        /// <summary>At most this many attributes are kept per entry; the rest are dropped.</summary>
        public const int MaxCount = 64;

        /// <summary>Keys longer than this, or with characters outside [A-Za-z0-9_.-], are dropped.</summary>
        public const int MaxKeyLength = 64;

        /// <summary>Values longer than this are truncated.</summary>
        public const int MaxValueLength = 2048;

        /// <summary>
        /// Valid keys (case-insensitive, first spelling wins; well-known keys take their canonical spelling), values
        /// truncated, empty values dropped, capped at <see cref="MaxCount"/>: the well-known keys first, so a flood of
        /// other fields cannot evict what rules read, then the rest in key order. Returns null when nothing is left.
        /// </summary>
        public static Dictionary<string, string>? Normalize(IEnumerable<KeyValuePair<string, string>>? source)
        {
            if (source == null)
            {
                return null;
            }

            // Fast path when the input cannot exceed MaxCount: skip SortedDictionary (sorting only affects eviction).
            if (source is ICollection<KeyValuePair<string, string>> collection && collection.Count <= MaxCount)
            {
                if (collection.Count == 0)
                {
                    return null;
                }

                var fast = new Dictionary<string, string>(collection.Count, StringComparer.OrdinalIgnoreCase);
                foreach (var (key, value) in collection)
                {
                    string? k = key?.Trim();
                    if (string.IsNullOrEmpty(k) || k.Length > MaxKeyLength || !IsValidKey(k) || string.IsNullOrWhiteSpace(value) || fast.ContainsKey(k))
                    {
                        continue;
                    }

                    k = CanonicalKey(k);
                    fast[k] = value.Length > MaxValueLength ? value[..MaxValueLength] : value;
                }

                return fast.Count == 0 ? null : fast;
            }

            var result = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (key, value) in source)
            {
                string? k = key?.Trim();
                if (string.IsNullOrEmpty(k) || k.Length > MaxKeyLength || !IsValidKey(k) || string.IsNullOrWhiteSpace(value) || result.ContainsKey(k))
                {
                    continue;
                }

                k = CanonicalKey(k);
                result[k] = value.Length > MaxValueLength ? value[..MaxValueLength] : value;
            }

            if (result.Count == 0)
            {
                return null;
            }

            var capped = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string key in WellKnown)
            {
                if (result.TryGetValue(key, out string? value))
                {
                    capped[key] = value;
                }
            }

            foreach (var (key, value) in result)
            {
                if (capped.Count == MaxCount)
                {
                    break;
                }

                capped.TryAdd(key, value);
            }

            return capped;
        }

        /// <summary>The value for <paramref name="key"/> (case-insensitive), or null.</summary>
        public static string? Get(TumLogEntry entry, string key)
        {
            var attributes = entry.Attributes;
            if (attributes == null || attributes.Count == 0)
            {
                return null;
            }

            if (attributes.TryGetValue(key, out string? value))
            {
                return value;
            }

            // A dictionary deserialized from the ledger is case-sensitive; fall back to a scan.
            foreach (var (k, v) in attributes)
            {
                if (string.Equals(k, key, StringComparison.OrdinalIgnoreCase))
                {
                    return v;
                }
            }

            return null;
        }

        private static string CanonicalKey(string key)
        {
            foreach (string known in WellKnown)
            {
                if (string.Equals(known, key, StringComparison.OrdinalIgnoreCase))
                {
                    return known;
                }
            }

            return key;
        }

        private static bool IsValidKey(string key)
        {
            foreach (char c in key)
            {
                if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
                {
                    return false;
                }
            }

            return true;
        }
    }
}
