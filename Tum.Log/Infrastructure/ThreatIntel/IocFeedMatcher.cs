using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.ThreatIntel
{
    public enum IocType
    {
        IpAddress,
        Domain,
        Hash,
        Url
    }

    public sealed record IocEntry(
        IocType Type,
        string Value,
        string FeedName,
        string? Description = null);

    public sealed record IocMatchResult(
        string FeedName,
        IocType Type,
        string MatchedValue,
        string FieldName,
        string? Description);

    public sealed record IocFeedStatus(
        string FeedName,
        bool Enabled,
        int IndicatorCount);

    /// <summary>
    /// Thread-safe, AOT-compatible IOC Feed Matcher supporting MISP JSON,
    /// Abuse.ch CSV (Feodo Tracker, URLhaus, MalwareBazaar), and plain IOC lists.
    /// </summary>
    public sealed class IocFeedMatcher
    {
        public const int DefaultMaxIndicatorsPerFeed = 250_000;

        private readonly ConcurrentDictionary<string, bool> _feedEnabled = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, IocEntry> _ipIndex = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, IocEntry> _domainIndex = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, IocEntry> _hashIndex = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, IocEntry> _urlIndex = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, int> _feedCounts = new(StringComparer.OrdinalIgnoreCase);

        private static readonly string[] IpFieldKeys =
        [
            "src_ip", "dst_ip", "source.ip", "destination.ip", "client.ip", "server.ip", "ip", "remote_addr"
        ];

        private static readonly string[] DomainFieldKeys =
        [
            "domain", "host", "hostname", "dns.question.name", "query", "http.host", "server_name", "sni"
        ];

        private static readonly string[] HashFieldKeys =
        [
            "sha256", "sha1", "md5", "file.hash.sha256", "file.hash.sha1", "file.hash.md5", "hash"
        ];

        private static readonly string[] UrlFieldKeys =
        [
            "url", "url.full", "http.url", "request_uri", "uri"
        ];

        public int LoadMispJson(string feedName, string jsonContent, int maxIndicators = DefaultMaxIndicatorsPerFeed)
        {
            if (string.IsNullOrWhiteSpace(feedName) || string.IsNullOrWhiteSpace(jsonContent))
                return 0;

            _feedEnabled.TryAdd(feedName, true);
            int added = 0;

            using var doc = JsonDocument.Parse(jsonContent);
            JsonElement attributes = default;

            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                attributes = doc.RootElement;
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                if (doc.RootElement.TryGetProperty("response", out var response) &&
                    response.ValueKind == JsonValueKind.Object &&
                    response.TryGetProperty("Attribute", out var respAttrs) &&
                    respAttrs.ValueKind == JsonValueKind.Array)
                {
                    attributes = respAttrs;
                }
                else if (doc.RootElement.TryGetProperty("Attribute", out var rootAttrs) &&
                         rootAttrs.ValueKind == JsonValueKind.Array)
                {
                    attributes = rootAttrs;
                }
            }

            if (attributes.ValueKind != JsonValueKind.Array)
                return 0;

            foreach (var attr in attributes.EnumerateArray())
            {
                if (added >= maxIndicators)
                    break;

                string? typeStr = attr.TryGetProperty("type", out var t) ? t.GetString() : null;
                string? value = attr.TryGetProperty("value", out var v) ? v.GetString() : null;
                string? comment = attr.TryGetProperty("comment", out var c) ? c.GetString() : null;

                if (string.IsNullOrWhiteSpace(value))
                    continue;

                var iocType = MapMispType(typeStr, value);
                if (iocType.HasValue && AddIndicator(new IocEntry(iocType.Value, value.Trim(), feedName, comment)))
                {
                    added++;
                }
            }

            _feedCounts.AddOrUpdate(feedName, added, (_, existing) => existing + added);
            return added;
        }

        public int LoadAbuseChCsv(string feedName, string csvContent, IocType defaultType, int valueColumnIndex = 1, int maxIndicators = DefaultMaxIndicatorsPerFeed)
        {
            if (string.IsNullOrWhiteSpace(feedName) || string.IsNullOrWhiteSpace(csvContent))
                return 0;

            _feedEnabled.TryAdd(feedName, true);
            int added = 0;

            using var reader = new StringReader(csvContent);
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                if (added >= maxIndicators)
                    break;

                if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
                    continue;

                var parts = line.Split(',');
                if (parts.Length <= valueColumnIndex)
                    continue;

                string rawVal = parts[valueColumnIndex].Trim().Trim('"');
                if (string.IsNullOrWhiteSpace(rawVal) ||
                    rawVal.Equals("dst_ip", StringComparison.OrdinalIgnoreCase) ||
                    rawVal.Equals("ip_address", StringComparison.OrdinalIgnoreCase) ||
                    rawVal.Equals("url", StringComparison.OrdinalIgnoreCase) ||
                    rawVal.Equals("sha256_hash", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (AddIndicator(new IocEntry(defaultType, rawVal, feedName)))
                {
                    added++;
                }
            }

            _feedCounts.AddOrUpdate(feedName, added, (_, existing) => existing + added);
            return added;
        }

        public bool SetFeedEnabled(string feedName, bool enabled)
        {
            if (string.IsNullOrWhiteSpace(feedName))
                return false;

            _feedEnabled[feedName] = enabled;
            return true;
        }

        public IReadOnlyList<IocFeedStatus> GetFeedStatuses()
        {
            return _feedEnabled
                .Select(kvp => new IocFeedStatus(
                    kvp.Key,
                    kvp.Value,
                    _feedCounts.GetValueOrDefault(kvp.Key, 0)))
                .OrderBy(s => s.FeedName, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        public IReadOnlyList<IocMatchResult> Match(TumLogEntry entry)
        {
            if (entry == null)
                return Array.Empty<IocMatchResult>();

            var matches = new List<IocMatchResult>();

            if (!string.IsNullOrWhiteSpace(entry.ClientIp))
                TryMatchIp(entry.ClientIp, "ClientIp", matches);

            if (entry.Attributes != null && entry.Attributes.Count > 0)
            {
                foreach (var key in IpFieldKeys)
                {
                    if (entry.Attributes.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
                        TryMatchIp(val, key, matches);
                }

                foreach (var key in DomainFieldKeys)
                {
                    if (entry.Attributes.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
                        TryMatchDomain(val, key, matches);
                }

                foreach (var key in HashFieldKeys)
                {
                    if (entry.Attributes.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
                        TryMatchExact(_hashIndex, val, key, matches);
                }

                foreach (var key in UrlFieldKeys)
                {
                    if (entry.Attributes.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
                        TryMatchExact(_urlIndex, val, key, matches);
                }
            }

            return matches;
        }

        private bool AddIndicator(IocEntry entry)
        {
            return entry.Type switch
            {
                IocType.IpAddress => _ipIndex.TryAdd(entry.Value, entry),
                IocType.Domain => _domainIndex.TryAdd(entry.Value.TrimEnd('.'), entry),
                IocType.Hash => _hashIndex.TryAdd(entry.Value, entry),
                IocType.Url => _urlIndex.TryAdd(entry.Value, entry),
                _ => false
            };
        }

        private void TryMatchIp(string value, string fieldName, List<IocMatchResult> matches)
        {
            TryMatchExact(_ipIndex, value.Trim(), fieldName, matches);
        }

        private void TryMatchDomain(string value, string fieldName, List<IocMatchResult> matches)
        {
            string normalized = value.Trim().TrimEnd('.');
            if (TryMatchExact(_domainIndex, normalized, fieldName, matches))
                return;

            // Check parent domain suffixes (e.g. sub.evil.com -> evil.com)
            int dotIndex = normalized.IndexOf('.');
            while (dotIndex > 0 && dotIndex < normalized.Length - 1)
            {
                string suffix = normalized[(dotIndex + 1)..];
                if (TryMatchExact(_domainIndex, suffix, fieldName, matches))
                    return;

                dotIndex = normalized.IndexOf('.', dotIndex + 1);
            }
        }

        private bool TryMatchExact(
            ConcurrentDictionary<string, IocEntry> index,
            string value,
            string fieldName,
            List<IocMatchResult> matches)
        {
            if (index.TryGetValue(value, out var entry) &&
                _feedEnabled.GetValueOrDefault(entry.FeedName, true))
            {
                matches.Add(new IocMatchResult(entry.FeedName, entry.Type, entry.Value, fieldName, entry.Description));
                return true;
            }
            return false;
        }

        private static IocType? MapMispType(string? mispType, string value)
        {
            if (string.IsNullOrWhiteSpace(mispType))
                return null;

            return mispType.Trim().ToLowerInvariant() switch
            {
                "ip-src" or "ip-dst" => IocType.IpAddress,
                "domain" or "hostname" => IocType.Domain,
                "md5" or "sha1" or "sha256" => IocType.Hash,
                "url" => IocType.Url,
                "ip-dst|port" or "ip-src|port" => value.Contains('|') ? null : IocType.IpAddress,
                _ => null
            };
        }
    }
}
