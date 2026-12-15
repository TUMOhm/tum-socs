using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Tum.Siem.Agent.Security
{
    public sealed record YaraRuleDefinition(
        string Name,
        IReadOnlyDictionary<string, byte[]> Patterns,
        bool RequireAll);

    public sealed record YaraScanMatch(
        string RuleName,
        string FilePath,
        string FileSha256,
        IReadOnlyList<string> MatchedStrings);

    /// <summary>
    /// Lightweight, AOT-compatible YARA-style File Integrity Monitoring (FIM) scanner for Tum.Siem.Agent.
    /// Supports ASCII string patterns and hex byte sequences with <c>any of them</c> / <c>all of them</c> conditions.
    /// </summary>
    public sealed partial class YaraFimScanner
    {
        public const int DefaultMaxScanBytes = 10 * 1024 * 1024;
        private readonly List<YaraRuleDefinition> _rules = new();

        [GeneratedRegex(@"rule\s+(?<name>[A-Za-z0-9_]+)\s*\{(?<body>(?:[^{}]|\{[^{}]*\})*)\}", RegexOptions.None, matchTimeoutMilliseconds: 500)]
        private static partial Regex RuleHeaderRegex();

        [GeneratedRegex(@"(?<id>\$[A-Za-z0-9_]+)\s*=\s*(?:""(?<ascii>[^""]*)""|\{(?<hex>[0-9A-Fa-f\s]+)\})", RegexOptions.None, matchTimeoutMilliseconds: 500)]
        private static partial Regex StringPatternRegex();

        public int LoadRules(string yaraText)
        {
            if (string.IsNullOrWhiteSpace(yaraText))
                return 0;

            int count = 0;
            foreach (Match m in RuleHeaderRegex().Matches(yaraText))
            {
                string name = m.Groups["name"].Value;
                string body = m.Groups["body"].Value;
                var patterns = new Dictionary<string, byte[]>(StringComparer.Ordinal);

                foreach (Match sm in StringPatternRegex().Matches(body))
                {
                    string id = sm.Groups["id"].Value;
                    if (sm.Groups["ascii"].Success)
                    {
                        patterns[id] = Encoding.UTF8.GetBytes(sm.Groups["ascii"].Value);
                    }
                    else if (sm.Groups["hex"].Success)
                    {
                        string hexClean = sm.Groups["hex"].Value.Replace(" ", "").Replace("\t", "").Replace("\r", "").Replace("\n", "");
                        if (hexClean.Length % 2 == 0 && hexClean.Length > 0)
                        {
                            patterns[id] = Convert.FromHexString(hexClean);
                        }
                    }
                }

                if (patterns.Count == 0)
                    continue;

                bool requireAll = body.Contains("all of them", StringComparison.OrdinalIgnoreCase);
                _rules.Add(new YaraRuleDefinition(name, patterns, requireAll));
                count++;
            }

            return count;
        }

        public IReadOnlyList<YaraScanMatch> ScanFile(string filePath, int maxScanBytes = DefaultMaxScanBytes)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                return Array.Empty<YaraScanMatch>();

            var info = new FileInfo(filePath);
            if (info.Length > maxScanBytes)
                return Array.Empty<YaraScanMatch>();

            byte[] content = File.ReadAllBytes(filePath);
            return ScanBytes(filePath, content);
        }

        public IReadOnlyList<YaraScanMatch> ScanBytes(string filePath, ReadOnlySpan<byte> content)
        {
            if (_rules.Count == 0 || content.IsEmpty)
                return Array.Empty<YaraScanMatch>();

            string sha256 = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
            var matches = new List<YaraScanMatch>();

            foreach (var rule in _rules)
            {
                var hitIds = new List<string>();
                foreach (var kvp in rule.Patterns)
                {
                    if (kvp.Value.Length > 0 && content.IndexOf(kvp.Value) >= 0)
                    {
                        hitIds.Add(kvp.Key);
                        if (!rule.RequireAll)
                            break;
                    }
                }

                bool matched = rule.RequireAll
                    ? hitIds.Count == rule.Patterns.Count
                    : hitIds.Count > 0;

                if (matched)
                {
                    matches.Add(new YaraScanMatch(rule.Name, filePath, sha256, hitIds));
                }
            }

            return matches;
        }
    }
}
