// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Net;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Heuristic and signature-based threat detection engine inspecting web requests and payloads in real time.
    /// Protects against OWASP Top 10 vectors (SQLi, XSS, Path Traversal, OS Command Injection).
    /// </summary>
    public class TumThreatDetector : ITumThreatDetector
    {
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
        private readonly TumLogOptions _options;

        public TumThreatDetector(TumLogOptions? options = null)
        {
            _options = options ?? new TumLogOptions();
        }

        private static readonly (ThreatType Type, string Severity, Regex Pattern, string Description)[] ThreatRules =
        {
            // SQL Injection
            (ThreatType.SqlInjection, "Critical",
             new Regex(@"(?i)\b(union\s+select|select\s+.+\s+from|insert\s+into|delete\s+from|drop\s+table|update\s+.+\s+set)\b", RegexOptions.Compiled, RegexTimeout),
             "Classic SQL DDL/DML injection keywords detected"),

            (ThreatType.SqlInjection, "High",
             new Regex(@"(?i)(?:'|\%27)\s*(?:or|and)\s*[\w\d]+(?:\s*=\s*[\w\d]+|--|#)", RegexOptions.Compiled, RegexTimeout),
             "SQL boolean condition bypass (' OR 1=1 / ' OR 'a'='a') detected"),

            (ThreatType.SqlInjection, "Critical",
             new Regex(@"(?i)\bexec(?:\s+|\+)+(?:xp_cmdshell|sp_executesql)\b", RegexOptions.Compiled, RegexTimeout),
             "Database stored procedure execution injection detected"),

            // Cross-Site Scripting (XSS)
            (ThreatType.CrossSiteScripting, "High",
             new Regex(@"(?i)<\s*script[^>]*>[\s\S]*?<\s*/\s*script\s*>", RegexOptions.Compiled, RegexTimeout),
             "Explicit HTML script tag injection detected"),

            (ThreatType.CrossSiteScripting, "High",
             new Regex(@"(?i)(?:javascript\s*:|vbscript\s*:|data\s*:text/html)", RegexOptions.Compiled, RegexTimeout),
             "JavaScript URI pseudo-protocol execution attempt"),

            (ThreatType.CrossSiteScripting, "Medium",
             new Regex(@"(?i)\bon(?:error|load|click|mouseover|focus|blur)\s*=", RegexOptions.Compiled, RegexTimeout),
             "Inline DOM event-handler injection detected"),

            // Path Traversal
            (ThreatType.PathTraversal, "High",
             new Regex(@"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)", RegexOptions.Compiled, RegexTimeout),
             "Directory traversal relative path escape sequence (../ or ..\\) detected"),

            (ThreatType.PathTraversal, "Critical",
             new Regex(@"(?i)(?:/etc/(?:passwd|shadow|hosts)|(?:c:|d:)[\\/](?:windows|winnt)[\\/](?:system32|win\.ini))", RegexOptions.Compiled, RegexTimeout),
             "Targeted access attempt against sensitive OS system files detected"),

            // Command Injection
            (ThreatType.CommandInjection, "Critical",
             new Regex(@"(?i)(?:;|\||`|\$\()\s*(?:cat|ls|rm|chmod|whoami|curl|wget|powershell|cmd\.exe|nc|netcat)\b", RegexOptions.Compiled, RegexTimeout),
             "Operating system shell command chaining injection detected")
        };

        /// <inheritdoc />
        public List<SecurityThreatAlert> InspectPayload(string payload, string sourceIp = "127.0.0.1")
        {
            var alerts = new List<SecurityThreatAlert>();
            if (string.IsNullOrWhiteSpace(payload))
            {
                return alerts;
            }

            string mitigation = _options.DefenseMode == ThreatDefenseMode.ActiveBlock
                ? "Blocked403"
                : "SanitizedAndAudited";

            var candidates = BuildNormalizedCandidates(payload);

            foreach (var (type, severity, regex, desc) in ThreatRules)
            {
                foreach (string candidate in candidates)
                {
                    try
                    {
                        var match = regex.Match(candidate);
                        if (match.Success)
                        {
                            alerts.Add(new SecurityThreatAlert
                            {
                                ThreatType = type,
                                Severity = severity,
                                MatchedPattern = desc,
                                SuspiciousSnippet = match.Value.Length > 80 ? string.Concat(match.Value.AsSpan(0, 80), "...") : match.Value,
                                MitigationAction = mitigation,
                                SourceIp = sourceIp,
                                TimestampUtc = DateTimeOffset.UtcNow
                            });
                            break;
                        }
                    }
                    catch (RegexMatchTimeoutException)
                    {
                        alerts.Add(new SecurityThreatAlert
                        {
                            ThreatType = type,
                            Severity = "High",
                            MatchedPattern = $"{desc} (Regex inspection timeout)",
                            SuspiciousSnippet = "[INSPECTION_TIMEOUT]",
                            MitigationAction = mitigation,
                            SourceIp = sourceIp,
                            TimestampUtc = DateTimeOffset.UtcNow
                        });
                        break;
                    }
                }
            }

            return alerts;
        }

        private static List<string> BuildNormalizedCandidates(string payload)
        {
            var candidates = new List<string>(3) { payload };
            string decodedOnce = SafeUrlDecode(payload);
            if (!string.Equals(decodedOnce, payload, StringComparison.Ordinal))
            {
                candidates.Add(decodedOnce);
                string decodedTwice = SafeUrlDecode(decodedOnce);
                if (!string.Equals(decodedTwice, decodedOnce, StringComparison.Ordinal))
                {
                    candidates.Add(decodedTwice);
                }
            }
            return candidates;
        }

        private static string SafeUrlDecode(string input)
        {
            if (input.AsSpan().IndexOfAny('%', '+') < 0)
            {
                return input;
            }

            try
            {
                string unescaped = Uri.UnescapeDataString(input);
                if (!string.Equals(unescaped, input, StringComparison.Ordinal))
                {
                    return unescaped;
                }
                return WebUtility.UrlDecode(input);
            }
            catch
            {
                return input;
            }
        }

        /// <inheritdoc />
        public List<SecurityThreatAlert> InspectRequest(string? path, string? method, string? queryString, string? body, string sourceIp = "127.0.0.1")
        {
            var aggregated = new List<SecurityThreatAlert>();

            if (!string.IsNullOrEmpty(path))
            {
                aggregated.AddRange(InspectPayload(path, sourceIp));
            }

            if (!string.IsNullOrEmpty(queryString))
            {
                aggregated.AddRange(InspectPayload(queryString, sourceIp));
            }

            if (!string.IsNullOrEmpty(body))
            {
                aggregated.AddRange(InspectPayload(body, sourceIp));
            }

            return aggregated;
        }
    }
}
