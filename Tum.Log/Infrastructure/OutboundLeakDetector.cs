// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Implements bidirectional outbound HTTP response inspection to prevent accidental data exfiltration,
    /// sensitive PII exposure, database error leaking, and stack trace dumps.
    /// </summary>
    public class OutboundLeakDetector : IOutboundLeakDetector
    {
        private readonly ITumPiiSanitizer _piiSanitizer;
        private readonly TumLogOptions _options;

        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);

        private static readonly Regex DatabaseErrorRegex = new(
            @"(?i)(?:Microsoft OLE DB Provider|SQL Server Native Client|syntax error at or near|ORA-\d{5}|PostgreSQL query failed|SQLiteException|MySqlException|Unclosed quotation mark after the character string|com\.mysql\.jdbc\.exceptions)",
            RegexOptions.Compiled,
            RegexTimeout);

        private static readonly Regex StackTraceRegex = new(
            @"(?i)(?:at\s+[a-zA-Z0-9_\.]+\([a-zA-Z0-9_\.\s,:]*\)\s+in\s+[a-zA-Z]:\\|Traceback \(most recent call last\):|NullReferenceException:|ArgumentNullException:|System\.Exception:)",
            RegexOptions.Compiled,
            RegexTimeout);

        private static readonly Regex PrivateKeyRegex = new(
            @"-----BEGIN (?:RSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA )?PRIVATE KEY-----",
            RegexOptions.Compiled,
            RegexTimeout);

        /// <summary>
        /// Initializes a new instance of the <see cref="OutboundLeakDetector"/> class.
        /// </summary>
        /// <param name="piiSanitizer">PII sanitizer instance.</param>
        /// <param name="options">Options instance.</param>
        public OutboundLeakDetector(ITumPiiSanitizer? piiSanitizer = null, TumLogOptions? options = null)
        {
            _options = options ?? new TumLogOptions();
            _piiSanitizer = piiSanitizer ?? new TumPiiSanitizer();
        }

        private static string SafeReplace(
            Regex regex,
            string input,
            OutboundLeakType leakType,
            string matchedPattern,
            string redactedSnippet,
            string severity,
            List<OutboundLeakDetection> leaks)
        {
            try
            {
                return regex.Replace(input, _ =>
                {
                    leaks.Add(new OutboundLeakDetection
                    {
                        LeakType = leakType,
                        MatchedPattern = matchedPattern,
                        RedactedSnippet = redactedSnippet,
                        Severity = severity,
                        TimestampUtc = DateTimeOffset.UtcNow
                    });
                    return redactedSnippet;
                });
            }
            catch (RegexMatchTimeoutException)
            {
                const string timeoutPlaceholder = "[SEC_BLOCKED: Outbound leak inspection timed out]";
                leaks.Add(new OutboundLeakDetection
                {
                    LeakType = leakType,
                    MatchedPattern = $"{matchedPattern} (regex inspection timed out)",
                    RedactedSnippet = timeoutPlaceholder,
                    Severity = severity,
                    TimestampUtc = DateTimeOffset.UtcNow
                });
                return timeoutPlaceholder;
            }
        }

        /// <inheritdoc />
        public (string SanitizedBody, List<OutboundLeakDetection> Leaks) InspectAndSanitizeOutbound(string responseBody, int statusCode)
        {
            var leaks = new List<OutboundLeakDetection>();
            if (string.IsNullOrEmpty(responseBody) || !_options.ScanOutboundResponses)
            {
                return (responseBody ?? string.Empty, leaks);
            }

            string sanitized = responseBody;

            // 1. Private Key Exfiltration Prevention
            sanitized = SafeReplace(
                PrivateKeyRegex,
                sanitized,
                OutboundLeakType.SecretTokenExposed,
                "Cryptographic Private Key block detected in response body",
                "[SEC_BLOCKED: Cryptographic Private Key exfiltration prevented]",
                "Critical",
                leaks);

            // 2. Database Syntax Error Suppression
            if (_options.MaskOutboundStackTraces)
            {
                sanitized = SafeReplace(
                    DatabaseErrorRegex,
                    sanitized,
                    OutboundLeakType.DatabaseErrorSuppressed,
                    "Database dialect syntax error disclosure intercepted",
                    "[SEC_SUPPRESSED: Database internal error detail concealed]",
                    "High",
                    leaks);

                // 3. Stack Trace Redaction
                sanitized = SafeReplace(
                    StackTraceRegex,
                    sanitized,
                    OutboundLeakType.StackTraceRedacted,
                    "Application exception stack trace dump intercepted",
                    "[SEC_SUPPRESSED: Internal application stack trace concealed]",
                    "Medium",
                    leaks);
            }

            // 4. Outbound PII Sanitization (e.g. accidental Citizen ID / Credit Card return)
            if (_options.EnableAutoPiiMasking)
            {
                var (piiSanitized, piiDetections) = _piiSanitizer.SanitizeText(sanitized);
                if (piiDetections.Count > 0)
                {
                    sanitized = piiSanitized;
                    foreach (var d in piiDetections)
                    {
                        leaks.Add(new OutboundLeakDetection
                        {
                            LeakType = OutboundLeakType.PiiLeakagePrevented,
                            MatchedPattern = $"Outbound PII {d.Type} leakage intercepted",
                            RedactedSnippet = d.MaskedSnippet,
                            Severity = "High",
                            TimestampUtc = DateTimeOffset.UtcNow
                        });
                    }
                }
            }

            return (sanitized, leaks);
        }
    }
}
