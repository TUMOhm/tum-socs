// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// PHP-FPM master log lines (<c>[02-Dec-2026 10:00:00] WARNING: [pool www] child 1234 said into stderr: "..."</c>)
    /// and the PHP <c>error_log</c> (<c>[02-Dec-2026 10:00:00 UTC] PHP Fatal error:  ... in /var/www/x.php on line 3</c>),
    /// written from those documented formats. A PHP diagnostic is reported with its level, script path and line.
    /// </summary>
    public sealed partial class PhpFpmErrorLogDecoder : ILogDecoder
    {
        /// <summary>Maximum raw log character length permitted before failing closed.</summary>
        public const int MaxRawLogLength = 32 * 1024;

        private static readonly string[] Formats = ["PhpFpm-Master", "Php-ErrorLog"];

        [GeneratedRegex(
            @"^\[(?<ts>\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2})(?: (?<tz>[A-Za-z][A-Za-z0-9_/+\-]{0,31}))?\]\s+(?:(?<fpm>DEBUG|NOTICE|WARNING|ERROR|ALERT|EMERG):\s+(?:\[pool (?<pool>[^\]]{1,64})\]\s+)?(?:child (?<child>\d{1,10}) said into (?:stderr|stdout):\s+)?)?(?<msg>.*)$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex LineRegex();

        [GeneratedRegex(
            @"PHP (?<level>Fatal error|Parse error|Recoverable fatal error|Warning|Notice|Deprecated|Catchable fatal error):\s+(?<text>.{0,8192}?)(?:\s+in\s+(?<file>/[^\s:]{1,1024})(?::(?<line1>\d{1,7})| on line (?<line2>\d{1,7})))?""?\s*$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex PhpDiagnosticRegex();

        /// <inheritdoc />
        public string Name => nameof(PhpFpmErrorLogDecoder);

        /// <inheritdoc />
        public int Priority => 24;

        /// <inheritdoc />
        public string Description => "PHP-FPM master log and PHP error_log lines (level, script path, line).";

        /// <inheritdoc />
        public IReadOnlyList<string> SupportedFormats => Formats;

        /// <inheritdoc />
        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().Trim();
            // "[dd-Mon-yyyy hh:mm:ss"
            return span.Length > 22 && span[0] == '[' && char.IsAsciiDigit(span[1]) && char.IsAsciiDigit(span[2]) &&
                   span[3] == '-' && char.IsAsciiLetter(span[4]) && span[7] == '-';
        }

        /// <inheritdoc />
        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string trimmed = rawLog.Trim();
            try
            {
                var m = LineRegex().Match(trimmed);
                if (!m.Success)
                {
                    return false;
                }

                string message = m.Groups["msg"].Value.Trim();
                var extracted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (m.Groups["pool"].Success) extracted["pool"] = m.Groups["pool"].Value;
                if (m.Groups["child"].Success) extracted[TumLogAttributes.ProcessId] = m.Groups["child"].Value;
                if (m.Groups["fpm"].Success) extracted["fpm_level"] = m.Groups["fpm"].Value;

                var php = PhpDiagnosticRegex().Match(message);
                string eventName;
                string severity;
                string format;
                if (php.Success)
                {
                    string level = php.Groups["level"].Value;
                    extracted["php_level"] = level;
                    if (php.Groups["file"].Success)
                    {
                        extracted["script_path"] = php.Groups["file"].Value;
                        extracted["script_line"] = php.Groups["line1"].Success ? php.Groups["line1"].Value : php.Groups["line2"].Value;
                    }

                    bool fatal = level.Contains("error", StringComparison.OrdinalIgnoreCase);
                    eventName = fatal ? "PHP.ERROR" : "PHP.WARNING";
                    severity = fatal ? "Error" : "Warning";
                    format = m.Groups["fpm"].Success ? "PhpFpm-Master" : "Php-ErrorLog";
                }
                else if (m.Groups["fpm"].Success)
                {
                    eventName = "PHPFPM.LOG";
                    severity = m.Groups["fpm"].Value switch
                    {
                        "ALERT" or "EMERG" => "Critical",
                        "ERROR" => "Error",
                        "WARNING" => "Warning",
                        "DEBUG" => "Debug",
                        _ => "Information"
                    };
                    format = "PhpFpm-Master";
                }
                else
                {
                    return false;   // a bracketed date followed by something that is neither FPM nor PHP
                }

                result = new DecodedLogResult
                {
                    Success = true,
                    DecoderName = nameof(PhpFpmErrorLogDecoder),
                    Format = format,
                    LogSourceProduct = "php",
                    LogSourceService = string.Equals(format, "PhpFpm-Master", StringComparison.OrdinalIgnoreCase) ? "php-fpm" : "php",
                    LogSourceCategory = "application",
                    EventName = eventName,
                    StandardAction = eventName,
                    Category = LogCategory.SystemDiagnostic,
                    Severity = severity,
                    TimestampUtc = ParseTimestamp(m.Groups["ts"].Value, m.Groups["tz"].Success ? m.Groups["tz"].Value : null),
                    ApplicationName = "php-fpm",
                    Message = message.Trim('"'),
                    RawLog = trimmed,
                    ExtractedFields = extracted,
                    AppliedDecoders = new List<string> { nameof(PhpFpmErrorLogDecoder) }
                };
                return true;
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        /// <summary>
        /// The instant when the zone is UTC/GMT. FPM writes server-local time with no zone, and a named zone
        /// (Asia/Bangkok) needs tz data this decoder does not carry: both give null, so ingestion time is used.
        /// </summary>
        private static DateTimeOffset? ParseTimestamp(string text, string? zone)
        {
            if (zone is not ("UTC" or "GMT"))
            {
                return null;
            }

            return DateTimeOffset.TryParseExact(text, "dd-MMM-yyyy HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var ts) ? ts : null;
        }
    }
}
