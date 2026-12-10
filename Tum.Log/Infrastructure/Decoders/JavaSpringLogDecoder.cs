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
    /// Spring Boot's default console/file log line, written from the documented layout:
    /// <c>timestamp LEVEL pid --- [thread] logger : message</c> (Boot 2) and the Boot 3.2+ variant with an application
    /// name in brackets before the thread. The first fully qualified <c>...Exception</c>/<c>...Error</c> class in the
    /// message is kept as <c>exception_class</c>; an ERROR/FATAL line naming one becomes <c>APP.EXCEPTION</c>.
    /// Stack-trace continuation lines (<c>\tat ...</c>) are not log lines and are left to the raw fallback.
    /// </summary>
    public sealed partial class JavaSpringLogDecoder : ILogDecoder
    {
        /// <summary>Maximum raw log character length permitted before failing closed.</summary>
        public const int MaxRawLogLength = 32 * 1024;

        private static readonly string[] Formats = ["SpringBoot-Default"];

        [GeneratedRegex(
            // [app]? [thread] [traceId-spanId or blank]? logger : message. The thread may not look like a correlation id,
            // so "[main] [<trace>-<span>]" reads as thread + correlation, not app + thread.
            @"^(?<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}[.,]\d{1,9}(?:Z|[+-]\d{2}:?\d{2})?)\s+(?<level>TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+(?<pid>\d{1,10})\s+---\s+(?:\[(?<app>[^\]\[]{0,128})\]\s+)?\[\s*(?![0-9a-fA-F]{16,32}-[0-9a-fA-F]{8,16}\])(?<thread>[^\]\[\s][^\]\[]{0,127})\]\s+(?:\[(?<corr>[0-9a-fA-F]{16,32}-[0-9a-fA-F]{8,16}|\s*)\]\s+)?(?<logger>[^\s:]{1,256})\s*:\s?(?<msg>.*)$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex LineRegex();

        [GeneratedRegex(
            // The class name may be exactly Exception or Error (java.lang.Exception) or end with either.
            @"\b(?<ex>(?:[a-z_$][A-Za-z0-9_$]{0,63}\.){1,16}(?:[A-Z][A-Za-z0-9_$]{0,127})?(?:Exception|Error))\b",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex ExceptionRegex();

        /// <inheritdoc />
        public string Name => nameof(JavaSpringLogDecoder);

        /// <inheritdoc />
        public int Priority => 22;

        /// <inheritdoc />
        public string Description => "Spring Boot default log lines (Boot 2 and 3 layouts), with exception class extraction.";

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
            return span.Length > 24 && char.IsAsciiDigit(span[0]) && span.IndexOf(" --- ", StringComparison.Ordinal) > 0;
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

                string level = m.Groups["level"].Value;
                string message = m.Groups["msg"].Value;
                var exception = ExceptionRegex().Match(message);
                bool isError = level is "ERROR" or "FATAL";
                string eventName = isError && exception.Success ? "APP.EXCEPTION" : isError ? "APP.ERROR" : "APP.LOG";

                var extracted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["level"] = level,
                    ["logger"] = m.Groups["logger"].Value,
                    ["thread"] = m.Groups["thread"].Value.Trim(),
                    [TumLogAttributes.ProcessId] = m.Groups["pid"].Value
                };
                if (exception.Success)
                {
                    extracted["exception_class"] = exception.Groups["ex"].Value;
                }

                string? app = m.Groups["app"].Success && m.Groups["app"].Value.Trim().Length > 0 ? m.Groups["app"].Value.Trim() : null;
                result = new DecodedLogResult
                {
                    Success = true,
                    DecoderName = nameof(JavaSpringLogDecoder),
                    Format = "SpringBoot-Default",
                    LogSourceProduct = "java",
                    LogSourceService = "spring-boot",
                    LogSourceCategory = "application",
                    EventName = eventName,
                    StandardAction = eventName,
                    Category = isError ? LogCategory.SystemDiagnostic : LogCategory.AuditTrail,
                    Severity = level switch
                    {
                        "FATAL" => "Critical",
                        "ERROR" => "Error",
                        "WARN" => "Warning",
                        "DEBUG" or "TRACE" => "Debug",
                        _ => "Information"
                    },
                    TimestampUtc = ParseTimestamp(m.Groups["ts"].Value),
                    ApplicationName = app,
                    Message = message,
                    RawLog = trimmed,
                    ExtractedFields = extracted,
                    AppliedDecoders = new List<string> { nameof(JavaSpringLogDecoder) }
                };
                return true;
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        /// <summary>
        /// The line's instant when it carries an offset (Boot 3.2+ ISO layout). The Boot 2 layout has none and is the
        /// JVM's local time, which this decoder cannot know: null, so ingestion time is used rather than a wrong guess.
        /// </summary>
        private static DateTimeOffset? ParseTimestamp(string text)
        {
            bool hasOffset = text.EndsWith('Z') || (text.Length > 6 && (text[^6] is '+' or '-' || text[^5] is '+' or '-'));
            if (!hasOffset)
            {
                return null;
            }

            string normalized = text.Replace(',', '.').Replace(' ', 'T');
            return DateTimeOffset.TryParse(normalized, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var ts)
                ? ts
                : null;
        }
    }
}
