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
    /// Native-AOT-compatible, ReDoS-protected decoder for Nginx and Apache HTTP access logs
    /// in Combined Log Format and Common Log Format (CLF).
    /// </summary>
    public sealed partial class NginxAccessLogDecoder : ILogDecoder
    {
        /// <summary>
        /// Maximum raw log character length permitted before failing closed.
        /// </summary>
        public const int MaxRawLogLength = 32 * 1024;

        private static readonly string[] Formats = ["Nginx-Combined", "Apache-Combined", "Apache-Common"];

        [GeneratedRegex(
            @"^(?<ip>[0-9A-Fa-f:\.]+)\s+(?<ident>\S+)\s+(?<user>\S+)\s+\[(?<timestamp>[^\]]{1,64})\]\s+""(?<request>[^""]*)""\s+(?<status>\d{3})\s+(?<bytes>\d+|-)(?:\s+""(?<referer>[^""]*)""\s+""(?<ua>[^""]*)"")?(?<tail>\s+.*)?$",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex AccessLogRegex();

        // Right to left: the server appends request_length after the user agent, and a user agent can contain an
        // escaped quote followed by its own "request_length=", so only the last occurrence is the server's.
        [GeneratedRegex(@"(?:^|\s)request_length=(\d{1,12})(?:\s|$)", RegexOptions.CultureInvariant | RegexOptions.RightToLeft, matchTimeoutMilliseconds: 100)]
        private static partial Regex RequestLengthRegex();

        /// <inheritdoc />
        public string Name => nameof(NginxAccessLogDecoder);

        /// <inheritdoc />
        public int Priority => 20;

        /// <inheritdoc />
        public string Description => "Nginx and Apache HTTP access log decoder (Combined and Common Log Format).";

        /// <inheritdoc />
        public IReadOnlyList<string> SupportedFormats => Formats;

        /// <inheritdoc />
        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> trimmed = rawLog.AsSpan().Trim();
            int openBracket = trimmed.IndexOf(" [", StringComparison.Ordinal);
            if (openBracket <= 0)
            {
                return false;
            }

            int closeBracketQuote = trimmed.Slice(openBracket).IndexOf("] \"", StringComparison.Ordinal);
            return closeBracketQuote > 0;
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

            Match match;
            try
            {
                match = AccessLogRegex().Match(trimmed);
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }

            if (!match.Success)
            {
                return false;
            }

            string clientIp = match.Groups["ip"].Value;
            string ident = match.Groups["ident"].Value;
            string remoteUser = match.Groups["user"].Value;
            string timestampRaw = match.Groups["timestamp"].Value;
            string requestRaw = match.Groups["request"].Value;
            string statusRaw = match.Groups["status"].Value;
            string bytesRaw = match.Groups["bytes"].Value;
            bool isCombined = match.Groups["referer"].Success && match.Groups["ua"].Success;
            string referer = isCombined ? match.Groups["referer"].Value : string.Empty;
            string userAgent = isCombined ? match.Groups["ua"].Value : string.Empty;

            if (!int.TryParse(statusRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int statusCode))
            {
                return false;
            }

            DateTimeOffset? parsedTimestamp = ParseAccessLogTimestamp(timestampRaw);
            ParseRequestLine(requestRaw, out string? httpMethod, out string? requestPath, out string? httpVersion);

            string? userId = string.Equals(remoteUser, "-", StringComparison.Ordinal) ? null : remoteUser;

            var extracted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["client_ip"] = clientIp,
                ["status_code"] = statusRaw,
                ["bytes_sent"] = bytesRaw
            };

            // The combined format has no request size. A custom log_format that appends request_length=$request_length
            // (bytes the server received, request line and headers included) feeds the BytesReceived attribute.
            if (match.Groups["tail"].Success &&
                RequestLengthRegex().Match(match.Groups["tail"].Value) is { Success: true } requestLength)
            {
                extracted[TumLogAttributes.BytesReceived] = requestLength.Groups[1].Value;
            }

            if (!string.Equals(ident, "-", StringComparison.Ordinal))
            {
                extracted["ident"] = ident;
            }

            if (userId != null)
            {
                extracted["remote_user"] = userId;
            }

            if (!string.IsNullOrEmpty(httpMethod))
            {
                extracted["http_method"] = httpMethod;
            }

            if (!string.IsNullOrEmpty(requestPath))
            {
                extracted["request_path"] = requestPath;
            }

            if (!string.IsNullOrEmpty(httpVersion))
            {
                extracted["http_version"] = httpVersion;
            }

            if (isCombined)
            {
                if (!string.IsNullOrEmpty(referer) && !string.Equals(referer, "-", StringComparison.Ordinal))
                {
                    extracted["referer"] = referer;
                }

                if (!string.IsNullOrEmpty(userAgent) && !string.Equals(userAgent, "-", StringComparison.Ordinal))
                {
                    extracted["user_agent"] = userAgent;
                }
            }

            (LogCategory category, string severity) = ClassifyHttpOutcome(statusCode);
            string standardAction = MapHttpMethodToAction(httpMethod);

            result = new DecodedLogResult
            {
                Success = true,
                DecoderName = Name,
                Format = isCombined ? "Nginx-Combined" : "Apache-Common",
                LogSourceProduct = "tumlog",
                LogSourceService = isCombined ? "nginx" : "apache",
                LogSourceCategory = "webserver",
                EventName = "HTTP.REQUEST",
                StandardAction = standardAction,
                Category = category,
                Severity = severity,
                TimestampUtc = parsedTimestamp,
                ApplicationName = "nginx",
                ClientIp = clientIp,
                UserId = userId,
                HttpMethod = httpMethod,
                RequestPath = requestPath,
                StatusCode = statusCode,
                Protocol = string.IsNullOrEmpty(httpVersion) ? "HTTP" : $"HTTP/{httpVersion}",
                Action = $"HTTP_{statusCode}",
                Message = trimmed,
                RawLog = trimmed,
                ExtractedFields = extracted,
                AppliedDecoders = [Name]
            };

            return true;
        }

        private static DateTimeOffset? ParseAccessLogTimestamp(string raw)
        {
            if (DateTimeOffset.TryParseExact(
                    raw,
                    "dd/MMM/yyyy:HH:mm:ss zzz",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.None,
                    out var parsed))
            {
                return parsed.ToUniversalTime();
            }

            if (DateTimeOffset.TryParseExact(
                    raw,
                    "dd/MMM/yyyy:HH:mm:ss",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var parsedNoTz))
            {
                return parsedNoTz;
            }

            return null;
        }

        private static void ParseRequestLine(
            string requestLine,
            out string? method,
            out string? path,
            out string? httpVersion)
        {
            method = null;
            path = null;
            httpVersion = null;

            if (string.IsNullOrWhiteSpace(requestLine) || string.Equals(requestLine, "-", StringComparison.Ordinal))
            {
                return;
            }

            string trimmed = requestLine.Trim();
            int firstSpace = trimmed.IndexOf(' ');
            if (firstSpace <= 0)
            {
                path = trimmed;
                return;
            }

            string candidateMethod = trimmed.Substring(0, firstSpace);
            bool validMethod = candidateMethod.Length <= 16;
            for (int i = 0; validMethod && i < candidateMethod.Length; i++)
            {
                char c = candidateMethod[i];
                if (c < 'A' || c > 'Z')
                {
                    validMethod = false;
                }
            }

            if (!validMethod)
            {
                path = trimmed;
                return;
            }

            method = candidateMethod;
            string remainder = trimmed.Substring(firstSpace + 1).TrimStart();

            int httpIdx = remainder.LastIndexOf(" HTTP/", StringComparison.OrdinalIgnoreCase);
            if (httpIdx > 0)
            {
                path = remainder.Substring(0, httpIdx);
                httpVersion = remainder.Substring(httpIdx + 6).Trim();
            }
            else
            {
                path = remainder;
            }
        }

        private static (LogCategory Category, string Severity) ClassifyHttpOutcome(int statusCode)
        {
            if (statusCode >= 500)
            {
                return (LogCategory.SystemDiagnostic, "Error");
            }

            if (statusCode == 401 || statusCode == 403)
            {
                return (LogCategory.SecurityThreat, "Warning");
            }

            if (statusCode >= 400)
            {
                return (LogCategory.AuditTrail, "Warning");
            }

            return (LogCategory.AuditTrail, "Information");
        }

        private static string MapHttpMethodToAction(string? method) => method switch
        {
            "GET" or "HEAD" or "OPTIONS" => StandardEventAction.DataRead,
            "POST" => StandardEventAction.DataCreate,
            "PUT" or "PATCH" => StandardEventAction.DataUpdate,
            "DELETE" => StandardEventAction.DataDelete,
            _ => "HTTP.REQUEST"
        };
    }
}
