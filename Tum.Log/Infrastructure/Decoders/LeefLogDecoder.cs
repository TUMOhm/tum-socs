// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Native-AOT-compatible decoder for IBM QRadar Log Event Extended Format (<c>LEEF:1.0</c> and <c>LEEF:2.0</c>).
    /// </summary>
    public sealed class LeefLogDecoder : ILogDecoder
    {
        public const int MaxRawLogLength = 32 * 1024;
        private static readonly string[] Formats = ["LEEF-1.0", "LEEF-2.0"];

        public string Name => nameof(LeefLogDecoder);
        public int Priority => 36;
        public string Description => "IBM QRadar Log Event Extended Format (LEEF 1.0 / 2.0) decoder.";
        public IReadOnlyList<string> SupportedFormats => Formats;

        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().TrimStart();
            return span.StartsWith("LEEF:1.0|", StringComparison.OrdinalIgnoreCase) ||
                   span.StartsWith("LEEF:2.0|", StringComparison.OrdinalIgnoreCase);
        }

        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string trimmed = rawLog.Trim();
            bool isV2 = trimmed.StartsWith("LEEF:2.0|", StringComparison.OrdinalIgnoreCase);
            string[] parts = trimmed.Split('|', isV2 ? 7 : 6);
            if (parts.Length < 6)
            {
                return false;
            }

            string vendor = parts[1];
            string product = parts[2];
            string version = parts[3];
            string eventId = parts[4];

            char delimiter = '\t';
            string body;
            if (isV2 && parts.Length == 7)
            {
                delimiter = ResolveLeef2Delimiter(parts[5]);
                body = parts[6];
            }
            else
            {
                body = parts[5];
            }

            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["leef_vendor"] = vendor,
                ["leef_product"] = product,
                ["leef_version"] = version,
                ["leef_event_id"] = eventId
            };

            if (!string.IsNullOrWhiteSpace(body))
            {
                foreach (string token in body.Split(delimiter, StringSplitOptions.RemoveEmptyEntries))
                {
                    int eq = token.IndexOf('=');
                    if (eq <= 0)
                    {
                        continue;
                    }

                    string key = token.Substring(0, eq).Trim();
                    string val = token.Substring(eq + 1).Trim();
                    if (!string.IsNullOrEmpty(key) && !string.IsNullOrEmpty(val))
                    {
                        fields[key] = val;
                    }
                }
            }

            string? srcIp = DecoderFieldHelpers.GetFirst(fields, "src", "srcIP", "identSrc");
            string? dstIp = DecoderFieldHelpers.GetFirst(fields, "dst", "dstIP", "identDst");
            int? srcPort = DecoderFieldHelpers.ParsePort(DecoderFieldHelpers.GetFirst(fields, "srcPort"));
            int? dstPort = DecoderFieldHelpers.ParsePort(DecoderFieldHelpers.GetFirst(fields, "dstPort"));
            string? proto = DecoderFieldHelpers.GetFirst(fields, "proto");
            string? action = DecoderFieldHelpers.GetFirst(fields, "action", "act");
            string? user = DecoderFieldHelpers.GetFirst(fields, "usrName", "srcUser", "dstUser");
            string? host = DecoderFieldHelpers.GetFirst(fields, "identHostName", "devName");
            string? rawSev = DecoderFieldHelpers.GetFirst(fields, "sev", "severity");
            string? msg = DecoderFieldHelpers.GetFirst(fields, "msg", "cat");

            if (!string.IsNullOrEmpty(srcIp)) fields["src_ip"] = srcIp;
            if (!string.IsNullOrEmpty(dstIp)) fields["dst_ip"] = dstIp;
            if (!string.IsNullOrEmpty(action)) fields["action"] = action;

            string severity = DecoderFieldHelpers.MapNumericOrTextSeverity(rawSev);
            (string eventName, LogCategory category) = DecoderFieldHelpers.ClassifyActionEvent("LEEF", action, severity);

            string summary = !string.IsNullOrEmpty(msg)
                ? $"leef_product={product} leef_event={eventId} sev={severity} act={action ?? "-"} src={srcIp ?? "-"} dst={dstIp ?? "-"} msg={msg}"
                : $"leef_product={product} leef_event={eventId} sev={severity} act={action ?? "-"} src={srcIp ?? "-"} dst={dstIp ?? "-"}";
            if (!string.IsNullOrWhiteSpace(body))
            {
                summary = $"{summary} | {body}";
            }

            result = new DecodedLogResult
            {
                Success = true,
                DecoderName = Name,
                Format = isV2 ? "LEEF-2.0" : "LEEF-1.0",
                LogSourceProduct = "tumlog",
                LogSourceService = string.IsNullOrWhiteSpace(product) ? "leef" : product,
                LogSourceCategory = action != null && (action.Contains("block", StringComparison.OrdinalIgnoreCase) || action.Contains("drop", StringComparison.OrdinalIgnoreCase)) ? "firewall" : null,
                EventName = eventName,
                StandardAction = eventName,
                Category = category,
                Severity = severity,
                Hostname = host,
                ApplicationName = string.IsNullOrWhiteSpace(product) ? vendor : product,
                ClientIp = srcIp,
                DestinationIp = dstIp,
                SourcePort = srcPort,
                DestinationPort = dstPort,
                Protocol = proto,
                UserId = user,
                Action = action,
                Message = summary,
                RawLog = trimmed,
                ExtractedFields = fields,
                AppliedDecoders = [Name]
            };
            return true;
        }

        private static char ResolveLeef2Delimiter(string rawDelimiter)
        {
            if (rawDelimiter == " ")
            {
                return ' ';
            }

            string d = rawDelimiter.Trim();
            if (d.Length == 1)
            {
                return d[0];
            }

            if (d.Equals("\\t", StringComparison.OrdinalIgnoreCase) || d.Equals("0x09", StringComparison.OrdinalIgnoreCase))
            {
                return '\t';
            }

            ReadOnlySpan<char> hexSpan = ReadOnlySpan<char>.Empty;
            if (d.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                hexSpan = d.AsSpan(2);
            }
            else if (d.StartsWith("x", StringComparison.OrdinalIgnoreCase))
            {
                hexSpan = d.AsSpan(1);
            }

            if (!hexSpan.IsEmpty &&
                int.TryParse(hexSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int hexCode) &&
                hexCode is > 0 and <= 127)
            {
                return (char)hexCode;
            }

            return '\t';
        }
    }
}
