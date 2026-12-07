// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Native-AOT-compatible decoder for ArcSight Common Event Format (<c>CEF:0|Vendor|Product|Version|SignatureId|Name|Severity|Extension</c>).
    /// Handles escaped header pipes (<c>\|</c>) and backslashes (<c>\\</c>) without unbounded regex backtracking.
    /// </summary>
    public sealed class CefLogDecoder : ILogDecoder
    {
        public const int MaxRawLogLength = 32 * 1024;
        private static readonly string[] Formats = ["CEF-0"];

        public string Name => nameof(CefLogDecoder);
        public int Priority => 35;
        public string Description => "ArcSight Common Event Format (CEF:0) decoder for firewalls, IDS/IPS, and security appliances.";
        public IReadOnlyList<string> SupportedFormats => Formats;

        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().TrimStart();
            return span.StartsWith("CEF:0|", StringComparison.OrdinalIgnoreCase);
        }

        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string trimmed = rawLog.Trim();
            List<string> headerParts = SplitCefHeader(trimmed, out string extension);
            if (headerParts.Count < 7)
            {
                return false;
            }

            string vendor = headerParts[1];
            string product = headerParts[2];
            string version = headerParts[3];
            string signatureId = headerParts[4];
            string eventNameHeader = headerParts[5];
            string rawSeverity = headerParts[6];

            Dictionary<string, string> extFields = ParseCefExtension(extension);
            var fields = new Dictionary<string, string>(extFields, StringComparer.OrdinalIgnoreCase)
            {
                ["cef_vendor"] = vendor,
                ["cef_product"] = product,
                ["cef_version"] = version,
                ["cef_signature_id"] = signatureId,
                ["cef_name"] = eventNameHeader,
                ["cef_severity"] = rawSeverity
            };

            string? srcIp = GetFirst(fields, "src", "sourceAddress", "c6a2");
            string? dstIp = GetFirst(fields, "dst", "destinationAddress", "c6a3");
            int? srcPort = ParsePort(GetFirst(fields, "spt"));
            int? dstPort = ParsePort(GetFirst(fields, "dpt"));
            string? proto = GetFirst(fields, "proto");
            string? action = GetFirst(fields, "act", "deviceAction");
            string? user = GetFirst(fields, "suser", "duser", "suid", "duid");
            string? host = GetFirst(fields, "dvchost", "shost", "dhost");
            string? msg = GetFirst(fields, "msg");

            if (!string.IsNullOrEmpty(srcIp)) fields["src_ip"] = srcIp;
            if (!string.IsNullOrEmpty(dstIp)) fields["dst_ip"] = dstIp;
            if (!string.IsNullOrEmpty(action)) fields["action"] = action;

            string severity = MapCefSeverity(rawSeverity);
            (string normalizedEvent, LogCategory category) = ClassifyCefEvent(action, severity);

            string summary = !string.IsNullOrEmpty(msg)
                ? $"cef_product={product} cef_name={eventNameHeader} act={action ?? "-"} src={srcIp ?? "-"} dst={dstIp ?? "-"} msg={msg}"
                : $"cef_product={product} cef_name={eventNameHeader} act={action ?? "-"} src={srcIp ?? "-"} dst={dstIp ?? "-"}";

            result = new DecodedLogResult
            {
                Success = true,
                DecoderName = Name,
                Format = Formats[0],
                EventName = normalizedEvent,
                StandardAction = normalizedEvent,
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

        private static List<string> SplitCefHeader(string input, out string extension)
        {
            var parts = new List<string>(7);
            var sb = new StringBuilder();
            bool escaped = false;
            int idx = 0;

            for (; idx < input.Length && parts.Count < 7; idx++)
            {
                char ch = input[idx];
                if (escaped)
                {
                    sb.Append(ch);
                    escaped = false;
                    continue;
                }

                if (ch == '\\')
                {
                    escaped = true;
                    continue;
                }

                if (ch == '|')
                {
                    parts.Add(sb.ToString());
                    sb.Clear();
                    continue;
                }

                sb.Append(ch);
            }

            if (parts.Count < 7)
            {
                parts.Add(sb.ToString());
                extension = string.Empty;
            }
            else
            {
                extension = idx <= input.Length ? input.Substring(idx).TrimStart() : string.Empty;
            }

            return parts;
        }

        private static Dictionary<string, string> ParseCefExtension(string extension)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrWhiteSpace(extension))
            {
                return dict;
            }

            // CEF extension values can contain spaces; a new key starts at <whitespace><identifier>=
            var keyPositions = new List<(int KeyStart, int EqIdx, string Key)>();
            for (int i = 0; i < extension.Length; i++)
            {
                if (extension[i] != '=' || (i > 0 && extension[i - 1] == '\\'))
                {
                    continue;
                }

                int kStart = i - 1;
                while (kStart >= 0 && (char.IsLetterOrDigit(extension[kStart]) || extension[kStart] == '_' || extension[kStart] == '.'))
                {
                    kStart--;
                }
                kStart++;

                if (kStart < i && (kStart == 0 || char.IsWhiteSpace(extension[kStart - 1])))
                {
                    string key = extension.Substring(kStart, i - kStart);
                    keyPositions.Add((kStart, i, key));
                }
            }

            for (int p = 0; p < keyPositions.Count; p++)
            {
                int valStart = keyPositions[p].EqIdx + 1;
                int valEnd = p + 1 < keyPositions.Count ? keyPositions[p + 1].KeyStart : extension.Length;
                string rawVal = extension.Substring(valStart, valEnd - valStart).Trim();
                dict[keyPositions[p].Key] = UnescapeCefValue(rawVal);
            }

            return dict;
        }

        private static string UnescapeCefValue(string value)
        {
            if (value.IndexOf('\\') < 0)
            {
                return value;
            }

            var sb = new StringBuilder(value.Length);
            for (int i = 0; i < value.Length; i++)
            {
                if (value[i] == '\\' && i + 1 < value.Length)
                {
                    char next = value[i + 1];
                    sb.Append(next switch
                    {
                        'n' => ' ',
                        'r' => ' ',
                        '\\' => '\\',
                        '=' => '=',
                        '|' => '|',
                        _ => next
                    });
                    i++;
                }
                else
                {
                    sb.Append(value[i]);
                }
            }
            return sb.ToString();
        }

        private static string MapCefSeverity(string raw)
        {
            if (int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int num))
            {
                return num switch
                {
                    >= 9 => "Critical",
                    >= 7 => "Error",
                    >= 4 => "Warning",
                    _ => "Information"
                };
            }

            return raw.Trim().ToLowerInvariant() switch
            {
                "very-high" or "critical" => "Critical",
                "high" => "Error",
                "medium" => "Warning",
                _ => "Information"
            };
        }

        private static (string EventName, LogCategory Category) ClassifyCefEvent(string? action, string severity)
        {
            if (!string.IsNullOrWhiteSpace(action))
            {
                string act = action.Trim().ToLowerInvariant();
                if (act is "block" or "blocked" or "deny" or "denied" or "drop" or "dropped" or "quarantine")
                {
                    return ("CEF.ACTION.BLOCK", LogCategory.SecurityThreat);
                }

                if (act is "allow" or "allowed" or "permit" or "pass")
                {
                    return ("CEF.ACTION.ALLOW", LogCategory.AuditTrail);
                }
            }

            return severity is "Critical" or "Error"
                ? ("CEF.SECURITY.ALERT", LogCategory.SecurityThreat)
                : ("CEF.EVENT", LogCategory.AuditTrail);
        }

        private static string? GetFirst(Dictionary<string, string> fields, params string[] keys)
        {
            foreach (string key in keys)
            {
                if (fields.TryGetValue(key, out string? val) && !string.IsNullOrWhiteSpace(val))
                {
                    return val;
                }
            }
            return null;
        }

        private static int? ParsePort(string? raw) =>
            int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int p) && p is >= 0 and <= 65535
                ? p
                : null;
    }
}
