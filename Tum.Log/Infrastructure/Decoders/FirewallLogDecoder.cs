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
    /// Native-AOT-compatible, ReDoS-protected decoder for network firewall logs including
    /// Linux <c>iptables</c>/netfilter, UFW (<c>[UFW BLOCK]</c>/<c>[UFW ALLOW]</c>), BSD <c>pf</c>,
    /// and structured key-value firewall telemetry (<c>SRC=</c>, <c>DST=</c>, <c>PROTO=</c>, <c>SPT=</c>, <c>DPT=</c>, <c>ACTION=</c>).
    /// </summary>
    public sealed partial class FirewallLogDecoder : ILogDecoder
    {
        /// <summary>
        /// Maximum raw log character length permitted before failing closed.
        /// </summary>
        public const int MaxRawLogLength = 32 * 1024;

        private static readonly string[] Formats = ["Firewall-Ufw", "Firewall-Iptables", "Firewall-Pf", "Firewall-KeyValue"];

        [GeneratedRegex(
            @"\[UFW\s+(?<action>[A-Z][A-Z0-9 _-]{0,24})\]",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex UfwActionRegex();

        [GeneratedRegex(
            @"\b(?<key>[A-Z][A-Z0-9_]{1,23})=(?<val>[^\s]{1,128})",
            RegexOptions.CultureInvariant,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex KeyValueTokenRegex();

        [GeneratedRegex(
            @"rule\s+(?<rule>[^\s:]+):\s+(?<action>block|pass|match)\s+(?<dir>in|out)\s+on\s+(?<iface>[^\s:]+):\s+(?<src>[0-9a-fA-F:\.]+)\.(?<spt>\d{1,5})\s+>\s+(?<dst>[0-9a-fA-F:\.]+)\.(?<dpt>\d{1,5})",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            matchTimeoutMilliseconds: 100)]
        private static partial Regex PfLogRegex();

        /// <inheritdoc />
        public string Name => nameof(FirewallLogDecoder);

        /// <inheritdoc />
        public int Priority => 40;

        /// <inheritdoc />
        public string Description => "Network firewall log decoder supporting iptables, UFW, BSD pf, and key-value firewall telemetry.";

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
            if (span.IsEmpty || span[0] == '<')
            {
                return false;
            }

            bool hasKvFirewall = span.IndexOf("SRC=", StringComparison.Ordinal) >= 0 &&
                                 span.IndexOf("DST=", StringComparison.Ordinal) >= 0;
            bool hasUfw = span.IndexOf("[UFW ", StringComparison.OrdinalIgnoreCase) >= 0;
            bool hasPf = span.IndexOf("rule ", StringComparison.OrdinalIgnoreCase) >= 0 &&
                         (span.IndexOf("block ", StringComparison.OrdinalIgnoreCase) >= 0 ||
                          span.IndexOf("pass ", StringComparison.OrdinalIgnoreCase) >= 0);

            return hasKvFirewall || hasUfw || hasPf;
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
                // 1. Key-value / iptables / UFW path
                if (trimmed.Contains("SRC=", StringComparison.Ordinal) &&
                    trimmed.Contains("DST=", StringComparison.Ordinal))
                {
                    var kvMatches = KeyValueTokenRegex().Matches(trimmed);
                    if (kvMatches.Count == 0)
                    {
                        return false;
                    }

                    var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (Match m in kvMatches)
                    {
                        string k = m.Groups["key"].Value;
                        string v = m.Groups["val"].Value;
                        fields[k] = v;
                    }

                    if (!fields.TryGetValue("SRC", out var srcIp) || !fields.TryGetValue("DST", out var dstIp))
                    {
                        return false;
                    }

                    string? proto = fields.TryGetValue("PROTO", out var p) ? p.ToUpperInvariant() : null;
                    int? srcPort = fields.TryGetValue("SPT", out var spt) ? ParsePort(spt) : null;
                    int? dstPort = fields.TryGetValue("DPT", out var dpt) ? ParsePort(dpt) : null;

                    if (fields.TryGetValue("IN", out var inIface) && !string.IsNullOrEmpty(inIface))
                    {
                        fields["in_interface"] = inIface;
                    }
                    if (fields.TryGetValue("OUT", out var outIface) && !string.IsNullOrEmpty(outIface))
                    {
                        fields["out_interface"] = outIface;
                    }

                    string format;
                    string appName;
                    string rawAction;

                    var ufwMatch = UfwActionRegex().Match(trimmed);
                    if (ufwMatch.Success)
                    {
                        rawAction = ufwMatch.Groups["action"].Value.Trim().ToUpperInvariant();
                        format = "Firewall-Ufw";
                        appName = "ufw";
                        fields["ufw_action"] = rawAction;
                    }
                    else if (fields.TryGetValue("ACTION", out var kvAction))
                    {
                        rawAction = kvAction.Trim().ToUpperInvariant();
                        format = fields.ContainsKey("IN") || fields.ContainsKey("OUT")
                            ? "Firewall-Iptables"
                            : "Firewall-KeyValue";
                        appName = format == "Firewall-Iptables" ? "iptables" : "firewall";
                    }
                    else
                    {
                        rawAction = "LOG";
                        format = fields.ContainsKey("IN") || fields.ContainsKey("OUT")
                            ? "Firewall-Iptables"
                            : "Firewall-KeyValue";
                        appName = "iptables";
                    }

                    (string normalizedAction, string eventName, LogCategory category, string severity) =
                        ClassifyFirewallAction(rawAction);

                    fields["action"] = normalizedAction;
                    fields["src_ip"] = srcIp;
                    fields["dst_ip"] = dstIp;
                    if (!string.IsNullOrEmpty(proto)) fields["protocol"] = proto;

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = format,
                        LogSourceProduct = "tumlog",
                        LogSourceService = appName,
                        LogSourceCategory = "firewall",
                        EventName = eventName,
                        StandardAction = eventName,
                        Category = category,
                        Severity = severity,
                        ApplicationName = appName,
                        ClientIp = srcIp,
                        DestinationIp = dstIp,
                        SourcePort = srcPort,
                        DestinationPort = dstPort,
                        Protocol = proto,
                        Action = normalizedAction,
                        Message = trimmed,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                // 2. BSD pf (pflog) path
                var pfMatch = PfLogRegex().Match(trimmed);
                if (pfMatch.Success)
                {
                    string rule = pfMatch.Groups["rule"].Value;
                    string rawAction = pfMatch.Groups["action"].Value.ToUpperInvariant();
                    string dir = pfMatch.Groups["dir"].Value.ToLowerInvariant();
                    string iface = pfMatch.Groups["iface"].Value;
                    string srcIp = pfMatch.Groups["src"].Value;
                    string dstIp = pfMatch.Groups["dst"].Value;
                    int? srcPort = ParsePort(pfMatch.Groups["spt"].Value);
                    int? dstPort = ParsePort(pfMatch.Groups["dpt"].Value);

                    (string normalizedAction, string eventName, LogCategory category, string severity) =
                        ClassifyFirewallAction(rawAction);

                    var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["pf_rule"] = rule,
                        ["direction"] = dir,
                        ["interface"] = iface,
                        ["action"] = normalizedAction,
                        ["src_ip"] = srcIp,
                        ["dst_ip"] = dstIp
                    };
                    if (srcPort.HasValue) fields["src_port"] = srcPort.Value.ToString(CultureInfo.InvariantCulture);
                    if (dstPort.HasValue) fields["dst_port"] = dstPort.Value.ToString(CultureInfo.InvariantCulture);

                    string proto = trimmed.Contains("UDP", StringComparison.OrdinalIgnoreCase)
                        ? "UDP"
                        : (trimmed.Contains("ICMP", StringComparison.OrdinalIgnoreCase) ? "ICMP" : "TCP");
                    fields["protocol"] = proto;

                    result = new DecodedLogResult
                    {
                        Success = true,
                        DecoderName = Name,
                        Format = "Firewall-Pf",
                        LogSourceProduct = "tumlog",
                        LogSourceService = "pf",
                        LogSourceCategory = "firewall",
                        EventName = eventName,
                        StandardAction = eventName,
                        Category = category,
                        Severity = severity,
                        ApplicationName = "pf",
                        ClientIp = srcIp,
                        DestinationIp = dstIp,
                        SourcePort = srcPort,
                        DestinationPort = dstPort,
                        Protocol = proto,
                        Action = normalizedAction,
                        Message = trimmed,
                        RawLog = trimmed,
                        ExtractedFields = fields,
                        AppliedDecoders = [Name]
                    };
                    return true;
                }

                return false;
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        private static (string Action, string EventName, LogCategory Category, string Severity) ClassifyFirewallAction(string rawAction)
        {
            if (rawAction.Contains("BLOCK", StringComparison.OrdinalIgnoreCase) ||
                rawAction.Contains("DROP", StringComparison.OrdinalIgnoreCase) ||
                rawAction.Contains("DENY", StringComparison.OrdinalIgnoreCase) ||
                rawAction.Contains("REJECT", StringComparison.OrdinalIgnoreCase))
            {
                return ("BLOCK", "FIREWALL.BLOCK", LogCategory.SecurityThreat, "Warning");
            }

            if (rawAction.Contains("ALLOW", StringComparison.OrdinalIgnoreCase) ||
                rawAction.Contains("ACCEPT", StringComparison.OrdinalIgnoreCase) ||
                rawAction.Contains("PASS", StringComparison.OrdinalIgnoreCase))
            {
                return ("ALLOW", "FIREWALL.ALLOW", LogCategory.AuditTrail, "Information");
            }

            return (rawAction, "FIREWALL.TRAFFIC", LogCategory.AuditTrail, "Information");
        }

        private static int? ParsePort(string text)
        {
            if (int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int port) &&
                port >= 0 && port <= 65535)
            {
                return port;
            }

            return null;
        }
    }
}
