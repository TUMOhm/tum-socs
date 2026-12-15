using System;
using System.Collections.Generic;
using System.Text.Json;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders.Packs
{
    public sealed record SuricataEveDecodeOptions(
        bool FilterNoisyInfoAlerts = true,
        int MinAlertSeverity = 1);

    /// <summary>
    /// Decodes Suricata EVE JSON lines (alert, dns, http, tls, flow) into normalized <see cref="TumLogEntry"/> records.
    /// </summary>
    public static class SuricataEveDecoder
    {
        public static bool TryDecode(string jsonLine, out TumLogEntry? entry, SuricataEveDecodeOptions? options = null)
        {
            entry = null;
            if (string.IsNullOrWhiteSpace(jsonLine))
                return false;

            options ??= new SuricataEveDecodeOptions();

            try
            {
                using var doc = JsonDocument.Parse(jsonLine);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    return false;

                string eventType = root.TryGetProperty("event_type", out var et) ? et.GetString() ?? "unknown" : "unknown";
                string srcIp = root.TryGetProperty("src_ip", out var si) ? si.GetString() ?? "0.0.0.0" : "0.0.0.0";
                string destIp = root.TryGetProperty("dest_ip", out var di) ? di.GetString() ?? string.Empty : string.Empty;

                var attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["suricata.event_type"] = eventType,
                    ["src_ip"] = srcIp
                };

                if (!string.IsNullOrEmpty(destIp))
                    attrs["dst_ip"] = destIp;

                if (root.TryGetProperty("src_port", out var sp) && sp.TryGetInt32(out int spVal))
                    attrs["src_port"] = spVal.ToString();
                if (root.TryGetProperty("dest_port", out var dp) && dp.TryGetInt32(out int dpVal))
                    attrs["dst_port"] = dpVal.ToString();
                if (root.TryGetProperty("proto", out var pr) && pr.GetString() is string proto)
                    attrs["proto"] = proto;

                string severity = "Information";
                string eventName = $"suricata.{eventType}";

                if (eventType.Equals("alert", StringComparison.OrdinalIgnoreCase) &&
                    root.TryGetProperty("alert", out var alert) &&
                    alert.ValueKind == JsonValueKind.Object)
                {
                    int alertSev = alert.TryGetProperty("severity", out var sevEl) && sevEl.TryGetInt32(out int s) ? s : 3;
                    string? category = alert.TryGetProperty("category", out var catEl) ? catEl.GetString() : null;
                    string? signature = alert.TryGetProperty("signature", out var sigEl) ? sigEl.GetString() : null;

                    if (options.FilterNoisyInfoAlerts &&
                        (alertSev > 3 || (category != null && category.Contains("Potentially Bad Traffic", StringComparison.OrdinalIgnoreCase) == false && alertSev >= 3 && category.Contains("Misc", StringComparison.OrdinalIgnoreCase))))
                    {
                        return false;
                    }

                    severity = alertSev switch
                    {
                        1 => "Critical",
                        2 => "Warning",
                        _ => "Information"
                    };

                    if (!string.IsNullOrWhiteSpace(signature))
                    {
                        attrs["suricata.alert.signature"] = signature;
                        eventName = $"suricata.alert: {signature}";
                    }
                    if (!string.IsNullOrWhiteSpace(category))
                        attrs["suricata.alert.category"] = category;
                    attrs["suricata.alert.severity"] = alertSev.ToString();
                }

                if (root.TryGetProperty("dns", out var dns) && dns.ValueKind == JsonValueKind.Object &&
                    dns.TryGetProperty("rrname", out var rrname) && rrname.GetString() is string qname)
                {
                    attrs["dns.question.name"] = qname;
                }

                if (root.TryGetProperty("http", out var http) && http.ValueKind == JsonValueKind.Object)
                {
                    if (http.TryGetProperty("hostname", out var host) && host.GetString() is string h)
                        attrs["http.host"] = h;
                    if (http.TryGetProperty("url", out var url) && url.GetString() is string u)
                        attrs["http.url"] = u;
                }

                entry = new TumLogEntry
                {
                    ApplicationName = "Suricata-IDS",
                    EventName = eventName,
                    Severity = severity,
                    ClientIp = srcIp,
                    PayloadSanitized = jsonLine,
                    Attributes = attrs
                };

                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }
    }
}
