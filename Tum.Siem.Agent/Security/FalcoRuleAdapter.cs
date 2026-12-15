using System;
using System.Collections.Generic;
using System.Text.Json;

namespace Tum.Siem.Agent.Security
{
    public sealed record FalcoNormalizedEvent(
        string ApplicationName,
        string EventName,
        string Severity,
        string Output,
        IReadOnlyDictionary<string, string> Attributes);
    public sealed record FalcoSyscallEvent(
        string EventType,
        string ProcessName,
        string? FileDescriptorName = null,
        string? UserName = null,
        string? ContainerId = null,
        string? CommandLine = null);

    public sealed record FalcoRuleDefinition(
        string Name,
        string Priority,
        string? RequiredEventType,
        IReadOnlyList<string> ProcessNames,
        IReadOnlyList<string> PathPrefixes);

    /// <summary>
    /// Adapts Falco eBPF JSON alerts and evaluates lightweight Falco-style syscall rules into <see cref="TumLogEntry"/>.
    /// </summary>
    public static class FalcoRuleAdapter
    {
        public static bool TryDecodeFalcoJson(string jsonLine, out FalcoNormalizedEvent? entry)
        {
            entry = null;
            if (string.IsNullOrWhiteSpace(jsonLine))
                return false;

            try
            {
                using var doc = JsonDocument.Parse(jsonLine);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    return false;

                string rule = root.TryGetProperty("rule", out var r) ? r.GetString() ?? "falco.event" : "falco.event";
                string priority = root.TryGetProperty("priority", out var p) ? p.GetString() ?? "Notice" : "Notice";
                string output = root.TryGetProperty("output", out var o) ? o.GetString() ?? jsonLine : jsonLine;

                var attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["falco.rule"] = rule,
                    ["falco.priority"] = priority
                };

                if (root.TryGetProperty("output_fields", out var fields) && fields.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in fields.EnumerateObject())
                    {
                        attrs[prop.Name] = prop.Value.ValueKind == JsonValueKind.String
                            ? prop.Value.GetString() ?? string.Empty
                            : prop.Value.ToString();
                    }
                }

                string severity = priority.Trim().ToLowerInvariant() switch
                {
                    "emergency" or "alert" or "critical" => "Critical",
                    "error" or "warning" => "Warning",
                    _ => "Information"
                };

                entry = new FalcoNormalizedEvent(
                    "Falco-eBPF",
                    $"falco: {rule}",
                    severity,
                    output,
                    attrs);

                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        public static bool Matches(FalcoRuleDefinition rule, FalcoSyscallEvent evt)
        {
            if (!string.IsNullOrWhiteSpace(rule.RequiredEventType) &&
                !evt.EventType.Equals(rule.RequiredEventType, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (rule.ProcessNames.Count > 0)
            {
                bool procHit = false;
                foreach (var p in rule.ProcessNames)
                {
                    if (evt.ProcessName.Equals(p, StringComparison.OrdinalIgnoreCase))
                    {
                        procHit = true;
                        break;
                    }
                }
                if (!procHit)
                    return false;
            }

            if (rule.PathPrefixes.Count > 0)
            {
                if (string.IsNullOrWhiteSpace(evt.FileDescriptorName))
                    return false;

                bool pathHit = false;
                foreach (var prefix in rule.PathPrefixes)
                {
                    if (evt.FileDescriptorName.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        pathHit = true;
                        break;
                    }
                }
                if (!pathHit)
                    return false;
            }

            return true;
        }
    }
}
